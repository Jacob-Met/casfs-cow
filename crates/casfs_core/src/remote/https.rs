//! HTTPS object storage with URLs signed by the caller for an exact bucket
//! prefix, verb and key. No credentials are loaded by this module. Requires
//! curl 7.84+ with TLS verification and an endpoint supporting conditional PUT.
use super::{BlobKey, ObjectBackend};
use crate::{ObjectId, Pending};
use std::{
    io::{self, ErrorKind, Read, Write},
    path::PathBuf,
    process::{Command, Stdio},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresignedMethod {
    Get,
    Head,
    Put { sha256: ObjectId },
}

impl PresignedMethod {
    /// Sign these additional headers when the provider requires signed x-amz
    /// or precondition headers. curl supplies the host and content length.
    pub fn headers(self) -> Vec<(&'static str, String)> {
        match self {
            Self::Get => vec![],
            Self::Head => vec![("x-amz-checksum-mode", "ENABLED".into())],
            Self::Put { sha256 } => vec![
                ("if-none-match", "*".into()),
                ("x-amz-checksum-sha256", checksum_base64(sha256)),
            ],
        }
    }
}

fn checksum_base64(id: ObjectId) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(44);
    for bytes in id.0.chunks(3) {
        let word = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8
            | u32::from(*bytes.get(2).unwrap_or(&0));
        for shift in [18, 12, 6] { out.push(ALPHABET[((word >> shift) & 63) as usize] as char); }
        out.push(if bytes.len() == 3 { ALPHABET[(word & 63) as usize] as char } else { '=' });
    }
    out
}

pub struct PresignedObjectStore<F> {
    sign: F,
    ca_file: Option<PathBuf>,
}

impl<F: Fn(PresignedMethod, BlobKey) -> io::Result<String>> PresignedObjectStore<F> {
    pub fn new(sign: F) -> Self { Self { sign, ca_file: None } }

    /// Use an explicit CA trust store, including for private HTTPS endpoints.
    pub fn with_ca_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.ca_file = Some(path.into());
        self
    }

    fn request(
        &self, key: BlobKey, method: PresignedMethod, body: Option<&[u8]>, maximum: usize,
    ) -> io::Result<(u16, Vec<u8>)> {
        let url = (self.sign)(method, key).map_err(|e| io::Error::new(e.kind(), "object URL signing failed"))?;
        if !url.starts_with("https://") || url.len() > 16384
            || !url.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b'#'))
        {
            return Err(io::Error::new(ErrorKind::InvalidInput, "invalid signed HTTPS URL"));
        }
        let mut cmd = Command::new("curl");
        // -q must be first to suppress user curlrc. No redirects and no
        // credential-bearing URL on argv, stderr, returned errors or disk.
        cmd.args(["-q", "--silent", "--globoff", "--proto", "=https",
            "--connect-timeout", "10", "--max-time", "90", "--config", "-"])
            .env_remove("SSLKEYLOGFILE").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        if let Some(ca) = &self.ca_file { cmd.arg("--cacert").arg(ca); }
        for (name, value) in method.headers() { cmd.arg("--header").arg(format!("{name}: {value}")); }
        let staged;
        if let Some(bytes) = body {
            let (pending, mut file) = Pending::create(&std::env::temp_dir(), "casfs-upload")?;
            file.write_all(bytes)?;
            drop(file);
            cmd.arg("--upload-file").arg(pending.path());
            staged = Some(pending);
        } else { staged = None; }
        if method == PresignedMethod::Head {
            cmd.args(["--head", "--output", "/dev/null", "--write-out",
                "%header{content-length}\n%header{x-amz-checksum-sha256}\n%{http_code}"]);
        } else {
            cmd.args(["--write-out", "%{http_code}"]);
        }
        let mut child = cmd.spawn()?;
        let response = (|| -> io::Result<Vec<u8>> {
            let mut stdin = child.stdin.take().ok_or_else(|| io::Error::other("missing curl input"))?;
            writeln!(stdin, "url = \"{url}\"")?;
            drop(stdin);
            let stdout = child.stdout.take().ok_or_else(|| io::Error::other("missing curl output"))?;
            let bound = maximum.checked_add(3).ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "response limit overflow"))?;
            let mut data = Vec::new();
            stdout.take(bound as u64 + 1).read_to_end(&mut data)?;
            if data.len() > bound { return Err(io::Error::new(ErrorKind::InvalidData, "oversized HTTPS response")); }
            Ok(data)
        })();
        if response.is_err() { let _ = child.kill(); }
        let status = child.wait()?;
        drop(staged);
        let mut data = response?;
        if !status.success() || data.len() < 3 { return Err(io::Error::other("HTTPS object transfer failed")); }
        let offset = data.len() - 3;
        let code = std::str::from_utf8(&data[offset..]).ok().and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid HTTPS status"))?;
        data.truncate(offset);
        Ok((code, data))
    }
}

fn http_error(code: u16) -> io::Error {
    let kind = match code { 404 => ErrorKind::NotFound, 401 | 403 => ErrorKind::PermissionDenied, _ => ErrorKind::Other };
    io::Error::new(kind, format!("object service returned HTTP {code}"))
}

impl<F: Fn(PresignedMethod, BlobKey) -> io::Result<String>> ObjectBackend for PresignedObjectStore<F> {
    fn has_verified(&self, key: BlobKey, sha: ObjectId, len: u64) -> io::Result<bool> {
        let (code, fields) = self.request(key, PresignedMethod::Head, None, 256)?;
        if code == 404 { return Ok(false); }
        if code != 200 { return Err(http_error(code)); }
        let fields = std::str::from_utf8(&fields).map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid HTTPS object metadata"))?;
        let mut fields = fields.lines();
        let size = fields.next().and_then(|s| s.trim().parse::<u64>().ok());
        if size != Some(len) { return Err(io::Error::new(ErrorKind::InvalidData, "remote object length mismatch")); }
        match fields.next().map(str::trim) {
            Some(value) if !value.is_empty() => {
                if value != checksum_base64(sha) { return Err(io::Error::new(ErrorKind::InvalidData, "remote object SHA-256 mismatch")); }
            }
            _ => {
                let max = usize::try_from(len).map_err(|_| io::Error::new(ErrorKind::InvalidData, "remote object too large"))?;
                let bytes = self.fetch(key, max)?;
                if bytes.len() != max || ObjectId::try_of(&bytes)? != sha {
                    return Err(io::Error::new(ErrorKind::InvalidData, "remote object content mismatch"));
                }
            }
        }
        Ok(true)
    }

    fn fetch(&self, key: BlobKey, maximum: usize) -> io::Result<Vec<u8>> {
        let (code, bytes) = self.request(key, PresignedMethod::Get, None, maximum)?;
        if code != 200 { return Err(http_error(code)); }
        Ok(bytes)
    }

    fn install(&self, key: BlobKey, sha: ObjectId, bytes: &[u8]) -> io::Result<()> {
        if ObjectId::try_of(bytes)? != sha { return Err(io::Error::new(ErrorKind::InvalidData, "upload digest mismatch")); }
        let (code, _) = self.request(key, PresignedMethod::Put { sha256: sha }, Some(bytes), 8192)?;
        if !(200..=299).contains(&code) && code != 412 { return Err(http_error(code)); }
        if !self.has_verified(key, sha, bytes.len() as u64)? {
            return Err(io::Error::new(ErrorKind::InvalidData, "uploaded object missing"));
        }
        Ok(())
    }
}
