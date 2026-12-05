//! Authenticated trailer indexes for immutable content-addressed packfiles.
//! Cold open takes one trailer range; an indexed nonempty chunk takes one
//! further range in the absence of retries.
use casfs_core::{
    remote::{BlobKey, ObjectBackend},
    ObjectId,
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeMap,
    io::{self, ErrorKind, Read},
    ops::Range,
    time::Duration,
};
pub type Id = [u8; 32];
pub fn content_id(b: &[u8]) -> Id {
    Sha256::digest(b).into()
}
const MAGIC: &[u8; 8] = b"B2CSPK01";
const FOOTER: usize = 16;
const ROW: usize = 44;
const MAX_RECORDS: usize = 1 << 20;
const MAX_CHUNK: usize = 64 << 20;
fn bad(s: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, s)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PackRef {
    pub object: Id,
    pub total: u64,
    pub trailer_start: u64,
    pub trailer_id: Id,
}
pub struct Pack {
    bytes: Vec<u8>,
    descriptor: PackRef,
}
impl Pack {
    /// Input order and repeated chunks do not change the pack key.
    pub fn build<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> io::Result<Self> {
        let mut distinct = BTreeMap::new();
        for b in chunks {
            if b.len() > MAX_CHUNK {
                return Err(bad("chunk too large"));
            }
            distinct.entry(content_id(b)).or_insert(b);
            if distinct.len() > MAX_RECORDS {
                return Err(bad("too many chunks"));
            }
        }
        let mut bytes = Vec::new();
        let mut index = Vec::with_capacity(distinct.len() * ROW + FOOTER);
        for (id, chunk) in distinct {
            index.extend_from_slice(&id);
            index.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            index.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            bytes.extend_from_slice(chunk);
        }
        let start = bytes.len() as u64;
        let size = (index.len() + FOOTER) as u64;
        index.extend_from_slice(&size.to_le_bytes());
        index.extend_from_slice(MAGIC);
        let trailer_id = content_id(&index);
        bytes.extend_from_slice(&index);
        let descriptor = PackRef {
            object: content_id(&bytes),
            total: bytes.len() as u64,
            trailer_start: start,
            trailer_id,
        };
        Ok(Self { bytes, descriptor })
    }
    pub fn descriptor(&self) -> PackRef {
        self.descriptor
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Use the existing immutable HTTPS/B2 object backend for whole-pack upload.
    pub fn publish(&self, backend: &impl ObjectBackend) -> io::Result<()> {
        let id = ObjectId::try_of(&self.bytes)?;
        let key = BlobKey::Chunk(id);
        if !backend.has_verified(key, id, self.descriptor.total)? {
            backend.install(key, id, &self.bytes)?;
        }
        Ok(())
    }
}

pub trait RangeSource {
    /// Return this half-open extent. Refuse ignored/mismatched HTTP ranges
    /// before buffering the body.
    fn get(&mut self, object: &PackRef, range: Range<u64>) -> io::Result<Vec<u8>>;
}
fn http_agent() -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(60)))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into()
}
fn check_url(url: &str) -> io::Result<()> {
    let https = url.starts_with("https://");
    #[cfg(test)]
    let https = https || url.starts_with("http://127.0.0.1:");
    if !https {
        return Err(bad("HTTPS object URL required"));
    }
    Ok(())
}
pub struct HttpRanges<F> {
    url: F,
    agent: ureq::Agent,
}
impl<F: FnMut(Id) -> io::Result<String>> HttpRanges<F> {
    pub fn new(url: F) -> Self {
        Self {
            url,
            agent: http_agent(),
        }
    }
}
impl<F: FnMut(Id) -> io::Result<String>> RangeSource for HttpRanges<F> {
    fn get(&mut self, object: &PackRef, range: Range<u64>) -> io::Result<Vec<u8>> {
        if range.start >= range.end || range.end > object.total {
            return Err(bad("invalid range"));
        }
        let n = usize::try_from(range.end - range.start).map_err(|_| bad("range too large"))?;
        if n > MAX_CHUNK.max(MAX_RECORDS * ROW + FOOTER) {
            return Err(bad("range too large"));
        }
        let url = (self.url)(object.object)?;
        check_url(&url)?;
        let last = range.end - 1;
        let response = self
            .agent
            .get(url.as_str())
            .header("Range", format!("bytes={}-{last}", range.start))
            .header("Accept-Encoding", "identity")
            .call()
            .map_err(|_| io::Error::new(ErrorKind::ConnectionAborted, "HTTP transfer failed"))?;
        let status = response.status().as_u16();
        if matches!(status, 408 | 429 | 500 | 502 | 503 | 504) {
            return Err(io::Error::new(
                ErrorKind::WouldBlock,
                "retryable object-service status",
            ));
        }
        if status != 206 {
            return Err(bad("HTTP 206 required"));
        }
        let hdr = response.headers();
        let expected = format!("bytes {}-{last}/{}", range.start, object.total);
        if hdr.get("Content-Range").and_then(|s| s.to_str().ok()) != Some(expected.as_str()) {
            return Err(bad("wrong Content-Range"));
        }
        if let Some(c) = hdr.get("Content-Encoding") {
            if !c.as_bytes().eq_ignore_ascii_case(b"identity") {
                return Err(bad("unexpected encoding"));
            }
        }
        if let Some(c) = hdr.get("Content-Length") {
            if c.to_str().ok().and_then(|v| v.parse::<usize>().ok()) != Some(n) {
                return Err(bad("wrong Content-Length"));
            }
        }
        let mut out = Vec::with_capacity(n);
        response
            .into_body()
            .into_reader()
            .take(n as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|_| io::Error::new(ErrorKind::UnexpectedEof, "incomplete range body"))?;
        if out.len() < n {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "short range body"));
        }
        if out.len() > n {
            return Err(bad("oversized range body"));
        }
        Ok(out)
    }
}
fn retry<T>(attempts: usize, mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    if attempts == 0 {
        return Err(bad("zero attempts"));
    }
    for i in 1..=attempts {
        match op() {
            Err(e)
                if i < attempts
                    && matches!(
                        e.kind(),
                        ErrorKind::WouldBlock
                            | ErrorKind::Interrupted
                            | ErrorKind::TimedOut
                            | ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                    ) =>
            {
                continue
            }
            result => return result,
        }
    }
    unreachable!()
}
fn verified(
    source: &mut impl RangeSource,
    r: &PackRef,
    range: Range<u64>,
    id: Id,
    attempts: usize,
) -> io::Result<Vec<u8>> {
    retry(attempts, || {
        let out = source.get(r, range.clone())?;
        if (out.len() as u64) < range.end - range.start {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "short range"));
        }
        if out.len() as u64 != range.end - range.start || content_id(&out) != id {
            return Err(bad("range integrity failure"));
        }
        Ok(out)
    })
}
pub struct Index {
    pack: PackRef,
    entries: BTreeMap<Id, Range<u64>>,
}
impl Index {
    /// The descriptor must come from a trusted manifest.
    pub fn open(source: &mut impl RangeSource, r: PackRef, attempts: usize) -> io::Result<Self> {
        let size = r
            .total
            .checked_sub(r.trailer_start)
            .ok_or_else(|| bad("invalid trailer address"))?;
        if size < FOOTER as u64
            || size > (MAX_RECORDS * ROW + FOOTER) as u64
            || (size - FOOTER as u64) % ROW as u64 != 0
        {
            return Err(bad("invalid trailer size"));
        }
        let b = verified(source, &r, r.trailer_start..r.total, r.trailer_id, attempts)?;
        let (rows, footer) = b.split_at(b.len() - FOOTER);
        if &footer[8..] != MAGIC || u64::from_le_bytes(footer[..8].try_into().unwrap()) != size {
            return Err(bad("invalid footer"));
        }
        let mut entries = BTreeMap::new();
        let mut next = 0;
        let mut previous = None;
        for row in rows.chunks_exact(ROW) {
            let id: Id = row[..32].try_into().unwrap();
            let start = u64::from_le_bytes(row[32..40].try_into().unwrap());
            let len = u32::from_le_bytes(row[40..].try_into().unwrap()) as u64;
            let end = start
                .checked_add(len)
                .ok_or_else(|| bad("range overflow"))?;
            if start != next
                || end > r.trailer_start
                || len > MAX_CHUNK as u64
                || previous.is_some_and(|v| v >= id)
                || len == 0 && id != content_id(&[])
            {
                return Err(bad("invalid index row"));
            }
            entries.insert(id, start..end);
            previous = Some(id);
            next = end;
        }
        if next != r.trailer_start {
            return Err(bad("unindexed payload"));
        }
        Ok(Self { pack: r, entries })
    }
    pub fn get(
        &self,
        source: &mut impl RangeSource,
        id: Id,
        attempts: usize,
    ) -> io::Result<Vec<u8>> {
        let span = self
            .entries
            .get(&id)
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "unknown chunk"))?;
        if span.is_empty() {
            return Ok(vec![]);
        }
        verified(source, &self.pack, span.clone(), id, attempts)
    }
}

/// Caller-owned provider control plane. Resume identifies a durable session by
/// pack ID and part width; verified_part must check digest and length, not an
/// opaque multipart ETag. Repeated part numbers replace only their own bytes.
pub trait Multipart {
    fn verified_object(&mut self, pack: &PackRef) -> io::Result<bool>;
    fn resume(&mut self, pack: &PackRef, part_bytes: usize) -> io::Result<String>;
    fn verified_part(
        &mut self,
        session: &str,
        number: u32,
        sha: Id,
        len: usize,
    ) -> io::Result<Option<String>>;
    fn put_part(&mut self, session: &str, number: u32, sha: Id, bytes: &[u8])
        -> io::Result<String>;
    fn finish(
        &mut self,
        session: &str,
        pack: &PackRef,
        ordered: &[(u32, String)],
    ) -> io::Result<()>;
}
pub fn upload(
    pack: &Pack,
    backend: &mut impl Multipart,
    part_bytes: usize,
    attempts: usize,
) -> io::Result<()> {
    if part_bytes == 0 || pack.bytes.len().div_ceil(part_bytes) > 10_000 {
        return Err(bad("invalid multipart layout"));
    }
    let r = &pack.descriptor;
    if retry(attempts, || backend.verified_object(r))? {
        return Ok(());
    }
    let session = retry(attempts, || backend.resume(r, part_bytes))?;
    let mut receipts = Vec::new();
    for (i, bytes) in pack.bytes.chunks(part_bytes).enumerate() {
        let n = (i + 1) as u32;
        let sha = content_id(bytes);
        let receipt = retry(attempts, || {
            match backend.verified_part(&session, n, sha, bytes.len())? {
                Some(v) => Ok(v),
                None => backend.put_part(&session, n, sha, bytes),
            }
        })?;
        if receipt.is_empty() {
            return Err(bad("missing part receipt"));
        }
        receipts.push((n, receipt));
    }
    retry(attempts, || {
        if backend.verified_object(r)? {
            return Ok(());
        }
        backend.finish(&session, r, &receipts)?;
        if !backend.verified_object(r)? {
            return Err(bad("final pack failed verification"));
        }
        Ok(())
    })
}

/// The signer/control-plane owner supplies an object-specific durable session,
/// presigned UploadPart URLs and ordered completion. This adapter performs the
/// actual HTTP PUT data path and returns the provider's opaque ETag.
pub trait PartControl {
    fn verified_object(&mut self, r: &PackRef) -> io::Result<bool>;
    fn resume(&mut self, r: &PackRef, part_bytes: usize) -> io::Result<String>;
    fn verified_part(&mut self, s: &str, n: u32, id: Id, len: usize) -> io::Result<Option<String>>;
    fn put_url(&mut self, s: &str, n: u32, id: Id, len: usize) -> io::Result<String>;
    fn finish(&mut self, s: &str, r: &PackRef, ordered: &[(u32, String)]) -> io::Result<()>;
}
pub struct HttpParts<C> {
    control: C,
    agent: ureq::Agent,
}
impl<C: PartControl> HttpParts<C> {
    pub fn new(control: C) -> Self {
        Self {
            control,
            agent: http_agent(),
        }
    }
    pub fn into_control(self) -> C {
        self.control
    }
}
impl<C: PartControl> Multipart for HttpParts<C> {
    fn verified_object(&mut self, r: &PackRef) -> io::Result<bool> {
        self.control.verified_object(r)
    }
    fn resume(&mut self, r: &PackRef, size: usize) -> io::Result<String> {
        self.control.resume(r, size)
    }
    fn verified_part(&mut self, s: &str, n: u32, id: Id, len: usize) -> io::Result<Option<String>> {
        self.control.verified_part(s, n, id, len)
    }
    fn put_part(&mut self, s: &str, n: u32, id: Id, bytes: &[u8]) -> io::Result<String> {
        if content_id(bytes) != id {
            return Err(bad("part digest mismatch"));
        }
        let url = self.control.put_url(s, n, id, bytes.len())?;
        check_url(&url)?;
        let res = self.agent.put(url.as_str()).send(bytes).map_err(|_| {
            io::Error::new(ErrorKind::ConnectionAborted, "part HTTP transfer failed")
        })?;
        let code = res.status().as_u16();
        if matches!(code, 408 | 429 | 500 | 502 | 503 | 504) {
            return Err(io::Error::new(
                ErrorKind::WouldBlock,
                "retryable part status",
            ));
        }
        if code != 200 {
            return Err(bad("part PUT rejected"));
        }
        let etag = res
            .headers()
            .get("ETag")
            .and_then(|s| s.to_str().ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| bad("missing part ETag"))?;
        Ok(etag.to_owned())
    }
    fn finish(&mut self, s: &str, r: &PackRef, ordered: &[(u32, String)]) -> io::Result<()> {
        self.control.finish(s, r, ordered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        io::{BufRead, BufReader, Write},
        net::{TcpListener, TcpStream},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
        thread,
    };
    #[derive(Clone, Copy)]
    enum Mode {
        Ok,
        Short,
        BadRange,
        Ignored,
        Corrupt,
        Unavailable,
    }
    #[derive(Default)]
    struct State {
        reads: Vec<Range<u64>>,
        sent: usize,
        modes: VecDeque<Mode>,
        parts: BTreeMap<u32, Vec<u8>>,
        puts: Vec<u32>,
        lose_put: Option<u32>,
        commits: usize,
        object: Option<Vec<u8>>,
        lose_finish: bool,
    }
    struct Origin {
        url: String,
        addr: std::net::SocketAddr,
        state: Arc<Mutex<State>>,
        stop: Arc<AtomicBool>,
        worker: Option<thread::JoinHandle<()>>,
    }
    impl Origin {
        fn new(bytes: Vec<u8>) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let state = Arc::new(Mutex::new(State::default()));
            let stop = Arc::new(AtomicBool::new(false));
            let flags = Arc::clone(&stop);
            let share = Arc::clone(&state);
            let worker = thread::spawn(move || {
                for conn in listener.incoming() {
                    let mut conn = conn.unwrap();
                    if flags.load(Ordering::SeqCst) {
                        break;
                    }
                    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut rd = BufReader::new(conn.try_clone().unwrap());
                    let mut line = String::new();
                    if rd.read_line(&mut line).unwrap() == 0 {
                        continue;
                    }
                    let method = line.split_whitespace().next().unwrap().to_owned();
                    let path = line.split_whitespace().nth(1).unwrap().to_owned();
                    let mut headers = BTreeMap::new();
                    loop {
                        line.clear();
                        rd.read_line(&mut line).unwrap();
                        if line.trim().is_empty() {
                            break;
                        }
                        let (k, v) = line.trim_end().split_once(':').unwrap();
                        headers.insert(k.to_ascii_lowercase(), v.trim().to_owned());
                    }
                    let mut st = share.lock().unwrap();
                    if method == "PUT" {
                        let n: u32 = path.rsplit('/').next().unwrap().parse().unwrap();
                        let len: usize = headers["content-length"].parse().unwrap();
                        let mut body = vec![0; len];
                        rd.read_exact(&mut body).unwrap();
                        st.parts.insert(n, body);
                        st.puts.push(n);
                        if st.lose_put == Some(n) {
                            st.lose_put = None;
                            let _=write!(conn,"HTTP/1.1 503 Retry\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        } else {
                            let _=write!(conn,"HTTP/1.1 200 OK\r\nETag: \"part-{n}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                        continue;
                    }
                    assert_eq!(method, "GET");
                    let (a, b) = headers["range"]
                        .strip_prefix("bytes=")
                        .unwrap()
                        .split_once('-')
                        .unwrap();
                    let start: usize = a.parse().unwrap();
                    let end: usize = b.parse().unwrap();
                    st.reads.push(start as u64..end as u64 + 1);
                    let mode = st.modes.pop_front().unwrap_or(Mode::Ok);
                    if matches!(mode, Mode::Ignored | Mode::Unavailable) {
                        let status = if matches!(mode, Mode::Ignored) {
                            "200 OK"
                        } else {
                            "503 Retry"
                        };
                        let _ = write!(
                            conn,
                            "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        continue;
                    }
                    let mut body = bytes[start..=end].to_vec();
                    let n = body.len();
                    let off = if matches!(mode, Mode::BadRange) {
                        start + 1
                    } else {
                        start
                    };
                    if matches!(mode, Mode::Short) {
                        body.pop();
                    }
                    if matches!(mode, Mode::Corrupt) {
                        body[0] ^= 1;
                    }
                    st.sent += body.len();
                    let _=write!(conn,"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {off}-{end}/{}\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n",bytes.len());
                    let _ = conn.write_all(&body);
                }
            });
            Self {
                url: format!("http://{addr}"),
                addr,
                state,
                stop,
                worker: Some(worker),
            }
        }
        fn modes(&self, m: &[Mode]) {
            self.state.lock().unwrap().modes.extend(m.iter().copied());
        }
    }
    impl Drop for Origin {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = TcpStream::connect(self.addr);
            let _ = self.worker.take().unwrap().join();
        }
    }

    #[test]
    fn loopback_range_64_mib() {
        const N: usize = 16384;
        let chunks: Vec<Vec<u8>> = (0u32..4096)
            .map(|i| {
                let mut b = vec![(i % 251) as u8; N];
                b[..4].copy_from_slice(&i.to_le_bytes());
                b
            })
            .collect();
        let pack = Pack::build(chunks.iter().map(Vec::as_slice)).unwrap();
        let r = pack.descriptor();
        assert_eq!(r.trailer_start, 64 << 20);
        let server = Origin::new(pack.bytes);
        let mut http = HttpRanges::new(|_| Ok(server.url.clone() + "/object"));
        let index = Index::open(&mut http, r, 1).unwrap();
        let st = server.state.lock().unwrap();
        assert_eq!(st.reads, [r.trailer_start..r.total]);
        drop(st);
        for i in [0, 4095, 1944] {
            let expected = &chunks[i];
            let hash = content_id(expected);
            let prev = server.state.lock().unwrap().reads.len();
            assert_eq!(&index.get(&mut http, hash, 1).unwrap(), expected);
            let st = server.state.lock().unwrap();
            assert_eq!(st.reads.len(), prev + 1);
            assert_eq!(st.reads.last().unwrap(), &index.entries[&hash]);
        }
        let st = server.state.lock().unwrap();
        assert_eq!(st.sent, (r.total - r.trailer_start) as usize + 3 * N);
        println!("HTTP loopback pack={} B payload={} B: cold trailer={} B; each warm chunk exactly one HTTP 206, {} B",r.total,r.trailer_start,r.total-r.trailer_start,N);
    }

    #[test]
    fn short_reads_retries_boundaries_and_response_integrity() {
        let pack = Pack::build([b"aa".as_slice(), b"12345", b"", b"aa"]).unwrap();
        let r = pack.descriptor();
        assert_eq!(
            r,
            Pack::build([b"12345".as_slice(), b"", b"aa"])
                .unwrap()
                .descriptor()
        );
        let server = Origin::new(pack.bytes);
        let mut http = HttpRanges::new(|_| Ok(server.url.clone() + "/object"));
        server.modes(&[Mode::Unavailable, Mode::Ok]);
        let index = Index::open(&mut http, r, 2).unwrap();
        for (id, span) in &index.entries {
            if span.is_empty() {
                let n = server.state.lock().unwrap().reads.len();
                assert!(index.get(&mut http, *id, 1).unwrap().is_empty());
                assert_eq!(n, server.state.lock().unwrap().reads.len());
            } else {
                server.modes(&[Mode::Short, Mode::Ok]);
                assert_eq!(content_id(&index.get(&mut http, *id, 2).unwrap()), *id);
            }
        }
        let id = content_id(b"12345");
        for mode in [Mode::BadRange, Mode::Ignored, Mode::Corrupt] {
            let n = server.state.lock().unwrap().reads.len();
            server.modes(&[mode]);
            assert!(index.get(&mut http, id, 3).is_err());
            assert_eq!(server.state.lock().unwrap().reads.len(), n + 1);
        }
        server.modes(&[Mode::Short, Mode::Short]);
        assert!(index.get(&mut http, id, 2).is_err());
        let n = server.state.lock().unwrap().reads.len();
        assert!(index.get(&mut http, content_id(b"absent"), 1).is_err());
        assert_eq!(server.state.lock().unwrap().reads.len(), n);
        let mut mismatch = r;
        mismatch.trailer_id[0] ^= 1;
        assert!(Index::open(&mut http, mismatch, 1).is_err());
    }
    #[test]
    fn malformed_authenticated_indexes_and_durable_install() {
        struct Memory(Vec<u8>);
        impl RangeSource for Memory {
            fn get(&mut self, _: &PackRef, span: Range<u64>) -> io::Result<Vec<u8>> {
                Ok(self.0[span.start as usize..span.end as usize].to_vec())
            }
        }
        let p = Pack::build([b"begin".as_slice(), b"middle", b"end"]).unwrap();
        let r = p.descriptor();
        let start = r.trailer_start as usize;
        for issue in 0..4 {
            let mut blob = p.bytes.clone();
            match issue {
                0 => blob[start + 32..start + 40].copy_from_slice(&u64::MAX.to_le_bytes()),
                1 => blob.swap(start + 31, start + ROW + 31),
                2 => blob[start + 40..start + 44].copy_from_slice(&u32::MAX.to_le_bytes()),
                _ => {
                    let e = blob.len() - 1;
                    blob[e] ^= 1;
                }
            }
            if issue == 1 {
                let first: Vec<_> = blob[start..start + 32].to_vec();
                blob[start + ROW..start + ROW + 32].copy_from_slice(&first);
            }
            let desc = PackRef {
                object: content_id(&blob),
                trailer_id: content_id(&blob[start..]),
                ..r
            };
            assert!(Index::open(&mut Memory(blob), desc, 1).is_err());
        }
        let dir = std::env::temp_dir().join(format!(
            "casfs-b2-publish-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let backend = casfs_core::remote::DirectoryObjectStore::open(&dir).unwrap();
        p.publish(&backend).unwrap();
        p.publish(&backend).unwrap();
        let id = ObjectId::of(p.bytes());
        assert_eq!(
            backend.fetch(BlobKey::Chunk(id), p.bytes().len()).unwrap(),
            p.bytes()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
    struct Control {
        state: Arc<Mutex<State>>,
        url: String,
    }
    impl PartControl for Control {
        fn verified_object(&mut self, r: &PackRef) -> io::Result<bool> {
            match &self.state.lock().unwrap().object {
                Some(b) if b.len() as u64 == r.total && content_id(b) == r.object => Ok(true),
                Some(_) => Err(bad("wrong published object")),
                None => Ok(false),
            }
        }
        fn resume(&mut self, _: &PackRef, _: usize) -> io::Result<String> {
            Ok("session".into())
        }
        fn verified_part(
            &mut self,
            _: &str,
            n: u32,
            id: Id,
            len: usize,
        ) -> io::Result<Option<String>> {
            let st = self.state.lock().unwrap();
            Ok(st
                .parts
                .get(&n)
                .filter(|b| b.len() == len && content_id(b) == id)
                .map(|_| format!("\"part-{n}\"")))
        }
        fn put_url(&mut self, _: &str, n: u32, _: Id, _: usize) -> io::Result<String> {
            Ok(format!("{}/part/{n}", self.url))
        }
        fn finish(&mut self, _: &str, r: &PackRef, ordered: &[(u32, String)]) -> io::Result<()> {
            let mut st = self.state.lock().unwrap();
            let mut bytes = Vec::new();
            for (i, (n, etag)) in ordered.iter().enumerate() {
                assert_eq!(*n, i as u32 + 1);
                assert_eq!(*etag, format!("\"part-{n}\""));
                bytes.extend_from_slice(&st.parts[n]);
            }
            if content_id(&bytes) != r.object {
                return Err(bad("multipart payload mismatch"));
            }
            st.object = Some(bytes);
            st.commits += 1;
            if st.lose_finish {
                st.lose_finish = false;
                return Err(io::Error::new(ErrorKind::TimedOut, "final ACK lost"));
            }
            Ok(())
        }
    }
    #[test]
    fn multipart_interruption_resume_and_lost_completion_ack() {
        let p = Pack::build([b"abcdefghij".as_slice(), b"klmnopqrst", b"b2"]).unwrap();
        let server = Origin::new(vec![]);
        let mut client = HttpParts::new(Control {
            state: Arc::clone(&server.state),
            url: server.url.clone(),
        });
        let size = 37;
        server.state.lock().unwrap().lose_put = Some(2);
        assert!(upload(&p, &mut client, size, 1).is_err());
        assert!(server.state.lock().unwrap().object.is_none());
        // A stale, same-length extent must be retransmitted; the verified first
        // part survives the failed attempt. Enumeration order belongs to the caller.
        server.state.lock().unwrap().parts.get_mut(&2).unwrap()[0] ^= 1;
        server.state.lock().unwrap().lose_finish = true;
        upload(&p, &mut client, size, 2).unwrap();
        let puts = {
            let st = server.state.lock().unwrap();
            assert_eq!(st.object.as_deref(), Some(p.bytes()));
            assert_eq!(st.commits, 1);
            assert_eq!(st.puts.iter().filter(|&&x| x == 1).count(), 1);
            assert_eq!(st.puts.iter().filter(|&&x| x == 2).count(), 2);
            st.puts.len()
        };
        upload(&p, &mut client, size, 1).unwrap();
        assert_eq!(server.state.lock().unwrap().puts.len(), puts);
    }
}
