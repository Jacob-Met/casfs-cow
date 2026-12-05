use super::{name,need,Result};
use std::{collections::BTreeSet, ffi::{CString,c_void}, fs::{self,File},
    io::{self,BufWriter,Read,Write}, os::unix::{ffi::OsStrExt,io::{AsRawFd,FromRawFd}},
    path::Path,process::{Command,Stdio}};
unsafe extern "C" {
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, path: *const i8, mask: u32) -> i32;
}
pub(super) struct AccessWatch(File);
impl AccessWatch {
    pub(super) fn new(objects: &Path) -> Result<Self> {
        let path = CString::new(objects.as_os_str().as_bytes()).map_err(io::Error::other)?;
        // Linux O_NONBLOCK | O_CLOEXEC. Sole ownership transfers to File on success.
        let fd = unsafe { inotify_init1(0o4000 | 0o2000000) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        if unsafe { inotify_add_watch(file.as_raw_fd(), path.as_ptr(), 1) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }
    pub(super) fn observed(mut self) -> Result<BTreeSet<String>> {
        let mut ids = BTreeSet::new();
        let mut buffer = [0u8; 32768];
        loop {
            let n = match self.0.read(&mut buffer) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            need(n > 0, "unexpected inotify EOF")?;
            let mut at = 0;
            while at < n {
                need(at + 16 <= n, "incomplete inotify header")?;
                let mask = u32::from_ne_bytes(buffer[at + 4..at + 8].try_into().unwrap());
                let len = u32::from_ne_bytes(buffer[at + 12..at + 16].try_into().unwrap()) as usize;
                need(
                    mask == 1 && len > 0 && at + 16 + len <= n,
                    "unexpected inotify event, queue overflow or partial name",
                )?;
                let bytes = &buffer[at + 16..at + 16 + len];
                let end = bytes
                    .iter()
                    .position(|b| *b == 0)
                    .ok_or_else(|| io::Error::other("unterminated inotify name"))?;
                let id = std::str::from_utf8(&bytes[..end]).map_err(io::Error::other)?;
                need(
                    id.len() == 64
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                    "unexpected object filename read",
                )?;
                ids.insert(id.to_owned());
                at += 16 + len;
            }
        }
        Ok(ids)
    }
}

unsafe extern "C" {
    fn getdents64(fd:i32, buf:*mut c_void, len:usize)->isize;
}

#[derive(Debug,Clone,Eq,PartialEq)]
pub(super) struct Mount {
    pub id:u64, pub source:String, pub filesystem:String, pub options:String, pub raw:String,
}

fn mountinfo_name(path:&Path) -> Vec<u8> {
    let mut out=Vec::new();
    for &b in path.as_os_str().as_bytes() {
        match b {
            b' '|b'\t'|b'\n'|b'\\' => out.extend_from_slice(format!("\\{b:03o}").as_bytes()),
            _=>out.push(b),
        }
    }
    out
}

pub(super) fn mount_at(path:&Path)->Result<Option<Mount>> {
    let expected=mountinfo_name(path);
    let mut found=None;
    let table=fs::read("/proc/self/mountinfo")?;
    for line in table.split(|&b|b==b'\n') {
        let row:Vec<_>=line.split(|&b|b==b' ').collect();
        if row.get(4).copied()!=Some(expected.as_slice()){continue}
        need(found.is_none(),"ambiguous overmounted benchmark path")?;
        let sep=row.iter().position(|&f|f==b"-").ok_or_else(||io::Error::other("invalid mountinfo separator"))?;
        need(row.len()>=sep+4 && sep>=6,"invalid mountinfo row")?;
        let text=|bytes:&[u8]|String::from_utf8_lossy(bytes).into_owned();
        found=Some(Mount{id:text(row[0]).parse().map_err(io::Error::other)?,source:text(row[sep+2]),
            filesystem:text(row[sep+1]),options:text(row[5]),raw:text(line)});
    }
    Ok(found)
}

pub(super) struct Scan {pub digest:String,pub rows:usize,pub syscalls:u64,pub first_ino:u64,
    pub last_ino:u64,pub last_cookie:i64,pub native_bytes:u64}

pub(super) fn scan(path:&Path,total:usize,sentinels:&[(usize,u64)])->Result<Scan> {
    let file=File::open(path)?;
    let mut sha=Command::new("sha256sum").stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let result=(|| {
        let mut output=BufWriter::new(sha.stdin.take().unwrap());
        let mut buf=vec![0u8;64*1024];
        let mut rows=0usize;
        let mut leading=0;
        let mut first_ino=None;
        let mut last_ino=0;
        let mut last_cookie=0;
        let mut calls=0;
        let mut native_bytes=0;
        loop {
            let size=unsafe{getdents64(file.as_raw_fd(),buf.as_mut_ptr().cast(),buf.len())};
            if size<0 {
                let e=io::Error::last_os_error();
                if e.kind()==io::ErrorKind::Interrupted {continue}
                return Err(e);
            }
            calls+=1;
            if size==0{break}
            let size=size as usize;
            native_bytes+=size as u64;
            let mut at=0;
            while at<size {
                let record=&buf[at..size];
                need(record.len()>=20,"short linux_dirent64")?;
                let ino=u64::from_ne_bytes(record[0..8].try_into().unwrap());
                let cookie=i64::from_ne_bytes(record[8..16].try_into().unwrap());
                let reclen=u16::from_ne_bytes(record[16..18].try_into().unwrap()) as usize;
                need(reclen>=20 && reclen<=record.len(),"invalid linux_dirent64 length")?;
                let namebuf=&record[19..reclen];
                let end=namebuf.iter().position(|&b|b==0).ok_or_else(||io::Error::other("missing dirent terminator"))?;
                let raw=&namebuf[..end];
                if leading<2 {
                    let dot:&[u8]=if leading==0 {b"."}else{b".."};
                    need(raw==dot && ino==1 && cookie==leading+1,"incorrect root dot entry or cookie")?;
                    leading+=1;
                } else {
                    need(rows<total && raw==name(rows),"unexpected raw name, order or row count")?;
                    let first=*first_ino.get_or_insert(ino);
                    need(first>1 && first.checked_add(rows as u64)==Some(ino),"incorrect per-binding inode")?;
                    need(cookie==rows as i64+3,"incorrect directory cookie")?;
                    for &(ordinal,observed) in sentinels {
                        if rows==ordinal {need(observed==ino,"dirent and stat disagree on inode")?;}
                    }
                    output.write_all(&(raw.len() as u16).to_be_bytes())?;
                    output.write_all(raw)?;
                    output.write_all(&ino.to_be_bytes())?;
                    output.write_all(&(cookie as u64).to_be_bytes())?;
                    rows+=1;
                    last_ino=ino;
                    last_cookie=cookie;
                }
                at+=reclen;
            }
        }
        output.flush()?;
        need(leading==2 && rows==total,"short mounted directory listing")?;
        Ok(Scan{digest:String::new(),rows,syscalls:calls,first_ino:first_ino.unwrap(),last_ino,last_cookie,native_bytes})
    })();
    if result.is_err(){let _=sha.kill();}
    let out=sha.wait_with_output()?;
    let mut scan=result?;
    need(out.status.success(),"sha256sum child failed")?;
    let text=std::str::from_utf8(&out.stdout).map_err(io::Error::other)?;
    let hash=text.split_ascii_whitespace().next().unwrap_or("");
    need(hash.len()==64 && hash.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),"invalid sha256sum output")?;
    scan.digest=hash.to_owned(); Ok(scan)
}
