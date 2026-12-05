use std::{
    collections::HashSet,
    ffi::OsStr,
    io::{self, BufRead, ErrorKind, Read},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
};

const MAX_TRACE: usize = 8 * 1024 * 1024;
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_OPERATIONS: usize = 1024;

pub(super) fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, msg.into())
}

#[derive(Clone, Debug)]
pub(super) enum Action {
    Mkdir(PathBuf, u32),
    Create(PathBuf, u32),
    Open(PathBuf, u32),
    Close(u32),
    Read(u32, u64, usize),
    Write(u32, u64, Vec<u8>),
    Truncate(PathBuf, u64),
    Ftruncate(u32, u64),
    Chmod(PathBuf, u32),
    Link(PathBuf, PathBuf),
    Symlink(PathBuf, PathBuf),
    Rename(PathBuf, PathBuf),
    Unlink(PathBuf),
    Rmdir(PathBuf),
    Checkpoint,
}

/// A validated instruction with an explicit expected Linux errno (zero for success).
#[derive(Clone, Debug)]
pub struct Operation {
    pub(super) errno: i32,
    pub(super) action: Action,
    pub(super) line: usize,
    pub(super) opcode: String,
}

fn bytes(s: &str) -> io::Result<Vec<u8>> {
    if s == "-" {
        return Ok(Vec::new());
    }
    if s.is_empty()
        || s.len() % 2 != 0
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("expected lowercase hex or - for empty bytes"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| invalid("bad hex")))
        .collect()
}

fn path(s: &str) -> io::Result<PathBuf> {
    let raw = bytes(s)?;
    if raw.is_empty()
        || raw.len() > 4095
        || raw.contains(&0)
        || raw
            .split(|&b| b == b'/')
            .any(|c| c.is_empty() || c == b"." || c == b"..")
    {
        return Err(invalid("expected a relative path with ordinary components"));
    }
    Ok(PathBuf::from(OsStr::from_bytes(&raw)))
}

fn decimal(s: &str) -> io::Result<u64> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("expected an unsigned decimal integer"));
    }
    s.parse().map_err(|_| invalid("invalid decimal integer"))
}

fn handle(s: &str) -> io::Result<u32> {
    u32::try_from(decimal(s)?).map_err(|_| invalid("handle exceeds u32"))
}

fn size(s: &str) -> io::Result<u64> {
    let n = decimal(s)?;
    if n > MAX_FILE {
        return Err(invalid("16 MiB file bound exceeded"));
    }
    Ok(n)
}

fn mode(s: &str) -> io::Result<u32> {
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(invalid("expected octal permission bits"));
    }
    let n = u32::from_str_radix(s, 8).map_err(|_| invalid("bad mode"))?;
    if n > 0o777 {
        return Err(invalid("only ordinary permission bits supported"));
    }
    Ok(n)
}
fn parse_line(s: &str, line: usize) -> io::Result<Operation> {
    let words: Vec<_> = s.split_ascii_whitespace().collect();
    let (expect, rest) = words
        .split_first()
        .ok_or_else(|| invalid("empty instruction"))?;
    let errno = if *expect == "ok" {
        0
    } else {
        let value = decimal(
            expect
                .strip_prefix("errno:")
                .ok_or_else(|| invalid("expected ok or errno:N"))?,
        )?;
        if !(1..=4095).contains(&value) {
            return Err(invalid("invalid Linux errno"));
        }
        value as i32
    };
    use Action::*;
    let action = match rest {
        ["mkdir", p, m] => Mkdir(path(p)?, mode(m)?),
        ["create", p, m] => Create(path(p)?, mode(m)?),
        ["open", p, h] => Open(path(p)?, handle(h)?),
        ["close", h] => Close(handle(h)?),
        ["read", h, off, len] => Read(handle(h)?, size(off)?, size(len)? as usize),
        ["write", h, off, value] => {
            let offset = size(off)?;
            let data = bytes(value)?;
            if offset + data.len() as u64 > MAX_FILE {
                return Err(invalid("write exceeds file bound"));
            }
            Write(handle(h)?, offset, data)
        }
        ["truncate", p, len] => Truncate(path(p)?, size(len)?),
        ["ftruncate", h, len] => Ftruncate(handle(h)?, size(len)?),
        ["chmod", p, m] => Chmod(path(p)?, mode(m)?),
        ["link", a, b] => Link(path(a)?, path(b)?),
        ["symlink", a, b] => Symlink(path(a)?, path(b)?),
        ["rename", a, b] => Rename(path(a)?, path(b)?),
        ["unlink", p] => Unlink(path(p)?),
        ["rmdir", p] => Rmdir(path(p)?),
        ["checkpoint"] if errno == 0 => Checkpoint,
        _ => {
            return Err(invalid(
                "unknown instruction, wrong arity, or invalid checkpoint expectation",
            ))
        }
    };
    Ok(Operation {
        action,
        errno,
        line,
        opcode: rest[0].to_owned(),
    })
}

pub(super) fn validate(ops: &[Operation]) -> io::Result<()> {
    if ops.is_empty() || ops.len() > MAX_OPERATIONS {
        return Err(invalid("expected 1..1024 operations"));
    }
    let mut live = HashSet::new();
    for op in ops {
        use Action::*;
        let good = match &op.action {
            Open(_, id) => !live.contains(id) && (op.errno != 0 || live.insert(*id)),
            Close(id) => op.errno == 0 && live.remove(id),
            Read(id, ..) | Write(id, ..) | Ftruncate(id, _) => live.contains(id),
            _ => true,
        };
        if !good {
            return Err(invalid(format!(
                "line {}: invalid handle lifetime",
                op.line
            )));
        }
    }
    Ok(())
}

/// Parse and validate the complete trace before any directory or object is created.
/// Blank lines and whole-line comments beginning with '#' are ignored.
pub fn parse_trace<R: BufRead>(input: R) -> io::Result<Vec<Operation>> {
    let mut raw = Vec::new();
    input.take(MAX_TRACE as u64 + 1).read_to_end(&mut raw)?;
    if raw.len() > MAX_TRACE {
        return Err(invalid("trace exceeds 8 MiB"));
    }
    let source = std::str::from_utf8(&raw).map_err(|_| invalid("invalid trace text"))?;
    let mut ops = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        ops.push(
            parse_line(line, index + 1).map_err(|e| invalid(format!("line {}: {e}", index + 1)))?,
        );
        if ops.len() > MAX_OPERATIONS {
            return Err(invalid("too many operations"));
        }
    }
    validate(&ops)?;
    Ok(ops)
}
