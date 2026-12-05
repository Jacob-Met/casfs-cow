//! Canonical payload carried by one synced opaque upper-WAL frame.
use super::*;
const MAGIC: &[u8; 4] = b"JED1";
pub(super) const SYMLINK_HEADER: usize = 33;
pub(super) const WRITE_HEADER: usize = 59;
pub(super) const MAX_WRITE: usize = 65536;
pub(super) const SIZE: u8 = 1;
pub(super) const MODE: u8 = 2;
pub(super) const ATIME: u8 = 4;
pub(super) const MTIME: u8 = 8;

pub(super) fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid JED1 regular edit")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct State {
    pub mode: u16,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
}

impl State {
    pub fn from_node(n: &Node) -> Self {
        Self {
            mode: n.mode as u16, atime: n.times.access.get(),
            mtime: n.times.modified, ctime: n.times.changed,
        }
    }

    pub fn install(self, n: &mut Node) {
        n.mode = u32::from(self.mode);
        n.times.access.set(self.atime);
        n.times.modified = self.mtime;
        n.times.changed = self.ctime;
    }

    fn encode(self, out: &mut Vec<u8>) {
        out.extend(self.mode.to_be_bytes());
        out.extend(self.atime.to_be_bytes());
        out.extend(self.mtime.to_be_bytes());
        out.extend(self.ctime.to_be_bytes());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BindingOp { Link, Unlink, RemoveDir, UnlinkSymlink }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum RenameKind { Regular = 1, Symlink = 2 }

impl RenameKind {
    fn decode(value: u8) -> io::Result<Self> {
        match value { 1 => Ok(Self::Regular), 2 => Ok(Self::Symlink), _ => Err(invalid()) }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RenameKinds {
    pub source: RenameKind,
    pub victim: Option<RenameKind>,
}

impl RenameKinds {
    pub fn involves_symlink(self) -> bool {
        self.source == RenameKind::Symlink || self.victim == Some(RenameKind::Symlink)
    }
}

pub(super) enum Edit<'a> {
    Binding { op: BindingOp, ino: u64, parent: u64, now: i64, name: &'a [u8] },
    Create { ino: u64, parent: u64, mode: u16, now: i64, name: &'a [u8] },
    Symlink { ino: u64, parent: u64, name: &'a [u8], target: &'a [u8], now: i64 },
    Mkdir { ino: u64, parent: u64, mode: u16, now: i64, name: &'a [u8] },
    Write { ino: u64, prior: u64, offset: u64, state: State, data: &'a [u8] },
    Set { ino: u64, prior: u64, size: u64, flags: u8, state: State },
    Rename { plan: namespace::RenamePlan<'a>, kinds: Option<RenameKinds>, detach_ns: Option<i64>, move_ns: i64 },
}

impl Edit<'_> {
    // Encode only locally built records. A user-controlled write is bounded
    // before it becomes an Edit, including when the WAL cap is below 64 KiB.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        match *self {
            Self::Create { ino, parent, mode, now, name }
            | Self::Mkdir { ino, parent, mode, now, name } => {
                out.push(if matches!(self, Self::Mkdir { .. }) { 7 } else { 1 });
                out.extend(ino.to_be_bytes());
                out.extend(parent.to_be_bytes());
                out.extend(mode.to_be_bytes());
                out.extend(now.to_be_bytes());
                out.extend((name.len() as u16).to_be_bytes());
                out.extend(name);
            }
            Self::Symlink { ino, parent, name, target, now } => {
                out.push(9);
                out.extend(ino.to_be_bytes());
                out.extend(parent.to_be_bytes());
                out.extend(now.to_be_bytes());
                for bytes in [name, target] {
                    out.extend((bytes.len() as u16).to_be_bytes());
                    out.extend(bytes);
                }
            }
            Self::Write { ino, prior, offset, state, data } => {
                out.push(2);
                out.extend(ino.to_be_bytes());
                out.extend(prior.to_be_bytes());
                out.extend(offset.to_be_bytes());
                out.extend((data.len() as u32).to_be_bytes());
                state.encode(&mut out);
                out.extend(data);
            }
            Self::Set { ino, prior, size, flags, state } => {
                out.push(3);
                out.extend(ino.to_be_bytes());
                out.extend(prior.to_be_bytes());
                out.extend(size.to_be_bytes());
                out.push(flags);
                state.encode(&mut out);
            }
            Self::Binding { op, ino, parent, now, name } => {
                out.push(match op {
                    BindingOp::Link => 5, BindingOp::Unlink => 6, BindingOp::RemoveDir => 8,
                    BindingOp::UnlinkSymlink => 10,
                });
                out.extend(ino.to_be_bytes());
                out.extend(parent.to_be_bytes());
                out.extend(now.to_be_bytes());
                out.extend((name.len() as u16).to_be_bytes());
                out.extend(name);
            }
            Self::Rename { plan, kinds, detach_ns, move_ns } => {
                out.push(if kinds.is_some() { 11 } else { 4 });
                out.extend(plan.ino.to_be_bytes());
                out.extend(plan.from.to_be_bytes());
                out.extend(plan.to.to_be_bytes());
                out.extend(plan.victim.unwrap_or(0).to_be_bytes());
                out.push(plan.flags as u8);
                if let Some(kinds) = kinds {
                    out.push(kinds.source as u8);
                    out.push(kinds.victim.map_or(0, |kind| kind as u8));
                }
                out.extend(detach_ns.unwrap_or(0).to_be_bytes());
                out.extend(move_ns.to_be_bytes());
                for name in [plan.source, plan.dest] {
                    out.extend((name.len() as u16).to_be_bytes());
                    out.extend(name);
                }
            }
        }
        out
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let bytes = self.0.get(..len).ok_or_else(invalid)?;
        self.0 = &self.0[len..];
        Ok(bytes)
    }

    fn fixed<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| invalid())
    }

    fn u64(&mut self) -> io::Result<u64> { Ok(u64::from_be_bytes(self.fixed()?)) }
    fn i64(&mut self) -> io::Result<i64> { Ok(i64::from_be_bytes(self.fixed()?)) }
    fn u16(&mut self) -> io::Result<u16> { Ok(u16::from_be_bytes(self.fixed()?)) }
    fn byte(&mut self) -> io::Result<u8> { Ok(self.fixed::<1>()?[0]) }
    fn component(&mut self) -> io::Result<&'a [u8]> {
        let len = usize::from(self.u16()?);
        let name = self.take(len)?;
        namespace::component(name).map_err(|_| invalid())?;
        Ok(name)
    }

    fn symlink_target(&mut self) -> io::Result<&'a [u8]> {
        let len = usize::from(self.u16()?);
        let target = self.take(len)?;
        namespace::symlink_target(target).map_err(|_| invalid())?;
        Ok(target)
    }

    fn state(&mut self) -> io::Result<State> {
        let state = State {
            mode: self.u16()?, atime: self.i64()?, mtime: self.i64()?, ctime: self.i64()?,
        };
        if state.mode > 0o7777 { return Err(invalid()); }
        Ok(state)
    }
}

pub(super) fn decode(bytes: &[u8]) -> io::Result<Edit<'_>> {
    let mut r = Reader(bytes);
    if r.take(4)? != MAGIC { return Err(invalid()); }
    let tag = r.byte()?;
    let ino = r.u64()?;
    let edit = match tag {
        1 | 7 => {
            let parent = r.u64()?;
            let mode = r.u16()?;
            let now = r.i64()?;
            let name = r.component()?;
            if mode > 0o7777 { return Err(invalid()); }
            if tag == 7 {
                if ino == 0 || parent == 0 { return Err(invalid()); }
                Edit::Mkdir { ino, parent, mode, now, name }
            } else {
                Edit::Create { ino, parent, mode, now, name }
            }
        }
        2 => {
            let prior = r.u64()?;
            let offset = r.u64()?;
            let len = u32::from_be_bytes(r.fixed()?) as usize;
            let state = r.state()?;
            if !(1..=MAX_WRITE).contains(&len) { return Err(invalid()); }
            let data = r.take(len)?;
            Edit::Write { ino, prior, offset, state, data }
        }
        3 => {
            let prior = r.u64()?;
            let size = r.u64()?;
            let flags = r.byte()?;
            if flags == 0 || flags & !(SIZE | MODE | ATIME | MTIME) != 0 { return Err(invalid()); }
            Edit::Set { ino, prior, size, flags, state: r.state()? }
        }
        9 => {
            let parent = r.u64()?;
            let now = r.i64()?;
            let name = r.component()?;
            let target = r.symlink_target()?;
            if ino == 0 || parent == 0 { return Err(invalid()); }
            Edit::Symlink { ino, parent, now, name, target }
        }
        4 | 11 => {
            let from = r.u64()?;
            let to = r.u64()?;
            let target = r.u64()?;
            let flags = r.byte()?;
            let kinds = if tag == 11 {
                let source = RenameKind::decode(r.byte()?)?;
                let code = r.byte()?;
                let victim = if code == 0 { None } else { Some(RenameKind::decode(code)?) };
                let kinds = RenameKinds { source, victim };
                if !kinds.involves_symlink() || victim.is_some() != (target != 0) {
                    return Err(invalid());
                }
                Some(kinds)
            } else { None };
            let detach = r.i64()?;
            let move_ns = r.i64()?;
            let source = r.component()?;
            let dest = r.component()?;
            if ino == 0 || from == 0 || to == 0 || flags > 1 || target == ino
                || (target != 0 && flags == 1) || (target == 0 && detach != 0)
                || (from == to && source == dest)
            {
                return Err(invalid());
            }
            let victim = (target != 0).then_some(target);
            let plan = namespace::RenamePlan { ino, from, source, to, dest, victim, flags: u32::from(flags) };
            Edit::Rename { plan, kinds, detach_ns: victim.map(|_| detach), move_ns }
        }
        5 | 6 | 8 | 10 => {
            let parent = r.u64()?;
            let now = r.i64()?;
            let name = r.component()?;
            if ino == 0 || parent == 0 { return Err(invalid()); }
            let op = match tag {
                5 => BindingOp::Link,
                6 => BindingOp::Unlink,
                8 => BindingOp::RemoveDir,
                _ => BindingOp::UnlinkSymlink,
            };
            Edit::Binding { op, ino, parent, now, name }
        }
        _ => return Err(invalid()),
    };
    if !r.0.is_empty() { return Err(invalid()); }
    Ok(edit)
}
