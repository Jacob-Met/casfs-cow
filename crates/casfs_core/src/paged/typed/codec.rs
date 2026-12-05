use super::*;
use crate::paged::{
    valid_name,
    wire::{self, Input},
    LEAF_ROWS,
};
const ROOT: &[u8; 8] = b"CASFSTG1";
const LEAF: &[u8; 8] = b"CASFSTL1";
const GROUP: &[u8; 8] = b"CASFSTH1";
const ATTR: &[u8; 8] = b"CASFSTA1";

fn mode(m: u16) -> io::Result<u16> {
    if m > 0o7777 {
        Err(invalid("invalid typed inode mode"))
    } else {
        Ok(m)
    }
}
fn option(w: &mut Vec<u8>, a: Option<ObjectId>) {
    w.push(u8::from(a.is_some()));
    if let Some(id) = a {
        w.extend(id.0);
    }
}
fn optional(r: &mut Input<'_>) -> io::Result<Option<ObjectId>> {
    match r.byte()? {
        0 => Ok(None),
        1 => Ok(Some(r.id()?)),
        _ => Err(invalid("invalid typed optional ID")),
    }
}
pub(super) fn root(b: &[u8]) -> io::Result<Root> {
    let mut r = Input(b);
    if r.take(8)? != ROOT {
        return Err(invalid("invalid typed paged root magic"));
    }
    let m = mode(r.u16()?)?;
    let directory = Directory(r.dir()?);
    let attrs = optional(&mut r)?;
    if attrs.is_none() && r.take(32)? != [0; 32] {
        return Err(invalid("noncanonical absent root attributes"));
    }
    r.finish()?;
    Ok(Root {
        mode: m,
        attrs,
        directory,
    })
}
pub(super) fn encode_root(v: &Root) -> io::Result<Vec<u8>> {
    mode(v.mode)?;
    v.directory.0.validate(true)?;
    let mut b = ROOT.to_vec();
    b.extend(v.mode.to_be_bytes());
    wire::put_dir(&mut b, &v.directory.0);
    option(&mut b, v.attrs);
    if v.attrs.is_none() {
        b.extend([0; 32]);
    }
    Ok(b)
}
fn regular(w: &mut Vec<u8>, f: &Regular) -> io::Result<()> {
    mode(f.mode)?;
    if f.logical_bytes > u64::MAX / 8 {
        return Err(invalid("invalid typed logical length"));
    }
    w.extend(f.mode.to_be_bytes());
    option(w, f.attrs);
    w.extend(f.recipe.0);
    w.extend(f.logical_bytes.to_be_bytes());
    Ok(())
}
fn read_regular(r: &mut Input<'_>) -> io::Result<Regular> {
    let f = Regular {
        mode: mode(r.u16()?)?,
        attrs: optional(r)?,
        recipe: r.id()?,
        logical_bytes: r.u64()?,
    };
    if f.logical_bytes > u64::MAX / 8 {
        return Err(invalid("invalid typed logical length"));
    }
    Ok(f)
}
pub(super) fn target(b: &[u8]) -> io::Result<()> {
    if !(1..=4095).contains(&b.len()) || b.contains(&0) {
        return Err(invalid("invalid typed symlink target"));
    }
    Ok(())
}
fn primary(p: &[u8]) -> io::Result<()> {
    if p.len() > 4095
        || p.split(|&x| x == b'/').any(|c| !valid_name(c))
        || p.split(|&x| x == b'/').count() > 256
    {
        return Err(invalid("invalid typed canonical hardlink primary"));
    }
    Ok(())
}
pub(super) fn encode_group(g: &Group) -> io::Result<Vec<u8>> {
    primary(&g.primary)?;
    if g.links < 2 {
        return Err(invalid("typed hardlink group needs two or more bindings"));
    }
    let mut w = GROUP.to_vec();
    w.extend((g.primary.len() as u16).to_be_bytes());
    w.extend(&g.primary);
    w.extend(g.links.to_be_bytes());
    regular(&mut w, &g.file)?;
    Ok(w)
}
pub(super) fn group(b: &[u8]) -> io::Result<Group> {
    let mut r = Input(b);
    if r.take(8)? != GROUP {
        return Err(invalid("invalid typed hardlink group magic"));
    }
    let n = r.u16()?;
    let path = r.take(n as usize)?;
    primary(path)?;
    let links = r.u64()?;
    if links < 2 {
        return Err(invalid("invalid typed hardlink count"));
    }
    let value = Group {
        links,
        primary: path.to_vec(),
        file: read_regular(&mut r)?,
    };
    r.finish()?;
    Ok(value)
}
pub(super) fn row(w: &mut Vec<u8>, e: &Entry) -> io::Result<()> {
    if !valid_name(&e.name) {
        return Err(invalid("invalid typed basename"));
    }
    wire::put_name(w, &e.name);
    match &e.kind {
        Kind::Regular(f) => {
            w.push(1);
            regular(w, f)?;
        }
        Kind::Directory {
            mode: m,
            attrs,
            children,
        } => {
            w.push(2);
            w.extend(mode(*m)?.to_be_bytes());
            option(w, *attrs);
            children.0.validate(true)?;
            wire::put_dir(w, &children.0);
        }
        Kind::Symlink { target, len } => {
            if !(1..=4095).contains(len) {
                return Err(invalid("invalid typed symlink length"));
            }
            w.push(3);
            w.extend(len.to_be_bytes());
            w.extend(target.0);
        }
        Kind::Linked { group } => {
            w.push(4);
            w.extend(group.0);
        }
    }
    Ok(())
}
pub(super) fn leaf(rows: &[Entry]) -> io::Result<Vec<u8>> {
    let mut w = LEAF.to_vec();
    w.extend((rows.len() as u16).to_be_bytes());
    for e in rows {
        row(&mut w, e)?;
    }
    Ok(w)
}
pub(super) fn page(
    b: &[u8],
    d: &DirRef,
    bounds: Option<&(Vec<u8>, Vec<u8>)>,
) -> io::Result<Page<Entry>> {
    if d.level > 0 {
        return match wire::decode_page(b, d, bounds)? {
            Page::Index(v) => Ok(Page::Index(v)),
            _ => Err(invalid("expected typed router")),
        };
    }
    let mut r = Input(b);
    if r.take(8)? != LEAF {
        return Err(invalid("invalid typed leaf magic"));
    }
    let count = r.u16()? as usize;
    if count > LEAF_ROWS || count as u64 != d.direct_entries {
        return Err(invalid("typed leaf occupancy mismatch"));
    }
    let mut v: Vec<Entry> = Vec::with_capacity(count);
    let mut subdirs = 0;
    for _ in 0..count {
        let name = r.name()?;
        if v.last().is_some_and(|x| x.name >= name) {
            return Err(invalid("unordered typed leaf names"));
        }
        let kind = match r.byte()? {
            1 => Kind::Regular(read_regular(&mut r)?),
            2 => {
                subdirs += 1;
                Kind::Directory {
                    mode: mode(r.u16()?)?,
                    attrs: optional(&mut r)?,
                    children: Directory(r.dir()?),
                }
            }
            3 => {
                let len = r.u16()?;
                if !(1..=4095).contains(&len) {
                    return Err(invalid("invalid typed symlink length"));
                }
                Kind::Symlink {
                    target: r.id()?,
                    len,
                }
            }
            4 => Kind::Linked { group: r.id()? },
            _ => return Err(invalid("unknown typed leaf entry tag")),
        };
        v.push(Entry { name, kind });
    }
    r.finish()?;
    if d.direct_subdirs != subdirs
        || bounds.is_some_and(|(a, b)| {
            v.first().map(|e| &e.name) != Some(a) || v.last().map(|e| &e.name) != Some(b)
        })
    {
        return Err(invalid("typed leaf subdirectory count or range mismatch"));
    }
    Ok(Page::Leaf(v))
}
pub(super) fn encode_attrs(a: &UserXattrs, room: u64) -> io::Result<Vec<u8>> {
    if room < 10 {
        return Err(invalid("typed construction byte limit exceeded"));
    }
    if a.is_empty() || a.len() > 65536 / 7 {
        return Err(invalid("invalid typed xattr count"));
    }
    let mut w = ATTR.to_vec();
    w.extend((a.len() as u16).to_be_bytes());
    let mut names = 0;
    for (n, v) in a {
        names += n.len() + 1;
        if !crate::manifest::valid_user_xattr_name(n)
            || names > 65536
            || v.len() > 65536
            || (w.len() + 5 + n.len() + v.len()) as u64 > ATTR_CAP.min(room)
        {
            return Err(invalid("invalid typed user xattrs"));
        }
        w.push(n.len() as u8);
        w.extend(n);
        w.extend((v.len() as u32).to_be_bytes());
        w.extend(v);
    }
    Ok(w)
}
pub(super) fn attrs(b: &[u8]) -> io::Result<UserXattrs> {
    let mut r = Input(b);
    if r.take(8)? != ATTR {
        return Err(invalid("invalid typed xattr magic"));
    }
    let count = r.u16()? as usize;
    if count == 0 || count > 65536 / 7 {
        return Err(invalid("invalid typed xattr count"));
    }
    let mut a = UserXattrs::new();
    let mut names = 0;
    for _ in 0..count {
        let n = r.byte()? as usize;
        let key = r.take(n)?;
        names += n + 1;
        if !crate::manifest::valid_user_xattr_name(key)
            || names > 65536
            || a.last_key_value().is_some_and(|(p, _)| p.as_slice() >= key)
        {
            return Err(invalid("invalid typed user xattr name order"));
        }
        let size = u32::from_be_bytes(r.array()?) as usize;
        if size > 65536 {
            return Err(invalid("invalid typed user xattr value length"));
        }
        a.insert(key.to_vec(), r.take(size)?.to_vec());
    }
    r.finish()?;
    Ok(a)
}
