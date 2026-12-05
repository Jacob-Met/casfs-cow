//! Compare effective attributes and hardlink equivalence without opening payloads.
use casfs_core::{
    manifest::{EntryKind, Manifest, UserXattrs},
    ObjectId,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::Write,
    sync::Arc,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileKind {
    Directory,
    Regular(ObjectId),
    Symlink(Arc<[u8]>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub mode: u16,
    pub kind: FileKind,
    /// Index into Diff::link_classes, only for a class with at least two paths.
    pub link_class: Option<usize>,
    pub xattrs: Arc<UserXattrs>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Difference {
    Added,
    Removed,
    Type,
    Mode,
    Content,
    Target,
    Links,
    Xattrs,
}

impl Difference {
    fn label(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Type => "type",
            Self::Mode => "mode",
            Self::Content => "content",
            Self::Target => "target",
            Self::Links => "links",
            Self::Xattrs => "xattrs",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub path: Vec<u8>,
    pub kinds: Vec<Difference>,
    pub before: Option<Node>,
    pub after: Option<Node>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub changes: Vec<Change>,
    pub link_classes: Vec<Vec<Vec<u8>>>,
}

#[derive(Default)]
struct Classes<'a> {
    index: HashMap<Vec<&'a [u8]>, usize>,
    members: Vec<Vec<&'a [u8]>>,
}

impl<'a> Classes<'a> {
    fn intern(&mut self, members: Vec<&'a [u8]>) -> usize {
        if let Some(&id) = self.index.get(&members) {
            return id;
        }
        let id = self.members.len();
        self.members.push(members.clone());
        self.index.insert(members, id);
        id
    }
}

fn index<'a>(manifest: &'a Manifest, classes: &mut Classes<'a>) -> BTreeMap<&'a [u8], Node> {
    let empty = Arc::new(UserXattrs::new());
    let attrs = |path: &[u8]| manifest.xattrs(path).map(|a| Arc::new(a.clone()))
        .unwrap_or_else(|| Arc::clone(&empty));
    let entries = manifest.entries();
    let mut groups = BTreeMap::<usize, Vec<&[u8]>>::new();
    for (i, e) in entries.iter().enumerate() {
        let primary = match e.kind {
            EntryKind::Directory { .. } => continue,
            EntryKind::Alias { primary } => primary,
            _ => i,
        };
        groups.entry(primary).or_default().push(&e.path);
    }
    let classes: HashMap<_, _> = groups
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(i, v)| (i, classes.intern(v)))
        .collect();
    let mut nodes = BTreeMap::new();
    nodes.insert(
        &[][..],
        Node {
            mode: manifest.root_mode(),
            kind: FileKind::Directory,
            link_class: None,
            xattrs: attrs(&[]),
        },
    );
    for (i, e) in entries.iter().enumerate() {
        if let EntryKind::Alias { primary } = e.kind {
            let node = nodes
                .get(entries[primary].path.as_slice())
                .expect("primary precedes alias")
                .clone();
            nodes.insert(e.path.as_slice(), node);
            continue;
        }
        let (mode, kind) = match &e.kind {
            EntryKind::Directory { mode } => (*mode, FileKind::Directory),
            EntryKind::Regular { mode, id } => (*mode, FileKind::Regular(*id)),
            EntryKind::Symlink { mode, target } => {
                (*mode, FileKind::Symlink(Arc::from(target.as_slice())))
            }
            EntryKind::Alias { .. } => unreachable!("validated manifests have direct aliases"),
        };
        nodes.insert(
            &e.path,
            Node {
                mode,
                kind,
                link_class: classes.get(&i).copied(),
                xattrs: attrs(&e.path),
            },
        );
    }
    nodes
}

fn compared(a: &Node, b: &Node) -> Vec<Difference> {
    let mut result = Vec::new();
    if std::mem::discriminant(&a.kind) != std::mem::discriminant(&b.kind) {
        result.push(Difference::Type);
    }
    if a.mode != b.mode {
        result.push(Difference::Mode);
    }
    match (&a.kind, &b.kind) {
        (FileKind::Regular(x), FileKind::Regular(y)) if x != y => result.push(Difference::Content),
        (FileKind::Symlink(x), FileKind::Symlink(y)) if x != y => result.push(Difference::Target),
        _ => {}
    }
    if a.link_class != b.link_class {
        result.push(Difference::Links);
    }
    if a.xattrs != b.xattrs { result.push(Difference::Xattrs); }
    result
}

pub fn diff(left: &Manifest, right: &Manifest) -> Diff {
    let mut classes = Classes::default();
    let before = index(left, &mut classes);
    let after = index(right, &mut classes);
    let paths: BTreeSet<_> = before.keys().chain(after.keys()).copied().collect();
    let mut report = Diff::default();
    let mut used = HashMap::new();
    for path in paths {
        let (a, b) = (before.get(path), after.get(path));
        let kinds = match (a, b) {
            (None, Some(_)) => vec![Difference::Added],
            (Some(_), None) => vec![Difference::Removed],
            (Some(a), Some(b)) => compared(a, b),
            _ => unreachable!(),
        };
        if kinds.is_empty() {
            continue;
        }
        let mut side = |node: Option<&Node>| {
            let mut n = node?.clone();
            if let Some(id) = n.link_class {
                n.link_class = Some(*used.entry(id).or_insert_with(|| {
                    let local = report.link_classes.len();
                    report
                        .link_classes
                        .push(classes.members[id].iter().map(|v| v.to_vec()).collect());
                    local
                }));
            }
            Some(n)
        };
        let change = Change {
            path: path.to_vec(),
            kinds,
            before: side(a),
            after: side(b),
        };
        report.changes.push(change);
    }
    report
}

pub(crate) fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(data.len() * 2);
    for b in data {
        text.push(DIGITS[(b >> 4) as usize] as char);
        text.push(DIGITS[(b & 15) as usize] as char);
    }
    text
}

fn node_json(out: &mut String, node: &Option<Node>) {
    let Some(node) = node else {
        out.push_str("null");
        return;
    };
    let name = match &node.kind {
        FileKind::Directory => "directory",
        FileKind::Regular(_) => "regular",
        FileKind::Symlink(_) => "symlink",
    };
    write!(
        out,
        r#"{{"type":"{}","mode":{},"link_class":"#,
        name, node.mode
    )
    .unwrap();
    match node.link_class {
        Some(i) => write!(out, "{i}").unwrap(),
        None => out.push_str("null"),
    }
    match &node.kind {
        FileKind::Regular(id) => write!(out, r#","object":"{id}""#).unwrap(),
        FileKind::Symlink(target) => write!(out, r#","target_hex":"{}""#, hex(target)).unwrap(),
        _ => {}
    }
    out.push_str(",\"xattrs\":[");
    for (i, (name, value)) in node.xattrs.iter().enumerate() {
        if i > 0 { out.push(','); }
        write!(out, "{{\"name_hex\":\"{}\",\"bytes\":{},\"sha256\":\"{}\"}}",
            hex(name), value.len(), ObjectId::of(value)).unwrap();
    }
    out.push(']');
    out.push('}');
}

impl Diff {
    pub fn json(&self, left: ObjectId, right: ObjectId) -> String {
        let mut out =
            format!(r#"{{"schema":"casfs.diff.v1","left":"{left}","right":"{right}","changes":["#);
        for (i, ch) in self.changes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write!(out, r#"{{"path_hex":"{}","kinds":["#, hex(&ch.path)).unwrap();
            for (j, tag) in ch.kinds.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                write!(out, r#""{}""#, tag.label()).unwrap();
            }
            out.push_str(r#"],"before":"#);
            node_json(&mut out, &ch.before);
            out.push_str(r#","after":"#);
            node_json(&mut out, &ch.after);
            out.push('}');
        }
        out.push_str(r#"],"link_classes":["#);
        for (i, class) in self.link_classes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('[');
            for (j, path) in class.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                write!(out, r#""{}""#, hex(path)).unwrap();
            }
            out.push(']');
        }
        out.push_str("]}");
        out
    }
}
