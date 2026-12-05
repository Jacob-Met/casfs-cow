use super::*;
use crate::{chunked_generation as flat, paged::PagedTree};
use std::{fs, path::PathBuf, sync::atomic::Ordering};
struct Fixture(PathBuf, Store);
impl Fixture {
    fn new() -> io::Result<Self> {
        let p = std::env::temp_dir().join(format!(
            "casfs-typed-paged-{}-{}",
            std::process::id(),
            crate::TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p)?;
        let store = Store::open(&p)?;
        Ok(Self(p, store))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn regular(recipe: ObjectId, bytes: u64) -> Kind {
    Kind::Regular(Regular {
        mode: 0o644,
        attrs: None,
        recipe,
        logical_bytes: bytes,
    })
}
fn entry(name: &[u8], kind: Kind) -> io::Result<Entry> {
    Ok(Entry {
        name: name.to_vec(),
        kind,
    })
}

#[test]
fn flat_conversion_preserves_raw_attributes_alias_identity_and_lazy_recipe_use() -> io::Result<()> {
    let fx = Fixture::new()?;
    let store = &fx.1;
    let input = vec![71; 400_001];
    let (recipe, description) = store.put_chunked(&input[..], Default::default())?;
    let attrs: UserXattrs = [(b"user.\xff".to_vec(), vec![0, 255, 1])].into();
    let tree = flat::ChunkedGeneration::from_entries(
        0o751,
        &[
            flat::Entry {
                path: b"a",
                kind: flat::Kind::Regular {
                    mode: 0o640,
                    recipe,
                },
            },
            flat::Entry {
                path: b"d",
                kind: flat::Kind::Directory { mode: 0o750 },
            },
            flat::Entry {
                path: b"d/\xff",
                kind: flat::Kind::Alias { primary: 0 },
            },
            flat::Entry {
                path: b"equal",
                kind: flat::Kind::Regular {
                    mode: 0o640,
                    recipe,
                },
            },
            flat::Entry {
                path: b"sym",
                kind: flat::Kind::Symlink {
                    mode: 0o777,
                    target: b"d/\xff",
                },
            },
        ],
        [
            (Vec::new(), attrs.clone()),
            (b"a".to_vec(), attrs.clone()),
            (b"d".to_vec(), attrs.clone()),
        ]
        .into(),
    )?;
    let root = from_chunked(store, &tree, Default::default(), Default::default())?;
    let fixed = PageReadLimits {
        max_objects: 1,
        max_bytes: 92,
    };
    let pg = TypedPagedTree::open_local(store, root, fixed)?;
    assert_eq!(
        pg.open_receipt(),
        PageReceipt {
            objects: 1,
            encoded_bytes: 92
        }
    );
    assert!(TypedPagedTree::open_local(
        store,
        root,
        PageReadLimits {
            max_objects: 1,
            max_bytes: 91
        }
    )
    .is_err());
    assert!(PagedTree::open_local(store, root, Default::default()).is_err());
    assert!(flat::ChunkedGeneration::load(store, root).is_err());
    let pg = TypedPagedTree::open_local(store, root, Default::default())?;
    assert_eq!(
        pg.attributes(pg.root().attrs.unwrap(), Default::default())?
            .value,
        attrs
    );
    let lookup = |dir: &Directory, name: &[u8]| pg.lookup(dir, name).map(|v| v.value.unwrap());
    let top = &pg.root().directory;
    let a = lookup(top, b"a")?;
    let eq = lookup(top, b"equal")?;
    let Kind::Directory {
        children,
        attrs: dir_attrs,
        ..
    } = lookup(top, b"d")?.kind
    else {
        panic!()
    };
    assert_eq!(
        pg.attributes(dir_attrs.unwrap(), Default::default())?.value,
        attrs
    );
    assert_eq!(a.kind, lookup(&children, b"\xff")?.kind);
    let Kind::Linked { group } = a.kind else {
        panic!()
    };
    let g = pg.group(group)?.value;
    assert_eq!(g.links, 2);
    assert_eq!(pg.lookup_ranked(top, b"equal")?.value.unwrap().0, 2);
    assert_eq!(
        (g.primary.as_slice(), g.file.mode, g.file.recipe),
        (&b"a"[..], 0o640, recipe)
    );
    assert_eq!(
        pg.attributes(g.file.attrs.unwrap(), Default::default())?
            .value,
        attrs
    );
    assert!(matches!(eq.kind, Kind::Regular(_)));
    assert_eq!(
        pg.open_recipe(&eq, Default::default())?
            .verify_content(store)?,
        description.content
    );
    assert_eq!(pg.read_symlink(&lookup(top, b"sym")?)?.value, b"d/\xff");
    assert_eq!(
        pg.read_dir_at(top, 1, NonZeroUsize::new(2).unwrap())?
            .value
            .entries
            .len(),
        2
    );
    let mark = retained_roots(store, &[root, root], Default::default(), Default::default())?;
    assert_eq!(mark.logical_entries, 5);
    assert_eq!(mark.entries, 5);
    let exact = Limits {
        max_entries: 5,
        max_objects: mark.objects.len(),
        max_metadata_bytes: mark.metadata_bytes,
        max_steps: mark.steps,
    };
    assert!(retained_roots(store, &[root], exact, Default::default()).is_ok());
    assert!(retained_roots(
        store,
        &[root],
        Limits {
            max_metadata_bytes: mark.metadata_bytes - 1,
            ..exact
        },
        Default::default()
    )
    .is_err());
    let chunk = description.chunks[0].id;
    assert!(mark.objects.contains(&chunk));
    fs::remove_file(store.path(chunk))?;
    assert_eq!(
        retained_roots(store, &[root], exact, Default::default())?.objects,
        mark.objects
    );
    assert!(pg
        .open_recipe(&a, Default::default())?
        .verify_content(store)
        .is_err());
    Ok(())
}

#[test]
fn builder_checks_declared_lengths_primary_paths_and_expanded_namespace_before_root_install(
) -> io::Result<()> {
    let fx = Fixture::new()?;
    let store = &fx.1;
    let (recipe, _) = store.put_chunked(&b"abc"[..], Default::default())?;
    for wrong_primary in [true, false] {
        let mut b = Builder::new(store, Default::default())?;
        let kind = if wrong_primary {
            let group = b.group(&Group {
                links: 2,
                primary: b"elsewhere".to_vec(),
                file: Regular {
                    mode: 0o600,
                    recipe,
                    attrs: None,
                    logical_bytes: 3,
                },
            })?;
            Kind::Linked { group }
        } else {
            regular(recipe, 4)
        };
        let directory = b.directory([entry(b"alias", kind.clone()), entry(b"file", kind)])?;
        let root = Root {
            mode: 0o755,
            attrs: None,
            directory,
        };
        let id = ObjectId::try_of(&codec::encode_root(&root)?)?;
        assert!(b.finish(root, Default::default()).is_err());
        assert!(store.local_object_len_unverified(id).is_err());
    }
    let mut b = Builder::new(
        store,
        Limits {
            max_entries: 3,
            ..Default::default()
        },
    )?;
    let sub = b.directory([entry(b"x", regular(recipe, 3))])?;
    let children = Kind::Directory {
        mode: 0o755,
        attrs: None,
        children: sub,
    };
    let top = b.directory([entry(b"a", children.clone()), entry(b"b", children)])?;
    assert!(b
        .finish(
            Root {
                mode: 0o755,
                attrs: None,
                directory: top
            },
            Default::default()
        )
        .is_err());
    let mut b = Builder::new(store, Default::default())?;
    assert!(b
        .directory([
            entry(b"b", regular(recipe, 3)),
            entry(b"a", regular(recipe, 3))
        ])
        .is_err());
    assert!(b.directory([entry(b"../bad", regular(recipe, 3))]).is_err());
    Ok(())
}

#[test]
fn hardlink_counts_include_each_path_through_a_shared_directory() -> io::Result<()> {
    let fx = Fixture::new()?;
    let store = &fx.1;
    let (recipe, _) = store.put_chunked(&b"bytes"[..], Default::default())?;
    let file = Regular {
        mode: 0o640,
        attrs: None,
        recipe,
        logical_bytes: 5,
    };
    for declared in [2, 3] {
        let mut b = Builder::new(store, Default::default())?;
        let id = b.group(&Group {
            links: declared,
            primary: b"a/x".to_vec(),
            file: file.clone(),
        })?;
        let sub = b.directory([entry(b"x", Kind::Linked { group: id })])?;
        let child = Kind::Directory {
            mode: 0o700,
            attrs: None,
            children: sub,
        };
        let dir = b.directory([
            entry(b"a", child.clone()),
            entry(b"b", child),
            entry(b"c", Kind::Linked { group: id }),
        ])?;
        let root = b.finish(
            Root {
                mode: 0o700,
                attrs: None,
                directory: dir,
            },
            Default::default(),
        );
        if declared == 2 {
            assert!(root.is_err());
        } else {
            let t = TypedPagedTree::open_local(store, root?, Default::default())?;
            assert_eq!(t.group(id)?.value.links, 3);
        }
    }
    Ok(())
}

#[test]
fn checkout_streams_independent_inodes_links_raw_paths_and_exact_budgets() -> io::Result<()> {
    use std::{
        ffi::OsStr,
        os::unix::{ffi::OsStrExt, fs::MetadataExt},
    };

    let fx = Fixture::new()?;
    let store = &fx.1;
    let output = Fixture::new()?;
    let parent = output.0.join("checkout-parent");
    fs::create_dir(&parent)?;
    let dest = parent.join("result");
    let bytes = vec![91u8; 400_019];
    let (recipe, contents) = store.put_chunked(&bytes[..], Default::default())?;
    let mut builder = Builder::new(store, Default::default())?;
    let attrs: UserXattrs = [(b"user.\xff".to_vec(), vec![0, 129, 255])].into();
    let attr = Some(builder.attributes(&attrs)?);
    let file = Regular {
        mode: 0o440,
        attrs: attr,
        recipe,
        logical_bytes: bytes.len() as u64,
    };
    // DFS visits a/alias first. Raw path order puts the canonical primary a- first.
    let group = builder.group(&Group {
        links: 2,
        primary: b"a-".to_vec(),
        file: file.clone(),
    })?;
    let child = builder.directory([entry(b"\xff", Kind::Linked { group })])?;
    let link = builder.symlink(b"a/\xff")?;
    let top = builder.directory([
        entry(
            b"a",
            Kind::Directory {
                mode: 0o550,
                attrs: attr,
                children: child,
            },
        ),
        entry(b"a-", Kind::Linked { group }),
        entry(b"equal", Kind::Regular(file)),
        entry(b"sym", link),
    ])?;
    let root = builder.finish(
        Root {
            mode: 0o750,
            attrs: attr,
            directory: top,
        },
        Default::default(),
    )?;
    let run = |limits| restore_new(store, root, &dest, limits, Default::default());
    let used = run(Default::default())?;
    assert_eq!(
        (
            used.entries,
            used.logical_bytes,
            used.written_bytes,
            used.path_bytes,
            used.groups
        ),
        (5, 3 * bytes.len() as u64, 2 * bytes.len() as u64, 14, 1)
    );
    assert_eq!(used.xattr_bytes, 4 * (10 + 5 + 6 + 3));
    let primary = dest.join("a-");
    let alias = dest.join(OsStr::from_bytes(b"a/\xff"));
    assert_eq!(fs::read(&primary)?, bytes);
    assert_eq!(fs::metadata(&alias)?.ino(), fs::metadata(&primary)?.ino());
    assert_eq!(fs::metadata(&alias)?.nlink(), 2);
    assert_ne!(
        fs::metadata(dest.join("equal"))?.ino(),
        fs::metadata(&primary)?.ino()
    );
    assert_eq!(
        fs::read_link(dest.join("sym"))?.as_os_str().as_bytes(),
        b"a/\xff"
    );
    assert_eq!(fs::metadata(&primary)?.mode() & 0o7777, 0o440);
    assert_eq!(fs::metadata(dest.join("a"))?.mode() & 0o7777, 0o550);
    assert_eq!(fs::metadata(&dest)?.mode() & 0o7777, 0o750);
    let independent = Fixture::new()?;
    let captured = crate::manifest::Manifest::capture(&independent.1, &dest)?;
    for p in [&b""[..], b"a", b"a-", b"equal"] {
        assert_eq!(captured.xattrs(p), Some(&attrs));
    }
    assert_eq!(
        run(Default::default()).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(!store.path(contents.content).exists());
    fs::set_permissions(
        dest.join("a"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    fs::remove_dir_all(&dest)?;
    let exact = RestoreLimits {
        max_entries: used.entries,
        max_logical_bytes: used.logical_bytes,
        max_path_bytes: used.path_bytes,
        max_groups: used.groups,
        max_xattr_bytes: used.xattr_bytes,
    };
    for limit in [
        RestoreLimits {
            max_entries: 4,
            ..exact
        },
        RestoreLimits {
            max_logical_bytes: used.logical_bytes - 1,
            ..exact
        },
        RestoreLimits {
            max_path_bytes: used.path_bytes - 1,
            ..exact
        },
        RestoreLimits {
            max_groups: 0,
            ..exact
        },
        RestoreLimits {
            max_xattr_bytes: used.xattr_bytes - 1,
            ..exact
        },
    ] {
        assert!(run(limit).is_err());
        assert_eq!(fs::read_dir(&parent)?.count(), 0);
    }
    assert_eq!(run(exact)?, used);
    fs::set_permissions(
        dest.join("a"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    fs::remove_dir_all(&dest)?;
    fs::remove_file(store.path(contents.chunks[0].id))?;
    assert!(run(exact).is_err());
    assert_eq!(fs::read_dir(&parent)?.count(), 0);
    Ok(())
}

#[test]
fn checkout_drops_partial_trees_on_invalid_group_count_primary_or_whole_claim() -> io::Result<()> {
    let fx = Fixture::new()?;
    let store = &fx.1;
    let dest_store = Fixture::new()?;
    let parent = dest_store.0.join("out");
    fs::create_dir(&parent)?;
    let (valid, mut recipe) = store.put_chunked(&b"abc"[..], Default::default())?;
    recipe.content = ObjectId::try_of(b"xyz")?;
    let false_content = store.put(&recipe.encode()?)?;
    for (id, links, primary) in [
        (false_content, 2, b"a".as_slice()),
        (valid, 3, b"a"),
        (valid, 2, b"unknown"),
    ] {
        let mut b = Builder::new(store, Default::default())?;
        let group = b.group(&Group {
            links,
            primary: primary.to_vec(),
            file: Regular {
                mode: 0o600,
                attrs: None,
                recipe: id,
                logical_bytes: 3,
            },
        })?;
        let directory = b.directory([
            entry(b"a", Kind::Linked { group }),
            entry(b"b", Kind::Linked { group }),
        ])?;
        // Encode an externally supplied root, intentionally bypassing the builder's seal.
        let root = store.put(&codec::encode_root(&Root {
            mode: 0o700,
            attrs: None,
            directory,
        })?)?;
        let err = restore_new(
            store,
            root,
            parent.join("result"),
            Default::default(),
            Default::default(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_dir(&parent)?.count(), 0);
    }
    Ok(())
}

#[test]
fn verify_data_deduplicates_recipes_across_roots_and_rejects_missing_data() -> io::Result<()> {
    let fx = Fixture::new()?;
    let store = &fx.1;
    let bytes = vec![0xa5; 400_001];
    let (a, recipe) = store.put_chunked(&bytes[..], Default::default())?;
    let (b, _) = store.put_chunked(&b"tail"[..], Default::default())?;
    let mut roots = Vec::new();
    for mode in [0o750, 0o700] {
        let mut builder = Builder::new(store, Default::default())?;
        let dir = builder.directory([
            entry(b"a", regular(a, bytes.len() as u64)),
            entry(b"again", regular(a, bytes.len() as u64)),
            entry(b"b", regular(b, 4)),
        ])?;
        roots.push(builder.finish(
            Root {
                mode,
                attrs: None,
                directory: dir,
            },
            Default::default(),
        )?);
    }
    roots.push(roots[0]);
    let graph = retained_roots(store, &roots, Default::default(), Default::default())?;
    let exact = Limits {
        max_entries: graph.logical_entries,
        max_objects: graph.objects.len(),
        max_steps: graph.steps,
        max_metadata_bytes: graph.metadata_bytes,
    };
    let result = verify_data(store, &roots, exact, Default::default())?;
    assert_eq!(
        (result.verified_recipes, result.verified_logical_bytes),
        (2, bytes.len() as u64 + 4)
    );
    assert_eq!(result.retained.objects, graph.objects);
    assert_eq!(result.retained.steps, graph.steps);
    assert_eq!(result.retained.metadata_bytes, graph.metadata_bytes);
    assert!(verify_data(
        store,
        &roots,
        Limits {
            max_steps: exact.max_steps - 1,
            ..exact
        },
        Default::default()
    )
    .is_err());
    assert!(verify_data(
        store,
        &roots,
        exact,
        ChunkLimits {
            max_bytes: bytes.len() as u64 - 1,
            ..Default::default()
        }
    )
    .is_err());
    fs::remove_file(store.path(recipe.chunks[0].id))?;
    assert!(retained_roots(store, &roots, exact, Default::default()).is_ok());
    assert!(verify_data(store, &roots, exact, Default::default()).is_err());
    Ok(())
}

#[test]
fn verify_data_checks_the_declared_digest_and_canonical_cut_points() -> io::Result<()> {
    use crate::pack::fastcdc::{ChunkRecipe, ChunkRef};
    let fx = Fixture::new()?;
    let store = &fx.1;
    let bytes = vec![0xa5; 80_000];
    let (_, mut false_content) = store.put_chunked(&bytes[..], Default::default())?;
    false_content.content = ObjectId::try_of(b"a different whole content claim")?;
    let half = ChunkRef {
        bytes: 40_000,
        id: store.put(&bytes[..40_000])?,
    };
    let false_cut = ChunkRecipe {
        content: ObjectId::try_of(&bytes)?,
        logical_bytes: 80_000,
        chunks: vec![half, half],
    };
    for recipe in [false_content, false_cut] {
        let id = store.put(&recipe.encode()?)?;
        let mut builder = Builder::new(store, Default::default())?;
        let dir = builder.directory([entry(b"file", regular(id, recipe.logical_bytes))])?;
        let root = builder.finish(
            Root {
                mode: 0o700,
                attrs: None,
                directory: dir,
            },
            Default::default(),
        )?;
        assert!(retained_roots(store, &[root], Default::default(), Default::default()).is_ok());
        assert_eq!(
            verify_data(store, &[root], Default::default(), Default::default())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
    Ok(())
}
