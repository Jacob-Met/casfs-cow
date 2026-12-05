//! Reverse bindings in the same order as (parent inode, raw basename).
//! Most mounted inodes have exactly one name. Only actual hard links need
//! a tree. An unlinked but open inode has no name and keeps its identity.
use std::{collections::BTreeSet, sync::Arc};

pub(super) type Name = Arc<[u8]>;
type Binding = (u64, Name);

#[derive(Default)]
pub(super) enum ReverseLinks {
    #[default]
    Empty,
    One(Binding),
    Many(BTreeSet<Binding>),
}

impl ReverseLinks {
    pub(super) fn first(&self) -> Option<&Binding> {
        match self {
            Self::Empty => None,
            Self::One(binding) => Some(binding),
            Self::Many(bindings) => bindings.first(),
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(_) => 1,
            Self::Many(bindings) => bindings.len(),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// The caller has already established that the destination name is vacant.
    pub(super) fn insert(&mut self, binding: Binding) {
        match self {
            Self::Empty => *self = Self::One(binding),
            Self::One(existing) => {
                let distinct = BTreeSet::from([existing.clone(), binding]);
                assert_eq!(distinct.len(), 2, "duplicate directory binding");
                *self = Self::Many(distinct);
            }
            Self::Many(bindings) => assert!(bindings.insert(binding), "duplicate directory binding"),
        }
    }

    pub(super) fn remove(&mut self, binding: Binding) {
        match self {
            Self::Empty => unreachable!("missing directory binding"),
            Self::One(existing) => {
                assert_eq!(*existing, binding);
                *self = Self::Empty;
            }
            Self::Many(bindings) => {
                assert!(bindings.remove(&binding), "missing directory binding");
                if bindings.len() == 1 {
                    *self = Self::One(bindings.pop_first().unwrap());
                }
            }
        }
    }

    /// A rename preserves link count. A two-name inode can keep its existing
    /// tree rather than demoting and immediately rebuilding it.
    pub(super) fn replace(&mut self, old: Binding, new: Binding) {
        match self {
            Self::Empty => unreachable!("missing rename source"),
            Self::One(existing) => {
                assert_eq!(*existing, old);
                *existing = new;
            }
            Self::Many(bindings) => {
                assert!(bindings.remove(&old), "missing rename source");
                assert!(bindings.insert(new), "duplicate rename destination");
            }
        }
    }
}
