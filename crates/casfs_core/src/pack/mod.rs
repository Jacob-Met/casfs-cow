//! Immutable storage representations for content-addressed data.
pub mod fastcdc;
mod indexed;
pub use indexed::{PackLimits, PackReader};
mod managed;
pub(crate) use managed::{LocalObject, SharedCatalog};
pub use managed::{Compaction, PACK_DIRECTORY};
