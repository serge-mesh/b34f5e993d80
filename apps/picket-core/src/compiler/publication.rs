//! What a committed build sets off outside the compiler (#18): its capability for publishing.
//!
//! A build's commit (`commit`) writes the version, the materialised state and the alerts in one
//! transaction. What follows outside the compiler, the UI's `bundle_version` event, the edges'
//! config objects naming a new head, the browser lists and the bundle's open warnings, goes
//! through one [`Publication`], given to the compiler at start: core's own is in `run`, so this
//! module names neither `AppState` nor the UI's events. The commit names its effects
//! ([`Committed`]) instead of reaching into the rest of core, and a test can watch them, or run a
//! build without the edges, lists and warnings. What stays the compiler's own (the builds a
//! commit asks for: compaction, a re-rank, a definition saved meanwhile) stays in `commit`.

use crate::scheduler::BoxFuture;

/// One committed build, as the rest of core sees it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Committed {
    pub bundle: String,
    /// The head it built, if any.
    pub head: Option<String>,
    /// A new head was published: edges get config objects naming it.
    pub published: bool,
    /// The build's statistics (`GET bundles/{id}/versions`).
    pub stats: serde_json::Value,
    /// The build read changed `browser` entries.
    pub browser_changed: bool,
    /// The keys it changed, when few enough to list (`Some(empty)`: none).
    pub changed_keys: Option<Vec<String>>,
    /// The head's segments changed (a new `patterns.bin` or `rich.json`).
    pub segments_changed: bool,
    /// The build may have taken away what an open warning stood for (a definition change, or
    /// changed IP rules): the bundle's warnings are checked again.
    pub recheck_warnings: bool,
}

/// What publishes a committed build (module docs).
pub trait Publication: Send + Sync + 'static {
    fn committed<'a>(&'a self, c: &'a Committed) -> BoxFuture<'a, ()>;
}
