//! What a committed build sets off outside the compiler goes through its publication (#18;
//! `compiler::publication`): a test can watch each commit's effects, and a build runs without
//! the edges, the browser lists, the warnings or the UI event when another publication stands in.

use crate::common;

use std::sync::{Arc, Mutex};

use common::bundles::{build, manual_feed, put_entity, save};
use picket_core::compiler::publication::{Committed, Publication};
use picket_core::scheduler::BoxFuture;
use serde_json::json;

#[derive(Default)]
struct Recorder(Mutex<Vec<Committed>>);

impl Publication for Recorder {
    fn committed<'a>(&'a self, c: &'a Committed) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.0.lock().unwrap().push(c.clone());
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_commit_names_what_it_publishes() {
    let c = common::start_core(Some(json!({"web": {"tls": "off"}}))).await;
    let recorder = Arc::new(Recorder::default());
    c.state.compiler.set_publication(recorder.clone());
    let mut events = c.state.events.subscribe();
    manual_feed(&c, "m", json!({})).await;
    save(&c, "m", "||ads.example^\n").await;
    put_entity(&c, "bundles", "pb", json!({"id": "pb", "name": "pb", "feeds": [{"feed": "m"}]})).await;
    let head = build(&c, "pb").await;
    assert!(head.is_some(), "the build published a head");
    let seen: Vec<Committed> = recorder.0.lock().unwrap().iter().filter(|x| x.bundle == "pb").cloned().collect();
    let last = seen.last().expect("the commit went through the publication");
    assert_eq!(last.head, head);
    assert!(seen.iter().any(|x| x.published), "{seen:?}");
    assert!(seen.iter().any(|x| x.recheck_warnings), "a first build checks the warnings: {seen:?}");
    // The stand-in replaced core's publication: no `bundle_version` event went to the UI.
    while let Ok(e) = events.try_recv() {
        assert_ne!(e.kind, "bundle_version", "{:?}", e.data);
    }
}
