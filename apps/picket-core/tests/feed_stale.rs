//! `feed_stale` (build-and-test.md §5 "Scheduler"; feed-scheduling.md §3, §6, §8): a `github`
//! feed's warm-start history with a gap cut in raises `feed_stale` on its first check, the
//! unmodified history doesn't.

use crate::common;

use common::Core;
use common::feeds::{ui, wait_until};
use common::github::{self, commit};
use jiff::Timestamp;
use picket_core::modules::download::testkit::TestServer;
use reqwest::{Method, StatusCode};
use serde_json::json;

async fn core_with(srv: &TestServer) -> Core {
    common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            feed_http: srv.http_options(),
            ..Default::default()
        },
    )
    .await
}

async fn q_i64(c: &Core, sql: &str) -> i64 {
    let s = sql.to_string();
    c.state
        .db
        .read(move |db| Ok::<_, anyhow::Error>(db.query_row(&s, [], |r| r.get::<_, i64>(0))?))
        .await
        .unwrap()
}

async fn alert_state(c: &Core, key: &str) -> Option<String> {
    c.state.alerts.get_by_key(key).await.unwrap().map(|a| {
        serde_json::to_value(a.state)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    })
}

/// A github provider whose one file changed once a day for 20 days, the newest change `last_h`
/// hours ago; returns once the feed's first check (with its warm start) ran.
async fn github_feed(last_h: i64) -> (TestServer, Core) {
    let (srv, repo) = github::fake().await;
    let now = Timestamp::now();
    {
        let mut r = repo.lock().unwrap();
        r.set(1, &[("list.txt", "||a.example^\n")]);
        r.commits = (0..20)
            .map(|i| {
                let t = now - jiff::SignedDuration::from_hours(last_h + 24 * i);
                commit(&picket_api::time::format_secs(&t), false)
            })
            .collect();
    }
    let c = core_with(&srv).await;
    let r = ui(&c, Method::POST, "/feed-providers")
        .json(
            &json!({"id": "gh", "name": "GH", "module": "github", "config": {"owner": "o", "repo": "r"},
                      "files": [{"match": "list.txt", "feed": {"format": "adblock"}}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    // The provider's first check lists the repository and adds the feed; the feed's own first
    // check reads its history first.
    wait_until("the feed", || async { c.state.feeds.def("gh-list").is_some() }).await;
    // The listing's check queued the new feed's check, which `min_interval` holds back; a
    // provider without a previous check is due at once.
    wait_until("the provider to be free", || async {
        !c.state.feeds.is_checking("gh")
    })
    .await;
    c.state.feeds.clear_last_check("gh");
    wait_until("the feed's first check", || async {
        q_i64(
            &c,
            "SELECT count(*) FROM feed_checks WHERE feed_id = 'gh-list' AND method <> 'bootstrap'",
        )
        .await
            >= 1
            && !c.state.feeds.is_busy("gh-list")
            && !c.state.feeds.is_checking("gh")
    })
    .await;
    (srv, c)
}

/// feed-scheduling.md §6, §8: a daily feed quiet for 10 days (a gap cut into its history) is
/// stale at its first check; one whose last change was an hour ago isn't. The warm start's
/// changes count toward the 5 it needs, and the reference is frozen from them as the model stood
/// right after the last change (not one that has also seen the quiet days since, which would
/// explain them away), with `n` averaged over the 19 days the warm start read (≈ 1.05 a day:
/// threshold ln(30 × 1.05) ≈ 3.45), not over 60 days (0.33, threshold 3).
#[tokio::test(flavor = "multi_thread")]
async fn a_history_with_a_gap_raises_feed_stale_and_the_unmodified_one_doesnt() {
    for (last_h, stale) in [(10 * 24, true), (1, false)] {
        let (_srv, c) = github_feed(last_h).await;
        assert_eq!(
            q_i64(
                &c,
                "SELECT count(*) FROM feed_state WHERE feed_id = 'gh-list' AND warm_started_at IS NOT NULL"
            )
            .await,
            1
        );
        assert_eq!(
            q_i64(
                &c,
                "SELECT count(*) FROM feed_state WHERE feed_id = 'gh-list' AND stale_ref_json IS NOT NULL"
            )
            .await,
            1,
            "the warm start froze a reference"
        );
        let j: String = c
            .state
            .db
            .read(|db| {
                Ok::<_, anyhow::Error>(db.query_row(
                    "SELECT stale_ref_json FROM feed_state WHERE feed_id = 'gh-list'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        let r: picket_core::feeds::stale::Reference = serde_json::from_str(&j).unwrap();
        assert!(
            (r.n - 20.0 / 19.0).abs() < 0.01,
            "n over the span read, not 60 days: {}",
            r.n
        );
        let state = alert_state(&c, "feed_stale:gh-list").await;
        if stale {
            assert_eq!(state.as_deref(), Some("open"), "quiet for 10 days");
            let a = c
                .state
                .alerts
                .get_by_key("feed_stale:gh-list")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(a.details["changes_in_60d"], 20, "{}", a.details);
            assert!(a.details["usual_gap_s"].as_f64().unwrap() > 0.0, "{}", a.details);
            assert_eq!(a.feed_provider.as_deref(), Some("gh"));
        } else {
            assert_eq!(state, None, "the unmodified history isn't stale");
        }
    }
}

/// The feed's learned schedule as the API shows it: its period and its pattern in words.
async fn schedule(c: &Core) -> (Option<u64>, String) {
    let v: serde_json::Value = ui(c, Method::GET, "/feeds/gh-list/schedule")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    (v["period_s"].as_u64(), v["pattern"].as_str().unwrap_or_default().to_string())
}

/// FP8 (feed-scheduling.md §4 "Rebuild", §6): a learner rebuild replays the epoch's warm start
/// with its span (its first `bootstrap` check predates the epoch), so the warm-start changes still
/// train the model after the start-up and daily rebuilds. #190: the warm start alone learns the
/// history's daily rhythm (20 changes a day apart), and the rebuild keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn a_rebuild_keeps_the_warm_start() {
    let (_srv, c) = github_feed(1).await;
    let before = c.state.feeds.learner("gh-list").unwrap();
    assert!(before.changes.len() >= 19, "{:?}", before.changes);
    let (period, pattern) = schedule(&c).await;
    assert_eq!(period, Some(86_400), "the warm start learned a daily feed: {pattern}");
    assert!(pattern.starts_with("daily at "), "{pattern}");
    c.state.feeds.rebuild_learners_now(&c.state).await;
    let after = c.state.feeds.learner("gh-list").unwrap();
    assert!(
        after.changes.len() >= 19,
        "the rebuilt model still has the warm start's changes: {:?}",
        after.changes
    );
    let t = picket_core::feeds::schedule::to_secs(Timestamp::now());
    let (a, b) = (after.rate(t), before.rate(t));
    assert!(a > b / 3.0 && a < b * 3.0, "rate {a} after vs {b} before");
    assert_eq!(schedule(&c).await, (period, pattern), "the rebuild learned the same schedule");
}
