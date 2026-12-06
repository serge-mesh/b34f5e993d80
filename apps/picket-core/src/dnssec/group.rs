//! Core's client for the encrypted upstream groups it asks itself (#72): the DNSSEC audit's
//! chain and fallback queries (`dnssec.group`, [`super::resolver`]) and the cross-check's
//! (`crosscheck.group`, [`super::crosscheck`]). One client for both, so they share member
//! selection and what a member's failure teaches:
//!
//! - **Transport:** core's `DnsServerClient` (`lookups::clients::CoreDns`), the one `dns` lookup
//!   providers use: each member by IP, over DoT or DoH, with its own TLS name, path and trust
//!   (`config::shared::core_group`). Nothing else is ever connected to: never core's resolver,
//!   never an edge, never the host's resolver, and never a direct connection when a group's
//!   route fails (every group is direct until #66 gives groups a route; [`CoreMember::route`]).
//! - **Order:** members are asked in the group's order. One that failed is passed over for
//!   [`SKIP_FAILED`] while another hasn't failed; with every member failed, the group's order
//!   applies again. Failures are kept by member as it is reached (its upstream id and its server:
//!   address, TLS name, path and trust), so one the audit found down is passed over by the
//!   cross-check too, and an edit of a member's endpoint or trust asks it again at once. A reset
//!   forgets them all ([`GroupClient::reset`]), and what a request sent before it learnt is
//!   ignored ([`GroupClient::asking`]).
//! - **Two kinds of failure** ([`Failure`]): a member that couldn't be reached (a connect or TLS
//!   failure, or connecting that timed out) and one that was reached and failed the request (a
//!   timeout after connecting, an HTTP or transport error, a bad answer, REFUSED). Both are passed
//!   over; only a group whose every member couldn't be reached counts as unreachable
//!   ([`GroupClient::all_unreachable`]), so a member that refuses core is retried with backoff, never
//!   waited on for ever.
//! - **Answers are the caller's only:** nothing here caches an answer, and core's resolver (feed,
//!   SQS and lookup-provider names) never sees one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use picket_lookup::{DnsServer, DnsServerClient};
use tokio::time::Instant;

use crate::config::shared::{CoreGroup, CoreMember};

/// How long a member that failed is passed over while another hasn't failed.
pub const SKIP_FAILED: Duration = Duration::from_secs(30);

/// How a member failed (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// It couldn't be reached: connecting or the TLS handshake failed or timed out.
    Unreachable,
    /// It was reached and the request failed.
    Request,
}

/// A member as it is reached: its upstream id and server.
type Key = (String, DnsServer);

fn key(m: &CoreMember) -> Key {
    (m.upstream.clone(), m.server.clone())
}

/// The shared client (module docs).
#[derive(Default)]
pub struct GroupClient {
    client: Mutex<Option<Arc<dyn DnsServerClient>>>,
    /// Members that failed recently: until when they are passed over, and how they failed.
    failed: Mutex<HashMap<Key, (Instant, Failure)>>,
    /// Moves on with every [`GroupClient::reset`] (under the `failed` lock).
    epoch: std::sync::atomic::AtomicU64,
}

/// What a request's outcome is noted against: the client's epoch when it was sent
/// ([`GroupClient::asking`]). An outcome from before a reset is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asking(u64);

impl GroupClient {
    /// Builds core's `DnsServerClient` unless a test set one.
    pub fn init(&self, opts: &crate::modules::download::client::HttpOptions) {
        if let Ok(mut g) = self.client.lock()
            && g.is_none()
        {
            *g = Some(Arc::new(crate::lookups::clients::CoreDns::new(opts)));
        }
    }

    /// Replaces the transport (tests).
    pub fn set_client(&self, c: Arc<dyn DnsServerClient>) {
        if let Ok(mut g) = self.client.lock() {
            *g = Some(c);
        }
    }

    /// The transport, once built.
    pub fn client(&self) -> Option<Arc<dyn DnsServerClient>> {
        self.client.lock().ok()?.clone()
    }

    /// The failures still in force.
    fn current(&self) -> std::sync::MutexGuard<'_, HashMap<Key, (Instant, Failure)>> {
        let now = Instant::now();
        let mut failed = self
            .failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        failed.retain(|_, (until, _)| *until > now);
        failed
    }

    /// The members of `group` that `eligible` allows, in the order to ask them: from the
    /// `start`-th in the group's order on, wrapping (an item's retries go to other members in
    /// turn), those not passed over since they failed first.
    pub fn order<'a>(
        &self,
        group: &'a CoreGroup,
        start: usize,
        eligible: impl Fn(&CoreMember) -> bool,
    ) -> Vec<&'a CoreMember> {
        let failed = self.current();
        let ok: Vec<&CoreMember> = group.members.iter().filter(|m| eligible(m)).collect();
        let n = ok.len();
        let rotated = (0..n).map(|i| ok[(start + i) % n]);
        let (fresh, passed): (Vec<_>, Vec<_>) = rotated.partition(|m| !failed.contains_key(&key(m)));
        fresh.into_iter().chain(passed).collect()
    }

    /// The members of `group` not passed over now, in the group's order.
    pub fn fresh<'a>(&self, group: &'a CoreGroup) -> Vec<&'a CoreMember> {
        let failed = self.current();
        group
            .members
            .iter()
            .filter(|m| !failed.contains_key(&key(m)))
            .collect()
    }

    /// The member one query goes to (the first of [`GroupClient::order`]); `None` when none is
    /// eligible.
    pub fn pick<'a>(
        &self,
        group: &'a CoreGroup,
        start: usize,
        eligible: impl Fn(&CoreMember) -> bool,
    ) -> Option<&'a CoreMember> {
        self.order(group, start, eligible).into_iter().next()
    }

    /// True when no member of `group` can be reached now: each couldn't be within
    /// [`SKIP_FAILED`] ([`Failure::Unreachable`]), or it has none. A member that was reached and
    /// failed the request doesn't count: what waits for a reachable member would wait on it for
    /// ever.
    pub fn all_unreachable(&self, group: &CoreGroup) -> bool {
        let failed = self.current();
        group.members.iter().all(|m| {
            failed
                .get(&key(m))
                .is_some_and(|(_, f)| *f == Failure::Unreachable)
        })
    }

    /// True when some member of `group` was reached and failed the request within
    /// [`SKIP_FAILED`] ([`Failure::Request`]): the group isn't unreachable.
    pub fn any_reached(&self, group: &CoreGroup) -> bool {
        let failed = self.current();
        group
            .members
            .iter()
            .any(|m| failed.get(&key(m)).is_some_and(|(_, f)| *f == Failure::Request))
    }

    /// Taken before a request is sent: its outcome is noted against it.
    pub fn asking(&self) -> Asking {
        Asking(self.epoch.load(std::sync::atomic::Ordering::SeqCst))
    }

    /// `member` failed as `how` on a request sent at `asking`: it is passed over for
    /// [`SKIP_FAILED`]. Nothing when a reset came since.
    pub fn failed(&self, asking: Asking, member: &CoreMember, how: Failure) {
        let mut failed = self
            .failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.epoch.load(std::sync::atomic::Ordering::SeqCst) == asking.0 {
            failed.insert(key(member), (Instant::now() + SKIP_FAILED, how));
        }
    }

    /// `member` answered a request sent at `asking`: it is no longer passed over. Nothing when a
    /// reset came since.
    pub fn answered(&self, asking: Asking, member: &CoreMember) {
        let mut failed = self
            .failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.epoch.load(std::sync::atomic::Ordering::SeqCst) == asking.0 {
            failed.remove(&key(member));
        }
    }

    /// Forgets every failure, and what requests sent before now will learn.
    pub fn reset(&self) {
        let mut failed = self
            .failed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        failed.clear();
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use picket_lookup::DnsServer;

    pub(crate) fn member(id: &str) -> CoreMember {
        CoreMember {
            upstream: id.into(),
            operator: "quad9".into(),
            server: DnsServer {
                transport: picket_api::edge_config::UpstreamProtocol::Dot,
                ip: "192.0.2.1".parse().unwrap(),
                port: 853,
                tls_host: Some("dns.example".into()),
                trust_store: None,
                mozilla_roots: false,
                path: None,
            },
            identity: crate::config::shared::Identity {
                upstream: id.into(),
                ip: "192.0.2.1".parse().unwrap(),
                operator: Some("quad9".into()),
                domain: None,
            },
        }
    }

    /// #72: members in the group's order; one that failed is passed over for 30 s while another
    /// hasn't; an answer clears it; with every member failed, the group's order applies again.
    /// Only members that couldn't be reached make the group unreachable.
    #[tokio::test(start_paused = true)]
    async fn a_failed_member_is_passed_over_for_thirty_seconds() {
        let group = CoreGroup {
            id: "g".into(),
            members: vec![member("a"), member("b"), member("c")],
        };
        let c = GroupClient::default();
        let order = |c: &GroupClient| -> Vec<String> {
            c.order(&group, 0, |_| true)
                .iter()
                .map(|m| m.upstream.clone())
                .collect()
        };
        let fresh =
            |c: &GroupClient| -> Vec<String> { c.fresh(&group).iter().map(|m| m.upstream.clone()).collect() };
        assert_eq!(order(&c), ["a", "b", "c"]);
        c.failed(c.asking(), &group.members[0], Failure::Unreachable);
        assert_eq!(order(&c), ["b", "c", "a"], "a is passed over");
        assert_eq!(fresh(&c), ["b", "c"]);
        assert!(!c.all_unreachable(&group));
        c.failed(c.asking(), &group.members[1], Failure::Unreachable);
        assert!(!c.any_reached(&group));
        c.failed(c.asking(), &group.members[2], Failure::Request);
        assert!(fresh(&c).is_empty());
        assert!(
            !c.all_unreachable(&group),
            "c was reached: the group isn't unreachable"
        );
        assert!(c.any_reached(&group));
        c.failed(c.asking(), &group.members[2], Failure::Unreachable);
        assert!(c.all_unreachable(&group));
        assert_eq!(
            order(&c),
            ["a", "b", "c"],
            "every member failed: the group's order"
        );
        c.answered(c.asking(), &group.members[1]);
        assert_eq!(order(&c), ["b", "a", "c"]);
        tokio::time::advance(SKIP_FAILED + Duration::from_secs(1)).await;
        assert_eq!(order(&c), ["a", "b", "c"], "30 s on, a is asked first again");
        assert!(!c.all_unreachable(&group));
        // From the second member on (a retry), wrapping; eligibility filters.
        let starts: Vec<String> = (0..4)
            .map(|s| c.pick(&group, s, |_| true).unwrap().upstream.clone())
            .collect();
        assert_eq!(starts, ["a", "b", "c", "a"]);
        assert_eq!(c.pick(&group, 0, |m| m.upstream != "a").unwrap().upstream, "b");
        assert!(c.pick(&group, 0, |_| false).is_none());
        let empty = CoreGroup {
            id: "empty".into(),
            members: vec![],
        };
        assert!(c.pick(&empty, 0, |_| true).is_none());
        assert!(c.all_unreachable(&empty));
        // A member's failure is its endpoint's: an edit of its address asks it again at once, and
        // a reset forgets every failure.
        c.failed(c.asking(), &group.members[0], Failure::Unreachable);
        let mut moved = group.members[0].clone();
        moved.server.ip = "192.0.2.9".parse().unwrap();
        let edited = CoreGroup {
            id: "g".into(),
            members: vec![moved, group.members[1].clone()],
        };
        assert_eq!(c.fresh(&edited).len(), 2);
        assert_eq!(fresh(&c), ["b", "c"]);
        let before = c.asking();
        c.reset();
        assert_eq!(fresh(&c), ["a", "b", "c"]);
        // What a request sent before the reset learns is ignored.
        c.failed(before, &group.members[0], Failure::Unreachable);
        assert_eq!(fresh(&c), ["a", "b", "c"]);
    }
}
