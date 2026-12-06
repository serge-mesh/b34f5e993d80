//! The validator's network path (core.md §8 "Resolver path", #72): every query the adapter can't
//! answer from the logged wire goes from core to a member of `dnssec.group`, a shared upstream
//! group whose members are all DoT or DoH, with DO=1 and CD=1 ([`super::validator::chain_query`]).
//! No edge, listener or LAN CA is involved: core's queries pass the gateway's forward path like
//! any other host's, and only ever to the group's members (by IP, with their own TLS name and
//! trust).
//!
//! The client is the one the cross-check shares ([`super::group::GroupClient`]): members are
//! asked in the group's order, and one that failed is passed over for 30 s. One query asks the
//! members not passed over, in order, until one answers (all of them when every member is passed
//! over, the group's order again):
//!
//! - a member that can't be reached (connecting or the TLS handshake failed or timed out) is
//!   passed over as unreachable, and the next is asked; when no member could be reached, the
//!   query is [`ResolveError::Unreachable`] and the item waits without using an attempt. While
//!   every member is unreachable, that is said at once, so a waiting queue doesn't knock on dead
//!   members for every item;
//! - a member that was reached and failed the request (a timeout, an HTTP error, a bad answer,
//!   REFUSED) is passed over too, and the next is asked; when none answers and one of them was
//!   reached, the query is a failed request ([`ResolveError::Failed`]), retried with backoff:
//!   a member that refuses core never makes the audit wait for ever;
//! - nothing falls back to another path: a group that is gone, too large or holds a plain member
//!   has no member to ask (validation reports it), and its items wait.
//!
//! Answers produce verdicts only: they go to the validator (whose chain cache serves validations
//! alone), never to core's resolver or any cache it uses, and nothing connects because of them.

use std::sync::Weak;
use std::time::Duration;

use async_trait::async_trait;
use hickory_net::proto::op::{Message, ResponseCode};
use hickory_net::proto::rr::{Name, RecordType};
use picket_lookup::DnsClientError;

use super::group::Failure;
use super::validator::{Answered, ChainResolver, Charge, Free, ResolveError, chain_query};
use crate::config::shared::{CoreGroup, CoreMember};
use crate::state::AppState;

/// One request's timeout.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The production resolver: `dnssec.group`'s members, from core.
pub struct GroupResolver {
    state: Weak<AppState>,
}

impl GroupResolver {
    pub fn new(state: Weak<AppState>) -> Self {
        Self { state }
    }
}

/// Who answered: the member, its group and its route (the alert names them).
fn answered_by(group: &CoreGroup, m: &CoreMember) -> Answered {
    Answered {
        group: group.id.clone(),
        upstream: m.upstream.clone(),
        ip: m.server.ip,
        port: m.server.port,
        tls_host: m.server.tls_host.clone(),
        operator: (!m.operator.is_empty()).then(|| m.operator.clone()),
        route: m.route().into(),
    }
}

/// Whether a reply can be validated: one that parses, NOERROR or NXDOMAIN (with CD=1 a bogus
/// answer comes back as data, for core to judge). Else why not.
fn usable(answer: &[u8]) -> Result<(), String> {
    let m = Message::from_vec(answer).map_err(|e| format!("a malformed answer: {e}"))?;
    match m.metadata.response_code {
        ResponseCode::NoError | ResponseCode::NXDomain => Ok(()),
        ResponseCode::Refused => Err("it refused the query".into()),
        other => Err(format!("it answered {other}")),
    }
}

/// True when `answer` is the reply to `query`: the same id, and a response.
fn replies_to(answer: &[u8], query: &[u8]) -> bool {
    answer.len() >= 12 && answer.get(..2) == query.get(..2) && answer[2] & 0x80 != 0
}

#[async_trait]
impl ChainResolver for GroupResolver {
    async fn available(&self) -> bool {
        let Some(state) = self.state.upgrade() else {
            return false;
        };
        let refs = state.config.refs();
        let Some(group) = refs.dnssec.as_ref() else {
            return false;
        };
        state.dnssec.group.client().is_some() && !state.dnssec.group.all_unreachable(group)
    }

    async fn query(&self, qname: &Name, qtype: RecordType) -> Result<Vec<u8>, ResolveError> {
        self.answer(qname, qtype, &Free).await.map(|(w, _)| w)
    }

    async fn answer(
        &self,
        qname: &Name,
        qtype: RecordType,
        charge: &dyn Charge,
    ) -> Result<(Vec<u8>, Option<Answered>), ResolveError> {
        let Some(state) = self.state.upgrade() else {
            return Err(ResolveError::Unreachable("core is stopping".into()));
        };
        let refs = state.config.refs();
        let Some(group) = refs.dnssec.clone() else {
            return Err(ResolveError::Unreachable(
                "the configuration isn't read yet".into(),
            ));
        };
        let gc = &state.dnssec.group;
        // What this query's requests teach is noted against the client as it is now: a reset
        // meanwhile ignores it, and stops the query moving on to further members.
        let asking = gc.asking();
        let Some(client) = gc.client() else {
            return Err(ResolveError::Unreachable(
                "core's DNS client isn't built yet".into(),
            ));
        };
        if group.members.is_empty() {
            return Err(ResolveError::Unreachable(format!(
                "upstream group {:?} has no DoT or DoH member to ask (dnssec.group)",
                group.id
            )));
        }
        if gc.all_unreachable(&group) {
            return Err(ResolveError::Unreachable(format!(
                "no member of upstream group {:?} could be reached in the last {} s",
                group.id,
                super::group::SKIP_FAILED.as_secs()
            )));
        }
        let query = chain_query(qname, qtype).map_err(ResolveError::Failed)?;
        // The members not passed over; with every member passed over, all of them in order.
        let fresh = gc.fresh(&group);
        let ask = if fresh.is_empty() {
            gc.order(&group, 0, |_| true)
        } else {
            fresh
        };
        let mut unreachable = String::new();
        // The last error from a member that was reached.
        let mut reached: Option<String> = None;
        // The last reply that can't be used (SERVFAIL, REFUSED, …) and who gave it: handed on
        // when no member gives a usable one, so the validation records its rcode.
        let mut unusable: Option<(Vec<u8>, &CoreMember)> = None;
        for (i, m) in ask.into_iter().enumerate() {
            // The first request's token is the validator's; each further one takes its own.
            if i > 0 {
                charge.another().await;
                if gc.asking() != asking {
                    return Err(ResolveError::Unreachable("the audit's client was reset".into()));
                }
            }
            let at = format!("{} ({}:{})", m.upstream, m.server.ip, m.server.port);
            match client.query(&m.server, &query, REQUEST_TIMEOUT).await {
                Ok(answer) if replies_to(&answer, &query) => match usable(&answer) {
                    Ok(()) => {
                        gc.answered(asking, m);
                        return Ok((answer, Some(answered_by(&group, m))));
                    }
                    // REFUSED (a member that won't answer this core, an access list say),
                    // SERVFAIL, or a reply that doesn't parse: the next member is asked.
                    Err(why) => {
                        gc.failed(asking, m, Failure::Request);
                        reached = Some(format!("{at}: {why}"));
                        if Message::from_vec(&answer).is_ok() {
                            unusable = Some((answer, m));
                        }
                    }
                },
                Ok(_) => {
                    gc.failed(asking, m, Failure::Request);
                    reached = Some(format!("{at}: an answer that isn't the reply to the query"));
                }
                Err(DnsClientError::Connect(e)) => {
                    gc.failed(asking, m, Failure::Unreachable);
                    unreachable = format!("{at}: {e}");
                }
                Err(e) => {
                    gc.failed(asking, m, Failure::Request);
                    reached = Some(format!("{at}: {e}"));
                }
            }
        }
        if let Some((answer, m)) = unusable {
            return Ok((answer, Some(answered_by(&group, m))));
        }
        // A member reached within the skip window (and passed over since) counts as reached:
        // the group isn't unreachable while one answers core, even with a failure.
        if reached.is_none() && gc.any_reached(&group) {
            reached = Some(format!(
                "no member answered; one was reached and failed in the last {} s ({unreachable})",
                super::group::SKIP_FAILED.as_secs()
            ));
        }
        Err(match reached {
            Some(why) => ResolveError::Failed(why),
            None => ResolveError::Unreachable(unreachable),
        })
    }
}
