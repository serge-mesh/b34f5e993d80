//! The cross-check of unsigned answers (core.md §8 "Cross-check of unsigned answers").
//!
//! With `crosscheck.enabled` on (off by default: the resolver sees every name checked), core asks
//! a second resolver about answers that look like an upstream blocking a name:
//!
//! - **Negative check** (`crosscheck.negative`): a DNSSEC candidate whose upstream answered
//!   NXDOMAIN or SERVFAIL (any type), or NODATA to an A query, and whose outcome is Insecure
//!   ([`admit_negative_in`], from the DNSSEC results). The resolver disagrees only when it returns
//!   data: a usable RRset of the requested type at the question name or at the end of its CNAME
//!   chain ([`has_data`]).
//! - **Sinkhole check** (`crosscheck.sinkhole`): an allowed A or AAAA answer for a public name (a
//!   registrable domain, outside the `lookup-exclude` bundle) holding a sinkhole address,
//!   flagged locally after ingest ([`sinkhole_candidate`]). The resolver disagrees when it returns
//!   addresses, none of them sinkhole addresses.
//! - **Skipped:** names in the record's profile's forward zones, and records the profile blocked
//!   or rewrote. Each (qname, qtype) is checked once per `crosscheck.dedupe_window`
//!   (`crosscheck_seen`), whichever check flags it; a queued item gathers the edges, clients and
//!   upstream groups of later flagged records.
//! - **Resolver** (`crosscheck.group`): a shared upstream group whose members are all DoT or DoH
//!   (#11, `config::shared::crosscheck`), queried directly from core with the `dns` lookup
//!   module's client path (core's `DnsServerClient`, picket-wire's query writer and lookup-answer
//!   check), never through `resolver` or an edge, by the client the DNSSEC audit shares
//!   ([`super::group`], #72). Each query goes to one member: the first in the group's order that
//!   hasn't failed in the last 30 s ([`super::group::SKIP_FAILED`]), so a member that times out
//!   moves the next attempt to the next member, and every query takes one
//!   `crosscheck.max_per_minute` token. Each member's independence from the upstreams that
//!   forward queries is checked on save (`config::validate`). The member that answered, and
//!   the group, go into the alert with the member's route, from the snapshot the query used: an
//!   edit while a query is out never relabels its answer.
//! - **No answer, never a disagreement:** a filtering answer (EDE 15, 16 or 17), SERVFAIL or
//!   REFUSED, an invalid answer, and a timeout or transport error after 3 attempts (backoff 30 s →
//!   30 min).
//! - **Queue:** `crosscheck_queue`, light lane, `crosscheck.max_per_minute` resolver queries;
//!   items older than the retention window or over the cap are dropped and counted (by age only
//!   once the wall clock is synchronised, README §2 Clocks), and an item admitted before then
//!   is checked only once stamped ([`restamp_in`]). A turn takes about a minute of queries
//!   ([`turn_items`]) and stores each result as its check ends. A result needs its queue item.
//! - **Disagreement → `upstream_disagrees`**, one per registrable domain and upstream group,
//!   naming the check, the name and qtype, the upstream's rcode and addresses, the resolver's
//!   rcode, addresses and EDE, and the edges and clients; its evidence keeps the resolver's answer
//!   (source `crosscheck`, charged to the shared evidence budget) next to the copied records and
//!   their upstream answers.
//!
//! Metrics: `crosscheck{check, result}` (`agree`, `disagree`, `no_answer`, `dropped`).

use crate::queues::{Backoff, Capacity, Claims, DropReason, ItemQueue};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_net::proto::op::Message;
use hickory_net::proto::rr::{RData, RecordType};
use picket_lookup::{DnsClientError, DnsServer, DnsServerClient};
use picket_wire::answer::SentQuery;
use picket_wire::name::QName;
use picket_wire::types::class;
use picket_wire::upstream::{QueryParams, random_query_id, write_query};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::candidate::{ConfigParts, sinkhole_ip};
use super::group::{Asking, Failure};
use super::queue::{Answered, Context as DnssecContext, Item as DnssecItem, RecRef};
use super::validator::Limiter;
use crate::alerts::{Changes, RaiseSpec, Severity};
use crate::config::model::Model;
use crate::config::shared::{CoreGroup, CoreMember};
use crate::logs::record::Rec;
use crate::state::SharedState;

/// The queue's cap (README §2 Bounded).
pub const QUEUE_CAP: i64 = 20_000;
/// Attempts of a query that timed out or failed in transport (core.md §8).
pub const MAX_ATTEMPTS: i64 = 3;
/// One query's timeout.
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// The most items one turn takes.
const TURN_ITEMS: usize = 32;
/// A turn starts no new check after this long; the items left wait for the next turn.
const TURN_BUDGET: Duration = Duration::from_secs(60);
const BACKOFF_MIN: Duration = Duration::from_secs(30);
const BACKOFF_MAX: Duration = Duration::from_secs(30 * 60);

/// The items one turn takes at `crosscheck.max_per_minute` (core.md §8: work beyond the rate
/// waits): about a minute of resolver queries (one per item), at least one and at most
/// [`TURN_ITEMS`]. With [`TURN_BUDGET`] and each result stored as its check ends, a turn stays
/// short at any rate: a restart loses only the check in flight, and the queue's
/// state follows each check.
pub fn turn_items(max_per_minute: u32) -> usize {
    usize::try_from(max_per_minute)
        .unwrap_or(usize::MAX)
        .clamp(1, TURN_ITEMS)
}

/// The backoff before attempt `attempts + 1`: 30 s doubling to 30 min, ±20 %.
pub fn backoff(attempts: i64) -> Duration {
    Backoff {
        first: BACKOFF_MIN,
        cap: BACKOFF_MAX,
        jitter: true,
    }
    .delay(u32::try_from(attempts).unwrap_or(0))
}

/// Which check flagged a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Check {
    Negative,
    Sinkhole,
}

impl Check {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Negative => "negative",
            Self::Sinkhole => "sinkhole",
        }
    }
}

/// `crosscheck{check, result}`.
pub fn count(check: &str, result: &str) -> (String, crate::metrics::Labels, i64, f64) {
    (
        "crosscheck".into(),
        crate::metrics::labels("", &[("check", check), ("result", result)]),
        jiff::Timestamp::now().as_millisecond(),
        1.0,
    )
}

/// The cross-check's runtime state. Its member selection and the member's health are the
/// shared group client's ([`super::group::GroupClient`], `Dnssec::group`).
pub struct Runtime {
    pub limiter: Arc<Limiter>,
    turn: tokio::sync::Mutex<()>,
    pub(crate) claims: Arc<Claims<(String, String)>>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            limiter: Arc::new(Limiter::new(60)),
            turn: Default::default(),
            claims: Default::default(),
        }
    }
}

impl Runtime {
    pub fn wake(&self) {
        self.claims.wake.notify_one();
    }

    /// Waits for [`Runtime::wake`].
    pub async fn notified(&self) {
        self.claims.wake.notified().await
    }
}

/// Records how a member did in the shared client, for a query sent at `asking`: one that
/// couldn't be reached, or a timeout, a transport error or REFUSED (a member that won't answer
/// this core, an access list say), passes it over for 30 s; an answer clears that. Any other
/// outcome (SERVFAIL, a filtering or invalid answer: with CD clear they can be the member's verdict
/// on the name) leaves it as it is, so it never clears a failure the DNSSEC audit noted.
fn record(gc: &super::group::GroupClient, asking: Asking, member: &CoreMember, asked: &Asked) {
    match asked {
        Asked::Retry(_, how) => gc.failed(asking, member, *how),
        Asked::NoAnswer(_, Some(a)) if a.rcode == "REFUSED" => gc.failed(asking, member, Failure::Request),
        Asked::Answer(_) => gc.answered(asking, member),
        Asked::NoAnswer(..) => {}
    }
}

/// What a queued item gathers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Context {
    /// The upstream's rcode and addresses (from the first flagged record).
    #[serde(default)]
    pub rcode: String,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub edges: Vec<String>,
    #[serde(default)]
    pub clients: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub records: Vec<RecRef>,
    /// Who answered every record that joined, not only the examples.
    #[serde(default)]
    pub answered: Answered,
}

fn push(v: &mut Vec<String>, s: &str) {
    if !s.is_empty() && v.len() < super::queue::MAX_NAMED && !v.iter().any(|x| x == s) {
        v.push(s.to_string());
    }
}

impl Context {
    fn join(&mut self, r: &RecRef) {
        if self
            .records
            .iter()
            .any(|x| x.edge == r.edge && x.boot == r.boot && x.seq == r.seq)
        {
            return;
        }
        push(&mut self.edges, &r.edge);
        push(&mut self.clients, &r.client);
        if let Some(g) = &r.group {
            push(&mut self.groups, g);
        }
        self.answered.join(r);
        if self.records.len() < super::queue::MAX_RECORDS {
            self.records.push(r.clone());
        }
    }

    /// Takes in what a DNSSEC item gathered beyond its example records: its edges, clients,
    /// groups and who answered.
    fn carry(&mut self, d: &DnssecContext) {
        for e in &d.edges {
            push(&mut self.edges, e);
        }
        for c in &d.clients {
            push(&mut self.clients, c);
        }
        for g in &d.groups {
            push(&mut self.groups, g);
        }
        self.answered.absorb(&d.answered);
    }

    fn parse(s: Option<&str>) -> Self {
        s.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default()
    }
}

/// Queue sizes per admitting edge.
#[derive(Default)]
pub struct Sizes(Capacity);

impl Sizes {
    pub fn load(tx: &Transaction<'_>) -> rusqlite::Result<Self> {
        Capacity::load(
            tx,
            "SELECT edge_id, count(*) FROM crosscheck_queue GROUP BY edge_id",
        )
        .map(Self)
    }

    fn admits(&mut self, edge: &str) -> bool {
        self.0.admit_edge(edge, QUEUE_CAP)
    }
}

/// What admitting a flagged record did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admitted {
    Queued,
    Joined,
    /// Checked within `crosscheck.dedupe_window` already.
    Seen,
    Dropped,
}

/// One flagged record.
pub struct Flag<'a> {
    pub check: Check,
    pub qname: &'a str,
    pub qtype: &'a str,
    pub rcode: &'a str,
    pub addrs: Vec<IpAddr>,
    pub rec: RecRef,
    /// The DNSSEC item it comes from (the negative check): what that item gathered beyond its
    /// example records joins too.
    pub carried: Option<&'a DnssecContext>,
}

/// Admits one flagged record (module docs: dedupe window, joining, caps). `seen_from` is now
/// less `crosscheck.dedupe_window`; `None` while the wall clock isn't synchronised (README §2
/// Clocks): then the window can't be told, and a new item is stored unstamped, its times and its
/// `crosscheck_seen` row set when the clock is synchronised ([`restamp_in`]).
pub fn admit_in(
    tx: &Transaction<'_>,
    f: &Flag<'_>,
    now: &str,
    seen_from: Option<&str>,
    sizes: &mut Sizes,
) -> rusqlite::Result<Admitted> {
    let queued: Option<Option<String>> = tx
        .query_row(
            "SELECT context_json FROM crosscheck_queue WHERE qname = ?1 AND qtype = ?2",
            params![f.qname, f.qtype],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(ctx) = queued {
        let mut c = Context::parse(ctx.as_deref());
        c.join(&f.rec);
        if let Some(d) = f.carried {
            c.carry(d);
        }
        tx.execute(
            "UPDATE crosscheck_queue SET context_json = ?3 WHERE qname = ?1 AND qtype = ?2",
            params![f.qname, f.qtype, serde_json::to_string(&c).unwrap_or_default()],
        )?;
        return Ok(Admitted::Joined);
    }
    if let Some(seen_from) = seen_from {
        let seen: Option<String> = tx
            .query_row(
                "SELECT at FROM crosscheck_seen WHERE qname = ?1 AND qtype = ?2",
                params![f.qname, f.qtype],
                |r| r.get(0),
            )
            .optional()?;
        if seen.is_some_and(|at| at.as_str() >= seen_from) {
            return Ok(Admitted::Seen);
        }
    }
    if !sizes.admits(&f.rec.edge) {
        return Ok(Admitted::Dropped);
    }
    let mut c = Context {
        rcode: f.rcode.to_string(),
        addrs: f.addrs.iter().take(8).map(|a| a.to_string()).collect(),
        ..Context::default()
    };
    c.join(&f.rec);
    if let Some(d) = f.carried {
        c.carry(d);
    }
    tx.execute(
        "INSERT INTO crosscheck_queue(qname, qtype, \"check\", first_seen, attempts, next_at, context_json, edge_id, stamped)
         VALUES (?1, ?2, ?3, ?4, 0, ?4, ?5, ?6, ?7)",
        params![
            f.qname,
            f.qtype,
            f.check.as_str(),
            now,
            serde_json::to_string(&c).unwrap_or_default(),
            f.rec.edge,
            seen_from.is_some()
        ],
    )?;
    if seen_from.is_some() {
        tx.execute(
            "INSERT INTO crosscheck_seen(qname, qtype, at) VALUES (?1, ?2, ?3)
             ON CONFLICT(qname, qtype) DO UPDATE SET at = excluded.at",
            params![f.qname, f.qtype, now],
        )?;
    }
    Ok(Admitted::Queued)
}

/// Stamps the items admitted while the wall clock wasn't synchronised with `now`, and records
/// them as checked now for the dedupe window (README §2 Clocks). Returns how many.
pub fn restamp_in(tx: &Transaction<'_>, now: &str) -> rusqlite::Result<usize> {
    tx.execute(
        "INSERT INTO crosscheck_seen(qname, qtype, at) SELECT qname, qtype, ?1 FROM crosscheck_queue WHERE stamped = 0
         ON CONFLICT(qname, qtype) DO UPDATE SET at = excluded.at",
        [now],
    )?;
    tx.execute(
        "UPDATE crosscheck_queue SET first_seen = ?1, next_at = ?1, stamped = 1 WHERE stamped = 0",
        [now],
    )
}

/// Admits the negative check for a DNSSEC item found Insecure: each of its records not in its
/// profile's forward zones (the DNSSEC candidates already leave those out).
pub fn admit_negative_in(
    tx: &Transaction<'_>,
    it: &DnssecItem,
    ctx: &DnssecContext,
    now: &str,
    seen_from: &str,
    sizes: &mut Sizes,
) -> rusqlite::Result<Admitted> {
    let Some(first) = ctx.records.first() else {
        return Ok(Admitted::Seen);
    };
    let flag = Flag {
        check: Check::Negative,
        qname: &it.qname,
        qtype: &it.qtype,
        rcode: &ctx.rcode,
        addrs: vec![],
        rec: first.clone(),
        carried: Some(ctx),
    };
    // Only after a validation, which waits for a synchronised clock.
    let r = admit_in(tx, &flag, now, Some(seen_from), sizes)?;
    if matches!(r, Admitted::Queued | Admitted::Joined) {
        for rec in ctx.records.iter().skip(1) {
            let f = Flag {
                rec: rec.clone(),
                addrs: vec![],
                carried: None,
                ..flag_ref(&flag)
            };
            admit_in(tx, &f, now, Some(seen_from), sizes)?;
        }
    }
    Ok(r)
}

fn flag_ref<'a>(f: &Flag<'a>) -> Flag<'a> {
    Flag {
        check: f.check,
        qname: f.qname,
        qtype: f.qtype,
        rcode: f.rcode,
        addrs: f.addrs.clone(),
        rec: f.rec.clone(),
        carried: f.carried,
    }
}

/// The sinkhole check's local flag on one record (module docs): its answer's addresses when it
/// is flagged.
pub fn sinkhole_candidate(
    c: &rusqlite::Connection,
    entries: &crate::entries::Entries,
    model: &Model,
    parts: &ConfigParts,
    r: &Rec,
    block_page: &[IpAddr],
) -> crate::entries::Result<Option<Vec<IpAddr>>> {
    let Some(addrs) = super::candidate::sinkhole_flag(r, block_page) else {
        return Ok(None);
    };
    if parts.in_forward_zone(r.profile.as_deref(), &r.qname) {
        return Ok(None);
    }
    if crate::psl::registrable_domain(&r.qname).is_none() {
        return Ok(None);
    }
    if crate::lookups::scope::in_bundle(c, entries, model, "lookup-exclude", &r.qname)? {
        return Ok(None);
    }
    Ok(Some(addrs))
}

/// What the resolver said.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ResolverAnswer {
    pub rcode: String,
    pub addrs: Vec<String>,
    pub ede: Vec<u16>,
    /// It returned data for the question (a usable RRset of the type, at the name or the end of
    /// its CNAME chain).
    pub data: bool,
    #[serde(skip)]
    pub wire: Vec<u8>,
}

/// The result of asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    Answer(ResolverAnswer),
    /// SERVFAIL, REFUSED, a filtering answer or an invalid one: no answer, never retried.
    NoAnswer(String, Option<ResolverAnswer>),
    /// A member that couldn't be reached, a timeout or a transport error: retried. How it failed
    /// teaches the shared client ([`super::group::Failure`]).
    Retry(String, Failure),
}

/// True when `m` holds an RRset of `qtype` at `qname` or at the end of its CNAME chain.
pub fn has_data(m: &Message, qname: &hickory_net::proto::rr::Name, qtype: RecordType) -> bool {
    let mut name = qname.to_lowercase();
    for _ in 0..16 {
        if m.answers
            .iter()
            .any(|r| r.name.to_lowercase() == name && r.record_type() == qtype)
        {
            return true;
        }
        match m.answers.iter().find_map(|r| match &r.data {
            RData::CNAME(t) if r.name.to_lowercase() == name => Some(t.0.to_lowercase()),
            _ => None,
        }) {
            Some(next) => name = next,
            None => return false,
        }
    }
    false
}

/// Asks one member of the cross-check's group about one name (module docs: the `dns` lookup
/// module's client path).
pub async fn ask(client: &dyn DnsServerClient, s: &DnsServer, qname: &str, qtype: &str) -> Asked {
    let (Ok(qn), Some(qt)) = (QName::from_text(qname), super::validator::parse_qtype(qtype)) else {
        return Asked::NoAnswer("the name or type can't be queried".into(), None);
    };
    let id = random_query_id();
    let params = QueryParams {
        id,
        cd: false,
        do_bit: false,
        pad: true,
    };
    let mut buf = [0u8; 600];
    let Ok(n) = write_query(&mut buf, qn.as_name(), u16::from(qt), class::IN, &params) else {
        return Asked::NoAnswer("cannot write the query".into(), None);
    };
    let wire = match client.query(s, &buf[..n], QUERY_TIMEOUT).await {
        Ok(w) => w,
        Err(DnsClientError::TooLarge) => {
            return Asked::NoAnswer("an answer over the size limit".into(), None);
        }
        Err(e @ DnsClientError::Connect(_)) => return Asked::Retry(e.to_string(), Failure::Unreachable),
        Err(e) => return Asked::Retry(e.to_string(), Failure::Request),
    };
    let sent = SentQuery {
        id,
        qname: qn.as_name(),
        qtype: u16::from(qt),
        qclass: class::IN,
    };
    let facts = match picket_wire::facts::lookup_answer_facts(&wire, &sent) {
        Ok(f) => f,
        Err(e) => return Asked::NoAnswer(format!("an invalid answer: {e:?}"), None),
    };
    let rcode_text = picket_wire::types::rcode_mnemonic(facts.rcode)
        .map(str::to_string)
        .unwrap_or_else(|| format!("RCODE{}", facts.rcode));
    let mut ans = ResolverAnswer {
        rcode: rcode_text,
        addrs: facts.addrs.iter().take(16).map(|a| a.to_string()).collect(),
        ede: facts.ede.iter().map(|e| e.code).collect(),
        data: false,
        wire: wire.clone(),
    };
    if ans.ede.iter().any(|c| matches!(c, 15..=17)) {
        return Asked::NoAnswer("a filtering answer".into(), Some(ans));
    }
    if facts.rcode != 0 && facts.rcode != 3 {
        let why = ans.rcode.clone();
        return Asked::NoAnswer(why, Some(ans));
    }
    ans.data = match qt {
        RecordType::A | RecordType::AAAA => !facts.addrs.is_empty(),
        _ => Message::from_vec(&wire)
            .ok()
            .zip(super::validator::parse_name(qname))
            .is_some_and(|(m, n)| has_data(&m, &n, qt)),
    };
    Asked::Answer(ans)
}

/// The verdict on one check: `agree`, `disagree` or `no_answer`.
pub fn judge(check: Check, asked: &Asked, block_page: &[IpAddr]) -> &'static str {
    match asked {
        Asked::Answer(a) => match check {
            Check::Negative => {
                if a.data {
                    "disagree"
                } else {
                    "agree"
                }
            }
            Check::Sinkhole => {
                let ips: Vec<IpAddr> = a.addrs.iter().filter_map(|s| s.parse().ok()).collect();
                if !ips.is_empty() && ips.iter().all(|ip| !sinkhole_ip(*ip, block_page)) {
                    "disagree"
                } else {
                    "agree"
                }
            }
        },
        Asked::NoAnswer(..) | Asked::Retry(..) => "no_answer",
    }
}

/// One queued item (its context is read again when it is applied: records may have joined).
struct Item {
    qname: String,
    qtype: String,
    check: Check,
    attempts: i64,
}

pub(super) struct Checks;

impl ItemQueue for Checks {
    fn wake(state: &SharedState) -> &tokio::sync::Notify {
        &state.dnssec.crosscheck.claims.wake
    }

    async fn turn(state: &SharedState) -> anyhow::Result<Duration> {
        if !state.dnssec.paused.load(std::sync::atomic::Ordering::Relaxed) {
            turn(state).await?;
        }
        Ok(super::TICK)
    }
}

/// One turn of the cross-check queue.
pub async fn turn(state: &SharedState) -> anyhow::Result<usize> {
    let settings = state.settings();
    let cc = settings.crosscheck.clone();
    let rt = &state.dnssec.crosscheck;
    let _turn = rt.turn.lock().await;
    rt.limiter.set_rate(cc.max_per_minute);
    let synced = state.clock.synced();
    // Items admitted before the clock was synchronised are stamped first (README §2 Clocks), so
    // they are due in this turn.
    super::restamp(state).await?;
    let now = state.clock.now();
    let window = settings.retention.query_logs.as_duration();
    let cutoff = crate::queues::expiry_cutoff(now, window);
    // Items older than the retention window are dropped and counted (once the wall clock is
    // synchronised: a drop can't be undone, README §2 Clocks), as is everything queued while the
    // cross-check is off (nothing is sent then).
    let clock = state.clock.clone();
    let coalesced = state.events.coalesced().clone();
    let dropped: Vec<String> = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            let rows: Vec<(String, String, String)> = {
                let sql = if !(cc.enabled && cc.group.is_some()) {
                    "SELECT qname, qtype, \"check\" FROM crosscheck_queue WHERE ?1 IS NOT NULL LIMIT 1000"
                } else if synced {
                    "SELECT qname, qtype, \"check\" FROM crosscheck_queue WHERE first_seen < ?1 AND stamped = 1 LIMIT 1000"
                } else {
                    "SELECT qname, qtype, \"check\" FROM crosscheck_queue WHERE ?1 IS NULL LIMIT 1000"
                };
                let mut st = tx.prepare(sql)?;
                st.query_map([&cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            for (n, t, _) in &rows {
                tx.execute(
                    "DELETE FROM crosscheck_queue WHERE qname = ?1 AND qtype = ?2",
                    params![n, t],
                )?;
            }
            // The counts commit with the drop (README §2 Restarts).
            let mut counts: Vec<_> = rows.iter().map(|(_, _, c)| count(c, "dropped")).collect();
            if !rows.is_empty() {
                let reason = if cc.enabled && cc.group.is_some() { DropReason::TooOld } else { DropReason::NoLongerApplies };
                counts.push(reason.metric("crosscheck", now, f64::from(u32::try_from(rows.len())?)));
            }
            crate::metrics::outbox::queue_in(&tx, &counts, &clock)?;
            tx.commit()?;
            // On the writer, right after the commit (`web::events` module docs).
            coalesced.dnssec_queued(&crate::web::events::DnssecQueuedEvent {
                dropped: rows.len() as u64,
                ..Default::default()
            });
            Ok::<_, anyhow::Error>(rows.into_iter().map(|(_, _, c)| c).collect())
        })
        .await?;
    if !dropped.is_empty() {
        flush_counts(state).await;
    }
    let cc = settings.crosscheck.clone();
    let group = state.config.refs().crosscheck.clone();
    let (true, Some(group), Some(client)) = (cc.enabled, group, state.dnssec.group.client()) else {
        return Ok(0);
    };
    // A group that is gone, too large or holds a plain member has no member to ask (validation
    // reports it); the items wait, and age out.
    if group.members.is_empty() {
        return Ok(0);
    }
    if !state.clock.synced() || state.scheduler.light.is_full() {
        return Ok(0);
    }
    let now_s = crate::util::ts(&now);
    let limit = turn_items(cc.max_per_minute);
    // Only stamped items (README §2 Clocks): one admitted before the wall clock was synchronised
    // waits until [`restamp_in`] gives it its times and its `crosscheck_seen` row, so its check
    // keeps the dedupe window (core.md §8) instead of running, and being forgotten, before.
    let items: Vec<Item> = state
        .db
        .read(move |c| {
            let mut st = c.prepare(
                "SELECT qname, qtype, \"check\", attempts FROM crosscheck_queue
                 WHERE stamped = 1 AND next_at <= ?1 ORDER BY next_at LIMIT ?2",
            )?;
            let rows = st.query_map(params![now_s, limit], |r| {
                Ok(Item {
                    qname: r.get(0)?,
                    qtype: r.get(1)?,
                    check: if r.get::<_, String>(2)? == "negative" {
                        Check::Negative
                    } else {
                        Check::Sinkhole
                    },
                    attempts: r.get(3)?,
                })
            })?;
            Ok::<_, anyhow::Error>(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await?;
    // One check at a time (core.md §8 Queue: `crosscheck.max_per_minute` limits the queries, and
    // work beyond it waits): its token is taken outside the light lane, so a wait holds no slot
    // and `job_ms` measures the query and its store, not the wait (core.md §3); then the query
    // and the store of its result, as one light-lane job. No check starts after the turn's
    // budget; the items left wait for the next turn.
    let started = tokio::time::Instant::now();
    let mut done = 0;
    for it in items {
        if started.elapsed() >= TURN_BUDGET {
            break;
        }
        tokio::select! {
            _ = state.shutdown.cancelled() => break,
            _ = rt.limiter.acquire() => {}
        }
        let (st, client, group) = (state.clone(), client.clone(), group.clone());
        let Ok(claim) = rt.claims.claim((it.qname.clone(), it.qtype.clone()), 1) else {
            break;
        };
        let job = claim.spawn(&state.scheduler.light, &["crosscheck"], move |_| {
            check_item(st, client, group, it)
        });
        let Some(h) = job else {
            break;
        };
        h.await.map_err(|e| anyhow::anyhow!("crosscheck job: {e}"))??;
        done += 1;
    }
    Ok(done)
}

/// One check of a turn, in the light lane: asks an independent member of the group and stores
/// the result. Nothing when the clock, the setting or the group changed since the turn
/// began (the next turn uses the new members).
async fn check_item(
    st: SharedState,
    client: Arc<dyn DnsServerClient>,
    group: CoreGroup,
    it: Item,
) -> anyhow::Result<()> {
    if !st.clock.synced()
        || !st.settings().crosscheck.enabled
        || st.config.refs().crosscheck.as_ref() != Some(&group)
    {
        return Ok(());
    }
    let ctx = queued_context(&st, &it).await?;
    let gc = &st.dnssec.group;
    let refs = st.config.refs();
    // The group, or the references, may have changed while the context was read: the item stays
    // queued for the next turn, with no attempt spent.
    if !refs.loaded || refs.crosscheck.as_ref() != Some(&group) {
        return Ok(());
    }
    let attempt = usize::try_from(it.attempts).unwrap_or(0);
    let picked = ctx.answered.independent_of(&refs).map(|answered| {
        gc.pick(&group, attempt, |m: &CoreMember| {
            !answered.iter().any(|f| f.shares(&m.identity))
        })
        .cloned()
    });
    let (asked, member) = match picked {
        Some(Some(member)) => {
            let asking = gc.asking();
            let asked = ask(client.as_ref(), &member.server, &it.qname, &it.qtype).await;
            record(gc, asking, &member, &asked);
            (asked, Some(member))
        }
        Some(None) => (Asked::NoAnswer(NOT_INDEPENDENT.into(), None), None),
        None => (Asked::NoAnswer(NOT_KNOWN.into(), None), None),
    };
    let by = AskedBy {
        group: group.id.clone(),
        member,
    };
    apply(&st, vec![(it, asked, by)]).await
}

/// The item's gathered context as queued now (empty when it is no longer queued).
async fn queued_context(st: &SharedState, it: &Item) -> anyhow::Result<Context> {
    let (q, t) = (it.qname.clone(), it.qtype.clone());
    st.db
        .read(move |c| {
            Ok::<_, anyhow::Error>(
                c.query_row(
                    "SELECT context_json FROM crosscheck_queue WHERE qname = ?1 AND qtype = ?2",
                    params![q, t],
                    |r| r.get::<_, Option<String>>(0),
                )
                .optional()?
                .map(|c| Context::parse(c.as_deref()))
                .unwrap_or_default(),
            )
        })
        .await
}

/// Why a check has no answer when no member of the group is independent of who answered.
const NOT_INDEPENDENT: &str =
    "no member of the cross-check's group is independent of the upstreams that answered";
/// Why a check has no answer when who answered isn't known in full.
const NOT_KNOWN: &str = "which upstreams answered isn't known in full (too many, or a group that is gone)";

/// Runs turns until nothing is due (tests).
pub async fn drain(state: &SharedState) -> anyhow::Result<usize> {
    let mut total = 0;
    for _ in 0..50 {
        let n = turn(state).await?;
        total += n;
        if n == 0 {
            break;
        }
    }
    Ok(total)
}

/// Which member of which group answered a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskedBy {
    pub group: String,
    /// `None` when no member could be asked (none independent of the answering group).
    pub member: Option<CoreMember>,
}

/// Applies checks' answers (one check's, as it ends). Each answer names the member that gave it,
/// from the snapshot its query used.
async fn apply(state: &SharedState, results: Vec<(Item, Asked, AskedBy)>) -> anyhow::Result<()> {
    let settings = state.settings();
    let total = u64::from(settings.alerts.evidence_total_mib) * 1024 * 1024;
    let now = state.clock.now();
    let alerts = state.alerts.clone();
    let st = state.clone();
    let (new, ch) = state
        .db
        .write(move |c| {
            let tx = c.transaction()?;
            // The references as of this commit (on the writer, after any config commit that
            // came first): an edit that committed while the result waited is judged too.
            let refs = st.config.refs();
            // Who answered and the block pages, judged from that one snapshot.
            let block_page = refs.block_page_ips.clone();
            let mut ch = Changes::default();
            let mut counts = Vec::new();
            let mut new: Vec<(i64, String)> = Vec::new();
            // Checks retried or ended (the `dnssec_queued` UI event, api.md §7: the queue view
            // changes without a DNSSEC result).
            let mut changed = crate::web::events::DnssecQueuedEvent::default();
            for (it, asked, by) in &results {
                if let Asked::Retry(..) = asked
                    && let Ok(attempt) = crate::queues::RetryBudget(MAX_ATTEMPTS).after_failure(it.attempts)
                {
                    let next = crate::util::ts(&(now + jiff::SignedDuration::try_from(backoff(attempt)).unwrap_or_default()));
                    tx.execute(
                        "UPDATE crosscheck_queue SET attempts = ?3, next_at = ?4 WHERE qname = ?1 AND qtype = ?2",
                        params![it.qname, it.qtype, attempt, next],
                    )?;
                    changed.crosscheck_retried += 1;
                    continue;
                }
                // Records that joined while it was asked. An item no longer queued stores
                // nothing.
                let Some(ctx) = tx
                    .query_row(
                        "SELECT context_json FROM crosscheck_queue WHERE qname = ?1 AND qtype = ?2",
                        params![it.qname, it.qtype],
                        |r| r.get::<_, Option<String>>(0),
                    )
                    .optional()?
                    .map(|c| Context::parse(c.as_deref()))
                else {
                    continue;
                };
                let unknown = Asked::NoAnswer(NOT_KNOWN.into(), None);
                let asked = match next_step(by, &ctx, &refs) {
                    Next::Retry(after) => {
                        tx.execute(
                            "UPDATE crosscheck_queue SET next_at = ?3 WHERE qname = ?1 AND qtype = ?2",
                            params![it.qname, it.qtype, crate::util::ts(&(now + after))],
                        )?;
                        changed.crosscheck_retried += 1;
                        continue;
                    }
                    Next::End { unknown: true } => &unknown,
                    Next::End { unknown: false } => asked,
                };
                tx.execute(
                    "DELETE FROM crosscheck_queue WHERE qname = ?1 AND qtype = ?2",
                    params![it.qname, it.qtype],
                )?;
                changed.crosscheck_ended += 1;
                if matches!(asked, Asked::Retry(..)) { counts.push(DropReason::Attempts.metric("crosscheck", now, 1.0)); }
                let result = judge(it.check, asked, &block_page);
                counts.push(count(it.check.as_str(), result));
                if result == "disagree"
                    && let Asked::Answer(a) = asked
                {
                    let d = Disagreement { it, answer: a, by, ctx: &ctx };
                    new.extend(raise_disagreement(&st, &alerts, &tx, &d, total, &mut ch)?);
                }
            }
            // The counts commit with the results (README §2 Restarts).
            crate::metrics::outbox::queue_in(&tx, &counts, &st.clock)?;
            tx.commit()?;
            alerts.committed(&ch);
            // On the writer, right after the commit (`web::events` module docs).
            st.events.coalesced().dnssec_queued(&changed);
            Ok::<_, anyhow::Error>((new, ch))
        })
        .await?;
    state.alerts.announce(ch);
    flush_counts(state).await;
    for (id, domain) in new {
        let st = state.clone();
        tokio::spawn(async move {
            let rule = crate::logs::evidence::EvidenceRule {
                domain,
                ..Default::default()
            };
            if let Err(e) = crate::logs::evidence::start(&st, id, rule).await {
                tracing::warn!(error = %format!("{e:#}"), alert = id, "upstream_disagrees evidence capture failed to start");
            }
        });
    }
    Ok(())
}

/// What becomes of an answered item, judged against the references as committed now.
enum Next {
    /// Checked again after this long.
    Retry(jiff::SignedDuration),
    /// Ends with its answer, or with no answer when who answered it isn't known (`unknown`).
    End { unknown: bool },
}

fn next_step(by: &AskedBy, ctx: &Context, refs: &crate::config::shared::Refs) -> Next {
    // Unread references (a publication that couldn't read them) can't judge who answered or
    // what a block page is: the item waits for them, unchanged.
    if !refs.loaded {
        return Next::Retry(jiff::SignedDuration::from_secs(30));
    }
    let shares = |v: &[crate::config::shared::Identity], m: &crate::config::shared::Identity| {
        v.iter().any(|f| f.shares(m))
    };
    match (&by.member, ctx.answered.independent_of(refs)) {
        // Nobody was asked (no member was independent then), but the group as committed now has
        // one: the item is checked again rather than ended with no answer.
        (None, Some(v))
            if refs
                .crosscheck
                .as_ref()
                .is_some_and(|g| g.members.iter().any(|m| !shares(&v, &m.identity))) =>
        {
            Next::Retry(jiff::SignedDuration::ZERO)
        }
        // Once who answered isn't known in full, it ends with none.
        (Some(_), None) => Next::End { unknown: true },
        // A record that joined while the query was out may have been answered by an upstream the
        // asked member isn't independent of: the item is checked again, by a member independent
        // of every upstream that answered it now (or ends with no answer if none is).
        (Some(m), Some(v)) if shares(&v, &m.identity) => Next::Retry(jiff::SignedDuration::ZERO),
        _ => Next::End { unknown: false },
    }
}

/// A check whose resolver disagreed with the upstream.
struct Disagreement<'a> {
    it: &'a Item,
    answer: &'a ResolverAnswer,
    by: &'a AskedBy,
    ctx: &'a Context,
}

/// Raises `upstream_disagrees` for a disagreement, one per registrable domain and upstream group,
/// with the resolver's answer as evidence (charged to the shared budget, `total`). Returns the
/// new alerts, with the domain their evidence capture follows.
fn raise_disagreement(
    st: &SharedState,
    alerts: &crate::alerts::Alerts,
    tx: &Transaction<'_>,
    d: &Disagreement<'_>,
    total: u64,
    ch: &mut Changes,
) -> anyhow::Result<Vec<(i64, String)>> {
    let (it, a, by, ctx) = (d.it, d.answer, d.by, d.ctx);
    let groups: Vec<String> = if ctx.groups.is_empty() {
        vec![String::new()]
    } else {
        ctx.groups.clone()
    };
    let domain = crate::psl::grouping_key(&it.qname);
    let server = by.member.as_ref().map(|m| {
        json!({
            "group": by.group, "upstream": m.upstream,
            "ip": m.server.ip, "port": m.server.port,
            "tls_host": m.server.tls_host, "operator": m.operator,
            "route": m.route(),
        })
    });
    // The member that answered is independent of every upstream that answered the item's
    // records ([`apply`] checks it again as the result is stored), so each group's alert stands.
    let mut new = Vec::new();
    for g in groups {
        let key = format!("upstream_disagrees:{domain}:{g}");
        let clients: Vec<String> = ctx
            .records
            .iter()
            .filter(|r| r.group.as_deref().unwrap_or("") == g)
            .map(|r| r.client.clone())
            .collect();
        let details = json!({
            "check": it.check.as_str(),
            "name": it.qname,
            "qtype": it.qtype,
            "domain": domain,
            "upstream_group": g,
            "upstream": {"rcode": ctx.rcode, "addresses": ctx.addrs},
            "resolver": {"rcode": a.rcode, "addresses": a.addrs, "ede": a.ede, "server": server},
            "edges": ctx.edges,
            "clients": clients,
        });
        let title = format!(
            "Upstream group {} answered {} {} {} where the cross-check resolver returned {}",
            crate::util::sanitize_for_message(&g, 64),
            crate::util::sanitize_for_message(&it.qname, 128),
            it.qtype,
            if it.check == Check::Negative {
                ctx.rcode.as_str()
            } else {
                "a sinkhole address"
            },
            if a.addrs.is_empty() {
                "data".to_string()
            } else {
                a.addrs.join(", ")
            }
        );
        // Keyed on (domain, group): the edge is where it was seen (none once several edges'
        // records raised it), no per-edge share.
        let spec = RaiseSpec::new(
            "upstream_disagrees",
            Severity::Warning,
            key.clone(),
            title,
            details,
        )
        .seen_on_edges(&ctx.edges);
        let rule = crate::logs::evidence::EvidenceRule {
            domain: domain.clone(),
            ..Default::default()
        };
        if let Some(id) = crate::logs::evidence::raise_security_with_rule_in(alerts, tx, &spec, &rule, ch)? {
            new.push((id, domain.clone()));
        }
        // The resolver's answer, beside the copied records and their answers, charged to the
        // shared evidence budget (core.md §9).
        let id: Option<i64> = tx
            .query_row("SELECT id FROM alerts WHERE dedupe_key = ?1", [&key], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(id) = id {
            let aid = format!("crosscheck:{}", &blake3::hash(&a.wire).to_hex()[..16]);
            st.analysis
                .capture
                .add_answer_in(tx, id, &aid, "crosscheck", &a.wire, total)?;
        }
    }
    Ok(new)
}

/// One queued cross-check of an unsigned answer (core.md §8 Cross-check; the DNSSEC page's
/// cross-check queue, `GET dnssec/queue`'s `crosscheck_items`, earliest due first). Each (qname,
/// qtype) is queued once, whichever check flagged it first; later flagged records join it.
#[derive(Clone, Debug, serde::Serialize, schemars::JsonSchema)]
pub struct CrosscheckQueueItem {
    /// The name the resolver is asked about.
    pub qname: String,
    pub qtype: String,
    /// The check that queued it: `negative` (an Insecure NXDOMAIN, SERVFAIL or A NODATA, after
    /// its DNSSEC result) or `sinkhole` (an allowed answer holding a sinkhole address, flagged at
    /// ingest).
    pub kind: String,
    /// Failed resolver queries so far (timeouts and transport errors); at the third the item ends
    /// as no answer.
    pub attempts: i64,
    /// When it is due: at once when queued, later after a failed query (backoff 30 s to 30 min).
    /// An item queued while core's wall clock wasn't synchronised waits, and its times are set
    /// once the clock is (README §2 Clocks).
    pub next_at: String,
    /// When it was queued (or stamped, for an item queued before the clock was synchronised).
    pub queued_at: String,
}

pub async fn queue_view(
    state: &SharedState,
    limit: usize,
) -> anyhow::Result<(Vec<CrosscheckQueueItem>, i64)> {
    state
        .db
        .read(move |c| {
            let total: i64 = c.query_row("SELECT count(*) FROM crosscheck_queue", [], |r| r.get(0))?;
            let mut st = c.prepare(
                "SELECT qname, qtype, \"check\", attempts, next_at, first_seen FROM crosscheck_queue ORDER BY next_at LIMIT ?1",
            )?;
            let rows = st.query_map([limit], |r| {
                Ok(CrosscheckQueueItem {
                    qname: r.get(0)?,
                    qtype: r.get(1)?,
                    kind: r.get(2)?,
                    attempts: r.get(3)?,
                    next_at: r.get(4)?,
                    queued_at: r.get(5)?,
                })
            })?;
            Ok::<_, anyhow::Error>((rows.collect::<rusqlite::Result<_>>()?, total))
        })
        .await
}

/// Moves queued metric increments to metrics.db (what fails here waits for the next flush).
async fn flush_counts(state: &SharedState) {
    if let Err(e) = crate::metrics::outbox::flush(state).await {
        tracing::warn!(error = %format!("{e:#}"), "cross-check counts wait in the metric outbox");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #11, #72: what a check's answer teaches the shared client. A timeout, a transport error
    /// or REFUSED passes the member over (the next query goes to the next member); an answer
    /// clears it; SERVFAIL changes nothing. The order itself is the shared client's
    /// (`group::tests`).
    #[tokio::test(start_paused = true)]
    async fn a_failed_member_moves_the_next_query_on() {
        use super::super::group::{GroupClient, tests::member};
        let group = CoreGroup {
            id: "checker".into(),
            members: vec![member("a"), member("b")],
        };
        let gc = GroupClient::default();
        let pick = |gc: &GroupClient| gc.pick(&group, 0, |_| true).map(|m| m.upstream.clone());
        assert_eq!(pick(&gc).as_deref(), Some("a"));
        record(
            &gc,
            gc.asking(),
            &group.members[0],
            &Asked::Retry("timeout".into(), Failure::Request),
        );
        assert_eq!(pick(&gc).as_deref(), Some("b"), "a is passed over");
        // SERVFAIL can be the member's verdict on the name: it clears nothing.
        record(
            &gc,
            gc.asking(),
            &group.members[0],
            &Asked::NoAnswer("SERVFAIL".into(), None),
        );
        assert_eq!(pick(&gc).as_deref(), Some("b"), "SERVFAIL clears nothing");
        record(
            &gc,
            gc.asking(),
            &group.members[0],
            &Asked::Answer(ResolverAnswer::default()),
        );
        assert_eq!(pick(&gc).as_deref(), Some("a"), "an answer clears it");
        let refused = ResolverAnswer {
            rcode: "REFUSED".into(),
            ..Default::default()
        };
        record(
            &gc,
            gc.asking(),
            &group.members[0],
            &Asked::NoAnswer("REFUSED".into(), Some(refused)),
        );
        assert_eq!(pick(&gc).as_deref(), Some("b"), "REFUSED passes it over too");
        // An item's retries go to the other members in turn.
        let gc = GroupClient::default();
        let by_attempt: Vec<String> = (0..3)
            .map(|a| gc.pick(&group, a, |_| true).unwrap().upstream.clone())
            .collect();
        assert_eq!(by_attempt, ["a", "b", "a"]);
    }

    #[test]
    fn judging() {
        let a = |addrs: &[&str], data: bool| {
            Asked::Answer(ResolverAnswer {
                rcode: "NOERROR".into(),
                addrs: addrs.iter().map(|s| s.to_string()).collect(),
                data,
                ..Default::default()
            })
        };
        assert_eq!(
            judge(Check::Negative, &a(&["93.184.216.34"], true), &[]),
            "disagree"
        );
        assert_eq!(
            judge(Check::Negative, &a(&[], false), &[]),
            "agree",
            "a CNAME plus NODATA from both agrees"
        );
        assert_eq!(
            judge(Check::Sinkhole, &a(&["93.184.216.34"], true), &[]),
            "disagree"
        );
        assert_eq!(judge(Check::Sinkhole, &a(&["0.0.0.0"], true), &[]), "agree");
        assert_eq!(judge(Check::Sinkhole, &a(&[], false), &[]), "agree");
        assert_eq!(
            judge(Check::Negative, &Asked::NoAnswer("SERVFAIL".into(), None), &[]),
            "no_answer"
        );
    }

    /// core.md §8 Queue (final check, round 3): a turn takes about a minute of queries.
    #[test]
    fn turns_follow_the_rate() {
        assert_eq!(turn_items(1), 1);
        assert_eq!(turn_items(10), 10);
        assert_eq!(turn_items(60), TURN_ITEMS);
        assert_eq!(turn_items(100_000), TURN_ITEMS);
    }

    #[test]
    fn backoff_range() {
        assert!((24..=36).contains(&backoff(1).as_secs()));
        assert!((1440..=2160).contains(&backoff(20).as_secs()));
    }
}
