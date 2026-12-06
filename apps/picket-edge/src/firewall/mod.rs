//! The firewall client (edge.md §9, edge-firewall.md §3–§5): the shadow map, and two connections to
//! picket-edge-helper over its Unix socket, each with at most one request in flight: **fast** for
//! `ensure` and `delete` only, **control** for `hello`, `apply`, `dump`, `status` and events.
//!
//! - **Ensure** ([`FwHook`], the data path's [`FirewallEnsure`]): per answer address,
//!   `fw_timeout = client_ttl + grace_s`. A key the shadow map holds until at least
//!   `desired − hysteresis` needs nothing; an absent or expired one is sent and its ack awaited
//!   (≤ `ack_wait_ms`, then `fw_ack_late`); one near expiry is refreshed fire-and-forget. Only ever
//!   extend: an `ensure` goes out only when the new expiry is later than the current one. An
//!   answer finding the key's `ensure` already out waits on that ack, and a longer expiry it wants
//!   follows as an extension once the ack lands.
//!   `per_device` keys are expanded across every address the client's MAC holds in the
//!   answer's family; `global` keys are the answer IP alone. Each client may hold at most a
//!   quarter of a set, keys whose `ensure` is still out included; over its share, or with the
//!   set full, the profile's `on_full` applies.
//! - **Confirm before answering** (#133, a profile's `firewall.confirm_before_answer`): where
//!   Picket's rules decide what the client reaches ([`FwClient::enforced_path`]), an answer
//!   leaves only once the helper has acked, for every key of every address that needs an entry,
//!   an expiry a second past the client's TTL for the answer (the whole seconds this and the
//!   kernel count in can be out by one; such a profile's entries are sent with that second on
//!   top of `grace_s`). A key the kernel is known to hold that long
//!   ([`shadow::Entry::held`]) needs nothing; any other is sent and awaited, an extension
//!   included, where other answers extend fire-and-forget. An address the client reaches
//!   without an entry (`always_reachable`, a local network, the edge's own) is never waited for
//!   more than any other answer's. A key that isn't admitted,
//!   that the helper refuses or can't be asked for, or that isn't acked within `ack_wait_ms`
//!   refuses the answer ([`FwOutcome::refusal`]: SERVFAIL), whatever `on_full` says. Nothing is
//!   taken back: the ops complete as for any answer, and a retry finds what was acked meanwhile.
//!   Other answers for the same key (a `global` key, a device between two profiles) join such a
//!   flight and wait for its ack as they do for any; they are never refused for it.
//! - **Batching:** with nothing in flight an op goes out at once; ops arriving meanwhile are
//!   coalesced (≤ 64, same kind, in order) into the next message.
//! - **Order:** an op that carries the shadow map's state goes into the fast queue while the map's
//!   lock is held, so the helper applies the ops for a key in the order the map changed and an
//!   older expiry never lands after a newer one. One the full queue refuses is failed (its key
//!   left unconfirmed, and marked so that no op still out vouches for it) only after the lock is
//!   released, and a reconcile follows once the queue has drained: an older op's ack may have
//!   confirmed the key meanwhile. Such reconciles keep `drop_reconcile_every` (30 s) apart: a
//!   reconcile's re-sends fill the queue themselves.
//! - **Every op completes in one place** (the fast task): an acked `ensure` from an answer goes
//!   into the shadow map there, so an answer dropped while it waits (a DoH stream reset) still
//!   leaves its key recorded and nothing stuck in flight. A key whose `ensure` failed (or whose
//!   set was recreated) is **unconfirmed**: answers treat it as absent, send `ensure` and wait,
//!   until one is acked. Nothing is taken into the shadow map before its ack.
//! - **Bulk re-sends** (a recreated set, the reconcile) go out with backpressure, a chunk (256)
//!   at a time, so they never overflow the fast queue; each key is confirmed by its own ack. Each
//!   chunk is built from the map as it is when it goes out: an `ensure` takes the key's current
//!   expiry (and is skipped for a key revoked or lapsed since), a `delete` is skipped for a key
//!   live again or with an answer's `ensure` out.
//! - **Startup** (edge-firewall.md §5): `hello` on both connections (protocol version checked:
//!   no `ensure` goes out on a connection that hasn't passed it; a mismatch on either connection
//!   makes the edge refuse to run, §4: see **Incompatible helper**), then a paged `dump` of
//!   the four timed sets seeds the shadow map (each expiry capped at now + the largest
//!   `ttl.max + grace_s`; a key an answer was acked for while the dump was out keeps what the
//!   map has), then, once the clock is synchronised, active IP allows from
//!   `allows.json` are re-sent where the kernel lacks them or holds them for less, then a
//!   reconcile. `apply` goes out once a config is active, and again after every reconnect.
//! - **Reconcile** every 10 minutes, and after every reconnect (ops may have failed, and a
//!   `rules_repaired` sent meanwhile is lost): missing or shorter kernel entries are ensured,
//!   unknown ones deleted (never adopted), longer ones ensured with the shadow map's expiry; a
//!   missing or shorter one is unconfirmed until its re-send is acked; keys
//!   changed after the dump began and differences within 5 s either way don't count (an entry the
//!   shadow map let lapse up to 5 s ago isn't unknown, nor one it holds for under 5 s more
//!   missing; pruning keeps a lapsed entry that long). Seeded entries count as unchanged, so the
//!   reconcile right after seeding trims entries over the cap. Any finding holds `fw_drift`.
//! - **Events:** `conditions` become the edge's conditions of the same names; `set_full` holds
//!   `fw_set_full`; `rules_repaired` re-sends every live key of each recreated set, each counting
//!   as absent until its own re-send is acked (and is logged as a `rules_repaired` event). An
//!   `ensure` queued before the event and acked after it may have gone into the set that is
//!   gone: its key stays unconfirmed and is sent again.
//! - **Address moves** (edge-firewall.md §1, edge.md §12): an address that moves to another MAC
//!   loses the old device's DNS grants and IP allows (the stored allow stops listing it) before
//!   the new owner's grants are backfilled, within its share and the set's room.
//! - **No helper:** a config with no firewall interfaces and no `unifi.redirect` runs without the
//!   helper: no connection, entries, seeding, reconcile or helper conditions. It replaces a config
//!   that used the helper only once the helper acks an `apply` with no interfaces. From the moment
//!   that `apply` is asked for, the running config's rules are held back ([`ReleaseHold`]): a
//!   re-apply still due (a wake taken late, a reconnect) can't put the jumps back behind it. If
//!   the empty `apply` fails, the running config's rules go out again.
//! - **Helper unreachable:** answers go out after `ack_wait_ms` (new IPs then hit the firewall,
//!   failing closed) and `helper_unreachable` holds while the helper can't be reached. It is
//!   temporary: the connections retry with backoff, a config still goes live after `seed_wait`
//!   ([`Seeding::Pending`]) and seeding happens once the helper answers.
//! - **Incompatible helper** (#69): the first connection whose `hello` shows another protocol
//!   version records why (once: the journal, a `helper_protocol_mismatch` event naming the
//!   connection) and ends its task, which as a critical task stops the edge. Waiting for the seed
//!   ends at once with [`Seeding::Incompatible`]: startup returns that error before binding
//!   anything ([`HelperIncompatible`]), and [`FwClient::prepare`] refuses the config, so a
//!   config that needs the helper never goes live and `ready_version` is never written
//!   ([`FwClient::incompatible`] guards that write too). A config without the helper never talks
//!   to it, so it runs whatever the helper speaks.

pub mod conn;
pub mod local_dst;
pub mod shadow;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use ipnet::IpNet;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use picket_api::edge_config::{EdgeConfig, FwGranularity, FwMode, ListenerProto, OnFull};
use picket_api::helper::{
    ApplyRequest, ApplyResponse, Conditions as HelperConditions, DeleteRequest, DumpRequest, DumpResponse,
    EnsureRequest, EnsureResponse, Frame, HelloRequest, HelloResponse, InterfaceMode, MAX_DUMP_LIMIT,
    MAX_TIMEOUT_S, PROTO_VERSION, RedirectCheck, RulesRepaired, SetFull, StatusResponse, error_code, kind,
    sets,
};
use picket_api::logs::event_kind;
use picket_api::session::{FwStats, condition_kind};
use picket_api::time::Timestamp;

use crate::allows::AllowsStore;
use crate::clock::Clock;
use crate::conditions::{Conditions, Source};
use crate::dns::interfaces::Interfaces;
use crate::dns::{FirewallEnsure, FwOutcome, FwRefusal, FwRequest};
use crate::edge::Edge;
use crate::hooks::{HelperProbe, HelperSeed, HelperSnapshot, SelfCheck};
use crate::logs::{LogProducer, fields};
use crate::neighbours::{Mac, NeighbourEvent, Neighbours};
use conn::{Conn, ConnError};
use local_dst::LocalNets;
use shadow::{FwKey, SetId, Shadow, owner_of, owner_of_mac};

/// Most ops coalesced into one `ensure` or `delete` (edge-firewall.md §3 "Batching").
pub const BATCH: usize = 64;
/// Ops queued for the fast connection (README §2 Bounded).
pub const QUEUE: usize = 16_384;
/// A client's share of a set: a quarter of `maxelem` (edge-firewall.md §2 "Share per client").
pub const SHARE: u32 = sets::MAXELEM / 4;
/// `fw_set_full` at 80 % of a set; cleared below 75 %.
const FULL_AT: f64 = 0.8;
const FULL_CLEAR: f64 = 0.75;
/// Expiry differences the reconcile ignores.
const RECONCILE_SLACK: u64 = 5;
/// Bulk re-sends (a recreated set, the reconcile) go out this many ops at a time, each chunk
/// acked before the next, leaving the fast queue to answers. A chunk takes its places in the
/// queue together, and while it waits for them an answer's op finds the queue full as soon as
/// fewer than a chunk's worth are free: a small chunk keeps that to a queue that nearly is.
const RESEND_CHUNK: usize = 256;

/// The helper conditions the edge forwards (edge-firewall.md §4).
pub const HELPER_KINDS: [&str; 5] = [
    condition_kind::REDIRECT_MISSING,
    condition_kind::UNIFI_CONFLICT,
    condition_kind::FW_LAYOUT_UNKNOWN,
    condition_kind::FW_CATCH_ALL,
    condition_kind::HELPER_DISABLED,
];

/// Knobs tests shorten.
#[derive(Clone, Debug)]
pub struct FwTuning {
    pub socket: PathBuf,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    /// An `apply` may wait for the xtables lock (5 s per step, twice per family) and the
    /// helper's own engine timeout.
    pub apply_timeout: Duration,
    pub reconnect: (Duration, Duration),
    pub reconcile_every: Duration,
    /// How long the helper may be unreachable before `helper_unreachable`.
    pub unreachable_after: Duration,
    /// How long a config waits for the shadow map's seeding before going live anyway.
    pub seed_wait: Duration,
    /// An IP allow's wait for the helper's ack (edge.md §12: ≤ 2 s).
    pub allow_ack: Duration,
    /// The least time between two reconciles asked for because the full fast queue refused ops.
    /// A reconcile's own re-sends fill the queue, and what it refuses meanwhile would ask for
    /// the next one at once.
    pub drop_reconcile_every: Duration,
}

impl Default for FwTuning {
    fn default() -> Self {
        Self {
            socket: PathBuf::from(picket_api::helper::DEFAULT_SOCKET),
            connect_timeout: Duration::from_secs(2),
            request_timeout: Duration::from_secs(10),
            apply_timeout: Duration::from_secs(130),
            reconnect: (Duration::from_millis(500), Duration::from_secs(10)),
            reconcile_every: Duration::from_secs(600),
            unreachable_after: Duration::from_secs(5),
            seed_wait: Duration::from_secs(5),
            allow_ack: Duration::from_secs(2),
            drop_reconcile_every: Duration::from_secs(30),
        }
    }
}

/// What the active config asks of the firewall.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub needed: bool,
    pub apply: ApplyRequest,
    pub modes: HashMap<String, FwMode>,
    pub exempt: Vec<IpNet>,
    pub always_reachable: Vec<IpNet>,
    /// The largest `ttl.max + grace_s` among the profiles: the cap on dumped expiries.
    pub cap_s: u64,
    /// The config is active (apply goes out).
    pub active: bool,
    pub redirect: bool,
    /// `firewall.ack_wait_ms`.
    pub ack_wait_ms: u32,
}

fn parse_nets(v: &[String]) -> Vec<IpNet> {
    v.iter()
        .take(picket_api::edge_limits::FIREWALL_NETS)
        .filter_map(|s| crate::dns::profiles::parse_range(s))
        .collect()
}

impl View {
    pub fn of(cfg: &EdgeConfig) -> View {
        let redirect = cfg.unifi.redirect.as_ref().map(|r| {
            // The `dns` listener covering the redirect interfaces gives the port (edge-firewall.md §4).
            let port = cfg
                .listeners
                .iter()
                .filter(|l| l.proto == ListenerProto::Dns)
                .filter(|l| l.interfaces.is_empty() || r.interfaces.iter().all(|i| l.interfaces.contains(i)))
                .find_map(|l| l.bind.parse::<std::net::SocketAddr>().ok().map(|a| a.port()))
                .unwrap_or(53);
            RedirectCheck {
                interfaces: r.interfaces.clone(),
                port,
                ipv6: r.ipv6,
            }
        });
        let cap_s = cfg
            .profiles
            .values()
            .map(|p| {
                // As [`FwClient::ensure`] sends them: a profile that confirms its entries holds
                // them a second longer.
                let grace = u64::from(p.firewall.grace_s) + u64::from(p.firewall.confirm_before_answer);
                u64::from(p.ttl.max.max(p.ttl.min)) + grace
            })
            .max()
            .unwrap_or(300 + 120);
        View {
            needed: cfg.needs_helper(),
            redirect: redirect.is_some(),
            apply: ApplyRequest {
                interfaces: cfg
                    .firewall
                    .interfaces
                    .iter()
                    .map(|i| InterfaceMode {
                        name: i.name.clone(),
                        mode: i.mode,
                    })
                    .collect(),
                always_reachable: cfg.firewall.always_reachable.clone(),
                exempt: cfg.firewall.exempt_sources.clone(),
                redirect,
            },
            modes: cfg
                .firewall
                .interfaces
                .iter()
                .map(|i| (i.name.clone(), i.mode))
                .collect(),
            exempt: parse_nets(&cfg.firewall.exempt_sources),
            always_reachable: parse_nets(&cfg.firewall.always_reachable),
            cap_s,
            active: false,
            ack_wait_ms: cfg.firewall.ack_wait_ms,
        }
    }
}

/// The helper's last report.
#[derive(Clone, Debug, Default)]
pub struct HelperState {
    pub connected: bool,
    pub rules_ok: bool,
    pub conditions: HelperConditions,
    /// `conditions.local_dst`, usable entries only; trusted only while `connected`.
    pub local_dst: LocalNets,
    pub pid: Option<u32>,
    pub helper_version: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    Ensure,
    Delete,
}

/// An op's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpResult {
    Ok,
    Failed(String),
    Unreachable,
}

struct Op {
    kind: OpKind,
    key: FwKey,
    timeout_s: u32,
    /// An answer's `ensure`: the entry the shadow map takes once it is acked, and its in-flight
    /// slot ends with it.
    record: Option<Record>,
    reply: Option<oneshot::Sender<OpResult>>,
    /// An `ensure`'s tag on the key's entry ([`Shadow::tag`]; 0: the map held no entry).
    tag: u16,
    /// How often the key's set had been recreated when the op was queued
    /// ([`FwClient::repairs`]).
    epoch: u32,
}

/// What an answer's `ensure` records once acked.
#[derive(Clone, Copy, Debug)]
struct Record {
    dns_exp: u64,
    dns_owner: Option<u64>,
    owner: u64,
    /// The expiry the `ensure` carries (seconds, monotonic).
    sent_exp: u64,
    /// The key counts against `owner`'s share and the set's room until settled
    /// ([`Shadow::reserve`]).
    reserved: bool,
}

/// An answer's `ensure` on its way: later answers for the key wait on the same ack.
#[derive(Clone, Debug)]
struct FlightResult {
    generation: u64,
    result: OpResult,
    /// The expiry the acked `ensure` carried: what the kernel holds the key until, at least.
    acked: u64,
}

/// How a profile's `confirm_before_answer` bears on one answer (#133). Worked out the first
/// time one of the answer's keys isn't known to be held, so the usual answer never asks.
enum Confirm {
    /// The profile doesn't ask for it.
    Off,
    /// Not worked out yet.
    Unknown,
    /// Picket's rules don't decide what the client reaches: the answer is treated as any other.
    Open,
    /// They do; the client's interface, when it is known ([`FwClient::enforced_path`]).
    Enforced(Option<Arc<str>>),
}

/// A key an answer waits on.
struct Wait {
    key: FwKey,
    /// The answer address the key is for, and its `client_ttl`.
    ip: IpAddr,
    ttl: u32,
    generation: u64,
    /// This answer sent the `ensure` (it counts in `fw.added`).
    mine: bool,
    rx: watch::Receiver<Option<FlightResult>>,
}

/// One answer at the ensure point.
struct Answer<'a> {
    req: &'a FwRequest<'a>,
    now: u64,
    grace: u64,
    owner: u64,
    mac: Option<Mac>,
    confirm: Confirm,
    waits: Vec<Wait>,
    /// What kept a key from being confirmed, by answer address. Empty for the usual answer.
    failed: Vec<(IpAddr, FwRefusal)>,
    /// The helper's own word for the first entry it refused.
    helper: Option<String>,
    added: u32,
}

impl Answer<'_> {
    /// Whether the answer must be confirmed before it leaves: the profile asks for it and
    /// Picket's rules decide what the client reaches.
    fn enforced(&mut self, c: &FwClient) -> bool {
        if matches!(self.confirm, Confirm::Unknown) {
            self.confirm = match c.enforced_path(&c.view.load(), self.req.client) {
                Some(iface) => Confirm::Enforced(iface),
                None => Confirm::Open,
            };
        }
        matches!(self.confirm, Confirm::Enforced(_))
    }

    /// How long the kernel must be known to hold a key for an answer served with `ttl`: the
    /// client's TTL and a second more, which the whole seconds of [`FwClient::now_s`] and of the
    /// kernel's timeouts can be out by. (A profile that confirms its entries sends them with
    /// that second on top of its grace, so an answer's own `ensure` reaches this far, and an
    /// entry acked for one answer covers the next one asked for as the first runs out when
    /// `grace_s` is at least that answer's TTL.)
    fn until(&self, ttl: u32) -> u64 {
        self.now + u64::from(ttl) + 1
    }

    /// Whether such an answer needs an entry for `ip` to be of use: the client couldn't reach
    /// it otherwise. Not the edge's own addresses or anything an allow couldn't name, nor a
    /// destination the rules let through anyway ([`FwClient::open_dst`]; the last snapshot of
    /// UniFi's local networks keeps counting while the helper is away, so answers for the LAN
    /// aren't refused for its outage).
    fn requires(&mut self, c: &FwClient, ip: IpAddr) -> bool {
        if !self.enforced(c) || !crate::bypass::allowable_ip(ip, &c.interfaces) {
            return false;
        }
        match &self.confirm {
            Confirm::Enforced(iface) => !c.open_dst(&c.view.load(), iface, ip, true),
            _ => false,
        }
    }
}

struct Flight {
    tx: watch::Sender<Option<FlightResult>>,
    /// The latest DNS expiry an answer waiting on it wants: the entry gets it once the ack lands
    /// (an extension follows when the `ensure` carried less; edge-firewall.md §3).
    want: u64,
    dns_owner: Option<u64>,
    revoked: bool,
    correct: bool,
    owner: u64,
    reserved: bool,
    generation: u64,
}

/// Ops queued while the shadow map's lock is held, so their order in the fast queue follows the
/// map's changes (edge-firewall.md §3 "only ever extend": an older expiry never lands after a
/// newer one), and each `ensure` the queue takes leaves its tag on the key's entry
/// ([`Shadow::tag`]). One the full queue refuses takes no tag: its entry is marked as refused
/// ([`Shadow::refused`]). A refused op is failed when the outbox is dropped, after the lock is
/// released (completing an op takes that lock): declare the outbox before taking the lock, so
/// that a panic in between still fails those ops and none is left with an answer waiting on it.
struct Outbox<'a> {
    c: &'a FwClient,
    failed: Vec<Op>,
}

impl<'a> Outbox<'a> {
    fn new(c: &'a FwClient) -> Self {
        Self {
            c,
            failed: Vec::new(),
        }
    }

    fn send(&mut self, op: Op) {
        if let Err(e) = self.c.fast_tx.try_send(op) {
            self.refuse(match e {
                mpsc::error::TrySendError::Full(o) | mpsc::error::TrySendError::Closed(o) => o,
            });
        }
    }

    fn refuse(&mut self, op: Op) {
        self.c.dropped_ops.fetch_add(1, Relaxed);
        self.failed.push(op);
    }

    /// Queues `op`. An `ensure` takes its place in the queue first and its tag second, so only
    /// ops that are in the queue use tags up; one the queue has no room for marks the entry
    /// instead.
    fn push(&mut self, sh: &mut Shadow, mut op: Op) {
        if op.kind != OpKind::Ensure {
            return self.send(op);
        }
        match self.c.fast_tx.try_reserve() {
            Ok(place) => {
                op.tag = sh.tag(&op.key);
                op.epoch = self.c.repairs(op.key.set);
                place.send(op);
            }
            Err(_) => {
                sh.refused(&op.key);
                self.refuse(op);
            }
        }
    }

    fn ensure(&mut self, sh: &mut Shadow, key: FwKey, secs: u64) {
        let t = timeout_s(secs);
        self.push(sh, FwClient::op(OpKind::Ensure, key, t, None));
    }

    fn delete(&mut self, key: FwKey) {
        self.send(FwClient::op(OpKind::Delete, key, 1, None));
    }

    /// Fails what the queue refused (call with the shadow lock released).
    fn finish(self) {}
}

impl Drop for Outbox<'_> {
    fn drop(&mut self) {
        if self.failed.is_empty() {
            return;
        }
        // The kernel missed these while ops queued before them may still be acked (and confirm
        // their keys): a reconcile compares the two once the queue has drained.
        self.c.dropped.store(true, Relaxed);
        for op in std::mem::take(&mut self.failed) {
            self.c.complete(op, &OpResult::Unreachable);
        }
    }
}

type CtlReply = oneshot::Sender<Result<serde_json::Value, ConnError>>;

struct CtlReq {
    kind: &'static str,
    data: serde_json::Value,
    timeout: Duration,
    reply: CtlReply,
}

/// The firewall client.
pub struct FwClient {
    pub tuning: FwTuning,
    base: Instant,
    shadow: Mutex<Shadow>,
    /// Keys an answer's `ensure` is out for: later answers wait on the same ack. Locked after
    /// the shadow map when both are held.
    inflight: Mutex<HashMap<FwKey, Flight>>,
    view: ArcSwap<View>,
    needed: AtomicBool,
    wake: Notify,
    fast_tx: mpsc::Sender<Op>,
    fast_rx: Mutex<Option<mpsc::Receiver<Op>>>,
    ctl_tx: mpsc::Sender<CtlReq>,
    ctl_rx: Mutex<Option<mpsc::Receiver<CtlReq>>>,
    pub state: ArcSwap<HelperState>,
    rejects: AtomicU64,
    mon_rejects: AtomicU64,
    seeded: AtomicBool,
    /// The fast connection's first `hello` matched: with `seeded`, startup may count the helper
    /// as seeded (a mismatch there must stop startup whichever connection answers first).
    fast_hello: AtomicBool,
    /// The fast connection is up (its `hello` matched and it hasn't failed since): an answer
    /// that must be confirmed doesn't wait for acks while it isn't.
    fast_up: AtomicBool,
    /// The fast queue refused ops since a reconcile was last asked for on their account.
    dropped: AtomicBool,
    seed_done: Notify,
    reconcile_now: Notify,
    /// Reconciles asked for ([`Self::reconcile_soon`], the periodic one too), and the count as
    /// it stood when the last finished pass began. Equal: every pass asked for has run, and
    /// none runs until the next is asked for.
    reconcile_asked: AtomicU64,
    reconcile_served: AtomicU64,
    /// How often each timed set was reported recreated (`rules_repaired`), by [`SetId::index`].
    /// An `ensure` queued before a recreation and acked after it may have gone into the set
    /// that is gone ([`Self::complete`]).
    repairs: [AtomicU32; 4],
    apply_now: Notify,
    /// A config without the helper is taking over ([`ReleaseHold`]): the running config's rules
    /// don't go to the helper again.
    releasing: AtomicBool,
    /// When the helper became unreachable (while needed), ms since `base`; 0: reachable.
    down_since: AtomicU64,
    full_event: Mutex<HashMap<SetId, Instant>>,
    /// The device each address was last seen with ([`Self::owner_mac`]): kept while the address
    /// is out of the neighbour table. Locked last (after the shadow map and `inflight`).
    addr_owner: Mutex<HashMap<IpAddr, Mac>>,
    neighbours: Arc<Neighbours>,
    interfaces: Arc<Interfaces>,
    conditions: Arc<Conditions>,
    logs: LogProducer,
    clock: Arc<Clock>,
    allows: Arc<AllowsStore>,
    dropped_ops: AtomicU64,
    /// The helper speaks another protocol (edge-firewall.md §4): nothing goes to it.
    mismatch: AtomicBool,
    /// Why, as the first connection to see it put it.
    mismatch_reason: Mutex<Option<String>>,
}

/// What waiting for the shadow map's seed came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seeding {
    Seeded,
    /// Not within `seed_wait`: the helper is unreachable or slow, which is temporary; seeding
    /// happens once it answers.
    Pending,
    /// The helper speaks another protocol: the edge refuses to run (edge-firewall.md §4).
    Incompatible(String),
}

/// Startup's seed found the helper speaking another protocol (#69): the edge refuses to start.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct HelperIncompatible(pub String);

/// Holds back the running config's `apply` while a config without the helper takes over
/// ([`FwClient::prepare`]). The control session re-sends the running rules whenever its `apply`
/// is due again (a wake from [`FwClient::config_active`] it took late, a new connection); one
/// sent after the helper acked the empty `apply`, and before the helper stops being needed,
/// would put the jumps back with nothing left to remove them. Dropped without
/// [`ReleaseHold::done`] (the empty `apply` failed, or the activation was abandoned), the running
/// rules are due again: the helper may have taken the empty `apply` all the same.
struct ReleaseHold<'a> {
    c: &'a FwClient,
    done: bool,
}

impl<'a> ReleaseHold<'a> {
    fn new(c: &'a FwClient) -> Self {
        c.releasing.store(true, Relaxed);
        Self { c, done: false }
    }

    /// The helper isn't needed any more: nothing is held back, nothing is due.
    fn done(mut self) {
        self.done = true;
    }
}

impl Drop for ReleaseHold<'_> {
    fn drop(&mut self) {
        self.c.releasing.store(false, Relaxed);
        if !self.done {
            self.c.apply_now.notify_one();
        }
    }
}

impl FwClient {
    pub fn new(
        tuning: FwTuning,
        neighbours: Arc<Neighbours>,
        interfaces: Arc<Interfaces>,
        conditions: Arc<Conditions>,
        logs: LogProducer,
        clock: Arc<Clock>,
        allows: Arc<AllowsStore>,
    ) -> Arc<Self> {
        let (ftx, frx) = mpsc::channel(QUEUE);
        let (ctx, crx) = mpsc::channel(64);
        Arc::new(Self {
            tuning,
            base: Instant::now(),
            shadow: Mutex::new(Shadow::default()),
            inflight: Mutex::new(HashMap::new()),
            view: ArcSwap::from_pointee(View::default()),
            needed: AtomicBool::new(false),
            wake: Notify::new(),
            fast_tx: ftx,
            fast_rx: Mutex::new(Some(frx)),
            ctl_tx: ctx,
            ctl_rx: Mutex::new(Some(crx)),
            state: ArcSwap::from_pointee(HelperState::default()),
            rejects: AtomicU64::new(0),
            mon_rejects: AtomicU64::new(0),
            seeded: AtomicBool::new(false),
            fast_hello: AtomicBool::new(false),
            fast_up: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
            seed_done: Notify::new(),
            reconcile_now: Notify::new(),
            reconcile_asked: AtomicU64::new(0),
            reconcile_served: AtomicU64::new(0),
            repairs: Default::default(),
            apply_now: Notify::new(),
            releasing: AtomicBool::new(false),
            down_since: AtomicU64::new(0),
            full_event: Mutex::new(HashMap::new()),
            addr_owner: Mutex::new(HashMap::new()),
            neighbours,
            interfaces,
            conditions,
            logs,
            clock,
            allows,
            dropped_ops: AtomicU64::new(0),
            mismatch: AtomicBool::new(false),
            mismatch_reason: Mutex::new(None),
        })
    }

    /// Seconds since start on the monotonic clock, from 1 (a seeded entry's `changed` of 0 is
    /// before any reconcile).
    pub fn now_s(&self) -> u64 {
        self.base.elapsed().as_secs() + 1
    }

    fn ms(&self) -> u64 {
        picket_api::duration::as_millis_u64(self.base.elapsed())
    }

    fn repairs(&self, set: SetId) -> u32 {
        self.repairs[set.index()].load(Relaxed)
    }

    /// Asks the control session for a reconcile pass that begins after this call.
    fn reconcile_soon(&self) {
        self.reconcile_asked.fetch_add(1, Relaxed);
        self.reconcile_now.notify_one();
    }

    /// A pass was asked for since the last finished one began.
    fn reconcile_due(&self) -> bool {
        self.reconcile_served.load(Relaxed) < self.reconcile_asked.load(Relaxed)
    }

    fn shadow(&self) -> std::sync::MutexGuard<'_, Shadow> {
        self.shadow.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn inflight(&self) -> std::sync::MutexGuard<'_, HashMap<FwKey, Flight>> {
        self.inflight.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Whether the running config needs the helper.
    pub fn needed(&self) -> bool {
        self.needed.load(Relaxed)
    }

    pub fn view(&self) -> Arc<View> {
        self.view.load_full()
    }

    /// The shadow map's live expiry for `k`, if any (tests, the extension's PTR probe).
    pub fn live_exp(&self, k: &FwKey) -> Option<u64> {
        let now = self.now_s();
        self.shadow().live(k, now).map(|e| e.exp())
    }

    /// Live keys in the shadow map (tests, `status`).
    pub fn live_count(&self) -> usize {
        let now = self.now_s();
        self.shadow().map.values().filter(|e| e.exp() > now).count()
    }

    /// Live keys the kernel may lack (tests).
    pub fn unconfirmed_count(&self) -> usize {
        let now = self.now_s();
        self.shadow()
            .map
            .values()
            .filter(|e| e.exp() > now && e.unconfirmed)
            .count()
    }

    fn set_needed(&self, on: bool) {
        if self.needed.swap(on, Relaxed) != on {
            if !on {
                self.down_since.store(0, Relaxed);
                self.conditions.clear(condition_kind::HELPER_UNREACHABLE, None);
                self.conditions.sync_kinds(Source::Helper, &HELPER_KINDS, &[]);
                for s in SetId::ALL {
                    self.conditions.clear(condition_kind::FW_SET_FULL, Some(s.name()));
                }
                self.conditions.clear(condition_kind::FW_DRIFT, None);
            }
            self.wake.notify_waiters();
        }
    }

    // ------------------------------------------------------------------------------------------
    // Config and startup

    /// Before a config goes live (edge.md §3 step 2, §9).
    pub async fn prepare(&self, cfg: &EdgeConfig) -> Result<(), String> {
        if cfg.needs_helper() {
            // The running config's rules stay in force (and are what a reconnect re-applies)
            // until this one is active; with none running, this config's view serves seeding.
            if !self.view.load().active || !self.needed() {
                self.view.store(Arc::new(View::of(cfg)));
            }
            self.set_needed(true);
            return match self.wait_seeded().await {
                Seeding::Incompatible(reason) => Err(reason),
                Seeding::Seeded | Seeding::Pending => Ok(()),
            };
        }
        if !self.needed() {
            self.view.store(Arc::new(View::of(cfg)));
            return Ok(());
        }
        // From a helper config to one without: the helper must ack an `apply` with no
        // interfaces first (edge.md §9), so no jump is left behind, and the running config's
        // rules must not follow it.
        let hold = ReleaseHold::new(self);
        let empty = ApplyRequest::default();
        match self
            .control(
                kind::APPLY,
                serde_json::to_value(&empty).unwrap_or_default(),
                self.tuning.apply_timeout,
            )
            .await
        {
            Ok(v) => {
                let r: ApplyResponse = serde_json::from_value(v).unwrap_or_default();
                if !r.ok {
                    return Err("the helper didn't take the apply with no interfaces".into());
                }
                self.view.store(Arc::new(View::of(cfg)));
                self.set_needed(false);
                hold.done();
                Ok(())
            }
            Err(e) => Err(format!("removing the firewall rules first: {e}")),
        }
    }

    /// Once a config is active: its rules go to the helper (`apply`), now and after reconnects.
    pub fn config_active(&self, cfg: &EdgeConfig) {
        let mut v = View::of(cfg);
        v.active = true;
        let needed = v.needed;
        self.view.store(Arc::new(v));
        self.set_needed(needed);
        if needed {
            self.apply_now.notify_one();
        }
    }

    /// Waits up to `seed_wait` for the seed; an incompatible helper ends the wait at once.
    async fn wait_seeded(&self) -> Seeding {
        let deadline = tokio::time::Instant::now() + self.tuning.seed_wait;
        loop {
            let n = self.seed_done.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if let Some(s) = self.seeding() {
                return s;
            }
            // One connection's news may leave the other's outstanding: wait on, to the deadline.
            if tokio::time::timeout_at(deadline, n).await.is_err() {
                return self.seeding().unwrap_or(Seeding::Pending);
            }
        }
    }

    /// Incompatible (which wins), seeded once both connections' first `hello` matched and the
    /// control connection's seed finished, or neither yet.
    fn seeding(&self) -> Option<Seeding> {
        if let Some(reason) = self.incompatible() {
            return Some(Seeding::Incompatible(reason));
        }
        (self.seeded.load(Relaxed) && self.fast_hello.load(Relaxed)).then_some(Seeding::Seeded)
    }

    /// Why the helper is incompatible, once a connection found it speaking another protocol.
    pub fn incompatible(&self) -> Option<String> {
        if !self.mismatch.load(Relaxed) {
            return None;
        }
        let r = self
            .mismatch_reason
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        Some(r.unwrap_or_else(|| "picket-edge-helper speaks another protocol".into()))
    }

    /// A `hello` on `connection` answered with another protocol version: the first to see it
    /// records the reason, logs it and emits `helper_protocol_mismatch`; seed waiters wake.
    /// Returns the recorded reason.
    fn note_mismatch(&self, hello: &HelloResponse, connection: &'static str) -> String {
        let reason = {
            let mut g = self.mismatch_reason.lock().unwrap_or_else(|p| p.into_inner());
            if g.is_none() {
                let helper_version = crate::diag::truncate(&hello.helper_version, 64);
                let msg = format!(
                    "picket-edge-helper {helper_version} speaks protocol {} (this edge: {PROTO_VERSION}); refusing to run",
                    hello.proto_version
                );
                tracing::error!("{msg} (seen on the {connection} connection)");
                self.logs.event(
                    event_kind::HELPER_PROTOCOL_MISMATCH,
                    fields(&[
                        ("helper_proto", hello.proto_version.into()),
                        ("edge_proto", PROTO_VERSION.into()),
                        ("helper_version", helper_version.into()),
                        ("connection", connection.into()),
                    ]),
                );
                *g = Some(msg);
            }
            g.clone().unwrap_or_default()
        };
        self.mismatch.store(true, Relaxed);
        self.seed_done.notify_waiters();
        reason
    }

    // ------------------------------------------------------------------------------------------
    // Control requests

    async fn control(
        &self,
        kind_: &'static str,
        data: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value, ConnError> {
        if !self.needed() && kind_ != kind::APPLY {
            return Err(ConnError::Io("no helper in use".into()));
        }
        let (tx, rx) = oneshot::channel();
        self.ctl_tx
            .try_send(CtlReq {
                kind: kind_,
                data,
                timeout,
                reply: tx,
            })
            .map_err(|_| ConnError::Io("control queue full".into()))?;
        match tokio::time::timeout(timeout + self.tuning.connect_timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(ConnError::Io("control connection dropped the request".into())),
            Err(_) => Err(ConnError::Io(format!("no response to {kind_} in time"))),
        }
    }

    // ------------------------------------------------------------------------------------------
    // Ops

    fn op(kind_: OpKind, key: FwKey, timeout_s: u32, reply: Option<oneshot::Sender<OpResult>>) -> Op {
        Op {
            kind: kind_,
            key,
            timeout_s: timeout_s.clamp(1, MAX_TIMEOUT_S),
            record: None,
            reply,
            tag: 0,
            epoch: 0,
        }
    }

    /// An op's outcome, wherever it ends (acked, refused, the helper unreachable, the queue
    /// full): an acked `ensure` confirms its key (and records an answer's entry, extended to the
    /// longest expiry the answers waiting on it want), a failed one leaves the key unconfirmed;
    /// an answer's in-flight slot and share reservation end with its result. An acked `ensure`
    /// that is the last one queued for its key clears the entry's tag ([`Shadow::settle`]).
    /// One queued before its set was recreated may have gone into the set that is gone (the
    /// helper says so on the other connection): its ack records the entry as any ack does, but
    /// the key stays unconfirmed and is sent again.
    /// Never call it with the shadow map's lock held.
    fn complete(&self, op: Op, res: &OpResult) {
        let mut result = res.clone();
        let mut follow = Outbox::new(self);
        if op.kind == OpKind::Ensure {
            let now = self.now_s();
            let mut sh = self.shadow();
            let repaired = op.epoch != self.repairs(op.key.set);
            if *res == OpResult::Ok && !repaired {
                sh.settle(&op.key, op.tag);
            }
            let mut flight = match op.record {
                Some(_) => self.inflight().remove(&op.key),
                None => None,
            };
            let reserved = op
                .record
                .is_some_and(|r| flight.as_ref().map_or(r.reserved, |f| f.reserved));
            if let Some(r) = op.record
                && reserved
            {
                sh.release(flight.as_ref().map_or(r.owner, |f| f.owner), op.key.set);
            }
            let mut confirmed = *res == OpResult::Ok;
            if confirmed && let Some(r) = op.record {
                let want = flight.as_ref().map_or(r.dns_exp, |f| f.want);
                let mut dns_owner = flight.as_ref().map_or(r.dns_owner, |f| f.dns_owner);
                let revoked = flight.as_ref().is_some_and(|f| f.revoked);
                let current = op.key.src.and_then(|ip| self.owner_mac(&ip));
                let mut stale = revoked;
                if let (Some(ip), Some(mac)) = (op.key.src, current) {
                    let owner = owner_of_mac(&mac);
                    let mut known = self.addr_owner.lock().unwrap_or_else(|p| p.into_inner());
                    if dns_owner.is_none() && !revoked && known.get(&ip).is_none_or(|old| *old == mac) {
                        dns_owner = Some(owner); // first discovery of an address-scoped request
                    }
                    stale |= dns_owner != Some(owner);
                    if !stale {
                        known.insert(ip, mac);
                    }
                }
                // An unreserved flight relied on the map's charge for the key. If that entry went
                // away (or lapsed under another owner) while the ensure was out, recording it
                // would charge the key again without a room check.
                let acct = flight.as_ref().map_or(r.owner, |f| f.owner);
                let no_room = !reserved
                    && match sh.get(&op.key) {
                        None => !sh.room(acct, op.key.set, 1),
                        // The lapsed entry keeps its slot; only the charge moves.
                        Some(e) => e.exp() <= now && e.owner != acct && !sh.share_room(acct, op.key.set, 1),
                    };
                if stale {
                    confirmed = false;
                    result = OpResult::Failed("address_changed".into());
                    if let Some(mac) = current {
                        self.reconcile_key(&mut sh, &mut follow, op.key, mac, false, true);
                    } else {
                        if let Some(e) = sh.get(&op.key).copied()
                            && e.dns_owner == dns_owner
                        {
                            sh.set_exps(&op.key, 0, None, e.allow_exp, e.allow_owner, now);
                        }
                        if let Some(secs) = sh.live(&op.key, now).map(|e| e.exp() - now) {
                            follow.ensure(&mut sh, op.key, secs);
                        } else {
                            sh.remove(&op.key);
                            follow.delete(op.key);
                        }
                    }
                } else if no_room {
                    confirmed = false;
                    result = OpResult::Failed("set_full".into());
                    sh.remove(&op.key);
                    follow.delete(op.key);
                } else {
                    if let Some(mac) = current
                        && op.key.src.is_some()
                    {
                        sh.grant(mac, op.key.set, op.key.dst, want);
                    }
                    sh.upsert_dns(
                        op.key,
                        want,
                        flight.as_ref().map_or(r.owner, |f| f.owner),
                        dns_owner,
                        now,
                    );
                    let exp = sh.get(&op.key).map_or(want, |e| e.exp());
                    let secs = exp.saturating_sub(now).max(1);
                    // Only a takeover (a new generation) follows a move's delete; a first-discovery
                    // adoption needs no more than the plain follow-up below.
                    if let Some(mut f) = flight.take_if(|f| f.correct && f.generation != 0) {
                        // A move queued a delete while this op awaited its ack, and a fresh
                        // current-owner request replaced the revoked flight: the correction
                        // follows the delete even if the expiry matches. The flight's waiters
                        // are settled by the correction's own ack, not this one, so a refused
                        // correction can't report success; the key stays unconfirmed (later
                        // answers join the flight) until then.
                        f.correct = false;
                        f.reserved = false; // the map counts the key now
                        f.want = want;
                        f.dns_owner = dns_owner;
                        let mut fix = Self::op(OpKind::Ensure, op.key, timeout_s(secs), None);
                        fix.record = Some(Record {
                            dns_exp: want,
                            dns_owner,
                            owner: f.owner,
                            sent_exp: exp,
                            reserved: false,
                        });
                        self.inflight().insert(op.key, f);
                        follow.push(&mut sh, fix);
                        confirmed = false;
                    } else if exp != r.sent_exp
                        || r.dns_owner != dns_owner
                        || flight.as_ref().is_some_and(|f| f.correct)
                    {
                        follow.ensure(&mut sh, op.key, secs);
                        if !follow.failed.is_empty() {
                            confirmed = false;
                            result = OpResult::Unreachable;
                        }
                    }
                }
            }
            if confirmed && repaired {
                confirmed = false;
                if let Some(secs) = sh.live(&op.key, now).map(|e| e.exp() - now) {
                    follow.ensure(&mut sh, op.key, secs);
                }
            }
            if confirmed {
                sh.confirm(&op.key);
            } else {
                sh.unconfirm(&op.key);
            }
            drop(sh);
            follow.finish();
            if let Some(f) = flight {
                f.tx.send_replace(Some(FlightResult {
                    generation: f.generation,
                    result: result.clone(),
                    // Nothing is vouched for by an ack from before the set was recreated.
                    acked: op.record.filter(|_| !repaired).map_or(0, |r| r.sent_exp),
                }));
            }
        } else {
            follow.finish();
        }
        if let Some(r) = op.reply {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = r.send(result);
        }
    }

    /// Waits until `deadline` for each reply (`None`: no ack in time).
    async fn wait_acks(
        rxs: Vec<oneshot::Receiver<OpResult>>,
        deadline: tokio::time::Instant,
    ) -> Vec<Option<OpResult>> {
        let mut out = Vec::with_capacity(rxs.len());
        for rx in rxs {
            match tokio::time::timeout_at(deadline, rx).await {
                Ok(Ok(r)) => out.push(Some(r)),
                Ok(Err(_)) => out.push(Some(OpResult::Unreachable)),
                Err(_) => out.push(None),
            }
        }
        out
    }

    /// Sends many ops with backpressure, [`RESEND_CHUNK`] at a time, each chunk's acks awaited
    /// before the next goes out (a recreated set, the reconcile): bounded in the queue, and each
    /// key confirmed by its own ack. Each chunk is built from the shadow map as it is when it
    /// goes out, under its lock (edge-firewall.md §3 "Set being refilled", "Reconcile"): an
    /// `ensure` carries the key's current expiry and is skipped when the key was revoked or
    /// lapsed since, so a later chunk never shortens what an answer extended or reopens what a
    /// revoke closed; a `delete` is skipped when the key is live again or an answer's `ensure`
    /// for it is out. Returns the ops sent that weren't acked.
    async fn send_bulk(&self, ops: Vec<(OpKind, FwKey)>) -> usize {
        let mut failed = 0usize;
        for chunk in ops.chunks(RESEND_CHUNK) {
            let Ok(permits) = self.fast_tx.reserve_many(chunk.len()).await else {
                return failed + chunk.len();
            };
            let mut rxs = Vec::with_capacity(chunk.len());
            {
                let now = self.now_s();
                let mut sh = self.shadow();
                let inf = self.inflight();
                for (&(kind_, key), permit) in chunk.iter().zip(permits) {
                    let t = match kind_ {
                        OpKind::Ensure => match sh.live(&key, now) {
                            Some(e) => timeout_s((e.exp() - now).max(1)),
                            None => continue,
                        },
                        OpKind::Delete => {
                            if sh.live(&key, now).is_some() || inf.contains_key(&key) {
                                continue;
                            }
                            1
                        }
                    };
                    let (tx, rx) = oneshot::channel();
                    let mut op = Self::op(kind_, key, t, Some(tx));
                    if kind_ == OpKind::Ensure {
                        op.tag = sh.tag(&key);
                        op.epoch = self.repairs(key.set);
                    }
                    permit.send(op);
                    rxs.push(rx);
                }
            }
            for rx in rxs {
                if !matches!(rx.await, Ok(OpResult::Ok)) {
                    failed += 1;
                }
            }
        }
        failed
    }

    /// The device's addresses in `ip`'s family for a `per_device` key: every address its MAC
    /// holds, else the client address alone (a client behind another L3 hop).
    fn expand(&self, client: IpAddr, device: &crate::dns::profiles::DeviceKey, v4: bool) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::new();
        if let crate::dns::profiles::DeviceKey::Mac(m) = device {
            out.extend(
                self.neighbours
                    .addresses_of(m)
                    .into_iter()
                    .filter(|a| a.is_ipv4() == v4),
            );
        }
        let c = client.to_canonical();
        if c.is_ipv4() == v4 && !out.contains(&c) {
            out.push(c);
        }
        out
    }

    /// Whether Picket's rules decide what `client` reaches (edge.md §12 "IP allow", #133): its
    /// interface is in `enforce` and the client isn't exempt. `Some` then, holding the interface
    /// when it is known. It isn't for a client beyond another hop, nor for a link-local client
    /// (every interface has that network, so the address names none): the rules are then taken
    /// to decide whenever any protected interface enforces. That errs towards the check: an
    /// allow for an IP that wasn't blocked only adds an entry, and an answer that waits for an
    /// entry it didn't need is refused only when the entry fails. Takes no lock.
    fn enforced_path(&self, v: &View, client: IpAddr) -> Option<Option<Arc<str>>> {
        if !v.needed || v.modes.is_empty() {
            return None;
        }
        let client = client.to_canonical();
        let link_local = match client {
            IpAddr::V4(a) => a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        let iface = if link_local {
            None
        } else {
            self.interfaces.interface_for_client(client)
        };
        let enforce = match &iface {
            Some(name) => v.modes.get(&**name) == Some(&FwMode::Enforce),
            None => v.modes.values().any(|m| *m == FwMode::Enforce),
        };
        (enforce && !v.exempt.iter().any(|n| n.contains(&client))).then_some(iface)
    }

    /// Whether the rules let a client on `iface` reach `ip` without a timed entry: it is in
    /// `always_reachable`, or in one of UniFi's local networks, which never reach Picket's jump
    /// ([`local_dst`]): the interface's own snapshot decides; for an unknown interface, every
    /// enforcing interface's must agree. The snapshot counts while the helper is connected, or,
    /// with `stale`, for as long as the last one is held (until the next control session).
    /// Takes no lock.
    fn open_dst(&self, v: &View, iface: &Option<Arc<str>>, ip: IpAddr, stale: bool) -> bool {
        let ip = ip.to_canonical();
        if v.always_reachable.iter().any(|n| n.contains(&ip)) {
            return true;
        }
        let st = self.state.load();
        if !(st.connected || stale) || st.local_dst.is_empty() {
            return false;
        }
        match iface {
            Some(name) => st.local_dst.contains(name, ip),
            None => v
                .modes
                .iter()
                .filter(|(_, m)| **m == FwMode::Enforce)
                .all(|(name, _)| st.local_dst.contains(name, ip)),
        }
    }

    /// The keys an answer address needs.
    fn keys(&self, req: &FwRequest<'_>, ip: IpAddr) -> Vec<FwKey> {
        let v4 = ip.is_ipv4();
        match req.firewall.granularity {
            FwGranularity::PerDevice => self
                .expand(req.client, req.device, v4)
                .into_iter()
                .map(|src| FwKey {
                    set: SetId::pair(v4),
                    src: Some(src),
                    dst: ip,
                })
                .collect(),
            FwGranularity::Global => vec![FwKey {
                set: SetId::global(v4),
                src: None,
                dst: ip,
            }],
        }
    }

    /// One key of an answer address (`ip`, served with `ttl`): nothing when the map holds it
    /// long enough, a fire-and-forget refresh when it is near its expiry, else a place on the
    /// key's flight (the one already out, or a new one) in `a.waits`. What keeps the key from
    /// the answer goes into `a.failed`. Returns whether the device's grant may follow the key
    /// (the entry is within its share and the set's room).
    #[allow(
        clippy::too_many_arguments,
        reason = "the two locks' contents, the queue and the answer's state are held by the caller across every key"
    )]
    fn key_step(
        &self,
        sh: &mut Shadow,
        inf: &mut HashMap<FwKey, Flight>,
        q: &mut Outbox<'_>,
        a: &mut Answer<'_>,
        k: FwKey,
        ip: IpAddr,
        ttl: u32,
    ) -> bool {
        let (now, owner) = (a.now, a.owner);
        let fw_timeout = u64::from(ttl) + a.grace;
        let desired = now + fw_timeout;
        let hyst = a.grace.min(60u64.max(fw_timeout / 4));
        let dns_owner = a.mac.filter(|_| k.src.is_some()).map(|_| owner);
        // Without a MAC for `src` the requester can't be told from the address's last
        // owner; the pair is keyed by the address alone, and a later `Gained` for
        // another MAC still removes it (it's not adopted after a known move).
        if let Some(src) = k.src
            && let Some(current) = self.neighbours.mac_of(&src)
        {
            if owner_of_mac(&current) != owner {
                a.failed.push((ip, FwRefusal::AddressChanged));
                return false;
            }
            // The neighbour table can learn a MAC before maintenance handles its
            // `Gained`: an unowned (seeded) entry is adopted on first discovery here
            // too, as [`Self::neighbour_event`] would, but never after a known move.
            let adopt = sh.get(&k).is_some_and(|e| e.dns_owner.is_none())
                && self
                    .addr_owner
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&src)
                    .is_none_or(|old| *old == current);
            self.reconcile_key(sh, q, k, current, adopt, false);
        }
        let cur = sh.live(&k, now).copied();
        match cur {
            // A recordless ack (an IP allow, a re-send) can confirm the key while an
            // answer's `ensure` or a move's correction is still queued; the answer then
            // joins that flight and waits for its recorded ack, as below. An answer that
            // must be confirmed (#133) takes this arm only for a key the kernel is known
            // to hold for as long as the client holds the answer, or one the client doesn't
            // depend on (the rules let it reach the address anyway); any other is sent and
            // awaited below. Only a key not known to be held asks which it is.
            Some(e)
                if !e.unconfirmed
                    && !inf.contains_key(&k)
                    && (matches!(a.confirm, Confirm::Off)
                        || e.held(a.until(ttl))
                        || !a.requires(self, ip)) =>
            {
                if e.dns_exp + hyst >= desired {
                    return true;
                }
                sh.upsert_dns(k, desired, e.owner, dns_owner, now);
                if desired > e.exp() {
                    // The refresh, fire-and-forget.
                    q.ensure(sh, k, desired - now);
                }
                true
            }
            _ => {
                if let Some(f) = inf.get_mut(&k) {
                    // Its ack confirms the key for this answer too; a longer expiry
                    // follows once it lands ([`Self::complete`]).
                    if f.revoked || f.dns_owner != dns_owner {
                        if f.dns_owner != dns_owner && !Self::transfer_flight(sh, f, k, owner, now) {
                            a.failed.push((ip, FwRefusal::SetFull));
                            return false;
                        }
                        f.generation = f.generation.wrapping_add(1);
                        f.want = desired;
                        f.dns_owner = dns_owner;
                        f.revoked = false;
                        f.correct = true;
                    } else {
                        f.want = f.want.max(desired);
                    }
                    a.waits.push(Wait {
                        key: k,
                        ip,
                        ttl,
                        generation: f.generation,
                        mine: false,
                        rx: f.tx.subscribe(),
                    });
                    return true;
                }
                // A live key is counted already; a new one must fit, keys still waiting
                // for their ack included.
                let fresh = cur.is_none();
                if fresh && !sh.room(owner, k.set, 1) {
                    a.failed.push((ip, FwRefusal::SetFull));
                    return false;
                }
                // Never shorten: a live key keeps any longer expiry (an IP allow) in the
                // timeout it is sent with.
                let exp = desired.max(cur.map_or(0, |e| e.exp()));
                let t = timeout_s(exp.saturating_sub(now));
                let (tx, rx) = watch::channel(None);
                let rec_owner = cur.map_or(owner, |e| e.owner);
                inf.insert(
                    k,
                    Flight {
                        tx,
                        want: desired,
                        dns_owner,
                        revoked: false,
                        correct: false,
                        owner: rec_owner,
                        reserved: fresh,
                        generation: 0,
                    },
                );
                if fresh {
                    sh.reserve(rec_owner, k.set);
                }
                let mut op = Self::op(OpKind::Ensure, k, t, None);
                op.record = Some(Record {
                    dns_exp: desired,
                    dns_owner,
                    owner: rec_owner,
                    sent_exp: exp,
                    reserved: fresh,
                });
                q.push(sh, op);
                a.waits.push(Wait {
                    key: k,
                    ip,
                    ttl,
                    generation: 0,
                    mine: true,
                    rx,
                });
                true
            }
        }
    }

    /// Waits until `deadline` for the flights in `a.waits`, noting in `a.failed` each one that
    /// didn't confirm its key for the answer. An answer that must be confirmed doesn't wait
    /// while the fast connection is down: nothing can be acked, so each key the client depends
    /// on that has no result yet counts as [`FwRefusal::HelperUnreachable`] at once, and the
    /// answer's other keys aren't waited for either (it is refused whatever they bring). An
    /// ack that carried less than the answer needs (the flight was another answer's, for a
    /// shorter TTL) puts a key the client depends on in `again`.
    async fn await_flights(
        &self,
        a: &mut Answer<'_>,
        deadline: tokio::time::Instant,
        mut again: Option<&mut Vec<(FwKey, IpAddr, u32)>>,
    ) {
        if a.waits.is_empty() {
            return;
        }
        let waits = std::mem::take(&mut a.waits);
        let down = a.enforced(self)
            && !self.fast_up.load(Relaxed)
            && waits
                .iter()
                .any(|w| w.rx.borrow().is_none() && a.requires(self, w.ip));
        for mut w in waits {
            let res = if down {
                let ready = w.rx.borrow().clone();
                if ready.is_none() {
                    if a.requires(self, w.ip) {
                        a.failed.push((w.ip, FwRefusal::HelperUnreachable));
                    }
                    continue;
                }
                ready
            } else {
                match tokio::time::timeout_at(deadline, w.rx.wait_for(|v| v.is_some())).await {
                    Ok(Ok(v)) => v.clone(),
                    // The fast task is gone.
                    Ok(Err(_)) => {
                        a.failed.push((w.ip, FwRefusal::HelperUnreachable));
                        continue;
                    }
                    // No ack in time: the entry is recorded when the ack comes, never before.
                    Err(_) => {
                        let why = if self.fast_up.load(Relaxed) {
                            FwRefusal::AckTimeout
                        } else {
                            FwRefusal::HelperUnreachable
                        };
                        a.failed.push((w.ip, why));
                        continue;
                    }
                }
            };
            let Some(r) = res else { continue };
            if r.generation != w.generation {
                a.failed.push((w.ip, FwRefusal::AddressChanged));
                continue;
            }
            match r.result {
                OpResult::Ok => {
                    if r.acked < a.until(w.ttl) && a.requires(self, w.ip) {
                        match again.as_deref_mut() {
                            Some(again) => again.push((w.key, w.ip, w.ttl)),
                            None => a.failed.push((w.ip, FwRefusal::AckTimeout)),
                        }
                    } else if w.mine {
                        a.added += 1;
                    }
                }
                OpResult::Failed(reason) => {
                    let why = match reason.as_str() {
                        "set_full" => FwRefusal::SetFull,
                        "address_changed" => FwRefusal::AddressChanged,
                        _ => {
                            a.helper.get_or_insert_with(|| crate::diag::truncate(&reason, 64));
                            FwRefusal::HelperError
                        }
                    };
                    a.failed.push((w.ip, why));
                }
                OpResult::Unreachable => a.failed.push((w.ip, FwRefusal::HelperUnreachable)),
            }
        }
    }

    /// The ensure point (edge-firewall.md §3).
    pub async fn ensure(&self, req: &FwRequest<'_>) -> FwOutcome {
        let mut out = FwOutcome::default();
        if !self.needed() || !req.firewall.add_entries {
            return out;
        }
        let mut a = Answer {
            req,
            now: self.now_s(),
            // A confirmed entry must outlast the client's TTL by a second ([`Answer::until`]):
            // such a profile's entries get that second on top of its grace.
            grace: u64::from(req.firewall.grace_s) + u64::from(req.firewall.confirm_before_answer),
            owner: req.device.with_text(owner_of),
            mac: match req.device {
                crate::dns::profiles::DeviceKey::Mac(m) => Some(*m),
                _ => None,
            },
            confirm: if req.firewall.confirm_before_answer {
                Confirm::Unknown
            } else {
                Confirm::Off
            },
            waits: Vec::new(),
            failed: Vec::new(),
            helper: None,
            added: 0,
        };
        // Each op completes in the fast task whatever happens to this answer (edge-firewall.md
        // §3): its ack records the entry, so a dropped answer leaves nothing stuck in flight.
        {
            let mut q = Outbox::new(self);
            let mut sh = self.shadow();
            let mut inf = self.inflight();
            for addr in req.addrs {
                let ip = addr.ip.to_canonical();
                if picket_api::is_unspecified(ip) || ip.is_multicast() {
                    continue;
                }
                // The grant follows only entries the device may hold (its share, the set's room).
                let mut granted = false;
                for k in self.keys(req, ip) {
                    granted |= self.key_step(&mut sh, &mut inf, &mut q, &mut a, k, ip, addr.client_ttl);
                }
                if granted && let (Some(m), FwGranularity::PerDevice) = (a.mac, req.firewall.granularity) {
                    let desired = a.now + u64::from(addr.client_ttl) + a.grace;
                    sh.grant(m, SetId::pair(ip.is_ipv4()), ip, desired);
                }
            }
        }
        if !a.waits.is_empty() {
            let wait = Duration::from_millis(u64::from(self.view.load().ack_wait()));
            let deadline = tokio::time::Instant::now() + wait;
            let mut again = Vec::new();
            self.await_flights(&mut a, deadline, Some(&mut again)).await;
            if !again.is_empty() {
                // The flight these keys were on carried less than this answer needs, and the
                // extension that follows its ack is no answer's to wait on: each key is looked
                // at once more (held by now, or sent and awaited), within the same deadline.
                {
                    let mut q = Outbox::new(self);
                    let mut sh = self.shadow();
                    let mut inf = self.inflight();
                    for (k, ip, ttl) in again {
                        self.key_step(&mut sh, &mut inf, &mut q, &mut a, k, ip, ttl);
                    }
                }
                self.await_flights(&mut a, deadline, None).await;
            }
        }
        out.added = a.added;
        // The verdict. A moved address always refuses the answer, a full set where the profile
        // says so; an answer that must be confirmed is refused for any address the client
        // couldn't reach without the entry that failed. The most specific cause is reported.
        for (ip, why) in std::mem::take(&mut a.failed) {
            let refused = match why {
                FwRefusal::AddressChanged => true,
                FwRefusal::SetFull if req.firewall.on_full == OnFull::Servfail => true,
                _ => a.requires(self, ip),
            };
            if refused {
                out.refusal = out.refusal.max(Some(why));
            } else if matches!(why, FwRefusal::HelperUnreachable | FwRefusal::AckTimeout) {
                // The answer leaves without the ack (`fw_ack_late`).
                out.late = true;
            }
        }
        if out.refusal.is_some() {
            out.late = false;
            if out.refusal == Some(FwRefusal::HelperError) {
                out.helper = a.helper.take();
            }
        }
        out
    }

    /// A replacement device must pay for its own pending key. A flight over a live entry the map
    /// charges moves that charge; otherwise the flight keeps (or takes) a reservation until its
    /// ack, so the charge can't disappear with a lapsed entry. A reservation transfer frees its
    /// old slot before testing capacity.
    fn transfer_flight(sh: &mut Shadow, f: &mut Flight, key: FwKey, owner: u64, now: u64) -> bool {
        if f.owner == owner {
            return true;
        }
        if !f.reserved && sh.live(&key, now).is_some() {
            if !sh.transfer_owner(&key, owner) {
                return false;
            }
        } else {
            if f.reserved {
                sh.release(f.owner, key.set);
            }
            if !sh.room(owner, key.set, 1) {
                if f.reserved {
                    sh.reserve(f.owner, key.set);
                }
                return false;
            }
            sh.reserve(owner, key.set);
            f.reserved = true;
        }
        f.owner = owner;
        true
    }

    // ------------------------------------------------------------------------------------------
    // Temporary IP allows (edge.md §12)

    /// Whether `ip` counts as blocked for `client` (edge.md §12 "IP allow"): its interface is in
    /// `enforce`, it isn't exempt, the IP isn't in `always_reachable`, and the shadow map has neither a
    /// (client, IP) nor a global entry for it.
    pub fn ip_blocked(&self, client: IpAddr, ip: IpAddr) -> bool {
        let v = self.view.load();
        let Some(iface) = self.enforced_path(&v, client) else {
            return false;
        };
        if self.open_dst(&v, &iface, ip, false) {
            return false;
        }
        let client = client.to_canonical();
        let ip = ip.to_canonical();
        let now = self.now_s();
        let v4 = ip.is_ipv4();
        let sh = self.shadow();
        let pair = FwKey {
            set: SetId::pair(v4),
            src: Some(client),
            dst: ip,
        };
        let global = FwKey {
            set: SetId::global(v4),
            src: None,
            dst: ip,
        };
        sh.live(&pair, now).is_none() && sh.live(&global, now).is_none()
    }

    /// Grants an IP allow: a per-client pair in `picket4`/`picket6` for each of `addrs` in `ip`'s
    /// family, whatever the profiles' granularity, with `allow_exp = now + secs`, waiting for the
    /// helper's ack (≤ 2 s). All or nothing (api.md §6, edge.md §12): on failure every key it
    /// touched gets its previous allow expiry back, in the shadow map and in the kernel (an
    /// `ensure` with the expiry that results, or a `delete` once that has passed, queued after
    /// this request's own, so a late ack can't leave the kernel extended), and the error is
    /// returned. Returns the keys (for a later revoke or re-time).
    pub async fn grant_allow(
        &self,
        owner_text: &str,
        addrs: &[IpAddr],
        ip: IpAddr,
        secs: u64,
    ) -> Result<Vec<FwKey>, String> {
        if !self.needed() {
            return Err("the firewall isn't in use".into());
        }
        let ip = ip.to_canonical();
        let v4 = ip.is_ipv4();
        let keys: Vec<FwKey> = addrs
            .iter()
            .map(|a| a.to_canonical())
            .filter(|a| a.is_ipv4() == v4)
            .map(|a| FwKey {
                set: SetId::pair(v4),
                src: Some(a),
                dst: ip,
            })
            .collect();
        if keys.is_empty() {
            return Err("the device has no address in the IP's family".into());
        }
        let device_mac = crate::neighbours::parse_mac(owner_text);
        let now = self.now_s();
        let allow_exp = now + secs;
        let owner = owner_of(owner_text);
        // The shadow map takes the keys first (so a reconcile running meanwhile doesn't take the
        // new kernel entries for unknown ones), unconfirmed until acked, and gives them back if
        // the helper doesn't. New keys must fit the device's share and the set (edge-firewall.md
        // §2), as an answer's would.
        let mut out = Outbox::new(self);
        let mut rxs = Vec::with_capacity(keys.len());
        let prev: Vec<Option<shadow::Entry>> = {
            let mut sh = self.shadow();
            if keys
                .iter()
                .any(|k| k.src.is_some_and(|ip| !self.holds(owner, &ip)))
            {
                return Err("the device's address changed owner".into());
            }
            let new =
                u32::try_from(keys.iter().filter(|k| sh.live(k, now).is_none()).count()).unwrap_or(u32::MAX);
            if !sh.room(owner, keys[0].set, new) {
                return Err("the firewall set is full".into());
            }
            // A grant can precede the maintenance subscriber's first poll. Remember its
            // known MAC so startup catch-up can recognise a later move, even if the first
            // Gained event was missed. Never overwrite ownership already learned by a watch,
            // only once the grant is taken (a refused one says nothing about who holds the
            // address), and only where the table has the address as this device's: a grant
            // the helper then refuses leaves no owner the table never showed. Under the
            // shadow lock, as a move's cleanup records owners.
            if let Some(mac) = device_mac {
                let mut owners = self.addr_owner.lock().unwrap_or_else(|p| p.into_inner());
                for ip in keys.iter().filter_map(|k| k.src) {
                    if self.neighbours.mac_of(&ip) == Some(mac) {
                        owners.entry(ip).or_insert(mac);
                    }
                }
            }
            keys.iter()
                .map(|k| {
                    let old = sh.live(k, now).copied();
                    let cur = old.map(|e| e.dns_exp).unwrap_or(0);
                    let t = timeout_s(cur.max(allow_exp).saturating_sub(now));
                    sh.upsert(*k, 0, Some(allow_exp), owner, now);
                    sh.unconfirm(k);
                    let (tx, rx) = oneshot::channel();
                    out.push(&mut sh, Self::op(OpKind::Ensure, *k, t, Some(tx)));
                    rxs.push(rx);
                    old
                })
                .collect()
        };
        out.finish();
        let deadline = tokio::time::Instant::now() + self.tuning.allow_ack;
        let results = Self::wait_acks(rxs, deadline).await;
        let failed = results.iter().find_map(|r| match r {
            Some(OpResult::Ok) => None,
            Some(OpResult::Failed(x)) => Some(format!("the helper refused the entry ({x})")),
            Some(OpResult::Unreachable) => Some("the helper is unreachable".to_owned()),
            None => Some("no ack from the helper in time".to_owned()),
        });
        if let Some(reason) = failed {
            self.undo_allow(&keys, &prev, owner, allow_exp);
            return Err(reason);
        }
        Ok(keys)
    }

    /// The device `ip` belongs to: the neighbour table's owner, else the one the firewall last
    /// saw for it (`addr_owner`, kept while the address is out of the table). An address that
    /// moved to another device and then aged out of the table is still that device's: nothing
    /// may hand it back to the device it left (edge-firewall.md §1). An address never seen in the
    /// table has no owner. Takes the `addr_owner` lock briefly (it is locked last).
    pub(crate) fn owner_mac(&self, ip: &IpAddr) -> Option<crate::neighbours::Mac> {
        self.owner_mac_in(&self.neighbours.snapshot(), ip)
    }

    /// [`Self::owner_mac`] against a snapshot of the neighbour table (a caller deciding several
    /// things from one snapshot).
    pub(crate) fn owner_mac_in(
        &self,
        map: &crate::neighbours::NeighbourMap,
        ip: &IpAddr,
    ) -> Option<crate::neighbours::Mac> {
        let ip = ip.to_canonical();
        map.by_ip.get(&ip).copied().or_else(|| {
            self.addr_owner
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&ip)
                .copied()
        })
    }

    /// Whether the device with share `owner` may hold an allow on `ip`: no other device owns
    /// the address ([`Self::owner_mac`]). The same for a device known by its MAC and one known
    /// by an address or a client name: an address with a MAC owner is that device's.
    fn holds(&self, owner: u64, ip: &IpAddr) -> bool {
        self.owner_mac(ip).is_none_or(|mac| owner_of_mac(&mac) == owner)
    }

    /// [`Self::holds`] for the device with key text `device`.
    pub(crate) fn device_holds(&self, device: &str, ip: &IpAddr) -> bool {
        self.holds(owner_of(device), ip)
    }

    /// Puts back the allow expiry `keys` had before a failed [`Self::grant_allow`] (`prev`: their
    /// live entries then), for every key it touched, acked or not: the shadow map takes the
    /// previous `allow_exp` (DNS grants keep theirs, one an answer added meanwhile included) and
    /// the kernel gets the expiry that results, sent after the grant's own `ensure`, so a
    /// success, a refusal and a late ack all end there. A key whose expiry has passed is deleted.
    /// The key stays unconfirmed until the restoring `ensure` is acked.
    fn undo_allow(&self, keys: &[FwKey], prev: &[Option<shadow::Entry>], owner: u64, attempted_exp: u64) {
        let mut out = Outbox::new(self);
        {
            let now = self.now_s();
            let mut sh = self.shadow();
            for (k, old) in keys.iter().zip(prev) {
                // Removed since (a revoke, an address move): its own `delete` went after ours.
                let Some(cur) = sh.get(k).copied() else {
                    continue;
                };
                // A revoke or a newer grant takes precedence over this failed request.
                if cur.allow_owner != Some(owner) || cur.allow_exp != attempted_exp {
                    continue;
                }
                let current_owner = k
                    .src
                    .and_then(|ip| self.owner_mac(&ip))
                    .map(|mac| owner_of_mac(&mac));
                // A replacement can fail after maintenance has revoked the old device's
                // access. Its saved expiry is usable only by the address's current owner.
                let restore = old.filter(|e| current_owner.is_none_or(|o| e.allow_owner == Some(o)));
                let allow = restore.map_or(0, |e| e.allow_exp);
                let exp = cur.dns_exp.max(allow);
                if exp <= now {
                    sh.remove(k);
                    out.delete(*k);
                } else {
                    sh.set_exps(
                        k,
                        cur.dns_exp,
                        cur.dns_owner,
                        allow,
                        restore.and_then(|e| e.allow_owner),
                        now,
                    );
                    sh.unconfirm(k);
                    out.ensure(&mut sh, *k, exp - now);
                }
            }
        }
        out.finish();
    }

    /// Sets the allow expiry of `keys` (a revoke: `None`; a re-time: the new expiry in seconds
    /// from now), whichever device holds it. A lowered `max(dns_exp, allow_exp)` is sent as an
    /// `ensure` with it, or a `delete` once it has passed (edge-firewall.md §3). The edge itself
    /// revokes and re-times only a device's own allow ([`Self::revoke_allow`],
    /// [`Self::retime_allow`]).
    #[cfg(test)]
    pub fn set_allow(&self, keys: &[FwKey], secs: Option<u64>) {
        self.write_allow(keys, secs, None, false);
    }

    /// Ends `device`'s IP allow on `keys`, keeping any live DNS grant: only a key whose allow
    /// `device` still holds, checked under the shadow lock with the write. A key that moved
    /// meanwhile and now carries the new owner's own allow keeps it (edge.md §12: allows are
    /// per device). A lowered `max(dns_exp, allow_exp)` is sent as an `ensure` with it, or a
    /// `delete` once it has passed (edge-firewall.md §3).
    pub fn revoke_allow(&self, device: &str, keys: &[FwKey]) {
        self.write_allow(keys, None, Some(device), false);
    }

    /// Re-times `device`'s IP allow on `keys` to `secs` from now (what is sent as for
    /// [`Self::revoke_allow`]), but only on a key `device` still holds the allow on and whose address no other device owns
    /// ([`Self::owner_mac`]), checked under the shadow lock with the write, so an address
    /// move that lands meanwhile (its cleanup takes the same lock) can't leave the new owner's
    /// key with this device's expiry (edge.md §12: allows are per device). Other keys are left
    /// as they are: their move cleanup has run or is queued behind this.
    pub fn retime_allow(&self, device: &str, keys: &[FwKey], secs: u64) {
        self.write_allow(keys, Some(secs), Some(device), true);
    }

    /// Writes the allow expiry of `keys`; with `device`, only where `device` holds the allow,
    /// and with `on_its_address` also only where the address is still `device`'s.
    fn write_allow(&self, keys: &[FwKey], secs: Option<u64>, device: Option<&str>, on_its_address: bool) {
        if keys.is_empty() || !self.needed() {
            return;
        }
        let now = self.now_s();
        let new_allow = secs.map(|s| now + s).unwrap_or(0);
        let guard = device.map(owner_of);
        let mut out = Outbox::new(self);
        {
            let mut sh = self.shadow();
            for k in keys {
                let Some(e) = sh.get(k).copied() else { continue };
                if let Some(owner) = guard {
                    let moved = on_its_address && k.src.is_some_and(|ip| !self.holds(owner, &ip));
                    if e.allow_owner != Some(owner) || moved {
                        continue;
                    }
                }
                let old = e.exp();
                let new = e.dns_exp.max(new_allow);
                sh.set_exps(k, e.dns_exp, e.dns_owner, new_allow, e.allow_owner, now);
                if new == old {
                    continue;
                }
                if new <= now {
                    sh.remove(k);
                    out.delete(*k);
                } else {
                    out.ensure(&mut sh, *k, new - now);
                }
            }
        }
        out.finish();
    }

    /// Re-sends active IP allows from `allows.json` once the clock is synchronised: an ensure for
    /// each key the kernel lacks or holds for less (edge-firewall.md §3 "Seeding").
    pub fn replay_allows(&self) {
        let now_wall = Timestamp::now();
        let now = self.now_s();
        let allows = self.allows.list();
        let mut out = Outbox::new(self);
        {
            let mut sh = self.shadow();
            for a in allows {
                if a.kind != picket_api::logs::AllowKind::Ip || a.expires_at <= now_wall {
                    continue;
                }
                let left = u64::try_from((a.expires_at - now_wall).as_secs())
                    .unwrap_or(0)
                    .max(1);
                let allow_exp = now + left;
                let owner = owner_of(&a.device);
                for k in crate::bypass::allow_keys(&a) {
                    if k.src.is_some_and(|ip| !self.holds(owner, &ip)) {
                        continue;
                    }
                    let cur = sh.live(&k, now).map(|e| e.exp()).unwrap_or(0);
                    sh.upsert(k, 0, Some(allow_exp), owner, now);
                    if cur < allow_exp {
                        sh.unconfirm(&k);
                        out.ensure(&mut sh, k, allow_exp.saturating_sub(now));
                    }
                }
            }
        }
        out.finish();
    }

    // ------------------------------------------------------------------------------------------
    // Neighbour changes (edge-firewall.md §1)

    /// Reconciles one pair key under the shadow guard. DNS authorization is kept
    /// separately from share accounting and survives the bounded backfill table's caps.
    fn reconcile_key(
        &self,
        sh: &mut Shadow,
        out: &mut Outbox<'_>,
        k: FwKey,
        mac: Mac,
        adopt: bool,
        force: bool,
    ) {
        let now = self.now_s();
        let Some(e) = sh.get(&k).copied() else {
            if force {
                out.delete(k);
            }
            return;
        };
        let owner = owner_of_mac(&mac);
        let dns_exp = sh.dns_exp_for(&k, &mac, now, adopt);
        if adopt && e.dns_owner.is_none() && dns_exp > now {
            sh.grant(mac, k.set, k.dst, dns_exp);
        }
        let allow_exp = if e.allow_owner == Some(owner) {
            e.allow_exp
        } else {
            0
        };
        let exp = dns_exp.max(allow_exp);
        if exp <= now {
            sh.remove(&k);
            out.delete(k);
        } else {
            // What stays serves only `owner` now (a move, an adoption), so that device pays for
            // it within its share, or loses it when it has no room left (edge-firewall.md §2).
            if e.owner != owner && !sh.transfer_owner(&k, owner) {
                sh.remove(&k);
                out.delete(k);
                return;
            }
            let dns_owner = (dns_exp > 0).then_some(owner);
            let allow_owner = e.allow_owner.filter(|_| allow_exp > 0);
            if (dns_exp, dns_owner, allow_exp, allow_owner)
                != (e.dns_exp, e.dns_owner, e.allow_exp, e.allow_owner)
            {
                sh.set_exps(&k, dns_exp, dns_owner, allow_exp, allow_owner, now);
            }
            if force || exp != e.exp() {
                sh.unconfirm(&k);
                out.ensure(sh, k, exp - now);
            }
        }
    }

    /// A new address for a known MAC gets the live entries backfilled, within the device's share
    /// and the set's room; an address that moved to another MAC first loses the entries expanded
    /// to it from the old device's grants and IP allows (allows are per device, edge.md §12), and
    /// the old device's stored IP allows stop listing it.
    pub fn neighbour_event(&self, ev: NeighbourEvent) {
        let NeighbourEvent::Gained { mac, ip } = ev else {
            return;
        };
        if !self.needed() {
            return;
        }
        let ip = ip.to_canonical();
        let now = self.now_s();
        let v4 = ip.is_ipv4();
        let mut out = Outbox::new(self);
        // The stored IP allows listing this address, found outside the shadow lock (the file can
        // hold MAX_ALLOWS records); which of them moved is decided under it, below.
        let ip_text = ip.to_string();
        let listing: Vec<crate::allows::StoredAllow> = self
            .allows
            .snapshot()
            .allows
            .iter()
            .filter(|a| {
                a.kind == picket_api::logs::AllowKind::Ip
                    && a.addresses.contains(&ip_text)
                    && crate::neighbours::parse_mac(&a.device).is_some()
            })
            .cloned()
            .collect();
        let moved_allows = {
            let mut sh = self.shadow();
            // Serialize the authoritative owner read with grants and cleanup. A new
            // owner's grant cannot land between this read and removal of old access.
            let mac = self.neighbours.mac_of(&ip).unwrap_or(mac);
            let owner_text = crate::neighbours::format_mac(&mac);
            let owner = owner_of(&owner_text);
            let adopt = {
                let mut g = self.addr_owner.lock().unwrap_or_else(|p| p.into_inner());
                if g.len() > crate::neighbours::MAX_ADDRESSES && !g.contains_key(&ip) {
                    g.clear();
                }
                g.insert(ip, mac).is_none_or(|old| old == mac)
            };
            let moved_allows: Vec<crate::allows::StoredAllow> =
                listing.into_iter().filter(|a| a.device != owner_text).collect();
            let mut keys: std::collections::HashSet<FwKey> = sh.keys_from(&ip).collect();
            let mut inflight = self.inflight();
            for (key, flight) in inflight.iter_mut().filter(|(k, _)| k.src == Some(ip)) {
                keys.insert(*key);
                if flight.dns_owner.is_none() && adopt && !flight.revoked {
                    flight.dns_owner = Some(owner);
                    flight.correct = true;
                } else if flight.dns_owner != Some(owner) {
                    flight.revoked = true;
                    flight.correct = true;
                }
            }
            for k in keys {
                let force = inflight.get(&k).is_some_and(|f| f.revoked);
                self.reconcile_key(&mut sh, &mut out, k, mac, adopt, force);
            }
            drop(inflight);
            for (set, dst, exp) in sh.grants_of(&mac, now) {
                if dst.is_ipv4() != v4 {
                    continue;
                }
                let k = FwKey {
                    set,
                    src: Some(ip),
                    dst,
                };
                let cur = sh.live(&k, now).copied();
                if cur.is_some_and(|e| e.exp() >= exp) {
                    continue;
                }
                if cur.is_none() && !sh.room(owner, set, 1) {
                    continue; // over the device's share or the set's room: the next answer decides
                }
                sh.upsert_dns(k, exp, owner, Some(owner), now);
                sh.unconfirm(&k);
                out.ensure(&mut sh, k, exp - now);
            }
            moved_allows
        };
        out.finish();
        // The stored allows follow, in memory even when allows.json can't be written (retried
        // until it lands), so nothing later grants the old device's allow on this address again
        // (edge.md §12).
        if !moved_allows.is_empty() {
            self.allows.remove_address_held(&moved_allows, &ip_text);
        }
    }

    /// Makes up for neighbour events the maintenance loop missed (its channel overflowed): each
    /// address the table gives another device than the one last seen for it goes through
    /// [`Self::neighbour_event`] as its lost `Gained` would have (edge-firewall.md §1), so an
    /// address that moved loses the old device's grant and IP-allow entries (edge.md §12: allows
    /// are per device) and a new one gets its device's backfill. Bounded by the table
    /// ([`crate::neighbours::MAX_ADDRESSES`]); only changed addresses do any work.
    pub fn neighbour_catch_up(&self, map: &crate::neighbours::NeighbourMap) {
        if !self.needed() {
            return;
        }
        let known = self.addr_owner.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let mut changed: HashMap<IpAddr, Mac> = map
            .by_ip
            .iter()
            .filter(|(ip, mac)| known.get(*ip) != Some(*mac))
            .map(|(ip, mac)| (*ip, *mac))
            .collect();
        let sh = self.shadow();
        let now = self.now_s();
        for (key, entry) in &sh.map {
            if let Some(ip) = key.src
                && let Some(mac) = map.by_ip.get(&ip)
            {
                let owner = owner_of_mac(mac);
                let adopt = known.get(&ip).is_none_or(|old| old == mac);
                if (entry.allow_exp > 0 && entry.allow_owner != Some(owner))
                    || (entry.dns_exp > now
                        && (entry.dns_owner != Some(owner)
                            || sh.dns_exp_for(key, mac, now, adopt) != entry.dns_exp))
                {
                    changed.insert(ip, *mac);
                }
            }
        }
        for (key, flight) in self.inflight().iter() {
            if let Some(ip) = key.src
                && let Some(mac) = map.by_ip.get(&ip)
                && (flight.revoked || flight.dns_owner != Some(owner_of_mac(mac)))
            {
                changed.insert(ip, *mac);
            }
        }
        drop(sh);
        for (ip, mac) in changed {
            self.neighbour_event(NeighbourEvent::Gained { mac, ip });
        }
    }

    // ------------------------------------------------------------------------------------------
    // Helper reports

    fn apply_conditions(&self, c: &HelperConditions) {
        if !self.needed() {
            return;
        }
        let mut cur: Vec<(String, Option<String>, Option<serde_json::Value>)> = Vec::new();
        for f in c.redirect_missing.iter().take(8) {
            cur.push((
                condition_kind::REDIRECT_MISSING.into(),
                Some(crate::diag::truncate(f, 16)),
                None,
            ));
        }
        for f in c.unifi_conflict.iter().take(32) {
            cur.push((
                condition_kind::UNIFI_CONFLICT.into(),
                Some(crate::diag::truncate(f, 64)),
                None,
            ));
        }
        for i in c.fw_layout_unknown.iter().take(64) {
            cur.push((
                condition_kind::FW_LAYOUT_UNKNOWN.into(),
                Some(crate::diag::truncate(i, 32)),
                None,
            ));
        }
        for f in c.fw_catch_all.iter().take(64) {
            cur.push((
                condition_kind::FW_CATCH_ALL.into(),
                Some(crate::diag::truncate(&f.interface, 32)),
                Some(serde_json::Value::String(crate::diag::truncate(&f.found, 16))),
            ));
        }
        if c.helper_disabled {
            cur.push((condition_kind::HELPER_DISABLED.into(), None, None));
        }
        self.conditions.sync_kinds(Source::Helper, &HELPER_KINDS, &cur);
        let local = LocalNets::of(&c.local_dst);
        // A read-modify-write that a concurrent update (a heartbeat's `status`, a control
        // event) can't undo.
        self.state.rcu(|cur| {
            let mut st = HelperState::clone(cur);
            st.conditions = c.clone();
            st.local_dst = local.clone();
            st
        });
    }

    fn note_fill(&self, sets_: &[picket_api::helper::SetStatus]) {
        let sh_fill: Vec<(SetId, u32)> = {
            let sh = self.shadow();
            SetId::ALL.iter().map(|s| (*s, sh.fill(*s))).collect()
        };
        let recent = self.full_event.lock().unwrap_or_else(|p| p.into_inner()).clone();
        for (s, shadow_fill) in sh_fill {
            let kernel = sets_.iter().find(|x| x.name == s.name());
            let max = kernel
                .map(|k| k.max)
                .filter(|m| *m > 0)
                .unwrap_or(u64::from(sets::MAXELEM)) as f64;
            let used = kernel.map(|k| k.entries).unwrap_or(0).max(u64::from(shadow_fill)) as f64;
            let event_recent = recent
                .get(&s)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60));
            if used >= FULL_AT * max {
                self.conditions
                    .set(condition_kind::FW_SET_FULL, Some(s.name()), None);
            } else if used < FULL_CLEAR * max && !event_recent {
                self.conditions.clear(condition_kind::FW_SET_FULL, Some(s.name()));
            }
        }
    }

    fn handle_event(self: &Arc<Self>, f: Frame) {
        match f.kind.as_str() {
            kind::CONDITIONS => {
                if let Ok(c) = f.parse_data::<HelperConditions>() {
                    self.apply_conditions(&c);
                }
            }
            kind::SET_FULL => {
                if let Ok(s) = f.parse_data::<SetFull>()
                    && let Some(id) = SetId::from_name(&s.set)
                {
                    self.full_event
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(id, Instant::now());
                    self.conditions
                        .set(condition_kind::FW_SET_FULL, Some(id.name()), None);
                }
            }
            kind::RULES_REPAIRED => {
                let Ok(r) = f.parse_data::<RulesRepaired>() else {
                    return;
                };
                let recreated: Vec<SetId> = r
                    .recreated_sets
                    .iter()
                    .filter_map(|s| SetId::from_name(s))
                    .collect();
                let mut ff = fields(&[
                    (
                        "missing",
                        r.missing
                            .iter()
                            .take(64)
                            .map(|s| crate::diag::truncate(s, 64))
                            .collect::<Vec<_>>()
                            .into(),
                    ),
                    ("gap_ms", r.gap_ms.into()),
                ]);
                ff.insert(
                    "recreated_sets".into(),
                    recreated.iter().map(|s| s.name()).collect::<Vec<_>>().into(),
                );
                self.logs.event(event_kind::RULES_REPAIRED, ff);
                if recreated.is_empty() {
                    return;
                }
                // Every live key of a recreated set counts as absent until its own re-send is
                // acked (edge-firewall.md §3 "Set being refilled"); each re-send takes the key's
                // expiry when its chunk goes out ([`Self::send_bulk`]).
                let ops: Vec<(OpKind, FwKey)> = {
                    let mut sh = self.shadow();
                    let now = self.now_s();
                    let mut v = Vec::new();
                    for s in &recreated {
                        // Under the map's lock, as an ack is taken ([`Self::complete`]): an
                        // `ensure` queued before this may have gone into the set that is gone.
                        self.repairs[s.index()].fetch_add(1, Relaxed);
                        for (k, _) in sh.live_keys(*s, now) {
                            sh.unconfirm(&k);
                            v.push((OpKind::Ensure, k));
                        }
                    }
                    v
                };
                let me = Arc::clone(self);
                tokio::spawn(async move {
                    let n = ops.len();
                    let failed = me.send_bulk(ops).await;
                    if failed > 0 {
                        // Those stay unconfirmed: answers send them again and wait.
                        tracing::warn!(
                            "re-sending a recreated firewall set: {failed} of {n} entries not acked"
                        );
                    }
                });
            }
            _ => {}
        }
    }

    fn note_reachable(&self, ok: bool) {
        if ok {
            self.down_since.store(0, Relaxed);
            self.conditions.clear(condition_kind::HELPER_UNREACHABLE, None);
        } else if self.needed() {
            let now = self.ms().max(1);
            let since = match self.down_since.compare_exchange(0, now, Relaxed, Relaxed) {
                Ok(_) => now,
                Err(s) => s,
            };
            if now.saturating_sub(since) >= picket_api::duration::as_millis_u64(self.tuning.unreachable_after)
            {
                self.conditions
                    .set(condition_kind::HELPER_UNREACHABLE, None, None);
            }
        }
    }

    // ------------------------------------------------------------------------------------------
    // Seeding and the reconcile

    /// Dumps one timed set, page by page (restarting on `cursor_expired`, at most 3 times).
    async fn dump_set(self: &Arc<Self>, c: &mut Conn, set: SetId) -> Result<Vec<(FwKey, u32)>, ConnError> {
        let me = Arc::clone(self);
        let mut on_event = move |f: Frame| me.handle_event(f);
        'restart: for _ in 0..3 {
            let mut out: Vec<(FwKey, u32)> = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let req = DumpRequest {
                    set: set.name().to_owned(),
                    cursor: cursor.clone(),
                    limit: MAX_DUMP_LIMIT,
                };
                let r: Result<DumpResponse, ConnError> = c
                    .request(kind::DUMP, &req, self.tuning.request_timeout, &mut on_event)
                    .await;
                let r = match r {
                    Ok(r) => r,
                    Err(ConnError::Helper { code, .. }) if code == error_code::CURSOR_EXPIRED => {
                        continue 'restart;
                    }
                    Err(ConnError::Helper { code, .. }) if code == error_code::NO_SET => return Ok(vec![]),
                    Err(e) => return Err(e),
                };
                for e in r.entries.iter().take(MAX_DUMP_LIMIT as usize) {
                    let fam_ok = |a: &IpAddr| a.is_ipv4() == matches!(set, SetId::P4 | SetId::G4);
                    let ok = fam_ok(&e.dst)
                        && (set.is_pair() == e.src.is_some())
                        && e.src.as_ref().is_none_or(fam_ok);
                    if ok && out.len() < 4 * sets::MAXELEM as usize {
                        out.push((
                            FwKey {
                                set,
                                src: e.src.map(|s| s.to_canonical()),
                                dst: e.dst.to_canonical(),
                            },
                            e.timeout_s,
                        ));
                    }
                }
                match r.next_cursor {
                    Some(n) if n.len() <= 256 => cursor = Some(n),
                    _ => return Ok(out),
                }
            }
        }
        Err(ConnError::Io("dump cursor kept expiring".into()))
    }

    /// Seeds the shadow map from a dump (edge-firewall.md §3 "Seeding from dump").
    async fn seed(self: &Arc<Self>, c: &mut Conn) -> Result<(), ConnError> {
        let cap = self.view.load().cap_s.max(1);
        let mut all = Vec::new();
        for s in SetId::ALL {
            all.push((s, self.dump_set(c, s).await?));
        }
        let now = self.now_s();
        let mut sh = self.shadow();
        for (_, entries) in all {
            for (k, t) in entries {
                if t == 0 {
                    continue; // permanent: not Picket's; the reconcile deletes it
                }
                // An answer's `ensure` was acked while the dump was out: the map has what the
                // kernel was given since, the dump an older state (never a later expiry).
                if sh.live(&k, now).is_some() {
                    continue;
                }
                let exp = now + u64::from(t).min(cap);
                let owner_text = k.src.map(|s| s.to_string()).unwrap_or_default();
                let mac = k.src.and_then(|s| self.neighbours.mac_of(&s));
                let owner = match mac {
                    Some(m) => {
                        sh.grant(m, k.set, k.dst, exp);
                        owner_of_mac(&m)
                    }
                    None => owner_of(&owner_text),
                };
                let dns_owner = mac.map(|_| owner);
                sh.upsert_dns(k, exp, owner, dns_owner, now);
                // Not changed by the edge: the reconcile right after seeding compares it, so
                // kernel entries over the cap are trimmed then (edge-firewall.md §3 Seeding).
                sh.mark_seeded(&k);
            }
        }
        Ok(())
    }

    /// One reconcile pass over the four timed sets (edge-firewall.md §3 "Reconcile").
    async fn reconcile(self: &Arc<Self>, c: &mut Conn) -> Result<(), ConnError> {
        let asked = self.reconcile_asked.load(Relaxed);
        let start = self.now_s();
        let mut kernel: Vec<(SetId, Vec<(FwKey, u32)>)> = Vec::new();
        for s in SetId::ALL {
            kernel.push((s, self.dump_set(c, s).await?));
        }
        let now = self.now_s();
        // Keys an answer is waiting on right now: the kernel may hold them before the shadow map
        // does (the ack is on its way), so they don't count.
        let inflight: std::collections::HashSet<FwKey> = self
            .inflight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect();
        let d = {
            let mut sh = self.shadow();
            let d = reconcile_diff(&sh, &kernel, now, start, &inflight);
            // The kernel lacks these, or holds them for less, until the re-send below is
            // acked: answers meanwhile send their own `ensure` and wait for it.
            for k in &d.short {
                sh.unconfirm(k);
            }
            sh.prune(now.saturating_sub(RECONCILE_SLACK));
            d
        };
        // The ops carry no expiry: each takes the key's when its chunk goes out.
        let mut ops: Vec<(OpKind, FwKey)> = d.deletes.iter().map(|k| (OpKind::Delete, *k)).collect();
        ops.extend(d.ensures.iter().map(|(k, _)| (OpKind::Ensure, *k)));
        if !ops.is_empty() {
            // With backpressure, off the control connection (it keeps serving events).
            let me = Arc::clone(self);
            tokio::spawn(async move {
                me.send_bulk(ops).await;
            });
        }
        if d.missing + d.unknown + d.longer > 0 {
            self.conditions.set(
                condition_kind::FW_DRIFT,
                None,
                Some(serde_json::json!({"missing": d.missing, "unknown": d.unknown, "longer": d.longer})),
            );
        } else {
            self.conditions.clear(condition_kind::FW_DRIFT, None);
        }
        self.reconcile_served.fetch_max(asked, Relaxed);
        Ok(())
    }

    // ------------------------------------------------------------------------------------------
    // Tasks

    async fn wait_needed(&self) {
        loop {
            let n = self.wake.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.needed() {
                return;
            }
            n.await;
        }
    }

    /// The control connection: hello, seeding, apply, events, status and the reconcile.
    pub async fn run_control(self: Arc<Self>) -> anyhow::Result<()> {
        let Some(mut rx) = self.ctl_rx.lock().unwrap_or_else(|p| p.into_inner()).take() else {
            std::future::pending::<()>().await;
            return Ok(());
        };
        let mut backoff = self.tuning.reconnect.0;
        loop {
            self.wait_needed().await;
            let mut c = match Conn::connect(&self.tuning.socket, self.tuning.connect_timeout).await {
                Ok(c) => c,
                Err(e) => {
                    self.note_reachable(false);
                    tracing::debug!("helper: {e}");
                    self.fail_queued(&mut rx);
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(self.tuning.reconnect.1);
                    continue;
                }
            };
            match self.session(&mut c, &mut rx).await {
                Ok(()) => {}
                Err(e) if self.mismatch.load(Relaxed) => {
                    // edge-firewall.md §4: a version mismatch → the edge refuses to start (a
                    // broken install or an update half-way; the updater's readiness wait then
                    // rolls the update back). Exiting is how this critical task refuses. The
                    // reason is the one recorded first, even when the fast connection saw it and
                    // this session then failed otherwise.
                    self.fail_queued(&mut rx);
                    anyhow::bail!("{}", self.incompatible().unwrap_or_else(|| e.to_string()));
                }
                Err(e) => {
                    tracing::warn!("helper control connection: {e}");
                    self.state.rcu(|cur| {
                        let mut st = HelperState::clone(cur);
                        st.connected = false;
                        st
                    });
                    self.note_reachable(false);
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(self.tuning.reconnect.1);
            if self.state.load().connected {
                backoff = self.tuning.reconnect.0;
            }
        }
    }

    fn fail_queued(&self, rx: &mut mpsc::Receiver<CtlReq>) {
        while let Ok(r) = rx.try_recv() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = r
                .reply
                .send(Err(ConnError::Io("the helper is unreachable".into())));
        }
    }

    async fn session(
        self: &Arc<Self>,
        c: &mut Conn,
        rx: &mut mpsc::Receiver<CtlReq>,
    ) -> Result<(), ConnError> {
        let me = Arc::clone(self);
        let mut on_event = move |f: Frame| me.handle_event(f);
        let hello: HelloResponse = c
            .request(
                kind::HELLO,
                &HelloRequest {
                    proto_version: PROTO_VERSION,
                    events: true,
                },
                self.tuning.request_timeout,
                &mut on_event,
            )
            .await?;
        if hello.proto_version != PROTO_VERSION {
            // The edge, helper and updater ship together (edge.md §14): a mismatch means a broken
            // install or an update half-way. The edge refuses to run (edge-firewall.md §4) and
            // reports it: the journal and an event in the spool (delivered once a compatible
            // edge runs; until then core sees only silence, see `logs::ingest`).
            return Err(ConnError::Invalid(self.note_mismatch(&hello, "control")));
        }
        self.state.store(Arc::new(HelperState {
            connected: true,
            rules_ok: hello.rules_ok,
            conditions: hello.conditions.clone(),
            local_dst: LocalNets::default(),
            pid: c.pid,
            helper_version: crate::diag::truncate(&hello.helper_version, 64),
        }));
        self.note_reachable(true);
        self.apply_conditions(&hello.conditions);
        self.note_fill(&hello.sets);
        if self.seeded.load(Relaxed) {
            // A reconnect: ops may have failed meanwhile, and a `rules_repaired` sent while
            // disconnected is lost; the reconcile finds and fixes both.
            self.reconcile_soon();
        } else {
            self.seed(c).await?;
            self.seeded.store(true, Relaxed);
            self.seed_done.notify_waiters();
            let me = Arc::clone(self);
            tokio::spawn(async move {
                while !me.clock.synced() {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                me.replay_allows();
                me.reconcile_soon();
            });
            self.reconcile_soon();
        }
        let mut applied = false;
        let mut reconcile = tokio::time::interval(self.tuning.reconcile_every);
        reconcile.tick().await;
        loop {
            // Listening before `needed` is read: a config without the helper that takes over
            // while this turn sends its `apply` still ends the session at once.
            let wake = self.wake.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            if !self.needed() {
                return Ok(());
            }
            let v = self.view.load_full();
            if v.active && !applied && !self.releasing.load(Relaxed) {
                let r: ApplyResponse = c
                    .request(kind::APPLY, &v.apply, self.tuning.apply_timeout, &mut on_event)
                    .await?;
                applied = true;
                self.state.rcu(|cur| {
                    let mut st = HelperState::clone(cur);
                    st.rules_ok = r.rules_ok;
                    st
                });
                self.apply_conditions(&r.conditions);
            }
            tokio::select! {
                req = rx.recv() => {
                    let Some(req) = req else { return Ok(()) };
                    let r: Result<serde_json::Value, ConnError> =
                        c.request(req.kind, &req.data, req.timeout, &mut on_event).await;
                    let io = matches!(r, Err(ConnError::Io(_)));
                    if let Ok(v) = &r && req.kind == kind::APPLY {
                        let a: ApplyResponse = serde_json::from_value(v.clone()).unwrap_or_default();
                        self.apply_conditions(&a.conditions);
                    }
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort channel send; receiver may have dropped")]
                    let _ = req.reply.send(r.clone());
                    if io {
                        return r.map(|_| ());
                    }
                }
                f = c.read_frame() => {
                    let f = f?;
                    if f.id.is_none() {
                        self.handle_event(f);
                    }
                }
                _ = reconcile.tick() => {
                    self.reconcile_asked.fetch_add(1, Relaxed);
                    self.reconcile(c).await?;
                }
                // A pass that began after the request has served it already.
                _ = self.reconcile_now.notified() => {
                    if self.reconcile_due() {
                        self.reconcile(c).await?;
                    }
                }
                _ = self.apply_now.notified() => { applied = false; }
                _ = &mut wake => {}
            }
        }
    }

    /// The fast connection: coalesced `ensure` and `delete` batches, each op completed in
    /// [`Self::complete`]. It says `hello` first (without events) and is used only once the
    /// protocol version matches (edge-firewall.md §4).
    pub async fn run_fast(self: Arc<Self>) -> anyhow::Result<()> {
        let Some(mut rx) = self.fast_rx.lock().unwrap_or_else(|p| p.into_inner()).take() else {
            std::future::pending::<()>().await;
            return Ok(());
        };
        let mut held: VecDeque<Op> = VecDeque::new();
        let mut backoff = self.tuning.reconnect.0;
        // Ops failed since the last connection: the reconcile after a reconnect fixes them.
        let mut lost = false;
        // When a reconcile was last asked for on account of ops the full queue refused.
        let mut drop_reconcile: Option<tokio::time::Instant> = None;
        loop {
            if !self.needed() {
                lost |= self.fail_ops(&mut held, &mut rx) > 0;
                tokio::select! {
                    _ = self.wait_needed() => {}
                    op = rx.recv() => {
                        if let Some(op) = op {
                            self.complete(op, &OpResult::Unreachable);
                        }
                        continue;
                    }
                }
            }
            let mut ignore = |_f: Frame| {};
            let conn = match Conn::connect(&self.tuning.socket, self.tuning.connect_timeout).await {
                Ok(mut c) => {
                    let hello: Result<HelloResponse, ConnError> = c
                        .request(
                            kind::HELLO,
                            &HelloRequest {
                                proto_version: PROTO_VERSION,
                                events: false,
                            },
                            self.tuning.request_timeout,
                            &mut ignore,
                        )
                        .await;
                    match hello {
                        Ok(h) if h.proto_version == PROTO_VERSION => {
                            // Up before startup is told: a config that goes live on this
                            // `hello` finds the connection its answers' ops go out on.
                            self.fast_up.store(true, Relaxed);
                            if !self.fast_hello.swap(true, Relaxed) {
                                self.seed_done.notify_waiters();
                            }
                            Some(c)
                        }
                        Ok(h) => {
                            // Never an `ensure` to a helper speaking another protocol: the edge
                            // refuses to run, whichever connection sees it first (§4).
                            let reason = self.note_mismatch(&h, "fast");
                            self.fail_ops(&mut held, &mut rx);
                            anyhow::bail!("{reason}");
                        }
                        Err(_) => None,
                    }
                }
                Err(_) => None,
            };
            let Some(mut c) = conn else {
                self.note_reachable(false);
                lost |= self.fail_ops(&mut held, &mut rx) > 0;
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(self.tuning.reconnect.1);
                continue;
            };
            backoff = self.tuning.reconnect.0;
            if std::mem::take(&mut lost) {
                self.reconcile_soon();
            }
            loop {
                // Listening before `needed` is read: a config without the helper that takes
                // over just after the check still ends this turn.
                let wake = self.wake.notified();
                tokio::pin!(wake);
                wake.as_mut().enable();
                if !self.needed() {
                    break;
                }
                let first = match held.pop_front().or_else(|| rx.try_recv().ok()) {
                    Some(o) => o,
                    None => {
                        // The queue has drained: what it refused while full is compared now,
                        // or once the last such reconcile is `drop_reconcile_every` old.
                        let due = drop_reconcile.map(|at| at + self.tuning.drop_reconcile_every);
                        let wait = self.dropped.load(Relaxed)
                            && due.is_some_and(|d| d > tokio::time::Instant::now());
                        if !wait && self.dropped.swap(false, Relaxed) {
                            drop_reconcile = Some(tokio::time::Instant::now());
                            self.reconcile_soon();
                        }
                        let later = async {
                            match due {
                                Some(d) if wait => tokio::time::sleep_until(d).await,
                                _ => std::future::pending().await,
                            }
                        };
                        tokio::select! {
                            o = rx.recv() => match o { Some(o) => o, None => return Ok(()) },
                            _ = &mut wake => continue,
                            () = later => continue,
                        }
                    }
                };
                let k = first.kind;
                let mut batch = vec![first];
                while batch.len() < BATCH {
                    let next = match held.pop_front() {
                        Some(o) => Some(o),
                        None => rx.try_recv().ok(),
                    };
                    match next {
                        Some(o) if o.kind == k => batch.push(o),
                        Some(o) => {
                            held.push_front(o);
                            break;
                        }
                        None => break,
                    }
                }
                let entries: Vec<_> = batch.iter().map(|o| o.key.entry(o.timeout_s)).collect();
                let r: Result<EnsureResponse, ConnError> = match k {
                    OpKind::Ensure => {
                        c.request(
                            kind::ENSURE,
                            &EnsureRequest { entries },
                            self.tuning.request_timeout,
                            &mut ignore,
                        )
                        .await
                    }
                    OpKind::Delete => {
                        c.request(
                            kind::DELETE,
                            &DeleteRequest { entries },
                            self.tuning.request_timeout,
                            &mut ignore,
                        )
                        .await
                    }
                };
                match r {
                    Ok(resp) => {
                        for (i, op) in batch.into_iter().enumerate() {
                            let res = match resp.failed.iter().find(|f| f.index == i) {
                                Some(f) => OpResult::Failed(crate::diag::truncate(&f.reason, 64)),
                                None => OpResult::Ok,
                            };
                            self.complete(op, &res);
                        }
                    }
                    Err(ConnError::Helper { code, .. }) => {
                        for op in batch {
                            self.complete(op, &OpResult::Failed(code.clone()));
                        }
                    }
                    Err(e) => {
                        self.fast_up.store(false, Relaxed);
                        for op in batch {
                            self.complete(op, &OpResult::Unreachable);
                        }
                        lost = true;
                        tracing::debug!("helper fast connection: {e}");
                        self.note_reachable(false);
                        break;
                    }
                }
            }
            self.fast_up.store(false, Relaxed);
        }
    }

    /// Fails every held and queued op (the helper isn't reachable or isn't needed); returns how
    /// many.
    fn fail_ops(&self, held: &mut VecDeque<Op>, rx: &mut mpsc::Receiver<Op>) -> usize {
        let mut n = 0usize;
        for op in held.drain(..) {
            self.complete(op, &OpResult::Unreachable);
            n += 1;
        }
        while let Ok(op) = rx.try_recv() {
            self.complete(op, &OpResult::Unreachable);
            n += 1;
        }
        n
    }

    /// Prunes the shadow map and keeps `helper_unreachable` current.
    pub async fn run_maintenance(self: Arc<Self>, neighbours: Arc<Neighbours>) -> anyhow::Result<()> {
        let mut events = neighbours.subscribe();
        // Startup (or a supervisor restart) can happen after a neighbour moved. Such
        // events precede this subscription and produce no Lagged notification.
        self.neighbour_catch_up(&neighbours.snapshot());
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut last_prune = Instant::now();
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                e = events.recv() => match e {
                    Ok(ev) => self.neighbour_event(ev),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!("{n} neighbour events missed: reconciling with the neighbour table");
                        self.neighbour_catch_up(&neighbours.snapshot());
                    }
                    Err(_) => events = neighbours.subscribe(),
                }
            }
            if self.needed() && !self.state.load().connected {
                self.note_reachable(false);
            }
            if last_prune.elapsed() >= Duration::from_secs(30) {
                last_prune = Instant::now();
                self.prune();
            }
        }
    }

    /// Drops entries that lapsed more than the reconcile's 5 s tolerance ago (edge-firewall.md
    /// §3): the kernel's whole-second timeout outlives the shadow map's expiry a little, so a
    /// reconcile right after must still know the entry or it would delete it as unknown.
    fn prune(&self) {
        let now = self.now_s();
        self.shadow().prune(now.saturating_sub(RECONCILE_SLACK));
    }

    /// The heartbeat's helper fields: `status` (rejects growth, set fill, conditions).
    pub async fn snapshot(&self) -> HelperSnapshot {
        if !self.needed() {
            return HelperSnapshot::default();
        }
        let r = self
            .control(
                kind::STATUS,
                serde_json::json!({}),
                self.tuning.request_timeout.min(Duration::from_secs(2)),
            )
            .await;
        let st = self.state.load_full();
        let mut fw = None;
        if let Ok(v) = r
            && let Ok(s) = serde_json::from_value::<StatusResponse>(v)
        {
            let rj = self.rejects.fetch_add(s.rejects, Relaxed) + s.rejects;
            let mrj = self.mon_rejects.fetch_add(s.mon_rejects, Relaxed) + s.mon_rejects;
            self.apply_conditions(&s.conditions);
            self.note_fill(&s.sets);
            // From the state as it is now: `st` predates the conditions just applied.
            self.state.rcu(|cur| {
                let mut st2 = HelperState::clone(cur);
                st2.rules_ok = s.rules_ok;
                st2
            });
            fw = Some(FwStats {
                entries: s.sets.iter().map(|x| x.entries).sum(),
                max: s.sets.iter().map(|x| x.max).sum(),
                rejects: rj,
                mon_rejects: mrj,
            });
        }
        let pid = st.pid;
        HelperSnapshot {
            pid,
            cpu_ms: pid.and_then(|p| crate::sysinfo::cpu_ms(Some(p))),
            rss: pid.and_then(|p| crate::sysinfo::rss(Some(p))),
            fw,
        }
    }
}

/// What a reconcile found, and the ops that put the kernel right.
#[derive(Debug, Default, PartialEq, Eq)]
struct Diff {
    missing: u64,
    unknown: u64,
    longer: u64,
    ensures: Vec<(FwKey, u32)>,
    deletes: Vec<FwKey>,
    /// The keys counted in `missing`.
    short: Vec<FwKey>,
}

/// Compares a dump of the timed sets (`kernel`: remaining timeouts at `now`) with the shadow map
/// (edge-firewall.md §3 "Reconcile"). Keys changed at or after `start` (the first dump request)
/// and keys an answer waits on don't count, nor differences within [`RECONCILE_SLACK`] either
/// way: a kernel entry the shadow map let lapse at most that long ago isn't unknown (whole-second
/// timeouts and the add's latency make the kernel's outlive the shadow map's by up to a second,
/// and an entry can lapse during the dump), and one the shadow map holds for at most that much
/// longer isn't missing.
fn reconcile_diff(
    sh: &Shadow,
    kernel: &[(SetId, Vec<(FwKey, u32)>)],
    now: u64,
    start: u64,
    inflight: &std::collections::HashSet<FwKey>,
) -> Diff {
    let mut d = Diff::default();
    let recent = |e: &shadow::Entry| u64::from(e.changed) >= start;
    for (set, entries) in kernel {
        let held: HashMap<FwKey, u32> = entries.iter().copied().collect();
        for (k, t) in entries {
            if inflight.contains(k) {
                continue;
            }
            match sh.get(k) {
                Some(e) if recent(e) => {}
                Some(e) if e.exp() > now => {
                    let k_exp = now + u64::from(*t);
                    if *t != 0 && k_exp > e.exp() + RECONCILE_SLACK {
                        d.longer += 1;
                        d.ensures.push((*k, timeout_s((e.exp() - now).max(1))));
                    }
                }
                // Lapsed in the shadow map moments ago: the kernel's whole-second timeout
                // outlives it a little.
                Some(e)
                    if *t != 0
                        && e.exp() + RECONCILE_SLACK > now
                        && now + u64::from(*t) <= e.exp() + RECONCILE_SLACK => {}
                _ => {
                    d.unknown += 1;
                    d.deletes.push(*k);
                }
            }
        }
        for (k, exp) in sh.live_keys(*set, now) {
            if inflight.contains(&k) || sh.get(&k).is_some_and(recent) {
                continue;
            }
            let missing = match held.get(&k) {
                // About to lapse in the shadow map too: the kernel let it go a little earlier.
                None => exp > now + RECONCILE_SLACK,
                Some(t) => *t != 0 && now + u64::from(*t) + RECONCILE_SLACK < exp,
            };
            if missing {
                d.missing += 1;
                d.ensures.push((k, timeout_s((exp - now).max(1))));
                d.short.push(k);
            }
        }
    }
    d
}

impl View {
    /// `ack_wait_ms` (edge-firewall.md §3), bounded.
    fn ack_wait(&self) -> u32 {
        self.ack_wait_ms.clamp(1, 5000)
    }
}

/// The data path's firewall ensure point.
pub struct FwHook(pub Arc<FwClient>);

#[async_trait]
impl FirewallEnsure for FwHook {
    async fn ensure(&self, req: &FwRequest<'_>) -> FwOutcome {
        self.0.ensure(req).await
    }
    fn enabled(&self) -> bool {
        self.0.needed()
    }
}

/// The foundation's helper hooks.
pub struct FwHelperHooks(pub Arc<FwClient>);

#[async_trait]
impl HelperProbe for FwHelperHooks {
    async fn snapshot(&self) -> HelperSnapshot {
        self.0.snapshot().await
    }
}

impl FwHelperHooks {
    /// Startup step 2 for `config`: seeded, not yet (temporary), or [`HelperIncompatible`].
    pub async fn seed_config(&self, config: &EdgeConfig) -> anyhow::Result<()> {
        let mut v = View::of(config);
        v.active = false;
        self.0.view.store(Arc::new(v));
        self.0.set_needed(true);
        match self.0.wait_seeded().await {
            Seeding::Seeded => Ok(()),
            Seeding::Pending => anyhow::bail!("the helper didn't answer in time; seeding when it does"),
            Seeding::Incompatible(reason) => Err(HelperIncompatible(reason).into()),
        }
    }
}

#[async_trait]
impl HelperSeed for FwHelperHooks {
    async fn seed(&self, _edge: &Edge, config: &EdgeConfig) -> anyhow::Result<()> {
        self.seed_config(config).await
    }
}

/// The `helper` firmware self-check (edge-unifi.md §1): the helper answers `hello` with
/// `rules_ok`.
pub struct HelperCheck(pub Arc<FwClient>);

#[async_trait]
impl SelfCheck for HelperCheck {
    fn name(&self) -> &'static str {
        "helper"
    }
    fn applies(&self, _edge: &Edge) -> bool {
        self.0.needed()
    }
    async fn passes(&self, _edge: &Edge) -> bool {
        let st = self.0.state.load();
        st.connected && st.rules_ok
    }
}

/// The `redirect` self-check (edge-unifi.md §1): the port-53 redirect is present.
pub struct RedirectSelfCheck(pub Arc<FwClient>);

#[async_trait]
impl SelfCheck for RedirectSelfCheck {
    fn name(&self) -> &'static str {
        "redirect"
    }
    fn applies(&self, _edge: &Edge) -> bool {
        self.0.needed() && self.0.view.load().redirect
    }
    async fn passes(&self, _edge: &Edge) -> bool {
        let st = self.0.state.load();
        st.connected && st.conditions.redirect_missing.is_empty()
    }
}

/// An ipset timeout of `secs`, capped at [`MAX_TIMEOUT_S`].
fn timeout_s(secs: u64) -> u32 {
    u32::try_from(secs).map_or(MAX_TIMEOUT_S, |s| s.min(MAX_TIMEOUT_S))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use picket_api::helper::{DumpRequest, HelloRequest};
    use tokio::net::UnixListener;
    use tokio_util::codec::{Framed, LengthDelimitedCodec};

    use crate::dns::FwAddr;
    use crate::dns::profiles::DeviceKey;
    use picket_api::edge_config::ProfileFirewall;

    mod confirm;

    /// What the fake helper does and saw.
    #[derive(Default)]
    struct FakeState {
        delay: Duration,
        /// The protocol version it answers `hello` with (0: this edge's).
        proto: u32,
        /// The version it answers a `hello` without events (the fast connection) with, when set.
        fast_proto: Option<u32>,
        /// `hello`s answered.
        hellos: usize,
        /// Hold every `dump` until notified.
        pause_dump: Option<Arc<Notify>>,
        /// Hold the fast connection's `hello` until notified.
        pause_fast_hello: Option<Arc<Notify>>,
        /// `dump` pages per set name.
        dump: HashMap<String, Vec<picket_api::helper::SetEntry>>,
        ensured: Vec<picket_api::helper::SetEntry>,
        deleted: Vec<picket_api::helper::SetEntry>,
        /// Every ensure (true) and delete (false) entry, in the order the helper applied them.
        log: Vec<(bool, picket_api::helper::SetEntry)>,
        /// Entries from these sources fail (`set_full`).
        fail_src: Vec<IpAddr>,
        /// Entries to these destinations fail, each with its reason.
        fail_dst: Vec<(IpAddr, String)>,
        /// Hold the next ensure's acknowledgement after recording the installed entries.
        pause_ensure: Option<Arc<Notify>>,
        dumps: usize,
        /// `dump`s held by `pause_dump` so far.
        dumps_held: usize,
        /// Every `apply`, in the order the helper got them.
        applies: Vec<ApplyRequest>,
        /// Hold the next `apply`'s response until notified (it is recorded first).
        pause_apply: Option<Arc<Notify>>,
        /// An `apply` without interfaces is answered `ok: false`.
        refuse_empty_apply: bool,
        /// Connections that ended.
        closed: usize,
        /// Connections that said `hello` with events.
        events: Vec<mpsc::UnboundedSender<Frame>>,
    }

    /// A fake helper: answers `hello`, `dump` (the configured entries, paged), `apply` and
    /// `status`; `ensure` after `delay`, failing entries whose destination is 9.9.9.9 with
    /// `set_full`. Records what it got and can push events and be restarted.
    struct Fake {
        path: std::path::PathBuf,
        _dir: tempfile::TempDir,
        ensures: Arc<AtomicUsize>,
        entries: Arc<AtomicUsize>,
        st: Arc<Mutex<FakeState>>,
        tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    }

    impl Fake {
        fn st(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.st.lock().unwrap()
        }
        /// Sends an event on every connection that asked for them.
        fn event(&self, kind_: &str, data: serde_json::Value) {
            let f = Frame {
                kind: kind_.into(),
                id: None,
                data,
            };
            self.st().events.retain(|tx| tx.send(f.clone()).is_ok());
        }
        /// Stops serving: the socket goes away and every connection closes.
        fn stop(&self) {
            for t in self.tasks.lock().unwrap().drain(..) {
                t.abort();
            }
            self.st().events.clear();
            #[expect(clippy::let_underscore_must_use, reason = "best-effort test fixture cleanup")]
            let _ = std::fs::remove_file(&self.path);
        }
        /// Serves again at the same path.
        fn restart(&self) {
            self.stop();
            serve_fake(&self.path, &self.st, &self.ensures, &self.entries, &self.tasks);
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            for t in self.tasks.lock().unwrap().drain(..) {
                t.abort();
            }
        }
    }

    fn serve_fake(
        path: &std::path::Path,
        st: &Arc<Mutex<FakeState>>,
        ensures: &Arc<AtomicUsize>,
        entries: &Arc<AtomicUsize>,
        tasks: &Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    ) {
        let l = UnixListener::bind(path).unwrap();
        let (st, e1, e2, t2) = (
            Arc::clone(st),
            Arc::clone(ensures),
            Arc::clone(entries),
            Arc::clone(tasks),
        );
        let accept = tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                let (st, e1, e2) = (Arc::clone(&st), Arc::clone(&e1), Arc::clone(&e2));
                let conn = tokio::spawn(async move {
                    let mut io = Framed::new(s, LengthDelimitedCodec::new());
                    let (etx, mut erx) = mpsc::unbounded_channel::<Frame>();
                    loop {
                        let b = tokio::select! {
                            b = io.next() => match b {
                                Some(Ok(b)) => b,
                                _ => {
                                    st.lock().unwrap().closed += 1;
                                    return;
                                }
                            },
                            ev = erx.recv() => {
                                let Some(ev) = ev else { continue };
                                if io.send(Bytes::from(serde_json::to_vec(&ev).unwrap())).await.is_err() {
                                    return;
                                }
                                continue;
                            }
                        };
                        let f: Frame = serde_json::from_slice(&b).unwrap();
                        let data = match f.kind.as_str() {
                            kind::HELLO => {
                                let r: HelloRequest = f.parse_data().unwrap();
                                let pause = st.lock().unwrap().pause_fast_hello.clone();
                                if let (false, Some(p)) = (r.events, pause) {
                                    p.notified().await;
                                }
                                let mut g = st.lock().unwrap();
                                g.hellos += 1;
                                if r.events {
                                    g.events.push(etx.clone());
                                }
                                let proto = if g.proto == 0 { PROTO_VERSION } else { g.proto };
                                let proto = if r.events {
                                    proto
                                } else {
                                    g.fast_proto.unwrap_or(proto)
                                };
                                serde_json::json!({"proto_version": proto, "rules_ok": true, "helper_version": "0.0.9"})
                            }
                            kind::DUMP => {
                                let pause = st.lock().unwrap().pause_dump.clone();
                                if let Some(p) = pause {
                                    st.lock().unwrap().dumps_held += 1;
                                    p.notified().await;
                                }
                                let r: DumpRequest = f.parse_data().unwrap();
                                let mut g = st.lock().unwrap();
                                g.dumps += 1;
                                let all = g.dump.get(&r.set).cloned().unwrap_or_default();
                                let from: usize = r.cursor.as_deref().map_or(0, |c| c.parse().unwrap());
                                let to = (from + r.limit as usize).min(all.len());
                                let next = (to < all.len()).then(|| to.to_string());
                                serde_json::json!({"entries": all[from..to], "next_cursor": next})
                            }
                            kind::APPLY => {
                                let r: ApplyRequest = f.parse_data().unwrap();
                                let (pause, ok) = {
                                    let mut g = st.lock().unwrap();
                                    let ok = !(g.refuse_empty_apply && r.interfaces.is_empty());
                                    g.applies.push(r);
                                    (g.pause_apply.take(), ok)
                                };
                                if let Some(p) = pause {
                                    p.notified().await;
                                }
                                serde_json::json!({"ok": ok, "rules_ok": true})
                            }
                            kind::STATUS => serde_json::json!({"rules_ok": true, "rejects": 2}),
                            kind::ENSURE | kind::DELETE => {
                                let r: EnsureRequest = f.parse_data().unwrap();
                                let (delay, fail_src, fail_dst, pause) = {
                                    let mut g = st.lock().unwrap();
                                    let is_e = f.kind == kind::ENSURE;
                                    g.log.extend(r.entries.iter().cloned().map(|e| (is_e, e)));
                                    if f.kind == kind::ENSURE {
                                        g.ensured.extend(r.entries.iter().cloned());
                                    } else {
                                        g.deleted.extend(r.entries.iter().cloned());
                                    }
                                    let pause = if is_e { g.pause_ensure.take() } else { None };
                                    (g.delay, g.fail_src.clone(), g.fail_dst.clone(), pause)
                                };
                                if f.kind == kind::ENSURE {
                                    e1.fetch_add(1, Relaxed);
                                    e2.fetch_add(r.entries.len(), Relaxed);
                                }
                                if let Some(pause) = pause {
                                    pause.notified().await;
                                }
                                tokio::time::sleep(delay).await;
                                let failed: Vec<serde_json::Value> = r
                                    .entries
                                    .iter()
                                    .enumerate()
                                    .filter_map(|(i, e)| {
                                        let reason = if e.dst == "9.9.9.9".parse::<IpAddr>().unwrap()
                                            || e.src.is_some_and(|s| fail_src.contains(&s))
                                        {
                                            Some("set_full")
                                        } else {
                                            fail_dst
                                                .iter()
                                                .find(|(d, _)| *d == e.dst)
                                                .map(|(_, r)| r.as_str())
                                        };
                                        reason.map(|r| serde_json::json!({"index": i, "reason": r}))
                                    })
                                    .collect();
                                serde_json::json!({"ok": failed.is_empty(), "failed": failed})
                            }
                            _ => serde_json::json!({}),
                        };
                        let out = Frame {
                            kind: f.kind.clone(),
                            id: f.id,
                            data,
                        };
                        if io
                            .send(Bytes::from(serde_json::to_vec(&out).unwrap()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                });
                t2.lock().unwrap().push(conn);
            }
        });
        tasks.lock().unwrap().push(accept);
    }

    fn fake(delay: Duration) -> Fake {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.sock");
        let f = Fake {
            path,
            _dir: dir,
            ensures: Arc::new(AtomicUsize::new(0)),
            entries: Arc::new(AtomicUsize::new(0)),
            st: Arc::new(Mutex::new(FakeState {
                delay,
                ..FakeState::default()
            })),
            tasks: Arc::new(Mutex::new(Vec::new())),
        };
        serve_fake(&f.path, &f.st, &f.ensures, &f.entries, &f.tasks);
        f
    }

    fn client(path: &std::path::Path) -> Arc<FwClient> {
        client_h(path).0
    }

    /// A client and its control task (to see it end).
    fn client_h(path: &std::path::Path) -> (Arc<FwClient>, tokio::task::JoinHandle<anyhow::Result<()>>) {
        client_t(path, |_| {})
    }

    /// A client with its tuning adjusted, and its control task.
    fn client_t(
        path: &std::path::Path,
        adjust: impl FnOnce(&mut FwTuning),
    ) -> (Arc<FwClient>, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let w = client_w(path, adjust);
        (w.c, w.ctl)
    }

    /// A client, both its tasks and what it logs.
    struct Wired {
        c: Arc<FwClient>,
        ctl: tokio::task::JoinHandle<anyhow::Result<()>>,
        fast: tokio::task::JoinHandle<anyhow::Result<()>>,
        logs: crate::logs::ProducerRx,
    }

    impl Wired {
        /// The `helper_protocol_mismatch` events logged so far.
        fn mismatch_events(&mut self) -> Vec<serde_json::Value> {
            let mut out = Vec::new();
            while let Ok(e) = self.logs.rx.try_recv() {
                let v: serde_json::Value = serde_json::from_str(&e.line).unwrap();
                if v["kind"] == event_kind::HELPER_PROTOCOL_MISMATCH {
                    out.push(v);
                }
            }
            out
        }
    }

    fn client_w(path: &std::path::Path, adjust: impl FnOnce(&mut FwTuning)) -> Wired {
        let (logs, rx) = LogProducer::new("b".into(), Arc::default());
        let d = tempfile::tempdir().unwrap();
        let mut tuning = FwTuning {
            socket: path.to_path_buf(),
            reconnect: (Duration::from_millis(20), Duration::from_millis(100)),
            seed_wait: Duration::from_millis(500),
            ..FwTuning::default()
        };
        adjust(&mut tuning);
        let c = FwClient::new(
            tuning,
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.keep().join("allows.json"), logs),
        );
        let ctl = tokio::spawn(Arc::clone(&c).run_control());
        let fast = tokio::spawn(Arc::clone(&c).run_fast());
        Wired {
            c,
            ctl,
            fast,
            logs: rx,
        }
    }

    fn cfg(ack_wait_ms: u32) -> EdgeConfig {
        serde_json::from_value(serde_json::json!({
            "firewall": {"interfaces": [{"name": "br0", "mode": "enforce"}], "ack_wait_ms": ack_wait_ms},
        }))
        .unwrap()
    }

    async fn ensure(c: &FwClient, fw: &ProfileFirewall, dst: &str, ttl: u32) -> FwOutcome {
        let dev = DeviceKey::Addr("192.168.1.10".parse().unwrap());
        let addrs = [FwAddr {
            ip: dst.parse().unwrap(),
            client_ttl: ttl,
        }];
        c.ensure(&FwRequest {
            client: "192.168.1.10".parse().unwrap(),
            device: &dev,
            profile: "p",
            firewall: fw,
            addrs: &addrs,
        })
        .await
    }

    async fn ensure_mac(c: &FwClient, client: IpAddr, mac: Mac, dst: IpAddr, ttl: u32) -> FwOutcome {
        let device = DeviceKey::Mac(mac);
        let firewall = ProfileFirewall::default();
        let addrs = [FwAddr {
            ip: dst,
            client_ttl: ttl,
        }];
        c.ensure(&FwRequest {
            client,
            device: &device,
            profile: "p",
            firewall: &firewall,
            addrs: &addrs,
        })
        .await
    }

    #[tokio::test]
    async fn first_discovery_adopts_seeded_dns_access_and_a_later_move_revokes_it() {
        for catch_up in [false, true] {
            let f = fake(Duration::ZERO);
            let k = pkey("192.168.1.50", "100.100.100.100");
            f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);
            let c = client(&f.path);
            ready(&c).await;
            let before = c.live_exp(&k).unwrap();
            assert_eq!(c.shadow().get(&k).unwrap().dns_owner, None);
            let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
            let ip = k.src.unwrap();
            c.neighbours.replace(&[(ip, a)]);
            if catch_up {
                c.neighbour_catch_up(&c.neighbours.snapshot());
            } else {
                c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
            }
            assert_eq!(
                c.live_exp(&k),
                Some(before),
                "first discovery must keep cached DNS access"
            );
            assert_eq!(
                c.shadow().get(&k).unwrap().dns_owner,
                Some(owner_of(&crate::neighbours::format_mac(&a)))
            );
            c.neighbours.replace(&[(ip, b)]);
            c.neighbour_catch_up(&c.neighbours.snapshot());
            assert!(
                c.live_exp(&k).is_none(),
                "a different device must not inherit seeded access"
            );
        }
    }

    #[tokio::test]
    async fn admitted_dns_access_survives_a_full_backfill_table() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let mac = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        c.neighbours.replace(&[(k.src.unwrap(), mac)]);
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..shadow::MAX_GRANTS_PER_DEVICE as u32 {
                assert!(sh.grant(mac, SetId::P4, ip4(0x0a00_0000 + i), now + 600));
            }
            assert!(!sh.grant(mac, k.set, k.dst, now + 600));
        }
        assert!(!ensure_mac(&c, k.src.unwrap(), mac, k.dst, 300).await.servfail());
        let before = c.live_exp(&k).unwrap();
        assert!(c.shadow().grant_exp(&mac, k.set, k.dst, c.now_s()).is_none());
        c.neighbour_catch_up(&c.neighbours.snapshot());
        assert_eq!(c.live_exp(&k), Some(before));
        assert!(!f.st().deleted.iter().any(|e| e.src == k.src && e.dst == k.dst));
    }

    #[tokio::test]
    async fn a_pending_dns_ack_cannot_reopen_a_previous_devices_access() {
        for cleanup in 0..3 {
            for fresh_request in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
                let k = pkey("192.168.1.50", "100.100.100.100");
                let ip = k.src.unwrap();
                c.neighbours.replace(&[(ip, a)]);
                let pause = Arc::new(Notify::new());
                f.st().pause_ensure = Some(Arc::clone(&pause));
                let (old, new) = tokio::join!(ensure_mac(&c, ip, a, k.dst, 600), async {
                    assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
                    assert!(
                        c.shadow().get(&k).is_none(),
                        "the helper has installed the still-pending key"
                    );
                    c.neighbours.replace(&[(ip, b)]);
                    match cleanup {
                        1 => c.neighbour_event(NeighbourEvent::Gained { mac: b, ip }),
                        2 => c.neighbour_catch_up(&c.neighbours.snapshot()),
                        _ => {} // completion must also detect a move not yet processed
                    }
                    if fresh_request {
                        let (new, ()) = tokio::join!(ensure_mac(&c, ip, b, k.dst, 1), async {
                            let owner = Some(owner_of(&crate::neighbours::format_mac(&b)));
                            assert!(
                                until(Duration::from_secs(5), || c
                                    .inflight()
                                    .get(&k)
                                    .is_some_and(|f| f.dns_owner == owner && !f.revoked))
                                .await
                            );
                            pause.notify_one();
                        });
                        Some(new)
                    } else {
                        pause.notify_one();
                        None
                    }
                });
                if let Some(new) = new {
                    assert!(old.servfail(), "A's waiter must not accept B's success");
                    assert!(!new.servfail() && !new.late);
                    let e = *c.shadow().get(&k).unwrap();
                    let owner_b = owner_of(&crate::neighbours::format_mac(&b));
                    assert_eq!(e.owner, owner_b, "charge the completed key to B");
                    assert_eq!(c.shadow().share_of(owner_b, k.set), 1);
                    assert_eq!(c.shadow().pending_of(owner_b, k.set), 0);
                    assert_eq!(
                        c.shadow()
                            .share_of(owner_of(&crate::neighbours::format_mac(&a)), k.set),
                        0
                    );
                    assert_eq!(e.dns_owner, Some(owner_of(&crate::neighbours::format_mac(&b))));
                    assert!(
                        e.dns_exp < c.now_s() + 300,
                        "B must not inherit A's longer expiry"
                    );
                    assert!(
                        until(Duration::from_secs(5), || ops_on(&f, &k)
                            .last()
                            .is_some_and(|(ensure, secs)| *ensure && *secs < 300))
                        .await
                    );
                } else {
                    assert!(
                        old.servfail(),
                        "a stale answer must retry under the current device's policy"
                    );
                    assert!(c.live_exp(&k).is_none());
                    assert!(
                        until(Duration::from_secs(5), || ops_on(&f, &k)
                            .last()
                            .is_some_and(|(ensure, _)| !ensure))
                        .await
                    );
                }
                assert!(c.inflight().get(&k).is_none());
                assert_eq!(
                    c.shadow()
                        .pending_of(owner_of(&crate::neighbours::format_mac(&a)), k.set),
                    0
                );
            }
        }
    }

    #[test]
    fn a_refused_correction_reports_failure_to_its_waiters() {
        let d = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = FwClient::new(
            FwTuning::default(),
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.path().join("allows.json"), logs),
        );
        drop(c.fast_rx.lock().unwrap().take()); // a correction cannot be accepted
        let k = pkey("192.168.1.50", "100.100.100.100");
        let exp = c.now_s() + 600;
        let (tx, rx) = watch::channel(None);
        c.shadow().reserve(7, k.set);
        c.inflight().insert(
            k,
            Flight {
                tx,
                want: exp,
                dns_owner: None,
                revoked: false,
                correct: true,
                owner: 7,
                reserved: true,
                generation: 0,
            },
        );
        let mut op = FwClient::op(OpKind::Ensure, k, 600, None);
        op.record = Some(Record {
            dns_exp: exp,
            dns_owner: None,
            owner: 7,
            sent_exp: exp,
            reserved: true,
        });
        c.complete(op, &OpResult::Ok);
        assert_eq!(rx.borrow().as_ref().unwrap().result, OpResult::Unreachable);
        assert!(c.shadow().get(&k).unwrap().unconfirmed);
        assert_eq!(c.shadow().pending_of(7, k.set), 0);
    }

    /// An allow's ensure queued before a flight, acked while the move's correction is pending,
    /// confirms the re-created entry; the new owner's answer still waits for the correction
    /// instead of taking the confirmed-entry fast path ahead of the move's delete.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_early_allow_ack_does_not_let_an_answer_skip_a_pending_correction() {
        let d = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = FwClient::new(
            FwTuning::default(),
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.path().join("allows.json"), logs),
        );
        c.set_needed(true);
        c.view.store(Arc::new(View {
            ack_wait_ms: 3000,
            ..View::default()
        }));
        let mut rx = c.fast_rx.lock().unwrap().take().unwrap();
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        let now = c.now_s();
        let (oa, ob) = (owner_of_mac(&a), owner_of_mac(&b));
        // A's IP allow leaves the key unconfirmed behind an ensure without a record.
        {
            let mut sh = c.shadow();
            sh.upsert(k, 0, Some(now + 3600), oa, now);
            sh.unconfirm(&k);
        }
        c.fast_tx
            .try_send(FwClient::op(OpKind::Ensure, k, 3600, None))
            .unwrap();
        // A's answer joins as a flight.
        let c2 = Arc::clone(&c);
        let a_ans = tokio::spawn(async move { ensure_mac(&c2, ip, a, k.dst, 600).await });
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k)).await);
        // The address moves to B: the flight needs a correction, A's entry goes.
        c.neighbours.replace(&[(ip, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
        assert!(c.inflight().get(&k).unwrap().correct);
        assert!(c.shadow().get(&k).is_none());
        // B's IP allow re-creates the entry.
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            sh.upsert(k, 0, Some(now + 3600), ob, now);
            sh.unconfirm(&k);
        }
        c.fast_tx
            .try_send(FwClient::op(OpKind::Ensure, k, 3600, None))
            .unwrap();
        // A's allow ensure is acked first and confirms B's entry.
        let e0 = rx.recv().await.unwrap();
        assert!(e0.record.is_none());
        c.complete(e0, &OpResult::Ok);
        assert!(!c.shadow().get(&k).unwrap().unconfirmed);
        assert!(c.inflight().get(&k).is_some_and(|f| f.correct));
        let c3 = Arc::clone(&c);
        let b_ans = tokio::spawn(async move { ensure_mac(&c3, ip, b, k.dst, 60).await });
        // B reached the decision and joined the flight (A's waiter and B's) instead of answering.
        assert!(
            until(Duration::from_secs(5), || {
                c.inflight().get(&k).is_some_and(|f| f.tx.receiver_count() >= 2)
            })
            .await,
            "B joins the flight"
        );
        assert!(!b_ans.is_finished(), "B waits for the correction");
        // The helper applies the rest in order; B is answered once its key is back.
        let mut kernel = true;
        for _ in 0..10 {
            let Ok(Some(op)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await else {
                break;
            };
            kernel = op.kind == OpKind::Ensure;
            c.complete(op, &OpResult::Ok);
        }
        assert!(kernel, "the last op applied restores the key");
        let b_out = b_ans.await.unwrap();
        assert!(!b_out.servfail() && !b_out.late);
        assert!(a_ans.await.unwrap().servfail());
    }

    /// A's DNS ensure, then A's recordless allow ensure, then the move's delete are queued; B takes
    /// over the flight. The DNS ack queues B's correction behind the delete (clearing
    /// `f.correct`), the allow ack confirms B's entry by key. A second B answer must still wait
    /// for the correction and see it refused, not take the confirmed-entry fast path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_allow_ack_does_not_let_an_answer_skip_a_queued_correction() {
        let d = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = FwClient::new(
            FwTuning::default(),
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.path().join("allows.json"), logs),
        );
        c.set_needed(true);
        c.view.store(Arc::new(View {
            ack_wait_ms: 3000,
            ..View::default()
        }));
        let mut rx = c.fast_rx.lock().unwrap().take().unwrap();
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip });
        let ob = owner_of_mac(&b);
        let servfail_req = |c: Arc<FwClient>| async move {
            let device = DeviceKey::Mac(b);
            let firewall = ProfileFirewall {
                on_full: OnFull::Servfail,
                ..Default::default()
            };
            let addrs = [FwAddr {
                ip: k.dst,
                client_ttl: 60,
            }];
            c.ensure(&FwRequest {
                client: ip,
                device: &device,
                profile: "p",
                firewall: &firewall,
                addrs: &addrs,
            })
            .await
        };
        // 1. A's answer: a recorded ensure (E1) and a flight.
        let c1 = Arc::clone(&c);
        let a_ans = tokio::spawn(async move { ensure_mac(&c1, ip, a, k.dst, 600).await });
        assert!(until(Duration::from_secs(5), || c.inflight().contains_key(&k)).await);
        // 2. A's IP allow: a recordless ensure (E2) behind it.
        let c2 = Arc::clone(&c);
        let a_allow = tokio::spawn(async move {
            c2.grant_allow(&crate::neighbours::format_mac(&a), &[ip], k.dst, 3600)
                .await
        });
        assert!(
            until(Duration::from_secs(5), || c
                .shadow()
                .get(&k)
                .is_some_and(|e| e.allow_exp > 0))
            .await
        );
        // 3. The move to B: the allow-only entry goes (D3), the flight is revoked.
        c.neighbours.replace(&[(ip, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
        assert!(c.shadow().get(&k).is_none());
        assert!(c.inflight().get(&k).is_some_and(|f| f.revoked && f.correct));
        // 4. B's first answer takes the flight over.
        let b1 = tokio::spawn(servfail_req(Arc::clone(&c)));
        assert!(
            until(Duration::from_secs(5), || c.inflight().get(&k).is_some_and(|f| f
                .dns_owner
                == Some(ob)
                && f.generation == 1
                && f.correct))
            .await
        );
        // 5. E1 acked: B's entry recorded, the correction (F4) queued behind D3, `correct` cleared.
        let e1 = rx.recv().await.unwrap();
        assert!(e1.kind == OpKind::Ensure && e1.record.is_some());
        c.complete(e1, &OpResult::Ok);
        assert!(c.shadow().get(&k).is_some_and(|e| e.unconfirmed));
        assert!(c.inflight().get(&k).is_some_and(|f| !f.correct));
        // 6. E2 (A's allow, no record) acked: confirms B's entry by key.
        let e2 = rx.recv().await.unwrap();
        assert!(e2.kind == OpKind::Ensure && e2.record.is_none());
        c.complete(e2, &OpResult::Ok);
        assert!(c.shadow().get(&k).is_some_and(|e| !e.unconfirmed));
        // 7. B's second answer must wait for the correction (D3 and F4 are still queued).
        let b2 = tokio::spawn(servfail_req(Arc::clone(&c)));
        // It joined the flight (A's waiter, B's first and second) instead of answering.
        assert!(
            until(Duration::from_secs(5), || {
                c.inflight().get(&k).is_some_and(|f| f.tx.receiver_count() >= 3)
            })
            .await,
            "B's second answer joins the flight"
        );
        assert!(
            !b2.is_finished(),
            "B's second answer returned before the queued delete and correction were applied: {:?}",
            b2.await.unwrap()
        );
        // 8. The delete lands, then the helper refuses the correction.
        let d3 = rx.recv().await.unwrap();
        assert_eq!(d3.kind, OpKind::Delete);
        c.complete(d3, &OpResult::Ok);
        let f4 = rx.recv().await.unwrap();
        assert!(f4.kind == OpKind::Ensure && f4.record.is_some());
        c.complete(f4, &OpResult::Failed("set_full".into()));
        assert!(b1.await.unwrap().servfail(), "B's first answer sees the refusal");
        assert!(b2.await.unwrap().servfail(), "B's second answer sees the refusal");
        assert!(a_ans.await.unwrap().servfail());
        assert!(a_allow.await.unwrap().is_ok());
        assert!(c.inflight().get(&k).is_none());
    }

    #[tokio::test]
    async fn a_replacement_waits_for_its_correction_and_sees_it_refused() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        c.neighbours.replace(&[(ip, a)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let firewall = ProfileFirewall {
            on_full: OnFull::Servfail,
            ..Default::default()
        };
        let (old, new) = tokio::join!(ensure_mac(&c, ip, a, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            // The address moves (its delete is queued) and B takes over the pending flight.
            c.neighbours.replace(&[(ip, b)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
            // The helper refuses everything from now on, the correction included.
            f.st().fail_src = vec![ip];
            let device = DeviceKey::Mac(b);
            let addrs = [FwAddr {
                ip: k.dst,
                client_ttl: 1,
            }];
            let req = FwRequest {
                client: ip,
                device: &device,
                profile: "p",
                firewall: &firewall,
                addrs: &addrs,
            };
            let (new, ()) = tokio::join!(c.ensure(&req), async {
                let owner = Some(owner_of_mac(&b));
                assert!(
                    until(Duration::from_secs(5), || c
                        .inflight()
                        .get(&k)
                        .is_some_and(|f| f.dns_owner == owner && f.correct))
                    .await
                );
                pause.notify_one();
            });
            new
        });
        assert!(old.servfail(), "A's waiter must not accept B's result");
        assert!(
            new.servfail(),
            "B must not be told its entry is in place when the correction was refused"
        );
        assert!(c.inflight().get(&k).is_none());
        assert!(c.shadow().get(&k).is_none_or(|e| e.unconfirmed));
    }

    #[tokio::test]
    async fn a_dns_request_before_the_gained_event_keeps_seeded_access() {
        let f = fake(Duration::ZERO);
        let k = pkey("192.168.1.50", "100.100.100.100");
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(300)]);
        let c = client(&f.path);
        ready(&c).await;
        let before = c.live_exp(&k).unwrap();
        let a = [0x02, 0, 0, 0, 0, 1];
        let ip = k.src.unwrap();
        // The table has the MAC; maintenance hasn't handled its `Gained` yet.
        c.neighbours.replace(&[(ip, a)]);
        let out = ensure_mac(&c, ip, a, k.dst, 10).await;
        assert!(!out.servfail());
        assert_eq!(c.live_exp(&k), Some(before), "the cached expiry must survive");
        assert_eq!(c.shadow().get(&k).unwrap().dns_owner, Some(owner_of_mac(&a)));
        assert!(!f.st().deleted.iter().any(|e| e.src == k.src && e.dst == k.dst));
    }

    #[test]
    fn an_unreserved_flight_whose_entry_vanished_needs_room_to_record() {
        let d = tempfile::tempdir().unwrap();
        let (logs, _rx) = LogProducer::new("b".into(), Arc::default());
        let c = FwClient::new(
            FwTuning::default(),
            Neighbours::new(),
            Interfaces::new(),
            Conditions::new(logs.clone()),
            logs.clone(),
            Clock::fixed(true),
            AllowsStore::load(&d.path().join("allows.json"), logs),
        );
        let k = pkey("192.168.1.50", "100.100.100.100");
        let now = c.now_s();
        let exp = now + 600;
        {
            let mut sh = c.shadow();
            for i in 0..SHARE {
                let other = FwKey {
                    set: k.set,
                    src: Some("192.168.1.60".parse().unwrap()),
                    dst: ip4(0x0a00_0000 + i),
                };
                sh.upsert_dns(other, exp, 7, Some(7), now);
            }
        }
        // The flight relied on a live entry's charge; that entry was removed meanwhile.
        let (tx, rx) = watch::channel(None);
        c.inflight().insert(
            k,
            Flight {
                tx,
                want: exp,
                dns_owner: Some(7),
                revoked: false,
                correct: false,
                owner: 7,
                reserved: false,
                generation: 0,
            },
        );
        let mut op = FwClient::op(OpKind::Ensure, k, 600, None);
        op.record = Some(Record {
            dns_exp: exp,
            dns_owner: Some(7),
            owner: 7,
            sent_exp: exp,
            reserved: false,
        });
        c.complete(op, &OpResult::Ok);
        assert_eq!(
            rx.borrow().as_ref().unwrap().result,
            OpResult::Failed("set_full".into())
        );
        assert!(c.shadow().get(&k).is_none());
        assert_eq!(c.shadow().share_of(7, k.set), SHARE);
    }

    #[tokio::test]
    async fn a_full_new_owner_cannot_take_another_devices_pending_reservation() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let owner_a = owner_of(&crate::neighbours::format_mac(&a));
        let owner_b = owner_of(&crate::neighbours::format_mac(&b));
        let k = pkey("192.168.1.50", "100.100.100.100");
        let ip = k.src.unwrap();
        {
            let mut sh = c.shadow();
            let now = c.now_s();
            for i in 0..SHARE {
                sh.upsert_dns(
                    FwKey {
                        set: k.set,
                        src: Some("192.168.1.60".parse().unwrap()),
                        dst: ip4(0x0a00_0000 + i),
                    },
                    now + 600,
                    owner_b,
                    Some(owner_b),
                    now,
                );
            }
        }
        c.neighbours.replace(&[(ip, a)]);
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let (old, ()) = tokio::join!(ensure_mac(&c, ip, a, k.dst, 600), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            c.neighbours.replace(&[(ip, b)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: b, ip });
            let device = DeviceKey::Mac(b);
            let firewall = ProfileFirewall {
                on_full: OnFull::Servfail,
                ..Default::default()
            };
            let addrs = [FwAddr {
                ip: k.dst,
                client_ttl: 1,
            }];
            let denied = c
                .ensure(&FwRequest {
                    client: ip,
                    device: &device,
                    profile: "p",
                    firewall: &firewall,
                    addrs: &addrs,
                })
                .await;
            assert!(denied.servfail());
            assert_eq!(c.inflight().get(&k).unwrap().owner, owner_a);
            assert_eq!(c.shadow().pending_of(owner_a, k.set), 1);
            assert_eq!(c.shadow().pending_of(owner_b, k.set), 0);
            pause.notify_one();
        });
        assert!(old.servfail());
        assert!(c.live_exp(&k).is_none());
        assert_eq!(c.shadow().pending_of(owner_a, k.set), 0);
        assert_eq!(c.shadow().share_of(owner_b, k.set), SHARE);
    }

    #[tokio::test]
    async fn a_covered_dns_request_does_not_hide_a_missing_kernel_entry_from_reconcile() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let mac = [0x02, 0, 0, 0, 0, 1];
        let k = pkey("192.168.1.50", "100.100.100.100");
        c.neighbours.replace(&[(k.src.unwrap(), mac)]);
        ensure_mac(&c, k.src.unwrap(), mac, k.dst, 300).await;
        c.shadow().map.get_mut(&k).unwrap().changed = 0;
        ensure_mac(&c, k.src.unwrap(), mac, k.dst, 250).await;
        assert_eq!(
            c.shadow().get(&k).unwrap().changed,
            0,
            "reading an unchanged key must not mark it modified"
        );
        let now = c.now_s();
        assert!(
            !reconcile_diff(&c.shadow(), &[(k.set, vec![])], now, now, &Default::default())
                .ensures
                .is_empty(),
            "an unchanged key missing from the kernel still needs repair"
        );
    }

    #[tokio::test]
    async fn discovery_while_an_address_scoped_dns_ack_is_pending_keeps_access() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let k = pkey("192.168.1.10", "100.100.100.100");
        let mac = [0x02, 0, 0, 0, 0, 1];
        let pause = Arc::new(Notify::new());
        f.st().pause_ensure = Some(Arc::clone(&pause));
        let fw = ProfileFirewall::default();
        let dst = k.dst.to_string();
        let (out, ()) = tokio::join!(ensure(&c, &fw, &dst, 300), async {
            assert!(until(Duration::from_secs(5), || !ops_on(&f, &k).is_empty()).await);
            c.neighbours.replace(&[(k.src.unwrap(), mac)]);
            c.neighbour_event(NeighbourEvent::Gained {
                mac,
                ip: k.src.unwrap(),
            });
            pause.notify_one();
        });
        assert!(!out.servfail() && !out.late);
        assert_eq!(
            c.shadow().get(&k).unwrap().dns_owner,
            Some(owner_of(&crate::neighbours::format_mac(&mac)))
        );
    }

    #[tokio::test]
    async fn new_keys_wait_for_the_ack_and_live_ones_need_nothing() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        let fw = ProfileFirewall::default();
        let o = ensure(&c, &fw, "1.1.1.1", 300).await;
        assert_eq!((o.added, o.late, o.servfail()), (1, false, false));
        let k = FwKey {
            set: SetId::P4,
            src: Some("192.168.1.10".parse().unwrap()),
            dst: "1.1.1.1".parse().unwrap(),
        };
        let exp = c.live_exp(&k).unwrap();
        assert!((419..=421).contains(&(exp - c.now_s())), "client_ttl + grace_s");
        // Covered until desired − hysteresis: nothing is sent.
        let before = f.ensures.load(Relaxed);
        let o = ensure(&c, &fw, "1.1.1.1", 250).await;
        assert_eq!(o.added, 0);
        assert_eq!(f.ensures.load(Relaxed), before, "no ensure for a covered key");
        // A full set (or a client over its share) with `on_full: servfail`.
        let mut sf = fw;
        sf.on_full = OnFull::Servfail;
        let o = ensure(&c, &sf, "9.9.9.9", 300).await;
        assert!(o.servfail());
        let o = ensure(&c, &fw, "9.9.9.9", 300).await;
        assert!(!o.servfail(), "reply_anyway");
    }

    #[tokio::test]
    async fn a_late_ack_replies_anyway_and_ops_are_coalesced() {
        let f = fake(Duration::from_millis(300));
        let c = client(&f.path);
        c.prepare(&cfg(50)).await.unwrap();
        c.config_active(&cfg(50));
        let fw = ProfileFirewall::default();
        let started = Instant::now();
        let o = ensure(&c, &fw, "2.2.2.2", 300).await;
        assert!(o.late, "no ack within ack_wait_ms");
        assert!(started.elapsed() < Duration::from_millis(250));
        // Many answers at once: one message in flight, the rest coalesced (≤ 64 per message).
        let mut futs = Vec::new();
        for i in 0..200u32 {
            let c = Arc::clone(&c);
            futs.push(tokio::spawn(async move {
                let fw = ProfileFirewall::default();
                ensure(&c, &fw, &format!("10.1.{}.{}", i / 250, i % 250 + 1), 300).await
            }));
        }
        for f in futs {
            f.await.unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while f.entries.load(Relaxed) < 201 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(f.entries.load(Relaxed), 201);
        let msgs = f.ensures.load(Relaxed);
        assert!(
            msgs <= 1 + 200usize.div_ceil(BATCH) + 2,
            "coalesced into few messages: {msgs}"
        );
    }

    fn pkey(src: &str, dst: &str) -> FwKey {
        FwKey {
            set: SetId::P4,
            src: Some(src.parse().unwrap()),
            dst: dst.parse().unwrap(),
        }
    }

    async fn until(t: Duration, mut f: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + t;
        while Instant::now() < end {
            if f() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        f()
    }

    async fn ready(c: &FwClient) {
        c.prepare(&cfg(1000)).await.unwrap();
        c.config_active(&cfg(1000));
        assert!(
            until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await,
            "seeded"
        );
    }

    #[tokio::test]
    async fn a_cancelled_answer_still_records_its_key_and_later_answers_send_again() {
        let f = fake(Duration::from_millis(200));
        let c = client(&f.path);
        ready(&c).await;
        let fw = ProfileFirewall::default();
        // A DoH stream reset drops the answer while its ensure is in flight.
        assert!(
            tokio::time::timeout(Duration::from_millis(50), ensure(&c, &fw, "3.3.3.3", 300))
                .await
                .is_err()
        );
        let k = pkey("192.168.1.10", "3.3.3.3");
        // The helper's ack still lands in the shadow map.
        assert!(until(Duration::from_secs(3), || c.live_exp(&k).is_some()).await);
        // And nothing is left in flight for the key.
        assert!(c.inflight.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_refill_resends_every_live_key_however_many() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let n = 40_000u32;
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..n {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some("192.168.1.10".parse().unwrap()),
                    dst: IpAddr::from(std::net::Ipv4Addr::from(0x0b00_0000 + i)),
                };
                sh.upsert(k, now + 600, None, 1, now);
            }
        }
        let before = f.st().ensured.len();
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
        );
        // Every key counts as absent until its own re-send is acked.
        assert!(until(Duration::from_secs(5), || c.unconfirmed_count() > 0).await);
        assert!(
            until(Duration::from_secs(60), || f.st().ensured.len()
                >= before + n as usize)
            .await,
            "re-sent {} of {n}",
            f.st().ensured.len() - before
        );
        assert!(until(Duration::from_secs(10), || c.unconfirmed_count() == 0).await);
        assert_eq!(c.dropped_ops.load(Relaxed), 0, "nothing dropped at the queue");
    }

    #[test]
    fn reconcile_tolerates_five_seconds_either_way_and_compares_seeded_entries() {
        let mut sh = Shadow::default();
        let now = 1000;
        let (lapsed, ending, seeded, fresh, gone) = (
            pkey("192.168.1.10", "1.0.0.1"),
            pkey("192.168.1.10", "1.0.0.2"),
            pkey("192.168.1.10", "1.0.0.3"),
            pkey("192.168.1.10", "1.0.0.4"),
            pkey("192.168.1.10", "1.0.0.5"),
        );
        // Lapsed in the shadow map a second ago; the kernel still holds it a second or two.
        sh.upsert(lapsed, now - 1, None, 1, 900);
        // Two seconds left in the shadow map; the kernel let it go already.
        sh.upsert(ending, now + 2, None, 1, 900);
        // Seeded (never changed by the edge) and over the cap in the kernel: trimmed.
        sh.upsert(seeded, now + 420, None, 1, now);
        sh.mark_seeded(&seeded);
        // Changed after the dump began: doesn't count.
        sh.upsert(fresh, now + 300, None, 1, now);
        // Lapsed long ago in the shadow map, still in the kernel: unknown.
        sh.upsert(gone, now - 60, None, 1, 900);
        let kernel = vec![(
            SetId::P4,
            vec![(lapsed, 2), (seeded, 100_000), (fresh, 5), (gone, 200)],
        )];
        let d = reconcile_diff(&sh, &kernel, now, now, &Default::default());
        assert_eq!((d.missing, d.unknown, d.longer), (0, 1, 1), "{d:?}");
        assert_eq!(d.deletes, vec![gone]);
        assert_eq!(d.ensures, vec![(seeded, 420)]);
        // Missing and well short of its expiry: ensured.
        let kernel = vec![(
            SetId::P4,
            vec![(lapsed, 2), (seeded, 420), (fresh, 5), (gone, 200)],
        )];
        sh.upsert(ending, now + 60, None, 1, 900);
        let d = reconcile_diff(&sh, &kernel, now, now, &Default::default());
        assert_eq!((d.missing, d.unknown, d.longer), (1, 1, 0), "{d:?}");
        assert_eq!(d.ensures, vec![(ending, 60)]);
    }

    #[tokio::test]
    async fn the_reconcile_right_after_seeding_trims_entries_over_the_cap() {
        let f = fake(Duration::ZERO);
        // A kernel entry far longer than any profile allows (a revoked allow, a pre-NTP restore).
        f.st().dump.insert(
            sets::PICKET4.into(),
            vec![pkey("192.168.1.10", "5.5.5.5").entry(100_000)],
        );
        let c = client(&f.path);
        ready(&c).await;
        let cap = c.view().cap_s;
        assert!(
            until(Duration::from_secs(5), || f.st().ensured.iter().any(|e| e.dst
                == "5.5.5.5".parse::<IpAddr>().unwrap()
                && u64::from(e.timeout_s) <= cap + 1))
            .await,
            "trimmed to the cap ({cap} s): {:?}",
            f.st().ensured
        );
    }

    #[tokio::test]
    async fn own_entries_at_their_expiry_are_no_drift() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let dumps = f.st().dumps;
        assert!(until(Duration::from_secs(5), || f.st().dumps >= dumps + 4 || dumps >= 8).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (a, b) = (pkey("192.168.1.10", "6.6.6.6"), pkey("192.168.1.10", "7.7.7.7"));
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            // `a` expires now; the kernel holds it a second or two longer (whole-second timeouts).
            sh.upsert(a, now + 1, None, 1, now);
            // `b` has two seconds left; the kernel has already let it go.
            sh.upsert(b, now + 4, None, 1, now);
            for k in [a, b] {
                sh.map.get_mut(&k).unwrap().changed = 0;
            }
        }
        f.st().dump.insert(sets::PICKET4.into(), vec![a.entry(2)]);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        let dumps = f.st().dumps;
        c.reconcile_soon();
        assert!(until(Duration::from_secs(5), || f.st().dumps >= dumps + 4).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !c.conditions.is_set(condition_kind::FW_DRIFT, None),
            "{:?}",
            c.conditions.snapshot()
        );
        assert!(f.st().deleted.is_empty(), "{:?}", f.st().deleted);
    }

    #[tokio::test]
    async fn an_address_moving_to_another_device_drops_the_old_devices_ip_allow() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text.clone();
        stored.source_addr = x.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        assert!(c.live_exp(&keys[0]).is_some());
        // The address now belongs to device `b`.
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        assert!(c.live_exp(&keys[0]).is_none(), "b doesn't inherit a's allow");
        assert!(
            until(Duration::from_secs(3), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.src == Some(x)))
            .await,
            "the kernel entry is deleted"
        );
        let a1 = c.allows.list().into_iter().find(|s| s.allow_id == "a-1").unwrap();
        assert!(!a1.addresses.contains(&x.to_string()), "{:?}", a1.addresses);
    }

    /// edge-firewall.md §1: an address that moved to another device stays that device's once it
    /// ages out of the neighbour table. The device it left can't be granted it again (an
    /// extension or re-check holding an older copy of its addresses would ask), nor get it back
    /// from a replay of a stored allow that still lists it — whether that device is known by its
    /// MAC or by an address. An address never seen in the table has no owner to keep it from.
    #[tokio::test]
    async fn an_address_that_moved_and_aged_out_is_not_granted_back_to_the_device_it_left() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let (x, y, z): (IpAddr, IpAddr, IpAddr) = (
            "192.168.1.50".parse().unwrap(),
            "192.168.1.51".parse().unwrap(),
            "192.168.1.52".parse().unwrap(),
        );
        let (dst, dst2): (IpAddr, IpAddr) = (
            "100.100.100.100".parse().unwrap(),
            "100.100.100.101".parse().unwrap(),
        );
        let key = |src, dst| FwKey {
            set: SetId::pair(true),
            src: Some(src),
            dst,
        };
        c.neighbours.replace(&[(x, a), (y, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: y });
        // x moves to b, then ages out of the table.
        c.neighbours.replace(&[(x, b), (y, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        c.neighbours.replace(&[(y, a)]);
        let a_text = crate::neighbours::format_mac(&a);
        assert_eq!(
            c.grant_allow(&a_text, &[x, y], dst, 600).await.unwrap_err(),
            "the device's address changed owner"
        );
        assert!(
            c.live_exp(&key(x, dst)).is_none(),
            "nothing granted on b's address"
        );
        assert!(
            c.live_exp(&key(y, dst)).is_none(),
            "a refused grant is all or nothing"
        );
        // A stored allow of a's that still lists x (written by a request that raced the move).
        let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text.clone();
        stored.source_addr = y.to_string();
        stored.target = dst2.to_string();
        stored.addresses = vec![x.to_string(), y.to_string()];
        c.allows.upsert(stored).unwrap();
        c.replay_allows();
        assert!(
            c.live_exp(&key(x, dst2)).is_none(),
            "the replay leaves b's address out"
        );
        assert!(c.live_exp(&key(y, dst2)).is_some(), "and re-sends a's own");
        // A device known by an address can't take an address another device was last seen with
        // either; one the table never showed is free.
        assert!(c.grant_allow(&x.to_string(), &[x], dst, 600).await.is_err());
        c.grant_allow(&z.to_string(), &[z], dst, 600).await.unwrap();
    }

    /// An address that moved away and came back is its first device's again, also once it has
    /// aged out of the table: the last owner seen is the one it came back to.
    #[tokio::test]
    async fn an_address_that_came_back_is_granted_to_its_device_again() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        for owner in [a, b, a] {
            c.neighbours.replace(&[(x, owner)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: owner, ip: x });
        }
        c.neighbours.replace(&[]);
        let a_text = crate::neighbours::format_mac(&a);
        c.grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        let b_text = crate::neighbours::format_mac(&b);
        assert!(
            c.grant_allow(&b_text, &[x], "100.100.100.101".parse().unwrap(), 600)
                .await
                .is_err()
        );
    }

    /// Revoking a device's own allow ends it: the entry goes once no DNS grant keeps it.
    #[tokio::test]
    async fn revoking_a_devices_own_allow_ends_it() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let a = [0xaa, 0, 0, 0, 0, 1];
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        c.revoke_allow(&a_text, &keys);
        assert!(c.live_exp(&keys[0]).is_none());
        assert!(
            until(Duration::from_secs(3), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.src == Some(x)))
            .await,
            "the kernel entry is deleted"
        );
    }

    /// A refused grant says nothing about who holds its addresses: it records no owner, which a
    /// later decision would otherwise take for the address's (edge-firewall.md §1).
    #[tokio::test]
    async fn a_refused_allow_grant_records_no_owner() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let w: IpAddr = "192.168.1.60".parse().unwrap();
        // The table has w as b's; no neighbour event has recorded an owner yet.
        c.neighbours.replace(&[(w, b)]);
        let a_text = crate::neighbours::format_mac(&a);
        assert!(
            c.grant_allow(&a_text, &[w], "100.100.100.100".parse().unwrap(), 600)
                .await
                .is_err()
        );
        assert_eq!(
            c.addr_owner.lock().unwrap().get(&w),
            None,
            "the refused grant recorded a as w's owner"
        );
    }

    /// edge.md §12 (allows are per device): ending a device's allow on a key leaves the allow
    /// the key's next owner holds on it — a record of the old device that still lists the moved
    /// address (its copy predates the move) must not take the new owner's allow with it.
    #[tokio::test]
    async fn revoking_an_allow_leaves_the_next_owners_allow_on_the_same_key() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        let dst: IpAddr = "100.100.100.100".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let a_keys = c.grant_allow(&a_text, &[x], dst, 600).await.unwrap();
        // x moves to b, and b gets an allow of its own on the same key.
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        let b_text = crate::neighbours::format_mac(&b);
        c.grant_allow(&b_text, &[x], dst, 1200).await.unwrap();
        c.revoke_allow(&a_text, &a_keys);
        let e = c.shadow().get(&a_keys[0]).copied();
        assert_eq!(
            e.and_then(|e| e.allow_owner),
            Some(owner_of(&b_text)),
            "b's allow survives a's revocation: {e:?}"
        );
        assert!(c.live_exp(&a_keys[0]).is_some());
    }

    #[tokio::test]
    async fn a_move_revokes_kernel_entries_after_a_bypass_recheck_removed_the_address() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        let mut stored = crate::allows::tests::allow("a-1", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text.clone();
        stored.source_addr = x.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        assert!(c.live_exp(&keys[0]).is_some());
        // The bypass subscriber catches up first and forgets the moved address.
        // Firewall maintenance must still remove the kernel entry it owns.
        let mut rechecked = c.allows.list().into_iter().find(|s| s.allow_id == "a-1").unwrap();
        rechecked.addresses.clear();
        c.allows.change_held(vec![rechecked]).unwrap();
        // The address now belongs to device `b`.
        c.neighbours.replace(&[(x, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        assert!(c.live_exp(&keys[0]).is_none(), "b doesn't inherit a's allow");
        assert!(
            until(Duration::from_secs(3), || f
                .st()
                .deleted
                .iter()
                .any(|e| e.src == Some(x)))
            .await,
            "the kernel entry is deleted"
        );
        let a1 = c.allows.list().into_iter().find(|s| s.allow_id == "a-1").unwrap();
        assert!(!a1.addresses.contains(&x.to_string()), "{:?}", a1.addresses);
    }

    #[tokio::test]
    async fn a_move_revokes_allows_on_dns_keys_with_a_different_share_owner() {
        for share_text in ["192.168.1.50", "configured-client"] {
            for rechecked_first in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
                let x: IpAddr = "192.168.1.50".parse().unwrap();
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: "100.100.100.100".parse().unwrap(),
                };
                let share_owner = owner_of(share_text);
                let dns_exp = c.now_s() + 60;
                // DNS installed this key before the source MAC was known.
                c.shadow().upsert(k, dns_exp, None, share_owner, c.now_s());
                c.neighbours.replace(&[(x, a)]);
                let a_text = crate::neighbours::format_mac(&a);
                c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
                let mut stored =
                    crate::allows::tests::allow("mixed-owner", picket_api::logs::AllowKind::Ip, 600);
                stored.device = a_text;
                stored.addresses = vec![x.to_string()];
                c.allows.upsert(stored.clone()).unwrap();
                if rechecked_first {
                    stored.addresses.clear();
                    c.allows.change_held(vec![stored]).unwrap();
                }
                c.neighbours.replace(&[(x, b)]);
                c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
                {
                    let sh = c.shadow();
                    assert!(
                        sh.get(&k).is_none(),
                        "B has neither A's allow nor a DNS grant of its own"
                    );
                    assert_eq!(sh.share_of(share_owner, k.set), 0);
                    assert_eq!(
                        sh.share_of(owner_of(&crate::neighbours::format_mac(&a)), k.set),
                        0
                    );
                }
                assert!(
                    until(Duration::from_secs(3), || ops_on(&f, &k)
                        .last()
                        .is_some_and(|(ensure, _)| !ensure))
                    .await,
                    "the helper must remove access not granted to the current device"
                );
            }
        }
    }

    #[tokio::test]
    async fn startup_catch_up_preserves_the_new_owners_shared_allow() {
        for old_dns_grant in [false, true] {
            let f = fake(Duration::ZERO);
            let c = client(&f.path);
            ready(&c).await;
            let (a, b, next) = (
                [0xaa, 0, 0, 0, 0, 1],
                [0xbb, 0, 0, 0, 0, 2],
                [0xcc, 0, 0, 0, 0, 3],
            );
            let x: IpAddr = "192.168.1.50".parse().unwrap();
            let k = FwKey {
                set: SetId::P4,
                src: Some(x),
                dst: "100.100.100.100".parse().unwrap(),
            };
            let a_text = crate::neighbours::format_mac(&a);
            let b_text = crate::neighbours::format_mac(&b);
            c.neighbours.replace(&[(x, a)]);
            if old_dns_grant {
                let now = c.now_s();
                let mut sh = c.shadow();
                sh.upsert(k, now + 900, None, owner_of(&a_text), now);
                sh.grant(a, k.set, k.dst, now + 900);
            }
            c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
            // Both grants precede maintenance's first subscription.
            c.neighbours.replace(&[(x, b)]);
            c.grant_allow(&b_text, &[x], k.dst, 1200).await.unwrap();
            c.neighbour_catch_up(&c.neighbours.snapshot());
            {
                let sh = c.shadow();
                let e = sh.get(&k).unwrap();
                assert_eq!(e.allow_owner, Some(owner_of(&b_text)));
                assert!(e.allow_exp >= c.now_s() + 1190, "B keeps its current allow");
                assert_eq!(e.dns_exp, 0, "A's DNS grant is gone");
                assert_eq!(sh.share_of(e.owner, k.set), 1);
            }
            assert!(!f.st().deleted.iter().any(|e| e.src == Some(x) && e.dst == k.dst));
            // The surviving allow is still revoked on the next move, without a stored record.
            c.neighbours.replace(&[(x, next)]);
            c.neighbour_event(NeighbourEvent::Gained { mac: next, ip: x });
            assert!(c.live_exp(&k).is_none());
            assert_eq!(c.shadow().fill(k.set), 0);
        }
    }

    #[tokio::test]
    async fn catch_up_revokes_an_intermediate_owners_allow() {
        let (a, b, next) = (
            [0xaa, 0, 0, 0, 0, 1],
            [0xbb, 0, 0, 0, 0, 2],
            [0xcc, 0, 0, 0, 0, 3],
        );
        for current in [a, next] {
            for old_dns_grant in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let x: IpAddr = "192.168.1.50".parse().unwrap();
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: "100.100.100.100".parse().unwrap(),
                };
                let a_text = crate::neighbours::format_mac(&a);
                let b_text = crate::neighbours::format_mac(&b);
                c.neighbours.replace(&[(x, a)]);
                if old_dns_grant {
                    let now = c.now_s();
                    let mut sh = c.shadow();
                    sh.upsert(k, now + 60, None, owner_of(&a_text), now);
                    sh.grant(a, k.set, k.dst, now + 60);
                }
                c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
                c.neighbours.replace(&[(x, b)]);
                c.grant_allow(&b_text, &[x], k.dst, 1200).await.unwrap();
                let mut stored =
                    crate::allows::tests::allow("missed-owner", picket_api::logs::AllowKind::Ip, 1200);
                stored.device = b_text.clone();
                stored.target = k.dst.to_string();
                stored.addresses = vec![x.to_string()];
                c.allows.upsert(stored.clone()).unwrap();
                // Neither move has been processed: the recorded owner is still A.
                c.neighbours.replace(&[(x, current)]);
                c.neighbour_catch_up(&c.neighbours.snapshot());
                assert!(
                    c.shadow()
                        .get(&k)
                        .is_none_or(|e| e.allow_exp == 0 && e.allow_owner.is_none())
                );
                assert!(
                    c.allows
                        .list()
                        .iter()
                        .find(|a| a.allow_id == "missed-owner")
                        .unwrap()
                        .addresses
                        .is_empty()
                );
                // Neither a delayed B event nor replay of stale on-disk data can restore it.
                c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
                c.allows.upsert(stored).unwrap();
                c.replay_allows();
                assert!(
                    c.shadow()
                        .get(&k)
                        .is_none_or(|e| e.allow_exp == 0 && e.allow_owner.is_none())
                );
                assert!(c.grant_allow(&b_text, &[x], k.dst, 1200).await.is_err());
            }
        }
    }

    #[tokio::test]
    async fn catch_up_removes_dns_grants_of_an_unobserved_intermediate_owner() {
        let (a, b, next) = (
            [0xaa, 0, 0, 0, 0, 1],
            [0xbb, 0, 0, 0, 0, 2],
            [0xcc, 0, 0, 0, 0, 3],
        );
        for current in [a, next] {
            for keep_current_allow in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let x: IpAddr = "192.168.1.50".parse().unwrap();
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: "100.100.100.101".parse().unwrap(),
                };
                c.neighbours.replace(&[(x, a)]);
                c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
                c.neighbours.replace(&[(x, b)]);
                let device = DeviceKey::Mac(b);
                let addrs = [FwAddr {
                    ip: k.dst,
                    client_ttl: 300,
                }];
                let outcome = c
                    .ensure(&FwRequest {
                        client: x,
                        device: &device,
                        profile: "p",
                        firewall: &ProfileFirewall::default(),
                        addrs: &addrs,
                    })
                    .await;
                assert!(!outcome.late && !outcome.servfail());
                assert!(
                    c.shadow().grants_of(&a, c.now_s()).is_empty(),
                    "A never granted this destination"
                );
                assert!(c.shadow().grant_exp(&b, k.set, k.dst, c.now_s()).is_some());
                c.neighbours.replace(&[(x, current)]);
                let current_text = crate::neighbours::format_mac(&current);
                if keep_current_allow {
                    c.grant_allow(&current_text, &[x], k.dst, 1200).await.unwrap();
                }
                c.neighbour_catch_up(&c.neighbours.snapshot());
                if keep_current_allow {
                    let sh = c.shadow();
                    let e = sh.get(&k).unwrap();
                    assert_eq!(e.dns_exp, 0, "B's DNS access must be gone");
                    assert_eq!(e.allow_owner, Some(owner_of(&current_text)));
                    assert!(e.allow_exp > c.now_s() + 1100);
                    drop(sh);
                    // A stale A event must not remove the current device's valid allow.
                    c.neighbour_event(NeighbourEvent::Gained { mac: a, ip: x });
                    assert!(c.shadow().get(&k).unwrap().allow_exp > c.now_s() + 1100);
                } else {
                    assert!(
                        c.live_exp(&k).is_none(),
                        "the current device must not inherit B's DNS access"
                    );
                    assert!(
                        until(Duration::from_secs(3), || f
                            .st()
                            .deleted
                            .iter()
                            .any(|e| e.src == Some(x) && e.dst == k.dst))
                        .await
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn failed_grants_never_restore_access_revoked_by_a_move() {
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        for replacement in [a, b] {
            for old_dns_grant in [false, true] {
                let f = fake(Duration::ZERO);
                let c = client(&f.path);
                ready(&c).await;
                let x: IpAddr = "192.168.1.50".parse().unwrap();
                let other: IpAddr = "192.168.1.51".parse().unwrap();
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: "100.100.100.100".parse().unwrap(),
                };
                let a_text = crate::neighbours::format_mac(&a);
                let replacement_text = crate::neighbours::format_mac(&replacement);
                let dns_exp = c.now_s() + 60;
                c.shadow()
                    .upsert(k, dns_exp, None, owner_of("address-before-discovery"), c.now_s());
                if old_dns_grant {
                    c.shadow().grant(a, k.set, k.dst, dns_exp);
                }
                c.neighbours.replace(&[(x, a)]);
                c.grant_allow(&a_text, &[x], k.dst, 600).await.unwrap();
                c.neighbours.replace(&[(x, replacement)]);
                f.st().fail_src = vec![other];
                f.st().delay = Duration::from_millis(150);
                let addresses = [x, other];
                let (result, ()) =
                    tokio::join!(c.grant_allow(&replacement_text, &addresses, k.dst, 1200), async {
                        assert!(
                            until(Duration::from_secs(3), || c
                                .shadow()
                                .get(&k)
                                .is_some_and(|e| e.allow_exp > c.now_s() + 1100))
                            .await
                        );
                        // The grant is waiting for acks when maintenance revokes A's access.
                        c.neighbours.replace(&[(x, b)]);
                        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
                    });
                assert!(result.is_err());
                assert!(
                    c.shadow()
                        .get(&k)
                        .is_none_or(|e| e.allow_exp == 0 && e.allow_owner.is_none() && e.exp() <= dns_exp)
                );
                assert!(
                    until(Duration::from_secs(3), || ops_on(&f, &k)
                        .last()
                        .is_some_and(|(ensure, secs)| !ensure || *secs <= 60))
                    .await,
                    "the helper must not regain A's saved 600-second allow"
                );
            }
        }
    }

    #[tokio::test]
    async fn maintenance_catches_a_move_before_it_subscribes() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let x: IpAddr = "192.168.1.50".parse().unwrap();
        c.neighbours.replace(&[(x, a)]);
        // The first Gained event, as well as the later move, predates maintenance.
        let a_text = crate::neighbours::format_mac(&a);
        let keys = c
            .grant_allow(&a_text, &[x], "100.100.100.100".parse().unwrap(), 600)
            .await
            .unwrap();
        let mut stored = crate::allows::tests::allow("early-grant", picket_api::logs::AllowKind::Ip, 600);
        stored.device = a_text;
        stored.source_addr = x.to_string();
        stored.addresses = vec![x.to_string()];
        c.allows.upsert(stored).unwrap();
        assert!(c.live_exp(&keys[0]).is_some());
        // No maintenance receiver exists yet, so this move cannot report channel lag.
        c.neighbours.replace(&[(x, b)]);
        let task = tokio::spawn(Arc::clone(&c).run_maintenance(Arc::clone(&c.neighbours)));
        assert!(
            until(Duration::from_secs(3), || c.live_exp(&keys[0]).is_none()
                && f.st().deleted.iter().any(|e| e.src == Some(x)))
            .await,
            "startup catch-up revokes the old owner's kernel entry"
        );
        task.abort();
    }

    #[tokio::test]
    async fn grants_only_follow_entries_within_the_share() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m: Mac = [0xaa, 0, 0, 0, 0, 3];
        let (x, y): (IpAddr, IpAddr) = ("192.168.1.60".parse().unwrap(), "192.168.1.61".parse().unwrap());
        c.neighbours.replace(&[(x, m)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip: x });
        let owner = owner_of(&crate::neighbours::format_mac(&m));
        {
            // The device holds its whole share of picket4 already.
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..SHARE {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(x),
                    dst: IpAddr::from(std::net::Ipv4Addr::from(0x0c00_0000 + i)),
                };
                sh.upsert(k, now + 600, None, owner, now);
            }
        }
        let dev = DeviceKey::Mac(m);
        let fw = ProfileFirewall::default();
        let addrs = [FwAddr {
            ip: "8.8.4.4".parse().unwrap(),
            client_ttl: 300,
        }];
        c.ensure(&FwRequest {
            client: x,
            device: &dev,
            profile: "p",
            firewall: &fw,
            addrs: &addrs,
        })
        .await;
        let now = c.now_s();
        assert!(
            !c.shadow()
                .grants_of(&m, now)
                .iter()
                .any(|(_, d, _)| *d == "8.8.4.4".parse::<IpAddr>().unwrap()),
            "no grant for an entry over the share"
        );
        // A new address backfills nothing past the share.
        c.neighbours.replace(&[(x, m), (y, m)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip: y });
        assert!(c.shadow().share_of(owner, SetId::P4) <= SHARE);
    }

    #[tokio::test]
    async fn a_moved_address_charges_what_it_keeps_to_the_new_device() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b): (Mac, Mac) = ([0xaa, 0, 0, 0, 0, 1], [0xbb, 0, 0, 0, 0, 2]);
        let (x, y, z): (IpAddr, IpAddr, IpAddr) = (
            "192.168.1.50".parse().unwrap(),
            "192.168.1.51".parse().unwrap(),
            "192.168.1.52".parse().unwrap(),
        );
        c.neighbours.replace(&[(x, a), (y, b), (z, a)]);
        for (mac, ip) in [(a, x), (b, y), (a, z)] {
            c.neighbour_event(NeighbourEvent::Gained { mac, ip });
        }
        let (oa, ob) = (owner_of_mac(&a), owner_of_mac(&b));
        let d = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0c00_0000 + i));
        let key = |src, i| FwKey {
            set: SetId::P4,
            src: Some(src),
            dst: d(i),
        };
        {
            // a holds two entries on each of x and z; b holds grants for their destinations.
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..2 {
                for src in [x, z] {
                    sh.upsert_dns(key(src, i), now + 300, oa, Some(oa), now);
                }
                sh.grant(a, SetId::P4, d(i), now + 300);
                sh.grant(b, SetId::P4, d(i), now + 600);
            }
        }
        // x moves to b, which has room: b keeps the pairs and pays for them.
        c.neighbours.replace(&[(x, b), (y, b), (z, a)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: x });
        {
            let now = c.now_s();
            let sh = c.shadow();
            for i in 0..2 {
                let e = sh.live(&key(x, i), now).copied().expect("kept for b's grant");
                assert_eq!((e.owner, e.dns_owner), (ob, Some(ob)));
            }
            assert_eq!(sh.share_of(oa, SetId::P4), 2, "a pays only for z's pairs");
            assert_eq!(sh.share_of(ob, SetId::P4), 2);
        }
        {
            // b fills the rest of its share on y.
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 100..100 + SHARE - 2 {
                sh.upsert_dns(key(y, i), now + 600, ob, Some(ob), now);
            }
            assert_eq!(sh.share_of(ob, SetId::P4), SHARE);
        }
        // z moves to b too, now with no room: the pairs go instead of riding on a's share.
        c.neighbours.replace(&[(x, b), (y, b), (z, b)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: b, ip: z });
        let now = c.now_s();
        let sh = c.shadow();
        for i in 0..2 {
            assert!(
                sh.live(&key(z, i), now).is_none(),
                "no room on b for z's pair {i}"
            );
        }
        assert_eq!(sh.share_of(oa, SetId::P4), 0);
        assert_eq!(sh.share_of(ob, SetId::P4), SHARE);
    }

    #[tokio::test]
    async fn a_helper_speaking_another_protocol_gets_no_ensure_and_stops_the_edge() {
        let f = fake(Duration::ZERO);
        f.st().proto = PROTO_VERSION + 1;
        let (c, ctl) = client_h(&f.path);
        // #69: the config is refused (it never goes live), at once rather than after seed_wait.
        let t0 = Instant::now();
        let r = c.prepare(&cfg(50)).await;
        assert!(r.as_ref().is_err_and(|e| e.contains("speaks protocol")), "{r:?}");
        assert!(t0.elapsed() < Duration::from_millis(400), "{:?}", t0.elapsed());
        assert!(c.incompatible().is_some());
        c.config_active(&cfg(50));
        let fw = ProfileFirewall::default();
        let _ = ensure(&c, &fw, "4.4.4.4", 300).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            f.ensures.load(Relaxed),
            0,
            "no ensure on an unverified connection"
        );
        // edge-firewall.md §4: a mismatch makes the edge refuse to start (a critical task ends).
        let r = tokio::time::timeout(Duration::from_secs(5), ctl).await;
        assert!(matches!(r, Ok(Ok(Err(_)))), "{r:?}");
    }

    /// #69: the control connection seeing the mismatch records it once, with its reason, and
    /// startup's seed reports it as [`HelperIncompatible`].
    #[tokio::test]
    async fn a_control_connection_mismatch_is_reported_once_and_stops_startup() {
        let f = fake(Duration::ZERO);
        f.st().proto = PROTO_VERSION + 1;
        f.st().fast_proto = Some(PROTO_VERSION);
        let mut w = client_w(&f.path, |t| t.seed_wait = Duration::from_secs(5));
        let r = FwHelperHooks(Arc::clone(&w.c)).seed_config(&cfg(50)).await;
        let e = r.unwrap_err();
        assert!(e.downcast_ref::<HelperIncompatible>().is_some(), "{e:#}");
        let reason = tokio::time::timeout(Duration::from_secs(5), &mut w.ctl)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(reason.contains("0.0.9 speaks protocol"), "{reason}");
        assert_eq!(w.c.incompatible().as_deref(), Some(reason.as_str()));
        let ev = w.mismatch_events();
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0]["connection"], "control");
        assert_eq!(ev[0]["helper_proto"], PROTO_VERSION + 1);
        assert_eq!(ev[0]["edge_proto"], PROTO_VERSION);
        assert_eq!(ev[0]["helper_version"], "0.0.9");
    }

    /// #69: the fast connection seeing the mismatch first (the control connection still seeding)
    /// keeps the useful reason: it stops the edge with it, logs the event naming itself, and a
    /// config waiting for the seed is refused at once.
    #[tokio::test]
    async fn a_fast_connection_mismatch_keeps_its_reason_and_refuses_the_config() {
        let f = fake(Duration::ZERO);
        f.st().fast_proto = Some(PROTO_VERSION + 1);
        let hold = Arc::new(Notify::new());
        f.st().pause_dump = Some(Arc::clone(&hold));
        let mut w = client_w(&f.path, |t| t.seed_wait = Duration::from_secs(5));
        let t0 = Instant::now();
        let r = w.c.prepare(&cfg(50)).await;
        assert!(r.as_ref().is_err_and(|e| e.contains("speaks protocol")), "{r:?}");
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
        let fast = tokio::time::timeout(Duration::from_secs(5), &mut w.fast)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .to_string();
        assert!(fast.contains("0.0.9 speaks protocol"), "{fast}");
        let ev = w.mismatch_events();
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0]["connection"], "fast");
        // The control session then failing for another reason still ends with the same reason.
        f.stop();
        let ctl = tokio::time::timeout(Duration::from_secs(5), &mut w.ctl)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .to_string();
        assert_eq!(ctl, fast);
        assert!(w.mismatch_events().is_empty(), "reported once");
        hold.notify_waiters();
    }

    /// #69: the control connection seeding first doesn't make the helper seeded while the fast
    /// connection's `hello` is outstanding; its mismatch then still refuses the config.
    #[tokio::test]
    async fn a_late_fast_connection_mismatch_still_refuses_the_config() {
        let f = fake(Duration::ZERO);
        f.st().fast_proto = Some(PROTO_VERSION + 1);
        let hold = Arc::new(Notify::new());
        f.st().pause_fast_hello = Some(Arc::clone(&hold));
        let mut w = client_w(&f.path, |t| t.seed_wait = Duration::from_secs(5));
        let c = Arc::clone(&w.c);
        let prep = tokio::spawn(async move { c.prepare(&cfg(50)).await });
        assert!(until(Duration::from_secs(5), || w.c.seeded.load(Relaxed)).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!prep.is_finished(), "not seeded until the fast hello answers");
        hold.notify_waiters();
        let r = tokio::time::timeout(Duration::from_secs(5), prep)
            .await
            .unwrap()
            .unwrap();
        assert!(r.as_ref().is_err_and(|e| e.contains("speaks protocol")), "{r:?}");
        let ev = w.mismatch_events();
        assert_eq!(ev.len(), 1, "{ev:?}");
        assert_eq!(ev[0]["connection"], "fast");
    }

    /// #69: an unreachable helper is temporary, not incompatible: the wait runs out, the config
    /// goes ahead, and seeding happens once the helper answers.
    #[tokio::test]
    async fn an_unreachable_helper_is_pending_and_seeds_once_it_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("late.sock");
        let mut w = client_w(&path, |t| t.seed_wait = Duration::from_millis(200));
        let r = FwHelperHooks(Arc::clone(&w.c)).seed_config(&cfg(50)).await;
        let e = r.unwrap_err();
        assert!(e.downcast_ref::<HelperIncompatible>().is_none(), "{e:#}");
        assert_eq!(w.c.wait_seeded().await, Seeding::Pending);
        w.c.prepare(&cfg(50)).await.unwrap();
        assert!(w.c.incompatible().is_none());
        let st = Arc::new(Mutex::new(FakeState::default()));
        let tasks = Arc::new(Mutex::new(Vec::new()));
        serve_fake(
            &path,
            &st,
            &Arc::new(AtomicUsize::new(0)),
            &Arc::new(AtomicUsize::new(0)),
            &tasks,
        );
        assert!(until(Duration::from_secs(5), || w.c.seeded.load(Relaxed)).await);
        assert_eq!(w.c.wait_seeded().await, Seeding::Seeded);
        assert!(w.mismatch_events().is_empty());
        assert!(!w.ctl.is_finished() && !w.fast.is_finished());
        for t in tasks.lock().unwrap().drain(..) {
            t.abort();
        }
    }

    /// #69: a config without the helper never talks to it, so a helper speaking another
    /// protocol doesn't stop it.
    #[tokio::test]
    async fn a_config_without_the_helper_runs_whatever_the_helper_speaks() {
        let f = fake(Duration::ZERO);
        f.st().proto = PROTO_VERSION + 1;
        let mut w = client_w(&f.path, |_| {});
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(!none.needs_helper());
        w.c.prepare(&none).await.unwrap();
        w.c.config_active(&none);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(f.st().hellos, 0);
        assert!(w.c.incompatible().is_none());
        assert!(w.mismatch_events().is_empty());
        assert!(!w.ctl.is_finished() && !w.fast.is_finished());
    }

    /// The flake in tests/firewall.rs (`a_config_without_the_helper_replaces_one_with_it_only_
    /// after_an_empty_apply`), step by step. `config_active` wakes the control session to send
    /// `apply`; a wake that finds the session busy (here: in a reconcile's `dump`) is kept, the
    /// session applies on its own once free, and the kept wake then asks for the same `apply`
    /// again. When a config without the helper arrives in between, its empty `apply` and the
    /// kept wake are both waiting once the session is free again. If the empty `apply` goes
    /// first, the kept wake must not send the old config's rules after it: the helper would put
    /// the jumps back, the edge would stop talking to it (the new config needs no helper), and
    /// nothing would ever remove them.
    ///
    /// Which of two waiting events the session takes first is `select!`'s choice, made at
    /// random: the order under test comes up in one round in three, so the rounds below miss
    /// it with probability (2/3)^40, under 1e-7. The current-thread runtime makes the rest
    /// exact: after the empty `apply` is acked the session runs on to its next request before
    /// `prepare` gets to run.
    #[tokio::test]
    async fn a_kept_apply_wake_never_puts_the_jumps_back_after_the_empty_apply() {
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        for round in 0..40 {
            let f = fake(Duration::ZERO);
            let c = client(&f.path);
            let with = cfg(1000);
            c.prepare(&with).await.unwrap();
            // The session is held in a `dump` (the reconcile after seeding, or the one asked
            // for here), so the wake below finds no waiter.
            let dump = Arc::new(Notify::new());
            f.st().pause_dump = Some(Arc::clone(&dump));
            c.reconcile_soon();
            assert!(until(Duration::from_secs(5), || f.st().dumps_held > 0).await);
            c.config_active(&with);
            // The session's own `apply` is held at the helper while the next config arrives.
            let apply = Arc::new(Notify::new());
            f.st().pause_apply = Some(Arc::clone(&apply));
            f.st().pause_dump = None;
            dump.notify_waiters();
            assert!(until(Duration::from_secs(5), || f.st().applies.len() == 1).await);
            let prep = {
                let (c, none) = (Arc::clone(&c), none.clone());
                tokio::spawn(async move { c.prepare(&none).await })
            };
            assert!(
                until(Duration::from_secs(5), || c.ctl_tx.capacity()
                    < c.ctl_tx.max_capacity())
                .await,
                "the empty apply is queued"
            );
            apply.notify_one();
            prep.await.unwrap().unwrap();
            assert!(!c.needed());
            // Both connections end once the helper isn't needed: nothing more is sent.
            let ended = until(Duration::from_secs(5), || f.st().closed >= 2).await;
            let applies = f.st().applies.clone();
            assert!(
                applies.last().is_some_and(|a| a.interfaces.is_empty()),
                "round {round}: the helper's last apply has the old config's jumps: {:?}",
                applies.iter().map(|a| a.interfaces.len()).collect::<Vec<_>>()
            );
            assert!(ended, "round {round}: the connections end");
        }
    }

    /// A config without the helper that can't take over (the helper refuses the empty `apply`)
    /// leaves the running config in place, and the helper may have dropped its rules all the
    /// same: they go out again.
    #[tokio::test]
    async fn a_failed_empty_apply_sends_the_running_rules_again() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        f.st().refuse_empty_apply = true;
        let none: EdgeConfig = serde_json::from_value(serde_json::json!({})).unwrap();
        let e = c.prepare(&none).await.unwrap_err();
        assert!(e.contains("didn't take the apply"), "{e}");
        assert!(c.needed(), "the running config still uses the helper");
        assert!(
            until(Duration::from_secs(5), || {
                let st = f.st();
                let empty = st.applies.iter().rposition(|a| a.interfaces.is_empty());
                empty.is_some_and(|i| i + 1 < st.applies.len())
            })
            .await,
            "the running rules follow the refused empty apply: {:?}",
            f.st()
                .applies
                .iter()
                .map(|a| a.interfaces.len())
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn an_answer_that_times_out_isnt_taken_for_granted_and_a_reconnect_reconciles() {
        let f = fake(Duration::from_millis(300));
        let c = client(&f.path);
        c.prepare(&cfg(50)).await.unwrap();
        c.config_active(&cfg(50));
        assert!(until(Duration::from_secs(5), || c.seeded.load(Relaxed)).await);
        let fw = ProfileFirewall::default();
        let o = ensure(&c, &fw, "2.2.2.2", 300).await;
        assert!(o.late);
        let k = pkey("192.168.1.10", "2.2.2.2");
        assert!(c.live_exp(&k).is_none(), "not in the shadow map before the ack");
        assert!(
            until(Duration::from_secs(3), || c.live_exp(&k).is_some()).await,
            "the ack lands"
        );
        // The helper restarts: the edge reconnects and reconciles at once.
        tokio::time::sleep(Duration::from_millis(300)).await;
        f.st().delay = Duration::ZERO;
        let dumps = f.st().dumps;
        f.restart();
        assert!(
            until(Duration::from_secs(5), || f.st().dumps >= dumps + 4).await,
            "a reconcile after the reconnect"
        );
    }

    fn ip4(n: u32) -> IpAddr {
        IpAddr::from(std::net::Ipv4Addr::from(n))
    }

    /// The helper's ops on `k`, in order: (ensure?, timeout).
    fn ops_on(f: &Fake, k: &FwKey) -> Vec<(bool, u32)> {
        f.st()
            .log
            .iter()
            .filter(|(_, e)| e.src == k.src && e.dst == k.dst && e.set == k.set.name())
            .map(|(e, x)| (*e, x.timeout_s))
            .collect()
    }

    /// Fills the fast queue while the helper sits on a slow request.
    async fn saturate(c: &FwClient, f: &Fake) {
        f.st().delay = Duration::from_secs(3);
        let filler = |i: u32| FwKey {
            set: SetId::P4,
            src: Some("10.255.0.1".parse().unwrap()),
            dst: ip4(0x0d00_0000 + i),
        };
        // The fast task takes the first batch and waits on the helper.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "saturating fast queue in test; full-channel rejection is expected"
        )]
        let _ = c
            .fast_tx
            .try_send(FwClient::op(OpKind::Delete, filler(0), 1, None));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut i = 1;
        while c
            .fast_tx
            .try_send(FwClient::op(OpKind::Delete, filler(i), 1, None))
            .is_ok()
        {
            i += 1;
        }
        assert!(c.fast_tx.capacity() == 0, "the queue is full");
    }

    /// Runs `f` on another thread; true when it returned within `t` (a deadlock never does).
    fn returns_within(t: Duration, f: impl FnOnce() + Send + 'static) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "test synchronization channel where peer may already have exited"
            )]
            let _ = tx.send(());
        });
        rx.recv_timeout(t).is_ok()
    }

    /// A re-time applies only where the device still holds the allow: not on a key whose address
    /// the neighbour table already gives another device (its move cleanup is queued behind the
    /// re-time), nor on one the cleanup has taken the allow off (a DNS grant keeps the entry).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_retime_skips_keys_whose_address_moved() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (a, b) = ([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]);
        let a_text = crate::neighbours::format_mac(&a);
        let (oa, ob) = (owner_of(&a_text), owner_of_mac(&b));
        let held = pkey("192.168.1.60", "100.64.2.1");
        let moving = pkey("192.168.1.61", "100.64.2.1");
        let cleaned = pkey("192.168.1.62", "100.64.2.1");
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            sh.upsert(held, 0, Some(now + 600), oa, now);
            sh.upsert(moving, 0, Some(now + 600), oa, now);
            sh.upsert_dns(cleaned, now + 60, ob, Some(ob), now);
        }
        c.neighbours.replace(&[
            (held.src.unwrap(), a),
            (moving.src.unwrap(), b),
            (cleaned.src.unwrap(), b),
        ]);
        c.retime_allow(&a_text, &[held, moving, cleaned], 1200);
        let sh = c.shadow();
        let left = |k: &FwKey| sh.get(k).unwrap().allow_exp.saturating_sub(now);
        assert!(left(&held) >= 1199, "the held key is re-timed");
        assert!(
            left(&moving) <= 600,
            "the moved key keeps its expiry for the cleanup"
        );
        assert_eq!(
            sh.get(&cleaned).unwrap().allow_exp,
            0,
            "the new owner's key gets no allow"
        );
        assert_eq!(sh.get(&cleaned).unwrap().allow_owner, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_queue_never_deadlocks_a_shortened_allow() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let k = pkey("192.168.1.10", "100.64.0.1");
        {
            let now = c.now_s();
            c.shadow().upsert(k, now + 10, Some(now + 600), 1, now);
        }
        saturate(&c, &f).await;
        let c2 = Arc::clone(&c);
        assert!(
            returns_within(Duration::from_secs(2), move || c2.set_allow(&[k], Some(60))),
            "set_allow returns with the queue full"
        );
        assert!(returns_within(Duration::from_secs(2), {
            let c = Arc::clone(&c);
            move || {
                c.live_exp(&k);
            }
        }));
        assert!(
            c.shadow().get(&k).unwrap().unconfirmed,
            "its ensure didn't go out"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_queue_never_deadlocks_the_allow_replay() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let mut a = crate::allows::tests::allow("a-9", picket_api::logs::AllowKind::Ip, 600);
        a.target = "100.64.0.2".into();
        a.addresses = vec!["192.168.1.10".into()];
        c.allows.upsert(a).unwrap();
        saturate(&c, &f).await;
        let c2 = Arc::clone(&c);
        assert!(
            returns_within(Duration::from_secs(2), move || c2.replay_allows()),
            "replay_allows returns with the queue full"
        );
        let k = pkey("192.168.1.10", "100.64.0.2");
        assert!(c.shadow().get(&k).unwrap().unconfirmed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_full_queue_never_deadlocks_a_neighbour_backfill() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let m: Mac = [0xaa, 0, 0, 0, 0, 9];
        let (x, y): (IpAddr, IpAddr) = ("192.168.1.70".parse().unwrap(), "192.168.1.71".parse().unwrap());
        c.neighbours.replace(&[(x, m)]);
        c.neighbour_event(NeighbourEvent::Gained { mac: m, ip: x });
        {
            let now = c.now_s();
            c.shadow()
                .grant(m, SetId::P4, "100.64.0.3".parse().unwrap(), now + 300);
        }
        saturate(&c, &f).await;
        c.neighbours.replace(&[(x, m), (y, m)]);
        let c2 = Arc::clone(&c);
        assert!(
            returns_within(Duration::from_secs(2), move || c2
                .neighbour_event(NeighbourEvent::Gained { mac: m, ip: y })),
            "the backfill returns with the queue full"
        );
        let k = FwKey {
            set: SetId::P4,
            src: Some(y),
            dst: "100.64.0.3".parse().unwrap(),
        };
        assert!(c.shadow().get(&k).unwrap().unconfirmed);
    }

    /// A recreated set's re-send goes out a chunk at a time; an answer extending a key of a later
    /// chunk meanwhile isn't shortened again by it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refill_chunk_never_shortens_what_an_answer_extended() {
        let f = fake(Duration::from_millis(10));
        let c = client(&f.path);
        ready(&c).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            for i in 0..3000u32 {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some("192.168.1.10".parse().unwrap()),
                    dst: ip4(0x0b00_0000 + i),
                };
                sh.upsert(k, now + 600, None, 1, now);
            }
        }
        // The refill's order: the last key goes out in the last chunk.
        let last = c.shadow().live_keys(SetId::P4, now).last().unwrap().0;
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
        );
        assert!(until(Duration::from_secs(5), || c.unconfirmed_count() > 0).await);
        let fw = ProfileFirewall::default();
        ensure(&c, &fw, &last.dst.to_string(), 3000).await;
        assert!(
            until(Duration::from_secs(5), || c
                .live_exp(&last)
                .is_some_and(|e| e > now + 1000))
            .await
        );
        assert!(until(Duration::from_secs(60), || c.unconfirmed_count() == 0).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let left = c.live_exp(&last).unwrap() - c.now_s();
        let ops = ops_on(&f, &last);
        let (is_e, t) = *ops.last().unwrap();
        assert!(
            is_e && u64::from(t) + 10 >= left,
            "kernel last set to {t} s while the shadow map holds {left} s: {ops:?}"
        );
    }

    /// The reconcile's deletes go out a chunk at a time; a key an answer took up meanwhile isn't
    /// deleted afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_reconcile_chunk_never_deletes_a_key_an_answer_took_up() {
        let f = fake(Duration::from_millis(10));
        let c = client(&f.path);
        ready(&c).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let n = 3000u32;
        let keys: Vec<FwKey> = (0..n)
            .map(|i| FwKey {
                set: SetId::P4,
                src: Some("192.168.1.10".parse().unwrap()),
                dst: ip4(0x0c00_0000 + i),
            })
            .collect();
        f.st()
            .dump
            .insert(sets::PICKET4.into(), keys.iter().map(|k| k.entry(300)).collect());
        let last = *keys.last().unwrap();
        c.reconcile_soon();
        assert!(until(Duration::from_secs(10), || !f.st().deleted.is_empty()).await);
        let fw = ProfileFirewall::default();
        ensure(&c, &fw, &last.dst.to_string(), 300).await;
        assert!(until(Duration::from_secs(5), || c.live_exp(&last).is_some()).await);
        assert!(until(Duration::from_secs(60), || f.st().deleted.len() >= n as usize - 1).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ops = ops_on(&f, &last);
        assert!(
            ops.last().unwrap().0,
            "the kernel's last op on the key was a delete, yet the shadow map holds it: {ops:?}"
        );
    }

    /// A key revoked while its set's re-send is under way isn't reopened by a later chunk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refill_chunk_never_reopens_a_revoked_key() {
        let f = fake(Duration::from_millis(10));
        let c = client(&f.path);
        ready(&c).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = c.now_s();
        {
            let mut sh = c.shadow();
            for i in 0..3000u32 {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some("192.168.1.10".parse().unwrap()),
                    dst: ip4(0x0e00_0000 + i),
                };
                // IP allows: no DNS grant keeps them.
                sh.upsert(k, 0, Some(now + 600), 1, now);
            }
        }
        let last = c.shadow().live_keys(SetId::P4, now).last().unwrap().0;
        f.event(
            kind::RULES_REPAIRED,
            serde_json::json!({"missing": ["set picket4"], "gap_ms": 5, "recreated_sets": ["picket4"]}),
        );
        assert!(until(Duration::from_secs(5), || c.unconfirmed_count() > 0).await);
        c.set_allow(&[last], None);
        assert!(c.live_exp(&last).is_none());
        assert!(until(Duration::from_secs(60), || c.unconfirmed_count() == 0).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ops = ops_on(&f, &last);
        assert!(
            !ops.last().unwrap().0,
            "a revoked key was ensured again after its delete: {ops:?}"
        );
    }

    /// A device with two addresses; extending its allow succeeds for one and fails for the
    /// other: both kernel entries end at the previous expiry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_allow_extension_puts_the_kernel_back_for_every_address() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let (x1, x2): (IpAddr, IpAddr) = ("192.168.1.80".parse().unwrap(), "192.168.1.81".parse().unwrap());
        let ip: IpAddr = "100.64.1.1".parse().unwrap();
        let keys = c.grant_allow("dev", &[x1, x2], ip, 600).await.unwrap();
        f.st().fail_src = vec![x2];
        let r = c.grant_allow("replacement-device", &[x1, x2], ip, 1200).await;
        assert!(r.is_err());
        tokio::time::sleep(Duration::from_millis(300)).await;
        for k in &keys {
            let left = c.live_exp(k).unwrap() - c.now_s();
            assert!((590..=601).contains(&left), "shadow map back at 600 s: {left}");
            assert_eq!(
                c.shadow().get(k).unwrap().allow_owner,
                Some(owner_of("dev")),
                "restore the previous granting device too"
            );
            if k.src == Some(x1) {
                let (is_e, t) = *ops_on(&f, k).last().unwrap();
                assert!(
                    is_e && (590..=601).contains(&t),
                    "kernel back at 600 s: {:?}",
                    ops_on(&f, k)
                );
            }
        }
        assert!(
            until(Duration::from_secs(3), || keys.iter().all(|k| !c
                .shadow()
                .get(k)
                .unwrap()
                .unconfirmed
                || k.src == Some(x2)))
            .await
        );
    }

    /// An extension whose ack comes too late returns an error and the kernel ends at the
    /// previous expiry, not the late one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_late_ack_for_a_failed_allow_extension_is_undone() {
        let f = fake(Duration::ZERO);
        let (c, _) = client_t(&f.path, |t| t.allow_ack = Duration::from_millis(200));
        ready(&c).await;
        let x: IpAddr = "192.168.1.82".parse().unwrap();
        let ip: IpAddr = "100.64.1.2".parse().unwrap();
        let keys = c.grant_allow("dev", &[x], ip, 600).await.unwrap();
        f.st().delay = Duration::from_millis(600);
        assert_eq!(
            c.grant_allow("dev", &[x], ip, 1200).await.unwrap_err(),
            "no ack from the helper in time"
        );
        assert!(until(Duration::from_secs(5), || ops_on(&f, &keys[0]).len() >= 3).await);
        tokio::time::sleep(Duration::from_millis(800)).await;
        let ops = ops_on(&f, &keys[0]);
        let (is_e, t) = *ops.last().unwrap();
        assert!(is_e && (590..=601).contains(&t), "kernel back at 600 s: {ops:?}");
    }

    /// Two answers for one new key at once: the second, with the longer lifetime, waits on the
    /// first's ack and its expiry follows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_coalesced_answer_keeps_its_longer_lifetime() {
        let f = fake(Duration::from_millis(200));
        let c = client(&f.path);
        ready(&c).await;
        let fw = ProfileFirewall::default();
        let k = pkey("192.168.1.10", "100.64.2.1");
        let (a, b) = tokio::join!(ensure(&c, &fw, "100.64.2.1", 1), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            ensure(&c, &fw, "100.64.2.1", 300).await
        });
        assert_eq!((a.added, a.late, b.late), (1, false, false));
        assert!(until(Duration::from_secs(3), || ops_on(&f, &k).len() >= 2).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let left = c.live_exp(&k).unwrap() - c.now_s();
        assert!((410..=421).contains(&left), "shadow map at 300 + 120 s: {left}");
        let ops = ops_on(&f, &k);
        let (is_e, t) = *ops.last().unwrap();
        assert!(is_e && (410..=421).contains(&t), "kernel at 300 + 120 s: {ops:?}");
        assert!(!c.shadow().get(&k).unwrap().unconfirmed);
    }

    /// Keys still waiting for their ack count against the client's share: one answer with ten
    /// new destinations, one place left, adds one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn keys_waiting_for_their_ack_count_against_the_share() {
        let f = fake(Duration::from_millis(100));
        let c = client(&f.path);
        ready(&c).await;
        let client_ip: IpAddr = "192.168.1.10".parse().unwrap();
        let dev = DeviceKey::Addr(client_ip);
        let owner = dev.with_text(owner_of);
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            for i in 0..SHARE - 1 {
                let k = FwKey {
                    set: SetId::P4,
                    src: Some(client_ip),
                    dst: ip4(0x0f00_0000 + i),
                };
                sh.upsert(k, now + 600, None, owner, now);
            }
        }
        let addrs: Vec<FwAddr> = (0..10u32)
            .map(|i| FwAddr {
                ip: ip4(0x6440_0300 + i),
                client_ttl: 300,
            })
            .collect();
        let fw = ProfileFirewall::default();
        let before = f.entries.load(Relaxed);
        let o = c
            .ensure(&FwRequest {
                client: client_ip,
                device: &dev,
                profile: "p",
                firewall: &fw,
                addrs: &addrs,
            })
            .await;
        assert_eq!(o.added, 1, "{o:?}");
        assert_eq!(f.entries.load(Relaxed) - before, 1, "one ensure went out");
        let sh = c.shadow();
        assert_eq!(sh.share_of(owner, SetId::P4), SHARE);
        assert_eq!(sh.pending_of(owner, SetId::P4), 0, "the reservation is settled");
    }

    /// A shadow entry that lapsed a moment ago survives the maintenance prune, so a reconcile
    /// right after doesn't take the kernel's entry (whole-second rounding) for an unknown one.
    #[tokio::test]
    async fn pruning_keeps_entries_the_kernel_may_still_hold() {
        let f = fake(Duration::ZERO);
        let c = client(&f.path);
        ready(&c).await;
        let dumps = f.st().dumps;
        assert!(until(Duration::from_secs(5), || f.st().dumps >= dumps + 4 || dumps >= 8).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let k = pkey("192.168.1.10", "100.64.4.1");
        {
            let now = c.now_s();
            let mut sh = c.shadow();
            sh.upsert(k, now + 1, None, 1, now);
            sh.map.get_mut(&k).unwrap().changed = 0;
        }
        f.st().dump.insert(sets::PICKET4.into(), vec![k.entry(2)]);
        tokio::time::sleep(Duration::from_millis(2100)).await;
        c.prune();
        let dumps = f.st().dumps;
        c.reconcile_soon();
        assert!(until(Duration::from_secs(5), || f.st().dumps >= dumps + 4).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(f.st().deleted.is_empty(), "{:?}", f.st().deleted);
        assert!(!c.conditions.is_set(condition_kind::FW_DRIFT, None));
    }
}
