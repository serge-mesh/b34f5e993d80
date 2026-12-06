//! Where secret values come from (#122; decision record 0131): one interface for every source, so
//! an external store (OpenBao, say) can be added later without changing what reads secrets or
//! the `${secret:name}` reference syntax.
//!
//! - [`LocalSource`] is core's own store: `core.db` `secrets`, encrypted at rest under
//!   `secrets.key` ([`super::secrets`]), writable through the UI API (write-only values).
//! - Other sources are added with [`Sources::add`]; a source may only permit reading.
//! - A name resolves to the first source that has it, core's own first. Names are unique: core
//!   refuses to store a value under a name another source provides, so a reference never means
//!   two things.
//!
//! Every read says, per name, whether there is a value (with its revision), none, or no answer
//! for now ([`Read::Unavailable`]). The difference matters for delivery: an edge keeps the values
//! it was given while a source can't answer, rather than losing a credential that still works.

use std::collections::BTreeMap;
use std::sync::Arc;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use rusqlite::OptionalExtension;
use schemars::JsonSchema;
use serde::Serialize;

use super::secrets::{self, SecretsKey};
use crate::db::Db;
use crate::error::{CoreError, CoreResult};

/// The id of core's own store.
pub const LOCAL: &str = "local";

/// One secret as its source lists it. The value is never listed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SecretEntry {
    pub name: String,
    /// The source that provides it (`local`: core's own store).
    pub source: String,
    /// The source takes new values for it here.
    pub writable: bool,
    /// It has a value (a configuration can name secrets that have none yet).
    pub has_value: bool,
    /// Which version of the value the source holds: a new one each time it is set. Edges report
    /// the revisions they use, so a rotation shows as done only once they use the new one.
    pub revision: Option<String>,
    /// When the value was last set, where the source knows it.
    pub updated_at: Option<String>,
}

/// What reading one name gave.
#[derive(Clone, PartialEq, Eq)]
pub enum Read {
    Value {
        value: String,
        revision: String,
    },
    /// No source has a value for it.
    Absent,
    /// A source that may have it can't answer now (why, without the value).
    Unavailable(String),
}

impl std::fmt::Debug for Read {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Value { revision, .. } => f
                .debug_struct("Value")
                .field("revision", revision)
                .finish_non_exhaustive(),
            Self::Absent => f.write_str("Absent"),
            Self::Unavailable(r) => f.debug_tuple("Unavailable").field(r).finish(),
        }
    }
}

/// A store of secret values.
#[async_trait]
pub trait SecretSource: Send + Sync {
    /// A short id, shown with each secret it provides.
    fn id(&self) -> &str;
    /// Whether values can be stored and deleted here through core. A read-only source is managed
    /// where it lives.
    fn writable(&self) -> bool;
    /// Every secret it provides.
    async fn list(&self) -> CoreResult<Vec<SecretEntry>>;
    /// The values of `names`; a name it doesn't have is [`Read::Absent`].
    async fn read(&self, names: &[String]) -> CoreResult<BTreeMap<String, Read>>;
}

/// Core's own store (`core.db` `secrets`).
pub struct LocalSource {
    db: Db,
    key: Option<Arc<SecretsKey>>,
}

impl LocalSource {
    pub fn new(db: Db, key: Option<Arc<SecretsKey>>) -> Self {
        Self { db, key }
    }
}

/// Reads `names` from `core.db` (for [`LocalSource`] and the synchronous callers).
pub fn read_local(
    c: &rusqlite::Connection,
    key: Option<&SecretsKey>,
    names: &[String],
) -> rusqlite::Result<BTreeMap<String, Read>> {
    let mut out = BTreeMap::new();
    let mut st = c.prepare_cached("SELECT value_enc, revision FROM secrets WHERE name = ?1")?;
    for n in names {
        let row: Option<(Vec<u8>, String)> = st.query_row([n], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        let read = match row {
            None => Read::Absent,
            Some((bytes, revision)) => match secrets::open(key, n, &bytes) {
                Ok(v) if v.is_empty() => Read::Absent,
                Ok(value) => Read::Value { value, revision },
                Err(e) => {
                    tracing::warn!(secret = %n, error = %e, "secret unreadable");
                    Read::Unavailable(format!("{e:#}"))
                }
            },
        };
        out.insert(n.clone(), read);
    }
    Ok(out)
}

#[async_trait]
impl SecretSource for LocalSource {
    fn id(&self) -> &str {
        LOCAL
    }

    fn writable(&self) -> bool {
        true
    }

    async fn list(&self) -> CoreResult<Vec<SecretEntry>> {
        self.db
            .read(|c| {
                let mut st = c.prepare(
                    "SELECT name, length(value_enc), revision, updated_at FROM secrets ORDER BY name",
                )?;
                let rows = st
                    .query_map([], |r| {
                        Ok(SecretEntry {
                            name: r.get(0)?,
                            source: LOCAL.into(),
                            writable: true,
                            has_value: r.get::<_, i64>(1)? > 1,
                            revision: Some(r.get(2)?),
                            updated_at: Some(r.get(3)?),
                        })
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok::<_, CoreError>(rows)
            })
            .await
    }

    async fn read(&self, names: &[String]) -> CoreResult<BTreeMap<String, Read>> {
        let key = self.key.clone();
        let names = names.to_vec();
        self.db
            .read(move |c| Ok::<_, CoreError>(read_local(c, key.as_deref(), &names)?))
            .await
    }
}

/// Every source, core's own first.
pub struct Sources {
    local: Arc<LocalSource>,
    others: ArcSwap<Vec<Arc<dyn SecretSource>>>,
}

impl Sources {
    pub fn new(local: LocalSource) -> Self {
        Self {
            local: Arc::new(local),
            others: ArcSwap::from_pointee(Vec::new()),
        }
    }

    /// Adds a source after the ones there are (it resolves names they don't have).
    pub fn add(&self, source: Arc<dyn SecretSource>) {
        self.others.rcu(|v| {
            let mut v = Vec::clone(v);
            v.push(Arc::clone(&source));
            v
        });
    }

    fn all(&self) -> Vec<Arc<dyn SecretSource>> {
        let mut v: Vec<Arc<dyn SecretSource>> = vec![self.local.clone()];
        v.extend(self.others.load().iter().cloned());
        v
    }

    /// Every secret, each from the first source that provides it, by name. A source that can't
    /// list is left out with a warning: what the others provide still shows.
    pub async fn list(&self) -> CoreResult<Vec<SecretEntry>> {
        let mut out: BTreeMap<String, SecretEntry> = BTreeMap::new();
        for (i, s) in self.all().into_iter().enumerate() {
            match s.list().await {
                Ok(entries) => {
                    for e in entries {
                        out.entry(e.name.clone()).or_insert(e);
                    }
                }
                // Core's own store failing is core's failure.
                Err(e) if i == 0 => return Err(e),
                Err(e) => {
                    tracing::warn!(source = s.id(), error = %e, "a secret source can't list its secrets")
                }
            }
        }
        Ok(out.into_values().collect())
    }

    /// The source that provides `name` now, if any.
    pub async fn provider(&self, name: &str) -> CoreResult<Option<(String, bool)>> {
        Ok(self
            .list()
            .await?
            .into_iter()
            .find(|e| e.name == name)
            .map(|e| (e.source, e.writable)))
    }

    /// Reads `names` through the sources in order: a name one source lacks goes to the next. A
    /// name that some source couldn't answer for and none had is [`Read::Unavailable`].
    pub async fn read(&self, names: &[String]) -> CoreResult<BTreeMap<String, Read>> {
        let mut out: BTreeMap<String, Read> = BTreeMap::new();
        let mut left: Vec<String> = names.to_vec();
        left.sort();
        left.dedup();
        for (i, s) in self.all().into_iter().enumerate() {
            if left.is_empty() {
                break;
            }
            let got = match s.read(&left).await {
                Ok(got) => got,
                Err(e) if i == 0 => return Err(e),
                Err(e) => {
                    let why = format!("source {} can't be read: {e}", s.id());
                    left.iter()
                        .map(|n| (n.clone(), Read::Unavailable(why.clone())))
                        .collect()
                }
            };
            let mut next = Vec::new();
            for n in left {
                match got.get(&n) {
                    Some(v @ Read::Value { .. }) => {
                        out.insert(n, v.clone());
                    }
                    Some(u @ Read::Unavailable(_)) => {
                        out.insert(n.clone(), u.clone());
                        next.push(n);
                    }
                    Some(Read::Absent) | None => next.push(n),
                }
            }
            left = next;
        }
        for n in left {
            out.entry(n).or_insert(Read::Absent);
        }
        Ok(out)
    }

    /// The values of `names` that have one (for core's own uses: feed checks, lookups on core).
    pub async fn values(&self, names: &[String]) -> CoreResult<BTreeMap<String, String>> {
        Ok(self
            .read(names)
            .await?
            .into_iter()
            .filter_map(|(n, r)| match r {
                Read::Value { value, .. } => Some((n, value)),
                _ => None,
            })
            .collect())
    }
}

#[cfg(any(test, feature = "testkit"))]
pub mod testing {
    //! A source that only permits reading, for tests of several sources side by side.

    use super::*;
    use std::sync::Mutex;

    /// An in-memory, read-only source. `fail` makes every call fail (a source that is down).
    #[derive(Default)]
    pub struct ReadOnly {
        pub id: String,
        pub values: Mutex<BTreeMap<String, (String, String)>>,
        pub fail: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl SecretSource for ReadOnly {
        fn id(&self) -> &str {
            &self.id
        }
        fn writable(&self) -> bool {
            false
        }
        async fn list(&self) -> CoreResult<Vec<SecretEntry>> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(CoreError::Unavailable("down".into()));
            }
            let v = self.values.lock().map(|g| g.clone()).unwrap_or_default();
            Ok(v.into_iter()
                .map(|(name, (_, rev))| SecretEntry {
                    name,
                    source: self.id.clone(),
                    writable: false,
                    has_value: true,
                    revision: Some(rev),
                    updated_at: None,
                })
                .collect())
        }
        async fn read(&self, names: &[String]) -> CoreResult<BTreeMap<String, Read>> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(CoreError::Unavailable("down".into()));
            }
            let v = self.values.lock().map(|g| g.clone()).unwrap_or_default();
            Ok(names
                .iter()
                .map(|n| {
                    let r = v.get(n).map_or(Read::Absent, |(value, revision)| Read::Value {
                        value: value.clone(),
                        revision: revision.clone(),
                    });
                    (n.clone(), r)
                })
                .collect())
        }
    }
}
