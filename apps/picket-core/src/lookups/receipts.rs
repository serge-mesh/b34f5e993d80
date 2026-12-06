//! Optional completion subscriptions for lookup admissions. Registrations and terminal
//! notifications run on the core.db writer immediately after commit, before another
//! admission can run. Dropping a handle also removes its subscription.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::oneshot;

use super::queue::{Admitted, NeedCoverage, NeedKind};
use crate::queues::{Completion, DropReason};

type Key = (String, String);
type Observers = HashMap<Key, BTreeMap<u64, Observer>>;

struct Observer {
    generation: String,
    profile: Option<String>,
    rechecks: Option<Vec<String>>,
    need: Option<(NeedKind, u64)>,
    prior_drop: Option<DropReason>,
    tx: oneshot::Sender<Completion>,
}

#[derive(Default)]
pub struct Receipts {
    seq: AtomicU64,
    observers: Arc<Mutex<Observers>>,
}

pub struct Receipt {
    key: Key,
    generation: String,
    admission_id: u64,
    rx: oneshot::Receiver<Completion>,
    observers: Weak<Mutex<Observers>>,
}

impl Receipt {
    pub fn admission_id(&self) -> u64 {
        self.admission_id
    }
    pub fn generation(&self) -> &str {
        &self.generation
    }
    pub async fn wait(mut self) -> Result<Completion, oneshot::error::RecvError> {
        (&mut self.rx).await
    }
}

impl Drop for Receipt {
    fn drop(&mut self) {
        if let Some(observers) = self.observers.upgrade() {
            let mut all = observers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(row) = all.get_mut(&self.key) {
                row.remove(&self.admission_id);
                if row.is_empty() {
                    all.remove(&self.key);
                }
            }
        }
    }
}

impl Receipts {
    pub(super) fn register(
        &self,
        key: Key,
        generation: String,
        profile: Option<String>,
        rechecks: Option<Vec<String>>,
        need: Option<(NeedKind, u64)>,
        result: Option<Admitted>,
    ) -> Receipt {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        let receipt = Receipt {
            key: key.clone(),
            generation: generation.clone(),
            admission_id: id,
            rx,
            observers: Arc::downgrade(&self.observers),
        };
        let terminal = match result {
            None => Some(Completion::Superseded),
            Some(Admitted::Settled) => Some(Completion::Done),
            Some(Admitted::Full) => Some(Completion::Dropped(DropReason::Full)),
            _ if rechecks.as_ref().is_some_and(Vec::is_empty) => Some(Completion::Done),
            _ => None,
        };
        if let Some(outcome) = terminal {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort channel send; receiver may have dropped"
            )]
            let _ = tx.send(outcome);
        } else {
            self.observers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .entry(key)
                .or_default()
                .insert(
                    id,
                    Observer {
                        generation,
                        profile,
                        rechecks,
                        need,
                        prior_drop: None,
                        tx,
                    },
                );
        }
        receipt
    }

    pub(super) fn applied(
        &self,
        key: &Key,
        generation: &str,
        need: Option<NeedCoverage>,
        cleared: &[String],
        outcome: Completion,
    ) {
        let mut all = self.observers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut row) = all.remove(key) {
            let finished = row.extract_if(.., |_, waiter| {
                if waiter.generation != generation {
                    return false;
                }
                if outcome == Completion::Superseded && need.is_none() && cleared.is_empty() {
                    return true;
                }
                if let Some(deadlines) = &mut waiter.rechecks {
                    let before = deadlines.len();
                    deadlines.retain(|d| cleared.binary_search(d).is_err());
                    if deadlines.len() < before
                        && let Completion::Dropped(reason) = outcome
                    {
                        waiter.prior_drop.get_or_insert(reason);
                    }
                    deadlines.is_empty()
                } else {
                    need.zip(waiter.need)
                        .is_some_and(|(cover, (kind, version))| cover.covers(kind, version))
                }
            });
            for (_, waiter) in finished {
                let completion = if outcome == Completion::Done {
                    waiter.prior_drop.map_or(outcome, Completion::Dropped)
                } else {
                    outcome
                };
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort channel send; receiver may have dropped"
                )]
                let _ = waiter.tx.send(completion);
            }
            if !row.is_empty() {
                all.insert(key.clone(), row);
            }
        }
    }

    /// Read all fallible decisions on the writer before committing the changes they accompany.
    pub(super) fn obsolete(
        &self,
        c: &rusqlite::Connection,
        key: Option<&Key>,
    ) -> rusqlite::Result<Vec<(Key, u64)>> {
        let all = self.observers.lock().unwrap_or_else(|e| e.into_inner());
        let mut obsolete = Vec::new();
        let mut check = |key: &Key, row: &BTreeMap<u64, Observer>| -> rusqlite::Result<()> {
            let generation = super::store::current_generation(c, &key.0)?;
            for (id, w) in row {
                if generation.as_ref() != Some(&w.generation) || !attached(c, w.profile.as_deref(), &key.0)? {
                    obsolete.push((key.clone(), *id));
                }
            }
            Ok(())
        };
        if let Some(key) = key {
            if let Some(row) = all.get(key) {
                check(key, row)?;
            }
        } else {
            for (key, row) in all.iter() {
                check(key, row)?;
            }
        }
        Ok(obsolete)
    }

    pub(super) fn supersede(&self, obsolete: Vec<(Key, u64)>) {
        let mut all = self.observers.lock().unwrap_or_else(|e| e.into_inner());
        for (key, id) in obsolete {
            if let Some(row) = all.get_mut(&key) {
                if let Some(w) = row.remove(&id) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort channel send; receiver may have dropped"
                    )]
                    let _ = w.tx.send(Completion::Superseded);
                }
                if row.is_empty() {
                    all.remove(&key);
                }
            }
        }
    }
}

pub(super) fn attached(
    c: &rusqlite::Connection,
    profile: Option<&str>,
    provider: &str,
) -> rusqlite::Result<bool> {
    let Some(profile) = profile else {
        return Ok(true);
    };
    c.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM profiles p, json_each(p.body_json, '$.lookup_providers') a
            WHERE p.id = ?1 AND json_extract(a.value, '$.provider') = ?2)",
    )?
    .query_row([profile, provider], |r| r.get(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn later_success_keeps_an_earlier_deadline_drop() {
        let receipts = Receipts::default();
        let key = ("p".to_owned(), "example.org".to_owned());
        let receipt = receipts.register(
            key.clone(),
            "g".into(),
            None,
            Some(vec!["a".into(), "b".into()]),
            None,
            Some(Admitted::Merged),
        );
        let mut outcome = std::pin::pin!(receipt.wait());
        receipts.applied(
            &key,
            "g",
            None,
            &["a".into()],
            Completion::Dropped(DropReason::Attempts),
        );
        assert!(futures_util::poll!(&mut outcome).is_pending());
        receipts.applied(&key, "g", None, &["b".into()], Completion::Done);
        assert_eq!(outcome.await.unwrap(), Completion::Dropped(DropReason::Attempts));
    }
}
