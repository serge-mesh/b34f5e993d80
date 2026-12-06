//! The metric outbox's byte and age caps on a small queue, ageing rows only by a synchronised clock
//! (core.md §10; README §2 Bounded, Clocks).

/// A clock pinned synchronised or not (README §2 Clocks).
fn clock(synced: bool) -> picket_core::clock::Clock {
    let c = picket_core::clock::Clock::default();
    c.pin(synced);
    c
}

fn core_db() -> rusqlite::Connection {
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    picket_core::db::schema::create(&mut db, &picket_core::db::schema::CORE).unwrap();
    db
}

/// The metric outbox keeps at most `MAX_BYTES` whatever its row count (README §2 Bounded): forty
/// batches of ordinary per-feed increments (10,240 series each, about 1.2 MB a row) while
/// `metrics.db` takes none.
#[test]
fn a_small_outbox_still_keeps_its_byte_cap() {
    use picket_core::metrics::outbox::{MAX_BYTES, queue_in};
    let mut db = core_db();
    let items: Vec<_> = (0..1024)
        .flat_map(|i| {
            (0..10).map(move |bin| {
                (
                    "feed_hits".to_string(),
                    picket_core::metrics::labels(
                        "",
                        &[("feed", &format!("feed-{i:057}")), ("role", "also_matched")],
                    ),
                    bin * 30_000,
                    1.0,
                )
            })
        })
        .collect();
    for _ in 0..40 {
        let tx = db.transaction().unwrap();
        queue_in(&tx, &items, &clock(true)).unwrap();
        tx.commit().unwrap();
    }
    let (n, bytes, dropped): (i64, i64, i64) = db
        .query_row(
            "SELECT count(*), sum(bytes), sum(items_json LIKE '%metric_outbox%') FROM metric_outbox",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(bytes <= MAX_BYTES, "{n} rows hold {bytes} bytes");
    assert!(n > 20, "the newest rows that fit stay: {n}");
    assert!(dropped >= 1, "the dropped rows are counted");
}

/// No row older than `MAX_AGE_MS` stays, on a quiet instance too (a two-row outbox).
#[test]
fn a_small_outbox_still_ages_its_rows() {
    use picket_core::metrics::outbox::queue_in;
    let mut db = core_db();
    let item = (
        "feed_hits".to_string(),
        picket_core::metrics::labels("", &[("feed", "f")]),
        1_000,
        1.0,
    );
    let tx = db.transaction().unwrap();
    queue_in(&tx, std::slice::from_ref(&item), &clock(true)).unwrap();
    tx.commit().unwrap();
    db.execute("UPDATE metric_outbox SET queued_at = 1", []).unwrap();
    let tx = db.transaction().unwrap();
    queue_in(&tx, &[item], &clock(true)).unwrap();
    tx.commit().unwrap();
    let old: i64 = db
        .query_row(
            "SELECT count(*) FROM metric_outbox WHERE queued_at = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(old, 0, "a stale row ages out of a small outbox");
    let left: i64 = db
        .query_row("SELECT count(*) FROM metric_outbox", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 2, "the new row and the count of the dropped one");
}

/// README §2 Clocks ("decisions that need wall-clock time wait until it is synchronised"); core.md
/// §10, README §2 Bounded (the outbox's age bound): a row queued before the clock is synchronised
/// has no queue time, so a boot clock far behind never makes it look a week old once corrected;
/// its age counts from the first queue after the sync. While the clock isn't synchronised no row
/// ages out (its time can't be trusted); once it is, the age bound applies again.
#[test]
fn the_outbox_ages_rows_only_by_a_synchronised_clock() {
    use picket_core::metrics::outbox::{MAX_AGE_MS, queue_in};
    let mut db = core_db();
    let item = |feed: &str| {
        (
            "feed_hits".to_string(),
            picket_core::metrics::labels("", &[("feed", feed)]),
            1_000,
            1.0,
        )
    };
    let rows = |db: &rusqlite::Connection, like: &str| -> i64 {
        db.query_row(
            "SELECT count(*) FROM metric_outbox WHERE items_json LIKE ?1",
            [like],
            |r| r.get(0),
        )
        .unwrap()
    };
    let queue = |db: &mut rusqlite::Connection, feed: &str, synced: bool| {
        let tx = db.transaction().unwrap();
        queue_in(&tx, &[item(feed)], &clock(synced)).unwrap();
        tx.commit().unwrap();
    };
    // Queued at boot, the clock 30 days behind: the time it would have stamped is a month old by
    // the corrected clock.
    queue(&mut db, "boot", false);
    db.execute(
        "UPDATE metric_outbox SET queued_at = queued_at - 30 * 86400000 WHERE queued_at > 0",
        [],
    )
    .unwrap();
    // The clock is synchronised (corrected): the boot row stays, stamped now.
    queue(&mut db, "synced", true);
    assert_eq!(rows(&db, "%\"boot\"%"), 1, "the boot row stays");
    assert_eq!(rows(&db, "%metric_outbox%"), 0, "nothing was dropped");
    let unstamped: i64 = db
        .query_row(
            "SELECT count(*) FROM metric_outbox WHERE queued_at <= 0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(unstamped, 0, "its age counts from the sync");
    // A row really past the age bound; then the clock loses its sync: nothing ages out until it
    // is synchronised again.
    db.execute(
        "UPDATE metric_outbox SET queued_at = queued_at - ?1 WHERE items_json LIKE '%\"boot\"%'",
        [MAX_AGE_MS + 60_000],
    )
    .unwrap();
    queue(&mut db, "unsynced", false);
    assert_eq!(
        rows(&db, "%\"boot\"%"),
        1,
        "no age bound without a synchronised clock"
    );
    queue(&mut db, "again", true);
    assert_eq!(rows(&db, "%\"boot\"%"), 0, "the age bound applies once it is");
    assert_eq!(rows(&db, "%metric_outbox%"), 1, "the dropped row is counted");
    assert_eq!(rows(&db, "%\"unsynced\"%"), 1, "the row queued meanwhile stays");
}
