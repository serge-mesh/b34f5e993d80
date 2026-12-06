//! Devices as the UI shows them (api.md §7): MACs of client-named devices, only the MACs core
//! currently knows, and the logs' device filter taking the device key.

use crate::common;
use common::logs::ts;
use common::views::{core, post, q_rec};
use common::bundles::get;
use common::edge::FakeEdge;
use jiff::Timestamp;
use picket_core::config::{Actor, EntityKind, Op};
use reqwest::StatusCode;
use serde_json::{Value, json};

/// C4 (core.md §12 Clients; api.md §5 `device`): a device the edges key by its client name gets
/// the MACs core knows for it: its client entry's, which are authoritative (not a MAC logged at
/// its address before the entry named it); an address-keyed device lists the MAC logged for its
/// address as a hint, with no `mac`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_keyed_by_a_client_name_carry_their_macs() {
    let c = core().await;
    for (name, mac) in [("office-pc", "aa:bb:cc:dd:ee:01"), ("tv", "AA:BB:CC:DD:EE:02")] {
        c.state
            .config
            .apply(
                EntityKind::Client,
                Op::Create(json!({"name": name, "macs": [mac]})),
                Actor::cli(),
                None,
            )
            .await
            .unwrap();
    }
    let edge = FakeEdge::registered(&c, "e1").await;
    post(
        &edge,
        &[
            q_rec(1, "a.example", "192.168.1.50", Some("02:11:22:33:44:55"), "kids"),
            q_rec(2, "b.example", "192.168.1.50", Some("office-pc"), "kids"),
            q_rec(3, "c.example", "192.168.1.60", Some("tv"), "kids"),
            q_rec(4, "d.example", "192.168.1.70", Some("02:66:77:88:99:aa"), "kids"),
            q_rec(5, "e.example", "192.168.1.70", None, "kids"),
        ],
    )
    .await;
    let (st, v) = get(&c, "/devices").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let dev = |key: &str| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["key"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("no device {key}: {v}"))
    };
    // Its client entry's MACs are authoritative (review Q2): the MAC logged at its address
    // earlier isn't listed.
    let pc = dev("office-pc");
    assert_eq!(pc["mac"], "aa:bb:cc:dd:ee:01", "{pc}");
    assert_eq!(pc["macs"], json!(["aa:bb:cc:dd:ee:01"]), "{pc}");
    assert_eq!(pc["client"], "office-pc");
    let tv = dev("tv");
    assert_eq!(tv["mac"], "aa:bb:cc:dd:ee:02", "{tv}");
    // An address-keyed device lists the MAC logged at its address but has no `mac`.
    let by_ip = dev("192.168.1.70");
    assert_eq!(by_ip["macs"], json!(["02:66:77:88:99:aa"]), "{by_ip}");
    assert!(by_ip["mac"].is_null(), "{by_ip}");
    let mac_keyed = dev("02:11:22:33:44:55");
    assert_eq!(mac_keyed["mac"], "02:11:22:33:44:55");
    assert_eq!(mac_keyed["macs"], json!(["02:11:22:33:44:55"]));
}

/// F5 (core.md §12 Clients: the private-MAC mark acts on a device's MAC): a client-named device
/// has only a MAC core currently knows, its client entry's now. One whose entry names it by
/// `source_ips` has none, though a MAC was logged at its address before the entry named it (the
/// address may have changed hands since); another edge's records at the same address (another
/// network) give none either. When the entry's MACs are removed, or the entry is renamed, the
/// name in older records has no MAC any more: the mapping that put it there is gone. An
/// address-keyed device lists the MAC logged at its address as a hint, never as its `mac`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_macs_are_only_those_core_currently_knows() {
    let c = core().await;
    let client = |op: Op| {
        let c = &c;
        async move {
            c.state
                .config
                .apply(EntityKind::Client, op, Actor::cli(), None)
                .await
                .unwrap();
        }
    };
    for body in [
        json!({"name": "laptop", "source_ips": ["192.168.1.80"]}),
        json!({"name": "printer", "source_ips": ["192.168.1.90"]}),
        json!({"name": "phone", "macs": ["02:00:00:00:00:a1"]}),
        json!({"name": "tablet", "macs": ["02:00:00:00:00:b1"]}),
    ] {
        client(Op::Create(body)).await;
    }
    let e1 = FakeEdge::registered(&c, "e1").await;
    let e2 = FakeEdge::registered(&c, "e2").await;
    let base = Timestamp::now() - jiff::SignedDuration::from_mins(30);
    let at = |seq: u64, client: &str, device: Option<&str>, mins: i64| {
        let mut v = q_rec(seq, "x.example", client, device, "kids");
        v["ts"] = json!(ts(base + jiff::SignedDuration::from_mins(mins)));
        v
    };
    post(
        &e1,
        &[
            // laptop: its address under a MAC, then named there by its entry's source_ips.
            at(1, "192.168.1.80", Some("02:00:00:00:00:80"), 3),
            at(2, "192.168.1.80", Some("laptop"), 4),
            // printer: named, then its address went to a device the edge keys by MAC.
            at(3, "192.168.1.90", Some("printer"), 5),
            at(4, "192.168.1.90", Some("02:00:00:00:00:90"), 6),
            // phone and tablet: named by their entries' MACs.
            at(5, "192.168.1.100", Some("02:00:00:00:00:a1"), 7),
            at(6, "192.168.1.100", Some("phone"), 8),
            at(7, "192.168.1.110", Some("tablet"), 8),
            // An address-keyed device, with a MAC logged at its address before.
            at(8, "192.168.1.70", Some("02:66:77:88:99:aa"), 8),
            at(9, "192.168.1.70", None, 9),
        ],
    )
    .await;
    // Another network: the same addresses under other MACs, later, on e2.
    post(
        &e2,
        &[
            at(1, "192.168.1.80", Some("02:00:00:00:e2:80"), 10),
            at(2, "192.168.1.90", Some("02:00:00:00:e2:90"), 10),
            // The address-keyed device's address under another MAC there: its hint stays e1's.
            at(3, "192.168.1.70", Some("02:00:00:00:e2:70"), 10),
        ],
    )
    .await;
    let devices = || {
        let c = &c;
        async move {
            let (st, v) = get(c, "/devices").await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v
        }
    };
    let dev = |v: &Value, key: &str| {
        v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["key"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("no device {key}: {v}"))
    };
    let v = devices().await;
    for key in ["laptop", "printer"] {
        let d = dev(&v, key);
        assert!(d["mac"].is_null(), "{d}");
        assert_eq!(d["macs"], json!([]), "{d}");
        assert_eq!(d["client"], key, "{d}");
    }
    let phone = dev(&v, "phone");
    assert_eq!(phone["mac"], "02:00:00:00:00:a1", "{phone}");
    assert_eq!(phone["macs"], json!(["02:00:00:00:00:a1"]), "{phone}");
    let by_ip = dev(&v, "192.168.1.70");
    assert_eq!(by_ip["macs"], json!(["02:66:77:88:99:aa"]), "{by_ip}");
    assert!(by_ip["mac"].is_null(), "{by_ip}");
    // The phone's entry loses its MAC (it names the phone by address now), and the tablet's
    // entry gives way to one of another name: the names in the older records have no MAC any
    // more.
    client(Op::Update(
        "phone".into(),
        json!({"name": "phone", "source_ips": ["192.168.1.100"]}),
    ))
    .await;
    client(Op::Delete("tablet".into())).await;
    client(Op::Create(
        json!({"name": "slate", "macs": ["02:00:00:00:00:b1"]}),
    ))
    .await;
    let v = devices().await;
    for key in ["phone", "tablet"] {
        let d = dev(&v, key);
        assert!(d["mac"].is_null(), "{key}: {d}");
        assert_eq!(d["macs"], json!([]), "{key}: {d}");
    }
    assert!(dev(&v, "tablet")["client"].is_null(), "no entry has the old name");
}

/// UI Investigate review: `GET logs?device=` takes the device list's key, `coalesce(device,
/// client_ip)`: an address-keyed device (no client name or MAC from the edge) finds its queries
/// by its address, and only the unnamed ones; a named device by its name, not its address.
/// Every key `GET devices` lists finds as many records as the device view counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_logs_device_filter_takes_the_device_key() {
    let c = core().await;
    let edge = FakeEdge::registered(&c, "e1").await;
    post(
        &edge,
        &[
            q_rec(1, "a.example", "192.168.1.141", None, "kids"),
            q_rec(2, "b.example", "192.168.1.141", None, "kids"),
            q_rec(3, "c.example", "192.168.1.141", Some("tv"), "kids"),
            q_rec(4, "d.example", "192.168.1.20", Some("dad-pc"), "adults"),
        ],
    )
    .await;
    let names = |v: &Value| -> Vec<String> {
        let mut n: Vec<String> = v["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["qname"].as_str().unwrap().to_string())
            .collect();
        n.sort();
        n
    };
    let (st, v) = get(&c, "/logs?device=192.168.1.141").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(names(&v), ["a.example", "b.example"], "{v}");
    let (_, v) = get(&c, "/logs?device=tv").await;
    assert_eq!(names(&v), ["c.example"], "{v}");
    let (_, v) = get(&c, "/logs?device=192.168.1.20").await;
    assert_eq!(names(&v), Vec::<String>::new(), "a named device isn't keyed by its address: {v}");
    let (_, v) = get(&c, "/logs?source_addr=192.168.1.141").await;
    assert_eq!(names(&v).len(), 3, "client finds every record of the address: {v}");
    let (_, d) = get(&c, "/devices").await;
    let keys: Vec<String> = d["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["key"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(keys.len(), 3, "{d}");
    for key in keys {
        let (_, v) = get(&c, &format!("/logs?device={key}")).await;
        let (_, sum) = get(&c, &format!("/query-summary?device={key}&window=1h")).await;
        assert_eq!(
            v["items"].as_array().unwrap().len() as i64,
            sum["queries"].as_i64().unwrap(),
            "{key}: {v} {sum}"
        );
    }
}
