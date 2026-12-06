//! The browser extension builds core serves (core.md §12): open, with their sums.

use crate::common;
use common::bundles::{get, ui};
use reqwest::{Method, StatusCode};
use serde_json::json;
use sha2::Digest;

#[tokio::test(flavor = "multi_thread")]
async fn extension_builds_are_served_open_with_their_sums() {
    let ext = tempfile::tempdir().unwrap();
    std::fs::write(
        ext.path().join("picket-browser-extension-0.1.0-brave.zip"),
        b"brave build",
    )
    .unwrap();
    std::fs::write(
        ext.path().join("picket-browser-extension-0.1.0-firefox.xpi"),
        b"firefox build",
    )
    .unwrap();
    std::fs::write(ext.path().join("notes.txt"), b"not a build").unwrap();
    let c = common::start_core_with(
        Some(json!({"web": {"tls": "off"}})),
        picket_core::run::StartOptions {
            release_dir: std::path::PathBuf::from("/nonexistent/picket-core/edge"),
            browser_extension_dir: ext.path().to_path_buf(),
            ..Default::default()
        },
    )
    .await;
    let (st, v) = get(&c, "/browser-extension").await;
    assert_eq!(st, StatusCode::OK);
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{v}");
    let brave = items.iter().find(|i| i["browser"] == json!("brave")).unwrap();
    assert_eq!(brave["version"], json!("0.1.0"));
    assert_eq!(brave["size"], json!(11));
    assert_eq!(
        brave["sha256"],
        json!(hex::encode(sha2::Sha256::digest(b"brave build")))
    );
    let path = brave["path"].as_str().unwrap();
    assert_eq!(
        path,
        "/browser-extension/picket-browser-extension-0.1.0-brave.zip"
    );
    // The download is open: no session.
    let r = reqwest::get(format!("{}{path}", c.base("http"))).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"brave build");
    for bad in [
        "/browser-extension/notes.txt",
        "/browser-extension/picket-browser-extension-0.2.0-brave.zip",
        "/browser-extension/..%2Fcore.db",
    ] {
        let r = reqwest::get(format!("{}{bad}", c.base("http"))).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{bad}");
    }
    // lists.allow_networks decides who may download.
    let r = ui(&c, Method::PUT, "/settings")
        .json(&json!({"lists": {"allow_networks": [{"network": "private"}]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = reqwest::get(format!("{}{path}", c.base("http"))).await.unwrap();
    assert_ne!(r.status(), StatusCode::OK, "outside lists.allow_networks");
}
