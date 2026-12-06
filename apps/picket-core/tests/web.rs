//! The "UI API protections" suite (build-and-test.md §5): a session on every path that needs one
//! and on none that doesn't; the first password, its file and its change; the failed-sign-in
//! limit; each mandatory protection of the UI and its WebSocket (core.md §12, api.md §7). The
//! session lifecycle itself is in `sessions`.

use crate::common;

use std::time::Duration;

use common::*;
use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

fn plain() -> Option<Value> {
    Some(json!({"web": {"tls": "off"}}))
}

/// A GET over the core's scheme, with `cookie` as its `Cookie` header ([`Core::cookie`]).
async fn get(c: &Core, path: &str, cookie: Option<&str>) -> reqwest::Response {
    let mut r = client().get(format!("{}{path}", c.base(scheme(c))));
    if let Some(cookie) = cookie {
        r = r.header("cookie", cookie);
    }
    r.send().await.unwrap()
}

/// The `error.code` of a JSON error response.
async fn code(r: reqwest::Response) -> String {
    let v: Value = r.json().await.unwrap();
    v["error"]["code"].as_str().unwrap_or_default().to_string()
}

fn scheme(c: &Core) -> &'static str {
    if c.state.settings().web.tls == picket_core::settings::WebTls::Off {
        "http"
    } else {
        "https"
    }
}

/// A mutating request with the UI header and a JSON body.
fn ui(c: &Core, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
    client()
        .request(method, format!("{}{path}", c.base(scheme(c))))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_where_needed_and_nowhere_else() {
    // #142: the UI API (its WebSocket included) needs a session; the UI's assets don't (they
    // hold no data, and the page shows its sign-in form on a 401), nor do the open paths. No
    // response asks the browser for Basic credentials.
    let c = start_core(None).await; // managed TLS
    let pw = c.cookie();
    for path in [
        "/api/ui/v1/identity",
        "/api/ui/v1/profiles",
        "/api/ui/v1/openapi.json",
        "/api/ui/v1/events",
        "/api/ui/v1/session",
        "/api/ui/v1/no-such-endpoint",
        "/api/ui/v1",
    ] {
        let r = get(&c, path, None).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert!(r.headers().get("www-authenticate").is_none(), "{path}");
        assert!(r.headers().get("set-cookie").is_none(), "{path}");
        assert_eq!(r.headers().get("content-security-policy").unwrap(), CSP, "{path}");
        assert_eq!(code(r).await, "unauthenticated", "{path}");
    }
    for path in ["/", "/index.html", "/some/ui/route"] {
        let r = get(&c, path, None).await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert!(r.headers().get("www-authenticate").is_none(), "{path}");
        assert_eq!(r.headers().get("content-security-policy").unwrap(), CSP, "{path}");
    }
    let r = get(&c, "/api/ui/v1/identity", Some(&pw)).await;
    assert_eq!(r.status(), StatusCode::OK);
    let id: Value = r.json().await.unwrap();
    assert_eq!(id["fingerprint"], c.init.fingerprint);
    // Basic credentials are no way in.
    let r = client()
        .get(format!("{}/api/ui/v1/identity", c.base("https")))
        .basic_auth("admin", Some(&c.init.password))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // Open paths: no session asked.
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::OK);
    let ca = get(&c, "/lanca/ca.crt", None).await;
    assert_eq!(ca.status(), StatusCode::OK);
    assert_eq!(
        ca.bytes().await.unwrap().as_ref(),
        c.state.lanca.load().cert_der.as_slice()
    );
    assert_eq!(get(&c, "/lanca/ca.pem", None).await.status(), StatusCode::OK);
    // A bundle no config has: core builds its own lists in the background from start, so
    // block-common may already be served (200) or not yet (404). Either way, no session is asked.
    assert_eq!(
        get(&c, "/lists/no-such-bundle.txt", None).await.status(),
        StatusCode::NOT_FOUND
    );
    let lists = get(&c, "/lists/block-common.txt", None).await;
    assert!(
        matches!(lists.status(), StatusCode::OK | StatusCode::NOT_FOUND),
        "{}",
        lists.status()
    );
    assert!(lists.headers().get("www-authenticate").is_none());
    assert_eq!(
        get(&c, "/browser-extension/picket-brave.zip", None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    // /metrics is off (404) while metrics.allow_networks names no network.
    let m = get(&c, "/metrics", None).await;
    assert_eq!(m.status(), StatusCode::NOT_FOUND);
    assert_eq!(m.headers().get("content-security-policy").unwrap(), CSP);
    // The OpenAPI document is 3.1.
    let doc: Value = get(&c, "/api/ui/v1/openapi.json", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(doc["openapi"], "3.1.0");
    // The managed certificate comes from the LAN CA.
    let (names, _) = picket_core::web::web_cert_sans(&c.state);
    assert!(!names.is_empty() || !picket_core::net::local_lan_ips(&c.state.core_ips()).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn open_paths_serve_only_their_own_resources() {
    // core.md §12: /lists/*, the LAN CA root and the extension downloads need no session, so
    // nothing else may answer under them: never the UI document.
    let c = start_core(plain()).await;
    for path in [
        "/lists",
        "/lanca/anything",
        "/lanca/settings",
        "/lanca/",
        "/browser-extension/x/y",
    ] {
        let r = get(&c, path, None).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
        let body = r.text().await.unwrap();
        assert!(!body.contains("<html"), "{path}: {body}");
    }
    assert_eq!(get(&c, "/lanca/ca.crt", None).await.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_plain_http_port_never_asks_for_the_password() {
    // core.md §11: web.http_port serves only /lists/* and the LAN CA root; every other path is
    // 404 before any session check, with or without a session cookie, and signing in there is
    // 404 too, so neither a password nor a session crosses that port.
    // Managed TLS on web.port. The plain-HTTP port binds 0 like every test port (the setting
    // only switches it on), and the bound address is read back.
    let c = start_core(Some(json!({"web": {"http_port": 1}}))).await;
    let http = c.info.web[1].port();
    let pw = c.cookie();
    for (path, cookie) in [
        ("/api/ui/v1/identity", None),
        ("/api/ui/v1/identity", Some(pw.as_str())),
        ("/", None),
        ("/", Some(pw.as_str())),
        ("/healthz", None),
        ("/api/ui/v1/events", Some(pw.as_str())),
    ] {
        let mut r = client().get(format!("http://127.0.0.1:{http}{path}"));
        if let Some(cookie) = cookie {
            r = r.header("cookie", cookie);
        }
        let r = r.send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path} {cookie:?}");
        assert!(r.headers().get("www-authenticate").is_none(), "{path}");
        assert!(r.headers().get("set-cookie").is_none(), "{path}");
    }
    let r = sign_in(&format!("http://127.0.0.1:{http}"), &c.init.password).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(set_session(&r).is_none());
    let ca = client()
        .get(format!("http://127.0.0.1:{http}/lanca/ca.crt"))
        .send()
        .await
        .unwrap();
    assert_eq!(ca.status(), StatusCode::OK);
}

/// Whether a TLS handshake with only `version` offered succeeds on `port`.
async fn handshake(port: u16, version: &'static rustls::SupportedProtocolVersion) -> bool {
    #[derive(Debug)]
    struct AnyServer(std::sync::Arc<rustls::crypto::CryptoProvider>);
    impl rustls::client::danger::ServerCertVerifier for AnyServer {
        fn verify_server_cert(
            &self,
            _: &rustls_pki_types::CertificateDer<'_>,
            _: &[rustls_pki_types::CertificateDer<'_>],
            _: &rustls_pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &rustls_pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &rustls_pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[version])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AnyServer(provider)))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
        .connect(
            rustls_pki_types::ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into()),
            tcp,
        )
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_web_port_speaks_only_tls_1_3() {
    // api.md: every interface uses TLS 1.3.
    let c = start_core(None).await; // managed TLS
    let port = c.web().port();
    assert!(handshake(port, &rustls::version::TLS13).await);
    assert!(!handshake(port, &rustls::version::TLS12).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn metrics_open_for_its_ranges() {
    let c = start_core(Some(
        json!({"web": {"tls": "off"}, "metrics": {"allow_networks": [{"network": "this-machine"}]}}),
    ))
    .await;
    let r = get(&c, "/metrics", None).await;
    assert_eq!(r.status(), StatusCode::OK);
    let scrape = common::prom::parse(&r.text().await.unwrap());
    assert_eq!(scrape.value("picket_up", &[]), Some(1.0));
}

#[tokio::test(flavor = "multi_thread")]
async fn first_password_file_and_change() {
    // core.md §12: the first password works until it is changed; the change deletes its file, and
    // the old password stops signing in. #142: every session ends with the change, and the
    // browser that made it gets a new one.
    let c = start_core(plain()).await;
    let base = c.base("http");
    let file = c.dir.path().join(picket_core::instance::INITIAL_PASSWORD);
    let first = std::fs::read_to_string(&file).unwrap().trim().to_string();
    assert_eq!(first, c.init.password);
    let r = sign_in(&base, &first).await;
    assert_eq!(r.status(), StatusCode::OK);
    let mine = cookie_for(&set_session(&r).unwrap());
    let change = |current: &str, new: &str| {
        client()
            .post(format!("{base}/api/ui/v1/account/password"))
            .header("cookie", &mine)
            .header("X-Picket-UI", "1")
            .json(&json!({"current": current, "new": new}))
            .send()
    };
    // Wrong current password: 403 (a 401 would read as signed out).
    let r = change("wrong wrong wrong", "a new long password").await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(file.exists());
    // Too short.
    let r = change(&first, "short").await.unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body: Value = r.json().await.unwrap();
    assert!(body["error"]["message"].as_str().is_some());
    assert_eq!(get(&c, "/api/ui/v1/identity", Some(&c.cookie())).await.status(), StatusCode::OK);
    // Changed: the file goes, every session ends, this browser gets a new one.
    let r = change(&first, "a new long password").await.unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let renewed = cookie_for(&set_session(&r).expect("a new session"));
    assert!(!file.exists());
    for old in [&mine, &c.cookie()] {
        let r = get(&c, "/api/ui/v1/identity", Some(old)).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(code(r).await, "session_expired");
    }
    assert_eq!(get(&c, "/api/ui/v1/identity", Some(&renewed)).await.status(), StatusCode::OK);
    // The old password no longer signs in; the new one does.
    let r = sign_in(&base, &first).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(code(r).await, "invalid_credentials");
    assert_eq!(sign_in(&base, "a new long password").await.status(), StatusCode::OK);
    // The journal records the change without the password.
    let changes: Value = get(&c, "/api/ui/v1/config-changes", Some(&renewed))
        .await
        .json()
        .await
        .unwrap();
    let text = changes.to_string();
    assert!(text.contains("account"));
    assert!(!text.contains("a new long password"));
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_login_limit_and_alert() {
    // core.md §12: 5 failed sign-ins in a minute from one address block it for a minute (the
    // right password included); 10 in 10 minutes raise ui_auth_failures.
    let c = start_core(plain()).await;
    let base = c.base("http");
    for _ in 0..4 {
        let r = sign_in(&base, "nope").await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(code(r).await, "invalid_credentials");
    }
    // The fifth failure blocks: 429, even with the right password, for a minute.
    assert_eq!(sign_in(&base, "nope").await.status(), StatusCode::TOO_MANY_REQUESTS);
    let r = sign_in(&base, &c.init.password).await;
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers().get("retry-after").is_some());
    assert!(set_session(&r).is_none());
    // A current password checked by a password change counts the same way.
    let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/account/password")
        .json(&json!({"current": c.init.password, "new": "a new long password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    // A session already held keeps working: the block is on password checks.
    assert_eq!(get(&c, "/api/ui/v1/identity", Some(&c.cookie())).await.status(), StatusCode::OK);
    // Open paths stay open.
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::OK);

    // 10 failures within 10 min (spread out, so no block) raise ui_auth_failures.
    let c = start_core(plain()).await;
    let now = tokio::time::Instant::now();
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    for i in 0..9u64 {
        let o = c
            .state
            .auth
            .record_failure_at(ip, now - Duration::from_secs(540 - i * 55));
        assert!(!o.blocked);
    }
    assert_eq!(sign_in(&c.base("http"), "nope").await.status(), StatusCode::UNAUTHORIZED);
    let mut found = None;
    for _ in 0..50 {
        found = c
            .state
            .alerts
            .get_by_key("ui_auth_failures:127.0.0.1")
            .await
            .unwrap();
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let a = found.expect("ui_auth_failures raised");
    assert_eq!(a.kind, "ui_auth_failures");
    assert_eq!(serde_json::to_value(a.alert_type).unwrap(), "security");
    assert_eq!(serde_json::to_value(a.severity).unwrap(), "warning");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_of_guesses_cannot_outrun_the_failed_login_limit() {
    // core.md §12: after 5 failures in 1 min from one IP, core answers 429. Guesses queued
    // behind the argon2 slots before the block started are stopped by it, not verified: a
    // burst of 21 guesses one failure short of the block gets at most the slots' worth checked,
    // so the 10 failures that raise ui_auth_failures are never reached.
    let c = start_core(plain()).await;
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let now = tokio::time::Instant::now();
    for _ in 0..4 {
        assert!(!c.state.auth.record_failure_at(ip, now).blocked);
    }
    let mut tasks = Vec::new();
    for i in 0..21 {
        let base = c.base("http");
        let guess = format!("wrong guess {i}");
        tasks.push(tokio::spawn(async move { sign_in(&base, &guess).await.status() }));
    }
    for t in tasks {
        let s = t.await.unwrap();
        assert!(
            s == StatusCode::UNAUTHORIZED || s == StatusCode::TOO_MANY_REQUESTS,
            "{s}"
        );
    }
    // The IP is blocked now, the right password included.
    assert_eq!(
        sign_in(&c.base("http"), &c.init.password).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        c.state
            .alerts
            .get_by_key("ui_auth_failures:127.0.0.1")
            .await
            .unwrap()
            .is_none(),
        "the queued guesses were verified after the block"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn every_operation_documented_with_the_ui_header_is_refused_without_it() {
    // #145: the served document marks each operation that needs `X-Picket-UI: 1` with its `ui`
    // security scheme. Each such operation, sent without the header (with a session cookie and
    // a JSON body), is refused with 403 before core looks at anything else; those without it
    // are reads.
    let c = start_core(plain()).await;
    let pw = c.cookie();
    let doc: Value = get(&c, "/api/ui/v1/openapi.json", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    let mut refused = 0;
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, op) in item.as_object().unwrap() {
            let security = op.get("security").unwrap_or(&doc["security"]);
            let needs_header = security
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a.get("ui").is_some());
            assert_eq!(needs_header, method != "get", "{method} {path}");
            if !needs_header {
                continue;
            }
            let url = path
                .split('/')
                .map(|seg| if seg.starts_with('{') { "x" } else { seg })
                .collect::<Vec<_>>()
                .join("/");
            let m = reqwest::Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
            let r = client()
                .request(m, format!("{}{url}", c.base("http")))
                .header("cookie", &pw)
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "{method} {path}");
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["error"]["code"], "forbidden", "{method} {path}");
            assert!(
                body["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("X-Picket-UI"),
                "{method} {path}: {body}"
            );
            refused += 1;
        }
    }
    assert!(refused > 0);
    // Signing in needs the header and no session.
    assert_eq!(doc["paths"]["/api/ui/v1/session"]["post"]["security"], json!([{"ui": []}]));
}

#[tokio::test(flavor = "multi_thread")]
async fn mandatory_protections() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    let url = format!("{}/api/ui/v1/upstream-groups", c.base("http"));
    let body = json!({"id": "g1", "name": "G", "preset": {"id": "quad9"}});
    // Mutations without X-Picket-UI: 403.
    let r = client()
        .post(&url)
        .header("cookie", &pw)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(r.headers().get("content-security-policy").unwrap(), CSP);
    // With the header but a body that isn't JSON: the endpoint refuses it, 415.
    let r = client()
        .post(&url)
        .header("cookie", &pw)
        .header("X-Picket-UI", "1")
        .header("content-type", "text/plain")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(code(r).await, "unsupported_media_type");
    // JSON in a charset core doesn't read: 415 too.
    let r = client()
        .post(&url)
        .header("cookie", &pw)
        .header("X-Picket-UI", "1")
        .header("content-type", "application/json; charset=utf-16")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // A form post (what a cross-site page can send without a preflight): 403.
    let r = client()
        .post(&url)
        .header("cookie", &pw)
        .header("content-type", "application/x-www-form-urlencoded")
        .body("id=g1")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // With both, from another page (an Origin that isn't this one, `null` included): 403. Signing
    // in counts as a mutation.
    for origin in ["https://evil.example", "null", &format!("http://localhost:{}", c.web().port())] {
        let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/upstream-groups")
            .header("Origin", origin)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{origin}");
        let r = client()
            .post(format!("{}/api/ui/v1/session", c.base("http")))
            .header("X-Picket-UI", "1")
            .header("Origin", origin)
            .json(&json!({"user": "admin", "password": c.init.password}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{origin}");
        assert!(set_session(&r).is_none());
    }
    // Both, from this page or from a client that sends no Origin: created.
    let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/upstream-groups")
        .header("Origin", format!("http://127.0.0.1:{}", c.web().port()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let r = ui(&c, reqwest::Method::DELETE, "/api/ui/v1/upstream-groups/g1")
        .header("content-type", "application/json")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    // Preflights are refused and no CORS header is ever sent.
    let r = client()
        .request(reqwest::Method::OPTIONS, &url)
        .header("Origin", "https://evil.example")
        .header("Access-Control-Request-Method", "POST")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(r.headers().get("access-control-allow-origin").is_none());
    // The Host allowlist (DNS rebinding).
    let r = client()
        .get(format!("{}/api/ui/v1/identity", c.base("http")))
        .header("cookie", &pw)
        .header("Host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = client()
        .get(format!("{}/healthz", c.base("http")))
        .header("Host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::FORBIDDEN,
        "healthz is behind the Host check too"
    );
    // web.names are allowed hosts.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"names": ["core.home.arpa"]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = client()
        .get(format!("{}/healthz", c.base("http")))
        .header("Host", format!("core.home.arpa:{}", c.web().port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // lists.allow_networks governs the LAN CA root; web.allow_networks the rest.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"lists": {"allow_networks": [{"network": "private"}]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        get(&c, "/lanca/ca.crt", None).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::OK);
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"allow_networks": [{"network": "private"}]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        get(&c, "/api/ui/v1/identity", Some(&pw)).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_websocket_upgrades_give_their_slot_back() {
    // core.md §12, README §2 Bounded: the UI WebSocket count is capped; an upgrade that fails
    // (the client is gone when the 101 is written) must free its slot, or after 64 failures the
    // UI gets 503 for every event stream until a restart. The web router is driven over an
    // in-memory pipe whose client end is gone, so the 101's write fails every time.
    use tokio::io::AsyncWriteExt;
    use tower::ServiceExt;
    let c = start_core(plain()).await;
    let port = c.web().port();
    let cookie = c.cookie();
    let req = format!(
        "GET /api/ui/v1/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\n\
         Cookie: {cookie}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    let peer: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
    for _ in 0..70 {
        // A 16-byte pipe: the server's 101 can't be written in one go, and the client goes
        // away once it has seen the status line.
        let (mut client_end, server_end) = tokio::io::duplex(16);
        let req = req.clone();
        let client = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            client_end.write_all(req.as_bytes()).await.unwrap();
            let mut status = [0u8; 12];
            client_end.read_exact(&mut status).await.unwrap();
            status
        });
        let router = picket_core::web::router(c.state.clone());
        let svc = hyper::service::service_fn(move |mut r: hyper::Request<hyper::body::Incoming>| {
            r.extensions_mut()
                .insert(picket_core::web::protect::PeerAddr(peer));
            r.extensions_mut().insert(picket_core::web::ConnTls(false));
            let router = router.clone();
            async move { router.oneshot(r.map(axum::body::Body::new)).await }
        });
        let conn = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(server_end), svc)
            .with_upgrades();
        let (r, status) = tokio::join!(conn, client);
        assert_eq!(
            String::from_utf8_lossy(&status.unwrap()),
            "HTTP/1.1 101",
            "a slot was free"
        );
        assert!(r.is_err(), "the upgrade failed");
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut r = format!("ws://127.0.0.1:{port}/api/ui/v1/events")
        .into_client_request()
        .unwrap();
    r.headers_mut()
        .insert("Origin", format!("http://127.0.0.1:{port}").parse().unwrap());
    r.headers_mut().insert("Cookie", cookie.parse().unwrap());
    match tokio_tungstenite::connect_async(r).await {
        Ok(_) => {}
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            panic!("event stream refused with {}: slots leaked", resp.status())
        }
        Err(e) => panic!("{e}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_origin_and_events() {
    use tokio_tungstenite::tungstenite::http::HeaderValue;
    let c = start_core(plain()).await;
    let port = c.web().port();
    let cookie = c.cookie();
    let connect = |origin: Option<String>, with_session: bool| {
        let cookie = cookie.clone();
        async move {
            let mut req = format!("ws://127.0.0.1:{port}/api/ui/v1/events")
                .into_client_request()
                .unwrap();
            if let Some(o) = origin {
                req.headers_mut()
                    .insert("Origin", HeaderValue::from_str(&o).unwrap());
            }
            if with_session {
                req.headers_mut()
                    .insert("Cookie", HeaderValue::from_str(&cookie).unwrap());
            }
            tokio_tungstenite::connect_async(req).await
        }
    };
    let status = |r: Result<_, tokio_tungstenite::tungstenite::Error>| match r {
        Ok(_) => 101,
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => resp.status().as_u16(),
        Err(e) => panic!("{e}"),
    };
    let own = format!("http://127.0.0.1:{port}");
    assert_eq!(status(connect(Some(own.clone()), false).await.map(|_| ())), 401);
    assert_eq!(status(connect(None, true).await.map(|_| ())), 403);
    assert_eq!(
        status(
            connect(Some("https://evil.example".into()), true)
                .await
                .map(|_| ())
        ),
        403
    );
    assert_eq!(
        status(
            connect(Some(format!("http://localhost:{port}")), true)
                .await
                .map(|_| ())
        ),
        403,
        "another host"
    );
    assert_eq!(
        status(
            connect(Some(format!("https://127.0.0.1:{port}")), true)
                .await
                .map(|_| ())
        ),
        101,
        "https:// with tls off: a proxy may end TLS in front of core"
    );
    let (mut ws, resp) = connect(Some(own), true).await.unwrap();
    assert_eq!(resp.status().as_u16(), 101);
    // An alert reaches the socket as {type: "alert", data}: coalesced, listing it (api.md §7).
    c.state
        .alerts
        .raise(picket_core::alerts::RaiseSpec::new(
            "feed_held",
            picket_core::alerts::Severity::Warning,
            "feed_held:x",
            "held",
            json!({}),
        ))
        .await
        .unwrap();
    // Other events (e.g. `job` reports from background work started with core) may come first.
    let v: Value = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match ws.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Text(t))) => {
                    let v: Value = serde_json::from_str(&t).unwrap();
                    if v["type"] == "alert" {
                        return v;
                    }
                }
                Some(Ok(_)) => continue,
                other => panic!("{other:?}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(v["type"], "alert");
    assert_eq!(v["data"]["alerts"][0]["kind"], "feed_held", "{v}");
    assert_eq!(v["data"]["alerts"][0]["state"], "open", "{v}");
    assert_eq!(v["data"]["alerts"][0]["deleted"], false, "{v}");
    drop(ws);

    // A web.tls change takes effect at restart: until then the Origin must match the scheme
    // the connection actually uses, not the saved setting.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"tls": "managed"}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(
        status(
            connect(Some(format!("http://127.0.0.1:{port}")), true)
                .await
                .map(|_| ())
        ),
        101,
        "the server still speaks plain HTTP"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn healthz_with_edges() {
    let c = start_core(plain()).await;
    assert_eq!(
        get(&c, "/healthz?edges=1", None).await.status(),
        StatusCode::OK,
        "no edges: healthy"
    );
    let fp = picket_api::ids::fingerprint_spki(b"edge");
    let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/edges")
        .json(&json!({"name": "ucg", "key": fp}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    // Never seen: offline.
    let r = get(&c, "/healthz?edges=1", None).await;
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.text().await.unwrap(), "unavailable\n", "no details");
    assert_eq!(get(&c, "/healthz", None).await.status(), StatusCode::OK);
    let out: Value = get(&c, "/api/ui/v1/edges", Some(&c.cookie()))
        .await
        .json()
        .await
        .unwrap();
    let id = out["items"][0]["id"].as_str().unwrap().to_string();
    // Online with no condition: healthy; with a condition: not.
    let now = picket_core::util::now_ts();
    let (db, id2, now2) = (c.state.db.clone(), id.clone(), now.clone());
    db.write(move |conn| {
        conn.execute(
            "INSERT INTO edge_status(edge_id, last_seen, conditions_json) VALUES (?1, ?2, '[]')",
            [&id2, &now2],
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .unwrap();
    assert_eq!(get(&c, "/healthz?edges=1", None).await.status(), StatusCode::OK);
    let db = c.state.db.clone();
    db.write(move |conn| {
        conn.execute(
            "UPDATE edge_status SET conditions_json = '[{\"kind\":\"memory_low\",\"since\":\"2026-01-01T00:00:00Z\"}]' WHERE edge_id = ?1",
            [&id],
        )?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .unwrap();
    assert_eq!(
        get(&c, "/healthz?edges=1", None).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn crud_validation_pending_and_secrets() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    // A profile: create, read, list with paging, update, refuse an id change, delete.
    let r = ui(&c, reqwest::Method::POST, "/api/ui/v1/profiles")
        .json(&json!({"id": "kids", "name": "Kids", "block": ["block-common"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let p: Value = get(&c, "/api/ui/v1/profiles/kids", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(p["block"][0], "block-common");
    assert_eq!(p["traffic_alerts"]["feed_categories"][0], "security");
    let page: Value = get(&c, "/api/ui/v1/profiles?limit=1", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    let cursor = page["next_cursor"].as_str().unwrap().to_string();
    let page2: Value = get(
        &c,
        &format!("/api/ui/v1/profiles?limit=10&cursor={cursor}"),
        Some(&pw),
    )
    .await
    .json()
    .await
    .unwrap();
    assert!(!page2["items"].as_array().unwrap().is_empty());
    assert_ne!(page["items"][0]["id"], page2["items"][0]["id"]);
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/profiles/kids")
        .json(&json!({"id": "children", "name": "Kids"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY, "ids never change");
    // A refused save names its problems.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/profiles/kids")
        .json(&json!({"name": "Kids", "block": ["allow-common"]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "validation");
    assert_eq!(e["error"]["issues"][0]["code"], "wrong_action");
    // System objects can't be deleted.
    let r = ui(&c, reqwest::Method::DELETE, "/api/ui/v1/bundles/block-common")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = ui(&c, reqwest::Method::DELETE, "/api/ui/v1/profiles/kids")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        get(&c, "/api/ui/v1/profiles/kids", Some(&pw)).await.status(),
        StatusCode::NOT_FOUND
    );
    // A lanca.zones change is a LAN CA rotation (core.md §11); a public suffix is refused.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"lanca": {"zones": ["com"]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Pending edges: listed, approved by the path form of the key.
    let fp = picket_api::ids::fingerprint_spki(b"pending edge");
    picket_core::edges::record_pending(&c.state.db, &fp, Some("192.168.1.1".into()), Some("ucg".into()))
        .await
        .unwrap();
    let pend: Value = get(&c, "/api/ui/v1/edges/pending", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(pend["items"][0]["key"], fp);
    assert_eq!(pend["items"][0]["claimed_name"], "ucg");
    let path = picket_api::ids::fingerprint_path(&picket_api::ids::parse_fingerprint(&fp).unwrap());
    let r = ui(
        &c,
        reqwest::Method::POST,
        &format!("/api/ui/v1/edges/pending/{path}/approve"),
    )
    .json(&json!({"name": "ucg"}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED, "{}", r.text().await.unwrap());
    let pend: Value = get(&c, "/api/ui/v1/edges/pending", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert!(pend["items"].as_array().unwrap().is_empty());
    let edges: Value = get(&c, "/api/ui/v1/edges", Some(&pw)).await.json().await.unwrap();
    let edge_id = edges["items"][0]["id"].as_str().unwrap().to_string();
    // The config GET reads what the background publisher has served, without rendering.
    common::settled(&c).await;
    let preview: Value = get(&c, &format!("/api/ui/v1/edges/{edge_id}/config"), Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(preview["config"]["edge"]["name"], "ucg");
    assert_eq!(preview["id"].as_str().unwrap().len(), 64);
    // Secrets are write-only and never journaled.
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/secrets/am_rt")
        .json(&json!({"value": "s3cr3t-value"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let s = get(&c, "/api/ui/v1/secrets", Some(&pw))
        .await
        .text()
        .await
        .unwrap();
    assert!(s.contains("am_rt") && !s.contains("s3cr3t-value"));
    let j = get(&c, "/api/ui/v1/config-changes?limit=500", Some(&pw))
        .await
        .text()
        .await
        .unwrap();
    assert!(j.contains("am_rt") && !j.contains("s3cr3t-value"));
    // Unknown API paths answer in the error shape.
    let r = get(&c, "/api/ui/v1/nope", Some(&pw)).await;
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e["error"]["code"], "not_found");
}

#[tokio::test(flavor = "multi_thread")]
async fn alerts_api() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    for i in 0..3 {
        c.state
            .alerts
            .raise(picket_core::alerts::RaiseSpec::new(
                "feed_held",
                picket_core::alerts::Severity::Warning,
                format!("k{i}"),
                "held",
                json!({"i": i}),
            ))
            .await
            .unwrap();
    }
    let page: Value = get(&c, "/api/ui/v1/alerts?type=operational&limit=2", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    let cur = page["next_cursor"].as_str().unwrap();
    let page2: Value = get(
        &c,
        &format!("/api/ui/v1/alerts?type=operational&limit=2&cursor={cur}"),
        Some(&pw),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    let id = page["items"][0]["id"].as_i64().unwrap();
    let r = ui(
        &c,
        reqwest::Method::POST,
        &format!("/api/ui/v1/alerts/{id}/resolve"),
    )
    .json(&json!({}))
    .send()
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let d: Value = get(&c, &format!("/api/ui/v1/alerts/{id}"), Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(d["alert"]["state"], "resolved");
    assert_eq!(d["history"].as_array().unwrap().len(), 2);
    let open: Value = get(&c, "/api/ui/v1/alerts?state=open", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(open["items"].as_array().unwrap().len(), 2);
    let ids: Vec<i64> = open["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_i64().unwrap())
        .collect();
    let r = ui(&c, reqwest::Method::DELETE, "/api/ui/v1/alerts")
        .json(&json!({"ids": ids}))
        .send()
        .await
        .unwrap();
    let del: Value = r.json().await.unwrap();
    assert_eq!(del["deleted"], 2);
    let r = ui(&c, reqwest::Method::DELETE, &format!("/api/ui/v1/alerts/{id}"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let all: Value = get(&c, "/api/ui/v1/alerts", Some(&pw))
        .await
        .json()
        .await
        .unwrap();
    assert!(all["items"].as_array().unwrap().is_empty());
}

/// The SAN DNS names of the certificate the web port serves now.
fn served_names(c: &Core) -> Vec<String> {
    let swap = c.state.web_cert.get().expect("managed web certificate");
    let key = swap.0.load_full();
    let (_, cert) = x509_parser::parse_x509_certificate(key.cert[0].as_ref()).unwrap();
    let mut names = vec![];
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for g in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(n) = g {
                names.push(n.to_string());
            }
        }
    }
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn managed_web_certificate_follows_web_names_while_running() {
    // core.md §11: the managed certificate covers web.names and core's LAN IPs; a change to
    // them is served without a restart, and so is a renewal before it runs out.
    let c = start_core(None).await;
    assert!(!served_names(&c).contains(&"ui.home.arpa".to_string()));
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"names": ["ui.home.arpa"]}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    tokio::time::timeout(Duration::from_secs(10), async {
        while served_names(&c) != vec!["ui.home.arpa"] {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("certificate refresh");
    // Nothing changed since: no new certificate.
    assert!(!picket_core::web::refresh_web_cert(&c.state).unwrap());
}

#[test]
fn the_openapi_command_prints_the_document_without_an_instance() {
    // #145: `picket-core openapi` (ui/scripts/update-openapi.sh) needs no data directory,
    // network or password, and prints what `/api/ui/v1/openapi.json` serves, as the UI's copy
    // holds it.
    let dir = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(bin())
        .arg("openapi")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text, picket_core::web::openapi::document_pretty());
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc, picket_core::web::openapi::document());
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none(), "it wrote nothing");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_documented_operation_is_routed() {
    // The OpenAPI document generates the UI's client (api.md §7): each operation it describes
    // must reach a handler (no 405, no API fallback 404) and never fail with a 500.
    let c = start_core(plain()).await;
    let doc = picket_core::web::openapi::document();
    let paths = doc["paths"].as_object().unwrap();
    assert!(paths.len() > 20);
    let mut checked = 0;
    for (path, item) in paths {
        if path.ends_with("/events") {
            continue; // the WebSocket upgrade (tested with its Origin rules)
        }
        for (method, _) in item.as_object().unwrap() {
            let Ok(m) = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes()) else {
                continue;
            };
            if ![
                reqwest::Method::GET,
                reqwest::Method::PUT,
                reqwest::Method::POST,
                reqwest::Method::DELETE,
                reqwest::Method::PATCH,
            ]
            .contains(&m)
            {
                continue;
            }
            if m == reqwest::Method::DELETE && path.ends_with("/session") {
                continue; // signing out would end the session the rest of the loop uses
            }
            let concrete: String = path
                .split('/')
                .map(|seg| match seg {
                    "{fp}" => "AAAA",
                    s if s.starts_with('{') => "zz-none",
                    s => s,
                })
                .collect::<Vec<_>>()
                .join("/");
            let mut req = ui(&c, m.clone(), &concrete);
            if m != reqwest::Method::GET {
                req = req.header("Content-Type", "application/json").body("{}");
            }
            let r = req.send().await.unwrap();
            let status = r.status();
            let text = r.text().await.unwrap();
            assert_ne!(
                status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path} isn't routed"
            );
            assert_ne!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {text}");
            assert!(
                !(status == StatusCode::NOT_FOUND && text.contains("no such UI API endpoint")),
                "{method} {path} isn't routed"
            );
            assert_ne!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{method} {path}: {text}"
            );
            checked += 1;
        }
    }
    assert!(checked > 30, "{checked}");
}

/// The next `job` event's data, within 10 s.
async fn next_job(
    rx: &mut tokio::sync::broadcast::Receiver<picket_core::state::UiEvent>,
) -> Result<Value, tokio::time::error::Elapsed> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let e = rx.recv().await.unwrap();
            if e.kind == "job" {
                return e.data;
            }
        }
    })
    .await
}

/// F6 (api.md §7 UI WebSocket `job`): each heavy job's start and end reach the event bus with the
/// fields `GET jobs` returns; a burst is paced (at most one event per gap), each job's end stands
/// for its start not sent yet (`coalesced`), reports past the bound are counted in `dropped`, and
/// the newest report comes last, showing the lane idle.
#[tokio::test(flavor = "multi_thread")]
async fn job_events_report_heavy_jobs_paced_and_coalesced() {
    use picket_core::scheduler::Priority;
    let c = start_core(plain()).await;
    let mut rx = c.state.events.subscribe();
    // Let the start-up jobs pass, and their last events.
    let idle = || {
        let h = c.state.scheduler.heavy.stats();
        h.queued == 0 && h.running.is_none()
    };
    for _ in 0..3 {
        common::feeds::wait_until("the heavy lane idle", || async { idle() }).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    while rx.try_recv().is_ok() {}
    let gate = std::sync::Arc::new(tokio::sync::Notify::new());
    let g = gate.clone();
    c.state
        .scheduler
        .heavy
        .submit_fn("test", "one", Priority::P0, move || async move {
            g.notified().await;
            Ok(())
        });
    let start = loop {
        let e = next_job(&mut rx).await.expect("a start event");
        if e["job"] == "test:one" {
            break e;
        }
    };
    assert_eq!(
        (
            start["phase"].as_str(),
            start["job"].as_str(),
            start["outcome"].clone()
        ),
        (Some("start"), Some("test:one"), Value::Null),
        "{start}"
    );
    assert_eq!(start["heavy_running"], "test:one", "{start}");
    for k in [
        "light_depth",
        "light_dropped",
        "heavy_depth",
        "heavy_dropped",
        "heavy_completed",
        "heavy_failed",
    ] {
        assert!(start[k].is_u64(), "{k}: {start}");
    }
    gate.notify_one();
    let end = next_job(&mut rx).await.expect("an end event");
    assert_eq!(
        (
            end["phase"].as_str(),
            end["job"].as_str(),
            end["outcome"].as_str()
        ),
        (Some("end"), Some("test:one"), Some("ok")),
        "{end}"
    );
    assert!(end["ms"].is_u64(), "{end}");
    assert!(start["run"].is_u64(), "{start}");
    assert_eq!(end["run"], start["run"], "a run's start and end carry its id");
    // A burst of 300 jobs: paced and coalesced, the last event showing the lane idle.
    common::feeds::wait_until("the heavy lane idle", || async { idle() }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    while rx.try_recv().is_ok() {}
    let t0 = std::time::Instant::now();
    for i in 0..300 {
        c.state
            .scheduler
            .heavy
            .submit_fn("burst", &i.to_string(), Priority::P3, || async { Ok(()) });
    }
    let mut events = Vec::new();
    loop {
        match next_job(&mut rx).await {
            Ok(e) => {
                let last = e["phase"] == "end" && e["job"] == "burst:299";
                events.push(e);
                if last {
                    break;
                }
            }
            Err(_) => panic!("no end of the last job; got {} events", events.len()),
        }
    }
    let elapsed = t0.elapsed();
    let allowed = (elapsed.as_millis() / 100) as usize + 2;
    assert!(events.len() <= allowed, "{} events in {elapsed:?}", events.len());
    let sum = |k: &str| -> u64 { events.iter().map(|e| e[k].as_u64().unwrap()).sum() };
    assert!(sum("coalesced") > 0, "each end stands for its start");
    let max = picket_core::web::events::MAX_PENDING_JOB_REPORTS;
    assert!(
        sum("dropped") > 0,
        "300 jobs' ends overflow the {max} waiting: counted"
    );
    // Each of the 600 reports was sent, stood for by its job's end, or counted as dropped
    // (more if another job ran meanwhile).
    let total = events.len() as u64 + sum("coalesced") + sum("dropped");
    assert!(total >= 600, "{total} reports accounted for");
    let last = events.last().unwrap();
    assert!(
        last["heavy_depth"] == 0 && last["heavy_running"].is_null(),
        "the newest report comes last, the lane idle: {last}"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    while let Ok(e) = rx.try_recv() {
        // Other core jobs can start at any time. The burst's final event must stay final.
        assert!(e.kind != "job" || e.data["kind"] != "burst", "a stale burst report: {}", e.data);
    }
}

/// F7 (core.md §12: the UI routes on the client): an unknown non-API GET path is a client-side
/// route, served the UI document even when its last segment holds a dot (a device's address),
/// while a missing asset (under `assets/`, or a top-level file such as a script, icon or
/// manifest) is a 404 and never HTML; only GET and HEAD are served the document.
#[tokio::test(flavor = "multi_thread")]
async fn dotted_client_routes_get_the_ui_and_missing_assets_404() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    for path in [
        "/clients/device/192.168.1.20",
        "/logs/qname/example.com",
        "/feeds/hagezi-tif",
        "/settings",
    ] {
        let r = get(&c, path, Some(&pw)).await;
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert!(
            r.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("text/html"),
            "{path}"
        );
    }
    for path in [
        "/assets/missing-abc123.js",
        "/assets/sub/missing.css",
        "/assets/missing",
        "/missing.js",
        "/favicon.ico",
        "/robots.txt",
        "/site.webmanifest",
    ] {
        let r = get(&c, path, Some(&pw)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
        let body = r.text().await.unwrap();
        assert!(!body.contains("<html"), "{path}: {body}");
    }
    let r = ui(&c, reqwest::Method::POST, "/clients/device/192.168.1.20")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND, "a POST to a client route");
}

/// X2 (api.md §7 `job` events; README §2 Bounded): the reports of a burst are coalesced per job
/// (a job's end stands for its start not sent yet), never across jobs: each job's end reaches the
/// bus, a failure included, while the events stay paced.
#[tokio::test(flavor = "multi_thread")]
async fn job_events_never_lose_another_jobs_end() {
    use picket_core::scheduler::Priority;
    let c = start_core(plain()).await;
    let mut rx = c.state.events.subscribe();
    let idle = || {
        let h = c.state.scheduler.heavy.stats();
        h.queued == 0 && h.running.is_none()
    };
    for _ in 0..3 {
        common::feeds::wait_until("the heavy lane idle", || async { idle() }).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    while rx.try_recv().is_ok() {}
    let g1 = std::sync::Arc::new(tokio::sync::Notify::new());
    let g2 = std::sync::Arc::new(tokio::sync::Notify::new());
    let (a, b) = (g1.clone(), g2.clone());
    c.state
        .scheduler
        .heavy
        .submit_fn("gate", "g", Priority::P0, move || async move {
            a.notified().await;
            Ok(())
        });
    loop {
        let e = next_job(&mut rx).await.expect("the gate's start");
        if e["job"] == "gate:g" {
            break;
        }
    }
    // Within one gap: the gate ends, a quick job starts and fails, a long one starts.
    c.state
        .scheduler
        .heavy
        .submit_fn("quick", "x", Priority::P1, || async { anyhow::bail!("x failed") });
    c.state
        .scheduler
        .heavy
        .submit_fn("long", "y", Priority::P2, move || async move {
            b.notified().await;
            Ok(())
        });
    let t0 = std::time::Instant::now();
    g1.notify_one();
    let mut seen = Vec::new();
    while seen.len() < 3 {
        let e = next_job(&mut rx).await.expect("the burst's events");
        seen.push((
            e["phase"].as_str().unwrap().to_string(),
            e["job"].as_str().unwrap().to_string(),
            e["outcome"].as_str().map(str::to_string),
            e["coalesced"].as_u64().unwrap(),
            e["dropped"].as_u64(),
        ));
    }
    let elapsed = t0.elapsed();
    g2.notify_one();
    let names: Vec<_> = seen
        .iter()
        .map(|(p, j, o, _, _)| (p.as_str(), j.as_str(), o.as_deref()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("end", "gate:g", Some("ok")),
            ("end", "quick:x", Some("failed")),
            ("start", "long:y", None),
        ],
        "{seen:?}"
    );
    assert_eq!(seen[1].3, 1, "the quick job's end stands for its start: {seen:?}");
    assert!(seen.iter().all(|s| s.4 == Some(0)), "nothing dropped: {seen:?}");
    assert!(
        elapsed >= picket_core::web::events::JOB_EVENT_GAP * 2,
        "paced: {elapsed:?}"
    );
}

/// X5 (README §2 JSON everywhere; api.md §7 error shape): a query or path value the UI API can't
/// read is answered with the API's JSON error object, on the import endpoints and every other.
#[tokio::test(flavor = "multi_thread")]
async fn unreadable_query_and_path_values_get_the_json_error_shape() {
    let c = start_core(plain()).await;
    let pw = c.cookie();
    let check = |what: String, r: reqwest::Response| async move {
        let st = r.status();
        let ct = r
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let text = r.text().await.unwrap();
        assert_eq!(st, StatusCode::BAD_REQUEST, "{what}: {text}");
        assert!(ct.starts_with("application/json"), "{what}: {ct} {text}");
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        assert_eq!(v["error"]["code"], "bad_request", "{what}: {text}");
        assert!(
            v["error"]["message"].as_str().is_some_and(|m| !m.is_empty()),
            "{what}: {text}"
        );
    };
    for path in [
        "/api/ui/v1/feeds/import?id=p&redirects=maybe",
        "/api/ui/v1/feeds/import?id=p&format=nope",
        "/api/ui/v1/feeds/m/import?mode=merge&browser_changes=maybe",
    ] {
        let r = ui(&c, reqwest::Method::POST, path)
            .header("content-type", "text/plain")
            .body("a.example\n")
            .send()
            .await
            .unwrap();
        check(format!("POST {path}"), r).await;
    }
    for path in [
        "/api/ui/v1/feeds?limit=lots",
        "/api/ui/v1/alerts?limit=-1",
        "/api/ui/v1/alerts/not-a-number",
        "/api/ui/v1/feeds/m/runs/not-a-number",
    ] {
        check(format!("GET {path}"), get(&c, path, Some(&pw)).await).await;
    }
}

/// `GET identity`'s `plain_http`, over `scheme`.
async fn plain_http_over(c: &Core, scheme: &str) -> Value {
    let r = client()
        .get(format!("{}/api/ui/v1/identity", c.base(scheme)))
        .header("cookie", c.cookie())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.json::<Value>().await.unwrap()["plain_http"].clone()
}

/// `PUT settings` with `patch`, over `scheme`.
async fn save_settings_over(c: &Core, scheme: &str, patch: Value) {
    let r = client()
        .put(format!("{}/api/ui/v1/settings", c.base(scheme)))
        .header("cookie", c.cookie())
        .header("X-Picket-UI", "1")
        .json(&patch)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cleartext_warning_follows_the_connection_until_a_restart() {
    // core.md §12: with `web.tls` off the UI warns that credentials cross the network in clear.
    // A saved `web.tls` change applies at the next start, so a plain-HTTP port keeps warning
    // after `managed` is saved, and a TLS port doesn't start warning when `off` is.
    let c = start_core(plain()).await;
    assert_eq!(plain_http_over(&c, "http").await, json!(true));
    save_settings_over(&c, "http", json!({"web": {"tls": "managed"}})).await;
    assert_eq!(c.state.settings().web.tls, picket_core::settings::WebTls::Managed);
    assert_eq!(plain_http_over(&c, "http").await, json!(true), "still cleartext");

    let t = start_core(None).await;
    assert_eq!(plain_http_over(&t, "https").await, json!(false));
    save_settings_over(&t, "https", json!({"web": {"tls": "off"}})).await;
    assert_eq!(plain_http_over(&t, "https").await, json!(false), "still TLS");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsupported_method_gets_the_error_shape_and_allow() {
    // api.md §7 (errors in the §2 shape) and RFC 9110 §15.5.6: a method a UI API route doesn't
    // take is a 405 with the routes' `Allow` and the JSON error body, nested entity routes too.
    let c = start_core(plain()).await;
    for (method, path, allowed) in [
        (reqwest::Method::DELETE, "/api/ui/v1/identity", vec!["GET"]),
        (reqwest::Method::PATCH, "/api/ui/v1/settings", vec!["GET", "PUT"]),
        (reqwest::Method::PATCH, "/api/ui/v1/clients", vec!["GET", "POST"]),
    ] {
        let r = ui(&c, method.clone(), path)
            .header("Content-Type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        let allow = r
            .headers()
            .get("allow")
            .map(|v| v.to_str().unwrap().to_string())
            .unwrap_or_default();
        for m in allowed {
            assert!(
                allow.split(',').any(|a| a.trim() == m),
                "{method} {path}: Allow {allow:?}"
            );
        }
        let body: Value = r.json().await.unwrap_or(Value::Null);
        assert_eq!(
            body["error"]["code"], "method_not_allowed",
            "{method} {path}: {body}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarded_addresses_allow_hosts_and_refresh_verified_tls() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let c = start_core(None).await;
    let patch =
        json!({"web": {"addresses": ["192.168.42.5", "::ffff:192.168.42.5", "fd00::5", "203.0.113.5"]}});
    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&patch)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    assert_eq!(
        c.state.settings().web.addresses,
        ["192.168.42.5", "fd00::5", "203.0.113.5"]
    );
    let invalid = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"addresses": ["192.168.42.5/24"]}}))
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        c.state.settings().web.addresses,
        ["192.168.42.5", "fd00::5", "203.0.113.5"]
    );
    let http1 = reqwest::Client::builder()
        .no_proxy()
        .http1_only()
        .tls_danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    for (host, status) in [
        ("192.168.42.5:9999", StatusCode::OK),
        ("[::ffff:192.168.42.5]:9999", StatusCode::OK),
        ("[fd00::5]:9999", StatusCode::OK),
        ("203.0.113.5:9999", StatusCode::OK),
        ("192.168.42.6:9999", StatusCode::FORBIDDEN),
        ("evil.example:9999", StatusCode::FORBIDDEN),
    ] {
        let r = http1
            .get(format!("{}/healthz", c.base("https")))
            .header("Host", host)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status, "{host}");
    }
    for (authority, allowed) in [
        ("[fd00::5]:9999", true),
        ("[::ffff:192.168.42.5]:9999", true),
        ("evil.example:9999", false),
    ] {
        let request = axum::http::Request::builder()
            .uri(format!("https://{authority}/healthz"))
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(
            picket_core::web::protect::host_allowed(&c.state, &request),
            allowed,
            "{authority}"
        );
    }
    let expected = "192.168.42.5".parse().unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let swap = c.state.web_cert.get().unwrap();
            let key = swap.0.load_full();
            let (_, cert) = x509_parser::parse_x509_certificate(key.cert[0].as_ref()).unwrap();
            let has_ip = cert.subject_alternative_name().unwrap().unwrap().value.general_names.iter().any(|g| matches!(g, x509_parser::extensions::GeneralName::IPAddress(ip) if *ip == [192, 168, 42, 5]));
            if has_ip { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }).await.expect("certificate refresh");
    let (_, ips) = picket_core::web::web_cert_sans(&c.state);
    assert!(ips.contains(&expected));
    assert!(ips.contains(&"fd00::5".parse().unwrap()));
    assert!(!ips.contains(&"203.0.113.5".parse().unwrap()));

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls_pki_types::CertificateDer::from(
            c.state.lanca.load().cert_der.clone(),
        ))
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));
    for (ip, host) in [
        ("192.168.42.5", "192.168.42.5:9999"),
        ("fd00::5", "[fd00::5]:9999"),
    ] {
        let tcp = tokio::net::TcpStream::connect(c.web()).await.unwrap();
        let name = rustls_pki_types::ServerName::IpAddress(ip.parse::<std::net::IpAddr>().unwrap().into());
        let mut tls = connector.connect(name, tcp).await.unwrap();
        tls.write_all(
            format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        #[expect(clippy::let_underscore_must_use, reason = "test mock server/client I/O where peer may disconnect")]
        let _ = tls.read_to_end(&mut response).await;
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
    }
    let tcp = tokio::net::TcpStream::connect(c.web()).await.unwrap();
    let public = rustls_pki_types::ServerName::IpAddress(std::net::Ipv4Addr::new(203, 0, 113, 5).into());
    assert!(connector.connect(public, tcp).await.is_err());

    let r = ui(&c, reqwest::Method::PUT, "/api/ui/v1/settings")
        .json(&json!({"web": {"addresses": []}}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let tcp = tokio::net::TcpStream::connect(c.web()).await.unwrap();
            let name =
                rustls_pki_types::ServerName::IpAddress(std::net::Ipv4Addr::new(192, 168, 42, 5).into());
            if connector.connect(name, tcp).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("certificate refresh after removal");
}
