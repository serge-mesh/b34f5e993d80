//! System objects (core.md §2): created at every start when missing; editable, never deletable.
//!
//! - manual feeds `manual-allow`, `manual-block`, `manual-warn`, `lookup-exclude` (pre-loaded with
//!   `||local^`, `||lan^`, `||arpa^`, `||home.arpa^`) and `canaries` (the three NXDOMAIN rewrites);
//! - the scope bundle `lookup-exclude`; bundles `allow-common`, `block-common` and the warn bundle
//!   `warn-common`;
//! - the upstream group `cloudflare` with its upstreams (edge.md §6), the DNSSEC audit's group by
//!   default (`dnssec.group`, #72).

use std::path::Path;

use anyhow::Result;
use picket_api::edge_config::Profile;
use rusqlite::Transaction;

use super::model::*;
use super::store;

pub const CLOUDFLARE_GROUP: &str = "cloudflare";
/// The starter profile `init` creates (not a system object: it may be deleted).
pub const DEFAULT_PROFILE: &str = "default";

pub const SYSTEM_FEEDS: &[&str] = &[
    "manual-allow",
    "manual-block",
    "manual-warn",
    "lookup-exclude",
    "canaries",
];

const SYSTEM_BUNDLES: &[(&str, BundlePurpose, &[&str])] = &[
    ("lookup-exclude", BundlePurpose::LookupScope, &["lookup-exclude"]),
    ("allow-common", BundlePurpose::Allow, &["manual-allow"]),
    (
        "block-common",
        BundlePurpose::Block,
        &["manual-block", "canaries"],
    ),
    ("warn-common", BundlePurpose::Reference, &["manual-warn"]),
];

/// `lookup-exclude`'s pre-loaded file.
pub const LOOKUP_EXCLUDE_FILE: &str = "||local^\n||lan^\n||arpa^\n||home.arpa^\n";
/// `canaries`' pre-loaded file: NXDOMAIN whatever `block_response` is, because Firefox and Apple
/// treat 0.0.0.0 as a positive answer.
pub const CANARIES_FILE: &str = "||use-application-dns.net^$dnsrewrite=NXDOMAIN;;\n||mask.icloud.com^$dnsrewrite=NXDOMAIN;;\n||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;\n";

/// The action a system bundle keeps.
pub fn system_bundle_action(id: &str) -> Option<BundlePurpose> {
    SYSTEM_BUNDLES.iter().find(|(b, ..)| *b == id).map(|(_, a, _)| *a)
}

/// True when `id` of `kind` is a system object (undeletable).
pub fn is_system(kind: EntityKind, id: &str) -> bool {
    match kind {
        EntityKind::Feed => SYSTEM_FEEDS.contains(&id),
        EntityKind::Bundle => system_bundle_action(id).is_some(),
        EntityKind::UpstreamGroup => id == CLOUDFLARE_GROUP,
        _ => false,
    }
}

fn manual_feed(id: &str, name: &str) -> FeedDef {
    FeedDef {
        id: id.into(),
        name: name.into(),
        rule_policy: RulePolicy::default().resolved(true),
        system: true,
        // It sets none of its parsing settings or gates: each follows the release's defaults
        // (#70, `feed_live`).
        stored: Some(serde_json::json!({})),
        ..FeedDef::default()
    }
}

fn system_feeds() -> Vec<(FeedDef, &'static str)> {
    vec![
        (manual_feed("manual-allow", "Manual allow"), ""),
        (manual_feed("manual-block", "Manual block"), ""),
        (manual_feed("manual-warn", "Manual warn"), ""),
        (
            manual_feed("lookup-exclude", "Lookup exclusions"),
            LOOKUP_EXCLUDE_FILE,
        ),
        (manual_feed("canaries", "Canaries"), CANARIES_FILE),
    ]
}

fn system_bundle(id: &str, purpose: BundlePurpose, feeds: &[&str]) -> BundleDef {
    let name = match id {
        "lookup-exclude" => "Lookup exclusions",
        "allow-common" => "Common allows",
        "block-common" => "Common blocks",
        "warn-common" => "Common warninglist",
        other => other,
    };
    BundleDef {
        id: id.into(),
        name: name.into(),
        purpose,
        feeds: feeds
            .iter()
            .map(|f| BundleFeed {
                feed: (*f).into(),
                rule_types: None,
                tier: None,
            })
            .collect(),
        system: true,
        ..BundleDef::default()
    }
}

/// The starter profile `init` creates: the common allows and blocks over Cloudflare.
pub fn default_profile() -> ProfileDef {
    ProfileDef {
        id: DEFAULT_PROFILE.into(),
        name: "Default".into(),
        edge: Profile {
            allow: vec!["allow-common".into()],
            block: vec!["block-common".into()],
            upstream_group: CLOUDFLARE_GROUP.into(),
            ..Profile::default()
        },
        ..ProfileDef::default()
    }
}

/// The `cloudflare` group: the `cloudflare` group preset (#12, `config::presets`), whose members
/// it owns (`cloudflare--dot-v4a` … `cloudflare--doh-v4a`: DoT to 1.1.1.1, 1.0.0.1,
/// 2606:4700:4700::1111 and 2606:4700:4700::1001, DoH to 1.1.1.1), all operated by `cloudflare`
/// (edge.md §6). A release that changes Cloudflare's addresses changes them.
pub fn cloudflare_group() -> UpstreamGroupDef {
    let mut managed = serde_json::Map::new();
    managed.insert("id".into(), serde_json::json!(CLOUDFLARE_GROUP));
    managed.insert("name".into(), serde_json::json!("Cloudflare"));
    managed.insert("preset".into(), serde_json::json!({"id": "cloudflare"}));
    super::net_live::resolve_group(&managed, &serde_json::json!({}))
        .map(|(g, _, _)| g)
        .unwrap_or_default()
}

/// The `cloudflare` group's members, as `net_live::owned` builds them.
pub fn cloudflare_upstreams() -> Vec<UpstreamDef> {
    super::net_live::owned(&cloudflare_group())
}

/// Creates every missing system object inside `tx`. Returns what it created as
/// `(entity, id)` pairs. Manual files of new system feeds go to the blob store under
/// `data_dir`.
pub fn ensure(tx: &Transaction<'_>, data_dir: &Path) -> Result<Vec<(EntityKind, String)>> {
    let model = store::load_model(tx)?;
    let mut created = Vec::new();
    for (feed, file) in system_feeds() {
        if !model.feeds.contains_key(&feed.id) {
            store::write_feed(tx, &feed)?;
            store::write_manual_file(tx, data_dir, &feed.id, file.as_bytes())?;
            created.push((EntityKind::Feed, feed.id.clone()));
        } else if !store::has_manual_file(tx, &feed.id)? {
            // The pre-loaded file is part of the system object: it comes back too.
            store::write_manual_file(tx, data_dir, &feed.id, file.as_bytes())?;
            super::journal::record(
                tx,
                None,
                "system",
                EntityKind::Feed,
                &feed.id,
                &serde_json::json!({"op": "update", "file": "restored", "by": "system objects at start"}),
            )?;
        }
    }
    for (id, action, feeds) in SYSTEM_BUNDLES {
        if !model.bundles.contains_key(*id) {
            store::write_bundle(tx, &system_bundle(id, *action, feeds))?;
            created.push((EntityKind::Bundle, id.to_string()));
        }
    }
    if !model.upstream_groups.contains_key(CLOUDFLARE_GROUP) {
        store::write_group(tx, &cloudflare_group())?;
        created.push((EntityKind::UpstreamGroup, CLOUDFLARE_GROUP.into()));
    }
    for (kind, id) in &created {
        super::journal::record(
            tx,
            None,
            "system",
            *kind,
            id,
            &serde_json::json!({"op": "create", "by": "system objects at start"}),
        )?;
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate::{Severity, validate};

    #[test]
    fn system_objects_validate() {
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        let created = ensure(&tx, d.path()).unwrap();
        assert!(created.len() > 5 + 4);
        // Idempotent.
        assert!(ensure(&tx, d.path()).unwrap().is_empty());
        let m = store::load_model(&tx).unwrap();
        let errors: Vec<_> = validate(&m)
            .into_iter()
            .filter(|i| i.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(m.bundles["block-common"].feeds.len(), 2);
        assert_eq!(m.upstream_groups[CLOUDFLARE_GROUP].upstreams.len(), 5);
        // Its members come from the `cloudflare` group preset, owned by the group (#12).
        let member = &m.upstreams["cloudflare--dot-v6a"];
        assert_eq!(member.ip.to_string(), "2606:4700:4700::1111");
        assert_eq!(member.owner.as_deref(), Some(CLOUDFLARE_GROUP));
        assert_eq!(
            m.upstreams["cloudflare--doh-v4a"].path.as_deref(),
            Some("/dns-query")
        );
        let lookup_exclude = store::read_manual_file(&tx, d.path(), "lookup-exclude")
            .unwrap()
            .unwrap();
        assert_eq!(lookup_exclude, LOOKUP_EXCLUDE_FILE.as_bytes());
        let canaries = store::read_manual_file(&tx, d.path(), "canaries")
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8(canaries)
                .unwrap()
                .contains("||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;")
        );
        tx.commit().unwrap();
    }

    #[test]
    fn a_missing_preloaded_file_comes_back() {
        // core.md §2: system objects come back at every start when missing; the pre-loaded
        // files of `lookup-exclude` and `canaries` are part of them.
        let d = tempfile::tempdir().unwrap();
        let opts = crate::db::DbOptions::core(d.path());
        crate::db::schema::create_fresh(&opts, &crate::db::schema::CORE).unwrap();
        let mut c = crate::db::open_connection(&opts, 1024).unwrap();
        let tx = c.transaction().unwrap();
        ensure(&tx, d.path()).unwrap();
        tx.execute(
            "DELETE FROM manual_files WHERE feed_id IN ('lookup-exclude', 'canaries')",
            [],
        )
        .unwrap();
        ensure(&tx, d.path()).unwrap();
        assert_eq!(
            store::read_manual_file(&tx, d.path(), "lookup-exclude")
                .unwrap()
                .unwrap(),
            LOOKUP_EXCLUDE_FILE.as_bytes()
        );
        assert_eq!(
            store::read_manual_file(&tx, d.path(), "canaries")
                .unwrap()
                .unwrap(),
            CANARIES_FILE.as_bytes()
        );
        // A file the admin edited is kept.
        store::write_manual_file(&tx, d.path(), "canaries", b"||x.example^\n").unwrap();
        ensure(&tx, d.path()).unwrap();
        assert_eq!(
            store::read_manual_file(&tx, d.path(), "canaries")
                .unwrap()
                .unwrap(),
            b"||x.example^\n"
        );
    }
}
