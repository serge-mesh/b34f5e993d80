//! An instance backup (decision record 0240): a `POST instance/recovery` body is untrusted. It is
//! unpacked as a recovery's validation unpacks it, within small bounds. Never panics on any
//! input; whatever it unpacks, refused or not, stays under the candidate's `data/` as regular
//! files, each named by a path a backup holds.
#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use picket_core::recovery::archive::{self, Limits};

fuzz_target!(|data: &[u8]| {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("b.tar.zst");
    std::fs::write(&file, data).unwrap();
    let out = dir.path().join("out");
    let limits = Limits {
        compressed: 1 << 20,
        unpacked: 8 << 20,
        entries: 64,
        entry: 4 << 20,
        window: 1 << 20,
    };
    let mut room = |_: u64| Ok(());
    let _ = archive::unpack(&file, &out, &limits, &mut room, &mut |u| {
        assert!(
            archive::classify(&u.rel).is_some(),
            "{} isn't a path a backup holds",
            u.rel
        );
        Ok(())
    });
    // Nothing beside the archive and the candidate, nothing in the candidate but `data/`, and in
    // it only regular files under paths a backup holds.
    for e in std::fs::read_dir(dir.path()).unwrap() {
        let name = e.unwrap().file_name();
        assert!(
            name == "b.tar.zst" || name == "out",
            "{name:?} written beside the candidate"
        );
    }
    if out.exists() {
        for e in std::fs::read_dir(&out).unwrap() {
            let name = e.unwrap().file_name();
            assert!(name == archive::DATA, "{name:?} written beside data/");
        }
        let data = out.join(archive::DATA);
        if data.exists() {
            check_tree(&data, &data);
        }
    }
});

fn check_tree(root: &Path, p: &Path) {
    for e in std::fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        let t = e.file_type().unwrap();
        if t.is_dir() {
            check_tree(root, &e.path());
            continue;
        }
        assert!(t.is_file(), "{:?} is neither a file nor a directory", e.path());
        let rel = e
            .path()
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            archive::classify(&rel).is_some(),
            "{rel} isn't a path a backup holds"
        );
    }
}
