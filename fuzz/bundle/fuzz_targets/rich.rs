//! rich.json: differential cold vs warm EntityCache parse, bounds, entity linking, rule decoding,
//! condition evaluation, and incremental builder round-trip.
#![no_main]

use libfuzzer_sys::fuzz_target;
use picket_bundle::rich::{EntityCache, MAX_RICH_MEMORY, RichBuilder, RichSegment};
use picket_rules::QueryCtx;
use picket_rules::modifiers::NameSemantics;

fuzz_target!(|data: &[u8]| {
    if data.len() > 1 << 20 {
        return;
    }
    let cold = RichSegment::from_bytes(data);
    let cache = EntityCache::new();
    let warm1 = RichSegment::from_bytes_within_cached(data, MAX_RICH_MEMORY, Some(&cache));
    let warm2 = RichSegment::from_bytes_within_cached(data, MAX_RICH_MEMORY, Some(&cache));

    assert_eq!(cold.is_ok(), warm1.is_ok());
    assert_eq!(cold.is_ok(), warm2.is_ok());

    let (Ok(seg), Ok(seg_w1), Ok(seg_w2)) = (cold, warm1, warm2) else {
        return;
    };
    assert_eq!(seg.rule_count(), seg_w1.rule_count());
    assert_eq!(seg.rule_count(), seg_w2.rule_count());
    assert_eq!(seg.set_count(), seg_w1.set_count());
    assert_eq!(seg.set_count(), seg_w2.set_count());
    assert_eq!(seg.unlinked(), seg_w1.unlinked());
    assert_eq!(seg.unlinked(), seg_w2.unlinked());
    assert_eq!(seg.memory_usage(), seg_w1.memory_usage());
    assert_eq!(seg.memory_usage(), seg_w2.memory_usage());

    let labels: [&[u8]; 3] = [b"a", b"tracker", b"com"];
    let ctx = QueryCtx::default();
    for s in 0..seg.set_count().min(64) as u32 {
        assert_eq!(seg.set(s), seg_w2.set(s));
        for &r in seg.set(s) {
            if let (Some(rc), Some(rw)) = (seg.rule(r), seg_w2.rule(r)) {
                assert_eq!(rc, rw);
                let mat = rc.to_rich_rule();
                assert_eq!(mat, rw.to_rich_rule());
                for sem in [NameSemantics::Labels, NameSemantics::Text] {
                    let dc = rc.conditions_match(&labels, "a.tracker.com", &ctx, sem);
                    let dw = rw.conditions_match(&labels, "a.tracker.com", &ctx, sem);
                    let dm = mat.conditions_match(&labels, "a.tracker.com", &ctx, sem);
                    assert_eq!(dc, dw);
                    assert_eq!(dc, dm);
                }
            }
        }
    }
    let _ = RichBuilder::from_previous(data).map(|b| b.to_bytes());
});
