//! The folding of spec Appendix B against the shared test file `tools/unicode/fold-tests.json`.

use std::path::Path;

#[test]
fn fold_matches_the_shared_tests() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tools/unicode/fold-tests.json");
    // The published crate has no repository around it; in the repository the file must exist.
    if !file.parent().is_some_and(|d| d.is_dir()) {
        eprintln!("skipped: {} is not available", file.display());
        return;
    }
    let text = std::fs::read_to_string(&file).expect("fold-tests.json");
    let tests: Vec<serde_json::Value> = serde_json::from_str(&text).expect("valid JSON");
    assert!(tests.len() > 500, "too few fold tests: {}", tests.len());
    let mut failed = Vec::new();
    for t in &tests {
        if let Some(input) = t["in"].as_str() {
            let want = t["out"].as_str().expect("out");
            let got = fsguard::fold(input);
            if got != want {
                failed.push(format!("{input:?}: got {got:?}, want {want:?}"));
            }
        } else {
            let cps = |k: &str| -> Vec<u32> {
                t[k].as_array()
                    .expect(k)
                    .iter()
                    .map(|v| v.as_u64().expect("code point") as u32)
                    .collect()
            };
            let (input, want) = (cps("in_cps"), cps("out_cps"));
            let got = fsguard::fold_code_points(&input);
            if got != want {
                failed.push(format!("{input:?}: got {got:?}, want {want:?}"));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {} fold tests failed:\n{}",
        failed.len(),
        tests.len(),
        failed.join("\n")
    );
}
