//! perf01: tiered skill guide (`--compact`, `--op`, `--topic`) and the benchmark `--guide-mode` flag.

use binaric::ir::BedrockId;
use binaric::skill::{inventory_stamp, parse_effect_filter, FORM_HEADS};
use std::process::{Command, Output};

const LAMBDA: &str = "io,kv,secret,clock,http";

fn skill(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_binaric"))
        .arg("skill")
        .args(args)
        .output()
        .expect("run binaric skill")
}

fn ok(args: &[&str]) -> String {
    let out = skill(args);
    assert!(
        out.status.success(),
        "skill {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn err(args: &[&str]) -> String {
    let out = skill(args);
    assert!(!out.status.success(), "skill {args:?} should fail");
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn compact_lambda_card_fits_budget_and_is_complete() {
    let card = ok(&["--compact", "--effects", LAMBDA]);
    assert!(card.len() <= 6500, "compact card is {} bytes", card.len());
    for head in FORM_HEADS {
        assert!(card.contains(head), "missing form head {head}");
    }
    let mask = parse_effect_filter(LAMBDA).unwrap();
    let mut n = 0;
    for id in BedrockId::ALL {
        if mask.contains(id.effect()) {
            n += 1;
            assert!(card.contains(id.name()), "missing bedrock {}", id.name());
        }
    }
    assert!(n >= 20, "expected the lambda bedrocks, saw {n}");
    assert!(card.contains("<<'EOF'"));
    assert!(card.contains(
        "All ops for these effects are above; only if unlisted: binaric skill --op <a,b> | --topic <project|pkg|session|cloud|key> | --guide"
    ));
    assert!(card.contains("write_hi.sexpr") && card.contains("if_flag.sexpr"));
    for hint in [
        "0 if missing",
        "\"\" if missing",
        "const-time",
        "(cap,status,body)",
        "epoch ms",
        "lt: a<b",
        "--allow",
        "never bare",
        "path, query, api-key, body",
    ] {
        assert!(card.contains(hint), "compact card missing hint: {hint}");
    }
    for unrelated in [
        "gpio",
        "spi",
        "tpm",
        "(cap ota)",
        "keystore",
        "(cap file)",
        "(cap pin",
    ] {
        assert!(!card.contains(unrelated), "card mentions {unrelated}");
    }
}

#[test]
fn compact_without_effects_lists_every_bedrock() {
    let card = ok(&["--compact"]);
    for id in BedrockId::ALL {
        assert!(card.contains(id.name()), "missing bedrock {}", id.name());
    }
}

#[test]
fn op_lookup_covers_each_kind() {
    let read = ok(&["--op", "fs_read"]);
    assert!(read.contains("(cap file) i64 -> (cap file) bool bytes i64"));
    assert!(read.contains("effects: fs"));
    let close = ok(&["--op=fs_close/2"]);
    assert!(close.contains("-> bool i64") && close.contains("destroy total file"));
    let slice = ok(&["--op", "bytes_slice"]);
    assert!(slice.contains("bytes i64 i64 -> bool bytes") && slice.contains("count is length"));
    let contract = ok(&["--op", "binaric.fs.close/2"]);
    assert!(contract.contains("fs_close/2"));
    assert!(ok(&["--op", "gpio_set"]).contains("pin:<n>"));
    assert!(ok(&["--op", "chan_send_t"]).contains("(tx_t <T>)"));
}

#[test]
fn op_unknown_name_suggests_matches() {
    let msg = err(&["--op", "fs_rad"]);
    assert!(
        msg.contains("unknown op 'fs_rad'") && msg.contains("fs_read"),
        "{msg}"
    );
    let msg = err(&["--op=zzzzqqqq"]);
    assert!(msg.contains("unknown op"), "{msg}");
    assert!(err(&["--op", "select"]).contains("node form"));
}

#[test]
fn op_lookup_accepts_repeated_and_comma_separated() {
    let repeated = ok(&[
        "--op",
        "kv_get",
        "--op",
        "secret_get",
        "--op",
        "http_respond",
    ]);
    for name in ["kv_get", "secret_get", "http_respond"] {
        assert!(repeated.contains(name), "missing {name} in:\n{repeated}");
    }
    let csv = ok(&["--op", "kv_get,secret_get"]);
    assert!(
        csv.contains("kv_get") && csv.contains("secret_get"),
        "{csv}"
    );
}

#[test]
fn topics_are_focused() {
    let full = ok(&["--guide"]).len();
    for topic in ["project", "pkg", "session", "cloud", "key"] {
        let text = ok(&["--topic", topic]);
        assert!(text.contains(topic), "{topic}");
        assert!(text.len() > 200, "{topic} too small");
        assert!(text.len() < full / 5, "{topic} not focused: {}", text.len());
        assert_eq!(text, ok(&[&format!("--topic={topic}")]));
    }
    let msg = err(&["--topic", "bogus"]);
    assert!(msg.contains("project") && msg.contains("key"), "{msg}");
}

#[test]
fn guide_is_unchanged() {
    let guide = ok(&["--guide", "--effects", LAMBDA]);
    assert!(guide.contains(&inventory_stamp()));
    assert!(guide.contains("## Primops") && guide.contains("### write_hi.sexpr"));
    assert_eq!(ok(&[]), ok(&["--guide"]));
    assert_eq!(ok(&["--stamp"]).trim(), inventory_stamp());
}

#[test]
fn bench_script_exposes_guide_mode() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/benchmarks/setup_lambda_llm_sandboxes.py"
    );
    // On Windows `python3` can be a stub that only points at the Store.
    if !Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        eprintln!("python3 not available; skipping");
        return;
    }
    let Ok(out) = Command::new("python3").arg(script).arg("--help").output() else {
        eprintln!("python3 not available; skipping");
        return;
    };
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("--guide-mode"));
}
