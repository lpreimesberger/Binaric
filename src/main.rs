use binaric::edit::{
    EditOp, EditOutcome, EditRejection, EditTrace, Editor, LegalOpTemplate, LegalSources,
};
use binaric::hash::canonicalize_and_hash;
use binaric::hello_loop_trace;
use binaric::interp::{exec, HostArg, RecordingHost};
use binaric::ir::{DstPort, EffectMask, NodeId, ResourceId, SrcPort, Type};
use binaric::sexpr::{parse_program, print_program};
use serde::Serialize;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::process;

const DEFAULT_FUEL: u64 = 10_000;

fn main() {
    if let Err(msg) = run_cli() {
        eprintln!("error: {msg}");
        process::exit(1);
    }
}

fn run_cli() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("demo") => cmd_demo(),
        Some("check") => {
            let path = args
                .get(2)
                .ok_or_else(|| "usage: binaric check <file.sexpr>".to_string())?;
            cmd_check(path)
        }
        Some("run") => {
            let path = args
                .get(2)
                .ok_or_else(|| "usage: binaric run <file.sexpr> <n>".to_string())?;
            let n: i64 = args
                .get(3)
                .ok_or_else(|| "usage: binaric run <file.sexpr> <n>".to_string())?
                .parse()
                .map_err(|e| format!("invalid integer <n>: {e}"))?;
            cmd_run(path, n)
        }
        Some("replay") => {
            let path = args
                .get(2)
                .ok_or_else(|| "usage: binaric replay <trace.json> [n]".to_string())?;
            let n = match args.get(3) {
                Some(raw) => Some(
                    raw.parse::<i64>()
                        .map_err(|e| format!("invalid integer [n]: {e}"))?,
                ),
                None => None,
            };
            cmd_replay(path, n)
        }
        Some("step") => cmd_step(),
        _ => Err(usage()),
    }
}

fn usage() -> String {
    [
        "usage:",
        "  binaric demo",
        "  binaric check <file.sexpr>",
        "  binaric run <file.sexpr> <n>",
        "  binaric replay <trace.json> [n]",
        "  binaric step",
    ]
    .join("\n")
}

fn cmd_demo() -> Result<(), String> {
    let trace = hello_loop_trace();
    let (_editor, committed) =
        Editor::replay_trace(&trace).map_err(|rej| format!("demo replay failed: {}", rej.reason))?;

    println!("BLAKE3: {}", committed.hash_hex());
    println!("Effects: {:?}", committed.derived_effects);
    println!("\nCanonical S-Expr:\n{}", print_program(&committed.program));

    for n in [0, 3] {
        let mut host = RecordingHost::default();
        let res = exec(
            &committed,
            vec![HostArg::I64(n), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            DEFAULT_FUEL,
        )
        .map_err(|e| format!("exec({n}) failed: {e}"))?;
        println!("\nrun(n={n}) -> stdout={:?}, results={res:?}", host.lines);
    }
    Ok(())
}

fn cmd_check(path: &str) -> Result<(), String> {
    let src = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let prog = parse_program(&src).map_err(|e| e.to_string())?;
    let committed = canonicalize_and_hash(&prog).map_err(|e| e.to_string())?;
    println!("BLAKE3: {}", committed.hash_hex());
    println!("{}", print_program(&committed.program));
    Ok(())
}

fn cmd_run(path: &str, n: i64) -> Result<(), String> {
    let src = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let prog = parse_program(&src).map_err(|e| e.to_string())?;
    let committed = canonicalize_and_hash(&prog).map_err(|e| e.to_string())?;

    let mut host = RecordingHost::default();
    let results = exec(
        &committed,
        vec![HostArg::I64(n), HostArg::Cap(ResourceId::Stdout)],
        &mut host,
        DEFAULT_FUEL,
    )
    .map_err(|e| e.to_string())?;

    for line in &host.lines {
        println!("{line}");
    }
    eprintln!("results={results:?}");
    Ok(())
}

fn cmd_replay(path: &str, n: Option<i64>) -> Result<(), String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let trace: EditTrace =
        serde_json::from_str(&raw).map_err(|e| format!("invalid EditTrace JSON: {e}"))?;
    let (_editor, committed) =
        Editor::replay_trace(&trace).map_err(|rej| format!("replay rejected: {}", rej.reason))?;
    println!("BLAKE3: {}", committed.hash_hex());

    if let Some(n_val) = n {
        let mut host = RecordingHost::default();
        let results = exec(
            &committed,
            vec![HostArg::I64(n_val), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            DEFAULT_FUEL,
        )
        .map_err(|e| e.to_string())?;
        for line in &host.lines {
            println!("{line}");
        }
        eprintln!("results={results:?}");
    }
    Ok(())
}

#[derive(Serialize)]
struct OpenHoleSummary {
    hole: NodeId,
    ty: Type,
    dst: DstPort,
    legal_sources: LegalSources,
    legal_ops: Vec<LegalOpTemplate>,
}

#[derive(Serialize)]
struct StepSnapshot {
    ok: bool,
    outcome: &'static str,
    rejection: Option<EditRejection>,
    hash: Option<String>,
    sexpr: String,
    open_holes: Vec<OpenHoleSummary>,
    open_linear_obligations: Vec<(SrcPort, ResourceId)>,
}

fn build_snapshot(
    editor: &Editor,
    ok: bool,
    outcome: &'static str,
    rejection: Option<EditRejection>,
    hash: Option<String>,
) -> StepSnapshot {
    let open_holes = editor
        .open_holes()
        .into_iter()
        .map(|(hole, ty, dst)| OpenHoleSummary {
            hole,
            ty,
            dst,
            legal_sources: editor.legal_sources(dst),
            legal_ops: editor.legal_ops(hole),
        })
        .collect();
    StepSnapshot {
        ok,
        outcome,
        rejection,
        hash,
        sexpr: print_program(editor.program()),
        open_holes,
        open_linear_obligations: editor.open_linear_obligations(),
    }
}

fn emit_snapshot(snap: &StepSnapshot) -> Result<(), String> {
    let line = serde_json::to_string(snap).map_err(|e| e.to_string())?;
    println!("{line}");
    io::stdout().flush().map_err(|e| e.to_string())
}

fn cmd_step() -> Result<(), String> {
    let mut editor = Editor::new(
        EffectMask::IO,
        vec![Type::I64, Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout)],
    );
    emit_snapshot(&build_snapshot(&editor, true, "init", None, None))?;

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let op: EditOp = match serde_json::from_str(trimmed) {
            Ok(op) => op,
            Err(e) => {
                let rej = EditRejection {
                    reason: format!("invalid EditOp JSON: {e}"),
                    legal_sources: None,
                    legal_ops: Vec::new(),
                };
                emit_snapshot(&build_snapshot(&editor, false, "parse_error", Some(rej), None))?;
                continue;
            }
        };

        match editor.apply(op) {
            Ok(EditOutcome::Edited { .. }) => {
                emit_snapshot(&build_snapshot(&editor, true, "edited", None, None))?;
            }
            Ok(EditOutcome::RolledBack { .. }) => {
                emit_snapshot(&build_snapshot(&editor, true, "rolled_back", None, None))?;
            }
            Ok(EditOutcome::Committed(committed)) => {
                emit_snapshot(&build_snapshot(
                    &editor,
                    true,
                    "committed",
                    None,
                    Some(committed.hash_hex()),
                ))?;
            }
            Err(rej) => {
                emit_snapshot(&build_snapshot(&editor, false, "rejected", Some(rej), None))?;
            }
        }
    }
    Ok(())
}
