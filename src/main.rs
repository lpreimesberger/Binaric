use binaric::edit::{
    EditOp, EditOutcome, EditRejection, EditTrace, Editor, LegalOpTemplate, LegalSources,
};
use binaric::hash::canonicalize_and_hash;
use binaric::hello_loop_trace;
use binaric::interp::{exec, HostArg, HostResult, RecordingHost};
use binaric::ir::{DstPort, EffectMask, NodeId, RegionId, ResourceId, SrcPort, Type};
use binaric::sexpr::{parse_program, print_program};
use serde::{Deserialize, Serialize};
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
        Some("session") => cmd_session(&args[2..]),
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
        "  binaric session <new|from-demo|show|apply|inspect|run|help> ...",
    ]
    .join("\n")
}

fn session_help() -> String {
    [
        "binaric session commands:",
        "  binaric session new <file> <pure|io> <args_csv_or_-> <results_csv_or_->",
        "  binaric session from-demo <file>",
        "  binaric session show <file> [--verbose]",
        "  binaric session apply <file> '<EditOp JSON>' [--verbose]",
        "  binaric session inspect <file> <hole_id>",
        "  binaric session run <file> [arg1 arg2...]",
        "",
        "Types: i64, bool, str, cap:stdout (comma-separated, or '-' for empty)",
        "Run args: integer, true/false, cap:stdout, or raw string",
        "",
        "EditOp JSON examples:",
        r#"  {"AddNode":{"region":0,"blueprint":{"Const":{"I64":1}}}}"#,
        r#"  {"AddNode":{"region":0,"blueprint":{"PrimOp":"Add"}}}"#,
        r#"  {"AddNode":{"region":0,"blueprint":{"BedrockCall":"StdoutWrite"}}}"#,
        r#"  {"AddNode":{"region":0,"blueprint":{"Gamma":{"forwarded_types":["I64"],"output_types":["I64"]}}}}"#,
        r#"  {"AddNode":{"region":0,"blueprint":{"Theta":{"loop_types":["I64","I64"]}}}}"#,
        r#"  {"SpliceHole":{"hole":0,"blueprint":{"PrimOp":"Add"},"out_port":0}}"#,
        r#"  {"SpliceEdge":{"dst":{"RegionResult":[1,0]},"blueprint":{"BedrockCall":"StdoutWrite"},"in_port":0,"out_port":0}}"#,
        r#"  {"Wire":{"src":{"RegionArg":[0,0]},"dst":{"NodeIn":[1,0]}}}"#,
        r#"  {"Wire":{"src":{"NodeOut":[2,0]},"dst":{"RegionResult":[0,0]}}}"#,
        r#"  {"CaptureOuter":{"outer_src":{"RegionArg":[0,0]},"target_region":2}}"#,
        r#"  {"DeleteNode":{"node":3}}"#,
        r#"  {"Rollback":{"steps":1}}"#,
        r#"  "Commit""#,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionTelemetry {
    attempts: usize,
    accepted: usize,
    rejected: usize,
    rollbacks: usize,
    rejections: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionFile {
    editor: Editor,
    ops: Vec<EditOp>,
    attempts: usize,
    accepted: usize,
    rejected: usize,
    rollbacks: usize,
    rejections: Vec<String>,
}

impl SessionFile {
    fn from_editor(editor: Editor) -> Self {
        Self {
            editor,
            ops: Vec::new(),
            attempts: 0,
            accepted: 0,
            rejected: 0,
            rollbacks: 0,
            rejections: Vec::new(),
        }
    }

    fn telemetry(&self) -> SessionTelemetry {
        SessionTelemetry {
            attempts: self.attempts,
            accepted: self.accepted,
            rejected: self.rejected,
            rollbacks: self.rollbacks,
            rejections: self.rejections.clone(),
        }
    }
}

#[derive(Serialize)]
struct RegionSummary {
    id: RegionId,
    parent: Option<NodeId>,
    args: Vec<Type>,
    results: Vec<Type>,
}

#[derive(Serialize)]
struct OpenHoleSummary {
    hole: NodeId,
    ty: Type,
    dst: DstPort,
    legal_sources: LegalSources,
    #[serde(skip_serializing_if = "Option::is_none")]
    legal_ops: Option<Vec<LegalOpTemplate>>,
}

#[derive(Serialize)]
struct StepSnapshot {
    ok: bool,
    outcome: &'static str,
    rejection: Option<EditRejection>,
    hash: Option<String>,
    sexpr: String,
    regions: Vec<RegionSummary>,
    open_holes: Vec<OpenHoleSummary>,
    open_linear_obligations: Vec<(SrcPort, ResourceId)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    telemetry: Option<SessionTelemetry>,
}

fn build_snapshot(
    editor: &Editor,
    ok: bool,
    outcome: &'static str,
    rejection: Option<EditRejection>,
    hash: Option<String>,
    telemetry: Option<SessionTelemetry>,
    include_legal_ops: bool,
) -> StepSnapshot {
    let regions = editor
        .program()
        .regions
        .values()
        .map(|reg| RegionSummary {
            id: reg.id,
            parent: reg.parent,
            args: reg.args.clone(),
            results: reg.results.clone(),
        })
        .collect();
    let open_holes = editor
        .open_holes()
        .into_iter()
        .map(|(hole, ty, dst)| OpenHoleSummary {
            hole,
            ty,
            dst,
            legal_sources: editor.legal_sources(dst),
            legal_ops: include_legal_ops.then(|| editor.legal_ops(hole)),
        })
        .collect();
    StepSnapshot {
        ok,
        outcome,
        rejection,
        hash,
        sexpr: print_program(editor.program()),
        regions,
        open_holes,
        open_linear_obligations: editor.open_linear_obligations(),
        telemetry,
    }
}

fn emit_snapshot(snap: &StepSnapshot) -> Result<(), String> {
    let line = serde_json::to_string(snap).map_err(|e| e.to_string())?;
    println!("{line}");
    io::stdout().flush().map_err(|e| e.to_string())
}

fn load_session(path: &str) -> Result<SessionFile, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("failed to read session '{path}': {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("invalid session JSON '{path}': {e}"))
}

fn save_session(path: &str, session: &SessionFile) -> Result<(), String> {
    let json = serde_json::to_string_pretty(session).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| format!("failed to write session '{path}': {e}"))
}

fn parse_effect_flag(raw: &str) -> Result<EffectMask, String> {
    match raw.to_ascii_lowercase().as_str() {
        "pure" => Ok(EffectMask::PURE),
        "io" => Ok(EffectMask::IO),
        other => Err(format!("unknown effect flag '{other}' (expected pure or io)")),
    }
}

fn parse_type_token(raw: &str) -> Result<Type, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "i64" => Ok(Type::I64),
        "bool" => Ok(Type::Bool),
        "str" => Ok(Type::Str),
        "cap:stdout" | "cap(stdout)" | "stdout" => Ok(Type::Cap(ResourceId::Stdout)),
        other => Err(format!(
            "unknown type '{other}' (expected i64, bool, str, or cap:stdout)"
        )),
    }
}

fn parse_type_csv(raw: &str) -> Result<Vec<Type>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return Ok(Vec::new());
    }
    trimmed.split(',').map(parse_type_token).collect()
}

fn parse_host_arg(raw: &str, expected: Type, idx: usize) -> Result<HostArg, String> {
    match expected {
        Type::I64 => raw
            .parse::<i64>()
            .map(HostArg::I64)
            .map_err(|e| format!("arg {idx} expected i64, got '{raw}': {e}")),
        Type::Bool => match raw.trim().to_ascii_lowercase().as_str() {
            "true" => Ok(HostArg::Bool(true)),
            "false" => Ok(HostArg::Bool(false)),
            _ => Err(format!("arg {idx} expected bool (true/false), got '{raw}'")),
        },
        Type::Str => Ok(HostArg::Str(raw.to_string())),
        Type::Cap(ResourceId::Stdout) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:stdout" | "cap(stdout)" | "stdout" => Ok(HostArg::Cap(ResourceId::Stdout)),
            _ => Err(format!(
                "arg {idx} expected cap:stdout, got '{raw}'"
            )),
        },
    }
}

fn format_host_results(results: &[HostResult]) -> Vec<String> {
    results
        .iter()
        .map(|r| match r {
            HostResult::I64(v) => format!("I64({v})"),
            HostResult::Bool(b) => format!("Bool({b})"),
            HostResult::Str(s) => format!("Str({s:?})"),
            HostResult::Cap(ResourceId::Stdout) => "Cap(Stdout)".to_string(),
        })
        .collect()
}

fn cmd_session(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("help") | Some("--help") | Some("-h") => {
            println!("{}", session_help());
            Ok(())
        }
        Some("new") => {
            let file = args.get(1).ok_or_else(session_help)?;
            let eff = parse_effect_flag(args.get(2).ok_or_else(session_help)?)?;
            let arg_types = parse_type_csv(args.get(3).ok_or_else(session_help)?)?;
            let res_types = parse_type_csv(args.get(4).ok_or_else(session_help)?)?;

            let editor = Editor::new(eff, arg_types, res_types);
            let session = SessionFile::from_editor(editor);
            save_session(file, &session)?;
            emit_snapshot(&build_snapshot(
                &session.editor,
                true,
                "new",
                None,
                None,
                Some(session.telemetry()),
                false,
            ))
        }
        Some("from-demo") => {
            let file = args.get(1).ok_or_else(session_help)?;
            let trace = hello_loop_trace();
            let mut editor = Editor::new(trace.declared_effects, trace.args, trace.results);
            for op in trace.ops {
                if matches!(op, EditOp::Commit) {
                    continue;
                }
                editor
                    .apply(op)
                    .map_err(|rej| format!("failed to replay hello_loop trace: {}", rej.reason))?;
            }
            let session = SessionFile::from_editor(editor);
            save_session(file, &session)?;
            emit_snapshot(&build_snapshot(
                &session.editor,
                true,
                "from_demo",
                None,
                None,
                Some(session.telemetry()),
                false,
            ))
        }
        Some("show") => {
            let verbose = args[1..].iter().any(|a| a == "--verbose");
            let pos: Vec<&String> = args[1..].iter().filter(|a| *a != "--verbose").collect();
            let file = pos.first().copied().ok_or_else(session_help)?;
            let session = load_session(file)?;
            emit_snapshot(&build_snapshot(
                &session.editor,
                true,
                "show",
                None,
                None,
                Some(session.telemetry()),
                verbose,
            ))
        }
        Some("apply") => {
            let verbose = args[1..].iter().any(|a| a == "--verbose");
            let pos: Vec<&String> = args[1..].iter().filter(|a| *a != "--verbose").collect();
            let file = pos.first().copied().ok_or_else(session_help)?;
            let op_json = pos.get(1).copied().ok_or_else(session_help)?;
            let mut session = load_session(file)?;

            let op: EditOp =
                serde_json::from_str(op_json).map_err(|e| format!("invalid EditOp JSON: {e}"))?;
            session.attempts += 1;

            let (ok, outcome, rejection, hash) = match session.editor.apply(op.clone()) {
                Ok(EditOutcome::Edited { .. }) => {
                    session.accepted += 1;
                    session.ops.push(op);
                    (true, "edited", None, None)
                }
                Ok(EditOutcome::RolledBack { .. }) => {
                    session.accepted += 1;
                    session.rollbacks += 1;
                    session.ops.push(op);
                    (true, "rolled_back", None, None)
                }
                Ok(EditOutcome::Committed(committed)) => {
                    session.accepted += 1;
                    session.ops.push(op);
                    (true, "committed", None, Some(committed.hash_hex()))
                }
                Err(rej) => {
                    session.rejected += 1;
                    session.rejections.push(rej.reason.clone());
                    (false, "rejected", Some(rej), None)
                }
            };

            save_session(file, &session)?;
            emit_snapshot(&build_snapshot(
                &session.editor,
                ok,
                outcome,
                rejection,
                hash,
                Some(session.telemetry()),
                verbose,
            ))
        }
        Some("inspect") => {
            let file = args.get(1).ok_or_else(session_help)?;
            let raw_hole = args.get(2).ok_or_else(session_help)?;
            let hole_num: u32 = raw_hole
                .trim_start_matches("?h")
                .parse()
                .map_err(|e| format!("invalid hole_id '{raw_hole}': {e}"))?;
            let target_hole = NodeId(hole_num);
            let session = load_session(file)?;
            let (_hole, ty, dst) = session
                .editor
                .open_holes()
                .into_iter()
                .find(|(h, _, _)| *h == target_hole)
                .ok_or_else(|| format!("no open hole {target_hole:?} in '{file}'"))?;
            let summary = OpenHoleSummary {
                hole: target_hole,
                ty,
                dst,
                legal_sources: session.editor.legal_sources(dst),
                legal_ops: Some(session.editor.legal_ops(target_hole)),
            };
            println!(
                "{}",
                serde_json::to_string(&summary).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("run") => {
            let file = args.get(1).ok_or_else(session_help)?;
            let session = load_session(file)?;
            let committed = session
                .editor
                .commit()
                .map_err(|rej| format!("cannot run uncommitted session: {}", rej.reason))?;
            let body_args = &committed.program.regions[&committed.program.body].args;
            let raw_args = &args[2..];
            if raw_args.len() != body_args.len() {
                return Err(format!(
                    "program expects {} argument(s) ({:?}), got {}",
                    body_args.len(),
                    body_args,
                    raw_args.len()
                ));
            }
            let host_args = raw_args
                .iter()
                .zip(body_args.iter())
                .enumerate()
                .map(|(i, (raw, &ty))| parse_host_arg(raw, ty, i))
                .collect::<Result<Vec<_>, _>>()?;

            let mut host = RecordingHost::default();
            let results =
                exec(&committed, host_args, &mut host, DEFAULT_FUEL).map_err(|e| e.to_string())?;

            #[derive(Serialize)]
            struct RunOutput {
                hash: String,
                stdout: Vec<String>,
                results: Vec<String>,
            }
            let out = RunOutput {
                hash: committed.hash_hex(),
                stdout: host.lines,
                results: format_host_results(&results),
            };
            println!("{}", serde_json::to_string(&out).map_err(|e| e.to_string())?);
            Ok(())
        }
        _ => Err(session_help()),
    }
}

fn cmd_step() -> Result<(), String> {
    let mut editor = Editor::new(
        EffectMask::IO,
        vec![Type::I64, Type::Cap(ResourceId::Stdout)],
        vec![Type::Cap(ResourceId::Stdout)],
    );
    emit_snapshot(&build_snapshot(&editor, true, "init", None, None, None, false))?;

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
                emit_snapshot(&build_snapshot(
                    &editor,
                    false,
                    "parse_error",
                    Some(rej),
                    None,
                    None,
                    false,
                ))?;
                continue;
            }
        };

        match editor.apply(op) {
            Ok(EditOutcome::Edited { .. }) => {
                emit_snapshot(&build_snapshot(
                    &editor, true, "edited", None, None, None, false,
                ))?;
            }
            Ok(EditOutcome::RolledBack { .. }) => {
                emit_snapshot(&build_snapshot(
                    &editor,
                    true,
                    "rolled_back",
                    None,
                    None,
                    None,
                    false,
                ))?;
            }
            Ok(EditOutcome::Committed(committed)) => {
                emit_snapshot(&build_snapshot(
                    &editor,
                    true,
                    "committed",
                    None,
                    Some(committed.hash_hex()),
                    None,
                    false,
                ))?;
            }
            Err(rej) => {
                emit_snapshot(&build_snapshot(
                    &editor,
                    false,
                    "rejected",
                    Some(rej),
                    None,
                    None,
                    false,
                ))?;
            }
        }
    }
    Ok(())
}
