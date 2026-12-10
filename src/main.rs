use binaric::edit::{
    EditOp, EditOutcome, EditRejection, EditTrace, Editor, LegalOpTemplate, LegalSources,
};
use binaric::hash::canonicalize_and_hash;
use binaric::hello_loop_trace;
use binaric::interp::{exec, exec_with_resolver, HostArg, HostResult, RecordingHost};
use binaric::ir::{DstPort, EffectMask, NodeId, RegionId, ResourceId, SrcPort, SubgraphHash, Type};
use binaric::sexpr::{parse_program, print_program};
use binaric::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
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
        Some("store") => cmd_store(&args[2..]),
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
        "  binaric store <put|list|show|run|propagate|demo-cloud|help> [--store <dir>] ...",
    ]
    .join("\n")
}

fn store_help() -> String {
    [
        "binaric store commands (optional --store <dir>, default .binaric):",
        "  binaric store put <file.sexpr> [--name <name>] [--store <dir>]",
        "  binaric store list [--store <dir>]",
        "  binaric store show <name_or_hash> [--store <dir>]",
        "  binaric store run <name_or_hash> [args...] [--store <dir>]",
        "  binaric store propagate <caller_name> <old_name_or_hash> <new_name_or_hash> [--store <dir>]",
        "  binaric store demo-cloud",
    ]
    .join("\n")
}

fn session_help() -> String {
    [
        "binaric session commands:",
        "  binaric session new <file> <pure|io|kv|io,kv> <args_csv_or_-> <results_csv_or_->",
        "  binaric session from-demo <file>",
        "  binaric session show <file> [--verbose]",
        "  binaric session apply <file> '<EditOp JSON>' [--verbose]",
        "  binaric session inspect <file> <hole_id>",
        "  binaric session run <file> [arg1 arg2...]",
        "",
        "Types: i64, bool, str, cap:stdout, cap:kv (comma-separated, or '-' for empty)",
        "Run args: integer, true/false, cap:stdout, cap:kv, or raw string",
        "",
        "EditOp JSON examples:",
        r#"  {"AddNode":{"region":0,"blueprint":{"Const":{"I64":1}}}}"#,
        r#"  {"AddNode":{"region":0,"blueprint":{"PrimOp":"Add"}}}"#,
        r#"  {"AddNode":{"region":0,"blueprint":{"BedrockCall":"StdoutWrite"}}}"#,
        r#"  {"AddNode":{"region":0,"blueprint":{"BedrockCall":"KvGet"}}}"#,
        r#"  {"AddNode":{"region":0,"blueprint":{"BedrockCall":"KvPut"}}}"#,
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
    let mut mask = EffectMask::PURE;
    for part in raw.split(',') {
        let flag = part.trim().to_ascii_lowercase();
        if flag.is_empty() || flag == "pure" {
            continue;
        }
        match flag.as_str() {
            "io" => mask = mask.union(EffectMask::IO),
            "kv" => mask = mask.union(EffectMask::KV),
            other => {
                return Err(format!(
                    "unknown effect flag '{other}' (expected pure, io, kv, or io,kv)"
                ))
            }
        }
    }
    Ok(mask)
}

fn parse_type_token(raw: &str) -> Result<Type, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "i64" => Ok(Type::I64),
        "bool" => Ok(Type::Bool),
        "str" => Ok(Type::Str),
        "cap:stdout" | "cap(stdout)" | "stdout" => Ok(Type::Cap(ResourceId::Stdout)),
        "cap:kv" | "cap(kv)" | "kv" => Ok(Type::Cap(ResourceId::Kv)),
        other => Err(format!(
            "unknown type '{other}' (expected i64, bool, str, cap:stdout, or cap:kv)"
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
            _ => Err(format!("arg {idx} expected cap:stdout, got '{raw}'")),
        },
        Type::Cap(ResourceId::Kv) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:kv" | "cap(kv)" | "kv" => Ok(HostArg::Cap(ResourceId::Kv)),
            _ => Err(format!("arg {idx} expected cap:kv, got '{raw}'")),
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
            HostResult::Cap(ResourceId::Kv) => "Cap(Kv)".to_string(),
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

fn extract_store_dir(args: &[String]) -> Result<(PathBuf, Vec<String>), String> {
    let mut store_dir = PathBuf::from(".binaric");
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--store" {
            let dir = args
                .get(i + 1)
                .ok_or_else(|| "--store requires a directory path".to_string())?;
            store_dir = PathBuf::from(dir);
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    Ok((store_dir, rest))
}

fn cmd_store(args: &[String]) -> Result<(), String> {
    let (store_dir, pos) = extract_store_dir(args)?;
    match pos.first().map(String::as_str) {
        Some("help") | Some("--help") | Some("-h") => {
            println!("{}", store_help());
            Ok(())
        }
        Some("put") => {
            let mut file: Option<&str> = None;
            let mut name: Option<&str> = None;
            let mut i = 1;
            while i < pos.len() {
                if pos[i] == "--name" {
                    let n = pos
                        .get(i + 1)
                        .ok_or_else(|| "--name requires a name".to_string())?;
                    name = Some(n.as_str());
                    i += 2;
                } else if file.is_none() {
                    file = Some(pos[i].as_str());
                    i += 1;
                } else {
                    return Err(store_help());
                }
            }
            let file = file.ok_or_else(store_help)?;
            let src =
                fs::read_to_string(file).map_err(|e| format!("failed to read '{file}': {e}"))?;
            let prog = parse_program(&src).map_err(|e| e.to_string())?;
            let committed = canonicalize_and_hash(&prog).map_err(|e| e.to_string())?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let hash = store.put(&committed).map_err(|e| e.to_string())?;
            if let Some(name_str) = name {
                store.bind_name(name_str, hash).map_err(|e| e.to_string())?;
            }

            #[derive(Serialize)]
            struct PutOut<'a> {
                hash: String,
                name: Option<&'a str>,
                effects: EffectMask,
            }
            let out = PutOut {
                hash: hash.to_hex(),
                name,
                effects: committed.derived_effects,
            };
            println!(
                "{}",
                serde_json::to_string(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("list") => {
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let names = store.list_names().map_err(|e| e.to_string())?;
            #[derive(Serialize)]
            struct ListOut {
                store: String,
                names: BTreeMap<String, SubgraphHash>,
            }
            let out = ListOut {
                store: store_dir.display().to_string(),
                names,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("show") => {
            let target = pos.get(1).ok_or_else(store_help)?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let hash = store.resolve_name(target).map_err(|e| e.to_string())?;
            let committed = store.get(hash).map_err(|e| e.to_string())?;
            let deps = store.deps_of(hash).map_err(|e| e.to_string())?;
            #[derive(Serialize)]
            struct ShowOut {
                hash: String,
                effects: EffectMask,
                deps: BTreeSet<SubgraphHash>,
                sexpr: String,
            }
            let out = ShowOut {
                hash: hash.to_hex(),
                effects: committed.derived_effects,
                deps,
                sexpr: print_program(&committed.program),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("run") => {
            let target = pos.get(1).ok_or_else(store_help)?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let hash = store.resolve_name(target).map_err(|e| e.to_string())?;
            let committed = store.get(hash).map_err(|e| e.to_string())?;
            let body_args = &committed.program.regions[&committed.program.body].args;
            let raw_args = &pos[2..];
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
            let results = exec_with_resolver(&committed, host_args, &mut host, &store, DEFAULT_FUEL)
                .map_err(|e| e.to_string())?;

            #[derive(Serialize)]
            struct StoreRunOut {
                hash: String,
                stdout: Vec<String>,
                kv: BTreeMap<String, i64>,
                results: Vec<String>,
            }
            let out = StoreRunOut {
                hash: hash.to_hex(),
                stdout: host.lines,
                kv: host.kv,
                results: format_host_results(&results),
            };
            println!(
                "{}",
                serde_json::to_string(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("propagate") => {
            let caller = pos.get(1).ok_or_else(store_help)?;
            let old_ref = pos.get(2).ok_or_else(store_help)?;
            let new_ref = pos.get(3).ok_or_else(store_help)?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let old_hash = store.resolve_name(old_ref).map_err(|e| e.to_string())?;
            let new_hash = store.resolve_name(new_ref).map_err(|e| e.to_string())?;
            let updated = store
                .propagate(caller, old_hash, new_hash)
                .map_err(|e| e.to_string())?;
            #[derive(Serialize)]
            struct PropagateOut<'a> {
                caller: &'a str,
                old_target: String,
                new_target: String,
                new_caller_hash: String,
            }
            let out = PropagateOut {
                caller,
                old_target: old_hash.to_hex(),
                new_target: new_hash.to_hex(),
                new_caller_hash: updated.hash_hex(),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("demo-cloud") => cmd_store_demo_cloud(),
        _ => Err(store_help()),
    }
}

fn cmd_store_demo_cloud() -> Result<(), String> {
    let tmp_dir = std::env::temp_dir().join(format!("binaric_demo_cloud_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let store = Store::open(&tmp_dir).map_err(|e| e.to_string())?;

    let bump_v1_src = r#"(program [kv] ((%kv (cap kv)) (%key str)) -> ((cap kv) i64)
  ((%kv1 %cur) (bedrock kv_get %kv %key))
  (%one (const i64 1))
  (%next (prim add %cur %one))
  (%kv2 (bedrock kv_put %kv1 %key %next))
  (results %kv2 %next))"#;
    let bump_v1 = canonicalize_and_hash(&parse_program(bump_v1_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let v1_hash = store.put(&bump_v1).map_err(|e| e.to_string())?;
    store
        .bind_name("bump_counter", v1_hash)
        .map_err(|e| e.to_string())?;

    let handler_src = format!(
        r#"(program [io kv] ((%out (cap stdout)) (%kv (cap kv)) (%key str)) -> ((cap stdout) (cap kv) i64)
  ((%kv1 %cnt) (call #{v1_hex} [kv] ((cap kv) str) -> ((cap kv) i64) %kv %key))
  (%one (const i64 1))
  (%is_repeat (prim lt %one %cnt))
  (%out1
    (gamma %is_repeat ((%g_out (cap stdout) %out)) -> ((cap stdout))
      (branch false ((%f_out (cap stdout))) -> ((cap stdout))
        (%msg_f (const str "first"))
        (%w_f (bedrock stdout_write %f_out %msg_f))
        (results %w_f))
      (branch true ((%t_out (cap stdout))) -> ((cap stdout))
        (%msg_t (const str "repeat"))
        (%w_t (bedrock stdout_write %t_out %msg_t))
        (results %w_t))))
  (results %out1 %kv1 %cnt))"#,
        v1_hex = v1_hash.to_hex()
    );
    let handler_v1 =
        canonicalize_and_hash(&parse_program(&handler_src).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let hr_v1_hash = store.put(&handler_v1).map_err(|e| e.to_string())?;
    store
        .bind_name("handle_request", hr_v1_hash)
        .map_err(|e| e.to_string())?;

    let mut host = RecordingHost::default();
    let req_args = || {
        vec![
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Kv),
            HostArg::Str("hits".to_string()),
        ]
    };

    let r1 = exec_with_resolver(&handler_v1, req_args(), &mut host, &store, DEFAULT_FUEL)
        .map_err(|e| e.to_string())?;
    println!(
        "call 1 (pinned_v1): stdout={:?} kv={:?} results={:?}",
        host.lines,
        host.kv,
        format_host_results(&r1)
    );
    host.lines.clear();

    let r2 = exec_with_resolver(&handler_v1, req_args(), &mut host, &store, DEFAULT_FUEL)
        .map_err(|e| e.to_string())?;
    println!(
        "call 2 (pinned_v1): stdout={:?} kv={:?} results={:?}",
        host.lines,
        host.kv,
        format_host_results(&r2)
    );
    host.lines.clear();

    // Publish bump_counter_v2 (+10 instead of +1) and rebind "bump_counter"
    let bump_v2_src = r#"(program [kv] ((%kv (cap kv)) (%key str)) -> ((cap kv) i64)
  ((%kv1 %cur) (bedrock kv_get %kv %key))
  (%ten (const i64 10))
  (%next (prim add %cur %ten))
  (%kv2 (bedrock kv_put %kv1 %key %next))
  (results %kv2 %next))"#;
    let bump_v2 = canonicalize_and_hash(&parse_program(bump_v2_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let v2_hash = store.put(&bump_v2).map_err(|e| e.to_string())?;
    store
        .bind_name("bump_counter", v2_hash)
        .map_err(|e| e.to_string())?;

    // Before propagation: handle_request stays pinned to v1_hash!
    let pinned_hash = store
        .resolve_name("handle_request")
        .map_err(|e| e.to_string())?;
    let pinned_prog = store.get(pinned_hash).map_err(|e| e.to_string())?;
    let r3 = exec_with_resolver(&pinned_prog, req_args(), &mut host, &store, DEFAULT_FUEL)
        .map_err(|e| e.to_string())?;
    println!(
        "call 3 (still pinned_v1 after v2 publish): stdout={:?} kv={:?} results={:?}",
        host.lines,
        host.kv,
        format_host_results(&r3)
    );
    host.lines.clear();

    // Explicit selective propagation -> handle_request updates to v2_hash
    let handler_v2 = store
        .propagate("handle_request", v1_hash, v2_hash)
        .map_err(|e| e.to_string())?;
    let r4 = exec_with_resolver(&handler_v2, req_args(), &mut host, &store, DEFAULT_FUEL)
        .map_err(|e| e.to_string())?;

    println!("bump_counter_v1: {}", v1_hash.to_hex());
    println!("bump_counter_v2: {}", v2_hash.to_hex());
    println!("handle_request@v1: {}", hr_v1_hash.to_hex());
    println!("handle_request@v2 (propagated_v2): {}", handler_v2.hash_hex());
    println!(
        "deps_of(handle_request@v2): {:?}",
        store
            .deps_of(SubgraphHash(handler_v2.hash))
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|h| h.to_hex())
            .collect::<Vec<_>>()
    );
    println!(
        "call 4 (propagated_v2): stdout={:?} kv={:?} results={:?}",
        host.lines,
        host.kv,
        format_host_results(&r4)
    );

    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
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
