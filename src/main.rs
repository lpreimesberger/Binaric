use binaric::batch::{apply_batch_script, BatchError};
use binaric::bytecode::{compile_to_bytecode, vm_exec};
use binaric::cloud::{
    audit_cloud_function, check_policy, format_effect_names, init_cloud_demo_store,
    parse_query_string, serve_http, CloudCbom, CloudEngine, CloudRuntime, HttpRequest, ServeConfig,
};
use binaric::edit::{
    EditOp, EditOutcome, EditRejection, EditTrace, Editor, LegalOpTemplate, LegalSources,
};
use binaric::embed_demo::run_embed_cli;
use binaric::hash::{canonicalize_and_hash, CommittedProgram};
use binaric::hello_loop_trace;
use binaric::interp::{
    exec, exec_with_resolver, EmptyResolver, HostArg, HostResult, RecordingHost, SubgraphResolver,
};
use binaric::ir::{DstPort, EffectMask, NodeId, RegionId, ResourceId, SrcPort, SubgraphHash, Type};
use binaric::llvm::{compile_to_native, emit_llvm_module};
use binaric::sexpr::{
    parse_program, parse_program_with_resolver, print_program, CallTargetResolver,
};
use binaric::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command};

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
            let (store_dir, rest) = split_optional_store(&args[2..])?;
            let path = rest
                .first()
                .ok_or_else(|| "usage: binaric check <file.sexpr> [--store <dir>]".to_string())?;
            if rest.len() > 1 {
                return Err("usage: binaric check <file.sexpr> [--store <dir>]".to_string());
            }
            cmd_check(path, store_dir.as_deref())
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
        Some("bytecode") => cmd_bytecode(&args[2..]),
        Some("emit-ll") => cmd_emit_ll(&args[2..]),
        Some("compile") => cmd_compile(&args[2..]),
        Some("bench-backends") => cmd_bench_backends(),
        Some("cloud") => cmd_cloud(&args[2..]),
        Some("embed") => run_embed_cli(&args[2..]),
        _ => Err(usage()),
    }
}

fn usage() -> String {
    [
        "usage:",
        "  binaric demo",
        "  binaric check <file.sexpr> [--store <dir>]",
        "  binaric run <file.sexpr> <n>",
        "  binaric replay <trace.json> [n]",
        "  binaric step",
        "  binaric session <new|from-demo|show|apply|apply-batch|inspect|run|help> ...",
        "  binaric store <put|list|show|run|propagate|demo-cloud|help> [--store <dir>] ...",
        "  binaric bytecode <file.sexpr|demo> [--store <dir>] [--run <args...>]",
        "  binaric emit-ll <file.sexpr|demo> [--store <dir>]",
        "  binaric compile <file.sexpr|demo> -o <out_bin> [--store <dir>]",
        "  binaric bench-backends",
        "  binaric cloud <demo|init-demo|audit|invoke|serve|help> ...",
        "  binaric embed <demo|export|help> ...",
    ]
    .join("\n")
}

fn store_help() -> String {
    [
        "binaric store commands (optional --store <dir>, default .binaric):",
        "  binaric store put <file.sexpr|-> [--name <name>] [--store <dir>] [--compact]",
        "  binaric store list [--store <dir>] [--compact]",
        "  binaric store show <name_or_hash_or_prefix> [--store <dir>]",
        "  binaric store run <name_or_hash_or_prefix> [args...] [--store <dir>]",
        "  binaric store propagate (<caller>|--all|--match <glob>) <old> <new> [--only-compatible] [--compact] [--store <dir>]",
        "  binaric store migrate [--store <dir>] [--compact]",
        "  binaric store demo-cloud",
    ]
    .join("\n")
}

fn session_help() -> String {
    [
        "binaric session commands:",
        "  binaric session new <file> <pure|io|kv|io,kv> <args_csv_or_-> <results_csv_or_-> [--compact]",
        "  binaric session from-demo <file> [--compact]",
        "  binaric session show <file> [--verbose] [--compact]",
        "  binaric session apply <file> '<EditOp JSON>' [--verbose] [--compact]",
        "  binaric session apply-batch <file> [script|--file <path>|-] [--verbose] [--compact]",
        "  binaric session inspect <file> <hole_id>",
        "  binaric session run <file> [arg1 arg2...]",
        "",
        "Compact DSL lines for `apply-batch` (comments start with `;` or `# `):",
        "  splice-hole r0.res0 gamma (i64) -> (i64) -> $g",
        "  splice-hole $g.in0 prim lt -> $cond",
        "  splice-edge r1.res0 bedrock stdout_write in 0 out 0 -> $w",
        "  wire r0.a0 $g.in1",
        "  capture r0.a0 $loop.body",
        "  commit",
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

fn cmd_check(path: &str, store_dir: Option<&Path>) -> Result<(), String> {
    let src = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let effective_store = match store_dir {
        Some(dir) => Some(dir.to_path_buf()),
        None if Path::new(".binaric").exists() => Some(PathBuf::from(".binaric")),
        None => None,
    };
    let store_opt = match effective_store {
        Some(dir) => Some(Store::open(&dir).map_err(|e| e.to_string())?),
        None => None,
    };
    let prog = parse_program_with_resolver(
        &src,
        store_opt.as_ref().map(|s| s as &dyn CallTargetResolver),
    )
    .map_err(|e| e.to_string())?;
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
            "secret" => mask = mask.union(EffectMask::SECRET),
            "clock" => mask = mask.union(EffectMask::CLOCK),
            "http" => mask = mask.union(EffectMask::HTTP),
            other => {
                return Err(format!(
                    "unknown effect flag '{other}' (expected pure, io, kv, secret, clock, http)"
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
        "bytes" => Ok(Type::Bytes),
        "cap:stdout" | "cap(stdout)" | "stdout" => Ok(Type::Cap(ResourceId::Stdout)),
        "cap:kv" | "cap(kv)" | "kv" => Ok(Type::Cap(ResourceId::Kv)),
        "cap:secret" | "cap(secret)" | "secret" => Ok(Type::Cap(ResourceId::Secret)),
        "cap:clock" | "cap(clock)" | "clock" => Ok(Type::Cap(ResourceId::Clock)),
        "cap:http" | "cap(http)" | "http" => Ok(Type::Cap(ResourceId::Http)),
        "cap:mono" | "cap(mono)" | "mono" => Ok(Type::Cap(ResourceId::Mono)),
        "cap:stdin" | "cap(stdin)" | "stdin" => Ok(Type::Cap(ResourceId::Stdin)),
        "cap:stderr" | "cap(stderr)" | "stderr" => Ok(Type::Cap(ResourceId::Stderr)),
        other => Err(format!(
            "unknown type '{other}' (expected i64, bool, str, bytes, cap:stdout, cap:kv, cap:secret, cap:clock, cap:http, cap:mono, cap:stdin, or cap:stderr)"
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

fn decode_hex_str(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("hex byte literal must have even length: '{hex}'"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        let b = u8::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex byte '{s}' in '{hex}'"))?;
        out.push(b);
    }
    Ok(out)
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn parse_host_arg(raw: &str, expected: &Type, idx: usize) -> Result<HostArg, String> {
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
        Type::Bytes => {
            if let Some(rest) = raw.strip_prefix("#x\"") {
                let Some(hex) = rest.strip_suffix('"') else {
                    return Err(format!("arg {idx} unterminated #x\"...\" bytes literal"));
                };
                decode_hex_str(hex).map(HostArg::Bytes)
            } else if let Some(hex) = raw.strip_prefix("0x") {
                decode_hex_str(hex).map(HostArg::Bytes)
            } else {
                Ok(HostArg::Bytes(raw.as_bytes().to_vec()))
            }
        }
        Type::Cap(ResourceId::Stdout) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:stdout" | "cap(stdout)" | "stdout" => Ok(HostArg::Cap(ResourceId::Stdout)),
            _ => Err(format!("arg {idx} expected cap:stdout, got '{raw}'")),
        },
        Type::Cap(ResourceId::Kv) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:kv" | "cap(kv)" | "kv" => Ok(HostArg::Cap(ResourceId::Kv)),
            _ => Err(format!("arg {idx} expected cap:kv, got '{raw}'")),
        },
        Type::Cap(ResourceId::Secret) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:secret" | "cap(secret)" | "secret" => Ok(HostArg::Cap(ResourceId::Secret)),
            _ => Err(format!("arg {idx} expected cap:secret, got '{raw}'")),
        },
        Type::Cap(ResourceId::Clock) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:clock" | "cap(clock)" | "clock" => Ok(HostArg::Cap(ResourceId::Clock)),
            _ => Err(format!("arg {idx} expected cap:clock, got '{raw}'")),
        },
        Type::Cap(ResourceId::Http) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:http" | "cap(http)" | "http" => Ok(HostArg::Cap(ResourceId::Http)),
            _ => Err(format!("arg {idx} expected cap:http, got '{raw}'")),
        },
        Type::Cap(ResourceId::Mono) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:mono" | "cap(mono)" | "mono" => Ok(HostArg::Cap(ResourceId::Mono)),
            _ => Err(format!("arg {idx} expected cap:mono, got '{raw}'")),
        },
        Type::Cap(ResourceId::Stdin) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:stdin" | "cap(stdin)" | "stdin" => Ok(HostArg::Cap(ResourceId::Stdin)),
            _ => Err(format!("arg {idx} expected cap:stdin, got '{raw}'")),
        },
        Type::Cap(ResourceId::Stderr) => match raw.trim().to_ascii_lowercase().as_str() {
            "cap:stderr" | "cap(stderr)" | "stderr" => Ok(HostArg::Cap(ResourceId::Stderr)),
            _ => Err(format!("arg {idx} expected cap:stderr, got '{raw}'")),
        },
        Type::Sum(_) => Err(format!(
            "arg {idx}: sum type CLI arguments are not supported directly (got '{raw}')"
        )),
    }
}

fn format_host_result(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => format!("I64({v})"),
        HostResult::Bool(b) => format!("Bool({b})"),
        HostResult::Str(s) => format!("Str({s:?})"),
        HostResult::Bytes(b) => format!("Bytes(#x\"{}\")", format_hex_bytes(b)),
        HostResult::Cap(ResourceId::Stdout) => "Cap(Stdout)".to_string(),
        HostResult::Cap(ResourceId::Kv) => "Cap(Kv)".to_string(),
        HostResult::Cap(ResourceId::Secret) => "Cap(Secret)".to_string(),
        HostResult::Cap(ResourceId::Clock) => "Cap(Clock)".to_string(),
        HostResult::Cap(ResourceId::Http) => "Cap(Http)".to_string(),
        HostResult::Cap(ResourceId::Mono) => "Cap(Mono)".to_string(),
        HostResult::Cap(ResourceId::Stdin) => "Cap(Stdin)".to_string(),
        HostResult::Cap(ResourceId::Stderr) => "Cap(Stderr)".to_string(),
        HostResult::Sum { tag, fields, .. } => {
            let inner: Vec<String> = fields.iter().map(format_host_result).collect();
            format!("Sum({tag}, [{}])", inner.join(", "))
        }
    }
}

fn format_host_results(results: &[HostResult]) -> Vec<String> {
    results.iter().map(format_host_result).collect()
}

fn format_effects_compact(effects: EffectMask) -> String {
    let mut flags = Vec::new();
    if effects.contains(EffectMask::IO) {
        flags.push("io");
    }
    if effects.contains(EffectMask::KV) {
        flags.push("kv");
    }
    if effects.contains(EffectMask::SECRET) {
        flags.push("secret");
    }
    if effects.contains(EffectMask::CLOCK) {
        flags.push("clock");
    }
    if effects.contains(EffectMask::HTTP) {
        flags.push("http");
    }
    format!("[{}]", flags.join(" "))
}

fn format_type_compact(ty: &Type) -> String {
    match ty {
        Type::I64 => "i64".to_string(),
        Type::Bool => "bool".to_string(),
        Type::Str => "str".to_string(),
        Type::Bytes => "bytes".to_string(),
        Type::Cap(ResourceId::Stdout) => "cap:stdout".to_string(),
        Type::Cap(ResourceId::Kv) => "cap:kv".to_string(),
        Type::Cap(ResourceId::Secret) => "cap:secret".to_string(),
        Type::Cap(ResourceId::Clock) => "cap:clock".to_string(),
        Type::Cap(ResourceId::Http) => "cap:http".to_string(),
        Type::Cap(ResourceId::Mono) => "cap:mono".to_string(),
        Type::Cap(ResourceId::Stdin) => "cap:stdin".to_string(),
        Type::Cap(ResourceId::Stderr) => "cap:stderr".to_string(),
        Type::Sum(variants) => {
            let parts: Vec<String> = variants
                .iter()
                .map(|fields| {
                    let inner: Vec<String> = fields.iter().map(format_type_compact).collect();
                    format!("({})", inner.join(" "))
                })
                .collect();
            format!("(sum {})", parts.join(" "))
        }
    }
}

fn format_src_compact(src: SrcPort) -> String {
    match src {
        SrcPort::RegionArg(r, i) => format!("r{}.a{}", r.0, i),
        SrcPort::NodeOut(n, p) => format!("n{}.{}", n.0, p),
    }
}

fn format_dst_compact(dst: DstPort) -> String {
    match dst {
        DstPort::NodeIn(n, p) => format!("n{}.in{}", n.0, p),
        DstPort::RegionResult(r, p) => format!("r{}.res{}", r.0, p),
    }
}

fn format_legal_sources_compact(ls: &LegalSources) -> String {
    let in_s: Vec<String> = ls.in_region.iter().copied().map(format_src_compact).collect();
    let out_s: Vec<String> = ls
        .capture_outer
        .iter()
        .copied()
        .map(format_src_compact)
        .collect();
    format!("in=[{}] outer=[{}]", in_s.join(", "), out_s.join(", "))
}

fn emit_compact_session(
    editor: &Editor,
    outcome: &str,
    hash: Option<&str>,
    telemetry: &SessionTelemetry,
    include_sexpr: bool,
) {
    if outcome == "committed" {
        if let Some(h) = hash {
            println!(
                "ok committed hash={h} ops={}/{} rejects={}",
                telemetry.accepted, telemetry.attempts, telemetry.rejected
            );
            return;
        }
    }

    println!(
        "ok {outcome} ops={}/{} rejects={}",
        telemetry.accepted, telemetry.attempts, telemetry.rejected
    );
    if include_sexpr {
        println!("{}", print_program(editor.program()));
    }

    let holes = editor.open_holes();
    if holes.is_empty() {
        println!("holes: none");
    } else {
        println!("holes ({}):", holes.len());
        for (hid, ty, dst) in holes {
            let ls = editor.legal_sources(dst);
            println!(
                "  ?h{} : {} @ {}  {}",
                hid.0,
                format_type_compact(&ty),
                format_dst_compact(dst),
                format_legal_sources_compact(&ls)
            );
        }
    }

    let obs = editor.open_linear_obligations();
    if !obs.is_empty() {
        let items: Vec<String> = obs
            .into_iter()
            .map(|(src, res)| {
                format!(
                    "{} : {}",
                    format_src_compact(src),
                    format_type_compact(&Type::Cap(res))
                )
            })
            .collect();
        println!("linear_obligations: {}", items.join(", "));
    }
}

fn format_compact_rejection(rej: &EditRejection) -> String {
    match &rej.legal_sources {
        Some(ls) => format!("{} ({})", rej.reason, format_legal_sources_compact(ls)),
        None => rej.reason.clone(),
    }
}

fn cmd_session(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("help") | Some("--help") | Some("-h") => {
            println!("{}", session_help());
            Ok(())
        }
        Some("new") => {
            let compact = args[1..].iter().any(|a| a == "--compact");
            let pos: Vec<&String> = args[1..].iter().filter(|a| *a != "--compact").collect();
            let file = pos.first().copied().ok_or_else(session_help)?;
            let eff = parse_effect_flag(pos.get(1).copied().ok_or_else(session_help)?)?;
            let arg_types = parse_type_csv(pos.get(2).copied().ok_or_else(session_help)?)?;
            let res_types = parse_type_csv(pos.get(3).copied().ok_or_else(session_help)?)?;

            let editor = Editor::new(eff, arg_types, res_types);
            let session = SessionFile::from_editor(editor);
            save_session(file, &session)?;
            if compact {
                emit_compact_session(&session.editor, "new", None, &session.telemetry(), true);
                Ok(())
            } else {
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
        }
        Some("from-demo") => {
            let compact = args[1..].iter().any(|a| a == "--compact");
            let pos: Vec<&String> = args[1..].iter().filter(|a| *a != "--compact").collect();
            let file = pos.first().copied().ok_or_else(session_help)?;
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
            if compact {
                emit_compact_session(
                    &session.editor,
                    "from_demo",
                    None,
                    &session.telemetry(),
                    true,
                );
                Ok(())
            } else {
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
        }
        Some("show") => {
            let verbose = args[1..].iter().any(|a| a == "--verbose");
            let compact = args[1..].iter().any(|a| a == "--compact");
            let pos: Vec<&String> = args[1..]
                .iter()
                .filter(|a| *a != "--verbose" && *a != "--compact")
                .collect();
            let file = pos.first().copied().ok_or_else(session_help)?;
            let session = load_session(file)?;
            if compact {
                emit_compact_session(&session.editor, "show", None, &session.telemetry(), true);
                Ok(())
            } else {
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
        }
        Some("apply") => {
            let verbose = args[1..].iter().any(|a| a == "--verbose");
            let compact = args[1..].iter().any(|a| a == "--compact");
            let pos: Vec<&String> = args[1..]
                .iter()
                .filter(|a| *a != "--verbose" && *a != "--compact")
                .collect();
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
            if compact {
                if let Some(rej) = rejection {
                    return Err(format!("rejected: {}", format_compact_rejection(&rej)));
                }
                emit_compact_session(
                    &session.editor,
                    outcome,
                    hash.as_deref(),
                    &session.telemetry(),
                    verbose,
                );
                Ok(())
            } else {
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
        }
        Some("apply-batch") => {
            let mut verbose = false;
            let mut compact = false;
            let mut script_file: Option<String> = None;
            let mut pos: Vec<&str> = Vec::new();
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--verbose" => {
                        verbose = true;
                        i += 1;
                    }
                    "--compact" => {
                        compact = true;
                        i += 1;
                    }
                    "--file" => {
                        let p = args
                            .get(i + 1)
                            .ok_or_else(|| "--file requires a script path".to_string())?;
                        script_file = Some(p.clone());
                        i += 2;
                    }
                    other => {
                        pos.push(other);
                        i += 1;
                    }
                }
            }

            let file = *pos.first().ok_or_else(session_help)?;
            let script = if let Some(path) = script_file {
                fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read batch script '{path}': {e}"))?
            } else if let Some(&arg1) = pos.get(1) {
                if arg1 == "-" {
                    let mut buf = String::new();
                    io::stdin()
                        .read_to_string(&mut buf)
                        .map_err(|e| format!("failed to read batch script from stdin: {e}"))?;
                    buf
                } else {
                    arg1.to_string()
                }
            } else {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read batch script from stdin: {e}"))?;
                buf
            };

            let mut session = load_session(file)?;
            match apply_batch_script(&mut session.editor, &script) {
                Ok(report) => {
                    let count = report.ops_applied.len();
                    session.attempts += count;
                    session.accepted += count;
                    for op in &report.ops_applied {
                        if matches!(op, EditOp::Rollback { .. }) {
                            session.rollbacks += 1;
                        }
                    }
                    session.ops.extend(report.ops_applied);
                    save_session(file, &session)?;

                    let (outcome, hash) = match report.committed {
                        Some(c) => ("committed", Some(c.hash_hex())),
                        None => ("edited", None),
                    };
                    if compact {
                        let has_open = !session.editor.open_holes().is_empty();
                        emit_compact_session(
                            &session.editor,
                            outcome,
                            hash.as_deref(),
                            &session.telemetry(),
                            has_open || verbose,
                        );
                        Ok(())
                    } else {
                        emit_snapshot(&build_snapshot(
                            &session.editor,
                            true,
                            outcome,
                            None,
                            hash,
                            Some(session.telemetry()),
                            verbose,
                        ))
                    }
                }
                Err(BatchError {
                    line,
                    raw_line,
                    rejection,
                }) => {
                    session.attempts += 1;
                    session.rejected += 1;
                    session
                        .rejections
                        .push(format!("line {line}: {}", rejection.reason));
                    save_session(file, &session)?;
                    if !compact {
                        let rej_val = (*rejection).clone();
                        let _ = emit_snapshot(&build_snapshot(
                            &session.editor,
                            false,
                            "rejected",
                            Some(rej_val),
                            None,
                            Some(session.telemetry()),
                            verbose,
                        ));
                        return Err(format!("batch rejected at line {line}: {}", rejection.reason));
                    }
                    Err(format!(
                        "batch rejected at line {line} ({raw_line}): {}",
                        format_compact_rejection(&rejection)
                    ))
                }
            }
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
                .map(|(i, (raw, ty))| parse_host_arg(raw, ty, i))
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
            let mut compact = false;
            let mut i = 1;
            while i < pos.len() {
                if pos[i] == "--name" {
                    let n = pos
                        .get(i + 1)
                        .ok_or_else(|| "--name requires a name".to_string())?;
                    name = Some(n.as_str());
                    i += 2;
                } else if pos[i] == "--compact" {
                    compact = true;
                    i += 1;
                } else if file.is_none() {
                    file = Some(pos[i].as_str());
                    i += 1;
                } else {
                    return Err(store_help());
                }
            }
            let file = file.ok_or_else(store_help)?;
            let src = if file == "-" {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read S-expr from stdin: {e}"))?;
                buf
            } else {
                fs::read_to_string(file).map_err(|e| format!("failed to read '{file}': {e}"))?
            };
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let prog = parse_program_with_resolver(&src, Some(&store)).map_err(|e| e.to_string())?;
            let committed = canonicalize_and_hash(&prog).map_err(|e| e.to_string())?;
            let hash = store.put(&committed).map_err(|e| e.to_string())?;
            if let Some(name_str) = name {
                store.bind_name(name_str, hash).map_err(|e| e.to_string())?;
            }

            if compact {
                println!(
                    "ok {} {} {}",
                    name.unwrap_or("-"),
                    &hash.to_hex()[..12],
                    format_effects_compact(committed.derived_effects)
                );
            } else {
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
            }
            Ok(())
        }
        Some("list") => {
            let compact = pos[1..].iter().any(|a| a == "--compact");
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            if compact {
                let rows = store.describe_manifest().map_err(|e| e.to_string())?;
                if rows.is_empty() {
                    println!("(empty store)");
                } else {
                    for (name, hash, eff, deps) in rows {
                        println!(
                            "{name:<16}  {}  {:<7}  deps=[{}]",
                            &hash.to_hex()[..12],
                            format_effects_compact(eff),
                            deps.join(", ")
                        );
                    }
                }
            } else {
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
            }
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
                .map(|(i, (raw, ty))| parse_host_arg(raw, ty, i))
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
            let mut use_all = false;
            let mut pattern: Option<String> = None;
            let mut only_compatible = false;
            let mut compact = false;
            let mut rem: Vec<&str> = Vec::new();
            let mut i = 1usize;
            while i < pos.len() {
                match pos[i].as_str() {
                    "--all" => {
                        use_all = true;
                        i += 1;
                    }
                    "--match" => {
                        let pat = pos
                            .get(i + 1)
                            .ok_or_else(|| "--match requires a wildcard pattern".to_string())?;
                        pattern = Some(pat.clone());
                        i += 2;
                    }
                    "--only-compatible" => {
                        only_compatible = true;
                        i += 1;
                    }
                    "--compact" => {
                        compact = true;
                        i += 1;
                    }
                    other => {
                        rem.push(other);
                        i += 1;
                    }
                }
            }

            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            if use_all || pattern.is_some() {
                if use_all && pattern.is_some() {
                    return Err("cannot combine --all and --match".to_string());
                }
                let old_ref = rem.first().copied().ok_or_else(store_help)?;
                let new_ref = rem.get(1).copied().ok_or_else(store_help)?;
                if rem.len() > 2 {
                    return Err(store_help());
                }
                let old_hash = store.resolve_name(old_ref).map_err(|e| e.to_string())?;
                let new_hash = store.resolve_name(new_ref).map_err(|e| e.to_string())?;
                let report = store
                    .propagate_many(pattern.as_deref(), old_hash, new_hash, only_compatible)
                    .map_err(|e| e.to_string())?;

                if compact {
                    let prop_items: Vec<String> = report
                        .propagated
                        .iter()
                        .map(|(n, h)| format!("{n}->{}", &h.to_hex()[..12]))
                        .collect();
                    println!(
                        "propagated ({}): {}",
                        report.propagated.len(),
                        if prop_items.is_empty() {
                            "none".to_string()
                        } else {
                            prop_items.join(", ")
                        }
                    );
                    if !report.rejected.is_empty() {
                        let rej_items: Vec<String> = report
                            .rejected
                            .iter()
                            .map(|(n, reason)| {
                                let short = reason
                                    .strip_prefix("propagation rejected: ")
                                    .unwrap_or(reason);
                                format!("{n} [{short}]")
                            })
                            .collect();
                        println!(
                            "rejected ({}): {}",
                            report.rejected.len(),
                            rej_items.join(", ")
                        );
                    }
                    if !report.skipped.is_empty() {
                        println!(
                            "skipped ({}): {}",
                            report.skipped.len(),
                            report.skipped.join(", ")
                        );
                    }
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                    );
                }
                Ok(())
            } else {
                let caller = rem.first().copied().ok_or_else(store_help)?;
                let old_ref = rem.get(1).copied().ok_or_else(store_help)?;
                let new_ref = rem.get(2).copied().ok_or_else(store_help)?;
                if rem.len() > 3 {
                    return Err(store_help());
                }
                let old_hash = store.resolve_name(old_ref).map_err(|e| e.to_string())?;
                let new_hash = store.resolve_name(new_ref).map_err(|e| e.to_string())?;
                let updated = store
                    .propagate(caller, old_hash, new_hash)
                    .map_err(|e| e.to_string())?;
                if compact {
                    println!("ok {caller} {}", &updated.hash_hex()[..12]);
                } else {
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
                }
                Ok(())
            }
        }
        Some("migrate") => {
            let mut compact = false;
            for arg in &pos[1..] {
                if arg == "--compact" {
                    compact = true;
                } else {
                    return Err(store_help());
                }
            }
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let report = store.migrate().map_err(|e| e.to_string())?;
            if compact {
                println!(
                    "ok v{}->v{} objects={} names={}",
                    report.from_version,
                    report.to_version,
                    report.objects_migrated,
                    report.names_updated
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            }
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

fn load_target_and_resolver(
    target: &str,
    store_dir: Option<&Path>,
) -> Result<(CommittedProgram, Option<Store>), String> {
    let store = match store_dir {
        Some(dir) => Some(Store::open(dir).map_err(|e| e.to_string())?),
        None => None,
    };

    if target == "demo" {
        let trace = hello_loop_trace();
        let (_ed, committed) = Editor::replay_trace(&trace)
            .map_err(|rej| format!("demo replay failed: {}", rej.reason))?;
        return Ok((committed, store));
    }

    if let Some(ref st) = store {
        if !Path::new(target).exists() {
            if let Ok(hash) = st.resolve_name(target) {
                let committed = st.get(hash).map_err(|e| e.to_string())?;
                return Ok((committed, store));
            }
        }
    }

    let src =
        fs::read_to_string(target).map_err(|e| format!("failed to read '{target}': {e}"))?;
    let prog = parse_program_with_resolver(
        &src,
        store.as_ref().map(|s| s as &dyn CallTargetResolver),
    )
    .map_err(|e| e.to_string())?;
    let committed = canonicalize_and_hash(&prog).map_err(|e| e.to_string())?;
    Ok((committed, store))
}

fn split_optional_store(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>), String> {
    let mut store_dir = None;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--store" {
            let dir = args
                .get(i + 1)
                .ok_or_else(|| "--store requires a directory path".to_string())?;
            store_dir = Some(PathBuf::from(dir));
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    Ok((store_dir, rest))
}

fn cmd_bytecode(args: &[String]) -> Result<(), String> {
    let (store_dir, rest) = split_optional_store(args)?;
    let target = rest
        .first()
        .ok_or_else(|| "usage: binaric bytecode <file.sexpr|demo> [--store <dir>] [--run <args...>]".to_string())?;

    let (committed, store_opt) = load_target_and_resolver(target, store_dir.as_deref())?;
    let image = compile_to_bytecode(&committed);
    let exec_bytes = image.to_exec_bytes();
    let full_bytes = image.to_bytes();

    let run_pos = rest.iter().position(|a| a == "--run");
    if let Some(idx) = run_pos {
        let raw_args = &rest[idx + 1..];
        if raw_args.len() != image.arg_types.len() {
            return Err(format!(
                "program expects {} argument(s) ({:?}), got {}",
                image.arg_types.len(),
                image.arg_types,
                raw_args.len()
            ));
        }
        let host_args = raw_args
            .iter()
            .zip(image.arg_types.iter())
            .enumerate()
            .map(|(i, (raw, ty))| parse_host_arg(raw, ty, i))
            .collect::<Result<Vec<_>, _>>()?;
        let resolver: &dyn SubgraphResolver = match &store_opt {
            Some(st) => st,
            None => &EmptyResolver,
        };
        let mut host = RecordingHost::default();
        let results = vm_exec(&image, host_args, &mut host, resolver, DEFAULT_FUEL)
            .map_err(|e| format!("{e}"))?;

        #[derive(Serialize)]
        struct BytecodeRunOut {
            hash: String,
            exec_bytes: usize,
            full_bytes_with_sourcemap: usize,
            num_instrs: usize,
            num_regs: u16,
            stdout: Vec<String>,
            kv: BTreeMap<String, i64>,
            results: Vec<String>,
        }
        let out = BytecodeRunOut {
            hash: committed.hash_hex(),
            exec_bytes: exec_bytes.len(),
            full_bytes_with_sourcemap: full_bytes.len(),
            num_instrs: image.code.len(),
            num_regs: image.num_regs,
            stdout: host.lines,
            kv: host.kv,
            results: format_host_results(&results),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        #[derive(Serialize)]
        struct BytecodeOut {
            hash: String,
            exec_bytes: usize,
            full_bytes_with_sourcemap: usize,
            num_instrs: usize,
            num_regs: u16,
        }
        let out = BytecodeOut {
            hash: committed.hash_hex(),
            exec_bytes: exec_bytes.len(),
            full_bytes_with_sourcemap: full_bytes.len(),
            num_instrs: image.code.len(),
            num_regs: image.num_regs,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    }
    Ok(())
}

fn cmd_emit_ll(args: &[String]) -> Result<(), String> {
    let (store_dir, rest) = split_optional_store(args)?;
    let target = rest
        .first()
        .ok_or_else(|| "usage: binaric emit-ll <file.sexpr|demo> [--store <dir>]".to_string())?;
    let (committed, store_opt) = load_target_and_resolver(target, store_dir.as_deref())?;
    let resolver: &dyn SubgraphResolver = match &store_opt {
        Some(st) => st,
        None => &EmptyResolver,
    };
    let module = emit_llvm_module(&committed, resolver).map_err(|e| e.to_string())?;
    print!("{}", module.ir_text);
    Ok(())
}

fn cmd_compile(args: &[String]) -> Result<(), String> {
    let (store_dir, rest) = split_optional_store(args)?;
    let mut target: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "-o" {
            let p = rest
                .get(i + 1)
                .ok_or_else(|| "-o requires an output path".to_string())?;
            out_path = Some(p.as_str());
            i += 2;
        } else if target.is_none() {
            target = Some(rest[i].as_str());
            i += 1;
        } else {
            return Err("usage: binaric compile <file.sexpr|demo> -o <out_bin> [--store <dir>]".to_string());
        }
    }

    let target = target
        .ok_or_else(|| "usage: binaric compile <file.sexpr|demo> -o <out_bin> [--store <dir>]".to_string())?;
    let out_path = out_path
        .ok_or_else(|| "usage: binaric compile <file.sexpr|demo> -o <out_bin> [--store <dir>]".to_string())?;

    let (committed, store_opt) = load_target_and_resolver(target, store_dir.as_deref())?;
    let resolver: &dyn SubgraphResolver = match &store_opt {
        Some(st) => st,
        None => &EmptyResolver,
    };
    let report =
        compile_to_native(&committed, resolver, Path::new(out_path)).map_err(|e| e.to_string())?;

    #[derive(Serialize)]
    struct CompileReportJson {
        root_hash: String,
        output_path: String,
        ir_lines: usize,
        binary_bytes: u64,
        functions_compiled: usize,
    }
    let json_out = CompileReportJson {
        root_hash: report.root_hash.to_hex(),
        output_path: report.output_path.display().to_string(),
        ir_lines: report.ir_lines,
        binary_bytes: report.binary_bytes,
        functions_compiled: report.functions_compiled,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json_out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn format_combined_output(stdout_lines: &[String], results: &[HostResult]) -> String {
    let mut lines = stdout_lines.to_vec();
    for r in results {
        match r {
            HostResult::Cap(_) => {}
            other => lines.push(format_host_result_cli(other)),
        }
    }
    lines.join("\n")
}

fn format_host_result_cli(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => v.to_string(),
        HostResult::Bool(b) => b.to_string(),
        HostResult::Str(s) => s.clone(),
        HostResult::Bytes(b) => format!("#x\"{}\"", format_hex_bytes(b)),
        HostResult::Cap(res) => format!("(cap {res:?})"),
        HostResult::Sum { tag, fields, .. } => {
            if fields.is_empty() {
                format!("(sum {tag})")
            } else {
                let parts: Vec<String> = fields.iter().map(format_host_result_cli).collect();
                format!("(sum {tag} {})", parts.join(" "))
            }
        }
    }
}

fn cmd_bench_backends() -> Result<(), String> {
    let tmp_dir = std::env::temp_dir().join(format!("binaric_bench_backends_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let store = Store::open(&tmp_dir).map_err(|e| e.to_string())?;

    // 1. hello_loop
    let trace = hello_loop_trace();
    let (_ed, hello_prog) = Editor::replay_trace(&trace)
        .map_err(|rej| format!("hello_loop replay failed: {}", rej.reason))?;

    // 2. sum_to_n
    let sum_src = r#"(program [] ((%n i64)) -> (i64)
  (%zero (const i64 0))
  (%pos (prim lt %zero %n))
  (%res
    (gamma %pos ((%g_n i64 %n)) -> (i64)
      (branch false ((%f_n i64)) -> (i64)
        (%z (const i64 0))
        (results %z))
      (branch true ((%t_n i64)) -> (i64)
        (%acc0 (const i64 0))
        ((%out_n %out_acc)
          (theta ((%l_n i64 %t_n) (%l_acc i64 %acc0))
            (%z0 (const i64 0))
            (%one (const i64 1))
            (%next_n (prim sub %l_n %one))
            (%cont (prim lt %z0 %next_n))
            (%next_acc (prim add %l_acc %l_n))
            (results %cont %next_n %next_acc)))
        (results %out_acc))))
  (results %res))"#;
    let sum_prog = canonicalize_and_hash(&parse_program(sum_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;

    // 3. Multi-subgraph cloud handler + bump_counter
    let bump_src = r#"(program [kv] ((%kv (cap kv)) (%key str)) -> ((cap kv) i64)
  ((%kv1 %cur) (bedrock kv_get %kv %key))
  (%one (const i64 1))
  (%next (prim add %cur %one))
  (%kv2 (bedrock kv_put %kv1 %key %next))
  (results %kv2 %next))"#;
    let bump_prog = canonicalize_and_hash(&parse_program(bump_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let bump_hash = store.put(&bump_prog).map_err(|e| e.to_string())?;

    let req_src = format!(
        r#"(program [io kv] ((%out (cap stdout)) (%kv (cap kv)) (%key str)) -> ((cap stdout) (cap kv) i64)
  ((%kv1 %cnt) (call #{} [kv] ((cap kv) str) -> ((cap kv) i64) %kv %key))
  (%one (const i64 1))
  (%is_repeat (prim lt %one %cnt))
  (%out1
    (gamma %is_repeat ((%g_out (cap stdout) %out)) -> ((cap stdout))
      (branch false ((%f_out (cap stdout))) -> ((cap stdout))
        (%m0 (const str "first"))
        (%w0 (bedrock stdout_write %f_out %m0))
        (results %w0))
      (branch true ((%t_out (cap stdout))) -> ((cap stdout))
        (%m1 (const str "repeat"))
        (%w1 (bedrock stdout_write %t_out %m1))
        (results %w1))))
  (results %out1 %kv1 %cnt))"#,
        bump_hash.to_hex()
    );
    let req_prog = canonicalize_and_hash(&parse_program(&req_src).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    store.put(&req_prog).map_err(|e| e.to_string())?;

    struct BenchCase<'a> {
        name: &'a str,
        prog: &'a CommittedProgram,
        cases: Vec<(Vec<HostArg>, Vec<&'a str>)>,
    }

    let cases = vec![
        BenchCase {
            name: "hello_loop",
            prog: &hello_prog,
            cases: vec![
                (
                    vec![HostArg::I64(0), HostArg::Cap(ResourceId::Stdout)],
                    vec!["0"],
                ),
                (
                    vec![HostArg::I64(3), HostArg::Cap(ResourceId::Stdout)],
                    vec!["3"],
                ),
            ],
        },
        BenchCase {
            name: "sum_to_n",
            prog: &sum_prog,
            cases: vec![
                (vec![HostArg::I64(0)], vec!["0"]),
                (vec![HostArg::I64(10)], vec!["10"]),
            ],
        },
        BenchCase {
            name: "handle_request",
            prog: &req_prog,
            cases: vec![(
                vec![
                    HostArg::Cap(ResourceId::Stdout),
                    HostArg::Cap(ResourceId::Kv),
                    HostArg::Str("hits".to_string()),
                ],
                vec!["hits"],
            )],
        },
    ];

    println!(
        "{:<16} {:>10} {:>10} {:>11} {:>14}",
        "Program", "BIRC(exec)", "BIRC(full)", "ELF(bytes)", "3-Way Match"
    );
    for bench in cases {
        let image = compile_to_bytecode(bench.prog);
        let exec_len = image.to_exec_bytes().len();
        let full_len = image.to_bytes().len();
        let elf_path = tmp_dir.join(format!("{}_native", bench.name));
        let native_rep =
            compile_to_native(bench.prog, &store, &elf_path).map_err(|e| e.to_string())?;

        for (host_args, cli_args) in bench.cases {
            let mut h_interp = RecordingHost::default();
            let r_interp =
                exec_with_resolver(bench.prog, host_args.clone(), &mut h_interp, &store, DEFAULT_FUEL)
                    .map_err(|e| e.to_string())?;
            let out_interp = format_combined_output(&h_interp.lines, &r_interp);

            let mut h_vm = RecordingHost::default();
            let r_vm = vm_exec(&image, host_args, &mut h_vm, &store, DEFAULT_FUEL)
                .map_err(|e| format!("{e}"))?;
            let out_vm = format_combined_output(&h_vm.lines, &r_vm);

            let native_out = Command::new(&elf_path)
                .args(&cli_args)
                .output()
                .map_err(|e| e.to_string())?;
            if !native_out.status.success() {
                return Err(format!(
                    "native binary '{}' failed: {}",
                    bench.name,
                    String::from_utf8_lossy(&native_out.stderr)
                ));
            }
            let out_native = String::from_utf8_lossy(&native_out.stdout)
                .trim_end_matches('\n')
                .to_string();

            if out_interp != out_vm || out_interp != out_native {
                return Err(format!(
                    "3-way mismatch on {}: interp={:?}, vm={:?}, native={:?}",
                    bench.name, out_interp, out_vm, out_native
                ));
            }
        }

        println!(
            "{:<16} {:>10} {:>10} {:>11} {:>14}",
            bench.name, exec_len, full_len, native_rep.binary_bytes, "PASS"
        );
    }

    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}

fn cloud_help() -> String {
    [
        "usage: binaric cloud <subcommand> [options]",
        "  init-demo [--store <dir>]",
        "      Initialize auth_check, bump_counter, format_hit_json, and api_handler (default store: .binaric)",
        "  audit <target> [--store <dir>] [--allow <effects>] [--deny <effects>]",
        "      Produce transitive CBOM attestation & enforce effect policies (default store: .binaric)",
        "  invoke <target> [--store <dir>] [--engine birc|interp] [--path <p>] [--query <k=v&...>]",
        "      [--api-key <k>] [--secret K=V]... [--clock-ms <ms>] [--allow <effects>] [--deny <effects>]",
        "  serve <target> [--store <dir>] [--host 127.0.0.1] [--port 8080] [--engine birc|interp]",
        "      [--secret K=V]... [--clock-ms <ms>] [--allow <effects>] [--deny <effects>] [--max-requests <n>]",
        "  demo",
        "      Run end-to-end CBOM policy audit, persistent KV/secret invocation, and 3-way equivalence",
    ]
    .join("\n")
}

#[allow(clippy::type_complexity)]
fn load_cloud_target(
    target: &str,
    store_dir: Option<&Path>,
) -> Result<
    (
        CommittedProgram,
        Option<String>,
        Option<Store>,
        BTreeMap<SubgraphHash, String>,
    ),
    String,
> {
    let effective_store = match store_dir {
        Some(dir) => Some(dir.to_path_buf()),
        None if target != "demo" && !Path::new(target).exists() && Path::new(".binaric").exists() => {
            Some(PathBuf::from(".binaric"))
        }
        None => None,
    };

    let (committed, store_opt) = load_target_and_resolver(target, effective_store.as_deref())?;
    let mut known_names = BTreeMap::new();
    if let Some(ref st) = store_opt {
        if let Ok(names) = st.list_names() {
            for (name, hash) in names {
                known_names.entry(hash).or_insert(name);
            }
        }
    }

    let root_name = if target != "demo" && !Path::new(target).exists() {
        Some(target.to_string())
    } else {
        known_names.get(&SubgraphHash(committed.hash)).cloned()
    };

    Ok((committed, root_name, store_opt, known_names))
}

fn parse_cloud_engine(raw: &str) -> Result<CloudEngine, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "birc" => Ok(CloudEngine::Birc),
        "interp" => Ok(CloudEngine::Interp),
        other => Err(format!("unknown cloud engine '{other}' (expected birc or interp)")),
    }
}

fn parse_secret_kv(raw: &str) -> Result<(String, String), String> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid --secret '{raw}' (expected KEY=VALUE)"))?;
    if k.is_empty() {
        return Err(format!("invalid --secret '{raw}': empty key"));
    }
    Ok((k.to_string(), v.to_string()))
}

fn format_cloud_combined(stdout_lines: &[String], http_response: Option<&(i64, String)>) -> String {
    let mut lines = stdout_lines.to_vec();
    if let Some((status, body)) = http_response {
        lines.push(format!("HTTP {status}"));
        lines.push(body.clone());
    }
    lines.join("\n")
}

fn cmd_cloud(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("help") | Some("--help") | Some("-h") => {
            println!("{}", cloud_help());
            Ok(())
        }
        Some("demo") => cmd_cloud_demo(),
        Some("init-demo") => {
            let (store_dir, rest) = split_optional_store(&args[1..])?;
            if !rest.is_empty() {
                return Err(format!("unexpected arguments to cloud init-demo: {}", rest.join(" ")));
            }
            let dir = store_dir.unwrap_or_else(|| PathBuf::from(".binaric"));
            let store = Store::open(&dir).map_err(|e| e.to_string())?;
            let hashes = init_cloud_demo_store(&store)?;

            #[derive(Serialize)]
            struct InitDemoOut {
                store: String,
                auth_check: String,
                bump_counter: String,
                format_hit_json: String,
                api_handler: String,
            }
            let out = InitDemoOut {
                store: dir.display().to_string(),
                auth_check: hashes.auth_check.to_hex(),
                bump_counter: hashes.bump_counter.to_hex(),
                format_hit_json: hashes.format_hit_json.to_hex(),
                api_handler: hashes.api_handler.to_hex(),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("audit") => {
            let (store_dir, rest) = split_optional_store(&args[1..])?;
            let mut target: Option<String> = None;
            let mut allow: Option<EffectMask> = None;
            let mut deny = EffectMask::PURE;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--allow" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--allow requires an effect list".to_string())?;
                        let mask = parse_effect_flag(raw)?;
                        allow = Some(allow.unwrap_or(EffectMask::PURE).union(mask));
                        i += 2;
                    }
                    "--deny" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--deny requires an effect list".to_string())?;
                        deny = deny.union(parse_effect_flag(raw)?);
                        i += 2;
                    }
                    flag if flag.starts_with("--") => {
                        return Err(format!("unknown option '{flag}' for cloud audit"));
                    }
                    pos if target.is_none() => {
                        target = Some(pos.to_string());
                        i += 1;
                    }
                    other => {
                        return Err(format!("unexpected positional argument '{other}' for cloud audit"));
                    }
                }
            }
            let target = target.ok_or_else(|| {
                "usage: binaric cloud audit <target> [--store <dir>] [--allow <effects>] [--deny <effects>]"
                    .to_string()
            })?;
            let (committed, root_name, store_opt, known_names) =
                load_cloud_target(&target, store_dir.as_deref())?;
            let resolver: &dyn SubgraphResolver = match &store_opt {
                Some(st) => st,
                None => &EmptyResolver,
            };
            let cbom = audit_cloud_function(
                &committed,
                root_name.as_deref(),
                resolver,
                Some(&known_names),
            )?;
            check_policy(&cbom, allow, deny)?;

            #[derive(Serialize)]
            struct AuditOut {
                policy: &'static str,
                combined_effects_names: Vec<String>,
                #[serde(flatten)]
                cbom: CloudCbom,
            }
            let out = AuditOut {
                policy: "PASS",
                combined_effects_names: format_effect_names(cbom.combined_effects),
                cbom,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("invoke") => {
            let (store_dir, rest) = split_optional_store(&args[1..])?;
            let mut target: Option<String> = None;
            let mut engine = CloudEngine::Birc;
            let mut path = "/".to_string();
            let mut query_raw = String::new();
            let mut api_key = String::new();
            let mut secrets = BTreeMap::new();
            let mut fixed_clock_ms: Option<i64> = None;
            let mut allow: Option<EffectMask> = None;
            let mut deny = EffectMask::PURE;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--engine" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--engine requires birc or interp".to_string())?;
                        engine = parse_cloud_engine(raw)?;
                        i += 2;
                    }
                    "--path" => {
                        path = rest
                            .get(i + 1)
                            .ok_or_else(|| "--path requires a path string".to_string())?
                            .clone();
                        i += 2;
                    }
                    "--query" => {
                        query_raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--query requires a query string".to_string())?
                            .clone();
                        i += 2;
                    }
                    "--api-key" => {
                        api_key = rest
                            .get(i + 1)
                            .ok_or_else(|| "--api-key requires a value".to_string())?
                            .clone();
                        i += 2;
                    }
                    "--secret" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--secret requires KEY=VALUE".to_string())?;
                        let (k, v) = parse_secret_kv(raw)?;
                        secrets.insert(k, v);
                        i += 2;
                    }
                    "--clock-ms" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--clock-ms requires an integer".to_string())?;
                        fixed_clock_ms = Some(
                            raw.parse::<i64>()
                                .map_err(|e| format!("invalid --clock-ms '{raw}': {e}"))?,
                        );
                        i += 2;
                    }
                    "--allow" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--allow requires an effect list".to_string())?;
                        let mask = parse_effect_flag(raw)?;
                        allow = Some(allow.unwrap_or(EffectMask::PURE).union(mask));
                        i += 2;
                    }
                    "--deny" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--deny requires an effect list".to_string())?;
                        deny = deny.union(parse_effect_flag(raw)?);
                        i += 2;
                    }
                    flag if flag.starts_with("--") => {
                        return Err(format!("unknown option '{flag}' for cloud invoke"));
                    }
                    pos if target.is_none() => {
                        target = Some(pos.to_string());
                        i += 1;
                    }
                    other => {
                        return Err(format!("unexpected positional argument '{other}' for cloud invoke"));
                    }
                }
            }

            let target = target.ok_or_else(|| {
                "usage: binaric cloud invoke <target> [--store <dir>] [--engine birc|interp] [--path <p>] [--query <k=v&...>] [--api-key <k>] [--secret K=V]... [--clock-ms <ms>]"
                    .to_string()
            })?;
            let (committed, root_name, store_opt, known_names) =
                load_cloud_target(&target, store_dir.as_deref())?;
            let resolver: &dyn SubgraphResolver = match &store_opt {
                Some(st) => st,
                None => &EmptyResolver,
            };
            let mut runtime = CloudRuntime::new(
                committed,
                root_name.as_deref(),
                resolver,
                Some(&known_names),
                engine,
                secrets,
                fixed_clock_ms,
            )?;
            check_policy(runtime.cbom(), allow, deny)?;

            let req = HttpRequest {
                method: "GET".to_string(),
                path,
                query: parse_query_string(&query_raw),
                api_key,
                body: String::new(),
            };
            let result = runtime.invoke(&req)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("serve") => {
            let (store_dir, rest) = split_optional_store(&args[1..])?;
            let mut target: Option<String> = None;
            let mut cfg = ServeConfig::default();

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--host" => {
                        cfg.host = rest
                            .get(i + 1)
                            .ok_or_else(|| "--host requires a bind host".to_string())?
                            .clone();
                        i += 2;
                    }
                    "--port" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--port requires a port number".to_string())?;
                        cfg.port = raw
                            .parse::<u16>()
                            .map_err(|e| format!("invalid --port '{raw}': {e}"))?;
                        i += 2;
                    }
                    "--engine" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--engine requires birc or interp".to_string())?;
                        cfg.engine = parse_cloud_engine(raw)?;
                        i += 2;
                    }
                    "--secret" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--secret requires KEY=VALUE".to_string())?;
                        let (k, v) = parse_secret_kv(raw)?;
                        cfg.secrets.insert(k, v);
                        i += 2;
                    }
                    "--clock-ms" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--clock-ms requires an integer".to_string())?;
                        cfg.fixed_clock_ms = Some(
                            raw.parse::<i64>()
                                .map_err(|e| format!("invalid --clock-ms '{raw}': {e}"))?,
                        );
                        i += 2;
                    }
                    "--allow" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--allow requires an effect list".to_string())?;
                        let mask = parse_effect_flag(raw)?;
                        cfg.allow = Some(cfg.allow.unwrap_or(EffectMask::PURE).union(mask));
                        i += 2;
                    }
                    "--deny" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--deny requires an effect list".to_string())?;
                        cfg.deny = cfg.deny.union(parse_effect_flag(raw)?);
                        i += 2;
                    }
                    "--max-requests" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--max-requests requires an integer".to_string())?;
                        cfg.max_requests = Some(
                            raw.parse::<usize>()
                                .map_err(|e| format!("invalid --max-requests '{raw}': {e}"))?,
                        );
                        i += 2;
                    }
                    flag if flag.starts_with("--") => {
                        return Err(format!("unknown option '{flag}' for cloud serve"));
                    }
                    pos if target.is_none() => {
                        target = Some(pos.to_string());
                        i += 1;
                    }
                    other => {
                        return Err(format!("unexpected positional argument '{other}' for cloud serve"));
                    }
                }
            }

            let target = target.ok_or_else(|| {
                "usage: binaric cloud serve <target> [--store <dir>] [--host 127.0.0.1] [--port 8080] [--engine birc|interp] [--secret K=V]... [--clock-ms <ms>] [--allow <effects>] [--deny <effects>] [--max-requests <n>]"
                    .to_string()
            })?;
            let (committed, root_name, store_opt, known_names) =
                load_cloud_target(&target, store_dir.as_deref())?;
            let resolver: &dyn SubgraphResolver = match &store_opt {
                Some(st) => st,
                None => &EmptyResolver,
            };
            serve_http(
                committed,
                root_name.as_deref(),
                resolver,
                Some(&known_names),
                cfg,
            )
        }
        Some(other) => Err(format!(
            "unknown cloud subcommand '{other}'\n{}",
            cloud_help()
        )),
    }
}

fn cmd_cloud_demo() -> Result<(), String> {
    let tmp_dir = std::env::temp_dir().join(format!("binaric_cloud_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let store = Store::open(&tmp_dir).map_err(|e| e.to_string())?;
    let hashes = init_cloud_demo_store(&store)?;

    let mut names_by_hash = BTreeMap::new();
    for (name, hash) in store.list_names().map_err(|e| e.to_string())? {
        names_by_hash.insert(hash, name);
    }

    let api_prog = store.get(hashes.api_handler).map_err(|e| e.to_string())?;
    let bump_prog = store.get(hashes.bump_counter).map_err(|e| e.to_string())?;
    let fmt_prog = store
        .get(hashes.format_hit_json)
        .map_err(|e| e.to_string())?;

    let api_cbom = audit_cloud_function(
        &api_prog,
        Some("api_handler"),
        &store,
        Some(&names_by_hash),
    )?;
    let bump_cbom = audit_cloud_function(
        &bump_prog,
        Some("bump_counter"),
        &store,
        Some(&names_by_hash),
    )?;
    let fmt_cbom = audit_cloud_function(
        &fmt_prog,
        Some("format_hit_json"),
        &store,
        Some(&names_by_hash),
    )?;

    if check_policy(&api_cbom, None, EffectMask::SECRET).is_ok() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err("expected api_handler to violate --deny secret".to_string());
    }
    check_policy(&fmt_cbom, Some(EffectMask::PURE), EffectMask::PURE)?;
    check_policy(&bump_cbom, None, EffectMask::SECRET)?;

    let fixed_ms = 1_700_000_000_000i64;
    let mut secrets = BTreeMap::new();
    secrets.insert("API_KEY".to_string(), "s3cr3t".to_string());

    let mut runtime = CloudRuntime::new(
        api_prog.clone(),
        Some("api_handler"),
        &store,
        Some(&names_by_hash),
        CloudEngine::Birc,
        secrets.clone(),
        Some(fixed_ms),
    )?;

    let r_health = runtime.invoke(&HttpRequest {
        method: "GET".to_string(),
        path: "/health".to_string(),
        ..Default::default()
    })?;
    if r_health.status != 200 || r_health.body != r#"{"status":"healthy"}"# {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!("unexpected /health response: {r_health:?}"));
    }

    let r_deny = runtime.invoke(&HttpRequest {
        method: "GET".to_string(),
        path: "/hit".to_string(),
        query: [("key".to_string(), "home".to_string())].into(),
        api_key: "wrong".to_string(),
        body: String::new(),
    })?;
    if r_deny.status != 401 {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!("expected 401 for bad api_key, got {r_deny:?}"));
    }

    let r_hit1 = runtime.invoke(&HttpRequest {
        method: "GET".to_string(),
        path: "/hit".to_string(),
        query: [("key".to_string(), "home".to_string())].into(),
        api_key: "s3cr3t".to_string(),
        body: String::new(),
    })?;
    if r_hit1.status != 200 || !r_hit1.body.contains("\"hits\":1") {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!("expected 200 hits=1, got {r_hit1:?}"));
    }

    let r_hit2 = runtime.invoke(&HttpRequest {
        method: "GET".to_string(),
        path: "/hit".to_string(),
        query: [("key".to_string(), "home".to_string())].into(),
        api_key: "s3cr3t".to_string(),
        body: String::new(),
    })?;
    if r_hit2.status != 200 || !r_hit2.body.contains("\"hits\":2") {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!("expected 200 hits=2, got {r_hit2:?}"));
    }

    // 3-way equivalence: RVSDG Interpreter == BIRC VM == LLVM 18 ELF
    let image = compile_to_bytecode(&api_prog);
    let elf_path = tmp_dir.join("api_handler_native");
    let native_rep = compile_to_native(&api_prog, &store, &elf_path).map_err(|e| e.to_string())?;

    let vectors = [
        ("/health", "home", ""),
        ("/hit", "home", "wrong"),
        ("/hit", "home", "s3cr3t"),
    ];
    for (path, key, api_key) in vectors {
        let host_args = vec![
            HostArg::Cap(ResourceId::Stdout),
            HostArg::Cap(ResourceId::Kv),
            HostArg::Cap(ResourceId::Secret),
            HostArg::Cap(ResourceId::Clock),
            HostArg::Cap(ResourceId::Http),
            HostArg::Str(path.to_string()),
            HostArg::Str(key.to_string()),
            HostArg::Str(api_key.to_string()),
        ];

        let mut h_interp = RecordingHost {
            secrets: secrets.clone(),
            clock_ms: fixed_ms,
            ..Default::default()
        };
        exec_with_resolver(&api_prog, host_args.clone(), &mut h_interp, &store, DEFAULT_FUEL)
            .map_err(|e| e.to_string())?;
        let out_interp = format_cloud_combined(&h_interp.lines, h_interp.http_response.as_ref());

        let mut h_vm = RecordingHost {
            secrets: secrets.clone(),
            clock_ms: fixed_ms,
            ..Default::default()
        };
        vm_exec(&image, host_args, &mut h_vm, &store, DEFAULT_FUEL).map_err(|e| format!("{e}"))?;
        let out_vm = format_cloud_combined(&h_vm.lines, h_vm.http_response.as_ref());

        let native_out = Command::new(&elf_path)
            .args([path, key, api_key])
            .env("BINARIC_SECRET_API_KEY", "s3cr3t")
            .env("BINARIC_CLOCK_MS", fixed_ms.to_string())
            .output()
            .map_err(|e| e.to_string())?;
        if !native_out.status.success() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!(
                "native api_handler failed: {}",
                String::from_utf8_lossy(&native_out.stderr)
            ));
        }
        let out_native = String::from_utf8_lossy(&native_out.stdout)
            .trim_end_matches('\n')
            .to_string();

        if out_interp != out_vm || out_interp != out_native {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!(
                "3-way mismatch on api_handler ({path}, {api_key}): interp={out_interp:?}, vm={out_vm:?}, native={out_native:?}"
            ));
        }
    }

    println!("=== Binaric Phase 3B Cloud Demo ===");
    println!(
        "api_handler hash={} subgraphs={} total_birc_exec_bytes={} elf_bytes={}",
        &api_cbom.root_hash.to_hex()[..12],
        api_cbom.subgraphs.len(),
        api_cbom.total_birc_exec_bytes,
        native_rep.binary_bytes
    );
    println!(
        "CBOM policy checks: api_handler --deny secret = REJECTED (expected) | format_hit_json --allow pure = PASS | bump_counter --deny secret = PASS"
    );
    println!(
        "Persistent BIRC invokes: /health -> {} | /hit(bad) -> {} | /hit#1 -> {} | /hit#2 -> {}",
        r_health.status, r_deny.status, r_hit1.body, r_hit2.body
    );
    println!("3-Way Match (Interp == BIRC VM == LLVM 18 ELF): PASS");

    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}
