//! Read-only stdio MCP discovery server. Stdout carries JSON-RPC only.

use crate::canon::{
    self, advisories_for_hash, cache_summary, inspect_entry, CanonSearchFilter, SyncRequest,
};
use crate::hash::canonicalize_and_hash;
use crate::interp::EmptyResolver;
use crate::llvm::check_native_lowerable;
use crate::sexpr::parse_program;
use crate::skill::{self, parse_effect_filter};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

const PROTOCOL_LATEST: &str = "2025-03-26";
const PROTOCOL_PREV: &str = "2024-11-05";

#[derive(Debug, Clone)]
struct McpConfig {
    cache: PathBuf,
    trust_dir: Option<PathBuf>,
    use_trust_store: bool,
    allow_sync: bool,
    project: Option<PathBuf>,
}

/// `binaric mcp ...`
pub fn run_cli(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "usage: binaric mcp [--cache <dir>] [--trust-dir <dir>] [--use-trust-store] [--offline] [--allow-sync] [--project <dir>]"
        );
        return Ok(());
    }
    let cfg = parse_args(args)?;
    serve(&cfg)
}

fn parse_args(args: &[String]) -> Result<McpConfig, String> {
    let mut cache = None;
    let mut trust_dir = None;
    let mut use_trust_store = false;
    let mut allow_sync = false;
    let mut project = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cache" => {
                cache = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--cache requires a directory".to_string())?,
                ));
                i += 2;
            }
            "--trust-dir" => {
                trust_dir =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--trust-dir requires a directory".to_string()
                    })?));
                i += 2;
            }
            "--use-trust-store" => {
                use_trust_store = true;
                i += 1;
            }
            "--offline" => {
                i += 1;
            }
            "--allow-sync" => {
                allow_sync = true;
                i += 1;
            }
            "--project" => {
                let dir = PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--project requires a directory".to_string())?,
                );
                let canon = dir
                    .canonicalize()
                    .map_err(|e| format!("--project '{}': {e}", dir.display()))?;
                project = Some(canon);
                i += 2;
            }
            other => return Err(format!("unknown option '{other}' for binaric mcp")),
        }
    }
    let cache = match cache {
        Some(path) => path,
        None => canon::default_cache_dir()?,
    };
    Ok(McpConfig {
        cache,
        trust_dir,
        use_trust_store,
        allow_sync,
        project,
    })
}

fn serve(cfg: &McpConfig) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("stdin: {e}"))?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(cfg, &msg),
            Err(e) => Some(error_obj(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(reply) = reply {
            let text = serde_json::to_string(&reply).map_err(|e| e.to_string())?;
            writeln!(stdout, "{text}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn handle(cfg: &McpConfig, msg: &Value) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id = msg.get("id").cloned();
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    if id.is_none() {
        if method == "notifications/initialized" || method.starts_with("notifications/") {
            return None;
        }
        return None;
    }
    let id = id.unwrap_or(Value::Null);
    match method {
        "initialize" => Some(result_obj(id, initialize(&params))),
        "ping" => Some(result_obj(id, json!({}))),
        "tools/list" => Some(result_obj(id, json!({ "tools": tool_list(cfg) }))),
        "tools/call" => Some(
            match tool_call(cfg, &params) {
                Ok(value) => result_obj(id, value),
                Err(err) => err,
            }
            .map_id(id_fallback(msg)),
        ),
        "resources/list" => Some(result_obj(id.clone(), resources_list())),
        "resources/read" => match resource_read(cfg, &params) {
            Ok(value) => Some(result_obj(id, value)),
            Err(message) => Some(error_obj(id, -32602, &message)),
        },
        _ => Some(error_obj(
            id,
            -32601,
            &format!("method not found: {method}"),
        )),
    }
}

trait MapId {
    fn map_id(self, id: Value) -> Value;
}

impl MapId for Value {
    fn map_id(mut self, id: Value) -> Value {
        if let Some(obj) = self.as_object_mut() {
            obj.insert("id".to_string(), id);
        }
        self
    }
}

fn id_fallback(msg: &Value) -> Value {
    msg.get("id").cloned().unwrap_or(Value::Null)
}

fn initialize(params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(PROTOCOL_LATEST);
    let version = if requested == PROTOCOL_PREV || requested == PROTOCOL_LATEST {
        requested
    } else {
        PROTOCOL_LATEST
    };
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {}, "resources": {} },
        "serverInfo": { "name": "binaric", "version": crate::VERSION }
    })
}

fn tool(name: &str, description: &str, schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema
    })
}

fn tool_list(cfg: &McpConfig) -> Vec<Value> {
    let mut tools = vec![
        tool(
            "canon_search",
            "Search the local Canon cache. Hides retracted, security, and critical cells by default.",
            json!({"type":"object","properties":{
                "query":{"type":"string"},
                "pure":{"type":"boolean"},
                "include_advised":{"type":"boolean"},
                "trusted_only":{"type":"boolean"},
                "limit":{"type":"integer"},
                "name":{"type":"string"},
                "license":{"type":"string"},
                "author":{"type":"string"},
                "effects":{"type":"array","items":{"type":"string"}},
                "args":{"type":"string"},
                "results":{"type":"string"},
                "caps":{"type":"array","items":{"type":"string"}}
            }}),
        ),
        tool(
            "canon_inspect",
            "Inspect one Canon cell by name, core hash, or selector.",
            json!({"type":"object","properties":{"selector":{"type":"string"}},"required":["selector"]}),
        ),
        tool(
            "canon_advisories",
            "Advisories and retractions for a 64-hex cell core_hash.",
            json!({"type":"object","properties":{"core_hash":{"type":"string"}},"required":["core_hash"]}),
        ),
        tool(
            "binaric_skill",
            "Skill lookup: op, topic, compact card, and effect filter.",
            json!({"type":"object","properties":{
                "op":{"type":"string"},
                "topic":{"type":"string"},
                "compact":{"type":"boolean"},
                "effects":{"type":"string"}
            }}),
        ),
        tool(
            "binaric_check",
            "Check in-memory .sexpr source. native:true also reports the first op that cannot lower.",
            json!({"type":"object","properties":{
                "source":{"type":"string"},
                "native":{"type":"boolean"}
            },"required":["source"]}),
        ),
    ];
    if cfg.allow_sync {
        tools.push(tool(
            "canon_sync",
            "Sync the local Canon cache from configured sources.",
            json!({"type":"object","properties":{}}),
        ));
    }
    if cfg.project.is_some() {
        tools.push(tool(
            "canon_pin",
            "Pin a Canon selector into the --project binaric.json.",
            json!({"type":"object","properties":{"selector":{"type":"string"}},"required":["selector"]}),
        ));
    }
    tools
}

fn tool_call(cfg: &McpConfig, params: &Value) -> Result<Value, Value> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| error_obj(Value::Null, -32602, "tools/call requires name"))?;
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let outcome = match name {
        "canon_search" => canon_search_tool(cfg, &args),
        "canon_inspect" => canon_inspect_tool(cfg, &args),
        "canon_advisories" => canon_advisories_tool(cfg, &args),
        "binaric_skill" => skill_tool(&args),
        "binaric_check" => check_tool(&args),
        "canon_sync" => {
            if !cfg.allow_sync {
                Err("canon_sync is refused; start binaric mcp with --allow-sync".to_string())
            } else {
                canon::sync_cache(&cfg.cache, &SyncRequest::default())
                    .and_then(|report| serde_json::to_value(report).map_err(|e| e.to_string()))
            }
        }
        "canon_pin" => pin_tool(cfg, &args),
        other => Err(format!("unknown tool '{other}'")),
    };
    match outcome {
        Ok(value) => Ok(tool_text(value, false)),
        Err(message) => Ok(tool_text(json!({ "error": message }), true)),
    }
}

fn tool_text(value: Value, is_error: bool) -> Value {
    let text = serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn ring(cfg: &McpConfig) -> Result<crate::trust::TrustRing, String> {
    canon::load_trust_ring(cfg.trust_dir.as_deref(), cfg.use_trust_store)
}

fn canon_search_tool(cfg: &McpConfig, args: &Value) -> Result<Value, String> {
    let mut filter = CanonSearchFilter {
        query: args
            .get("query")
            .and_then(Value::as_str)
            .map(str::to_string),
        pure: args.get("pure").and_then(Value::as_bool).unwrap_or(false),
        include_advised: args
            .get("include_advised")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        trusted_only: args
            .get("trusted_only")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        name: args.get("name").and_then(Value::as_str).map(str::to_string),
        license: args
            .get("license")
            .and_then(Value::as_str)
            .map(str::to_string),
        author: args
            .get("author")
            .and_then(Value::as_str)
            .map(str::to_string),
        limit: args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| n as usize),
        effects: string_list(args, "effects"),
        args_csv: args
            .get("args")
            .or_else(|| args.get("args_csv"))
            .and_then(Value::as_str)
            .map(str::to_string),
        results_csv: args
            .get("results")
            .or_else(|| args.get("results_csv"))
            .and_then(Value::as_str)
            .map(str::to_string),
        caps: string_list(args, "caps"),
    };
    if filter.query.as_deref() == Some("") {
        filter.query = None;
    }
    let result = canon::search_canon_report(&cfg.cache, &filter, &ring(cfg)?)?;
    serde_json::to_value(result).map_err(|e| e.to_string())
}

fn string_list(args: &Value, key: &str) -> Vec<String> {
    match args.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(text)) => text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn canon_inspect_tool(cfg: &McpConfig, args: &Value) -> Result<Value, String> {
    let selector = args
        .get("selector")
        .and_then(Value::as_str)
        .ok_or_else(|| "canon_inspect requires selector".to_string())?;
    let entry = inspect_entry(&cfg.cache, selector, &ring(cfg)?)?;
    serde_json::to_value(entry).map_err(|e| e.to_string())
}

fn canon_advisories_tool(cfg: &McpConfig, args: &Value) -> Result<Value, String> {
    let hash = args
        .get("core_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "canon_advisories requires core_hash".to_string())?;
    let found = advisories_for_hash(&cfg.cache, hash, &ring(cfg)?)?;
    serde_json::to_value(found).map_err(|e| e.to_string())
}

fn skill_tool(args: &Value) -> Result<Value, String> {
    if let Some(op) = args.get("op").and_then(Value::as_str) {
        return Ok(json!({ "markdown": skill::op_markdown(op)? }));
    }
    if let Some(topic) = args.get("topic").and_then(Value::as_str) {
        return Ok(json!({ "markdown": skill::topic_markdown(topic)? }));
    }
    let filter = match args.get("effects").and_then(Value::as_str) {
        Some(spec) => Some(parse_effect_filter(spec)?),
        None => None,
    };
    if args.get("compact").and_then(Value::as_bool).unwrap_or(true) || filter.is_some() {
        return Ok(json!({ "markdown": skill::compact_markdown(filter) }));
    }
    Ok(json!({ "markdown": skill::compact_markdown(None) }))
}

fn check_tool(args: &Value) -> Result<Value, String> {
    let source = args
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| "binaric_check requires source".to_string())?;
    let native = args.get("native").and_then(Value::as_bool).unwrap_or(false);
    let prog = parse_program(source).map_err(|e| e.to_string())?;
    let committed = canonicalize_and_hash(&prog).map_err(|e| e.to_string())?;
    let mut out = json!({
        "ok": true,
        "hash": committed.hash_hex(),
    });
    if native {
        match check_native_lowerable(&committed, &EmptyResolver) {
            Ok(()) => {
                out["native"] = json!(true);
            }
            Err(e) => {
                return Err(format!("not native-compilable: {e}"));
            }
        }
    }
    Ok(out)
}

fn pin_tool(cfg: &McpConfig, args: &Value) -> Result<Value, String> {
    let Some(project) = &cfg.project else {
        return Err("canon_pin is refused; start binaric mcp with --project <dir>".to_string());
    };
    reject_escape(project, args)?;
    let selector = args
        .get("selector")
        .and_then(Value::as_str)
        .ok_or_else(|| "canon_pin requires selector".to_string())?;
    if selector.contains("..")
        || selector.starts_with('/')
        || selector.starts_with('\\')
        || selector.contains('\\')
    {
        return Err("canon_pin selector must stay inside the project".to_string());
    }
    let manifest = project.join("binaric.json");
    let mut root: Value = if manifest.exists() {
        let raw = std::fs::read_to_string(&manifest).map_err(|e| e.to_string())?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid binaric.json: {e}"))?
    } else {
        json!({
            "schema_version": 1,
            "name": "canon-pin",
            "store": ".binaric",
            "roots": {}
        })
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| "binaric.json must be an object".to_string())?;
    let deps = obj
        .entry("pkg-deps")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| "pkg-deps must be an array".to_string())?;
    if !deps
        .iter()
        .any(|d| d.get("package").and_then(Value::as_str) == Some(selector))
    {
        deps.push(json!({ "package": selector }));
    }
    let bytes = serde_json::to_vec_pretty(&root).map_err(|e| e.to_string())?;
    let tmp = project.join(format!(
        "binaric.json.{}.{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &manifest).map_err(|e| e.to_string())?;
    Ok(json!({ "manifest": manifest.display().to_string(), "selector": selector }))
}

fn reject_escape(project: &Path, args: &Value) -> Result<(), String> {
    let Some(obj) = args.as_object() else {
        return Ok(());
    };
    for (key, value) in obj {
        let Some(text) = value.as_str() else {
            continue;
        };
        if key == "selector" {
            continue;
        }
        if text.contains("..") {
            return Err(format!("canon_pin rejected path traversal in '{key}'"));
        }
        let candidate = PathBuf::from(text);
        if candidate.is_absolute() {
            let canon = candidate.canonicalize().unwrap_or(candidate);
            if !canon.starts_with(project) {
                return Err(format!(
                    "canon_pin rejected path outside the project: {text}"
                ));
            }
        } else if text.contains('/') || text.contains('\\') {
            let joined = project.join(text);
            let canon = joined.canonicalize().unwrap_or(joined);
            if !canon.starts_with(project) {
                return Err(format!(
                    "canon_pin rejected path outside the project: {text}"
                ));
            }
        }
    }
    Ok(())
}

fn resources_list() -> Value {
    json!({
        "resources": [
            {
                "uri": "binaric://skill/compact",
                "name": "compact skill card",
                "mimeType": "text/markdown"
            },
            {
                "uri": "binaric://canon/summary",
                "name": "canon cache summary",
                "mimeType": "application/json"
            }
        ]
    })
}

fn resource_read(cfg: &McpConfig, params: &Value) -> Result<Value, String> {
    let uri = params
        .get("uri")
        .and_then(Value::as_str)
        .ok_or_else(|| "resources/read requires uri".to_string())?;
    let (mime, text) = match uri {
        "binaric://skill/compact" => ("text/markdown", skill::compact_markdown(None)),
        "binaric://canon/summary" => {
            let summary = cache_summary(&cfg.cache, &ring(cfg)?)?;
            (
                "application/json",
                serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?,
            )
        }
        other => return Err(format!("unknown resource '{other}'")),
    };
    Ok(json!({
        "contents": [{ "uri": uri, "mimeType": mime, "text": text }]
    }))
}

fn result_obj(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_obj(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
