// Copyright (c) 2026 Creative Artistic Technology Camp

use binaric::advisory::{
    self, format_host_result, parse_host_arg, Enforcement, EntryRoot, Provenance, TrustOpts,
};
use binaric::batch::{apply_batch_script, BatchError};
use binaric::blake3_ref::install_blake3_ref_into_store;
use binaric::bundle::{
    is_bundle_bytes, load_key_file, load_pubkey_file, parse_sig_alg_name, write_keypair_files_with,
    Bundle, TrustedPubKey, VerifiedSignature, SIG_ALG_ML_DSA_87,
};
use binaric::bytecode::{compile_to_bytecode, vm_exec, vm_exec_with_fastpath};
use binaric::cloud::{
    audit_cloud_function, check_crypto_profile, check_policy, enforce_crypto_profile,
    format_effect_names, init_cloud_demo_store, parse_query_string, serve_http, serve_multi_tenant,
    CloudCbom, CloudEngine, CloudRuntime, CryptoProfile, HostServeConfig, HttpRequest,
    MultiTenantHost, ServeConfig,
};
use binaric::device::DevicePolicy;
use binaric::diff::{
    diff, render, snapshot_from_bundle, snapshot_from_git_ref, snapshot_from_hash,
    snapshot_from_store, DiffFormat, DiffOptions, Snapshot,
};
use binaric::edit::{
    EditOp, EditOutcome, EditRejection, EditTrace, Editor, LegalOpTemplate, LegalSources,
};
use binaric::embed_demo::run_embed_cli;
use binaric::fastpath::fastpath_table;
use binaric::graph_json;
use binaric::hash::{
    canonicalize_and_hash, decode_canonical_bytes, CommittedProgram, HASH_DOMAIN_TAG,
    HASH_FORMAT_VERSION,
};
use binaric::hello_loop_trace;
use binaric::interp::{
    exec, exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, InterpError, NetPolicy,
    RecordingHost, SubgraphResolver,
};
use binaric::ir::{DstPort, EffectMask, NodeId, RegionId, ResourceId, SrcPort, SubgraphHash, Type};
use binaric::llvm::{
    check_native_lowerable, compile_to_native, compile_to_native_with_options,
    emit_llvm_module_with_options, LlvmEmitOptions,
};
use binaric::os_host::OsHost;
use binaric::sexpr::{
    parse_program, parse_program_with_debug_info, print_program, CallTargetResolver,
};
use binaric::store::Store;
use binaric_crypto_rt::KeyFlags;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command};

const DEFAULT_FUEL: u64 = 10_000;

fn parse_fuel_arg(raw: &str) -> Result<u64, String> {
    if matches!(raw, "unlimited" | "none" | "inf") {
        return Ok(u64::MAX);
    }
    match raw.parse::<u64>() {
        Ok(0) | Err(_) => Err(format!(
            "invalid --fuel '{raw}' (expected positive integer or 'unlimited')"
        )),
        Ok(n) => Ok(n),
    }
}

fn main() {
    if std::env::args_os().len() == 1 && binaric::console::launched_into_own_console() {
        welcome_and_wait();
        return;
    }
    if let Err(msg) = run_cli() {
        eprintln!("error: {msg}");
        process::exit(1);
    }
}

/// Start-menu landing screen (the Store requires a visible entry for the CLI).
fn welcome_and_wait() {
    let version = binaric::VERSION;
    println!(
        "Binaric {version}\n\
         \n\
         Binaric is a command-line toolchain. Open a terminal (Windows Terminal,\n\
         PowerShell or cmd) and run:\n\
         \n\
         \x20 binaric demo                 build and run the built-in demo\n\
         \x20 binaric run <file.sexpr>     run a program\n\
         \x20 binaric skill install        install the agent skill for Claude Code\n\
         \x20 binaric help                 every command\n\
         \n\
         Also installed: binaric-runtime (run .bnr bundles) and binaric-ui\n\
         (display-list UI apps).\n\
         \n\
         Docs: https://github.com/lpreimesberger/Binaric\n\
         \n\
         Press Enter to close."
    );
    use std::io::IsTerminal as _;
    // Alone on a hidden console there is nobody to press Enter.
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}

fn os_to_str<'a>(s: &'a std::ffi::OsStr, what: &str) -> Result<&'a str, String> {
    s.to_str()
        .ok_or_else(|| format!("{what} is not valid UTF-8"))
}

fn os_str_to_bytes(s: &std::ffi::OsStr) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(s.as_bytes().to_vec())
    }
    #[cfg(not(unix))]
    {
        s.to_str()
            .map(|u| u.as_bytes().to_vec())
            .ok_or_else(|| "CLI argument is not valid UTF-8 on this platform".to_string())
    }
}

fn os_args_to_strings(args: &[std::ffi::OsString]) -> Result<Vec<String>, String> {
    args.iter()
        .map(|a| os_to_str(a, "CLI argument").map(str::to_string))
        .collect()
}

fn is_store_run_invocation(args: &[std::ffi::OsString]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        match args[i].to_str() {
            Some("--") => return false,
            Some("--store") => i += 2,
            Some(sub) => return sub == "run",
            None => return false,
        }
    }
    false
}

fn run_cli() -> Result<(), String> {
    let os_args: Vec<std::ffi::OsString> = env::args_os().collect();
    if let (Some(cmd), rest) = (
        os_args.get(1).and_then(|s| s.to_str()),
        os_args.get(2..).unwrap_or(&[]),
    ) {
        if let Some(text) = early_help(cmd, rest) {
            println!("{text}");
            return Ok(());
        }
    }
    match os_args.get(1).and_then(|s| s.to_str()) {
        Some("run") => {
            let path = os_args.get(2).ok_or_else(|| {
                "usage: binaric run <file.sexpr> [--store <dir>] [--fs-root <dir>] [--fuel <n|unlimited>] [args...]  OR  binaric run <file.bnr> [--root <name>] [--fuel <n|unlimited>] [grants...] [args...]".to_string()
            })?;
            return cmd_run_os(Path::new(path), &os_args[3..]);
        }
        Some("store") if is_store_run_invocation(&os_args[2..]) => {
            return cmd_store_run_os(&os_args[2..]);
        }
        _ => {}
    }
    let args = os_args_to_strings(&os_args)?;
    match args.get(1).map(String::as_str) {
        Some("demo") => cmd_demo(),
        Some("version") | Some("-V") | Some("--version") => cmd_version(),
        Some("help") | Some("--help") | Some("-h") => {
            println!("{}", usage());
            Ok(())
        }
        Some("check") => {
            let (store_dir, rest) = split_optional_store(&args[2..])?;
            let mut graph_json_flag = false;
            let mut native = false;
            let mut trust_paths: Vec<PathBuf> = Vec::new();
            let mut pos: Vec<&String> = Vec::new();
            let mut advisories: Option<PathBuf> = None;
            let mut manifest: Option<PathBuf> = None;
            let mut trust = TrustOpts::default();
            let mut i = 0usize;
            while i < rest.len() {
                if rest[i] != "--trust" && trust.take_flag(&rest, &mut i)? {
                    continue;
                }
                match rest[i].as_str() {
                    flag @ ("--advisories" | "--manifest") => {
                        let p = rest
                            .get(i + 1)
                            .ok_or_else(|| format!("{flag} requires a path"))?;
                        if flag == "--advisories" {
                            advisories = Some(PathBuf::from(p));
                        } else {
                            manifest = Some(PathBuf::from(p));
                        }
                        i += 2;
                    }
                    "--graph-json" => {
                        graph_json_flag = true;
                        i += 1;
                    }
                    "--native" => {
                        native = true;
                        i += 1;
                    }
                    "--trust" => {
                        let p = rest.get(i + 1).ok_or_else(|| {
                            "--trust requires a .bpub.json public key path".to_string()
                        })?;
                        trust_paths.push(PathBuf::from(p));
                        i += 2;
                    }
                    flag if flag.starts_with("--") => {
                        return Err(format!("unknown option '{flag}' for check"));
                    }
                    _ => {
                        pos.push(&rest[i]);
                        i += 1;
                    }
                }
            }
            let path = pos.first().copied().ok_or_else(|| {
                "usage: binaric check <file.sexpr> [--store <dir>] [--graph-json] [--native] [--trust <file.bpub.json>]... [--advisories <dir>] [--manifest <binaric.json>] [--trust-auditor <file.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]".to_string()
            })?;
            if pos.len() > 1 {
                return Err(
                    "usage: binaric check <file.sexpr> [--store <dir>] [--graph-json] [--native] [--trust <file.bpub.json>]... [--advisories <dir>] [--manifest <binaric.json>] [--trust-auditor <file.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]".to_string(),
                );
            }
            trust.trust = trust_paths.clone();
            let enforcement =
                Enforcement::load(advisories.as_deref(), manifest.as_deref(), &trust)?;
            cmd_check(
                path,
                store_dir.as_deref(),
                graph_json_flag,
                native,
                &trust_paths,
                enforcement.as_ref(),
            )
        }
        Some("run") => unreachable!("handled above with args_os"),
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
        Some("diff") => cmd_diff(&args[2..]),
        Some("git") => cmd_git(&args[2..]),
        Some("project") => cmd_project(&args[2..]),
        Some("bundle") => cmd_bundle(&args[2..]),
        Some("pkg") => binaric::pkg::cmd_pkg(&args[2..]),
        Some("device") => cmd_device(&args[2..]),
        Some("ota") => cmd_ota(&args[2..]),
        Some("bytecode") => cmd_bytecode(&args[2..]),
        Some("emit-ll") => cmd_emit_ll(&args[2..]),
        Some("compile") => cmd_compile(&args[2..]),
        Some("bench-backends") => cmd_bench_backends(),
        Some("cloud") => cmd_cloud(&args[2..]),
        Some("embed") => run_embed_cli(&args[2..]),
        Some("fastpaths") => cmd_fastpaths(&args[2..]),
        Some("skill") => binaric::skill::run_cli(&args[2..]),
        Some("key") => cmd_key(&args[2..]),
        Some("trust") => cmd_trust(&args[2..]),
        Some("msg") => cmd_msg(&args[2..]),
        Some("advisory") => cmd_advisory(&args[2..]),
        Some("canon") => binaric::canon::run_cli(&args[2..]),
        Some("mcp") => binaric::mcp::run_cli(&args[2..]),
        _ => Err(usage()),
    }
}

const STORE_SUBS: &str = "put, list, show, run, propagate, unbind, rm, migrate, upgrade-layout, gc, export, import, init-blake3, demo-cloud";
const SESSION_SUBS: &str = "new, from-demo, show, apply, apply-batch, inspect, run";
const PROJECT_SUBS: &str = "check, test, build, import-dir, export-sexpr, sbom";
const BUNDLE_SUBS: &str = "keygen, sign, verify, inspect";
const CLOUD_SUBS: &str = "demo, init-demo, audit, invoke, serve, host";
const MSG_SUBS: &str = "sign, verify, seal, open";

/// One-line error for a missing or unknown subcommand of a dispatcher command.
fn sub_error(cmd: &str, got: Option<&str>, subs: &str) -> String {
    match got {
        Some(other) => format!(
            "unknown {cmd} subcommand '{other}' \u{2014} try one of: {subs}; run 'binaric {cmd} help' for details"
        ),
        None => format!(
            "missing {cmd} subcommand \u{2014} try one of: {subs}; run 'binaric {cmd} help' for details"
        ),
    }
}

fn nested_subcommand_help(cmd: &str, sub: &str) -> Option<&'static str> {
    match (cmd, sub) {
        ("store", "put") => Some("usage: binaric store put <file.sexpr|-> [--name <name>] [--compact] [--store <dir>]"),
        ("store", "list") => Some("usage: binaric store list [--compact] [--store <dir>]"),
        ("store", "show") => Some("usage: binaric store show <name|hash> [--graph-json] [--trust <file.bpub.json>]... [--store <dir>] (prints canonical .sexpr by default)"),
        ("store", "run") => Some("usage: binaric store run <name|hash> [--fuel <n|unlimited>] [--store <dir>] [--] [args...]"),
        ("store", "propagate") => Some("usage: binaric store propagate (<caller>|--all|--match <glob>) (<old_hash>|<name>@prev) <new> [--only-compatible] [--compact] [--store <dir>]"),
        ("store", "unbind" | "rm") => Some("usage: binaric store unbind <name> [--store <dir>]"),
        ("store", "migrate") => Some("usage: binaric store migrate [--compact] [--store <dir>]"),
        ("store", "upgrade-layout") => Some("usage: binaric store upgrade-layout [--store <dir>]"),
        ("store", "gc") => Some("usage: binaric store gc [--dry-run] [--prune-history] [--store <dir>]"),
        ("store", "export") => Some("usage: binaric store export (<name>... | --all) -o <out.bnr> [--strip] [--meta <text>] [--store <dir>]"),
        ("store", "import") => Some("usage: binaric store import <file.bnr> [--as <ns>] [--trust <file.bpub>]... [--require-signed] [--strict] [--store <dir>]"),
        ("store", "init-blake3") => Some("usage: binaric store init-blake3 [--store <dir>]"),
        ("store", "demo-cloud") => Some("usage: binaric store demo-cloud [--store <dir>]"),
        ("cloud", "demo") => Some("usage: binaric cloud demo"),
        ("cloud", "init-demo") => Some("usage: binaric cloud init-demo [--store <dir>]"),
        ("cloud", "audit") => Some("usage: binaric cloud audit <target> [--root <name>] [--store <dir>] [--allow <effects>] [--deny <effects>] [--profile <default|cnsa-2.0>]"),
        ("cloud", "invoke") => Some("usage: binaric cloud invoke <target> [--root <name>] [--store <dir>] [--engine birc|interp] [--path <p>] [--query k=v] [--api-key <k>] [--secret K=V]... [--clock-ms <ms>]"),
        ("cloud", "serve") => Some("usage: binaric cloud serve <target> [--root <name>] [--store <dir>] [--engine birc|interp] [--host <ip>] [--port <p>] [--max-requests <n>] [--secret K=V]... [--clock-ms <ms>]"),
        ("cloud", "host") => Some("usage: binaric cloud host --manifest <tenants.json> [--listen 127.0.0.1:8080] [--workers N] [--max-queue M] [--trust-dir <dir>] [--trust <file.bpub.json>]... [--allow-unsigned] [--profile default|cnsa-2.0] [--admin-listen 127.0.0.1:9090 --admin-token <tok>]"),
        ("project", "check") => Some("usage: binaric project check [--path <binaric.json>] [--strict] [--profile <default|cnsa-2.0>] [--advisories <dir>] [--trust <author.bpub.json>]... [--trust-auditor <auditor.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]"),
        ("project", "test") => Some("usage: binaric project test [<binaric.json> | --path <binaric.json>] [--fuel <n|unlimited>] [--jobs <n> | -j <n>]"),
        ("project", "build") => Some("usage: binaric project build [--target <name> | --all] [--path <binaric.json>]"),
        ("project", "import-dir") => Some("usage: binaric project import-dir <dir> [--recursive | -r] [--store <dir>]"),
        ("project", "export-sexpr") => Some("usage: binaric project export-sexpr <out_dir> [--store <dir>]"),
        ("project", "sbom") => Some("usage: binaric project sbom [--path <binaric.json>] [-o <out.json>]"),
        ("bundle", "keygen") => Some("usage: binaric bundle keygen [--alg ml-dsa-87|ed25519] [--with-disclosure-kem] -o <prefix>"),
        ("advisory", "create") => Some("usage: binaric advisory create --target <core_hash> --severity bug|security|critical --title <text> --description <text> [--witness <witness.json>] [--embed-bundle <file.bnr>] --key <auditor.bkey.json|env:VAR|-> --seq <n> -o <out.bmsg.json>"),
        ("advisory", "runtime-create") => Some("usage: binaric advisory runtime-create --component binaric|binaric-ui|binaric-embed|any [--os any|linux|windows|macos] --affected-before <0.1+N> [--affected-from <0.1+N>] --severity bug|security|critical [--effects <csv>] --title <text> --description <text> [--url <https://...>] --key <k.bkey.json|env:VAR|-> --seq <n> [--markdown] -o <out>"),
        ("advisory", "respond") => Some("usage: binaric advisory respond <advisory.bmsg.json> --status acknowledged|disputed --rationale <text> [--superseded-by <hash>] --key <author.bkey.json|env:VAR|-> --seq <n> -o <out.bmsg.json>"),
        ("advisory", "verify") => Some("usage: binaric advisory verify <file.bmsg.json> [--store <dir>] [--bundle <file.bnr>] [--trust <author.bpub.json>]... [--trust-auditor <auditor.bpub.json>]... [--trust-dir <dir>] [--use-trust-store] [--manifest <binaric.json>] [--json]"),
        ("advisory", "sync") => Some("usage: binaric advisory sync [--source <github:owner/repo|url>]... [--manifest <binaric.json>] [--cache <dir>] [--tls-ca <ca.pem>] [--force] [--json]"),
        ("advisory", "check-runtime") => Some("usage: binaric advisory check-runtime [--component binaric|binaric-ui|binaric-embed|any] [--version <0.1+N>] [--os any|linux|windows|macos] [--cache <dir>] [--sync] [--source <spec>]... [--tls-ca <ca.pem>] [--trust <k.bpub.json>]... [--trust-auditor <k.bpub.json>]... [--trust-dir <dir>] [--use-trust-store] [--json]"),
        ("advisory", "seal") => Some("usage: binaric advisory seal <advisory.bmsg.json> --to <author.bpub.json> -o <advisory.bsealed.json>"),
        ("advisory", "open") => Some("usage: binaric advisory open <advisory.bsealed.json> --key <author.bkey.json|env:VAR|-> -o <advisory.bmsg.json>"),
        ("pkg", "retract") => Some("usage: binaric pkg retract <core_hash> --severity bug|security|critical --reason <text> [--superseded-by <hash>] --key <k.bkey.json|env:VAR|-> --seq <n> -o <out.bmsg.json>"),
        ("msg", "sign") => Some("usage: binaric msg sign <payload-file> --kind <k> --key <k.bkey.json|env:VAR|-> [--seq <n>] -o <out.bmsg.json>"),
        ("msg", "verify") => Some("usage: binaric msg verify <in.bmsg.json> [--trust <k.bpub.json>]... [--trust-dir <dir>] [--use-trust-store] [--role author|catalog|auditor] [--payload-out <file>] [--json]"),
        ("msg", "seal") => Some("usage: binaric msg seal <in> --to <pub.bpub.json> -o <out.bsealed.json>"),
        ("msg", "open") => Some("usage: binaric msg open <in.bsealed.json> --key <k.bkey.json|env:VAR|-> -o <out>"),
        ("bundle", "sign") => Some("usage: binaric bundle sign <in.bnr> --key <k.bkey.json|env:VAR|-> [-o <out.bnr>]"),
        ("bundle", "verify") => Some("usage: binaric bundle verify <file.bnr> [--trust <file.bpub>]... [--trust-auditor <file.bpub>]... [--trust-dir <dir>] [--use-trust-store] [--advisories <dir>] [--use-advisory-cache] [--manifest <binaric.json>] [--require-signed] [--strict] [--profile <default|cnsa-2.0>]"),
        ("trust", _) => Some("usage: binaric trust <add|rm|list|show> ...\n  add <key.bpub.json> --label <name> [--role author|catalog|auditor]... [--trust-dir <dir>]\n  rm <pubkey_sha256_or_unique_prefix> [--trust-dir <dir>]\n  list [--trust-dir <dir>] [--json]\n  show <pubkey_sha256_or_unique_prefix> [--trust-dir <dir>] [--json]"),
        ("bundle", "inspect") => Some("usage: binaric bundle inspect <file.bnr> [--graph-json] [--sexpr] [--trust <file.bpub>]..."),
        ("pkg", "search") => Some("usage: binaric pkg search [<query>...] [--directory <url>] [--index <url>]... [--trust <cat.bpub>]... [--pure] [--effect <e>]... [--args <csv>] [--results <csv>] [--cap <c>]... [--name <pkg>] [--license <spdx>] [--author <fp>] [--limit <n>] [--tls-ca <pem>] [--json | --dep-json]"),
        ("pkg", "pin") => Some("usage: binaric pkg pin <package_or_cell> [--namespace <ns>] [--directory <url>] [--manifest <binaric.json>] [--keys-dir <dir>] [--allow-license <id>]... [--deny-license <id>]... [--tls-ca <pem>] [--config <path>] [--sync] [--store <dir>] [--json]"),
        ("key", "create") => Some("usage: binaric key create --slot <name> --alg <alg> --backend <uri> --out <blob.btpm> [--pcr 0,7]"),
        ("key", "info") => Some("usage: binaric key info <blob.btpm>"),
        ("key", "attest") => Some("usage: binaric key attest <blob.btpm> [--backend <uri>]"),
        ("session", "new") => Some("usage: binaric session new <file.json> <effects> <arg_types> <res_types>"),
        ("session", "from-demo") => Some("usage: binaric session from-demo <file.json>"),
        ("session", "show") => Some("usage: binaric session show <file.json> [--graph-json] [--compact]"),
        ("session", "apply") => Some("usage: binaric session apply <file.json> <op_json> [--compact]"),
        ("session", "apply-batch") => Some("usage: binaric session apply-batch <file.json> <ops_file|-> [--compact]"),
        ("session", "inspect") => Some("usage: binaric session inspect <file.json> <hole_id>"),
        ("session", "run") => Some("usage: binaric session run <file.json> [args...]"),
        ("git", "init") => Some("usage: binaric git init [--store <dir>]"),
        ("git", "textconv") => Some("usage: binaric git textconv <file.bnr|file.bin>"),
        ("ota", "sign") => Some("usage: binaric ota sign <app.birc> --key <k.bkey.json|env:VAR|-> --target <board> --seq <n> -o <app.bota>"),
        ("ota", "verify") => Some("usage: binaric ota verify <app.bota> --trust <k.bpub.json>... [--target <board>] [--advisories <dir>] [--store <dir>] [--bundle <file.bnr>] [--manifest <binaric.json>] [--trust-auditor <auditor.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]"),
        _ => None,
    }
}

fn store_sub_usage(sub: &str) -> String {
    match nested_subcommand_help("store", sub) {
        Some(u) => format!("{u} (run 'binaric store help' for all commands)"),
        None => store_help(),
    }
}

/// Concise per-command help for commands that take a file or no arguments, plus
/// nested `--help`/`-h` before `--` on dispatcher commands.
fn early_help(cmd: &str, rest: &[std::ffi::OsString]) -> Option<String> {
    let end = rest
        .iter()
        .position(|a| matches!(a.to_str(), Some("--") | Some("--run")))
        .unwrap_or(rest.len());
    let flag_before_sep = |first_only: bool| {
        let scan = if first_only {
            &rest[..end.min(1)]
        } else {
            &rest[..end]
        };
        scan.iter()
            .any(|a| matches!(a.to_str(), Some("--help") | Some("-h")))
    };
    let help_word =
        || rest.first().and_then(|a| a.to_str()) == Some("help") && !Path::new("help").exists();
    if matches!(
        cmd,
        "store"
            | "cloud"
            | "project"
            | "bundle"
            | "key"
            | "session"
            | "git"
            | "ota"
            | "device"
            | "embed"
            | "pkg"
            | "msg"
            | "advisory"
            | "canon"
    ) {
        if !rest[..end]
            .iter()
            .any(|a| matches!(a.to_str(), Some("--help") | Some("-h")))
        {
            return None;
        }
        // Skip `--store <dir>` / `--store=<dir>` so `store --store .binaric show --help` resolves `show`.
        let mut sub: Option<&str> = None;
        let mut idx = 0usize;
        while idx < end {
            let Some(a) = rest[idx].to_str() else {
                idx += 1;
                continue;
            };
            if a == "--store" {
                idx += 2;
                continue;
            }
            if a.starts_with("--store=") {
                idx += 1;
                continue;
            }
            if a.starts_with('-') {
                idx += 1;
                continue;
            }
            sub = Some(a);
            break;
        }
        if let Some(sub) = sub {
            if sub != "help" {
                if let Some(text) = nested_subcommand_help(cmd, sub) {
                    return Some(text.to_string());
                }
            }
        }
        let fallback = match cmd {
            "store" => store_help(),
            "cloud" => cloud_help(),
            "project" => project_help(),
            "bundle" => bundle_help(),
            "key" => key_help(),
            "session" => session_help(),
            "git" => git_help(),
            "ota" => ota_help(),
            "msg" => msg_help(),
            "advisory" => advisory_help(),
            "device" => "usage: binaric device <check|...> (run 'binaric device help' for details)".to_string(),
            "embed" => "usage: binaric embed <demo|export|help> ...".to_string(),
            "pkg" => "usage: binaric pkg <record|catalog-add|catalog-export|import-local|search|pin|get|sync|status|check-update|retract|help> ...".to_string(),
            "canon" => "usage: binaric canon <sync|submit|search|inspect|sources|help> ...".to_string(),
            _ => unreachable!(),
        };
        return Some(fallback);
    }
    let text: &[&str] = match cmd {
        "check" => &[
            "usage: binaric check <file.sexpr> [--store <dir>] [--graph-json] [--native] [--trust <file.bpub.json>]... [--advisories <dir>] [--manifest <binaric.json>] [--trust-auditor <file.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]",
            "  Parse and type-check a program; prints its hash and effect set. Exit 0 = accepted.",
            "  --native also requires that 'binaric compile' can lower it, and names the first op it cannot.",
        ],
        "run" => &[
            "usage: binaric run <file.sexpr> [--store <dir>] [--fs-root <dir>] [--fuel <n|unlimited>] [args...]",
            "       binaric run <file.bnr> [--root <name>] [--engine birc|interp] [grants...] [args...]",
            "  Run a program (args are typed by the entry signature). Grants such as --allow-http, --kv <path>,",
            "  --secret KEY=VALUE enable effects; see 'binaric help' for the full list.",
        ],
        "replay" => &[
            "usage: binaric replay <trace.json> [n]",
            "  Replay a recorded session trace, optionally up to step n.",
        ],
        "diff" => &[
            "usage: binaric diff <old> <new> [--format text|markdown|json] [--sexpr|--no-sexpr] [--deny-effect-widening] [--store <dir>]",
            "  Semantic diff of two programs, hashes, or store names.",
        ],
        "bytecode" => &[
            "usage: binaric bytecode <file.sexpr|file.bnr|demo> [--root <name>] [--store <dir>] [--no-fastpath] [--emit <out.birc>] [--run <args...>]",
            "  Lower a program to BIRC bytecode; --emit writes it, --run executes it.",
        ],
        "emit-ll" => &[
            "usage: binaric emit-ll <file.sexpr|file.bnr|demo> [--root <name>] [--store <dir>] [--no-fastpath]",
            "  Print LLVM IR for a program. Callees resolve from ./.binaric unless --store is given.",
        ],
        "compile" => &[
            "usage: binaric compile <file.sexpr|file.bnr|demo|name> -o <out_bin> [--root <name>] [--store <dir>] [--no-fastpath] [--strip]",
            "  Compile a program to a native binary. --strip leaves out symbols and debug info.",
            "  @name callees and store names resolve from ./.binaric unless --store is given.",
        ],
        "fastpaths" => &[
            "usage: binaric fastpaths",
            "  List built-in fast-path subgraphs as JSON.",
        ],
        "demo" => &["usage: binaric demo", "  Build and run the built-in demo program."],
        "step" => &[
            "usage: binaric step",
            "  Read one JSON edit step from stdin and print the editor result.",
        ],
        "bench-backends" => &[
            "usage: binaric bench-backends",
            "  Compare interpreter, BIRC and native backends on built-in programs.",
        ],
        "skill" => &[
            "usage: binaric skill [--guide] [--compact] [--op <name>[,...]] [--topic <name>[,...]] [--inventory] [--stamp] [--effects <names>] [--write] [--check] [--file <path>]",
            "  Print the authoring skill guide. --op/--topic accept repeated or comma-separated names.",
            "usage: binaric skill install [--user | --project | --dir <skill_dir>] [--print-path]",
            "  Install the guide as an agent skill folder (default ~/.claude/skills/binaric).",
        ],
        _ => return None,
    };
    let wants = match cmd {
        // Commands whose trailing args are program arguments: only a leading flag counts.
        "run" | "step" | "demo" | "bench-backends" | "fastpaths" => {
            flag_before_sep(true) || help_word()
        }
        // `skill install --help` prints the install-specific text itself.
        "skill" => {
            rest.first().and_then(|a| a.to_str()) != Some("install") && flag_before_sep(false)
        }
        _ => flag_before_sep(false) || help_word(),
    };
    wants.then(|| text.join("\n"))
}

fn cmd_version() -> Result<(), String> {
    let version = binaric::VERSION;
    let commit = option_env!("BINARIC_GIT_COMMIT");
    let short = option_env!("BINARIC_GIT_COMMIT_SHORT");
    let dirty = option_env!("BINARIC_GIT_DIRTY").unwrap_or("0") == "1";

    println!("binaric {version}");
    match (short, commit, dirty) {
        (Some(short), Some(commit), true) => println!("git commit: {short} ({commit}, dirty)"),
        (Some(short), Some(commit), false) => println!("git commit: {short} ({commit})"),
        (Some(short), _, true) => println!("git commit: {short} (dirty)"),
        (Some(short), _, false) => println!("git commit: {short}"),
        (_, Some(commit), true) => println!("git commit: {commit} (dirty)"),
        (_, Some(commit), false) => println!("git commit: {commit}"),
        (_, _, true) => println!("git commit: unknown (dirty)"),
        (_, _, false) => {}
    }
    println!();
    println!("Copyright (c) 2026 Creative Artistic Technology Camp");
    Ok(())
}

fn usage() -> String {
    [
        "usage:",
        "  binaric version",
        "  binaric demo",
        "  binaric check <file.sexpr> [--store <dir>] [--graph-json] [--trust <file.bpub.json>]... [--advisories <dir>] [--manifest <binaric.json>] [--trust-auditor <file.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]",
        "  binaric run <file.sexpr> [--store <dir>] [--fs-root <dir>] [--trust-dir <dir>] [--use-trust-store] [--fuel <n|unlimited>] [--key-slot <name>=<uri>]... [--key-policy <keys.json>] [--min-key-tier <software|hw-sealed|hw-native>] [--allow-keystore] [--profile <default|cnsa-2.0>] [args...]",
        "  binaric ota sign <app.birc> --key <k.bkey.json|env:VAR|-> --target <board> --seq <n> -o <app.bota>",
        "  binaric ota verify <app.bota> --trust <k.bpub.json>... [--target <board>] [--advisories <dir>] [--store <dir>] [--bundle <file.bnr>]",
        "  binaric msg <sign|verify|seal|open|help> ...",
        "  binaric advisory <create|respond|verify|seal|open|help> ...",
        "  binaric run <file.bnr> [--root <name>] [--engine birc|interp] [--fuel <n|unlimited>] [--allow-crypto] [--allow-sched] [--tls-ca <pem>]... [--tls-cert <pem> --tls-key <pem>] [--allow-pin <n>]... [--allow-hw <pwm:n|i2c:n|spi:n|audio:n|led:n|touch:n|display:n|dir:n|ota>]... [--allow-env <NAME>]... [--allow-exec <abs-path>]... [--exec-cwd <dir>] [--policy <device.json>] [--ota-stage <out.bnr>] [--trust <file.bpub>]... [--trust-dir <dir>] [--use-trust-store] [--require-signed] [--strict] [--no-fastpath] [--key-slot <name>=<uri>]... [--key-policy <keys.json>] [--min-key-tier <software|hw-sealed|hw-native>] [--allow-keystore] [--profile <default|cnsa-2.0>] [grants...] [args...]",
        "  binaric replay <trace.json> [n]",
        "  binaric step",
        "  binaric session <new|from-demo|show|apply|apply-batch|inspect|run|help> ...",
        "  binaric store <put|list|unbind|rm|show|run|propagate|migrate|upgrade-layout|gc|export|import|init-blake3|demo-cloud|help> [--store <dir>] ...",
        "  binaric diff <old> <new> [--format text|markdown|json] [--sexpr] [--deny-effect-widening] [--store <dir>]",
        "  binaric git <init|textconv|help> ...",
        "  binaric project <check|test|build|import-dir|export-sexpr|help> ...",
        "  binaric bundle <keygen|sign|verify|inspect|help> ...",
        "  binaric trust <add|rm|list|show|help> ...",
        "  binaric pkg <record|catalog-add|catalog-export|import-local|search|pin|get|sync|status|check-update|retract|help> ...",
        "  binaric canon <sync|submit|search|inspect|sources|help> ...",
        "  binaric mcp [--cache <dir>] [--trust-dir <dir>] [--use-trust-store] [--offline] [--allow-sync] [--project <dir>]",
        "  binaric bytecode <file.sexpr|file.bnr|demo> [--root <name>] [--store <dir>] [--no-fastpath] [--emit <out.birc>] [--run <args...>]",
        "  binaric emit-ll <file.sexpr|file.bnr|demo> [--root <name>] [--store <dir>] [--no-fastpath]",
        "  binaric compile <file.sexpr|file.bnr|demo|name> -o <out_bin> [--root <name>] [--store <dir>] [--no-fastpath] [--strip]",
        "  binaric bench-backends",
        "  binaric cloud <demo|init-demo|audit|invoke|serve|help> ...",
        "  binaric embed <demo|export|help> ...",
        "  binaric fastpaths",
        "  binaric key <create|info|attest|help> ...",
        "  binaric skill [--guide] [--compact] [--op <name>] [--topic <name>] [--inventory] [--stamp] [--effects <names>] [--write] [--check] [--file <path>]",
    ]
    .join("\n")
}

fn key_help() -> String {
    [
        "binaric key commands (v0.19c sealed keys; pure-Rust TPM 2.0 client, no libtss2):",
        "  binaric key create --slot <name> --alg <alg> --backend <uri> --out <blob.btpm> [--pcr 0,7] [--import file://<path>] [--auth <src>]",
        "      <alg>: ml_dsa_87 | ml_kem_1024 | aes_256_gcm | kdf_secret | hmac_sha256 | hmac_sha384 | hmac_sha512 | ecdsa_p384",
        "      <uri>: tpm2:///dev/tpmrm0 | tpm2+swtpm://<host>:<port> | tpm2+swtpm:///<unix-socket>",
        "             | file://<path> (software tier: writes a fresh hex key to <path>, mode 0600; no --out)",
        "      HMAC keys are generated inside the TPM (hw-native) when it supports the hash, else sealed (hw-sealed).",
        "      --pcr binds the object to the live values of those PCRs (sha384 bank if allocated, else sha256).",
        "      --import seals existing file:// key material instead of generating (always hw-sealed).",
        "      --auth <src> protects the object with a passphrase (authValue = SHA-256 of it; never stored, never sent in clear,",
        "             lockout-protected by the TPM). <src>: env:VAR | file:PATH | - (stdin); a literal passphrase is not accepted.",
        "  binaric key info <blob.btpm>                      (no TPM access)",
        "  binaric key attest <blob.btpm> [--backend <uri>] [--auth <src>]  (loads the object, checks PCR policy, self-tests; JSON; no secrets;",
        "      status: ok | fail | pcr-mismatch | srk-mismatch | auth-required | auth-fail | da-lockout)",
        "Use a blob with: binaric run ... --key-slot <name>=<uri>?blob=<blob.btpm>[&auth=env:VAR|file:PATH] [--min-key-tier hw-native]",
        "      (a blob made with --auth needs the &auth=... part; without it open fails with errno 13 and never touches the TPM's auth)",
    ]
    .join("\n")
}

fn cmd_key(args: &[String]) -> Result<(), String> {
    use binaric_crypto_rt::tpm2;
    match args.first().map(String::as_str) {
        None | Some("help") | Some("--help") | Some("-h") => {
            println!("{}", key_help());
            Ok(())
        }
        Some("create") => {
            let (mut slot, mut alg, mut backend, mut out, mut import) =
                (None, None, None, None, None);
            let mut pcrs: Vec<u8> = Vec::new();
            let mut auth: Option<tpm2::AuthSource> = None;
            let mut i = 1usize;
            while i < args.len() {
                let flag = args[i].as_str();
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("{flag} requires a value"))?
                    .clone();
                match flag {
                    "--slot" => slot = Some(val),
                    "--alg" => alg = Some(val),
                    "--backend" => backend = Some(val),
                    "--out" | "-o" => out = Some(val),
                    "--import" => import = Some(val),
                    "--pcr" => pcrs = tpm2::parse_pcr_list(&val)?,
                    "--auth" => auth = Some(tpm2::AuthSource::parse(&val, true)?),
                    other => return Err(format!("unknown option '{other}' for key create")),
                }
                i += 2;
            }
            let slot = slot.ok_or("key create requires --slot <name>")?;
            let alg = alg.ok_or("key create requires --alg <alg>")?;
            let backend = backend.ok_or("key create requires --backend <uri>")?;
            if let Some(path) = backend.strip_prefix("file://") {
                if out.is_some() || import.is_some() || !pcrs.is_empty() || auth.is_some() {
                    return Err(
                        "--out, --import, --pcr and --auth do not apply to a file:// backend"
                            .to_string(),
                    );
                }
                tpm2::create_file_slot(path, &alg)?;
                println!(
                    "{}",
                    serde_json::json!({"slot": slot, "alg": alg, "tier": "software", "file": path})
                );
                return Ok(());
            }
            let out = out.ok_or("key create requires --out <blob.btpm>")?;
            let blob = tpm2::create_blob(&tpm2::CreateRequest {
                slot: &slot,
                alg: &alg,
                backend: &backend,
                pcrs,
                import: import.as_deref(),
                auth,
            })?;
            tpm2::write_blob(&out, &blob)?;
            println!(
                "{}",
                serde_json::json!({
                    "slot": blob.slot, "alg": blob.alg, "tier": blob.tier,
                    "srk_profile": blob.srk_profile, "pcr_selection": blob.pcr_selection,
                    "auth_required": blob.auth_needed(),
                    "emulated": blob.emulated, "out": out,
                })
            );
            Ok(())
        }
        Some("info") => {
            let path = args.get(1).ok_or("usage: binaric key info <blob.btpm>")?;
            if args.len() > 2 {
                return Err("usage: binaric key info <blob.btpm>".to_string());
            }
            let blob = tpm2::Btpm::read(path).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&blob.info()).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("attest") => {
            let path = args
                .get(1)
                .ok_or("usage: binaric key attest <blob.btpm> [--backend <uri>] [--auth <src>]")?;
            let mut backend = None;
            let mut auth: Option<tpm2::AuthSource> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--backend" => {
                        backend = Some(args.get(i + 1).ok_or("--backend requires a uri")?.as_str());
                        i += 2;
                    }
                    "--auth" => {
                        let v = args.get(i + 1).ok_or("--auth requires a source")?;
                        auth = Some(tpm2::AuthSource::parse(v, true)?);
                        i += 2;
                    }
                    other => return Err(format!("unknown option '{other}' for key attest")),
                }
            }
            let blob = tpm2::Btpm::read(path).map_err(|e| e.to_string())?;
            let report = tpm2::attest(&blob, backend, auth.as_ref())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            if report["status"] == "ok" {
                Ok(())
            } else {
                Err(format!("attestation failed: status {}", report["status"]))
            }
        }
        Some(other) => Err(sub_error("key", Some(other), "create, info, attest")),
    }
}

fn store_help() -> String {
    [
        "binaric store commands (optional --store <dir>, default .binaric):",
        "  binaric store put <file.sexpr|-> [--name <name>] [--store <dir>] [--compact]",
        "  binaric store list [--store <dir>] [--compact]",
        "  binaric store unbind <name> (alias: rm) [--store <dir>]",
        "  binaric store show <name_or_hash_or_prefix> [--store <dir>] [--graph-json] [--trust <file.bpub.json>]...",
        "  binaric store run <name_or_hash_or_prefix> [--fuel <n|unlimited>] [--store <dir>] [args...]",
        "  binaric store propagate (<caller>|--all|--match <glob>) <old> <new> [--only-compatible] [--compact] [--store <dir>]",
        "  binaric store migrate [--store <dir>] [--compact]",
        "  binaric store upgrade-layout [--store <dir>]",
        "  binaric store gc [--dry-run] [--prune-history] [--store <dir>]",
        "  binaric store export (<name>... | --all) -o <out.bnr> [--strip] [--meta <text>] [--store <dir>]",
        "  binaric device check <file.bnr> --policy <device.json>",
        "  binaric store import <file.bnr> [--as <ns>] [--trust <file.bpub>]... [--require-signed] [--strict] [--store <dir>]",
        "  binaric store init-blake3 [--store <dir>]",
        "  binaric store demo-cloud",
    ]
    .join("\n")
}

fn diff_help() -> String {
    [
        "binaric diff <old> <new> [--format text|markdown|json] [--sexpr|--no-sexpr] [--deny-effect-widening] [--store <dir>] [--git-store <path>]",
        "",
        "<old> and <new> can be any pair of:",
        "  - git refs in the current repo (e.g. 'binaric diff origin/main HEAD')",
        "  - .bnr bundle files (e.g. 'binaric diff old.bnr new.bnr')",
        "  - .binaric/ store directories (e.g. 'binaric diff dirA/.binaric dirB/.binaric')",
        "  - individual subgraphs in one store: 'binaric diff --store .binaric <name_or_hash> <name_or_hash>'",
        "",
        "options:",
        "  --format text|markdown|json   output format (default text)",
        "  --sexpr                       include readable @name-annotated .sexpr diffs (default)",
        "  --no-sexpr                    omit .sexpr diffs",
        "  --deny-effect-widening        fail (after printing) if any existing root widened its declared/derived effects or entry caps",
        "  --git-store <path>            store path inside the repo for git-ref mode (default .binaric);",
        "                                e.g. '--git-store examples/dogfood/.binaric'",
    ]
    .join("\n")
}

fn cmd_diff(args: &[String]) -> Result<(), String> {
    let mut store_dir: Option<PathBuf> = None;
    let mut git_store = String::from(".binaric");
    let mut format = DiffFormat::Text;
    let mut include_sexpr = true;
    let mut deny_effect_widening = false;
    let mut pos: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                let dir = args
                    .get(i + 1)
                    .ok_or_else(|| "--store requires a directory path".to_string())?;
                store_dir = Some(PathBuf::from(dir));
                i += 2;
            }
            "--git-store" => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "--git-store requires a repo-relative store path".to_string())?;
                git_store = p.trim_end_matches('/').to_string();
                i += 2;
            }
            "--format" => {
                let f = args
                    .get(i + 1)
                    .ok_or_else(|| "--format requires text|markdown|json".to_string())?;
                format = match f.as_str() {
                    "text" => DiffFormat::Text,
                    "markdown" => DiffFormat::Markdown,
                    "json" => DiffFormat::Json,
                    other => {
                        return Err(format!(
                            "unknown --format '{other}' (expected text|markdown|json)"
                        ));
                    }
                };
                i += 2;
            }
            "--sexpr" => {
                include_sexpr = true;
                i += 1;
            }
            "--no-sexpr" => {
                include_sexpr = false;
                i += 1;
            }
            "--deny-effect-widening" => {
                deny_effect_widening = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!("{}", diff_help());
                return Ok(());
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag '{other}'\n\n{}", diff_help()));
            }
            other => {
                pos.push(other.to_string());
                i += 1;
            }
        }
    }

    if pos.len() != 2 {
        return Err(diff_help());
    }
    let old_arg = &pos[0];
    let new_arg = &pos[1];

    let old_snap = build_diff_snapshot(old_arg, store_dir.as_deref(), &git_store)?;
    let new_snap = build_diff_snapshot(new_arg, store_dir.as_deref(), &git_store)?;

    let opts = DiffOptions {
        format,
        include_sexpr,
        deny_effect_widening,
    };
    let report = diff(&old_snap, &new_snap, &opts)?;
    print!("{}", render(&report, format));

    if deny_effect_widening && report.widening {
        return Err("effect/capability widening detected".to_string());
    }
    Ok(())
}

/// Resolves one `<old>`/`<new>` argument into a [`Snapshot`].
fn build_diff_snapshot(
    arg: &str,
    store_dir: Option<&Path>,
    git_store: &str,
) -> Result<Snapshot, String> {
    // --store mode: two individual subgraphs (name or hash) in one store.
    if let Some(dir) = store_dir {
        let store = Store::open(dir).map_err(|e| e.to_string())?;
        let hash = store.resolve_name(arg).map_err(|e| e.to_string())?;
        // Use a common synthetic name so the two hashes are compared as a single
        // "modified" root; the label carries the caller's identifier.
        let mut snap = snapshot_from_hash(&store, "subgraph", hash)?;
        snap.label = arg.to_string();
        return Ok(snap);
    }
    let path = Path::new(arg);
    if path.is_dir() {
        let store = Store::open(path).map_err(|e| e.to_string())?;
        return snapshot_from_store(&store, arg);
    }
    if arg.ends_with(".bnr") {
        return snapshot_from_bundle(path, arg);
    }
    // Otherwise: a git ref in the current repo.
    snapshot_from_git_ref(Path::new("."), arg, git_store)
}

fn git_help() -> String {
    [
        "binaric git commands:",
        "  binaric git init [--store <dir>] [--upgrade] [--no-sexpr-cache]",
        "  binaric git textconv <path>",
        "",
        "binaric git init:",
        "  Initializes <store> (default .binaric) in layout v2, or upgrades a v1",
        "  manifest.json store with --upgrade. Appends recommended .gitignore entries",
        "  (.binaric/objects/*.sexpr, .binaric/history/, target/binaric/, dist/, *.bkey.json) and .gitattributes",
        "  entries (.bin and .bnr as binary with diff=binaric; .ref as text eol=lf) idempotently,",
        "  and sets the local git config diff.binaric.textconv = \"binaric git textconv\".",
        "",
        "binaric git textconv:",
        "  Git invokes this with a temporary blob path; decoding depends strictly on the",
        "  file's bytes (no sibling objects/ lookup from a temp path).",
        "  .bin -> canonical object: 2-line header (hash, effects) + print_program",
        "  .bnr -> bundle inspect summary (roots, effects, entry caps, contracts, signatures)",
        "  .ref -> raw 64-hex hash line",
    ]
    .join("\n")
}

fn cmd_git(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("help") | Some("--help") | Some("-h") | None => {
            println!("{}", git_help());
            Ok(())
        }
        Some("init") => cmd_git_init(&args[1..]),
        Some("textconv") => cmd_git_textconv(&args[1..]),
        Some(other) => Err(sub_error("git", Some(other), "init, textconv")),
    }
}

fn cmd_git_init(args: &[String]) -> Result<(), String> {
    let mut store_dir = PathBuf::from(".binaric");
    let mut upgrade = false;
    let mut no_sexpr_cache = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                let dir = args
                    .get(i + 1)
                    .ok_or_else(|| "--store requires a directory path".to_string())?;
                store_dir = PathBuf::from(dir);
                i += 2;
            }
            "--upgrade" => {
                upgrade = true;
                i += 1;
            }
            "--no-sexpr-cache" => {
                no_sexpr_cache = true;
                i += 1;
            }
            other => return Err(format!("unknown flag '{other}'\n{}", git_help())),
        }
    }

    let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
    if upgrade {
        store.upgrade_layout().map_err(|e| e.to_string())?;
    } else {
        store.init_v2().map_err(|e| e.to_string())?;
    }
    if no_sexpr_cache {
        store
            .set_write_sexpr_cache(false)
            .map_err(|e| e.to_string())?;
    }

    let mut store_str = store_dir.to_string_lossy().to_string();
    if cfg!(windows) {
        // Git's ignore and attribute patterns take `/` only.
        store_str = store_str.replace('\\', "/");
    }
    // Nor do they match anything behind a leading `./`.
    while let Some(rest) = store_str.strip_prefix("./") {
        store_str = rest.to_string();
    }
    let gitignore_entries = [
        format!("{store_str}/objects/*.sexpr"),
        format!("{store_str}/history/"),
        "target/binaric/".to_string(),
        "dist/".to_string(),
        "*.bkey.json".to_string(),
        format!("{store_str}/provenance/"),
        format!("{store_str}/mirrors.json"),
        format!("{store_str}/pkg-heads.json"),
    ];
    let gitignore_lines: Vec<&str> = gitignore_entries.iter().map(String::as_str).collect();
    let gi_added = ensure_gitignore_lines(Path::new(".gitignore"), &gitignore_lines)?;

    let gitattr_entries = [
        (
            format!("{store_str}/objects/*.bin"),
            "-text diff=binaric".to_string(),
        ),
        ("*.bnr".to_string(), "-text diff=binaric".to_string()),
        (
            format!("{store_str}/names/*.ref"),
            "text eol=lf".to_string(),
        ),
    ];
    let ga_added = ensure_gitattributes_entries(Path::new(".gitattributes"), &gitattr_entries)?;

    let textconv_status = configure_textconv();

    let mut out = String::new();
    out.push_str("binaric git init\n");
    out.push_str(&format!("  store:        {store_str} (layout v2)\n"));
    out.push_str(&format!(
        "  .gitignore:   {} new entr{}\n",
        gi_added,
        if gi_added == 1 { "y" } else { "ies" }
    ));
    out.push_str(&format!(
        "  .gitattributes: {} new entr{}\n",
        ga_added,
        if ga_added == 1 { "y" } else { "ies" }
    ));
    out.push_str(&format!("  textconv:     {textconv_status}\n"));
    out.push_str(&format!(
        "  note:         {store_str}/history/ is gitignored; fresh clones start with an empty local @prev\n"
    ));
    out.push_str("  collaborators: git config diff.binaric.textconv \"binaric git textconv\"\n");
    print!("{out}");
    Ok(())
}

fn cmd_git_textconv(args: &[String]) -> Result<(), String> {
    if args.len() != 1 {
        return Err("usage: binaric git textconv <path>".to_string());
    }
    let path = &args[0];
    let bytes = fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    print!("{}", textconv_bytes(&bytes)?);
    Ok(())
}

/// Decodes a blob strictly from its bytes (Git passes a temp path, not the repo path).
fn textconv_bytes(bytes: &[u8]) -> Result<String, String> {
    if is_bundle_bytes(bytes) {
        let bundle = Bundle::from_bytes(bytes).map_err(|e| e.to_string())?;
        return Ok(textconv_bundle_summary(&bundle));
    }
    if bytes.starts_with(HASH_DOMAIN_TAG) {
        let prog = decode_canonical_bytes(HASH_FORMAT_VERSION, bytes).map_err(|e| e.to_string())?;
        let hash_hex: String = blake3::hash(bytes)
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let fx = format_effect_names(prog.declared_effects);
        let fx_s = if fx.is_empty() {
            "[]".to_string()
        } else {
            format!("[{}]", fx.join(", "))
        };
        let mut out = format!("; hash: {hash_hex}\n; effects: {fx_s}\n");
        out.push_str(&print_program(&prog));
        return Ok(out);
    }
    if let Some(hash) = parse_ref_bytes(bytes) {
        return Ok(format!("{hash}\n"));
    }
    Err("unrecognized textconv content (not .bin, .bnr, or .ref bytes)".to_string())
}

fn parse_ref_bytes(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?.trim_end();
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    Some(s.to_string())
}

fn textconv_bundle_summary(bundle: &Bundle) -> String {
    let report = bundle.inspect_report();
    let mut out = String::new();
    out.push_str(&format!("; bundle: {}\n", report.bundle_id));
    out.push_str(&format!("; signature: {}\n", report.signature_status));
    for root in &report.roots {
        let fx = format_effect_names(root.imports.effects);
        let fx_s = if fx.is_empty() {
            "[]".to_string()
        } else {
            format!("[{}]", fx.join(", "))
        };
        let caps = if root.imports.entry_caps.is_empty() {
            "[]".to_string()
        } else {
            format!("[{}]", root.imports.entry_caps.join(", "))
        };
        let contracts = if root.imports.contracts.is_empty() {
            "[]".to_string()
        } else {
            format!("[{}]", root.imports.contracts.join(", "))
        };
        out.push_str(&format!("root {} {}\n", root.name, root.hash.to_hex()));
        out.push_str(&format!("  effects: {fx_s}\n"));
        out.push_str(&format!("  entry_caps: {caps}\n"));
        out.push_str(&format!("  contracts: {contracts}\n"));
    }
    if !report.names.is_empty() {
        out.push_str("; names:\n");
        for n in &report.names {
            out.push_str(&format!("  {} {}\n", n.name, n.hash.to_hex()));
        }
    }
    out
}

fn ensure_gitignore_lines(path: &Path, lines: &[&str]) -> Result<usize, String> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let existing_lines: Vec<&str> = existing.lines().map(str::trim_end).collect();
    let mut out = existing.clone();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let mut added = 0usize;
    for line in lines {
        if existing_lines.iter().any(|l| l == line) {
            continue;
        }
        out.push_str(line);
        out.push('\n');
        added += 1;
    }
    if added > 0 {
        fs::write(path, &out).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }
    Ok(added)
}

fn ensure_gitattributes_entries(
    path: &Path,
    entries: &[(String, String)],
) -> Result<usize, String> {
    let existing = fs::read_to_string(path).unwrap_or_default();
    let existing_patterns: Vec<&str> = existing
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    let mut out = existing.clone();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    let mut added = 0usize;
    for (pattern, attrs) in entries {
        if existing_patterns.contains(&pattern.as_str()) {
            continue;
        }
        out.push_str(&format!("{pattern} {attrs}\n"));
        added += 1;
    }
    if added > 0 {
        fs::write(path, &out).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }
    Ok(added)
}

fn configure_textconv() -> String {
    let in_repo = Command::new("git")
        .args(["rev-parse", "--git-dir"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !in_repo {
        return "(skipped: not inside a git repository)".to_string();
    }
    match Command::new("git")
        .args([
            "config",
            "--local",
            "diff.binaric.textconv",
            "binaric git textconv",
        ])
        .status()
    {
        Ok(status) if status.success() => {
            "git config --local diff.binaric.textconv = \"binaric git textconv\"".to_string()
        }
        Ok(_) => "(git config failed)".to_string(),
        Err(e) => format!("(git config failed: {e})"),
    }
}

fn session_help() -> String {
    [
        "binaric session commands:",
        "  binaric session new <file> <pure|io|kv|io,kv> <args_csv_or_-> <results_csv_or_-> [--compact]",
        "  binaric session from-demo <file> [--compact]",
        "  binaric session show <file> [--verbose] [--compact] [--graph-json]",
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
    let (_editor, committed) = Editor::replay_trace(&trace)
        .map_err(|rej| format!("demo replay failed: {}", rej.reason))?;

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

fn cmd_check(
    path: &str,
    store_dir: Option<&Path>,
    graph_json_mode: bool,
    native: bool,
    trust_paths: &[PathBuf],
    enforcement: Option<&Enforcement>,
) -> Result<(), String> {
    let trusted = load_trusted_keys(trust_paths)?;
    let src = fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))?;
    let src = src.strip_prefix('\u{feff}').unwrap_or(&src).to_string();
    let effective_store = match store_dir {
        Some(dir) => Some(dir.to_path_buf()),
        None if Path::new(".binaric").exists() => Some(PathBuf::from(".binaric")),
        None => None,
    };
    let store_opt = match effective_store {
        Some(dir) => Some(Store::open(&dir).map_err(|e| e.to_string())?),
        None => None,
    };
    let (prog, raw_debug_names, raw_src_locs) = parse_program_with_debug_info(
        &src,
        store_opt.as_ref().map(|s| s as &dyn CallTargetResolver),
    )
    .map_err(|e| e.to_string())?;
    let committed = canonicalize_and_hash(&prog).map_err(|e| match e {
        binaric::hash::HashError::Check(ref ce) => binaric::check::format_check_error_with_debug(
            &prog,
            ce,
            Some(&raw_debug_names),
            Some(&raw_src_locs),
        ),
        other => other.to_string(),
    })?;
    if graph_json_mode {
        let doc = if let Some(ref store) = store_opt {
            if !committed.program.call_targets().is_empty() {
                graph_json::from_store_target_with_debug_and_trust(
                    store,
                    &committed,
                    None,
                    Some(&raw_debug_names),
                    &trusted,
                )?
            } else {
                graph_json::from_committed_with_debug(&committed, None, Some(&raw_debug_names))
            }
        } else {
            graph_json::from_committed_with_debug(&committed, None, Some(&raw_debug_names))
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
    } else {
        println!("BLAKE3: {}", committed.hash_hex());
        println!("{}", print_program(&committed.program));
    }
    if native {
        check_native(&committed, store_opt.as_ref())?;
    }
    if let Some(enforcement) = enforcement {
        let roots = [EntryRoot::new(path, &committed)];
        let report = match &store_opt {
            Some(store) => enforcement.evaluate_store(&roots, store)?,
            None => enforcement.evaluate(
                &roots,
                &|_| Err("no store (pass --store <dir>)".to_string()),
                &Provenance::default(),
            )?,
        };
        advisory::enforce(&report)?;
    }
    Ok(())
}

/// `check --native`: fails, naming the op, when `binaric compile` could not lower the program.
fn check_native(committed: &CommittedProgram, store: Option<&Store>) -> Result<(), String> {
    let resolver: &dyn SubgraphResolver = match store {
        Some(store) => store,
        None => &EmptyResolver,
    };
    check_native_lowerable(committed, resolver).map_err(|e| {
        let mut msg = e.to_string();
        // Name the subgraph as the store does.
        for (name, hash) in store.and_then(|s| s.list_names().ok()).unwrap_or_default() {
            let hex = format!("#{})", hash.to_hex());
            if msg.contains(&hex) {
                msg = msg.replace(&hex, &format!("@{name} {hex}"));
                break;
            }
        }
        format!("not native-compilable: {msg}")
    })
}

/// Ends the process with the program's `exit_set` status, if it set one other than 0. Called
/// last, once the program has returned and its output is printed.
fn exit_with_program_status(code: u8) {
    if code != 0 {
        std::process::exit(i32::from(code));
    }
}

/// `(cap exit)` needs no positional argument: explicit arguments that leave out just those
/// match the rest of the signature.
fn omits_only_exit(given: usize, arg_types: &[Type]) -> bool {
    let exits = arg_types.iter().filter(|t| **t == EXIT_CAP).count();
    exits > 0 && given + exits == arg_types.len()
}

/// Builds the arguments accepted by [`omits_only_exit`].
fn fill_exit_caps<S: AsRef<std::ffi::OsStr>>(
    given: &[S],
    arg_types: &[Type],
) -> Result<Vec<HostArg>, String> {
    let mut given = given.iter().enumerate();
    arg_types
        .iter()
        .map(|ty| {
            if *ty == EXIT_CAP {
                return Ok(HostArg::Cap(ResourceId::Exit));
            }
            let (i, raw) = given
                .next()
                .ok_or_else(|| "too few arguments".to_string())?;
            parse_host_arg(os_to_str(raw.as_ref(), &format!("arg {i}"))?, ty, i)
        })
        .collect()
}

const EXIT_CAP: Type = Type::Cap(ResourceId::Exit);

fn keystore_denied_message() -> String {
    "permission denied: program requires (cap keystore); pass --key-slot <name>=<uri>, --key-policy <path.json> or --allow-keystore".to_string()
}

fn take_key_or_profile_flag_os(
    rest: &[std::ffi::OsString],
    i: &mut usize,
    keys: &mut KeyFlags,
    profile: &mut CryptoProfile,
) -> Result<bool, String> {
    let need = |flag: &str| -> Result<String, String> {
        let v = rest
            .get(*i + 1)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        os_to_str(v, &format!("value for {flag}")).map(str::to_string)
    };
    match rest[*i].to_str() {
        Some("--key-slot") => {
            keys.add_slot_arg(&need("--key-slot")?)?;
            *i += 2;
        }
        Some("--key-policy") => {
            keys.policy = Some(need("--key-policy")?);
            *i += 2;
        }
        Some("--min-key-tier") => {
            keys.set_min_tier_arg(&need("--min-key-tier")?)?;
            *i += 2;
        }
        Some("--allow-keystore") => {
            keys.allow = true;
            *i += 1;
        }
        Some("--profile") => {
            *profile = CryptoProfile::parse(&need("--profile")?)?;
            *i += 2;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn cmd_run_os(path: &Path, rest: &[std::ffi::OsString]) -> Result<(), String> {
    if path.is_dir() {
        return Err(format!(
            "'{}' is a directory (expected a .sexpr or .bnr bundle file)",
            path.display()
        ));
    }
    let raw = fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if is_bundle_bytes(&raw) {
        return cmd_run_bundle_os(&raw, rest);
    }

    let mut store_dir: Option<PathBuf> = None;
    let mut fs_root: Option<PathBuf> = None;
    let mut trust_dir: Option<PathBuf> = None;
    let mut use_trust_store = false;
    let mut offline = false;
    let mut fuel: u64 = DEFAULT_FUEL;
    let mut pos_args: Vec<std::ffi::OsString> = Vec::new();
    let mut key_flags = KeyFlags::default();
    let mut profile = CryptoProfile::Default;
    let mut i = 0usize;
    while i < rest.len() {
        if take_key_or_profile_flag_os(rest, &mut i, &mut key_flags, &mut profile)? {
            continue;
        }
        match rest[i].to_str() {
            Some("--offline") => {
                offline = true;
                i += 1;
            }
            Some("--advisories") | Some("--use-advisory-cache") => {
                let step = if rest[i].to_str() == Some("--advisories") {
                    2
                } else {
                    1
                };
                if step == 2 && rest.get(i + 1).is_none() {
                    return Err("--advisories requires a directory path".to_string());
                }
                i += step;
            }
            Some("--store") => {
                let dir = rest
                    .get(i + 1)
                    .ok_or_else(|| "--store requires a directory path".to_string())?;
                store_dir = Some(PathBuf::from(dir));
                i += 2;
            }
            Some("--fs-root") => {
                let dir = rest
                    .get(i + 1)
                    .ok_or_else(|| "--fs-root requires a directory path".to_string())?;
                fs_root = Some(PathBuf::from(dir));
                i += 2;
            }
            Some("--trust-dir") => {
                let dir = rest
                    .get(i + 1)
                    .ok_or_else(|| "--trust-dir requires a directory path".to_string())?;
                trust_dir = Some(PathBuf::from(dir));
                i += 2;
            }
            Some("--use-trust-store") => {
                use_trust_store = true;
                i += 1;
            }
            Some("--fuel") => {
                let raw = rest.get(i + 1).ok_or_else(|| {
                    "--fuel requires a positive integer or 'unlimited'".to_string()
                })?;
                fuel = parse_fuel_arg(os_to_str(raw, "value for --fuel")?)?;
                i += 2;
            }
            Some("--") => {
                pos_args.extend(rest[i + 1..].iter().cloned());
                break;
            }
            _ => {
                pos_args.push(rest[i].clone());
                i += 1;
            }
        }
    }
    let effective_store = match store_dir {
        Some(dir) => Some(dir),
        None if Path::new(".binaric").exists() => Some(PathBuf::from(".binaric")),
        None => None,
    };
    let store_opt = match effective_store {
        Some(dir) => Some(Store::open(&dir).map_err(|e| e.to_string())?),
        None => None,
    };
    let src = std::str::from_utf8(&raw).map_err(|e| {
        format!(
            "failed to read '{}' as UTF-8 S-expression: {e}",
            path.display()
        )
    })?;
    let (prog, raw_debug_names, raw_src_locs) = parse_program_with_debug_info(
        src,
        store_opt.as_ref().map(|s| s as &dyn CallTargetResolver),
    )
    .map_err(|e| e.to_string())?;
    let committed = canonicalize_and_hash(&prog).map_err(|e| match e {
        binaric::hash::HashError::Check(ref ce) => binaric::check::format_check_error_with_debug(
            &prog,
            ce,
            Some(&raw_debug_names),
            Some(&raw_src_locs),
        ),
        other => other.to_string(),
    })?;
    let body = committed
        .program
        .regions
        .get(&committed.program.body)
        .ok_or_else(|| "missing body region".to_string())?;
    let body_args = &body.args;
    let non_cap_types: Vec<&Type> = body_args
        .iter()
        .filter(|t| !matches!(t, Type::Cap(_)))
        .collect();
    let has_args_cap = body_args
        .iter()
        .any(|t| matches!(t, Type::Cap(ResourceId::Args)));
    let (host_args, prog_args): (Vec<HostArg>, Vec<Vec<u8>>) = if has_args_cap {
        if pos_args.len() < non_cap_types.len() {
            let expected_non_cap: Vec<String> = non_cap_types
                .iter()
                .map(|t| binaric::sexpr::format_type(t))
                .collect();
            return Err(format!(
                "argument count mismatch for '{}': got {} arg(s); expected at least {} non-cap arg(s) [{}] followed by [program-args...]\nusage: binaric run <file.sexpr> [--store <dir>] [--fs-root <dir>] [--fuel <n|unlimited>] [args...]",
                path.display(),
                pos_args.len(),
                non_cap_types.len(),
                expected_non_cap.join(" "),
            ));
        }
        let mut built = Vec::with_capacity(body_args.len());
        let mut cursor = 0usize;
        for ty in body_args {
            match ty {
                Type::Cap(res) => built.push(HostArg::Cap(res.clone())),
                other => {
                    let s = os_to_str(&pos_args[cursor], &format!("arg {cursor}"))?;
                    built.push(parse_host_arg(s, other, cursor)?);
                    cursor += 1;
                }
            }
        }
        let extra = pos_args[non_cap_types.len()..]
            .iter()
            .map(|s| os_str_to_bytes(s))
            .collect::<Result<Vec<_>, _>>()?;
        (built, extra)
    } else if pos_args.len() == body_args.len() {
        let built = body_args
            .iter()
            .enumerate()
            .map(|(i, ty)| {
                let s = os_to_str(&pos_args[i], &format!("arg {i}"))?;
                parse_host_arg(s, ty, i)
            })
            .collect::<Result<Vec<_>, _>>()?;
        (built, Vec::new())
    } else if omits_only_exit(pos_args.len(), body_args) {
        (fill_exit_caps(&pos_args, body_args)?, Vec::new())
    } else if pos_args.len() == non_cap_types.len() {
        let mut built = Vec::with_capacity(body_args.len());
        let mut cursor = 0usize;
        for ty in body_args {
            match ty {
                Type::Cap(res) => built.push(HostArg::Cap(res.clone())),
                other => {
                    let s = os_to_str(&pos_args[cursor], &format!("arg {cursor}"))?;
                    built.push(parse_host_arg(s, other, cursor)?);
                    cursor += 1;
                }
            }
        }
        (built, Vec::new())
    } else {
        let expected_all: Vec<String> = body_args.iter().map(binaric::sexpr::format_type).collect();
        let expected_non_cap: Vec<String> = non_cap_types
            .iter()
            .map(|t| binaric::sexpr::format_type(t))
            .collect();
        return Err(format!(
            "argument count mismatch for '{}': got {} arg(s); expected {} non-cap arg(s) [{}] or all {} arg(s) [{}]\nusage: binaric run <file.sexpr> [--store <dir>] [--fs-root <dir>] [--fuel <n|unlimited>] [args...]",
            path.display(),
            pos_args.len(),
            non_cap_types.len(),
            expected_non_cap.join(" "),
            body_args.len(),
            expected_all.join(" "),
        ));
    };

    // v0.19b: `(cap keystore)` is default-deny; any key-slot flag grants it.
    let wants_keystore = body_args
        .iter()
        .any(|t| matches!(t, Type::Cap(ResourceId::KeyStore)));
    if wants_keystore && !key_flags.grants_keystore() {
        return Err(keystore_denied_message());
    }
    {
        let resolver: &dyn SubgraphResolver = match &store_opt {
            Some(store) => store,
            None => &EmptyResolver,
        };
        enforce_crypto_profile(&committed, None, resolver, None, profile)?;
    }

    // v0.21a: `OsHost` here has no window backend, so refuse at entry instead of running a UI
    // program against nothing. `RecordingHost` (no `--fs-root`) supplies a scripted window.
    if fs_root.is_some()
        && body_args
            .iter()
            .any(|t| matches!(t, Type::Cap(ResourceId::Window)))
    {
        return Err(
            "permission denied: this program requires (cap window), which `--fs-root` (OS host) cannot supply; UI apps run as .bnr bundles inside binaric-ui"
                .to_string(),
        );
    }

    let trust_ring = load_optional_trust_ring(trust_dir.as_deref(), use_trust_store, &[])?;
    let (lines, results, exit_code) = if let Some(dir) = fs_root {
        let mut host = OsHost::with_fs_root(dir)
            .with_args(prog_args)
            .with_inherited_stdin(true);
        if let Some(ring) = trust_ring {
            host = host.with_trust(ring);
        }
        key_flags.apply(&mut host.crypto_vault)?;
        let results = match &store_opt {
            Some(store) => exec_with_resolver(&committed, host_args, &mut host, store, fuel),
            None => exec(&committed, host_args, &mut host, fuel),
        }
        .map_err(|e| e.to_string())?;
        (std::mem::take(&mut host.lines), results, host.exit_code())
    } else {
        let mut host = RecordingHost::default().with_args(prog_args);
        host.trust = trust_ring;
        key_flags.apply(&mut host.crypto_vault.0)?;
        // #42: the scripted host reads stdin from `stdin_buf`, so a program that takes
        // `(cap stdin)` gets this process's piped input, read to end of input up front.
        if body_args
            .iter()
            .any(|t| matches!(t, Type::Cap(ResourceId::Stdin)))
        {
            io::stdin()
                .read_to_end(&mut host.stdin_buf)
                .map_err(|e| format!("failed to read stdin: {e}"))?;
        }
        let results = match &store_opt {
            Some(store) => exec_with_resolver(&committed, host_args, &mut host, store, fuel),
            None => exec(&committed, host_args, &mut host, fuel),
        }
        .map_err(|e| e.to_string())?;
        let exit_code = host.exit_code();
        (host.lines, results, exit_code)
    };

    binaric::advisory_sync::maybe_refresh_and_warn_runtime(
        advisory::RuntimeComponent::Binaric,
        binaric::VERSION,
        Some(committed.program.declared_effects),
        offline,
    );
    for line in &lines {
        println!("{line}");
    }
    eprintln!("results={results:?}");
    exit_with_program_status(exit_code);
    Ok(())
}

fn bundle_grant_hint(cap: &str) -> &'static str {
    match cap {
        "fs_root" => "--fs-root <dir>",
        "net" => "--allow-net <policy|any>",
        "dns" => "--allow-dns",
        "sched" => "--allow-sched",
        "secret" => "--secret KEY=VALUE",
        "kv" => "--kv <path|:memory:>",
        "http" => "--allow-http",
        "public_rng" | "key_rng" | "nonce_counter" => "--allow-crypto",
        "env" => "--allow-env <NAME>",
        "proc" => "--allow-exec <abs-path>",
        "keystore" => "--key-slot <name>=<uri>, --key-policy <path.json> or --allow-keystore",
        "window" => "no flag: UI apps run as .bnr bundles inside binaric-ui",
        "clipboard" => "no flag: pass --allow-clipboard to binaric-ui",
        "trust" => "--trust-dir <dir> or --use-trust-store",
        c if c.starts_with("pin:") => "--allow-pin <n>",
        c if c.starts_with("pwm:")
            || c.starts_with("i2c:")
            || c.starts_with("spi:")
            || c.starts_with("audio:")
            || c.starts_with("led:")
            || c.starts_with("touch:")
            || c.starts_with("display:")
            || c.starts_with("dir:")
            || c == "ota" =>
        {
            "--allow-hw <cap> or --policy <device.json>"
        }
        _ => "(no grant flag supported in this runtime)",
    }
}

fn load_trusted_keys(trust_paths: &[PathBuf]) -> Result<Vec<TrustedPubKey>, String> {
    let mut trusted = Vec::with_capacity(trust_paths.len());
    for p in trust_paths {
        let pk = load_pubkey_file(p).map_err(|e| e.to_string())?;
        trusted.push(pk.to_trusted().map_err(|e| e.to_string())?);
    }
    Ok(trusted)
}

/// `--trust-dir` must exist. `--use-trust-store` treats a missing default directory as empty.
fn load_optional_trust_ring(
    trust_dir: Option<&Path>,
    use_store: bool,
    merge: &[PathBuf],
) -> Result<Option<binaric::trust::TrustRing>, String> {
    if trust_dir.is_none() && !use_store {
        return Ok(None);
    }
    let ring = if let Some(dir) = trust_dir {
        binaric::trust::load_trust_dir(dir)?
    } else {
        let dir = binaric::trust::default_trust_dir()?;
        binaric::trust::load_trust_dir_or_empty(&dir)?
    };
    Ok(Some(binaric::trust::merge_bpub_files(ring, merge)?))
}

fn trusted_from_ring(ring: &binaric::trust::TrustRing) -> Vec<TrustedPubKey> {
    ring.entries()
        .iter()
        .map(|e| TrustedPubKey {
            alg: e.alg,
            pubkey: e.pubkey.clone(),
        })
        .collect()
}

fn verify_bundle_trust(
    bundle: &Bundle,
    trust_paths: &[PathBuf],
    require_signed: bool,
    strict: bool,
) -> Result<Vec<VerifiedSignature>, String> {
    verify_bundle_trust_extra(bundle, trust_paths, &[], require_signed, strict)
}

fn verify_bundle_trust_extra(
    bundle: &Bundle,
    trust_paths: &[PathBuf],
    extra: &[TrustedPubKey],
    require_signed: bool,
    strict: bool,
) -> Result<Vec<VerifiedSignature>, String> {
    // Invalid signatures are reported before a bad `--trust` file.
    reject_invalid_bundle_signatures(bundle)?;
    let mut trusted = load_trusted_keys(trust_paths)?;
    trusted.extend_from_slice(extra);
    bundle.enforce_trust(&trusted, require_signed, strict)
}

fn reject_invalid_bundle_signatures(bundle: &Bundle) -> Result<(), String> {
    if bundle.has_invalid_signature() {
        return Err(
            "untrusted or invalid bundle signature: bundle contains an invalid signature"
                .to_string(),
        );
    }
    if bundle.has_invalid_provenance() {
        return Err(
            "untrusted or invalid bundle signature: bundle contains an invalid package provenance signature"
                .to_string(),
        );
    }
    Ok(())
}

fn cmd_run_bundle_os(raw: &[u8], args: &[std::ffi::OsString]) -> Result<(), String> {
    let mut root_name: Option<String> = None;
    let mut engine = CloudEngine::Birc;
    let mut fs_root: Option<PathBuf> = None;
    let mut grant_net = false;
    let mut root_net_policy: Option<NetPolicy> = None;
    let mut grant_dns = false;
    let mut grant_sched = false;
    let mut grant_secret = false;
    let mut secrets: BTreeMap<String, String> = BTreeMap::new();
    let mut kv_spec: Option<String> = None;
    let mut grant_http = false;
    let mut grant_crypto = false;
    let mut granted_pins: Vec<u16> = Vec::new();
    let mut granted_hw: Vec<ResourceId> = Vec::new();
    let mut policy_path: Option<PathBuf> = None;
    let mut ota_stage: Option<PathBuf> = None;
    let mut tls_cas: Vec<String> = Vec::new();
    let mut tls_cert: Option<String> = None;
    let mut tls_key: Option<String> = None;
    let mut trust_paths: Vec<PathBuf> = Vec::new();
    let mut trust_auditor_paths: Vec<PathBuf> = Vec::new();
    let mut trust_dir: Option<PathBuf> = None;
    let mut use_trust_store = false;
    let mut advisories_dir: Option<PathBuf> = None;
    let mut use_advisory_cache = false;
    let mut offline = false;
    let mut require_signed = false;
    let mut strict = false;
    let mut fixed_clock_ms: Option<i64> = None;
    let mut trace_out: Option<PathBuf> = None;
    let mut no_fastpath = false;
    let mut fuel: u64 = DEFAULT_FUEL;
    let mut allow_env: Vec<String> = Vec::new();
    let mut allow_exec: Vec<PathBuf> = Vec::new();
    let mut exec_cwd: Option<PathBuf> = None;
    let mut pos_args: Vec<&std::ffi::OsStr> = Vec::new();
    let mut key_flags = KeyFlags::default();
    let mut profile = CryptoProfile::Default;

    let mut i = 0;
    while i < args.len() {
        if take_key_or_profile_flag_os(args, &mut i, &mut key_flags, &mut profile)? {
            continue;
        }
        match args[i].to_str() {
            Some("--root") => {
                let r = os_to_str(
                    args.get(i + 1)
                        .ok_or_else(|| "--root requires a root name".to_string())?,
                    "value for --root",
                )?;
                root_name = Some(r.to_string());
                i += 2;
            }
            Some("--engine") => {
                let r = os_to_str(
                    args.get(i + 1)
                        .ok_or_else(|| "--engine requires birc or interp".to_string())?,
                    "value for --engine",
                )?;
                engine = parse_cloud_engine(r)?;
                i += 2;
            }
            Some("--fs-root") => {
                let d = args
                    .get(i + 1)
                    .ok_or_else(|| "--fs-root requires a directory path".to_string())?;
                fs_root = Some(PathBuf::from(d));
                i += 2;
            }
            Some("--allow-net") => {
                let pol_raw = os_to_str(
                    args.get(i + 1)
                        .ok_or_else(|| "--allow-net requires a policy or 'any'".to_string())?,
                    "value for --allow-net",
                )?;
                grant_net = true;
                if pol_raw != "any" && pol_raw != "*" {
                    let parsed = NetPolicy::parse(pol_raw.as_bytes()).map_err(|_| {
                        format!(
                            "invalid --allow-net policy '{pol_raw}' (expected 'any', '*', or one of 'host:<name>', 'cidr:<ip>/<prefix>' and 'lan', then optionally ';port:<n>' or ';ports:<lo>-<hi>')"
                        )
                    })?;
                    root_net_policy = Some(parsed);
                } else {
                    root_net_policy = None;
                }
                i += 2;
            }
            Some("--allow-dns") => {
                grant_dns = true;
                i += 1;
            }
            Some("--allow-sched") => {
                grant_sched = true;
                i += 1;
            }
            Some("--secret") => {
                let kv_raw = os_to_str(
                    args.get(i + 1)
                        .ok_or_else(|| "--secret requires KEY=VALUE".to_string())?,
                    "value for --secret",
                )?;
                let (k, v) = parse_secret_kv(kv_raw)?;
                grant_secret = true;
                secrets.insert(k, v);
                i += 2;
            }
            Some("--kv") => {
                let path_raw = os_to_str(
                    args.get(i + 1)
                        .ok_or_else(|| "--kv requires <path> or ':memory:'".to_string())?,
                    "value for --kv",
                )?;
                kv_spec = Some(path_raw.to_string());
                i += 2;
            }
            Some("--allow-http") => {
                grant_http = true;
                i += 1;
            }
            Some("--tls-ca") | Some("--tls-cert") | Some("--tls-key") => {
                let flag = args[i].to_str().unwrap();
                let v = os_to_str(
                    args.get(i + 1)
                        .ok_or_else(|| format!("{flag} requires a PEM path"))?,
                    &format!("value for {flag}"),
                )?
                .to_string();
                match flag {
                    "--tls-ca" => tls_cas.push(v),
                    "--tls-cert" => tls_cert = Some(v),
                    _ => tls_key = Some(v),
                }
                i += 2;
            }
            Some("--allow-crypto") => {
                grant_crypto = true;
                i += 1;
            }
            Some("--policy") => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "--policy requires a device policy JSON path".to_string())?;
                policy_path = Some(PathBuf::from(p));
                i += 2;
            }
            Some("--ota-stage") => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "--ota-stage requires an output path".to_string())?;
                ota_stage = Some(PathBuf::from(p));
                i += 2;
            }
            Some("--allow-hw") => {
                let raw_cap = os_to_str(
                    args.get(i + 1).ok_or_else(|| {
                        "--allow-hw requires a cap like pwm:0, i2c:0, spi:0, audio:0".to_string()
                    })?,
                    "value for --allow-hw",
                )?;
                match ResourceId::from_name(raw_cap) {
                    Some(r) if r.is_hw() => granted_hw.push(r),
                    _ => return Err(format!("--allow-hw: '{raw_cap}' is not a hardware cap")),
                }
                i += 2;
            }
            Some("--allow-pin") => {
                let raw_pin = os_to_str(
                    args.get(i + 1)
                        .ok_or_else(|| "--allow-pin requires a GPIO number".to_string())?,
                    "value for --allow-pin",
                )?;
                let pin = raw_pin
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --allow-pin '{raw_pin}': {e}"))?;
                granted_pins.push(pin);
                i += 2;
            }
            Some("--allow-env") => {
                let name = os_to_str(
                    args.get(i + 1).ok_or_else(|| {
                        "--allow-env requires an environment variable name".to_string()
                    })?,
                    "value for --allow-env",
                )?;
                if name.is_empty() || name.contains('=') || name.contains('\0') {
                    return Err(format!("invalid --allow-env name '{name}'"));
                }
                allow_env.push(name.to_string());
                i += 2;
            }
            Some("--allow-exec") => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "--allow-exec requires an absolute program path".to_string())?;
                let p = PathBuf::from(p);
                if !p.is_absolute() {
                    return Err(format!(
                        "--allow-exec '{}' must be an absolute path",
                        p.display()
                    ));
                }
                allow_exec.push(p);
                i += 2;
            }
            Some("--exec-cwd") => {
                let d = args
                    .get(i + 1)
                    .ok_or_else(|| "--exec-cwd requires a directory path".to_string())?;
                exec_cwd = Some(PathBuf::from(d));
                i += 2;
            }
            Some("--trust") => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "--trust requires a .bpub.json public key path".to_string())?;
                trust_paths.push(PathBuf::from(p));
                i += 2;
            }
            Some("--trust-auditor") => {
                let p = args.get(i + 1).ok_or_else(|| {
                    "--trust-auditor requires a .bpub.json public key path".to_string()
                })?;
                trust_auditor_paths.push(PathBuf::from(p));
                i += 2;
            }
            Some("--advisories") => {
                let d = args
                    .get(i + 1)
                    .ok_or_else(|| "--advisories requires a directory path".to_string())?;
                advisories_dir = Some(PathBuf::from(d));
                i += 2;
            }
            Some("--use-advisory-cache") => {
                use_advisory_cache = true;
                i += 1;
            }
            Some("--offline") => {
                offline = true;
                i += 1;
            }
            Some("--trust-dir") => {
                let dir = args
                    .get(i + 1)
                    .ok_or_else(|| "--trust-dir requires a directory path".to_string())?;
                trust_dir = Some(PathBuf::from(dir));
                i += 2;
            }
            Some("--use-trust-store") => {
                use_trust_store = true;
                i += 1;
            }
            Some("--require-signed") => {
                require_signed = true;
                i += 1;
            }
            Some("--strict") => {
                strict = true;
                i += 1;
            }
            Some("--clock-ms") => {
                let raw_ms = os_to_str(
                    args.get(i + 1)
                        .ok_or_else(|| "--clock-ms requires an integer".to_string())?,
                    "value for --clock-ms",
                )?;
                fixed_clock_ms = Some(
                    raw_ms
                        .parse::<i64>()
                        .map_err(|e| format!("invalid --clock-ms '{raw_ms}': {e}"))?,
                );
                i += 2;
            }
            Some("--trace-out") => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "--trace-out requires a file path".to_string())?;
                trace_out = Some(PathBuf::from(p));
                i += 2;
            }
            Some("--fuel") => {
                let raw = os_to_str(
                    args.get(i + 1).ok_or_else(|| {
                        "--fuel requires a positive integer or 'unlimited'".to_string()
                    })?,
                    "value for --fuel",
                )?;
                fuel = parse_fuel_arg(raw)?;
                i += 2;
            }
            Some("--no-fastpath") => {
                no_fastpath = true;
                i += 1;
            }
            Some("--") => {
                for a in &args[i + 1..] {
                    pos_args.push(a.as_os_str());
                }
                break;
            }
            Some(flag) if flag.starts_with("--") => {
                return Err(format!(
                    "unknown option '{flag}' for bundle run (pass '--' before program arguments)"
                ));
            }
            _ => {
                pos_args.push(args[i].as_os_str());
                i += 1;
            }
        }
    }

    let bundle = Bundle::from_bytes(raw).map_err(|e| e.to_string())?;
    let trust_ring = load_optional_trust_ring(trust_dir.as_deref(), use_trust_store, &trust_paths)?;
    let extra = trust_ring
        .as_ref()
        .map(trusted_from_ring)
        .unwrap_or_default();
    verify_bundle_trust_extra(&bundle, &trust_paths, &extra, require_signed, strict)?;
    let policy = match &policy_path {
        Some(p) => {
            let policy = DevicePolicy::load(p).map_err(|e| e.to_string())?;
            // The device policy governs the running app as well as anything it OTA-applies.
            let report = policy.check_bundle(&bundle);
            if !report.accepted() {
                return Err(format!(
                    "device policy '{}' rejects this bundle: {}",
                    policy.device,
                    serde_json::to_string(&report.violations).unwrap_or_default()
                ));
            }
            Some(policy)
        }
        None => None,
    };
    let (_root_meta, committed, imports) = bundle
        .select_root(root_name.as_deref())
        .map_err(|e| e.to_string())?;
    let adv_trust = TrustOpts {
        trust: trust_paths.clone(),
        trust_auditor: trust_auditor_paths,
        trust_dir: trust_dir.clone(),
        use_store: use_trust_store,
    };
    binaric::advisory_sync::warn_bundle_advisories(
        &bundle,
        advisories_dir.as_deref(),
        use_advisory_cache,
        &adv_trust,
    );
    binaric::advisory_sync::maybe_refresh_and_warn_runtime(
        advisory::RuntimeComponent::Binaric,
        binaric::VERSION,
        Some(imports.effects.union(committed.program.declared_effects)),
        offline,
    );

    // Step 11: Default-deny authority check against entry caps.
    let mut granted: BTreeSet<String> = [
        "stdout", "stderr", "stdin", "log", "clock", "mono", "args", "exit",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    for pin in &granted_pins {
        granted.insert(ResourceId::Pin(*pin).name().into_owned());
    }
    for r in &granted_hw {
        granted.insert(r.name().into_owned());
    }
    if let Some(policy) = &policy {
        granted.extend(policy.granted_cap_names());
    }
    if fs_root.is_some() {
        granted.insert("fs_root".to_string());
    }
    if grant_net {
        granted.insert("net".to_string());
    }
    if grant_sched {
        granted.insert("sched".to_string());
    }
    if grant_dns {
        granted.insert("dns".to_string());
    }
    if grant_secret {
        granted.insert("secret".to_string());
    }
    if kv_spec.is_some() {
        granted.insert("kv".to_string());
    }
    if grant_http {
        granted.insert("http".to_string());
    }
    if grant_crypto {
        granted.insert("public_rng".to_string());
        granted.insert("key_rng".to_string());
        granted.insert("nonce_counter".to_string());
    }
    // v0.10: `Cap<Env>` / `Cap<Proc>` are granted only with a non-empty allowlist.
    if !allow_env.is_empty() {
        granted.insert("env".to_string());
    }
    if !allow_exec.is_empty() {
        granted.insert("proc".to_string());
    }
    // v0.19b: `Cap<KeyStore>` is granted only by a key-slot flag.
    if key_flags.grants_keystore() {
        granted.insert("keystore".to_string());
    }
    if trust_ring.is_some() {
        granted.insert("trust".to_string());
    }

    let mut missing: Vec<String> = Vec::new();
    let mut seen_missing = BTreeSet::new();
    for cap in &imports.entry_caps {
        if !granted.contains(cap.as_str()) && seen_missing.insert(cap.clone()) {
            missing.push(format!("{cap} (pass {})", bundle_grant_hint(cap)));
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "permission denied: bundle requires explicit capability grant(s): {}",
            missing.join(", ")
        ));
    }

    enforce_crypto_profile(committed, root_name.as_deref(), &bundle, None, profile)?;

    let body_args = &committed.program.regions[&committed.program.body].args;
    let non_cap_types: Vec<&Type> = body_args
        .iter()
        .filter(|ty| !matches!(ty, Type::Cap(_)))
        .collect();
    let has_args_cap = body_args
        .iter()
        .any(|ty| matches!(ty, Type::Cap(ResourceId::Args)));
    let prog_args: Vec<Vec<u8>> = if has_args_cap {
        if pos_args.len() < non_cap_types.len() {
            return Err(format!(
                "root expects at least {} positional value argument(s) ({:?}) followed by optional program args, got {}",
                non_cap_types.len(),
                non_cap_types,
                pos_args.len()
            ));
        }
        pos_args[non_cap_types.len()..]
            .iter()
            .map(|s| os_str_to_bytes(s))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        if pos_args.len() != non_cap_types.len() {
            return Err(format!(
                "root expects {} positional value argument(s) ({:?}), got {}",
                non_cap_types.len(),
                non_cap_types,
                pos_args.len()
            ));
        }
        Vec::new()
    };

    let mut host_args = Vec::with_capacity(body_args.len());
    let mut pos_cursor = 0usize;
    for ty in body_args {
        match ty {
            Type::Cap(res) => host_args.push(HostArg::Cap(res.clone())),
            other => {
                let s = os_to_str(pos_args[pos_cursor], &format!("arg {pos_cursor}"))?;
                host_args.push(parse_host_arg(s, other, pos_cursor)?);
                pos_cursor += 1;
            }
        }
    }

    let mut host = OsHost::new()
        .with_args(prog_args)
        .with_inherited_stdin(true);
    if let Some(ring) = trust_ring {
        host = host.with_trust(ring);
    }
    key_flags.apply(&mut host.crypto_vault)?;
    host.fs_root_path = fs_root;
    host.root_net_policy = root_net_policy;
    host.secrets = secrets;
    host.fixed_clock_ms = fixed_clock_ms;
    host.trace_out_path = trace_out;
    host.ota_policy = policy;
    host.ota_stage_path = ota_stage;
    host = host
        .with_env_allow(&allow_env)
        .with_exec_allow(allow_exec)?;
    if let Some(dir) = exec_cwd {
        host = host.with_exec_cwd(dir);
    }
    for ca in &tls_cas {
        host = host.with_tls_ca_pem(ca)?;
    }
    match (&tls_cert, &tls_key) {
        (Some(c), Some(k)) => host = host.with_tls_identity_pem(c, k)?,
        (None, None) => {}
        _ => return Err("--tls-cert and --tls-key must be given together".to_string()),
    }
    if let Some(ref kv_path) = kv_spec {
        if kv_path != ":memory:" && Path::new(kv_path).exists() {
            let kv_raw = fs::read(kv_path)
                .map_err(|e| format!("failed to read --kv file '{kv_path}': {e}"))?;
            host.kv = serde_json::from_slice(&kv_raw)
                .map_err(|e| format!("invalid --kv JSON '{kv_path}': {e}"))?;
        }
    }

    let results = match engine {
        CloudEngine::Birc => {
            let image = compile_to_bytecode(committed);
            vm_exec_with_fastpath(&image, host_args, &mut host, &bundle, fuel, !no_fastpath)
                .map_err(|e| format!("{e}"))?
        }
        CloudEngine::Interp => exec_with_resolver(committed, host_args, &mut host, &bundle, fuel)
            .map_err(|e| e.to_string())?,
    };

    if let Some(ref kv_path) = kv_spec {
        if kv_path != ":memory:" {
            let bytes = serde_json::to_vec_pretty(&host.kv).map_err(|e| e.to_string())?;
            fs::write(kv_path, bytes)
                .map_err(|e| format!("failed to write --kv file '{kv_path}': {e}"))?;
        }
    }

    for line in &host.lines {
        println!("{line}");
    }
    if let Some((status, ref body)) = host.http_response {
        println!("HTTP {status}");
        println!("{body}");
    }
    for r in &results {
        if !matches!(r, HostResult::Cap(_)) {
            println!("{}", format_host_result_cli(r));
        }
    }
    eprintln!("results={results:?}");
    let exit_code = host.exit_code();
    // Exiting skips destructors, and the host's wipe keys and flush TPM handles.
    drop(host);
    exit_with_program_status(exit_code);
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
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read session '{path}': {e}"))?;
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
            "fs" => mask = mask.union(EffectMask::FS),
            "net" => mask = mask.union(EffectMask::NET),
            "crypto" => mask = mask.union(EffectMask::CRYPTO),
            "hw" => mask = mask.union(EffectMask::HW),
            "raw" => mask = mask.union(EffectMask::RAW),
            "sched" => mask = mask.union(EffectMask::SCHED),
            "proc" => mask = mask.union(EffectMask::PROC),
            "env" => mask = mask.union(EffectMask::ENV),
            "ui" => mask = mask.union(EffectMask::UI),
            "clipboard" => mask = mask.union(EffectMask::CLIPBOARD),
            "trust" => mask = mask.union(EffectMask::TRUST),
            other => {
                return Err(format!(
                    "unknown effect flag '{other}' (expected pure, io, kv, secret, clock, http, fs, net, crypto, hw, raw, sched, proc, env, ui, clipboard, trust)"
                ))
            }
        }
    }
    Ok(mask)
}

fn parse_type_token(raw: &str) -> Result<Type, String> {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        "i64" => Ok(Type::I64),
        "bool" => Ok(Type::Bool),
        "str" => Ok(Type::Str),
        "bytes" => Ok(Type::Bytes),
        other => {
            let inner = other
                .strip_prefix("cap:")
                .or_else(|| other.strip_prefix("cap(").and_then(|s| s.strip_suffix(')')))
                .unwrap_or(other);
            ResourceId::from_name(inner).map(Type::Cap).ok_or_else(|| {
                format!(
                    "unknown type '{other}' (expected i64, bool, str, bytes, or cap:<resource>)"
                )
            })
        }
    }
}

fn parse_type_csv(raw: &str) -> Result<Vec<Type>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return Ok(Vec::new());
    }
    trimmed.split(',').map(parse_type_token).collect()
}

fn format_hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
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
    if effects.contains(EffectMask::FS) {
        flags.push("fs");
    }
    if effects.contains(EffectMask::NET) {
        flags.push("net");
    }
    if effects.contains(EffectMask::CRYPTO) {
        flags.push("crypto");
    }
    if effects.contains(EffectMask::HW) {
        flags.push("hw");
    }
    if effects.contains(EffectMask::RAW) {
        flags.push("raw");
    }
    if effects.contains(EffectMask::SCHED) {
        flags.push("sched");
    }
    if effects.contains(EffectMask::PROC) {
        flags.push("proc");
    }
    if effects.contains(EffectMask::ENV) {
        flags.push("env");
    }
    if effects.contains(EffectMask::UI) {
        flags.push("ui");
    }
    if effects.contains(EffectMask::CLIPBOARD) {
        flags.push("clipboard");
    }
    if effects.contains(EffectMask::TRUST) {
        flags.push("trust");
    }
    format!("[{}]", flags.join(" "))
}

fn format_type_compact(ty: &Type) -> String {
    match ty {
        Type::I64 => "i64".to_string(),
        Type::Bool => "bool".to_string(),
        Type::Str => "str".to_string(),
        Type::Bytes => "bytes".to_string(),
        Type::Buf => "buf".to_string(),
        Type::Cap(res) => format!("cap:{}", res.name()),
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
    let in_s: Vec<String> = ls
        .in_region
        .iter()
        .copied()
        .map(format_src_compact)
        .collect();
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
            let graph_json_flag = args[1..].iter().any(|a| a == "--graph-json");
            if graph_json_flag && (compact || verbose) {
                return Err(
                    "cannot combine --graph-json with --compact or --verbose in session show"
                        .to_string(),
                );
            }
            let pos: Vec<&String> = args[1..]
                .iter()
                .filter(|a| *a != "--verbose" && *a != "--compact" && *a != "--graph-json")
                .collect();
            let file = pos.first().copied().ok_or_else(session_help)?;
            let session = load_session(file)?;
            if graph_json_flag {
                let doc = graph_json::from_editor(&session.editor);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
                Ok(())
            } else if compact {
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
                        return Err(format!(
                            "batch rejected at line {line}: {}",
                            rejection.reason
                        ));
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
            println!(
                "{}",
                serde_json::to_string(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(sub_error("session", other, SESSION_SUBS)),
    }
}

fn project_help() -> String {
    [
        "binaric project commands:",
        "  binaric project check [path] [--strict] [--profile <default|cnsa-2.0>] [--advisories <dir>] [--trust <author.bpub.json>]... [--trust-auditor <auditor.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]",
        "  binaric project test [path | --path <manifest>] [--fuel <n|unlimited>] [--jobs <n> | -j <n>]",
        "  binaric project build [target] [--all] [--path <manifest>]",
        "  binaric project import-dir <dir> [--recursive | -r] [--store <dir>]",
        "  binaric project export-sexpr <dir> [--store <dir>]",
        "  binaric project sbom [--path <binaric.json>] [-o <out.cdx.json>]",
        "",
        "binaric project check:",
        "  Loads binaric.json (default ./binaric.json), resolves every target root against",
        "  the project store (default .binaric relative to the manifest), validates the",
        "  transitive closure, audits cloud/bundle/elf targets against allow/deny effects,",
        "  and runs DevicePolicy::check_bundle for birc targets. --strict additionally",
        "  fails on unpropagated (superseded) call targets and annotation mismatches.",
        "  --profile cnsa-2.0 rejects any root whose call closure uses sha256, hmac_sha256,",
        "  ed25519, ecdsa_p384 or tls_accept_with_key contracts.",
        "  --advisories <dir> (or binaric.json \"advisories\") fails on a trusted security or",
        "  critical retraction/advisory of any reachable cell unless binaric.json waives it.",
        "",
        "binaric project test:",
        "  Runs each test under a pure, default-deny RecordingHost: interp and BIRC must",
        "  agree on results. Set \"cli_args\": [...] to grant (cap args); (cap exit) is always granted; other caps stay",
        "  denied. expect_bool / expect_i64 / expect_str / expect_bytes (hex) /",
        "  expect_bytes_utf8 (text) assert the first non-cap result. --fuel sets each engine's",
        "  step budget per test (default 10000). --jobs sets how many tests run at once (default:",
        "  one per CPU); the report keeps manifest order.",
        "",
        "binaric project build:",
        "  Builds one target (or --all). Never mutates .binaric/ and never signs. Produces",
        "  unsigned .bnr (bundle), .birc (bytecode), or an ELF (native) — byte-reproducible",
        "  for bundle/birc; ELF fails cleanly with no partial output on unsupported constructs.",
        "  \"strip\": true on an elf target leaves out symbols and debug info.",
        "",
        "binaric project import-dir <dir>:",
        "  Imports a folder of .sexpr files in strict callee-before-caller order; a cycle or",
        "  missing @name callee fails the import. Subdirectories are skipped with a warning;",
        "  --recursive imports them too (not hidden or symlinked ones). A cell is named after",
        "  its file alone, so two files with the same name in different directories are an error.",
        "",
        "binaric project export-sexpr <dir>:",
        "  Writes human-readable <name>.sexpr snapshots of the store (inspection only).",
        "",
        "binaric project sbom:",
        "  Emits a deterministic CycloneDX 1.5 JSON SBOM + CBOM covering the project roots",
        "  and their exact transitive call closure, joined against .binaric/provenance/.",
        "  Output includes SPDX license expressions, copyright notices, BLAKE3 hashes, and",
        "  Binaric effect/entry-cap/root properties for every synced transitive dependency.",
    ]
    .join("\n")
}

fn cmd_project(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("help") | Some("--help") | Some("-h") | None => {
            println!("{}", project_help());
            Ok(())
        }
        Some("check") => {
            let mut path = PathBuf::from("binaric.json");
            let mut strict = false;
            let mut profile = CryptoProfile::Default;
            let mut advisories: Option<PathBuf> = None;
            let mut trust = TrustOpts::default();
            let mut i = 1;
            while i < args.len() {
                if trust.take_flag(args, &mut i)? {
                    continue;
                }
                match args[i].as_str() {
                    "--advisories" => {
                        let dir = args
                            .get(i + 1)
                            .ok_or_else(|| "--advisories requires a directory".to_string())?;
                        advisories = Some(PathBuf::from(dir));
                        i += 2;
                    }
                    "--path" => {
                        let p = args
                            .get(i + 1)
                            .ok_or_else(|| "--path requires a manifest path".to_string())?;
                        path = PathBuf::from(p);
                        i += 2;
                    }
                    "--strict" => {
                        strict = true;
                        i += 1;
                    }
                    "--profile" => {
                        let raw = args
                            .get(i + 1)
                            .ok_or_else(|| "--profile requires default or cnsa-2.0".to_string())?;
                        profile = CryptoProfile::parse(raw)?;
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{other}'\n{}", project_help()))
                    }
                    other => {
                        path = PathBuf::from(other);
                        i += 1;
                    }
                }
            }
            let manifest = binaric::project::load_manifest(&path)?;
            let base_dir = binaric::project::project_base_dir(&path);
            let enforcement = Enforcement::load(advisories.as_deref(), Some(&path), &trust)?;
            binaric::project::project_check_enforced(
                &manifest,
                &base_dir,
                strict,
                profile,
                enforcement.as_ref(),
            )
        }
        Some("test") => {
            let mut path = PathBuf::from("binaric.json");
            let mut fuel = DEFAULT_FUEL;
            let mut jobs = binaric::project::default_test_jobs();
            let mut i = 1;
            while i < args.len() {
                let value = |what: &str| {
                    args.get(i + 1)
                        .ok_or_else(|| format!("{} requires {what}", args[i]))
                };
                match args[i].as_str() {
                    "--path" => {
                        path = PathBuf::from(value("a manifest path")?);
                        i += 2;
                    }
                    "--fuel" => {
                        fuel = parse_fuel_arg(value("a positive integer or 'unlimited'")?)?;
                        i += 2;
                    }
                    "--jobs" | "-j" => {
                        let raw = value("a positive integer")?;
                        jobs = raw.parse().ok().filter(|n| *n > 0).ok_or_else(|| {
                            format!("invalid {} '{raw}' (expected a positive integer)", args[i])
                        })?;
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{other}'\n{}", project_help()))
                    }
                    other => {
                        path = PathBuf::from(other);
                        i += 1;
                    }
                }
            }
            let manifest = binaric::project::load_manifest(&path)?;
            let base_dir = binaric::project::project_base_dir(&path);
            binaric::project::project_test_with_options(&manifest, &base_dir, fuel, jobs)
        }
        Some("build") => {
            let mut path = PathBuf::from("binaric.json");
            let mut target_filter: Option<String> = None;
            let mut all = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--all" => {
                        all = true;
                        i += 1;
                    }
                    "--path" => {
                        let p = args
                            .get(i + 1)
                            .ok_or_else(|| "--path requires a manifest path".to_string())?;
                        path = PathBuf::from(p);
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{other}'\n{}", project_help()))
                    }
                    other => {
                        if target_filter.is_some() {
                            return Err("build takes at most one target (or --all)".to_string());
                        }
                        target_filter = Some(other.to_string());
                        i += 1;
                    }
                }
            }
            let manifest = binaric::project::load_manifest(&path)?;
            let base_dir = binaric::project::project_base_dir(&path);
            binaric::project::project_build(&manifest, &base_dir, target_filter.as_deref(), all)
        }
        Some("import-dir") => {
            let mut i = 1;
            let mut dir: Option<PathBuf> = None;
            let mut store_dir = PathBuf::from(".binaric");
            let mut recursive = false;
            while i < args.len() {
                match args[i].as_str() {
                    "--store" => {
                        let d = args
                            .get(i + 1)
                            .ok_or_else(|| "--store requires a directory path".to_string())?;
                        store_dir = PathBuf::from(d);
                        i += 2;
                    }
                    "--recursive" | "-r" => {
                        recursive = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{other}'\n{}", project_help()))
                    }
                    other => {
                        dir = Some(PathBuf::from(other));
                        i += 1;
                    }
                }
            }
            let dir = dir.ok_or_else(|| {
                "usage: binaric project import-dir <dir> [--recursive | -r] [--store <dir>]"
                    .to_string()
            })?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            binaric::project::project_import_dir_with_options(&dir, &store, recursive)
        }
        Some("export-sexpr") => {
            let mut i = 1;
            let mut dir: Option<PathBuf> = None;
            let mut store_dir = PathBuf::from(".binaric");
            while i < args.len() {
                match args[i].as_str() {
                    "--store" => {
                        let d = args
                            .get(i + 1)
                            .ok_or_else(|| "--store requires a directory path".to_string())?;
                        store_dir = PathBuf::from(d);
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{other}'\n{}", project_help()))
                    }
                    other => {
                        dir = Some(PathBuf::from(other));
                        i += 1;
                    }
                }
            }
            let dir = dir.ok_or_else(|| "usage: binaric project export-sexpr <dir>".to_string())?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            binaric::project::project_export_sexpr(&dir, &store)
        }
        Some("sbom") => {
            let mut path = PathBuf::from("binaric.json");
            let mut out_path = PathBuf::from("binaric.sbom.cdx.json");
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--path" => {
                        let p = args
                            .get(i + 1)
                            .ok_or_else(|| "--path requires a manifest path".to_string())?;
                        path = PathBuf::from(p);
                        i += 2;
                    }
                    "-o" | "--out" => {
                        let o = args
                            .get(i + 1)
                            .ok_or_else(|| "-o requires an output path".to_string())?;
                        out_path = PathBuf::from(o);
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag '{other}'\n{}", project_help()))
                    }
                    other => {
                        return Err(format!("unexpected argument '{other}'\n{}", project_help()))
                    }
                }
            }
            let manifest = binaric::project::load_manifest(&path)?;
            let base_dir = binaric::project::project_base_dir(&path);
            binaric::project::project_sbom(&manifest, &base_dir, &out_path)
        }
        Some(other) => Err(sub_error("project", Some(other), PROJECT_SUBS)),
    }
}

fn parse_run_args_with_optional_args_cap_os(
    raw_args: &[std::ffi::OsString],
    arg_types: &[Type],
) -> Result<(Vec<HostArg>, Vec<Vec<u8>>), String> {
    let has_args_cap = arg_types
        .iter()
        .any(|ty| matches!(ty, Type::Cap(ResourceId::Args)));
    let (saw_sep, effective_args): (bool, Vec<&std::ffi::OsStr>) =
        match raw_args.iter().position(|a| a.to_str() == Some("--")) {
            Some(sep_idx) => {
                let mut v = Vec::with_capacity(raw_args.len() - 1);
                for (i, a) in raw_args.iter().enumerate() {
                    if i != sep_idx {
                        v.push(a.as_os_str());
                    }
                }
                (true, v)
            }
            None => (false, raw_args.iter().map(|s| s.as_os_str()).collect()),
        };

    if has_args_cap && !saw_sep && effective_args.len() == arg_types.len() {
        if let Ok(explicit) = effective_args
            .iter()
            .zip(arg_types.iter())
            .enumerate()
            .map(|(i, (raw, ty))| {
                let s = os_to_str(raw, &format!("arg {i}"))?;
                parse_host_arg(s, ty, i)
            })
            .collect::<Result<Vec<_>, _>>()
        {
            return Ok((explicit, Vec::new()));
        }
    }

    if has_args_cap {
        let non_cap_types: Vec<&Type> = arg_types
            .iter()
            .filter(|ty| !matches!(ty, Type::Cap(_)))
            .collect();
        if effective_args.len() < non_cap_types.len() {
            return Err(format!(
                "program expects at least {} non-cap argument(s) ({:?}) followed by optional program args, got {}",
                non_cap_types.len(),
                non_cap_types,
                effective_args.len()
            ));
        }
        let mut host_args = Vec::with_capacity(arg_types.len());
        let mut cursor = 0usize;
        for ty in arg_types {
            match ty {
                Type::Cap(res) => host_args.push(HostArg::Cap(res.clone())),
                other => {
                    let s = os_to_str(effective_args[cursor], &format!("arg {cursor}"))?;
                    host_args.push(parse_host_arg(s, other, cursor)?);
                    cursor += 1;
                }
            }
        }
        let prog_args = effective_args[non_cap_types.len()..]
            .iter()
            .map(|s| os_str_to_bytes(s))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok((host_args, prog_args));
    }

    if omits_only_exit(effective_args.len(), arg_types) {
        return Ok((fill_exit_caps(&effective_args, arg_types)?, Vec::new()));
    }
    if effective_args.len() != arg_types.len() {
        return Err(format!(
            "program expects {} argument(s) ({:?}), got {}",
            arg_types.len(),
            arg_types,
            effective_args.len()
        ));
    }
    let host_args = effective_args
        .iter()
        .zip(arg_types.iter())
        .enumerate()
        .map(|(i, (raw, ty))| {
            let s = os_to_str(raw, &format!("arg {i}"))?;
            parse_host_arg(s, ty, i)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((host_args, Vec::new()))
}

fn cmd_store_run_os(args: &[std::ffi::OsString]) -> Result<(), String> {
    let mut store_dir = PathBuf::from(".binaric");
    let mut pos: Vec<std::ffi::OsString> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i].to_str() == Some("--") {
            pos.extend(args[i..].iter().cloned());
            break;
        }
        if args[i].to_str() == Some("--store") {
            let dir = args
                .get(i + 1)
                .ok_or_else(|| "--store requires a directory path".to_string())?;
            store_dir = PathBuf::from(dir);
            i += 2;
        } else {
            pos.push(args[i].clone());
            i += 1;
        }
    }
    let mut target: Option<String> = None;
    let mut fuel: u64 = DEFAULT_FUEL;
    let mut raw_args: Vec<std::ffi::OsString> = Vec::new();
    let mut j = 1usize;
    while j < pos.len() {
        if pos[j].to_str() == Some("--") {
            raw_args.extend(pos[j..].iter().cloned());
            break;
        }
        if pos[j].to_str() == Some("--fuel") {
            let raw = pos
                .get(j + 1)
                .ok_or_else(|| "--fuel requires a positive integer or 'unlimited'".to_string())?;
            fuel = parse_fuel_arg(os_to_str(raw, "value for --fuel")?)?;
            j += 2;
        } else if target.is_none() {
            target = Some(os_to_str(&pos[j], "store target")?.to_string());
            j += 1;
        } else {
            raw_args.push(pos[j].clone());
            j += 1;
        }
    }
    let target = target.ok_or_else(|| store_sub_usage("run"))?;
    let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
    let hash = store.resolve_name(&target).map_err(|e| e.to_string())?;
    let committed = store.get(hash).map_err(|e| e.to_string())?;
    let body_args = &committed.program.regions[&committed.program.body].args;
    let (host_args, prog_args) = parse_run_args_with_optional_args_cap_os(&raw_args, body_args)?;

    let mut host = RecordingHost::default().with_args(prog_args);
    let results = exec_with_resolver(&committed, host_args, &mut host, &store, fuel)
        .map_err(|e| e.to_string())?;

    #[derive(Serialize)]
    struct StoreRunOut {
        hash: String,
        stdout: Vec<String>,
        kv: BTreeMap<String, i64>,
        results: Vec<String>,
    }
    let exit_code = host.exit_code();
    let out = StoreRunOut {
        hash: hash.to_hex(),
        stdout: std::mem::take(&mut host.lines),
        kv: std::mem::take(&mut host.kv),
        results: format_host_results(&results),
    };
    println!(
        "{}",
        serde_json::to_string(&out).map_err(|e| e.to_string())?
    );
    // Exiting skips destructors, and the host's wipe keys and flush TPM handles.
    drop(host);
    exit_with_program_status(exit_code);
    Ok(())
}

fn parse_run_args_with_optional_args_cap(
    raw_args: &[String],
    arg_types: &[Type],
) -> Result<(Vec<HostArg>, Vec<Vec<u8>>), String> {
    let os_args: Vec<std::ffi::OsString> = raw_args.iter().map(std::ffi::OsString::from).collect();
    parse_run_args_with_optional_args_cap_os(&os_args, arg_types)
}

fn extract_store_dir(args: &[String]) -> Result<(PathBuf, Vec<String>), String> {
    let mut store_dir = PathBuf::from(".binaric");
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--" {
            rest.extend(args[i..].iter().cloned());
            break;
        }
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
                    return Err(store_sub_usage("put"));
                }
            }
            let file = file.ok_or_else(|| store_sub_usage("put"))?;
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
            let (prog, raw_debug_names, raw_src_locs) =
                parse_program_with_debug_info(&src, Some(&store)).map_err(|e| e.to_string())?;
            let committed = canonicalize_and_hash(&prog).map_err(|e| match e {
                binaric::hash::HashError::Check(ref ce) => {
                    binaric::check::format_check_error_with_debug(
                        &prog,
                        ce,
                        Some(&raw_debug_names),
                        Some(&raw_src_locs),
                    )
                }
                other => other.to_string(),
            })?;
            let hash = store.put(&committed).map_err(|e| e.to_string())?;
            let canon_debug = binaric::hash::remap_debug_var_names(&committed, &raw_debug_names);
            store
                .save_debug_names(hash, &canon_debug)
                .map_err(|e| e.to_string())?;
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
        Some("unbind") | Some("rm") => {
            if pos.len() != 2 {
                return Err(store_sub_usage("unbind"));
            }
            let name = &pos[1];
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            store.unbind_name(name).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "UNBOUND",
                    "name": name,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("show") => {
            let mut graph_json_flag = false;
            let mut trust_paths: Vec<PathBuf> = Vec::new();
            let mut rem: Vec<&str> = Vec::new();
            let mut i = 1usize;
            while i < pos.len() {
                match pos[i].as_str() {
                    "--graph-json" => {
                        graph_json_flag = true;
                        i += 1;
                    }
                    "--trust" => {
                        let p = pos.get(i + 1).ok_or_else(|| {
                            "--trust requires a .bpub.json public key path".to_string()
                        })?;
                        trust_paths.push(PathBuf::from(p));
                        i += 2;
                    }
                    flag if flag.starts_with("--") => {
                        return Err(format!("unknown option '{flag}' for store show"));
                    }
                    s => {
                        rem.push(s);
                        i += 1;
                    }
                }
            }
            let target = rem
                .first()
                .copied()
                .ok_or_else(|| store_sub_usage("show"))?;
            if rem.len() > 1 {
                return Err(store_sub_usage("show"));
            }
            let trusted = load_trusted_keys(&trust_paths)?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let hash = store.resolve_name(target).map_err(|e| e.to_string())?;
            let committed = store.get(hash).map_err(|e| e.to_string())?;
            if graph_json_flag {
                let names = store.list_names().map_err(|e| e.to_string())?;
                let root_name = if names.contains_key(target) {
                    Some(target.to_string())
                } else {
                    names
                        .into_iter()
                        .find_map(|(n, h)| if h == hash { Some(n) } else { None })
                };
                let doc = graph_json::from_store_target_with_debug_and_trust(
                    &store,
                    &committed,
                    root_name.as_deref(),
                    None,
                    &trusted,
                )?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else {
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
            }
            Ok(())
        }
        Some("run") => {
            let mut target: Option<String> = None;
            let mut fuel: u64 = DEFAULT_FUEL;
            let mut raw_args: Vec<String> = Vec::new();
            let mut i = 1usize;
            while i < pos.len() {
                if pos[i] == "--" {
                    raw_args.extend(pos[i..].iter().cloned());
                    break;
                }
                if pos[i] == "--fuel" {
                    let raw = pos.get(i + 1).ok_or_else(|| {
                        "--fuel requires a positive integer or 'unlimited'".to_string()
                    })?;
                    fuel = parse_fuel_arg(raw)?;
                    i += 2;
                } else if target.is_none() {
                    target = Some(pos[i].clone());
                    i += 1;
                } else {
                    raw_args.push(pos[i].clone());
                    i += 1;
                }
            }
            let target = target.ok_or_else(|| store_sub_usage("run"))?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let hash = store.resolve_name(&target).map_err(|e| e.to_string())?;
            let committed = store.get(hash).map_err(|e| e.to_string())?;
            let body_args = &committed.program.regions[&committed.program.body].args;
            let (host_args, prog_args) =
                parse_run_args_with_optional_args_cap(&raw_args, body_args)?;

            let mut host = RecordingHost::default().with_args(prog_args);
            let results = exec_with_resolver(&committed, host_args, &mut host, &store, fuel)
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
                let old_ref = rem
                    .first()
                    .copied()
                    .ok_or_else(|| store_sub_usage("propagate"))?;
                let new_ref = rem
                    .get(1)
                    .copied()
                    .ok_or_else(|| store_sub_usage("propagate"))?;
                if rem.len() > 2 {
                    return Err(store_sub_usage("propagate"));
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
                let caller = rem
                    .first()
                    .copied()
                    .ok_or_else(|| store_sub_usage("propagate"))?;
                let old_ref = rem
                    .get(1)
                    .copied()
                    .ok_or_else(|| store_sub_usage("propagate"))?;
                let new_ref = rem
                    .get(2)
                    .copied()
                    .ok_or_else(|| store_sub_usage("propagate"))?;
                if rem.len() > 3 {
                    return Err(store_sub_usage("propagate"));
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
        Some("upgrade-layout") => {
            if pos.len() != 1 {
                return Err("usage: binaric store upgrade-layout [--store <dir>]".to_string());
            }
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            store.upgrade_layout().map_err(|e| e.to_string())?;
            #[derive(Serialize)]
            struct UpgradeLayoutOut {
                store: String,
                layout: &'static str,
            }
            let out = UpgradeLayoutOut {
                store: store_dir.display().to_string(),
                layout: "v2",
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("gc") => {
            let mut dry_run = false;
            let mut prune_history = false;
            for arg in &pos[1..] {
                if arg == "--dry-run" {
                    dry_run = true;
                } else if arg == "--prune-history" {
                    prune_history = true;
                } else {
                    return Err(store_help());
                }
            }
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let report = store
                .gc(dry_run, prune_history)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("export") => {
            let mut root_names: Vec<String> = Vec::new();
            let mut export_all = false;
            let mut out_path: Option<PathBuf> = None;
            let mut strip = false;
            let mut meta: Option<String> = None;
            let mut i = 1usize;
            while i < pos.len() {
                match pos[i].as_str() {
                    "-o" | "--out" => {
                        let p = pos
                            .get(i + 1)
                            .ok_or_else(|| "-o requires an output .bnr file path".to_string())?;
                        out_path = Some(PathBuf::from(p));
                        i += 2;
                    }
                    "--all" => {
                        export_all = true;
                        i += 1;
                    }
                    "--strip" => {
                        strip = true;
                        i += 1;
                    }
                    "--meta" => {
                        let m = pos
                            .get(i + 1)
                            .ok_or_else(|| "--meta requires a UTF-8 string".to_string())?;
                        meta = Some(m.clone());
                        i += 2;
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown option '{flag}' for store export"));
                    }
                    name => {
                        root_names.push(name.to_string());
                        i += 1;
                    }
                }
            }
            if export_all && !root_names.is_empty() {
                return Err("cannot combine --all with explicit root names".to_string());
            }
            if !export_all && root_names.is_empty() {
                return Err(store_sub_usage("export"));
            }
            let out_path = out_path.ok_or_else(|| {
                "usage: binaric store export (<name>... | --all) -o <out.bnr> [--strip] [--meta <text>] [--store <dir>]"
                    .to_string()
            })?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            if export_all {
                let names = store.list_names().map_err(|e| e.to_string())?;
                if names.is_empty() {
                    return Err("store has no named roots to export".to_string());
                }
                root_names = names.into_keys().collect();
            }
            let (raw, bundle) =
                Bundle::export_from_store(&store, &root_names, strip, meta.as_deref())
                    .map_err(|e| e.to_string())?;
            if let Some(parent) = out_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("failed to create parent directory: {e}"))?;
                }
            }
            fs::write(&out_path, &raw)
                .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))?;

            #[derive(Serialize)]
            struct ExportOut {
                output: String,
                bundle_id: String,
                roots: usize,
                objects: usize,
                bytes: usize,
            }
            let out = ExportOut {
                output: out_path.display().to_string(),
                bundle_id: bundle.bundle_id_hex(),
                roots: bundle.roots.len(),
                objects: bundle.index.len(),
                bytes: raw.len(),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("import") => {
            let mut file_path: Option<String> = None;
            let mut ns: Option<String> = None;
            let mut trust_paths: Vec<PathBuf> = Vec::new();
            let mut require_signed = false;
            let mut strict = false;
            let mut i = 1usize;
            while i < pos.len() {
                match pos[i].as_str() {
                    "--as" => {
                        let v = pos
                            .get(i + 1)
                            .ok_or_else(|| "--as requires a namespace prefix".to_string())?;
                        ns = Some(v.clone());
                        i += 2;
                    }
                    "--trust" => {
                        let p = pos.get(i + 1).ok_or_else(|| {
                            "--trust requires a .bpub.json public key path".to_string()
                        })?;
                        trust_paths.push(PathBuf::from(p));
                        i += 2;
                    }
                    "--require-signed" => {
                        require_signed = true;
                        i += 1;
                    }
                    "--strict" => {
                        strict = true;
                        i += 1;
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown option '{flag}' for store import"));
                    }
                    p if file_path.is_none() => {
                        file_path = Some(p.to_string());
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unexpected positional argument '{other}' for store import"
                        ));
                    }
                }
            }
            let file_path = file_path.ok_or_else(|| {
                "usage: binaric store import <file.bnr> [--as <ns>] [--trust <file.bpub>]... [--require-signed] [--strict] [--store <dir>]".to_string()
            })?;
            let raw =
                fs::read(&file_path).map_err(|e| format!("failed to read '{file_path}': {e}"))?;
            let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;
            verify_bundle_trust(&bundle, &trust_paths, require_signed, strict)?;
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let report = bundle
                .import_into_store(&store, ns.as_deref())
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("init-blake3") => {
            if pos.len() != 1 {
                return Err("usage: binaric store init-blake3 [--store <dir>]".to_string());
            }
            let store = Store::open(&store_dir).map_err(|e| e.to_string())?;
            let subgraphs_map = install_blake3_ref_into_store(&store).map_err(|e| e.to_string())?;
            let root_hash = subgraphs_map["blake3_hash"].to_hex();
            let subgraphs: BTreeMap<String, String> = subgraphs_map
                .into_iter()
                .map(|(k, v)| (k, v.to_hex()))
                .collect();
            #[derive(Serialize)]
            struct InitBlake3Out {
                store: String,
                root: &'static str,
                root_hash: String,
                subgraphs: BTreeMap<String, String>,
            }
            let out = InitBlake3Out {
                store: store_dir.display().to_string(),
                root: "blake3_hash",
                root_hash,
                subgraphs,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("demo-cloud") => cmd_store_demo_cloud(),
        other => Err(sub_error("store", other, STORE_SUBS)),
    }
}

fn cmd_fastpaths(args: &[String]) -> Result<(), String> {
    if !args.is_empty() {
        return Err("usage: binaric fastpaths".to_string());
    }
    #[derive(Serialize)]
    struct FastPathJson<'a> {
        name: &'a str,
        hash: String,
        signature: &'a str,
        effects: &'static str,
        c_symbol: &'a str,
    }
    let rows: Vec<FastPathJson<'_>> = fastpath_table()
        .iter()
        .map(|entry| FastPathJson {
            name: entry.name,
            hash: entry.hash.to_hex(),
            signature: entry.signature,
            effects: "pure",
            c_symbol: entry.c_symbol,
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_device(args: &[String]) -> Result<(), String> {
    let usage = "usage: binaric device check <file.bnr> --policy <policy.json>";
    match args.first().map(String::as_str) {
        Some("check") => {
            let mut bnr: Option<&str> = None;
            let mut policy_path: Option<&str> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--policy" => {
                        policy_path = Some(args.get(i + 1).ok_or(usage)?.as_str());
                        i += 2;
                    }
                    other if bnr.is_none() && !other.starts_with("--") => {
                        bnr = Some(other);
                        i += 1;
                    }
                    other => return Err(format!("unknown argument '{other}'\n{usage}")),
                }
            }
            let (bnr, policy_path) = bnr.zip(policy_path).ok_or(usage)?;
            let policy = DevicePolicy::load(Path::new(policy_path)).map_err(|e| e.to_string())?;
            let raw = fs::read(bnr).map_err(|e| format!("failed to read '{bnr}': {e}"))?;
            let report = policy.check_bytes(&raw);
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            if report.accepted() {
                Ok(())
            } else {
                Err(format!("REJECT (code {})", report.code()))
            }
        }
        Some("help") | Some("--help") | Some("-h") => {
            println!("{usage}");
            Ok(())
        }
        other => Err(sub_error("device", other, "check")),
    }
}

fn bundle_help() -> String {
    [
        "usage: binaric bundle <subcommand> [options]",
        "  keygen -o <prefix> [--alg ml-dsa-87|ed25519] [--with-disclosure-kem]",
        "      Generate a bundle signing keypair (<prefix>.bkey.json & <prefix>.bpub.json; defaults to ml-dsa-87)",
        "      --with-disclosure-kem adds an ML-KEM-1024 pair for 'binaric msg seal' / 'msg open'",
        "  sign <file.bnr> --key <file.bkey.json|env:VAR|-> [-o <out.bnr>]",
        "      Sign a .bnr bundle in place or to -o <out.bnr>",
        "  verify <file.bnr> [--trust <file.bpub.json>]... [--trust-dir <dir>] [--use-trust-store] [--require-signed] [--strict] [--profile <default|cnsa-2.0>]",
        "      Verify header, hygiene, object hashes, canonical fixed points, closure, IMPORTS, SIGNATURES, and PROVENANCE",
        "  inspect <file.bnr> [--graph-json | --sexpr <name_or_hash>] [--trust <file.bpub.json>]... [--require-signed] [--strict]",
        "      Print roots/IMPORTS/metadata, canonical graph JSON schema v1, or S-expr for one subgraph",
    ]
    .join("\n")
}

fn ota_help() -> String {
    [
        "binaric ota: signed device images (BOTA)",
        "  binaric ota sign <app.birc> --key <k.bkey.json|env:VAR|-> --target <board> --seq <n> -o <app.bota>",
        "      Wrap a BIRC image for one board with a sequence number, signed with a bundle key",
        "  binaric ota verify <app.bota> --trust <k.bpub.json>... [--target <board>] [--advisories <dir>] [--store <dir>] [--bundle <file.bnr>] [--manifest <binaric.json>] [--trust-auditor <auditor.bpub.json>]... [--trust-dir <dir>] [--use-trust-store]",
        "      Check the envelope and the signature against trusted keys (exit 1 unless trusted);",
        "      --advisories also fails on a retracted cell (--store/--bundle resolve deeper callees)",
    ]
    .join("\n")
}

fn cmd_ota(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str);
    if matches!(sub, None | Some("help" | "--help" | "-h")) {
        println!("{}", ota_help());
        return Ok(());
    }
    if !matches!(sub, Some("sign" | "verify")) {
        return Err(sub_error("ota", sub, "sign, verify"));
    }
    let mut input: Option<&String> = None;
    let (mut key, mut target, mut seq, mut out) = (None, None, None, None);
    let mut trust: Vec<&String> = Vec::new();
    let (mut advisories, mut store_dir, mut bundle_path, mut manifest) = (None, None, None, None);
    let mut trust_opts = TrustOpts::default();
    let mut i = 1usize;
    while i < args.len() {
        if sub == Some("verify") && args[i] != "--trust" && trust_opts.take_flag(args, &mut i)? {
            continue;
        }
        let val = || {
            args.get(i + 1)
                .ok_or_else(|| format!("{} needs a value", args[i]))
        };
        match args[i].as_str() {
            "--key" => key = Some(val()?),
            "--target" => target = Some(val()?),
            "--seq" => seq = Some(val()?.parse::<u32>().map_err(|e| format!("--seq: {e}"))?),
            "-o" | "--out" => out = Some(val()?),
            "--trust" => trust.push(val()?),
            "--advisories" if sub == Some("verify") => advisories = Some(PathBuf::from(val()?)),
            "--store" if sub == Some("verify") => store_dir = Some(PathBuf::from(val()?)),
            "--bundle" if sub == Some("verify") => bundle_path = Some(PathBuf::from(val()?)),
            "--manifest" if sub == Some("verify") => manifest = Some(PathBuf::from(val()?)),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for ota\n{}", ota_help()))
            }
            _ if input.is_none() => {
                input = Some(&args[i]);
                i += 1;
                continue;
            }
            other => return Err(format!("unexpected argument '{other}'")),
        }
        i += 2;
    }
    let input = input.ok_or_else(ota_help)?;
    let bytes = std::fs::read(input).map_err(|e| format!("{input}: {e}"))?;
    match sub {
        Some("sign") => {
            let (Some(key), Some(target), Some(seq), Some(out)) = (key, target, seq, out) else {
                return Err(format!(
                    "ota sign needs --key, --target, --seq and -o\n{}",
                    ota_help()
                ));
            };
            let key = binaric::bundle::load_key_file(Path::new(key)).map_err(|e| e.to_string())?;
            let signed = binaric::bota::sign_bota(&bytes, &key, target, seq)?;
            std::fs::write(out, &signed).map_err(|e| format!("{out}: {e}"))?;
            let mut report = binaric::bota::verify_bota(&signed, &[], None)?;
            report.verdict = "signed".to_string();
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("verify") => {
            let mut keys = Vec::new();
            trust_opts.trust = trust.iter().map(PathBuf::from).collect();
            for t in trust {
                let pk =
                    binaric::bundle::load_pubkey_file(Path::new(t)).map_err(|e| e.to_string())?;
                keys.push(pk.to_trusted().map_err(|e| e.to_string())?);
            }
            let report = binaric::bota::verify_bota(&bytes, &keys, target.map(String::as_str))?;
            let enforcement =
                Enforcement::load(advisories.as_deref(), manifest.as_deref(), &trust_opts)?;
            let advisory_report = enforcement
                .map(|e| ota_advisories(&e, &bytes, store_dir.as_deref(), bundle_path.as_deref()));
            let mut json = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            if let Some(Ok(r)) = &advisory_report {
                json["advisories"] = serde_json::to_value(r).map_err(|e| e.to_string())?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?
            );
            if report.verdict != "trusted" {
                return Err(format!("not trusted: {}", report.verdict));
            }
            match advisory_report {
                Some(r) => advisory::enforce(&r?),
                None => Ok(()),
            }
        }
        Some(other) => Err(sub_error("ota", Some(other), "sign, verify")),
        None => unreachable!(),
    }
}

/// Advisory enforcement over an image: its own hash and call targets, with deeper callees
/// from `--bundle` and `--store`.
fn ota_advisories(
    enforcement: &Enforcement,
    bota: &[u8],
    store_dir: Option<&Path>,
    bundle_path: Option<&Path>,
) -> Result<advisory::Report, String> {
    let image = binaric::bota::bota_image(bota)?;
    let store = match store_dir {
        Some(dir) if dir.is_dir() => Some(Store::open(dir).map_err(|e| e.to_string())?),
        Some(dir) => return Err(format!("store '{}' is not a directory", dir.display())),
        None => None,
    };
    let bundle = bundle_path
        .map(|p| {
            let raw = fs::read(p).map_err(|e| format!("'{}': {e}", p.display()))?;
            Bundle::from_bytes(&raw).map_err(|e| format!("'{}': {e}", p.display()))
        })
        .transpose()?;
    let mut provenance = Provenance::default();
    if let Some(store) = &store {
        provenance.add_store(store)?;
    }
    if let Some(bundle) = &bundle {
        provenance.add_bundle(bundle);
    }
    let lookup = |hash: SubgraphHash| -> Result<advisory::CellInfo, String> {
        if let Some(prog) = bundle.as_ref().and_then(|b| b.objects.get(&hash)) {
            return Ok(advisory::CellInfo::of(prog));
        }
        match &store {
            Some(store) => store
                .get(hash)
                .map(|p| advisory::CellInfo::of(&p))
                .map_err(|e| e.to_string()),
            None => Err("pass --store <dir> or --bundle <file.bnr>".to_string()),
        }
    };
    let mut callees: BTreeSet<SubgraphHash> = image.call_targets.iter().map(|c| c.target).collect();
    if let Ok(info) = lookup(image.core_hash) {
        callees.extend(info.callees);
    }
    let root = EntryRoot {
        name: "image".to_string(),
        hash: image.core_hash,
        info: advisory::CellInfo {
            effects: image.declared_effects,
            entry_caps: image
                .arg_types
                .iter()
                .filter_map(advisory::cap_name)
                .collect(),
            callees,
        },
    };
    enforcement.evaluate(&[root], &lookup, &provenance)
}

const ADVISORY_SUBS: &str =
    "create, runtime-create, respond, verify, sync, check-runtime, seal, open";

fn advisory_help() -> String {
    [
        "binaric advisory: security advisories (see CANON_SECURITY.md)",
        "  binaric advisory create --target <core_hash> --severity bug|security|critical --title <text> --description <text> [--witness <witness.json>] [--embed-bundle <file.bnr>] --key <auditor.bkey.json> --seq <n> -o <out.bmsg.json>",
        "  binaric advisory runtime-create --component binaric|binaric-ui|binaric-embed|any [--os any|linux|windows|macos] --affected-before <0.1+N> [--affected-from <0.1+N>] --severity bug|security|critical [--effects <csv>] --title <text> --description <text> [--url <https://...>] --key <k.bkey.json> --seq <n> [--markdown] -o <out>",
        "  binaric advisory respond <advisory.bmsg.json> --status acknowledged|disputed --rationale <text> [--superseded-by <hash>] --key <author.bkey.json> --seq <n> -o <out.bmsg.json>",
        "  binaric advisory verify <file.bmsg.json> [--store <dir>] [--bundle <file.bnr>] [--trust <author.bpub.json>]... [--trust-auditor <auditor.bpub.json>]... [--trust-dir <dir>] [--use-trust-store] [--manifest <binaric.json>] [--json]",
        "      Exit 0 only when the signature is valid, the signer holds the needed role and any witness is VERIFIED",
        "  binaric advisory sync [--source <github:owner/repo|url>]... [--manifest <binaric.json>] [--cache <dir>] [--tls-ca <ca.pem>] [--force] [--json]",
        "      Pull GHSA feeds (with ETag 304 caching) and extract fenced binaric-msg-v1 envelopes into the advisory cache",
        "  binaric advisory check-runtime [--component binaric|binaric-ui|binaric-embed|any] [--version <0.1+N>] [--os any|linux|windows|macos] [--cache <dir>] [--sync] [--source <spec>]... [--tls-ca <ca.pem>] [--trust <k.bpub.json>]... [--trust-auditor <k.bpub.json>]... [--trust-dir <dir>] [--use-trust-store] [--json]",
        "      Check cached runtime advisories for this version and warn loudly on stderr (always exits 0)",
        "  binaric advisory seal <advisory.bmsg.json> --to <author.bpub.json> -o <advisory.bsealed.json>",
        "  binaric advisory open <advisory.bsealed.json> --key <author.bkey.json> -o <advisory.bmsg.json>",
    ]
    .join("\n")
}

fn cmd_advisory(args: &[String]) -> Result<(), String> {
    use binaric::advisory_sync;
    use binaric::msg;

    let sub = args.first().map(String::as_str);
    let allowed: &[&str] = match sub {
        None | Some("help" | "--help" | "-h") => {
            println!("{}", advisory_help());
            return Ok(());
        }
        Some("create") => &[
            "--target",
            "--severity",
            "--title",
            "--description",
            "--witness",
            "--embed-bundle",
            "--key",
            "--seq",
            "-o",
        ],
        Some("runtime-create") => &[
            "--component",
            "--os",
            "--affected-before",
            "--affected-from",
            "--severity",
            "--effects",
            "--title",
            "--description",
            "--url",
            "--key",
            "--seq",
            "--markdown",
            "-o",
        ],
        Some("respond") => &[
            "--status",
            "--rationale",
            "--superseded-by",
            "--key",
            "--seq",
            "-o",
        ],
        Some("verify") => &["--store", "--bundle", "--manifest", "--json"],
        Some("sync") => &[
            "--source",
            "--manifest",
            "--cache",
            "--tls-ca",
            "--force",
            "--json",
        ],
        Some("check-runtime") => &[
            "--component",
            "--version",
            "--os",
            "--cache",
            "--sync",
            "--source",
            "--tls-ca",
            "--json",
        ],
        Some("seal") => &["--to", "-o"],
        Some("open") => &["--key", "-o"],
        other => return Err(sub_error("advisory", other, ADVISORY_SUBS)),
    };

    let mut input: Option<&String> = None;
    let mut flags: BTreeMap<&str, &str> = BTreeMap::new();
    let mut sources: Vec<String> = Vec::new();
    let mut trust = TrustOpts::default();
    let mut json = false;
    let mut markdown = false;
    let mut force = false;
    let mut do_sync = false;
    let mut i = 1usize;
    while i < args.len() {
        if matches!(sub, Some("verify" | "check-runtime")) && trust.take_flag(args, &mut i)? {
            continue;
        }
        let arg = &args[i];
        let flag = if arg == "--out" { "-o" } else { arg.as_str() };
        i += 1;
        if !flag.starts_with('-') || flag == "-" {
            if input.replace(arg).is_some() {
                return Err(format!("unexpected argument '{arg}'"));
            }
            continue;
        }
        if !allowed.contains(&flag) {
            return Err(format!(
                "unknown option '{arg}' for advisory\n{}",
                advisory_help()
            ));
        }
        if flag == "--json" {
            json = true;
            continue;
        }
        if flag == "--markdown" {
            markdown = true;
            continue;
        }
        if flag == "--force" {
            force = true;
            continue;
        }
        if flag == "--sync" {
            do_sync = true;
            continue;
        }
        let value = args.get(i).ok_or_else(|| format!("{arg} needs a value"))?;
        if flag == "--source" {
            sources.push(value.to_string());
        } else {
            flags.insert(flag, value);
        }
        i += 1;
    }

    let need = |flag: &str| {
        flags
            .get(flag)
            .copied()
            .ok_or_else(|| format!("advisory needs {flag}\n{}", advisory_help()))
    };
    let input = || input.map(Path::new).ok_or_else(advisory_help);
    let err = |e: msg::MsgError| e.to_string();
    let signing_key = || -> Result<msg::SigningKey, String> {
        let file = load_key_file(Path::new(need("--key")?)).map_err(|e| e.to_string())?;
        msg::SigningKey::from_key_file(&file).map_err(err)
    };
    let seq =
        || -> Result<u64, String> { need("--seq")?.parse().map_err(|e| format!("--seq: {e}")) };
    let write = |data: &[u8]| -> Result<(), String> {
        let out = need("-o")?;
        fs::write(out, data).map_err(|e| format!("'{out}': {e}"))
    };
    // A self-consistent envelope of one of the advisory kinds.
    let envelope = |bytes: &[u8]| -> Result<msg::Verified, String> {
        msg::Envelope::from_json(bytes)
            .and_then(|e| e.verify())
            .map_err(err)
    };

    match sub {
        Some("create") => {
            if input().is_ok() {
                return Err(advisory_help());
            }
            let target_hash = need("--target")?.to_string();
            let mut witness = flags
                .get("--witness")
                .map(|p| {
                    let raw = msg::read_bounded(Path::new(p), advisory::MAX_ADVISORY_FILE_LEN)
                        .map_err(err)?;
                    serde_json::from_slice::<advisory::Witness>(&raw)
                        .map_err(|e| format!("witness '{p}': {e}"))
                })
                .transpose()?;
            if let Some(path) = flags.get("--embed-bundle") {
                let witness = witness
                    .as_mut()
                    .ok_or_else(|| "--embed-bundle needs --witness".to_string())?;
                let raw = msg::read_bounded(Path::new(path), advisory::MAX_ADVISORY_FILE_LEN / 4)
                    .map_err(err)?;
                witness.store_bundle_hex = Some(binaric::bundle::encode_hex_bytes(&raw));
            }
            if let Some(witness) = &witness {
                if let Some(bundle) = advisory::embedded_bundle(witness)? {
                    let hash = SubgraphHash::from_hex(&target_hash)?;
                    if !bundle.objects.contains_key(&hash) {
                        return Err("the embedded bundle does not hold the target".to_string());
                    }
                }
            }
            let payload = advisory::Advisory {
                target_hash,
                severity: advisory::Severity::parse(need("--severity")?)?,
                title: need("--title")?.to_string(),
                description: need("--description")?.to_string(),
                seq: seq()?,
                witness,
            };
            let signed = advisory::sign_payload(&payload, &signing_key()?)?;
            write(signed.to_json().map_err(err)?.as_bytes())
        }
        Some("runtime-create") => {
            if input().is_ok() {
                return Err(advisory_help());
            }
            let affected_effects = flags
                .get("--effects")
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let payload = advisory::RuntimeAdvisory {
                component: advisory::RuntimeComponent::parse(need("--component")?)?,
                os: advisory::TargetOs::parse(flags.get("--os").copied().unwrap_or("any"))?,
                affected_before: need("--affected-before")?.to_string(),
                affected_from: flags.get("--affected-from").map(|s| s.to_string()),
                severity: advisory::Severity::parse(need("--severity")?)?,
                affected_effects,
                title: need("--title")?.to_string(),
                description: need("--description")?.to_string(),
                url: flags.get("--url").map(|s| s.to_string()),
                seq: seq()?,
            };
            let signed = advisory::sign_payload(&payload, &signing_key()?)?;
            let text = signed.to_json().map_err(err)?;
            let out = if markdown {
                advisory_sync::format_markdown_block(&text)
            } else {
                text
            };
            write(out.as_bytes())
        }
        Some("sync") => {
            let cache = match flags.get("--cache") {
                Some(p) => PathBuf::from(p),
                None => advisory_sync::default_advisory_cache_dir()?,
            };
            let tls_cfg = match flags.get("--tls-ca") {
                Some(ca) => {
                    let pem = fs::read(ca).map_err(|e| format!("--tls-ca '{ca}': {e}"))?;
                    let mut cfg = binaric_crypto_rt::tls::TlsConfig::new();
                    cfg.add_ca_pem(&pem).map_err(|e| format!("--tls-ca: {e}"))?;
                    Some(cfg)
                }
                None => None,
            };
            if sources.is_empty() {
                sources.push(advisory_sync::DEFAULT_RUNTIME_REPO.to_string());
                let manifest_path = flags.get("--manifest").map(PathBuf::from).or_else(|| {
                    let p = PathBuf::from("binaric.json");
                    p.is_file().then_some(p)
                });
                if let Some(mp) = manifest_path {
                    let text =
                        fs::read_to_string(&mp).map_err(|e| format!("'{}': {e}", mp.display()))?;
                    let cfg = advisory::SecurityConfig::from_manifest_json(&text)
                        .map_err(|e| format!("'{}': {e}", mp.display()))?;
                    for s in cfg.advisory_sources {
                        if !sources.contains(&s) {
                            sources.push(s);
                        }
                    }
                }
            }
            let summary = advisory_sync::sync_sources(
                &sources,
                &advisory_sync::SyncOptions::interactive(&cache, tls_cfg.as_ref(), force),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
            } else {
                for src in &summary.sources {
                    if src.not_modified {
                        println!("{}: up to date (304)", src.source);
                    } else {
                        println!(
                            "{}: {} envelope(s), {} runtime notice(s)",
                            src.source, src.envelopes_written, src.runtime_notices
                        );
                    }
                }
                for w in &summary.warnings {
                    eprintln!("warning: {w}");
                }
            }
            let ring = binaric::trust::default_trust_dir()
                .ok()
                .and_then(|d| binaric::trust::load_trust_dir_or_empty(&d).ok());
            let findings = advisory_sync::check_runtime_in_cache(
                &cache,
                advisory::RuntimeComponent::Binaric,
                binaric::VERSION,
                advisory::TargetOs::current(),
                None,
                ring.as_ref(),
            );
            if !findings.is_empty() {
                eprint!(
                    "{}",
                    advisory_sync::format_runtime_scream(
                        advisory::RuntimeComponent::Binaric,
                        binaric::VERSION,
                        &findings,
                    )
                );
            }
            Ok(())
        }
        Some("check-runtime") => {
            let component = advisory::RuntimeComponent::parse(
                flags.get("--component").copied().unwrap_or("binaric"),
            )?;
            let version = flags.get("--version").copied().unwrap_or(binaric::VERSION);
            let os = match flags.get("--os") {
                Some(s) => advisory::TargetOs::parse(s)?,
                None => advisory::TargetOs::current(),
            };
            let cache = match flags.get("--cache") {
                Some(p) => PathBuf::from(p),
                None => advisory_sync::default_advisory_cache_dir()?,
            };
            if do_sync {
                let tls_cfg = match flags.get("--tls-ca") {
                    Some(ca) => {
                        let pem = fs::read(ca).map_err(|e| format!("--tls-ca '{ca}': {e}"))?;
                        let mut cfg = binaric_crypto_rt::tls::TlsConfig::new();
                        cfg.add_ca_pem(&pem).map_err(|e| format!("--tls-ca: {e}"))?;
                        Some(cfg)
                    }
                    None => None,
                };
                let sync_list = if sources.is_empty() {
                    vec![advisory_sync::DEFAULT_RUNTIME_REPO.to_string()]
                } else {
                    sources.clone()
                };
                if let Err(e) = advisory_sync::sync_sources(
                    &sync_list,
                    &advisory_sync::SyncOptions::interactive(&cache, tls_cfg.as_ref(), false),
                ) {
                    eprintln!("warning: could not refresh runtime advisories: {e}");
                }
            }
            let ring = if trust.trust_dir.is_some()
                || trust.use_store
                || !trust.trust.is_empty()
                || !trust.trust_auditor.is_empty()
            {
                Some(trust.ring(&[])?)
            } else {
                binaric::trust::default_trust_dir()
                    .ok()
                    .and_then(|d| binaric::trust::load_trust_dir_or_empty(&d).ok())
            };
            let findings = advisory_sync::check_runtime_in_cache(
                &cache,
                component,
                version,
                os,
                None,
                ring.as_ref(),
            );
            if json {
                let doc = serde_json::json!({
                    "component": component.as_str(),
                    "version": version,
                    "os": os.as_str(),
                    "findings": findings,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else if findings.is_empty() {
                println!(
                    "{} {version} ({}): no matching runtime advisories",
                    component.as_str(),
                    os.as_str()
                );
            } else {
                eprint!(
                    "{}",
                    advisory_sync::format_runtime_scream(component, version, &findings)
                );
            }
            Ok(())
        }
        Some("respond") => {
            let raw = msg::read_bounded(input()?, advisory::MAX_ADVISORY_FILE_LEN).map_err(err)?;
            let verified = envelope(&raw)?;
            advisory::parse_payload::<advisory::Advisory>(&verified)?;
            let payload = advisory::AdvisoryResponse {
                advisory_hash: verified.message_id_hex(),
                status: advisory::ResponseStatus::parse(need("--status")?)?,
                superseded_by: flags.get("--superseded-by").map(|s| s.to_string()),
                rationale: need("--rationale")?.to_string(),
                seq: seq()?,
            };
            let signed = advisory::sign_payload(&payload, &signing_key()?)?;
            write(signed.to_json().map_err(err)?.as_bytes())
        }
        Some("verify") => advisory_verify(
            input()?,
            flags.get("--store").map(Path::new),
            flags.get("--bundle").map(Path::new),
            flags.get("--manifest").map(Path::new),
            &trust,
            json,
        ),
        Some("seal") => {
            let pubkey = load_pubkey_file(Path::new(need("--to")?)).map_err(|e| e.to_string())?;
            let recipient = msg::RecipientKemPub::from_pubkey_file(&pubkey).map_err(err)?;
            let raw = msg::read_bounded(input()?, msg::MAX_SEALED_PLAINTEXT_LEN).map_err(err)?;
            envelope(&raw)?;
            let sealed = msg::seal(&raw, &recipient).map_err(err)?;
            write(sealed.to_json().map_err(err)?.as_bytes())
        }
        Some("open") => {
            let file = load_key_file(Path::new(need("--key")?)).map_err(|e| e.to_string())?;
            let secret = msg::RecipientKemSecret::from_key_file(&file).map_err(err)?;
            let plaintext = msg::Sealed::load(input()?)
                .and_then(|sealed| msg::open(&sealed, &secret))
                .map_err(err)?;
            envelope(&plaintext)
                .map_err(|e| format!("opened data is not a signed message: {e}"))?;
            msg::write_private(Path::new(need("-o")?), &plaintext).map_err(err)
        }
        _ => unreachable!("subcommand checked above"),
    }
}

fn advisory_verify(
    input: &Path,
    store_dir: Option<&Path>,
    bundle_path: Option<&Path>,
    manifest: Option<&Path>,
    trust: &TrustOpts,
    json: bool,
) -> Result<(), String> {
    use binaric::msg;

    let verified = msg::Envelope::load(input)
        .and_then(|e| e.verify())
        .map_err(|e| e.to_string())?;
    let config = match manifest {
        Some(p) => {
            let text = fs::read_to_string(p).map_err(|e| format!("'{}': {e}", p.display()))?;
            advisory::SecurityConfig::from_manifest_json(&text)
                .map_err(|e| format!("'{}': {e}", p.display()))?
        }
        None => advisory::SecurityConfig::default(),
    };
    let ring = trust.ring(&[])?;

    let mut out = serde_json::json!({
        "signature": "valid",
        "kind": verified.kind,
        "seq": verified.seq,
        "signer_fingerprint_sha256": verified.fingerprint_hex(),
        "message_id": verified.message_id_hex(),
    });
    let trust_result;
    let mut witness_failure = None;
    if verified.kind == advisory::KIND_RESPONSE {
        let p: advisory::AdvisoryResponse = advisory::parse_payload(&verified)?;
        trust_result = msg::check_trust(&verified, &ring, Some("author"))
            .map(|_| ())
            .map_err(|e| e.to_string());
        out["response"] = serde_json::to_value(&p).map_err(|e| e.to_string())?;
    } else if verified.kind == advisory::KIND_RUNTIME_ADVISORY {
        let p: advisory::RuntimeAdvisory = advisory::parse_payload(&verified)?;
        trust_result = msg::check_trust(&verified, &ring, None)
            .map(|_| ())
            .map_err(|e| e.to_string());
        out["runtime_advisory"] = serde_json::to_value(&p).map_err(|e| e.to_string())?;
        out["severity"] = p.severity.as_str().into();
        out["title"] = p.title.clone().into();
        out["description"] = p.description.clone().into();
    } else {
        let p: advisory::Advisory = advisory::parse_payload(&verified)?;
        trust_result = advisory::check_auditor(&verified, &ring, &config.trusted_auditors);
        out["target_hash"] = p.target_hash.clone().into();
        out["severity"] = p.severity.as_str().into();
        out["title"] = p.title.clone().into();
        out["description"] = p.description.clone().into();
        let target = SubgraphHash::from_hex(&p.target_hash)?;
        match advisory_target(&p, target, store_dir, bundle_path) {
            Ok(Some((program, resolver))) => {
                out["target_effects"] =
                    binaric::cloud::format_effect_names(program.program.declared_effects).into();
                out["entry_caps"] = advisory::CellInfo::of(&program).entry_caps.into();
                if let Some(witness) = &p.witness {
                    match advisory::replay_witness(witness, &program, resolver.as_ref()) {
                        Ok(replay) => {
                            if replay.status != advisory::WitnessStatus::Verified {
                                witness_failure = Some("witness NOT_REPRODUCED".to_string());
                            }
                            out["witness"] =
                                serde_json::to_value(&replay).map_err(|e| e.to_string())?;
                        }
                        Err(e) => witness_failure = Some(format!("witness NOT_REPRODUCED: {e}")),
                    }
                }
            }
            Ok(None) if p.witness.is_some() => {
                witness_failure = Some(
                    "witness NOT_REPRODUCED: target not found (pass --store or --bundle)"
                        .to_string(),
                );
            }
            Ok(None) => {}
            Err(e) => witness_failure = Some(format!("witness NOT_REPRODUCED: {e}")),
        }
        if witness_failure.is_some() && out.get("witness").is_none() {
            out["witness"] = serde_json::json!({ "status": "NOT_REPRODUCED" });
        }
    }
    out["trusted"] = trust_result.is_ok().into();

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
    } else {
        // Signed strings print JSON-escaped.
        for (key, value) in out.as_object().into_iter().flatten() {
            println!("{key}: {value}");
        }
    }
    if let Err(e) = trust_result {
        return Err(format!(
            "signature is self-consistent but the signer is UNTRUSTED: {e}"
        ));
    }
    witness_failure.map_or(Ok(()), Err)
}

type AdvisoryTarget = (binaric::hash::CommittedProgram, Box<dyn SubgraphResolver>);

/// The advisory's target and a resolver for its callees: from the witness's embedded bundle,
/// else `--bundle`, else `--store`.
fn advisory_target(
    p: &advisory::Advisory,
    target: SubgraphHash,
    store_dir: Option<&Path>,
    bundle_path: Option<&Path>,
) -> Result<Option<AdvisoryTarget>, String> {
    let mut bundle = match &p.witness {
        Some(w) => advisory::embedded_bundle(w)?,
        None => None,
    };
    if bundle.is_none() {
        if let Some(path) = bundle_path {
            let raw = fs::read(path).map_err(|e| format!("'{}': {e}", path.display()))?;
            bundle =
                Some(Bundle::from_bytes(&raw).map_err(|e| format!("'{}': {e}", path.display()))?);
        }
    }
    if let Some(bundle) = bundle {
        let program = bundle
            .objects
            .get(&target)
            .cloned()
            .ok_or_else(|| "the bundle does not hold the target".to_string())?;
        return Ok(Some((program, Box::new(bundle))));
    }
    let Some(dir) = store_dir else {
        return Ok(None);
    };
    if !dir.is_dir() {
        return Err(format!("store '{}' is not a directory", dir.display()));
    }
    let store = Store::open(dir).map_err(|e| e.to_string())?;
    let program = store.get(target).map_err(|e| e.to_string())?;
    Ok(Some((program, Box::new(store))))
}

fn msg_help() -> String {
    [
        "binaric msg: signed (binaric-msg-v1) and sealed (binaric-msg-sealed-v1) messages",
        "  binaric msg sign <payload-file> --kind <k> --key <k.bkey.json|env:VAR|-> [--seq <n>] -o <out.bmsg.json>",
        "      Sign a payload; <k> is [a-z0-9_]{1,32}, --seq defaults to 0",
        "  binaric msg verify <in.bmsg.json> [--trust <k.bpub.json>]... [--trust-dir <dir>] [--use-trust-store] [--role author|catalog|auditor] [--payload-out <file>] [--json]",
        "      Exit 0 only when the signature is valid AND the signer is trusted (--trust keys have role author)",
        "  binaric msg seal <in> --to <pub.bpub.json> -o <out.bsealed.json>",
        "      Encrypt to a disclosure KEM key (see 'binaric bundle keygen --with-disclosure-kem')",
        "  binaric msg open <in.bsealed.json> --key <k.bkey.json|env:VAR|-> -o <out>",
        "      Decrypt; does not authenticate the sender, so verify the signed message inside",
    ]
    .join("\n")
}

fn cmd_msg(args: &[String]) -> Result<(), String> {
    use binaric::msg;

    let sub = args.first().map(String::as_str);
    let allowed: &[&str] = match sub {
        None | Some("help" | "--help" | "-h") => {
            println!("{}", msg_help());
            return Ok(());
        }
        Some("sign") => &["--kind", "--key", "--seq", "-o"],
        Some("verify") => &[
            "--trust",
            "--trust-dir",
            "--use-trust-store",
            "--role",
            "--payload-out",
            "--json",
        ],
        Some("seal") => &["--to", "-o"],
        Some("open") => &["--key", "-o"],
        other => return Err(sub_error("msg", other, MSG_SUBS)),
    };

    let mut input: Option<&String> = None;
    let (mut kind, mut key, mut seq, mut out, mut to) = (None, None, 0u64, None, None);
    let (mut trust_dir, mut role, mut payload_out) = (None, None, None);
    let mut trust: Vec<PathBuf> = Vec::new();
    let (mut use_trust_store, mut json) = (false, false);
    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        let flag = if arg == "--out" { "-o" } else { arg.as_str() };
        if !flag.starts_with('-') || flag == "-" {
            if input.replace(arg).is_some() {
                return Err(format!("unexpected argument '{arg}'"));
            }
            continue;
        }
        if !allowed.contains(&flag) {
            return Err(format!("unknown option '{arg}' for msg\n{}", msg_help()));
        }
        match flag {
            "--use-trust-store" => use_trust_store = true,
            "--json" => json = true,
            _ => {
                let value = rest.next().ok_or_else(|| format!("{arg} needs a value"))?;
                match flag {
                    "--kind" => kind = Some(value),
                    "--key" => key = Some(value),
                    "--seq" => seq = value.parse().map_err(|e| format!("--seq: {e}"))?,
                    "-o" => out = Some(PathBuf::from(value)),
                    "--to" => to = Some(PathBuf::from(value)),
                    "--trust" => trust.push(PathBuf::from(value)),
                    "--trust-dir" => trust_dir = Some(PathBuf::from(value)),
                    "--role" => role = Some(value.as_str()),
                    "--payload-out" => payload_out = Some(PathBuf::from(value)),
                    _ => unreachable!("flag list and match disagree"),
                }
            }
        }
    }
    let input = Path::new(input.ok_or_else(msg_help)?);
    let err = |e: msg::MsgError| e.to_string();
    let load_key = |k: &String| load_key_file(Path::new(k)).map_err(|e| e.to_string());
    let write = |path: &Path, data: &[u8]| {
        fs::write(path, data).map_err(|e| format!("'{}': {e}", path.display()))
    };

    match sub {
        Some("sign") => {
            let (Some(kind), Some(key), Some(out)) = (kind, key, out) else {
                return Err(format!(
                    "msg sign needs --kind, --key and -o\n{}",
                    msg_help()
                ));
            };
            let key = msg::SigningKey::from_key_file(&load_key(key)?).map_err(err)?;
            let payload = msg::read_bounded(input, msg::MAX_PAYLOAD_LEN).map_err(err)?;
            let envelope = msg::sign_envelope(kind, &payload, &key, seq).map_err(err)?;
            write(&out, envelope.to_json().map_err(err)?.as_bytes())
        }
        Some("verify") => {
            if let Some(role) = role {
                msg::check_role(role).map_err(err)?;
            }
            let verified = msg::Envelope::load(input)
                .and_then(|e| e.verify())
                .map_err(err)?;
            let ring =
                match load_optional_trust_ring(trust_dir.as_deref(), use_trust_store, &trust)? {
                    Some(ring) => ring,
                    None => binaric::trust::merge_bpub_files(
                        binaric::trust::TrustRing::empty(),
                        &trust,
                    )?,
                };
            let trust_result = msg::check_trust(&verified, &ring, role);
            let trusted = trust_result.is_ok();
            let alg = binaric_crypto_rt::alg_name(verified.alg).unwrap_or("unknown");
            if json {
                let report = serde_json::json!({
                    "signature": "valid",
                    "trusted": trusted,
                    "kind": verified.kind,
                    "seq": verified.seq,
                    "signer_alg": alg,
                    "signer_fingerprint_sha256": verified.fingerprint_hex(),
                    "message_id": verified.message_id_hex(),
                    "payload_size": verified.payload.len(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("signature: valid");
                println!("signer: {}", if trusted { "trusted" } else { "UNTRUSTED" });
                println!("kind: {}", verified.kind);
                println!("seq: {}", verified.seq);
                println!("alg: {alg}");
                println!("fingerprint: {}", verified.fingerprint_hex());
                println!("message id: {}", verified.message_id_hex());
                println!("payload size: {}", verified.payload.len());
            }
            if let Err(e) = trust_result {
                return Err(format!(
                    "signature is self-consistent but the signer is UNTRUSTED: {e}"
                ));
            }
            // Only a trusted payload is ever written out.
            match payload_out {
                Some(path) => write(&path, &verified.payload),
                None => Ok(()),
            }
        }
        Some("seal") => {
            let (Some(to), Some(out)) = (to, out) else {
                return Err(format!("msg seal needs --to and -o\n{}", msg_help()));
            };
            let pubkey = load_pubkey_file(&to).map_err(|e| e.to_string())?;
            let recipient = msg::RecipientKemPub::from_pubkey_file(&pubkey).map_err(err)?;
            let plaintext = msg::read_bounded(input, msg::MAX_SEALED_PLAINTEXT_LEN).map_err(err)?;
            let sealed = msg::seal(&plaintext, &recipient).map_err(err)?;
            write(&out, sealed.to_json().map_err(err)?.as_bytes())
        }
        Some("open") => {
            let (Some(key), Some(out)) = (key, out) else {
                return Err(format!("msg open needs --key and -o\n{}", msg_help()));
            };
            let secret = msg::RecipientKemSecret::from_key_file(&load_key(key)?).map_err(err)?;
            let plaintext = msg::Sealed::load(input)
                .and_then(|sealed| msg::open(&sealed, &secret))
                .map_err(err)?;
            msg::write_private(&out, &plaintext).map_err(err)
        }
        _ => unreachable!("subcommand checked above"),
    }
}

fn cmd_bundle(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("help") | Some("--help") | Some("-h") => {
            println!("{}", bundle_help());
            Ok(())
        }
        Some("keygen") => {
            let mut prefix: Option<String> = None;
            let mut alg = SIG_ALG_ML_DSA_87;
            let mut with_disclosure_kem = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--with-disclosure-kem" => {
                        with_disclosure_kem = true;
                        i += 1;
                    }
                    "-o" | "--out" => {
                        let p = args
                            .get(i + 1)
                            .ok_or_else(|| "-o requires a keypair file prefix".to_string())?;
                        prefix = Some(p.clone());
                        i += 2;
                    }
                    "--alg" => {
                        let raw = args
                            .get(i + 1)
                            .ok_or_else(|| "--alg requires ml-dsa-87 or ed25519".to_string())?;
                        alg = parse_sig_alg_name(raw).map_err(|e| e.to_string())?;
                        i += 2;
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown option '{flag}' for bundle keygen"));
                    }
                    pos if prefix.is_none() => {
                        prefix = Some(pos.to_string());
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unexpected positional argument '{other}' for bundle keygen"
                        ));
                    }
                }
            }
            let prefix = prefix.ok_or_else(|| {
                "usage: binaric bundle keygen -o <prefix> [--alg ml-dsa-87|ed25519] [--with-disclosure-kem]".to_string()
            })?;
            let (sk_file, pk_file) =
                write_keypair_files_with(Path::new(&prefix), alg, with_disclosure_kem)
                    .map_err(|e| e.to_string())?;

            #[derive(Serialize)]
            struct KeygenOut {
                alg: String,
                alg_id: u16,
                secret_key_path: String,
                public_key_path: String,
                pubkey_sha256: String,
                #[serde(skip_serializing_if = "Option::is_none")]
                disclosure_kem_sha256: Option<String>,
            }
            let out = KeygenOut {
                alg: sk_file.alg.clone(),
                alg_id: sk_file.alg_id,
                secret_key_path: format!("{prefix}.bkey.json"),
                public_key_path: format!("{prefix}.bpub.json"),
                pubkey_sha256: pk_file.pubkey_sha256,
                disclosure_kem_sha256: pk_file.disclosure_kem_sha256,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("sign") => {
            let mut in_path: Option<String> = None;
            let mut key_path: Option<String> = None;
            let mut out_path: Option<String> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--key" => {
                        let k = args
                            .get(i + 1)
                            .ok_or_else(|| "--key requires a .bkey.json path".to_string())?;
                        key_path = Some(k.clone());
                        i += 2;
                    }
                    "-o" | "--out" => {
                        let p = args
                            .get(i + 1)
                            .ok_or_else(|| "-o requires an output .bnr path".to_string())?;
                        out_path = Some(p.clone());
                        i += 2;
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown option '{flag}' for bundle sign"));
                    }
                    pos if in_path.is_none() => {
                        in_path = Some(pos.to_string());
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unexpected positional argument '{other}' for bundle sign"
                        ));
                    }
                }
            }
            let in_path = in_path.ok_or_else(|| {
                "usage: binaric bundle sign <file.bnr> --key <file.bkey.json> [-o <out.bnr>]"
                    .to_string()
            })?;
            let key_path = key_path.ok_or_else(|| {
                "usage: binaric bundle sign <file.bnr> --key <file.bkey.json> [-o <out.bnr>]"
                    .to_string()
            })?;
            let out_path_str = out_path.unwrap_or_else(|| in_path.clone());
            let key_file = load_key_file(Path::new(&key_path)).map_err(|e| e.to_string())?;
            let (alg_id, pubkey, seckey) = key_file.decoded_keys().map_err(|e| e.to_string())?;
            let raw = fs::read(&in_path).map_err(|e| format!("failed to read '{in_path}': {e}"))?;
            let (signed_bytes, signed_bundle) =
                Bundle::sign_bundle_bytes(&raw, alg_id, &pubkey, &seckey)
                    .map_err(|e| e.to_string())?;
            fs::write(&out_path_str, &signed_bytes)
                .map_err(|e| format!("failed to write '{out_path_str}': {e}"))?;

            #[derive(Serialize)]
            struct SignOut {
                status: &'static str,
                bundle_id: String,
                alg: String,
                alg_id: u16,
                output_path: String,
                signature_count: usize,
            }
            let out = SignOut {
                status: "SIGNED",
                bundle_id: signed_bundle.bundle_id_hex(),
                alg: key_file.alg.clone(),
                alg_id,
                output_path: out_path_str,
                signature_count: signed_bundle.signatures.len(),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("verify") => {
            let mut path: Option<String> = None;
            let mut trust_paths: Vec<PathBuf> = Vec::new();
            let mut trust_auditor_paths: Vec<PathBuf> = Vec::new();
            let mut trust_dir: Option<PathBuf> = None;
            let mut use_trust_store = false;
            let mut advisories_dir: Option<PathBuf> = None;
            let mut use_advisory_cache = false;
            let mut manifest_path: Option<PathBuf> = None;
            let mut require_signed = false;
            let mut strict = false;
            let mut profile = CryptoProfile::Default;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--trust" => {
                        let p = args.get(i + 1).ok_or_else(|| {
                            "--trust requires a .bpub.json public key path".to_string()
                        })?;
                        trust_paths.push(PathBuf::from(p));
                        i += 2;
                    }
                    "--trust-auditor" => {
                        let p = args.get(i + 1).ok_or_else(|| {
                            "--trust-auditor requires a .bpub.json public key path".to_string()
                        })?;
                        trust_auditor_paths.push(PathBuf::from(p));
                        i += 2;
                    }
                    "--advisories" => {
                        let d = args
                            .get(i + 1)
                            .ok_or_else(|| "--advisories requires a directory path".to_string())?;
                        advisories_dir = Some(PathBuf::from(d));
                        i += 2;
                    }
                    "--use-advisory-cache" => {
                        use_advisory_cache = true;
                        i += 1;
                    }
                    "--manifest" => {
                        let m = args
                            .get(i + 1)
                            .ok_or_else(|| "--manifest requires a binaric.json path".to_string())?;
                        manifest_path = Some(PathBuf::from(m));
                        i += 2;
                    }
                    "--trust-dir" => {
                        let dir = args
                            .get(i + 1)
                            .ok_or_else(|| "--trust-dir requires a directory path".to_string())?;
                        trust_dir = Some(PathBuf::from(dir));
                        i += 2;
                    }
                    "--use-trust-store" => {
                        use_trust_store = true;
                        i += 1;
                    }
                    "--require-signed" => {
                        require_signed = true;
                        i += 1;
                    }
                    "--strict" => {
                        strict = true;
                        i += 1;
                    }
                    "--profile" => {
                        let p = args
                            .get(i + 1)
                            .ok_or_else(|| "--profile requires default or cnsa-2.0".to_string())?;
                        profile = CryptoProfile::parse(p)?;
                        i += 2;
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown option '{flag}' for bundle verify"));
                    }
                    pos if path.is_none() => {
                        path = Some(pos.to_string());
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unexpected positional argument '{other}' for bundle verify"
                        ));
                    }
                }
            }
            let path = path.ok_or_else(|| {
                "usage: binaric bundle verify <file.bnr> [--trust <file.bpub.json>]... [--trust-auditor <file.bpub.json>]... [--trust-dir <dir>] [--use-trust-store] [--advisories <dir>] [--use-advisory-cache] [--manifest <binaric.json>] [--require-signed] [--strict] [--profile <default|cnsa-2.0>]".to_string()
            })?;
            let p = Path::new(&path);
            if p.is_dir() {
                return Err(format!("'{path}' is a directory, not a .bnr bundle"));
            }
            let raw = fs::read(p).map_err(|e| format!("failed to read '{path}': {e}"))?;
            let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;
            let ring = load_optional_trust_ring(trust_dir.as_deref(), use_trust_store, &[])?;
            let extra = ring.as_ref().map(trusted_from_ring).unwrap_or_default();
            let signers =
                verify_bundle_trust_extra(&bundle, &trust_paths, &extra, require_signed, strict)?;
            if advisories_dir.is_some() || use_advisory_cache || manifest_path.is_some() {
                let mut dirs = Vec::new();
                if let Some(d) = &advisories_dir {
                    dirs.push(d.clone());
                }
                if use_advisory_cache {
                    let cache = binaric::advisory_sync::default_advisory_cache_dir()?;
                    let md = binaric::advisory_sync::messages_dir(&cache);
                    if md.is_dir() {
                        dirs.push(md);
                    }
                }
                let adv_trust = TrustOpts {
                    trust: trust_paths.clone(),
                    trust_auditor: trust_auditor_paths,
                    trust_dir: trust_dir.clone(),
                    use_store: use_trust_store,
                };
                if let Some(enf) =
                    advisory::Enforcement::load_dirs(&dirs, manifest_path.as_deref(), &adv_trust)?
                {
                    let report = advisory::evaluate_bundle(&enf, &bundle)?;
                    advisory::enforce(&report)?;
                }
            }
            binaric::advisory_sync::maybe_refresh_and_warn_runtime(
                advisory::RuntimeComponent::Binaric,
                binaric::VERSION,
                None,
                false,
            );
            if profile != CryptoProfile::Default {
                let mut violations = Vec::new();
                for root in &bundle.roots {
                    let (_meta, committed, _imports) = bundle
                        .select_root(Some(root.name.as_str()))
                        .map_err(|e| e.to_string())?;
                    if let Err(msg) = enforce_crypto_profile(
                        committed,
                        Some(root.name.as_str()),
                        &bundle,
                        None,
                        profile,
                    ) {
                        violations.push(format!("root '{}': {msg}", root.name));
                    }
                }
                if !violations.is_empty() {
                    return Err(violations.join("\n"));
                }
            }

            #[derive(Serialize)]
            struct VerifiedSignerOut {
                alg: String,
                alg_id: u16,
                pubkey_sha256: String,
            }
            #[derive(Serialize)]
            struct VerifyOut {
                status: &'static str,
                bundle_id: String,
                bundle_version: u16,
                hash_version: u32,
                object_count: usize,
                roots: Vec<String>,
                signature_status: String,
                provenance_status: String,
                verified_signers: Vec<VerifiedSignerOut>,
                #[serde(skip_serializing_if = "Option::is_none")]
                profile: Option<&'static str>,
            }
            let out = VerifyOut {
                status: "PASS",
                bundle_id: bundle.bundle_id_hex(),
                bundle_version: bundle.bundle_version,
                hash_version: bundle.hash_version,
                object_count: bundle.index.len(),
                roots: bundle.roots.iter().map(|r| r.name.clone()).collect(),
                signature_status: bundle.signature_status(),
                provenance_status: bundle.provenance_status().to_string(),
                verified_signers: signers
                    .into_iter()
                    .map(|s| VerifiedSignerOut {
                        alg: s.alg_name,
                        alg_id: s.alg,
                        pubkey_sha256: s.pubkey_sha256,
                    })
                    .collect(),
                profile: (profile != CryptoProfile::Default).then(|| profile.name()),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("inspect") => {
            let mut path: Option<&str> = None;
            let mut sexpr_target: Option<&str> = None;
            let mut graph_json_flag = false;
            let mut trust_paths: Vec<PathBuf> = Vec::new();
            let mut require_signed = false;
            let mut strict = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--sexpr" => {
                        let name = args
                            .get(i + 1)
                            .ok_or_else(|| "--sexpr requires a name or hash".to_string())?;
                        sexpr_target = Some(name.as_str());
                        i += 2;
                    }
                    "--graph-json" => {
                        graph_json_flag = true;
                        i += 1;
                    }
                    "--trust" => {
                        let p = args.get(i + 1).ok_or_else(|| {
                            "--trust requires a .bpub.json public key path".to_string()
                        })?;
                        trust_paths.push(PathBuf::from(p));
                        i += 2;
                    }
                    "--require-signed" => {
                        require_signed = true;
                        i += 1;
                    }
                    "--strict" => {
                        strict = true;
                        i += 1;
                    }
                    flag if flag.starts_with("--") => {
                        return Err(format!("unknown option '{flag}' for bundle inspect"));
                    }
                    p if path.is_none() => {
                        path = Some(p);
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unexpected positional argument '{other}' for bundle inspect"
                        ));
                    }
                }
            }
            if graph_json_flag && sexpr_target.is_some() {
                return Err("cannot combine --graph-json and --sexpr in bundle inspect".to_string());
            }
            let path = path.ok_or_else(|| {
                "usage: binaric bundle inspect <file.bnr> [--graph-json | --sexpr <name>] [--trust <file.bpub.json>]... [--require-signed] [--strict]"
                    .to_string()
            })?;
            let p = Path::new(path);
            if p.is_dir() {
                return Err(format!("'{path}' is a directory, not a .bnr bundle"));
            }
            let trusted = load_trusted_keys(&trust_paths)?;
            let raw = fs::read(p).map_err(|e| format!("failed to read '{path}': {e}"))?;
            let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;
            if require_signed || strict {
                verify_bundle_trust(&bundle, &trust_paths, require_signed, strict)?;
            }
            if graph_json_flag {
                let doc = graph_json::from_bundle_with_trust(&bundle, &trusted);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else if let Some(spec) = sexpr_target {
                let hash = bundle
                    .resolve_name_or_hash(spec)
                    .map_err(|e| e.to_string())?;
                println!("{}", print_program(&bundle.objects[&hash].program));
            } else {
                let report = bundle.inspect_report();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            }
            Ok(())
        }
        Some(other) => Err(sub_error("bundle", Some(other), BUNDLE_SUBS)),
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
    println!(
        "handle_request@v2 (propagated_v2): {}",
        handler_v2.hash_hex()
    );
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
    emit_snapshot(&build_snapshot(
        &editor, true, "init", None, None, None, false,
    ))?;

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

enum CliResolver {
    Empty,
    Store(Store),
    Bundle(Box<Bundle>),
}

impl SubgraphResolver for CliResolver {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        match self {
            CliResolver::Empty => EmptyResolver.resolve(hash),
            CliResolver::Store(st) => st.resolve(hash),
            CliResolver::Bundle(b) => b.resolve(hash),
        }
    }
}

fn or_default_store(store_dir: Option<&Path>) -> Option<&Path> {
    store_dir.or_else(|| Some(Path::new(".binaric")).filter(|dir| dir.is_dir()))
}

/// Resolves `demo`, a file or a store name. Without `store_dir`, a `.sexpr` file and a store
/// name use `./.binaric` when it is there; a bundle carries its own callees.
fn load_target_and_resolver(
    target: &str,
    store_dir: Option<&Path>,
    root_name: Option<&str>,
) -> Result<(CommittedProgram, CliResolver), String> {
    if target == "demo" {
        if root_name.is_some() {
            return Err("--root applies only to .bnr bundles, not 'demo'".to_string());
        }
        let store = match store_dir {
            Some(dir) => Some(Store::open(dir).map_err(|e| e.to_string())?),
            None => None,
        };
        let trace = hello_loop_trace();
        let (_ed, committed) = Editor::replay_trace(&trace)
            .map_err(|rej| format!("demo replay failed: {}", rej.reason))?;
        let resolver = match store {
            Some(st) => CliResolver::Store(st),
            None => CliResolver::Empty,
        };
        return Ok((committed, resolver));
    }

    let target_path = Path::new(target);
    if target_path.is_dir() {
        return Err(format!(
            "'{target}' is a directory (expected a .sexpr, .bnr bundle, or store name)"
        ));
    }
    if target_path.is_file() {
        let raw = fs::read(target_path).map_err(|e| format!("failed to read '{target}': {e}"))?;
        if is_bundle_bytes(&raw) {
            if store_dir.is_some() {
                return Err(
                    "--store cannot be combined with a .bnr bundle (bundles are self-contained)"
                        .to_string(),
                );
            }
            let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;
            reject_invalid_bundle_signatures(&bundle)?;
            let (_meta, committed, _) = bundle.select_root(root_name).map_err(|e| e.to_string())?;
            let cloned = committed.clone();
            return Ok((cloned, CliResolver::Bundle(Box::new(bundle))));
        }
        if root_name.is_some() {
            return Err("--root applies only to .bnr bundles, not .sexpr files".to_string());
        }
        let src = std::str::from_utf8(&raw)
            .map_err(|e| format!("failed to read '{target}' as UTF-8 S-expression: {e}"))?;
        let store = match or_default_store(store_dir) {
            Some(dir) => Some(Store::open(dir).map_err(|e| e.to_string())?),
            None => None,
        };
        let (prog, raw_debug_names, raw_src_locs) = parse_program_with_debug_info(
            src,
            store.as_ref().map(|s| s as &dyn CallTargetResolver),
        )
        .map_err(|e| e.to_string())?;
        let committed = canonicalize_and_hash(&prog).map_err(|e| match e {
            binaric::hash::HashError::Check(ref ce) => {
                binaric::check::format_check_error_with_debug(
                    &prog,
                    ce,
                    Some(&raw_debug_names),
                    Some(&raw_src_locs),
                )
            }
            other => other.to_string(),
        })?;
        let resolver = match store {
            Some(st) => CliResolver::Store(st),
            None => CliResolver::Empty,
        };
        return Ok((committed, resolver));
    }

    if root_name.is_some() {
        return Err("--root applies only to .bnr bundles".to_string());
    }
    if let Some(dir) = or_default_store(store_dir) {
        let store = Store::open(dir).map_err(|e| e.to_string())?;
        if let Ok(hash) = store.resolve_name(target) {
            let committed = store.get(hash).map_err(|e| e.to_string())?;
            return Ok((committed, CliResolver::Store(store)));
        }
    }

    Err(format!(
        "failed to open target '{target}' (not a readable file or store target)"
    ))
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

struct TargetCliOpts<'a> {
    target: &'a str,
    store_dir: Option<PathBuf>,
    root_name: Option<String>,
    no_fastpath: bool,
    strip: bool,
    out_path: Option<&'a str>,
}

fn parse_target_cli_opts<'a>(
    args: &'a [String],
    allow_out: bool,
    usage_msg: &str,
) -> Result<TargetCliOpts<'a>, String> {
    let mut store_dir: Option<PathBuf> = None;
    let mut root_name: Option<String> = None;
    let mut no_fastpath = false;
    let mut strip = false;
    let mut out_path: Option<&'a str> = None;
    let mut target: Option<&'a str> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                let dir = args
                    .get(i + 1)
                    .ok_or_else(|| "--store requires a directory path".to_string())?;
                store_dir = Some(PathBuf::from(dir));
                i += 2;
            }
            "--root" => {
                let r = args
                    .get(i + 1)
                    .ok_or_else(|| "--root requires a root name".to_string())?;
                root_name = Some(r.clone());
                i += 2;
            }
            "--no-fastpath" => {
                no_fastpath = true;
                i += 1;
            }
            "--strip" if allow_out => {
                strip = true;
                i += 1;
            }
            "-o" if allow_out => {
                let p = args
                    .get(i + 1)
                    .ok_or_else(|| "-o requires an output path".to_string())?;
                out_path = Some(p.as_str());
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}'\n{usage_msg}"));
            }
            pos if target.is_none() => {
                target = Some(pos);
                i += 1;
            }
            _ => return Err(usage_msg.to_string()),
        }
    }

    let target = target.ok_or_else(|| usage_msg.to_string())?;
    if allow_out && out_path.is_none() {
        return Err(usage_msg.to_string());
    }

    Ok(TargetCliOpts {
        target,
        store_dir,
        root_name,
        no_fastpath,
        strip,
        out_path,
    })
}

fn cmd_bytecode(args: &[String]) -> Result<(), String> {
    let usage_msg = "usage: binaric bytecode <file.sexpr|file.bnr|demo> [--root <name>] [--store <dir>] [--no-fastpath] [--emit <out.birc>] [--run <args...>]";
    let run_pos = args.iter().position(|a| a == "--run");
    let head_args = match run_pos {
        Some(idx) => &args[..idx],
        None => args,
    };
    // `--emit <path>` writes the exec-only BIRC image (what an MCU embeds or receives OTA).
    let mut emit_path: Option<&str> = None;
    let mut rest: Vec<String> = Vec::with_capacity(head_args.len());
    let mut i = 0;
    while i < head_args.len() {
        if head_args[i] == "--emit" {
            emit_path = Some(
                head_args
                    .get(i + 1)
                    .map(String::as_str)
                    .ok_or_else(|| usage_msg.to_string())?,
            );
            i += 2;
        } else {
            rest.push(head_args[i].clone());
            i += 1;
        }
    }
    let opts = parse_target_cli_opts(&rest, false, usage_msg)?;

    let (committed, resolver) = load_target_and_resolver(
        opts.target,
        opts.store_dir.as_deref(),
        opts.root_name.as_deref(),
    )?;
    let image = compile_to_bytecode(&committed);
    let exec_bytes = image.to_exec_bytes();
    let full_bytes = image.to_bytes();
    if let Some(path) = emit_path {
        std::fs::write(path, &exec_bytes).map_err(|e| format!("write {path}: {e}"))?;
    }

    if let Some(idx) = run_pos {
        let raw_args = &args[idx + 1..];
        let (host_args, prog_args) =
            parse_run_args_with_optional_args_cap(raw_args, &image.arg_types)?;
        let mut host = RecordingHost::default().with_args(prog_args);
        let results = vm_exec_with_fastpath(
            &image,
            host_args,
            &mut host,
            &resolver,
            DEFAULT_FUEL,
            !opts.no_fastpath,
        )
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
    let usage_msg = "usage: binaric emit-ll <file.sexpr|file.bnr|demo> [--root <name>] [--store <dir>] [--no-fastpath]";
    let opts = parse_target_cli_opts(args, false, usage_msg)?;
    let (committed, resolver) = load_target_and_resolver(
        opts.target,
        opts.store_dir.as_deref(),
        opts.root_name.as_deref(),
    )?;
    let module = emit_llvm_module_with_options(
        &committed,
        &resolver,
        LlvmEmitOptions {
            enable_fastpath: !opts.no_fastpath,
            ..LlvmEmitOptions::default()
        },
    )
    .map_err(|e| e.to_string())?;
    print!("{}", module.ir_text);
    Ok(())
}

fn cmd_compile(args: &[String]) -> Result<(), String> {
    let usage_msg = "usage: binaric compile <file.sexpr|file.bnr|demo|name> -o <out_bin> [--root <name>] [--store <dir>] [--no-fastpath] [--strip]";
    let opts = parse_target_cli_opts(args, true, usage_msg)?;
    let out_path = opts.out_path.expect("validated out_path");
    let (committed, resolver) = load_target_and_resolver(
        opts.target,
        opts.store_dir.as_deref(),
        opts.root_name.as_deref(),
    )?;
    let report = compile_to_native_with_options(
        &committed,
        &resolver,
        Path::new(out_path),
        LlvmEmitOptions {
            enable_fastpath: !opts.no_fastpath,
            strip: opts.strip,
        },
    )
    .map_err(|e| e.to_string())?;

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
    let tmp_dir =
        std::env::temp_dir().join(format!("binaric_bench_backends_{}", std::process::id()));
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
            let r_interp = exec_with_resolver(
                bench.prog,
                host_args.clone(),
                &mut h_interp,
                &store,
                DEFAULT_FUEL,
            )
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
        "  audit <target> [--root <name>] [--store <dir>] [--allow <effects>] [--deny <effects>] [--profile <default|cnsa-2.0>]",
        "      Produce transitive CBOM attestation & enforce effect policies (.bnr bundle, store name, or .sexpr)",
        "  invoke <target> [--root <name>] [--store <dir>] [--engine birc|interp] [--path <p>] [--query <k=v&...>]",
        "      [--body <text>] [--api-key <k>] [--secret K=V]... [--arg <value>]... [--clock-ms <ms>] [--allow <effects>] [--deny <effects>]",
        "  serve <target> [--root <name>] [--store <dir>] [--host 127.0.0.1] [--port 8080] [--engine birc|interp]",
        "      [--secret K=V]... [--arg <value>]... [--clock-ms <ms>] [--allow <effects>] [--deny <effects>] [--max-requests <n>]",
        "  host --manifest <tenants.json> [--listen 127.0.0.1:8080] [--workers N] [--max-queue M]",
        "      [--trust-dir <dir>] [--trust <file.bpub.json>]... [--allow-unsigned] [--profile default|cnsa-2.0]",
        "      [--admin-listen 127.0.0.1:9090 --admin-token <tok>]",
        "      Multi-tenant isolate host: signed .bnr routes, per-isolate fuel and memory budgets, shared ImageCache",
        "  demo",
        "      Run end-to-end CBOM policy audit, persistent KV/secret invocation, and 3-way equivalence",
    ]
    .join("\n")
}

#[allow(clippy::type_complexity)]
fn load_cloud_target(
    target: &str,
    store_dir: Option<&Path>,
    root_name: Option<&str>,
) -> Result<
    (
        CommittedProgram,
        Option<String>,
        Box<dyn SubgraphResolver>,
        BTreeMap<SubgraphHash, String>,
    ),
    String,
> {
    let target_path = Path::new(target);
    if target_path.is_file() {
        let raw = fs::read(target_path).map_err(|e| format!("failed to read '{target}': {e}"))?;
        if is_bundle_bytes(&raw) {
            let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;
            reject_invalid_bundle_signatures(&bundle)?;
            let (root_meta, committed, _) =
                bundle.select_root(root_name).map_err(|e| e.to_string())?;
            let known_names = bundle.known_names_map();
            return Ok((
                committed.clone(),
                Some(root_meta.name.clone()),
                Box::new(bundle),
                known_names,
            ));
        }
    }

    let effective_store = match store_dir {
        Some(dir) => Some(dir.to_path_buf()),
        None if target != "demo" && !target_path.exists() && Path::new(".binaric").exists() => {
            Some(PathBuf::from(".binaric"))
        }
        None => None,
    };

    let (committed, resolver_kind) =
        load_target_and_resolver(target, effective_store.as_deref(), None)?;
    let mut known_names = BTreeMap::new();
    let resolver: Box<dyn SubgraphResolver> = match resolver_kind {
        CliResolver::Store(st) => {
            if let Ok(names) = st.list_names() {
                for (name, hash) in names {
                    known_names.entry(hash).or_insert(name);
                }
            }
            Box::new(st)
        }
        CliResolver::Bundle(b) => {
            known_names = b.known_names_map();
            Box::new(*b)
        }
        CliResolver::Empty => Box::new(EmptyResolver),
    };

    let resolved_root = if target != "demo" && !target_path.exists() {
        Some(target.to_string())
    } else {
        known_names.get(&SubgraphHash(committed.hash)).cloned()
    };

    Ok((committed, resolved_root, resolver, known_names))
}

fn parse_cloud_engine(raw: &str) -> Result<CloudEngine, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "birc" => Ok(CloudEngine::Birc),
        "interp" => Ok(CloudEngine::Interp),
        other => Err(format!(
            "unknown cloud engine '{other}' (expected birc or interp)"
        )),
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
                return Err(format!(
                    "unexpected arguments to cloud init-demo: {}",
                    rest.join(" ")
                ));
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
            let mut root_opt: Option<String> = None;
            let mut allow: Option<EffectMask> = None;
            let mut deny = EffectMask::PURE;
            let mut profile = CryptoProfile::Default;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--root requires a bundle root name".to_string())?;
                        root_opt = Some(raw.clone());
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
                    "--profile" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--profile requires default or cnsa-2.0".to_string())?;
                        profile = CryptoProfile::parse(raw)?;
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
                        return Err(format!(
                            "unexpected positional argument '{other}' for cloud audit"
                        ));
                    }
                }
            }
            let target = target.ok_or_else(|| {
                "usage: binaric cloud audit <target> [--root <name>] [--store <dir>] [--allow <effects>] [--deny <effects>] [--profile <default|cnsa-2.0>]"
                    .to_string()
            })?;
            let (committed, root_name, resolver, known_names) =
                load_cloud_target(&target, store_dir.as_deref(), root_opt.as_deref())?;
            let cbom = audit_cloud_function(
                &committed,
                root_name.as_deref(),
                resolver.as_ref(),
                Some(&known_names),
            )?;
            check_policy(&cbom, allow, deny)?;
            check_crypto_profile(&cbom, profile)?;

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
            let mut root_opt: Option<String> = None;
            let mut engine = CloudEngine::Birc;
            let mut path = "/".to_string();
            let mut query_raw = String::new();
            let mut api_key = String::new();
            let mut body = String::new();
            let mut secrets = BTreeMap::new();
            let mut prog_args: Vec<Vec<u8>> = Vec::new();
            let mut fixed_clock_ms: Option<i64> = None;
            let mut allow: Option<EffectMask> = None;
            let mut deny = EffectMask::PURE;

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--root requires a bundle root name".to_string())?;
                        root_opt = Some(raw.clone());
                        i += 2;
                    }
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
                    "--body" => {
                        body = rest
                            .get(i + 1)
                            .ok_or_else(|| "--body requires a string".to_string())?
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
                    "--arg" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--arg requires a value".to_string())?;
                        prog_args.push(raw.as_bytes().to_vec());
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
                        return Err(format!(
                            "unexpected positional argument '{other}' for cloud invoke"
                        ));
                    }
                }
            }

            let target = target.ok_or_else(|| {
                "usage: binaric cloud invoke <target> [--root <name>] [--store <dir>] [--engine birc|interp] [--path <p>] [--query <k=v&...>] [--body <text>] [--api-key <k>] [--secret K=V]... [--arg <value>]... [--clock-ms <ms>]"
                    .to_string()
            })?;
            let (committed, root_name, resolver, known_names) =
                load_cloud_target(&target, store_dir.as_deref(), root_opt.as_deref())?;
            let mut runtime = CloudRuntime::new(
                committed,
                root_name.as_deref(),
                resolver.as_ref(),
                Some(&known_names),
                engine,
                secrets,
                fixed_clock_ms,
            )?
            .with_args(prog_args);
            check_policy(runtime.cbom(), allow, deny)?;

            let req = HttpRequest {
                method: "GET".to_string(),
                path,
                query: parse_query_string(&query_raw),
                api_key,
                body,
                raw_query: query_raw,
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
            let mut root_opt: Option<String> = None;
            let mut cfg = ServeConfig::default();

            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--root" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--root requires a bundle root name".to_string())?;
                        root_opt = Some(raw.clone());
                        i += 2;
                    }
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
                    "--arg" => {
                        let raw = rest
                            .get(i + 1)
                            .ok_or_else(|| "--arg requires a value".to_string())?;
                        cfg.args.push(raw.as_bytes().to_vec());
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
                        return Err(format!(
                            "unexpected positional argument '{other}' for cloud serve"
                        ));
                    }
                }
            }

            let target = target.ok_or_else(|| {
                "usage: binaric cloud serve <target> [--root <name>] [--store <dir>] [--host 127.0.0.1] [--port 8080] [--engine birc|interp] [--secret K=V]... [--arg <value>]... [--clock-ms <ms>] [--allow <effects>] [--deny <effects>] [--max-requests <n>]"
                    .to_string()
            })?;
            let (committed, root_name, resolver, known_names) =
                load_cloud_target(&target, store_dir.as_deref(), root_opt.as_deref())?;
            serve_http(
                committed,
                root_name.as_deref(),
                resolver.as_ref(),
                Some(&known_names),
                cfg,
            )
        }
        Some("host") => cmd_cloud_host(&args[1..]),
        Some(other) => Err(sub_error("cloud", Some(other), CLOUD_SUBS)),
    }
}

fn cmd_cloud_host(args: &[String]) -> Result<(), String> {
    let mut manifest: Option<PathBuf> = None;
    let mut cfg = HostServeConfig::default();
    let mut trust_dir: Option<PathBuf> = None;
    let mut trust_files: Vec<PathBuf> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => {
                manifest = Some(PathBuf::from(
                    args.get(i + 1)
                        .ok_or_else(|| "--manifest requires a path".to_string())?,
                ));
                i += 2;
            }
            "--listen" => {
                cfg.listen = args
                    .get(i + 1)
                    .ok_or_else(|| "--listen requires host:port".to_string())?
                    .clone();
                i += 2;
            }
            "--workers" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "--workers requires an integer".to_string())?;
                cfg.workers = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --workers '{raw}': {e}"))?;
                i += 2;
            }
            "--max-queue" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "--max-queue requires an integer".to_string())?;
                cfg.max_queue = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-queue '{raw}': {e}"))?;
                i += 2;
            }
            "--trust-dir" => {
                trust_dir =
                    Some(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--trust-dir requires a directory".to_string()
                    })?));
                i += 2;
            }
            "--trust" => {
                trust_files
                    .push(PathBuf::from(args.get(i + 1).ok_or_else(|| {
                        "--trust requires a .bpub.json path".to_string()
                    })?));
                i += 2;
            }
            "--allow-unsigned" => {
                cfg.allow_unsigned = true;
                i += 1;
            }
            "--profile" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "--profile requires default or cnsa-2.0".to_string())?;
                cfg.profile = CryptoProfile::parse(raw)?;
                i += 2;
            }
            "--admin-listen" => {
                cfg.admin_listen = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--admin-listen requires host:port".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--admin-token" => {
                cfg.admin_token = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--admin-token requires a token".to_string())?
                        .clone(),
                );
                i += 2;
            }
            other => return Err(format!("unknown option '{other}' for cloud host")),
        }
    }
    let manifest = manifest.ok_or_else(|| {
        "usage: binaric cloud host --manifest <tenants.json> [--listen 127.0.0.1:8080] [--workers N] [--max-queue M] [--trust-dir <dir>] [--trust <file.bpub.json>]... [--allow-unsigned] [--profile default|cnsa-2.0] [--admin-listen 127.0.0.1:9090 --admin-token <tok>]"
            .to_string()
    })?;
    if let Some(dir) = trust_dir.as_deref() {
        let ring =
            binaric::trust::merge_bpub_files(binaric::trust::load_trust_dir(dir)?, &trust_files)?;
        cfg.trusted = ring
            .entries()
            .iter()
            .map(|e| binaric::bundle::TrustedPubKey {
                alg: e.alg,
                pubkey: e.pubkey.clone(),
            })
            .collect();
    } else {
        cfg.trusted = load_trusted_keys(&trust_files)?;
    }
    let host = std::sync::Arc::new(MultiTenantHost::new(&cfg));
    host.load_manifest(&manifest)?;
    serve_multi_tenant(host, cfg)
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

    let api_cbom =
        audit_cloud_function(&api_prog, Some("api_handler"), &store, Some(&names_by_hash))?;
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
        ..Default::default()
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
        ..Default::default()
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
        ..Default::default()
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
        exec_with_resolver(
            &api_prog,
            host_args.clone(),
            &mut h_interp,
            &store,
            DEFAULT_FUEL,
        )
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

fn trust_help() -> String {
    [
        "usage: binaric trust <subcommand> [options]",
        "  add <key.bpub.json> --label <name> [--role author|catalog|auditor]... [--trust-dir <dir>]",
        "      Add a public key to the read-only trust keyring (default role: author)",
        "  rm <pubkey_sha256_or_unique_prefix> [--trust-dir <dir>]",
        "      Remove one trusted key; an ambiguous prefix is refused",
        "  list [--trust-dir <dir>] [--json]",
        "  show <pubkey_sha256_or_unique_prefix> [--trust-dir <dir>] [--json]",
        "",
        "The default directory is $BINARIC_TRUST_DIR, else $XDG_CONFIG_HOME/binaric/trust, else ~/.config/binaric/trust.",
        "Guest programs only read the ring through (cap trust); this command is the only writer.",
    ]
    .join("\n")
}

fn cmd_trust(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str);
    if matches!(sub, None | Some("help" | "--help" | "-h")) {
        println!("{}", trust_help());
        return Ok(());
    }
    match sub {
        Some("add") => trust_add(&args[1..]),
        Some("rm") => trust_rm(&args[1..]),
        Some("list") => trust_list(&args[1..]),
        Some("show") => trust_show(&args[1..]),
        Some(other) => Err(format!(
            "unknown trust subcommand '{other}'\n\n{}",
            trust_help()
        )),
        None => Ok(()),
    }
}

fn trust_dir_flag(
    args: &[String],
    i: &mut usize,
    dir: &mut Option<PathBuf>,
) -> Result<bool, String> {
    if args[*i] == "--trust-dir" {
        let p = args
            .get(*i + 1)
            .ok_or_else(|| "--trust-dir requires a directory path".to_string())?;
        *dir = Some(PathBuf::from(p));
        *i += 2;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn resolve_trust_dir(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(dir) => Ok(dir),
        None => binaric::trust::default_trust_dir(),
    }
}

fn trust_add(args: &[String]) -> Result<(), String> {
    let mut path: Option<&String> = None;
    let mut label: Option<String> = None;
    let mut roles: Vec<String> = Vec::new();
    let mut dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        if trust_dir_flag(args, &mut i, &mut dir)? {
            continue;
        }
        match args[i].as_str() {
            "--label" => {
                label = Some(
                    args.get(i + 1)
                        .ok_or_else(|| "--label requires a name".to_string())?
                        .clone(),
                );
                i += 2;
            }
            "--role" => {
                roles.push(
                    args.get(i + 1)
                        .ok_or_else(|| "--role requires author, catalog, or auditor".to_string())?
                        .clone(),
                );
                i += 2;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for trust add"));
            }
            _ if path.is_none() => {
                path = Some(&args[i]);
                i += 1;
            }
            other => return Err(format!("unexpected argument '{other}' for trust add")),
        }
    }
    let path = path.ok_or_else(|| {
        "usage: binaric trust add <key.bpub.json> --label <name> [--role author|catalog|auditor]... [--trust-dir <dir>]".to_string()
    })?;
    let label = label.ok_or_else(|| "trust add requires --label <name>".to_string())?;
    let entry = binaric::trust::entry_for_add(Path::new(path), &label, roles)?;
    let dir = resolve_trust_dir(dir)?;
    let ring = binaric::trust::load_trust_dir_or_empty(&dir)?;
    if ring.lookup(&entry.pubkey_sha256).is_some() {
        return Err(format!(
            "trusted key {} is already in {}",
            entry.fingerprint_hex(),
            dir.display()
        ));
    }
    let written = binaric::trust::write_trust_entry(&dir, &entry)?;
    println!("{}", written.display());
    Ok(())
}

fn trust_rm(args: &[String]) -> Result<(), String> {
    let mut prefix: Option<&String> = None;
    let mut dir: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        if trust_dir_flag(args, &mut i, &mut dir)? {
            continue;
        }
        if args[i].starts_with('-') {
            return Err(format!("unknown option '{}' for trust rm", args[i]));
        }
        if prefix.is_some() {
            return Err(format!("unexpected argument '{}' for trust rm", args[i]));
        }
        prefix = Some(&args[i]);
        i += 1;
    }
    let prefix = prefix.ok_or_else(|| {
        "usage: binaric trust rm <pubkey_sha256_or_unique_prefix> [--trust-dir <dir>]".to_string()
    })?;
    let dir = resolve_trust_dir(dir)?;
    let ring = binaric::trust::load_trust_dir(&dir)?;
    let entry = binaric::trust::find_unique_prefix(&ring, prefix)?.clone();
    binaric::trust::remove_trust_entry(&dir, &entry)?;
    println!("{}", entry.fingerprint_hex());
    Ok(())
}

#[derive(Serialize)]
struct TrustJson {
    alg: String,
    alg_id: u16,
    pubkey_hex: String,
    pubkey_sha256: String,
    label: String,
    roles: Vec<String>,
}

fn trust_json(entry: &binaric::trust::TrustEntry) -> TrustJson {
    TrustJson {
        alg: binaric_crypto_rt::alg_name(entry.alg)
            .unwrap_or("unknown")
            .to_string(),
        alg_id: entry.alg,
        pubkey_hex: binaric::bundle::encode_hex_bytes(&entry.pubkey),
        pubkey_sha256: entry.fingerprint_hex(),
        label: entry.label.clone(),
        roles: entry.roles.clone(),
    }
}

fn trust_list(args: &[String]) -> Result<(), String> {
    let mut dir: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        if trust_dir_flag(args, &mut i, &mut dir)? {
            continue;
        }
        match args[i].as_str() {
            "--json" => {
                json = true;
                i += 1;
            }
            other => return Err(format!("unexpected argument '{other}' for trust list")),
        }
    }
    let dir = resolve_trust_dir(dir)?;
    let ring = binaric::trust::load_trust_dir_or_empty(&dir)?;
    if json {
        let rows: Vec<TrustJson> = ring.entries().iter().map(trust_json).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
        );
    } else {
        for entry in ring.entries() {
            println!(
                "{}  {}  {}  {}",
                entry.fingerprint_hex(),
                binaric_crypto_rt::alg_name(entry.alg).unwrap_or("unknown"),
                entry.label,
                entry.roles_csv()
            );
        }
    }
    Ok(())
}

fn trust_show(args: &[String]) -> Result<(), String> {
    let mut prefix: Option<&String> = None;
    let mut dir: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0usize;
    while i < args.len() {
        if trust_dir_flag(args, &mut i, &mut dir)? {
            continue;
        }
        match args[i].as_str() {
            "--json" => {
                json = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}' for trust show"));
            }
            _ if prefix.is_none() => {
                prefix = Some(&args[i]);
                i += 1;
            }
            other => return Err(format!("unexpected argument '{other}' for trust show")),
        }
    }
    let prefix = prefix.ok_or_else(|| {
        "usage: binaric trust show <pubkey_sha256_or_unique_prefix> [--trust-dir <dir>] [--json]"
            .to_string()
    })?;
    let dir = resolve_trust_dir(dir)?;
    let ring = binaric::trust::load_trust_dir(&dir)?;
    let entry = binaric::trust::find_unique_prefix(&ring, prefix)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&trust_json(entry)).map_err(|e| e.to_string())?
        );
    } else {
        println!("pubkey_sha256: {}", entry.fingerprint_hex());
        println!(
            "alg: {}",
            binaric_crypto_rt::alg_name(entry.alg).unwrap_or("unknown")
        );
        println!("label: {}", entry.label);
        println!("roles: {}", entry.roles_csv());
        println!(
            "pubkey_hex: {}",
            binaric::bundle::encode_hex_bytes(&entry.pubkey)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn pure_committed() -> CommittedProgram {
        let src = r#"(program [] () -> (i64)
  (%one (const i64 1))
  (%two (const i64 2))
  (%sum (prim add %one %two))
  (results %sum))"#;
        let prog = parse_program(src).expect("parse pure program");
        canonicalize_and_hash(&prog).expect("commit pure program")
    }

    fn tempdir(label: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("binaric_git_test_{}_{}", label, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn textconv_decodes_bin_bnr_and_ref_from_temp_bytes() {
        let committed = pure_committed();
        let hash = SubgraphHash(committed.hash);

        // .bin -> canonical object header + print_program
        let dir = tempdir("bin");
        let bin_path = dir.join("blob.bin");
        fs::write(&bin_path, &committed.canonical_bytes).unwrap();
        let out = textconv_bytes(&fs::read(&bin_path).unwrap()).unwrap();
        assert!(
            out.starts_with(&format!("; hash: {}\n", hash.to_hex())),
            "bin header: {out}"
        );
        assert!(out.contains("; effects: []"), "bin effects: {out}");
        assert!(out.contains("(prim add"), "bin program: {out}");

        // .bnr -> bundle inspect summary
        let mut objects = BTreeMap::new();
        objects.insert(hash, committed.clone());
        let roots = vec![("add".to_string(), hash)];
        let bundle_bytes =
            Bundle::build_with_ancillary_for_test(&roots, &objects, None, None, &[]).unwrap();
        let bnr_path = dir.join("blob.bnr");
        fs::write(&bnr_path, &bundle_bytes).unwrap();
        let out = textconv_bytes(&fs::read(&bnr_path).unwrap()).unwrap();
        assert!(out.contains("; bundle:"), "bnr summary: {out}");
        assert!(out.contains("root add "), "bnr root: {out}");
        assert!(
            out.contains("; signature: unsigned"),
            "bnr signature: {out}"
        );

        // .ref -> raw 64-hex hash line
        let ref_path = dir.join("blob.ref");
        fs::write(&ref_path, format!("{}\n", hash.to_hex())).unwrap();
        let out = textconv_bytes(&fs::read(&ref_path).unwrap()).unwrap();
        assert_eq!(out.trim(), hash.to_hex(), "ref line: {out}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gitignore_and_gitattributes_are_idempotent() {
        let dir = tempdir("idempotent");
        let gi = dir.join(".gitignore");
        let ga = dir.join(".gitattributes");

        let gi_lines = [
            ".binaric/objects/*.sexpr",
            ".binaric/history/",
            "target/binaric/",
        ];
        let gi_lines_ref: Vec<&str> = gi_lines.to_vec();
        let first = ensure_gitignore_lines(&gi, &gi_lines_ref).unwrap();
        assert_eq!(first, 3);
        let second = ensure_gitignore_lines(&gi, &gi_lines_ref).unwrap();
        assert_eq!(second, 0, "gitignore must be idempotent");
        assert_eq!(fs::read_to_string(&gi).unwrap().lines().count(), 3);

        let ga_entries = [
            (
                ".binaric/objects/*.bin".to_string(),
                "-text diff=binaric".to_string(),
            ),
            ("*.bnr".to_string(), "-text diff=binaric".to_string()),
            (
                ".binaric/names/*.ref".to_string(),
                "text eol=lf".to_string(),
            ),
        ];
        let first = ensure_gitattributes_entries(&ga, &ga_entries).unwrap();
        assert_eq!(first, 3);
        let second = ensure_gitattributes_entries(&ga, &ga_entries).unwrap();
        assert_eq!(second, 0, "gitattributes must be idempotent");
        assert_eq!(fs::read_to_string(&ga).unwrap().lines().count(), 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_init_is_idempotent_in_temp_repo() {
        let dir = tempdir("init");
        let _ = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&dir)
            .status();
        let _ = Command::new("git")
            .args(["config", "user.email", "t@t"])
            .current_dir(&dir)
            .status();
        let _ = Command::new("git")
            .args(["config", "user.name", "t"])
            .current_dir(&dir)
            .status();

        let store_arg = vec!["init".to_string()];
        let cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(&dir).unwrap();
        cmd_git(&store_arg).unwrap();
        cmd_git(&store_arg).unwrap();
        std::env::set_current_dir(&cwd).unwrap();

        let gi = fs::read_to_string(dir.join(".gitignore")).unwrap();
        assert_eq!(gi.lines().count(), 8, ".gitignore: {gi}");
        assert!(gi.contains(".binaric/objects/*.sexpr"));
        assert!(gi.contains(".binaric/history/"));
        assert!(gi.contains("target/binaric/"));
        assert!(gi.contains("dist/"));
        assert!(gi.contains("*.bkey.json"));
        assert!(gi.contains(".binaric/provenance/"));
        assert!(gi.contains(".binaric/mirrors.json"));
        assert!(gi.contains(".binaric/pkg-heads.json"));

        let ga = fs::read_to_string(dir.join(".gitattributes")).unwrap();
        assert_eq!(ga.lines().count(), 3, ".gitattributes: {ga}");
        assert!(ga.contains(".binaric/objects/*.bin -text diff=binaric"));
        assert!(ga.contains("*.bnr -text diff=binaric"));
        assert!(ga.contains(".binaric/names/*.ref text eol=lf"));

        assert!(dir.join(".binaric/format.json").exists());
        let cfg = Command::new("git")
            .args(["config", "--local", "diff.binaric.textconv"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&cfg.stdout).trim(),
            "binaric git textconv"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cmd_run_sexpr_handles_pure_and_mismatched_args() {
        let dir = tempdir("run_sexpr");
        let double = dir.join("double.sexpr");
        fs::write(
            &double,
            r#"(program [] ((%x i64)) -> (i64)
  (%two (const i64 2))
  (%d (prim mul %x %two))
  (results %d))"#,
        )
        .unwrap();
        cmd_run_os(&double, &[std::ffi::OsString::from("21")]).unwrap();

        let err = cmd_run_os(
            &double,
            &[std::ffi::OsString::from("1"), std::ffi::OsString::from("2")],
        )
        .unwrap_err();
        assert!(err.contains("argument count mismatch"), "{err}");
        assert!(err.contains("usage: binaric run"), "{err}");

        let write_hi = dir.join("write_hi.sexpr");
        fs::write(
            &write_hi,
            r#"(program [io] ((%out (cap stdout))) -> ((cap stdout))
  (%msg (const str "hi"))
  (%out2 (bedrock stdout_write %out %msg))
  (results %out2))"#,
        )
        .unwrap();
        cmd_run_os(&write_hi, &[]).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }
}
