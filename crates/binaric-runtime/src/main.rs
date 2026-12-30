// Copyright (c) 2026 Creative Artistic Technology Camp

//! Standalone Binaric runtime.
//!
//! This binary is the *portable* half of Binaric: it loads, verifies, and runs
//! pre-built `.bnr` bundles (the interpreter and `BIRC` bytecode VM) and can
//! expose a bundle over the stdlib HTTP/1.1 micro-runner. It intentionally does
//! **not** pull in the editor, store, or LLVM native compiler, so the shipped
//! binary has no dependency on `clang`/`llc` at runtime.
//!
//! Subcommands:
//!   binaric-runtime run   <file.bnr> [options] [args...]
//!   binaric-runtime serve <file.bnr> [options]
//!   binaric-runtime version

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use binaric::bundle::{
    is_bundle_bytes, load_pubkey_file, Bundle, TrustedPubKey, VerifiedSignature,
};
use binaric::bytecode::{compile_to_bytecode, vm_exec_with_fastpath};
use binaric::cloud::{enforce_crypto_profile, serve_http, CloudEngine, CryptoProfile, ServeConfig};
use binaric::device::DevicePolicy;
use binaric::interp::{exec_with_resolver, HostArg, HostEnv, HostResult, NetPolicy};
use binaric::ir::{EffectMask, ResourceId, Type};
use binaric::os_host::OsHost;
use binaric_crypto_rt::KeyFlags;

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
    if let Err(msg) = run_cli() {
        eprintln!("error: {msg}");
        process::exit(1);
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

fn run_cli() -> Result<(), String> {
    let os_args: Vec<std::ffi::OsString> = env::args_os().collect();
    match os_args.get(1).and_then(|s| s.to_str()) {
        None => {
            println!("{}", help());
            binaric::console::pause_if_launched_alone();
            Ok(())
        }
        Some("help") | Some("--help") | Some("-h") => {
            println!("{}", help());
            Ok(())
        }
        Some("version") | Some("--version") | Some("-V") => {
            println!("binaric-runtime {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some("run") => {
            let path = os_args.get(2).ok_or_else(|| {
                "usage: binaric-runtime run <file.bnr> [options] [args...]".to_string()
            })?;
            cmd_run(Path::new(path), &os_args[3..])
        }
        Some("serve") => {
            let str_args = os_args_to_strings(&os_args[2..])?;
            let path = str_args
                .first()
                .ok_or_else(|| "usage: binaric-runtime serve <file.bnr> [options]".to_string())?;
            cmd_serve(path, &str_args[1..])
        }
        Some(other) => Err(format!("unknown command '{other}'\n\n{}", help())),
    }
}

fn help() -> String {
    [
        "usage: binaric-runtime <command> [options]",
        "",
        "commands:",
        "  run <file.bnr> [options] [args...]",
        "      Verify and execute a .bnr bundle in place with default-deny authority grants.",
        "",
        "      options:",
        "        --root <name>             Root name when the bundle has multiple roots",
        "        --engine birc|interp      Execution backend (default: birc)",
        "        --fuel <n|unlimited>      Execution step budget (default: 10000)",
        "        --fs-root <dir>           Grant rooted FS capability",
        "        --allow-net <policy|any>  Grant attenuated TCP/UDP networking",
        "        --allow-dns               Grant DNS resolution",
        "        --allow-sched             Grant Cap<Sched>: channels, spawn, timers",
        "        --secret KEY=VALUE        Grant a secret (repeatable)",
        "        --kv <path|:memory:>      Grant a KV store",
        "        --allow-http              Grant outbound HTTP",
        "        --allow-crypto            Grant crypto capability families",
        "        --key-slot <name>=<uri>   Bind a Cap<KeyStore> slot (software://ephemeral/<label> | file://<path>), repeatable",
        "        --key-policy <keys.json>  Key-slot manifest (slots with name, uri, alg, optional tier; optional min_key_tier)",
        "        --min-key-tier <tier>     Minimum key assurance: software (default), hw-sealed, hw-native",
        "        --allow-keystore          Grant Cap<KeyStore> with no slots configured",
        "        --profile <p>             default | cnsa-2.0 (reject sha256, hmac_sha256 and ed25519 contracts)",
        "        --tls-ca <pem>            Trust a custom TLS root CA PEM (repeatable)",
        "        --tls-cert <pem>          Server/client TLS certificate chain PEM (with --tls-key)",
        "        --tls-key <pem>           Server/client TLS private key PEM (with --tls-cert)",
        "        --allow-pin <n>           Grant a GPIO pin (repeatable)",
        "        --allow-env <NAME>        Grant Cap<Env> over this variable (repeatable)",
        "        --allow-exec <abs-path>   Grant Cap<Proc> for this program (repeatable)",
        "        --exec-cwd <dir>          Working directory for spawned programs",
        "        --policy <device.json>    Enforce a device policy",
        "        --ota-stage <out.bnr>     Stage an accepted OTA update",
        "        --trust <key.bpub.json>   Trust a bundle signing public key (repeatable)",
        "        --trust-dir <dir>         Grant (cap trust) from this keyring directory",
        "        --use-trust-store         Grant (cap trust) from the default user trust directory",
        "        --require-signed          Reject unsigned or unverified bundles",
        "        --strict                  Require valid outer signature AND verified (trusted if --trust given) package provenance",
        "        --clock-ms <ms>           Pin the monotonic/clock time",
        "        --trace-out <file>        Emit provenance trace events as JSONL",
        "        --no-fastpath             Disable hash-pinned native fast-paths",
        "",
        "  serve <file.bnr> [options]",
        "      Serve a .bnr bundle over the stdlib HTTP/1.1 micro-runner (cloud functions).",
        "",
        "      options:",
        "        --root <name>             Root name when the bundle has multiple roots",
        "        --host <host>             Bind host (default: 127.0.0.1)",
        "        --port <port>             Bind port (default: 8080)",
        "        --engine birc|interp      Execution backend (default: birc)",
        "        --secret KEY=VALUE        Grant a secret (repeatable)",
        "        --clock-ms <ms>           Pin the monotonic/clock time",
        "        --allow <effects>         Effect allow-list (csv)",
        "        --deny <effects>          Effect deny-list (csv, default: pure)",
        "        --max-requests <n>        Exit after serving N requests",
        "        --trust <key.bpub.json>   Trust a bundle signing public key (repeatable)",
        "        --require-signed          Reject unsigned or unverified bundles",
        "        --strict                  Require valid outer signature AND verified (trusted if --trust given) package provenance",
        "",
        "  version",
        "      Print the runtime version.",
    ]
    .join("\n")
}

fn take_value(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    let v = args
        .get(*i + 1)
        .ok_or_else(|| format!("{flag} requires a value"))?;
    *i += 2;
    Ok(v.clone())
}

fn take_value_os(args: &[std::ffi::OsString], i: &mut usize, flag: &str) -> Result<String, String> {
    let v = args
        .get(*i + 1)
        .ok_or_else(|| format!("{flag} requires a value"))?;
    *i += 2;
    Ok(os_to_str(v, &format!("value for {flag}"))?.to_string())
}

fn read_bundle_path(path: &Path) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if !is_bundle_bytes(&raw) {
        return Err(format!(
            "'{}' is not a .bnr bundle (bad magic, expected 'BINARIC\\0')",
            path.display()
        ));
    }
    Ok(raw)
}

fn read_bundle(path: &str) -> Result<Vec<u8>, String> {
    read_bundle_path(Path::new(path))
}

fn grant_hint(cap: &str) -> &'static str {
    match cap {
        "fs_root" => "--fs-root <dir>",
        "net" => "--allow-net <policy|any>",
        "dns" => "--allow-dns",
        "sched" => "--allow-sched",
        "secret" => "--secret KEY=VALUE",
        "kv" => "--kv <path|:memory:>",
        "http" => "--allow-http",
        "public_rng" | "key_rng" | "nonce_counter" => "--allow-crypto",
        c if c.starts_with("pin:") => "--allow-pin <n>",
        "env" => "--allow-env <NAME>",
        "proc" => "--allow-exec <abs-path>",
        "keystore" => "--key-slot <name>=<uri>, --key-policy <path.json> or --allow-keystore",
        "window" => "no flag: UI apps run as .bnr bundles inside binaric-ui",
        "clipboard" => "no flag: pass --allow-clipboard to binaric-ui",
        "trust" => "--trust-dir <dir> or --use-trust-store",
        _ => "(no grant flag supported in this runtime)",
    }
}

fn load_runtime_trust_ring(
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
    if !trust_paths.is_empty() || !extra.is_empty() || require_signed || strict {
        let mut trusted = Vec::with_capacity(trust_paths.len() + extra.len());
        for p in trust_paths {
            let pk = load_pubkey_file(p).map_err(|e| e.to_string())?;
            trusted.push(pk.to_trusted().map_err(|e| e.to_string())?);
        }
        trusted.extend_from_slice(extra);
        let matched = bundle
            .verify_against_trusted(&trusted)
            .map_err(|e| e.to_string())?;
        if strict {
            bundle
                .verify_provenance_strict(&trusted)
                .map_err(|e| e.to_string())?;
        }
        Ok(matched)
    } else {
        Ok(bundle.verified_signers().into_iter().cloned().collect())
    }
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

fn decode_hex_str(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("hex byte literal must have even length: '{hex}'"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
        let b =
            u8::from_str_radix(s, 16).map_err(|_| format!("invalid hex byte '{s}' in '{hex}'"))?;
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
        Type::Cap(res) => {
            let trimmed = raw.trim().to_ascii_lowercase();
            let inner = trimmed
                .strip_prefix("cap:")
                .or_else(|| {
                    trimmed
                        .strip_prefix("cap(")
                        .and_then(|s| s.strip_suffix(')'))
                })
                .unwrap_or(trimmed.as_str());
            if ResourceId::from_name(inner) == Some(res.clone()) {
                Ok(HostArg::Cap(res.clone()))
            } else {
                Err(format!(
                    "arg {idx} expected cap:{}, got '{raw}'",
                    res.name()
                ))
            }
        }
        Type::Sum(_) => Err(format!(
            "arg {idx}: sum type CLI arguments are not supported directly (got '{raw}')"
        )),
        Type::Buf => Err(format!("arg {idx}: Buf cannot be a program argument")),
    }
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

fn cmd_run(path: &Path, args: &[std::ffi::OsString]) -> Result<(), String> {
    let raw = read_bundle_path(path)?;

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
    let mut allow_env: Vec<String> = Vec::new();
    let mut allow_exec: Vec<PathBuf> = Vec::new();
    let mut exec_cwd: Option<PathBuf> = None;
    let mut policy_path: Option<PathBuf> = None;
    let mut ota_stage: Option<PathBuf> = None;
    let mut trust_paths: Vec<PathBuf> = Vec::new();
    let mut trust_dir: Option<PathBuf> = None;
    let mut use_trust_store = false;
    let mut require_signed = false;
    let mut strict = false;
    let mut fixed_clock_ms: Option<i64> = None;
    let mut trace_out: Option<PathBuf> = None;
    let mut no_fastpath = false;
    let mut fuel: u64 = DEFAULT_FUEL;
    let mut tls_cas: Vec<String> = Vec::new();
    let mut tls_cert: Option<String> = None;
    let mut tls_key: Option<String> = None;
    let mut pos_args: Vec<std::ffi::OsString> = Vec::new();
    let mut key_flags = KeyFlags::default();
    let mut profile = CryptoProfile::Default;

    let mut i = 0;
    while i < args.len() {
        match args[i].to_str() {
            Some("--key-slot") => {
                key_flags.add_slot_arg(&take_value_os(args, &mut i, "--key-slot")?)?
            }
            Some("--key-policy") => {
                key_flags.policy = Some(take_value_os(args, &mut i, "--key-policy")?)
            }
            Some("--min-key-tier") => {
                key_flags.set_min_tier_arg(&take_value_os(args, &mut i, "--min-key-tier")?)?
            }
            Some("--allow-keystore") => {
                key_flags.allow = true;
                i += 1;
            }
            Some("--profile") => {
                profile = CryptoProfile::parse(&take_value_os(args, &mut i, "--profile")?)?
            }
            Some("--root") => root_name = Some(take_value_os(args, &mut i, "--root")?),
            Some("--engine") => {
                engine = parse_cloud_engine(&take_value_os(args, &mut i, "--engine")?)?
            }
            Some("--fs-root") => {
                fs_root = Some(PathBuf::from(take_value_os(args, &mut i, "--fs-root")?))
            }
            Some("--allow-net") => {
                let pol_raw = take_value_os(args, &mut i, "--allow-net")?;
                grant_net = true;
                if pol_raw != "any" && pol_raw != "*" {
                    root_net_policy = Some(NetPolicy::parse(pol_raw.as_bytes()).map_err(|_| {
                        format!(
                            "invalid --allow-net policy '{pol_raw}' (expected 'any', '*', or one of 'host:<name>', 'cidr:<ip>/<prefix>' and 'lan', then optionally ';port:<n>' or ';ports:<lo>-<hi>')"
                        )
                    })?);
                }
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
                let (k, v) = parse_secret_kv(&take_value_os(args, &mut i, "--secret")?)?;
                grant_secret = true;
                secrets.insert(k, v);
            }
            Some("--kv") => kv_spec = Some(take_value_os(args, &mut i, "--kv")?),
            Some("--allow-http") => {
                grant_http = true;
                i += 1;
            }
            Some("--allow-crypto") => {
                grant_crypto = true;
                i += 1;
            }
            Some("--policy") => {
                policy_path = Some(PathBuf::from(take_value_os(args, &mut i, "--policy")?))
            }
            Some("--ota-stage") => {
                ota_stage = Some(PathBuf::from(take_value_os(args, &mut i, "--ota-stage")?))
            }
            Some("--allow-pin") => {
                let raw_pin = take_value_os(args, &mut i, "--allow-pin")?;
                let pin = raw_pin
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --allow-pin '{raw_pin}': {e}"))?;
                granted_pins.push(pin);
            }
            Some("--allow-env") => {
                let name = take_value_os(args, &mut i, "--allow-env")?;
                if name.is_empty() || name.contains('=') || name.contains('\0') {
                    return Err(format!("invalid --allow-env name '{name}'"));
                }
                allow_env.push(name);
            }
            Some("--allow-exec") => {
                let p = PathBuf::from(take_value_os(args, &mut i, "--allow-exec")?);
                if !p.is_absolute() {
                    return Err(format!(
                        "--allow-exec '{}' must be an absolute path",
                        p.display()
                    ));
                }
                allow_exec.push(p);
            }
            Some("--exec-cwd") => {
                exec_cwd = Some(PathBuf::from(take_value_os(args, &mut i, "--exec-cwd")?))
            }
            Some("--trust") => {
                trust_paths.push(PathBuf::from(take_value_os(args, &mut i, "--trust")?))
            }
            Some("--trust-dir") => {
                trust_dir = Some(PathBuf::from(take_value_os(args, &mut i, "--trust-dir")?))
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
                let raw_ms = take_value_os(args, &mut i, "--clock-ms")?;
                fixed_clock_ms = Some(
                    raw_ms
                        .parse::<i64>()
                        .map_err(|e| format!("invalid --clock-ms '{raw_ms}': {e}"))?,
                );
            }
            Some("--trace-out") => {
                trace_out = Some(PathBuf::from(take_value_os(args, &mut i, "--trace-out")?))
            }
            Some("--fuel") => {
                let raw = take_value_os(args, &mut i, "--fuel")?;
                fuel = parse_fuel_arg(&raw)?;
            }
            Some("--tls-ca") => tls_cas.push(take_value_os(args, &mut i, "--tls-ca")?),
            Some("--tls-cert") => tls_cert = Some(take_value_os(args, &mut i, "--tls-cert")?),
            Some("--tls-key") => tls_key = Some(take_value_os(args, &mut i, "--tls-key")?),
            Some("--no-fastpath") => {
                no_fastpath = true;
                i += 1;
            }
            Some("--") => {
                pos_args.extend(args[i + 1..].iter().cloned());
                break;
            }
            Some(flag) if flag.starts_with("--") => {
                return Err(format!(
                    "unknown option '{flag}' for bundle run (pass '--' before program arguments)"
                ));
            }
            _ => {
                pos_args.push(args[i].clone());
                i += 1;
            }
        }
    }

    let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;
    let trust_ring = load_runtime_trust_ring(trust_dir.as_deref(), use_trust_store, &trust_paths)?;
    let extra = trust_ring
        .as_ref()
        .map(|ring| {
            ring.entries()
                .iter()
                .map(|e| TrustedPubKey {
                    alg: e.alg,
                    pubkey: e.pubkey.clone(),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let _ = verify_bundle_trust_extra(&bundle, &trust_paths, &extra, require_signed, strict)?;

    let policy = match &policy_path {
        Some(p) => {
            let policy = DevicePolicy::load(p).map_err(|e| e.to_string())?;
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

    // Default-deny authority check against the entry capabilities.
    let mut granted: BTreeSet<String> = [
        "stdout", "stderr", "stdin", "log", "clock", "mono", "args", "exit",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    for pin in &granted_pins {
        granted.insert(ResourceId::Pin(*pin).name().into_owned());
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
            missing.push(format!("{cap} (pass {})", grant_hint(cap)));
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
                let raw = os_to_str(&pos_args[pos_cursor], &format!("arg {pos_cursor}"))?;
                host_args.push(parse_host_arg(raw, other, pos_cursor)?);
                pos_cursor += 1;
            }
        }
    }

    let mut host = OsHost::new().with_args(prog_args);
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
    // Last: the program has returned and its output is printed.
    let code = host.exit_code();
    // Exiting skips destructors, and the host's wipe keys and flush TPM handles.
    drop(host);
    if code != 0 {
        std::process::exit(i32::from(code));
    }
    Ok(())
}

fn cmd_serve(path: &str, args: &[String]) -> Result<(), String> {
    let raw = read_bundle(path)?;
    let bundle = Bundle::from_bytes(&raw).map_err(|e| e.to_string())?;

    let mut root_name: Option<String> = None;
    let mut trust_paths: Vec<PathBuf> = Vec::new();
    let mut require_signed = false;
    let mut strict = false;
    let mut cfg = ServeConfig::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => root_name = Some(take_value(args, &mut i, "--root")?),
            "--host" => cfg.host = take_value(args, &mut i, "--host")?,
            "--port" => {
                let raw_port = take_value(args, &mut i, "--port")?;
                cfg.port = raw_port
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --port '{raw_port}': {e}"))?;
            }
            "--engine" => cfg.engine = parse_cloud_engine(&take_value(args, &mut i, "--engine")?)?,
            "--secret" => {
                let (k, v) = parse_secret_kv(&take_value(args, &mut i, "--secret")?)?;
                cfg.secrets.insert(k, v);
            }
            "--clock-ms" => {
                let raw_ms = take_value(args, &mut i, "--clock-ms")?;
                cfg.fixed_clock_ms = Some(
                    raw_ms
                        .parse::<i64>()
                        .map_err(|e| format!("invalid --clock-ms '{raw_ms}': {e}"))?,
                );
            }
            "--allow" => {
                let mask = parse_effect_flag(&take_value(args, &mut i, "--allow")?)?;
                cfg.allow = Some(cfg.allow.unwrap_or(EffectMask::PURE).union(mask));
            }
            "--deny" => {
                let mask = parse_effect_flag(&take_value(args, &mut i, "--deny")?)?;
                cfg.deny = cfg.deny.union(mask);
            }
            "--max-requests" => {
                let raw_n = take_value(args, &mut i, "--max-requests")?;
                cfg.max_requests = Some(
                    raw_n
                        .parse::<usize>()
                        .map_err(|e| format!("invalid --max-requests '{raw_n}': {e}"))?,
                );
            }
            "--trust" => trust_paths.push(PathBuf::from(take_value(args, &mut i, "--trust")?)),
            "--require-signed" => {
                require_signed = true;
                i += 1;
            }
            "--strict" => {
                strict = true;
                i += 1;
            }
            flag if flag.starts_with("--") => {
                return Err(format!("unknown option '{flag}' for serve"));
            }
            other => {
                return Err(format!(
                    "unexpected positional argument '{other}' for serve"
                ));
            }
        }
    }

    let _ = verify_bundle_trust(&bundle, &trust_paths, require_signed, strict)?;

    let (root_meta, committed, _) = bundle
        .select_root(root_name.as_deref())
        .map_err(|e| e.to_string())?;
    let known_names = bundle.known_names_map();

    serve_http(
        committed.clone(),
        Some(&root_meta.name),
        &bundle,
        Some(&known_names),
        cfg,
    )
}

#[cfg(test)]
mod tests {
    use super::{cmd_run, parse_fuel_arg};
    use binaric::bundle::Bundle;
    use binaric::hash::canonicalize_and_hash;
    use binaric::sexpr::parse_program;
    use binaric::store::Store;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn parse_fuel_arg_accepts_positive_and_unlimited() {
        assert_eq!(parse_fuel_arg("1").unwrap(), 1);
        assert_eq!(parse_fuel_arg("200000").unwrap(), 200_000);
        assert_eq!(parse_fuel_arg("unlimited").unwrap(), u64::MAX);
        assert_eq!(parse_fuel_arg("none").unwrap(), u64::MAX);
        assert_eq!(parse_fuel_arg("inf").unwrap(), u64::MAX);
        assert!(parse_fuel_arg("0").is_err());
        assert!(parse_fuel_arg("-5").is_err());
        assert!(parse_fuel_arg("bogus").is_err());
    }

    #[test]
    fn runtime_cmd_run_handles_fuel_and_tls_pair_validation() {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "binaric_rt_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let store_dir = dir.join(".binaric");
        let store = Store::open(&store_dir).unwrap();
        let src = r#"(program [] ((%n i64)) -> (i64)
  (%zero (const i64 0))
  (%res (theta ((%i i64 %zero))
    (%one (const i64 1))
    (%next (prim add %i %one))
    (%cont (prim lt %next %n))
    (results %cont %next)))
  (results %res))
"#;
        let prog = parse_program(src).unwrap();
        let committed = canonicalize_and_hash(&prog).unwrap();
        let hash = store.put(&committed).unwrap();
        store.bind_name("loop_fn", hash).unwrap();
        let (bundle_bytes, _) =
            Bundle::export_from_store(&store, &["loop_fn".to_string()], false, None).unwrap();
        let bnr = dir.join("loop.bnr");
        std::fs::write(&bnr, bundle_bytes).unwrap();

        // Default fuel exhausts on 15,000 iterations.
        let fuel_err = cmd_run(&bnr, &[std::ffi::OsString::from("15000")]).unwrap_err();
        assert!(
            fuel_err.contains("out of fuel"),
            "expected out of fuel error, got: {fuel_err}"
        );

        // --fuel unlimited succeeds on both birc and interp engines.
        for engine in ["birc", "interp"] {
            cmd_run(
                &bnr,
                &[
                    std::ffi::OsString::from("--engine"),
                    std::ffi::OsString::from(engine),
                    std::ffi::OsString::from("--fuel"),
                    std::ffi::OsString::from("unlimited"),
                    std::ffi::OsString::from("15000"),
                ],
            )
            .unwrap();
        }

        // Mismatched --tls-cert without --tls-key is rejected.
        let err = cmd_run(
            &bnr,
            &[
                std::ffi::OsString::from("--tls-cert"),
                std::ffi::OsString::from("cert.pem"),
                std::ffi::OsString::from("1"),
            ],
        )
        .unwrap_err();
        assert!(err.contains("--tls-cert and --tls-key must be given together"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
