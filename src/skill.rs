//! Generated skill inventory. The stable page in `tools/skill/SKILL.md` is handwritten.
//! Everything between the `binaric:inventory` and `binaric:fixtures` markers is rebuilt
//! from the compiler enums and the fixture files. `binaric skill --write` refreshes the
//! file; `binaric skill --check` fails when the marked regions drift.
//!
//! Agent discovery outside this guide: `binaric canon` keeps a local cache of directory
//! cells, signed catalog and relay records, trust, and advisories, and `binaric canon submit`
//! posts a signed record, bundle or message to a relay; `binaric mcp` serves that cache
//! read-only over stdio JSON-RPC (`canon_search`, `canon_inspect`, `canon_advisories`,
//! `binaric_skill`, `binaric_check`). Sync and pin stay off unless the operator passes
//! `--allow-sync` or `--project`.

use crate::cloud::format_effect_names;
use crate::hash::{HASH_DOMAIN_TAG, HASH_FORMAT_VERSION};
use crate::ir::{
    chan_typed_arm_payload, chan_typed_cap_law, chan_typed_input_types, chan_typed_output_types,
    spawn_output_types, BedrockId, CapLaw, ChanTypedOp, EffectMask, PeriphOp, PrimOp, ResourceId,
    TotalClose, Type,
};
use crate::sexpr::format_type;
use std::fs;
use std::path::{Path, PathBuf};

pub const INV_BEGIN: &str = "<!-- binaric:inventory -->";
pub const INV_END: &str = "<!-- /binaric:inventory -->";
pub const FIX_BEGIN: &str = "<!-- binaric:fixtures -->";
pub const FIX_END: &str = "<!-- /binaric:fixtures -->";

/// Node heads the stable page must name. Parser atoms that are not heads stay off this list.
pub const FORM_HEADS: &[&str] = &[
    "const", "prim", "bedrock", "periph", "typed", "call", "gamma", "theta", "match", "inject",
    "par", "spawn", "seq", "if", "cond", "select",
];

const SKILL_TEMPLATE: &str = include_str!("../tools/skill/SKILL.md");
const COMPACT_TEMPLATE: &str = include_str!("../tools/skill/COMPACT.md");

/// Topics for `--topic`, in the order the error message lists them.
const TOPICS: &[&str] = &["project", "pkg", "session", "cloud", "key"];

const FIXTURES: &[(&str, &str)] = &[
    (
        "hello_loop.sexpr",
        include_str!("../tools/skill/fixtures/hello_loop.sexpr"),
    ),
    (
        "if_flag.sexpr",
        include_str!("../tools/skill/fixtures/if_flag.sexpr"),
    ),
    (
        "par_pure.sexpr",
        include_str!("../tools/skill/fixtures/par_pure.sexpr"),
    ),
    (
        "close_stdout.sexpr",
        include_str!("../tools/skill/fixtures/close_stdout.sexpr"),
    ),
    (
        "write_hi.sexpr",
        include_str!("../tools/skill/fixtures/write_hi.sexpr"),
    ),
    (
        "call_write_hi.sexpr",
        include_str!("../tools/skill/fixtures/call_write_hi.sexpr"),
    ),
    (
        "pipeline.sexpr",
        include_str!("../tools/skill/fixtures/pipeline.sexpr"),
    ),
    (
        "close_file_total.sexpr",
        include_str!("../tools/skill/fixtures/close_file_total.sexpr"),
    ),
    (
        "destroy_key_total.sexpr",
        include_str!("../tools/skill/fixtures/destroy_key_total.sexpr"),
    ),
];

/// Effect bits in canonical order. The OR of these masks is `EffectMask::ALL_KNOWN_BITS`.
const EFFECTS: &[(EffectMask, &str)] = &[
    (EffectMask::IO, "io"),
    (EffectMask::KV, "kv"),
    (EffectMask::SECRET, "secret"),
    (EffectMask::CLOCK, "clock"),
    (EffectMask::HTTP, "http"),
    (EffectMask::FS, "fs"),
    (EffectMask::NET, "net"),
    (EffectMask::CRYPTO, "crypto"),
    (EffectMask::HW, "hw"),
    (EffectMask::RAW, "raw"),
    (EffectMask::SCHED, "sched"),
    (EffectMask::PROC, "proc"),
    (EffectMask::ENV, "env"),
    (EffectMask::UI, "ui"),
    (EffectMask::CLIPBOARD, "clipboard"),
    (EffectMask::TRUST, "trust"),
];

pub fn usage() -> String {
    "usage: binaric skill [--guide] [--compact] [--op <name>] [--topic <name>] [--inventory] [--stamp] [--effects <names>] [--write] [--check] [--file <path>]\n\
            binaric skill install [--user | --project | --dir <skill_dir>]   (see `binaric skill install --help`)\n\
     \n\
     --guide       stable page, inventory, and fixtures (the default)\n\
     --compact     terse authoring card: syntax, laws, one-line op signatures, two fixtures\n\
                   (with --effects, only the ops, resources and fixtures those effects need)\n\
     --op          signature, cap law, effects and notes for one or more ops (repeatable/comma-separated),\n\
     --topic       full section for one or more topics (repeatable/comma-separated),\n\
                   peripheral or typed-channel op; a contract id works too\n\
     --topic       one full section: project, pkg, session, cloud, or key\n\
     --inventory   inventory only\n\
     --stamp       BLAKE3 of the unfiltered inventory body\n\
     --effects     comma-separated effect names, or `pure`. Filters bedrock and periph.\n\
                   Primops stay. The stamp is still the full inventory.\n\
     --write       refresh the marked regions of tools/skill/SKILL.md\n\
     --check       fail when those regions differ, or a node head is missing from the stable page\n\
     --file        skill path (default: tools/skill/SKILL.md walking up from the current directory)"
        .to_string()
}

pub fn install_usage() -> String {
    "usage: binaric skill install [--user | --project | --dir <skill_dir>] [--print-path]\n\
     \n\
     Write this compiler's skill (SKILL.md plus the COMPACT.md card) as an agent skill folder,\n\
     replacing an older copy. The guide matches this binary's op inventory.\n\
     \n\
     --user        ~/.claude/skills/binaric (the default; %USERPROFILE% on Windows)\n\
     --project     ./.claude/skills/binaric\n\
     --dir         any skill folder, e.g. for another agent\n\
     --print-path  print the target folder and write nothing"
        .to_string()
}

/// `binaric skill install`: render the guide and card into an agent skill folder.
pub fn install_cli(args: &[String]) -> Result<(), String> {
    let mut dir: Option<PathBuf> = None;
    let mut print_only = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--user" => dir = Some(user_skill_dir()?),
            "--project" => dir = Some(Path::new(".claude").join("skills").join("binaric")),
            "--dir" => {
                i += 1;
                let path = args.get(i).ok_or("--dir needs a path")?;
                dir = Some(PathBuf::from(path));
            }
            "--print-path" => print_only = true,
            "--help" | "-h" => {
                println!("{}", install_usage());
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown skill install argument '{other}'\n{}",
                    install_usage()
                ))
            }
        }
        i += 1;
    }
    let dir = match dir {
        Some(dir) => dir,
        None => user_skill_dir()?,
    };
    if print_only {
        println!("{}", dir.display());
        return Ok(());
    }
    let files = install_files()?;
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (name, body) in &files {
        let path = dir.join(name);
        fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    println!(
        "installed binaric skill ({} files, inventory {}) to {}",
        files.len(),
        &inventory_stamp()[..12],
        dir.display()
    );
    Ok(())
}

/// File name and contents of every file `skill install` writes.
pub fn install_files() -> Result<Vec<(&'static str, String)>, String> {
    Ok(vec![
        ("SKILL.md", guide_markdown(None)?),
        ("COMPACT.md", compact_markdown(None)),
    ])
}

fn user_skill_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()))
        .ok_or("cannot find the home directory (HOME/USERPROFILE unset); use --dir")?;
    Ok(PathBuf::from(home)
        .join(".claude")
        .join("skills")
        .join("binaric"))
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("install") {
        return install_cli(&args[1..]);
    }
    let mut effects: Option<String> = None;
    let mut file: Option<String> = None;
    let mut guide = false;
    let mut compact = false;
    let mut ops: Vec<String> = Vec::new();
    let mut topics: Vec<String> = Vec::new();
    let push_csv = |dst: &mut Vec<String>, raw: &str| {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                dst.push(trimmed.to_string());
            }
        }
    };
    let mut inventory = false;
    let mut stamp = false;
    let mut write = false;
    let mut check = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--guide" => guide = true,
            "--compact" => compact = true,
            "--op" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "usage: --op <name>".to_string())?;
                push_csv(&mut ops, raw);
            }
            "--topic" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "usage: --topic <name>".to_string())?;
                push_csv(&mut topics, raw);
            }
            "--inventory" => inventory = true,
            "--stamp" => stamp = true,
            "--write" => write = true,
            "--check" => check = true,
            "--help" | "-h" => {
                println!("{}", usage());
                return Ok(());
            }
            "--effects" => {
                i += 1;
                effects = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "usage: --effects <names>".to_string())?,
                );
            }
            "--file" => {
                i += 1;
                file = Some(
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "usage: --file <path>".to_string())?,
                );
            }
            other if other.starts_with("--effects=") => {
                effects = Some(other["--effects=".len()..].to_string());
            }
            other if other.starts_with("--op=") => {
                push_csv(&mut ops, &other["--op=".len()..]);
            }
            other if other.starts_with("--topic=") => {
                push_csv(&mut topics, &other["--topic=".len()..]);
            }
            other => return Err(format!("unknown argument {other}\n{}", usage())),
        }
        i += 1;
    }
    if !guide
        && !compact
        && ops.is_empty()
        && topics.is_empty()
        && !inventory
        && !stamp
        && !write
        && !check
    {
        guide = true;
    }
    let filter = match &effects {
        Some(spec) => Some(parse_effect_filter(spec)?),
        None => None,
    };
    if (write || check) && filter.is_some() {
        return Err(
            "--write and --check always use the full inventory; omit --effects".to_string(),
        );
    }
    if !ops.is_empty() {
        let mut chunks = Vec::with_capacity(ops.len());
        for name in &ops {
            chunks.push(op_markdown(name)?);
        }
        print_text(&chunks.join("\n"));
    }
    if !topics.is_empty() {
        let mut chunks = Vec::with_capacity(topics.len());
        for name in &topics {
            chunks.push(topic_markdown(name)?);
        }
        print_text(&chunks.join("\n"));
    }
    if compact {
        print_text(&compact_markdown(filter));
    }
    if stamp {
        println!("{}", inventory_stamp());
    }
    if inventory {
        print_text(&inventory_markdown(filter));
    }
    if guide {
        print_text(&guide_markdown(filter)?);
    }
    if write {
        let path = skill_path(file.as_deref())?;
        let disk = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let rendered = guide_from(&disk, None)?;
        fs::write(&path, &rendered).map_err(|e| format!("{}: {e}", path.display()))?;
        println!("wrote {}", path.display());
    }
    if check {
        let path = skill_path(file.as_deref())?;
        let disk = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        check_document(&disk)?;
        println!("ok {}", path.display());
    }
    Ok(())
}

fn print_text(text: &str) {
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
}

/// `None` is the full inventory. `Some` keeps primops and contracts whose effects are a subset.
pub fn parse_effect_filter(spec: &str) -> Result<EffectMask, String> {
    let spec = spec.trim();
    if spec.is_empty() || spec == "pure" || spec == "[]" {
        return Ok(EffectMask::PURE);
    }
    let mut mask = EffectMask::PURE;
    for name in spec.split([',', ' ']) {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let bit = EFFECTS
            .iter()
            .find(|(_, n)| *n == name)
            .map(|(bit, _)| *bit)
            .ok_or_else(|| {
                let known: Vec<&str> = EFFECTS.iter().map(|(_, n)| *n).collect();
                format!("unknown effect '{name}' (known: {})", known.join(", "))
            })?;
        mask = mask.union(bit);
    }
    Ok(mask)
}

pub fn inventory_stamp() -> String {
    blake3::hash(inventory_body(None).as_bytes())
        .to_hex()
        .to_string()
}

pub fn inventory_markdown(filter: Option<EffectMask>) -> String {
    let mut out = String::new();
    out.push_str(&format!("hash_version: {HASH_FORMAT_VERSION}\n"));
    let domain = String::from_utf8_lossy(HASH_DOMAIN_TAG);
    out.push_str(&format!("hash_domain: {domain}\n"));
    out.push_str(&format!("inventory_stamp: {}\n", inventory_stamp()));
    out.push_str(&format!("filter: {}\n\n", filter_label(filter)));
    out.push_str(
        "`hash_version` is the canonical-byte format. `inventory_stamp` is the BLAKE3 of the unfiltered inventory body, so a filtered guide cites the same stamp.\n\n",
    );
    out.push_str(&inventory_body(filter));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn guide_markdown(filter: Option<EffectMask>) -> Result<String, String> {
    guide_from(SKILL_TEMPLATE, filter)
}

pub fn guide_from(template: &str, filter: Option<EffectMask>) -> Result<String, String> {
    let mut doc = replace_region(template, INV_BEGIN, INV_END, &inventory_markdown(filter))?;
    doc = replace_region(&doc, FIX_BEGIN, FIX_END, &fixtures_markdown())?;
    Ok(doc)
}

pub fn check_document(doc: &str) -> Result<(), String> {
    let rendered = guide_from(doc, None)?;
    if doc != rendered {
        return Err(
            "skill inventory or fixtures differ from the generator; run `binaric skill --write`"
                .to_string(),
        );
    }
    check_keywords(&stable_region(doc)?)
}

pub fn check_keywords(stable: &str) -> Result<(), String> {
    let mut missing = Vec::new();
    for head in FORM_HEADS {
        if !contains_word(stable, head) {
            missing.push(*head);
        }
    }
    for token in ["@name", "@prev"] {
        if !stable.contains(token) {
            missing.push(token);
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "stable page is missing node heads: {}",
            missing.join(", ")
        ))
    }
}

pub fn stable_region(doc: &str) -> Result<String, String> {
    let (pre, rest) = split_around(doc, INV_BEGIN, INV_END)?;
    let (mid, post) = split_around(rest, FIX_BEGIN, FIX_END)?;
    Ok(format!("{pre}{mid}{post}"))
}

/// The worker shown under "Concurrent connections"; `tests/phase50_v026_net_connect_timeout_and_cidr.rs` runs it.
pub const NET_PROBE_WORKER: &str = r#"(program [net sched] ((%n (cap net_scoped)) (%tx (cap (tx_t i64))) (%host bytes) (%port i64) (%ms i64)) -> (bool)
  ((%n1 %sum) (bedrock net_scoped_connect_timeout %n %host %port %ms))
  (%res
    (match %sum
      (arm 0 (%c)
        ((%_ok %_err) (bedrock conn_close/2 %c))
        (results 0))
      (arm 1 (%e) (results %e))))
  ((%tx1 %sent %_serr) (typed chan_send_t i64 %tx %res))
  ((%_tok %_terr) (typed tx_close_t/2 i64 %tx1))
  ((%_nok %_nerr) (bedrock net_scoped_close/2 %n1))
  (results %sent))"#;

fn inventory_body(filter: Option<EffectMask>) -> String {
    cover_resources(ResourceId::Stdout);
    let mut out = String::new();
    let prims = PrimOp::ALL.len();
    let bedrock_n = BedrockId::ALL
        .iter()
        .filter(|id| allowed(id.effect(), filter))
        .count();
    let periph_n = if allowed(EffectMask::HW, filter) {
        PeriphOp::ALL.len()
    } else {
        0
    };
    let typed_n = ChanTypedOp::ALL_KINDS
        .iter()
        .filter(|op| allowed(op.effect(), filter))
        .count();
    out.push_str(&format!(
        "{prims} primops, {bedrock_n} bedrock contracts, {periph_n} peripheral ops, {typed_n} typed-channel ops.\n\n"
    ));

    out.push_str("## Types\n\n");
    out.push_str(&format!(
        "`{}` `{}` `{}` `{}` `{}`\n\n",
        format_type(&Type::I64),
        format_type(&Type::Bool),
        format_type(&Type::Str),
        format_type(&Type::Bytes),
        format_type(&Type::Buf),
    ));
    out.push_str("A capability is `(cap <resource>)`. A sum is `(sum <variant>...)`, and each variant is `(<field>...)`.\n\n");

    out.push_str("## Shapes\n\n");
    let close = BedrockId::StreamClose.output_types();
    out.push_str(&format!(
        "Legacy close of `(cap stdout)` (`stream_close`, `/1`): `{}`. Tag 0 is empty. Tag 1 is the cap and an errno.\n\n",
        format_type(&close[0])
    ));
    let total = BedrockId::Total(TotalClose::Stream).output_types();
    out.push_str(&format!(
        "Total close of `(cap stdout)` (`stream_close/2`): {}. `(bool ok, i64 err)` and no cap. The host releases the resource on every path, so the cap is gone whatever the result says.\n\n",
        tys(&total)
    ));
    let open = BedrockId::FsOpen.output_types();
    out.push_str(&format!(
        "Open of `(cap file)` (`fs_open` result 1): `{}`. Tag 0 is the new cap. Tag 1 is an errno.\n\n",
        format_type(&open[1])
    ));
    let spawn = spawn_output_types(&[Type::I64]);
    out.push_str(&format!("Spawn of one `i64` returns {}.\n\n", tys(&spawn)));

    out.push_str("## Effects\n\n");
    out.push_str("| bit | name |\n| --- | --- |\n");
    for (mask, name) in EFFECTS {
        if let Some(filter) = filter {
            if !filter.contains(*mask) && *mask != EffectMask::PURE {
                continue;
            }
        }
        let bit = mask.0.trailing_zeros();
        out.push_str(&format!("| {bit} | {name} |\n"));
    }
    out.push('\n');

    out.push_str("## Resources\n\n");
    out.push_str("| spelling |\n| --- |\n");
    for res in resource_rows(filter) {
        out.push_str(&format!("| `{res}` |\n"));
    }
    out.push('\n');

    out.push_str("## Primops\n\n");
    out.push_str("| name | in | out | notes |\n| --- | --- | --- | --- |\n");
    for op in PrimOp::ALL {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            op.name(),
            tys(op.input_types()),
            tys(op.output_types()),
            primop_note(*op),
        ));
    }
    out.push('\n');

    out.push_str("## Bedrock\n\n");
    out.push_str("| contract | name | in | out | effects | cap law |\n| --- | --- | --- | --- | --- | --- |\n");
    for id in BedrockId::ALL {
        if !allowed(id.effect(), filter) {
            continue;
        }
        out.push_str(&format!(
            "| `{}` | `{}` | {} | {} | {} | {} |\n",
            id.contract_id(),
            id.name(),
            tys(&id.input_types()),
            tys(&id.output_types()),
            effects_cell(id.effect()),
            format_cap_law(id.cap_law())
        ));
    }
    out.push('\n');

    if allowed(EffectMask::IO, filter) {
        out.push_str(
            "Program arguments (`args_count`, `args_get` on `(cap args)`): read-only access to the invocation's 0-indexed program arguments (excluding `argv[0]`). `args_get` returns `(cap args, false, empty bytes)` when the index is negative or `>= count`. Default-granted on `binaric run` (pass `--` before program flags so the runner stops consuming options); `DevicePolicy` requires `\"args\"` in `caps`.\n\nNative compiled ELFs accept host runtime flags before positional arguments (overriding `BINARIC_*` env vars): `--fs-root <dir>`, `--tls-cert <pem>`, `--tls-key <pem>`, `--tls-ca <pem>` (repeatable), `--max-tasks <n>`, `--chan-max-msgs <n>`, `--chan-max-bytes <n>`, `--clock-ms <ms>`, `--mono-ns <ns>`, `--secret <K=V>` (repeatable), `--trace-out <path>`, `--binaric-end` (stop host option parsing without forwarding), `--` (stop host option parsing; on `(cap args)` roots `--` itself is forwarded verbatim to `args_get`), and `--binaric-help`. Roots without `(cap args)` also treat `-h`/`--help` as help and reject unknown `--flags` or excess positionals; roots with `(cap args)` forward `-h`, `--help`, unknown `--flags`, `--`, and trailing arguments to `args_get`. Negative `i64` positionals (e.g. `-42`) work without `--`. Native binaries parse host options only as a leading prefix: parsing stops at the first non-host argument; pass `--binaric-end` before untrusted leading arguments.\n\n",
        );
        out.push_str(
            "Process exit status (`exit_set` on `(cap exit)`): `(cap exit, code i64) -> (cap exit, ok bool, err i64)`. Sets the status the process ends with once the program has returned normally; it does not stop anything, so results still print and every cap must still be closed. `code` is `0..=125`, else `(cap exit, false, 22)` and the status stays as it was. The last valid call wins; without one the status is `0`. A runtime error still exits `1` and a native trap `2`, whatever was set. `(cap exit)` is granted without a flag by `binaric run`, `store run`, native ELFs and `binaric-ui`. Return it from the entry; nothing closes it.\n\n",
        );
    }

    if allowed(EffectMask::FS, filter) {
        out.push_str(
            "Filesystem (`fs_*`): `fs_open` takes an `i64` bitmask (`1`=read, `2`=write, `4`=create mode `0644`, `8`=trunc, `16`=append, `32`=exclusive create: errno `17` if the path exists, needs `4` and `2`; requires read or write bit and no bits above `63`, else errno `22`). Paths must be relative and symlink-free (absolute or escaping paths return errno `18`; missing paths return errno `2`). `fs_read` at EOF returns `(true, empty bytes, 0)`. `fs_write` returns `(cap file, true, bytes_written)` on success or `(cap file, false, errno)` on error. `fs_list` returns one `bytes` value holding every entry of the directory, back to back: each entry is a 4-byte little-endian `u32` length followed by that many bytes of the entry's bare name (no path, no terminator; raw OS bytes, UTF-8 in practice). Entries are sorted by plain byte comparison of their names; an empty directory gives empty `bytes`. Files, subdirectories and symlinks are all listed, unmarked (no trailing `/`, no type flag) and without `.`/`..`; probe a name with `fs_open` or `fs_list` to tell them apart. The empty path `\"\"` lists the root itself. Listing a file returns errno `20`, a missing directory errno `2`. There is no entry-count limit; the whole listing comes back in one call. Decode by reading the 4-byte length at offset `o`, taking the next `len` bytes as a name, then continuing at `o + 4 + len` until the end.\n\n",
        );
        out.push_str(
            "Locks and durability: `fs_lock(cap file, mode i64) -> (cap file, ok bool, err i64)` locks the whole file for this open file: `0` unlock, `1` shared, `2` exclusive, `5` / `6` the same without waiting (errno `11` if held elsewhere), any other mode `22`. Closing the file unlocks it. Changing mode drops the old lock first. It is advisory (only other `fs_lock` users notice), except on Windows, so lock a separate `.lock` file. Waiting has no timeout; prefer `5` / `6` with `sleep_ms` between tries. `fs_sync_dir(cap fs_root, path bytes) -> (cap fs_root, ok bool, err i64)` flushes a directory's entries; an empty path or `.` is the root (`20` a file, `2` missing, `40` symlink, `18` outside the root). To replace a file so that it survives a crash: write a temporary file, `fs_sync`, `fs_close/2`, `fs_rename`, then `fs_sync_dir` on its directory.\n\n",
        );
    }

    if allowed(EffectMask::CLOCK, filter) {
        out.push_str(
            "Clock (`clock_now_ms`): returns Unix epoch milliseconds (time since `UNIX_EPOCH`), or the pinned value when the run was given `--clock-ms <ms>`. It is the same scale as the `mtime_ms` that `fs_stat/2` returns, so the two can be compared directly.\n\n",
        );
    }

    if allowed(EffectMask::FS, filter) {
        out.push_str(
            "`fs_stat/2` (surface spelling `fs_stat/2`; bare `fs_stat` stays the `/1` contract): `(cap fs_root, path bytes) -> (cap fs_root, ok bool, size i64, kind i64, mtime_ms i64, err i64)`. `kind` is `1` file, `2` directory, `3` other. `mtime_ms` is the modification time in Unix epoch milliseconds (signed, `0` on error). Same containment rules as `fs_stat` (relative, symlink-free; errno `18` for absolute or escaping paths, `2` for a missing path).\n\n",
        );
    }

    if allowed(EffectMask::NET, filter) {
        out.push_str(
            "`conn_peer_addr`: `(cap conn) -> (cap conn, ok bool, ip bytes, port i64, err i64)`. `ip` is the remote IP as text (`127.0.0.1`, `::1`) and `port` the remote port; it works on accepted and outbound connections. An invalid or closed connection gives `(conn, false, empty bytes, 0, 9)`.\n\n",
        );
        out.push_str(
            "`conn_set_timeouts`: `(cap conn, read_ms i64, write_ms i64) -> (cap conn, ok bool, err i64)`. Sets per-socket receive and send timeouts (`SO_RCVTIMEO` / `SO_SNDTIMEO`). Both values must be in `0..=86400000` (24 h, else errno `22` without modifying either timeout); `0` clears the timeout (restores blocking mode). Allowed while a TLS session is live on that `conn` (no `EBUSY`). Timeouts return errno `110` (`ETIMEDOUT`) on `conn_read`, `conn_write`, `tls_accept`, `tls_connect`, `tls_read`, and `tls_write`.\n\n",
        );
        out.push_str(
            "`conn_set_deadline`: `(cap conn, ms i64) -> (cap conn, ok bool, err i64)`. One time limit over everything done on the connection from now on: once `ms` milliseconds have passed, `conn_read`, `conn_write`, `tls_accept`, `tls_accept_with_key`, `tls_connect`, `tls_read` and `tls_write` fail with errno `110`, including a call already waiting. Servers should set it: `conn_set_timeouts` restarts on every socket call, so a client that trickles bytes can hold a connection for ever. `0` clears it, calling again replaces it (e.g. 10000 for the handshake and request, then more per response chunk); outside `0..=86400000` is errno `22` and changes nothing. Allowed while a TLS session is live. A write cut off by it may have sent part of its data, so close the connection.\n\n",
        );
        out.push_str(
            "`conn_shutdown`: `(cap conn, how i64) -> (cap conn, ok bool, err i64)`. `how` is `0` stop reading, `1` stop writing, `2` both, else errno `22`; `16` while a TLS session is live on the connection. The connection still has to be closed. Closing with unread request bytes resets the connection and the peer can lose the end of the response, so a server that answers early should write, `conn_shutdown` with `1`, `conn_read` until it returns empty bytes (under `conn_set_deadline`), then `conn_close/2`. Writing after `1` or `2` is errno `32`.\n\n",
        );
        out.push_str(
            "`net_connect_timeout(cap net, host bytes, port i64, timeout_ms i64)` and `net_scoped_connect_timeout(cap net_scoped, ...)` connect like `net_connect` / `net_scoped_connect` but give up after `timeout_ms` (`1..=60000`, over all of the host's addresses). Errors: `110` no answer, `111` refused (the host is up), `113` / `101` unreachable, `13` outside the policy, `22` bad argument. A name lookup counts toward the time but is not cut short, so pass an IP when the limit matters. `conn_set_deadline` limits what follows.\n\n",
        );
        out.push_str(
            "Ping (`net_ping`, `net_scoped_ping`) is `(cap, host bytes, timeout_ms i64) -> (cap, ok bool, rtt_us i64, err i64)`. It is an unprivileged echo only: no raw sockets. `timeout_ms` is `1..=60000`. An empty host, a NUL, or bad UTF-8 is errno `22`. `net_scoped_ping` and `--allow-net` use the same host rules as connect: `cidr:` and `lan` accept only IP literals. A refused socket is errno `13`, so a program can fall back to a TCP connect. The embedded VM checks the arguments and answers `ENOSYS` (`38`).\n\n",
        );
        out.push_str(
            "Network policies (`net_restrict`, `--allow-net`) are one target, then optionally `;port:<n>` or `;ports:<lo>-<hi>`. Targets: `host:<name_or_ip>` (that exact text), `cidr:<ip>/<prefix>` (IPv4 or IPv6), `lan` (loopback, private and link-local addresses, never public ones). `cidr:` and `lan` accept only IP literals, so a host name is errno `13`. `net_restrict` can only narrow what the host granted. Policies limit connecting and `udp_send`, not `net_listen` or `udp_recv`.\n\n",
        );
        out.push_str(
            "Concurrent connections: `(cap net)` is linear, so workers cannot share it. Mint one `(cap net_scoped)` per worker with `net_restrict` and hand it over with `spawn`, plus a `tx_dup_t` of a typed channel for the result. This worker reports `0` for open or the errno:\n\n```sexpr\n",
        );
        out.push_str(NET_PROBE_WORKER);
        out.push_str(
            "\n```\n\nEffects on different caps have no order of their own, so before a blocking `chan_recv_t` tie the receiver to the last `spawn`: `((%s2 %rx2) (seq %s1 %rx1))`. Otherwise the receive may run first and fail with `35` (deadlock). In a window, drain results with `chan_try_recv_t` between `ui_poll_event` calls that have a short timeout.\n\n",
        );
    }

    if allowed(EffectMask::SCHED, filter) {
        out.push_str(
            "Receiving without waiting (`chan_try_recv`, `chan_try_recv_t`): the same results as `chan_recv` / `chan_recv_t`, but an empty channel answers at once. Errors: `11` empty while a sender (or a pending timer or watcher) is still open, so try again later; `32` empty and every sender closed, so no message will ever come; `9` bad handle. They never fail with `35`. Do not spin on `11`: do other work or wait (`ui_poll_event` with a timeout, `sleep_ms`) between tries. On the `no_std` device VM tasks switch only when one waits in `chan_recv`, so a loop that only tries never lets a sender task run there.\n\n",
        );
        out.push_str(
            "Sending never waits: `chan_send` and `chan_send_t` do NOT block when the queue is full. With 4096 messages or 64 MiB queued they fail with `105` (`ENOBUFS`) and the message is not queued. Raise the limits with `--chan-max-msgs` / `--chan-max-bytes` or `BINARIC_CHAN_MAX_MSGS` / `BINARIC_CHAN_MAX_BYTES`. A worker pool must check `ok` on every send or, better, bound the jobs in flight: send the first `K` jobs (`K` is a small multiple of the worker count), then send one more job only after receiving one result. Neither queue can then hold more than `K` messages.\n\n",
        );
        out.push_str(
            "Waiting to send (`chan_send_wait`, `chan_send_wait_t`) parks while the queue is full and sends when a receive frees room. `EPIPE` (`32`) if every receiver is already closed, `ENOBUFS` (`105`) if the message can never fit, `EDEADLK` (`35`) if nothing runnable remains. A linear `chan_send_wait_t` that fails returns the original message with its caps still live.\n\n",
        );
        out.push_str(
            "Native channels: typed channels (`chan_new_t`, `chan_send_t`, `chan_send_wait_t`, `chan_recv_t`, `chan_try_recv_t` and the typed dup and close ops) compile when the message type itself can. Channels that carry caps (`chan_send_conn` and the like), `chan_send_after` timers and the `*_watch_t` event sources run on the interpreter and BIRC only. `binaric check --native <file.sexpr>` tells you early: it fails and names the first op, and the subgraph it is in, that cannot be compiled.\n\n",
        );
    }

    out.push_str(
        "Gzip (pure, no capability): `gzip_compress` is `(data bytes, level i64) -> (ok bool, gz bytes, err i64)`; `level` must be `0..=9` (else errno `22`) and the output is deterministic (header mtime 0, fixed OS byte), so equal inputs give equal bytes on every engine. `gzip_decompress` is `(gz bytes, max_out i64) -> (ok bool, data bytes, err i64)`; `max_out` is mandatory and must be `0..=67108864` (64 MiB), else errno `22`. Output larger than `max_out` returns `(false, empty bytes, 27)` (`EFBIG`), so a zip bomb is cut off at the cap. Corrupt, truncated or CRC-bad input, or any bytes after the first gzip member, return `(false, empty bytes, 22)` (`EINVAL`): only a single member is accepted. `inflate_raw` is `(data bytes, max_out i64) -> (ok bool, out bytes, err i64)` with the same `max_out` rule and errnos, for one raw DEFLATE stream with no header, as a ZIP method-8 member holds it; it has no checksum, so check the ZIP's size and CRC-32 yourself.\n\n",
    );
    out.push_str(
        "BLAKE3 (pure, no capability): `blake3` is `(data bytes) -> (digest bytes)`, the unkeyed 32-byte digest. It is fast and links no crypto library, so use it for content addresses and checksums; under cnsa-2.0 rules use `sha384` or `sha512`.\n\n",
    );

    if allowed(EffectMask::NET.union(EffectMask::CRYPTO), filter) {
        out.push_str(
            "TLS (`tls_*`): `tls_accept` and `tls_connect` return both `(cap conn)` and `(cap tls)` as independent capability chains; closing `(cap conn)` while `(cap tls)` is live tears down the session (`EBUSY`), so use `seq` to order `conn_close/2` after `tls_close/2` (`((%ok1 %conn2) (seq %tls_ok %conn))`). For Binaric's own TLS client (`webpki`), `--tls-ca` must be a CA cert (`CA:TRUE`) that signed a separate leaf cert with matching SAN — a raw self-signed leaf passed as `--tls-ca` fails with `EPROTO`. `tls_accept_with_key(cap conn, cap key:ecdsa_p384, chain_pem bytes)` is a TLS 1.3 server whose P-384 private key never leaves the vault or TPM: it returns `(cap conn) (cap key) (sum ((cap tls)) (i64))`; `22` if the PEM is empty/invalid or the leaf public key is not the key's. The key is only used during the handshake. WebPKI interop only: cnsa-2.0 rejects it.\n\n",
        );
    }

    if allowed(EffectMask::CRYPTO, filter) {
        out.push_str(
            "ECDSA P-384 (`keygen_ecdsa_p384`, `sign_ecdsa_p384`, `verify_ecdsa_p384`, `key_destroy_ecdsa_p384/2`; WebPKI interop only, rejected under cnsa-2.0): pubkey is 97 B uncompressed SEC1, signature is 96 B raw `r||s` over SHA-384 of the message (RFC 6979 deterministic, no low-S normalization), `file://` slot is a 48 B scalar in 1..n-1; `verify` returns false on any malformed input. A `tpm2://` ecdsa_p384 key is hw-native if the TPM has P-384 and SHA-384, else hw-sealed.\n\nCNSA 2.0 (`sha384`, `sha512`, `keygen_hmac_sha384/512`, `hmac_sha384/512_sign|verify`, `keygen_ml_kem_1024`, `ml_kem_1024_encap|decap`, `hkdf_*`): keys never leave the vault as `Bytes`. `keygen_ml_kem_1024` returns the public encapsulation key (1568 B); `ml_kem_1024_encap(cap key_rng, ek)` returns `(ct, cap key:kdf_secret)` (ct 1568 B) and a malformed `ek` gives errno `22`; `ml_kem_1024_decap` with a wrong-length `ct` gives `22`, while a forged right-length `ct` succeeds with a different secret (FIPS 203 implicit rejection), so the mismatch only shows up when a derived key fails to open. Shared secrets are `(cap key:kdf_secret)`; the only way to use one is `hkdf_sha384_derive_aes256gcm`, `hkdf_sha384_derive_hmac_sha384`, `hkdf_sha512_derive_hmac_sha512` or `hkdf_sha384_derive_kdf_secret` with `(salt bytes, info bytes)`, each returning a new key cap. Release every key with its `key_destroy_<alg>/2` (`ml_kem_1024`, `kdf_secret`, `hmac_sha384`, `hmac_sha512`). The `no_std` VM answers `ENOSYS` for the keyed ops.\n\n",
        );
    }

    if allowed(EffectMask::CRYPTO, filter) {
        out.push_str(
            "ML-DSA-87 contexts: `sign_mldsa87_ctx(cap key:ml_dsa_87, msg bytes, ctx bytes) -> (cap key:ml_dsa_87, ok bool, sig bytes, err i64)` signs under the FIPS 204 context `ctx`, for `verify_mldsa87_ctx(pk, msg, ctx, sig)`. Use a distinct context per kind of message (e.g. `binaric-msg-v1`) so a signature for one is never valid for another. A `ctx` over 255 bytes is errno `22`. `sign_mldsa87` / `verify_mldsa87` always use `binaric-crypto-v1`.\n\n",
        );
        out.push_str(
            "Key store (`(cap keystore)`, `key_open_<alg>`, `key_release_<alg>/2`; `<alg>` is `ml_dsa_87`, `ecdsa_p384`, `ed25519`, `aes_256_gcm`, `hmac_sha256`, `hmac_sha384`, `hmac_sha512`, `ml_kem_1024`, `kdf_secret`): `key_open_<alg>(cap keystore, slot str)` opens a host-configured named slot and returns `(cap keystore) (sum ((cap key:<alg>)) (i64))`; the asymmetric algs (`ml_dsa_87`, `ecdsa_p384`, `ed25519`, `ml_kem_1024`) also return the public key, `(sum ((cap key:<alg>) bytes) (i64))`. The slot name is `[A-Za-z0-9._-]{1,64}`. Errors in the `i64` arm: `2` slot not configured, `5` I/O failure reading the key file, `13` algorithm mismatch or tier below `--min-key-tier`, `22` bad slot name or malformed key material, `38` backend unavailable (`pkcs11://`, `enclave://`, `kms://` are reserved; `tpm2://` is real since v0.19c). The opened `(cap key:<alg>)` is the same linear key cap as a `keygen_*` result: sign, verify, derive and seal with it as usual. `(cap keystore)` has no destroy, so return it from the entry, or hand it to exactly one owner; give workers an opened key, never the store. Two ways to let go of a key: `key_release_<alg>/2` `(bool ok, i64 errno)` flushes the session handle and zeroizes the RAM copy and always returns `(true, 0)`; a persistent slot stays intact and can be opened again, an ephemeral key is simply freed. `key_destroy_<alg>/2` on an opened (persistent) key still flushes and zeroizes but refuses to erase the slot and returns `(false, 1)` (`EPERM`); on a `keygen_*` key it destroys as before. Prefer `key_release_*` for anything opened from a slot. Slots come from the host, default-deny: `--key-slot <name>=<uri>` (repeatable; `software://ephemeral/<label>` generates a key on first open and keeps it for the process, `file://<path>` reads raw or hex key bytes of the exact length: 32 B `ml_dsa_87` seed / `ed25519` / `aes_256_gcm` / `hmac_sha256`, 48 B `hmac_sha384`, 64 B `hmac_sha512` and `ml_kem_1024` `d||z` seed, 32..=64 B `kdf_secret`), `--key-policy <path.json>` (slots with expected `alg` and optional per-slot `tier`, plus optional `min_key_tier`), `--allow-keystore` (a store with no slots), and `--min-key-tier software|hw-sealed|hw-native` (default `software`; `file://` and `software://` are `software`). TPM 2.0 slots (v0.19c, pure-Rust client, no libtss2): `--key-slot <name>=tpm2:///dev/tpmrm0?blob=<slot.btpm>` or `tpm2+swtpm://<host>:<port>?blob=<slot.btpm>` (also `tpm2+swtpm:///<unix-socket>`; an emulator, `emulated: true`). A `.btpm` blob (JSON, no plaintext key bytes; its `slot` must equal the `--key-slot` name, else `13`) is made with `binaric key create --slot <name> --alg <alg> --backend <uri> --out <blob.btpm> [--pcr 0,7] [--import file://<path>] [--auth <src>]`, inspected with `binaric key info <blob.btpm>` (no TPM needed) and checked with `binaric key attest <blob.btpm> [--backend <uri>] [--auth <src>]` (JSON report, never prints secrets; `status` is `ok`, `fail`, `pcr-mismatch`, `srk-mismatch`, `auth-required`, `auth-fail` or `da-lockout`). `--auth <src>` (`env:VAR`, `file:PATH` or `-` for stdin; never a literal) protects the object with a passphrase: the TPM's dictionary-attack protection throttles guessing, the passphrase is never stored or sent in clear (blob `schema_version` 3, `auth_required`), and the slot then needs `--key-slot <name>=tpm2:///dev/tpmrm0?blob=<slot.btpm>&auth=env:VAR` (or `&auth=file:PATH`); without it, or with a wrong or locked-out TPM, `key_open_*` answers `13` (a missing passphrase never reaches the TPM). A `--key-policy` slot entry may set `\"require_auth\": true` to refuse any blob without an authValue (`13`). `hmac_sha256/384/512` keys are generated inside the TPM (`hw-native`: the key never enters RAM; sign and verify run in the TPM) when it implements the hash, else sealed (`hw-sealed`, e.g. a chip with no SHA-384 gives a sealed `hmac_sha384`, which `--min-key-tier hw-native` refuses with `13`); `ml_dsa_87`, `ml_kem_1024`, `aes_256_gcm` and `kdf_secret` seeds are always sealed (`hw-sealed`) and expanded in zeroized RAM at open, with the TPM handle already flushed. `--pcr` binds the object to the live PCRs (sha384 bank when allocated, else sha256): after a PCR changes the open fails with `13` without any authorization attempt. A native key holds one TPM object slot from open to `key_release`; a TPM without a resource manager (swtpm) has 3 slots, so keep at most 2 native keys open there. Sealed seeds cross the TPM interface only inside a salted AES-CFB parameter-encryption session (response HMACs verified, `EIO` on mismatch); `.btpm` schema 2 pins the SRK Name (`srk_name_hex`; a different SRK is `13`), `key info` and `key attest` report `srk_pinned` (schema 1 blobs open unpinned) and `attest` reports `param_encryption.cipher`. Any of the first three grants `(cap keystore)`; a program whose entry takes `(cap keystore)` is refused without one. `binaric run`, `cloud audit`, `bundle verify` and `project check` accept `--profile cnsa-2.0` (default `default`): it admits only CNSA 2.0 crypto contracts (SHA-384/512, HMAC-SHA-384/512, ML-DSA-87, ML-KEM-1024, `kdf_secret`/HKDF, AES-256-GCM, `random_bytes`) and rejects every other crypto contract, notably anything touching `sha256`, `hmac_sha256` or `ed25519` (including their `key_open_*`, `key_release_*` and `key_destroy_*`), through the whole call closure, and names the contract and the calling subgraph.\n\n",
        );
    }

    if allowed(EffectMask::UI, filter) {
        out.push_str(
            "Window UI (`(cap window)`, effect `ui`, UI_BEDROCK_v0.21.md): the host shell opens one window and passes the cap to the entry; every op hands it back and nothing destroys it. `ui_size` gives logical `(w, h, scale_x1000)`. `ui_measure_text(cap window, font, size_px, max_w_px, text str)` gives `(w, h)`; `font` is `0` sans, `1` mono, `2` bold or a loaded font id, `size_px` `1..=512`, `max_w_px <= 0` does not wrap, a bad font or size gives `(0, 0)`. `ui_present(cap window, frame bytes)` draws one BUI1 display list or nothing: magic `BUI1`, then little-endian commands, at most 4096 commands and 256 KiB (errno `22` malformed, `27` oversize). Commands (`i32` coordinates, `u32` colors `0xRRGGBBAA`): `01` clear rgba; `02` fill x y w h, radius u16, rgba; `03` stroke x y w h, radius u16, width u16, rgba; `04` line x0 y0 x1 y1, width u16, rgba; `05` text x y max_w, font u16, size u16, rgba, len u16, utf8; `06` clip push x y w h; `07` clip pop; `08` blit x y, w u16, h u16, len u32 (`w*h*4`), rgba pixels; `09` draw image x y w h, image_id u32 (21 bytes; `w`/`h` >= 0, id != 0); `0A` fractional text x_64 y_64 max_w_64, font u16, size_64 u16 (`1..=32768`, 1/64 px), rgba, len u16, utf8. Retained images live on the window: `ui_image_stat` probes a PNG/JPEG/WebP header, `ui_image_load` decodes and may downscale, `ui_image_create` fills an RGBA8 image, `ui_image_render` draws a BUI1 list onto an image, `ui_image_encode_png` reads it back, `ui_image_free` releases it. At most 128 images and 64 MiB. `ui_font_load(cap window, font bytes, face_index)` gives `(id, err)`: ids from `3`, never reused, at most 8 MiB per file (`27`), 64 fonts (`12`) and 32 MiB (`105`), `22` for a bad file or face; load one static face per style (italic, bold italic, mono bold). `ui_font_free` releases it. A frame naming a font or image that is not live is `2` and draws nothing. `ui_font_metrics(cap window, font, size_px)` gives `(ok, ascent, descent, line_height, underline_y, underline_px, err)`, all times 1000 and measured down from the text `y`: draw each run at `y = baseline - ascent / 1000` to align mixed sizes and fonts. `ui_measure_text_fx(cap window, font, size_64, max_w_64, text)` gives unrounded `(w_x1000, h_x1000)`, `ui_text_advances(cap window, font, size_64, text)` gives packed LE `i32` per-scalar advances in thousandths of a px, and `ui_font_line_metrics(cap window, font, size_64)` gives the face's OpenType `(ok, ascent, descent, line_gap, upem, err)` (all x1000 except `upem`). `ui_set_fullscreen(cap window, bool)` gives `(ok, err)`; entering is `13` unless `binaric-ui` was started with `--fullscreen` or `--allow-fullscreen`; every change, including the user's exit chord (Alt+F11 or Super+Escape), arrives as event `11`. `ui_poll_event(cap window, timeout_ms)` (`<0` block, `0` poll, capped at 60000) gives `(kind, a, b, c, text)`: `0` none, `1` close requested, `2` resized (w, h, scale), `3` pointer move (x, y, button mask), `4`/`5` pointer down/up (x, y, button `1` left `2` right `3` middle), `6` scroll (dx_x10, dy_x10, mods), `7` key down (code, mods, repeat), `8` key up (code, mods), `9` text input (0, mods, 0, text), `10` redraw (w, h), `11` fullscreen changed (`1` fullscreen, `0` windowed). Mods: `1` shift, `2` ctrl, `4` alt, `8` super. Key `code` is the Unicode scalar of the character (`text` is the character) or `8` `Backspace`, `9` `Tab`, `13` `Enter`, `27` `Escape`, `1114112..=1114115` `ArrowUp`/`Down`/`Left`/`Right` (`text` is that name), `1114116..=1114121` `PageUp`/`PageDown`/`Home`/`End`/`Insert`/`Delete`, `1114122..=1114133` `F1` to `F12`; ignore codes you do not know. Always exit the loop on kind `1`. `binaric-ui` also grants `(cap mono)` with `--allow-mono` and `(cap args)` with `--allow-args` (the arguments after `--`; `pack` takes the same flags), and `(cap exit)` with no flag (`exit_set` gives the process status, with `--screenshot` too). For a networked window app, `--allow-net <policy|any>` grants `(cap net)` limited to a network policy (`lan`, `cidr:10.0.0.0/8;port:443`, `host:example.com`; quote the `;` in a shell), `--allow-dns` grants `(cap dns)`, and `--allow-sched` grants `(cap sched)` for `spawn`; all are refused by default, and the window title names them, for example `net(lan)`. Test headless with `binaric-ui run app --screenshot out.png --events events.json` (a JSON array of `{\"kind\": ...}` events, each with an optional `delay_ms` that advances the scripted `(cap mono)` clock), plus `--trace trace.json` (ordered polls, events, frames with BLAKE3 hashes, titles, fullscreen, image and font loads; identical between runs) and `--frames dir`. UI programs do not compile natively.\n\n",
        );
    }

    if allowed(EffectMask::CLIPBOARD, filter) {
        out.push_str(
            "Clipboard (`(cap clipboard)`, effect `clipboard`, UI_BEDROCK_v0.21.md section 10): a linear capability separate from `(cap window)`, because reading the clipboard can expose secrets. `clipboard_get` returns `(cap clipboard) (bool ok) (str text) (i64 err)`; `clipboard_set` takes the cap and a `str` and returns the cap, `ok` and `err`. Text is UTF-8 plain text of at most 1048576 bytes: a longer `clipboard_set` is `27` before the host is called, and a host that returns more than that fails closed with `27`. An empty or non-text clipboard is `2`. A host with no clipboard answers `38`. `binaric-ui` grants the cap only with `--allow-clipboard`.\n\n",
        );
    }

    if allowed(EffectMask::TRUST, filter) {
        out.push_str(
            "Trust (`(cap trust)`, effect `trust`): a read-only linear capability over the user's trusted public keys. `trust_count` returns the cap and an `i64` count (`0` when the ring is empty or the host has none). `trust_lookup(cap trust, pubkey_sha256 bytes)` returns `(cap trust) (bool found) (i64 alg) (bytes pubkey) (str label) (str roles) (i64 err)`; the digest must be 32 bytes (`22` otherwise), a missing key is `2`, and a host with no ring is `38`. `trust_at(cap trust, index)` walks entries sorted by `pubkey_sha256` and also returns the 32-byte digest; a bad index is `2`. `alg` is `1` (Ed25519) or `2` (ML-DSA-87). `roles` is a comma-separated sorted list. Nothing in the language adds or removes a key. `verify_mldsa87_ctx(pk, msg, ctx, sig)` verifies ML-DSA-87 under a caller context and returns `false` when `ctx` is longer than 255 bytes; `sign_mldsa87_ctx` makes such signatures.\n\n",
        );
    }

    if allowed(EffectMask::HW, filter) {
        out.push_str("## Peripheral\n\n");
        out.push_str("| contract | name | cap | in | out | effects | cap law |\n| --- | --- | --- | --- | --- | --- | --- |\n");
        for op in PeriphOp::ALL {
            let cap = pattern_cap(op.cap(0));
            let inputs = pattern_types(&op.input_types(0));
            let outputs = pattern_types(&op.output_types(0));
            out.push_str(&format!(
                "| `{}` | `{}` | `{cap}` | {inputs} | {outputs} | {} | {} |\n",
                op.contract_id(),
                op.name(),
                effects_cell(op.effect()),
                format_cap_law(op.cap_law())
            ));
        }
        out.push('\n');
    }

    if ChanTypedOp::ALL_KINDS
        .iter()
        .any(|op| allowed(op.effect(), filter))
    {
        out.push_str("## Typed Channels\n\n");
        out.push_str("Invoked with `(typed <op> <T> <args...>)`. Each contract ID is `<base>#<blake3(T)>`. The event sources (`chan_send_after_t`, `gpio_watch_t`, `touch_watch_t`, `stdin_watch_t`) take static data after `T`: `(typed <op> <T> <k> <args...>)`, or `(typed <op> <T> <k> <n> <args...>)` for the pin or panel watchers. `T` must be a sum whose variant `k` is exactly the source's payload, and the static data is part of the contract ID.\n\n");
        out.push_str("| contract | name | T | in | out | effects | cap law |\n| --- | --- | --- | --- | --- | --- | --- |\n");
        let copy_ph = Type::Bytes;
        let lin_ph = Type::Cap(ResourceId::Ota);
        let sum_ph = Type::Sum(vec![vec![Type::Cap(ResourceId::Ota), Type::Bytes]]);
        let subst_ph = |s: String| s.replace("(cap ota)", "<T>").replace("bytes", "<T>");
        let subst_sum = |s: String| {
            s.replace(&format_type(&sum_ph), "<T>")
                .replace("pin:0", "pin:<n>")
                .replace("touch:0", "touch:<n>")
        };
        for &op in &ChanTypedOp::ALL_KINDS {
            if !allowed(op.effect(), filter) {
                continue;
            }
            if let Some(payload) = chan_typed_arm_payload(op) {
                let kind_label = format!("sum, arm k = {}", tys(&payload));
                let ins = subst_sum(tys(&chan_typed_input_types(op, &sum_ph)));
                let outs = subst_sum(tys(&chan_typed_output_types(op, &sum_ph)));
                let law = subst_sum(format_cap_law(chan_typed_cap_law(op, &sum_ph)));
                let ident = if op.instance().is_some() {
                    "<T,k,n>"
                } else {
                    "<T,k>"
                };
                out.push_str(&format!(
                    "| `{}#{ident}` | `{}` | {kind_label} | {ins} | {outs} | {} | {law} |\n",
                    op.base_contract_id(),
                    op.name(),
                    effects_cell(op.effect()),
                ));
                continue;
            }
            let variants: &[(&str, &Type)] = match op {
                ChanTypedOp::ChanSendT
                | ChanTypedOp::ChanSendWaitT
                | ChanTypedOp::ChanRecvT
                | ChanTypedOp::ChanTryRecvT => &[("copy", &copy_ph), ("linear", &lin_ph)],
                _ => &[("any", &copy_ph)],
            };
            for &(kind_label, ph) in variants {
                let ins = subst_ph(tys(&chan_typed_input_types(op, ph)));
                let outs = subst_ph(tys(&chan_typed_output_types(op, ph)));
                let law = subst_ph(format_cap_law(chan_typed_cap_law(op, ph)));
                out.push_str(&format!(
                    "| `{}#<T>` | `{}` | {kind_label} | {ins} | {outs} | {} | {law} |\n",
                    op.base_contract_id(),
                    op.name(),
                    effects_cell(op.effect()),
                ));
            }
        }
        out.push('\n');
    }
    out
}

fn fixtures_markdown() -> String {
    let mut out = String::from(
        "These programs are the source the checker runs. A line `; teaches:` is the caption.\n\n",
    );
    for (name, src) in FIXTURES {
        out.push_str(&format!("### {name}\n\n```sexpr\n"));
        out.push_str(src);
        if !src.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```\n\n");
    }
    out
}

fn allowed(effect: EffectMask, filter: Option<EffectMask>) -> bool {
    match filter {
        None => true,
        Some(filter) => filter.contains(effect),
    }
}

fn filter_label(filter: Option<EffectMask>) -> String {
    match filter {
        None => "all".to_string(),
        Some(mask) if mask == EffectMask::PURE => "pure".to_string(),
        Some(mask) => format_effect_names(mask).join(" "),
    }
}

fn primop_note(op: PrimOp) -> &'static str {
    match op {
        PrimOp::Add => "wrapping `a + b`",
        PrimOp::Sub => "wrapping `a - b`",
        PrimOp::Mul => "wrapping `a * b`",
        PrimOp::BitAnd => "`a & b`",
        PrimOp::BitOr => "`a \\| b`",
        PrimOp::BitXor => "`a ^ b`",
        PrimOp::BitNot => "`!a`",
        PrimOp::Shl => "`(val, shift)` masked by `shift & 63`",
        PrimOp::ShrU => "unsigned `(val, shift)` masked by `shift & 63`",
        PrimOp::ShrS => "signed `(val, shift)` masked by `shift & 63`",
        PrimOp::Eq => "`a == b`",
        PrimOp::Lt => "`a < b` (signed)",
        PrimOp::Not => "`!b`",
        PrimOp::And => "`a && b`",
        PrimOp::Or => "`a \\|\\| b`",
        PrimOp::StrEq => "`a == b`",
        PrimOp::StrConcat => "`a + b`",
        PrimOp::I64ToStr => "decimal string",
        PrimOp::BytesLen => "byte length",
        PrimOp::BytesEq => "`a == b`",
        PrimOp::BytesConcat => "`a + b`",
        PrimOp::BytesAt => "`(b, idx)` -> `(in_range, byte)`; `false, 0` if `idx < 0` or `>= len`",
        PrimOp::BytesSlice => {
            "`(b, start, count)` -> `(ok, slice)`; `count` is length (not end), requires `start >= 0`, `count >= 0`, `start + count <= len`"
        }
        PrimOp::BytesOfU8 => "1-byte slice `(v & 0xff)`",
        PrimOp::StrAsBytes => "UTF-8 bytes of `str`",
        PrimOp::StrFromBytes => "`(ok, str)`; `false, \"\"` on invalid UTF-8",
        PrimOp::BufNew => "`(len, fill)` -> `(ok, buf)` (`ok` first, unlike `buf_get`/`buf_set`/`buf_write`/`buf_read` which return `(buf, ok, ...)`); `0 <= len <= 65535`, `fill & 0xff`, `buf` is linear — even if `!ok`, consume or return it",
        PrimOp::BufOfBytes => "mutable linear `buf` copy of `bytes`",
        PrimOp::BufLen => "`(buf)` -> `(buf, len)`",
        PrimOp::BufGet => "`(buf, idx)` -> `(buf, ok, byte)`; `false, 0` if OOB",
        PrimOp::BufSet => "`(buf, idx, byte)` -> `(buf, ok)`; requires `0 <= byte <= 255`",
        PrimOp::BufWrite => "`(buf, offset, data)` -> `(buf, ok)`; requires `offset + len <= buf_len`",
        PrimOp::BufRead => "`(buf, offset, count)` -> `(buf, ok, bytes)`; `count` is length (not end)",
        PrimOp::BufFreeze => "consumes `buf`, returns immutable `bytes`",
        PrimOp::DivS => "`(a, b)` -> `(ok, a / b)` (signed); `false, 0` on `b == 0` or `i64::MIN / -1`",
        PrimOp::RemS => "`(a, b)` -> `(ok, a % b)` (signed); `false, 0` on `b == 0` or `i64::MIN % -1`",
        PrimOp::DivU => "`(a, b)` -> `(ok, a / b)` (unsigned); `false, 0` on `b == 0`",
        PrimOp::RemU => "`(a, b)` -> `(ok, a % b)` (unsigned); `false, 0` on `b == 0`",
        PrimOp::LtU => "`a < b` (unsigned)",
        PrimOp::Rotl => "`a.rotate_left(shift & 63)` (unsigned)",
        PrimOp::Rotr => "`a.rotate_right(shift & 63)` (unsigned)",
        PrimOp::Clz => "count leading zero bits (64 for `0`)",
        PrimOp::Ctz => "count trailing zero bits (64 for `0`)",
        PrimOp::Popcnt => "count set bits",
        PrimOp::BytesFind => "`(data,start,pat)` -> `(ok,idx)`",
        PrimOp::BytesFindAny => "`(data,start,set)` -> `(ok,idx)`",
        PrimOp::BytesU16Le => "`(b,off)` -> `(ok,u16)`",
        PrimOp::BytesU32Le => "`(b,off)` -> `(ok,u32)`",
        PrimOp::BytesU64Le => "`(b,off)` -> `(ok,i64)`",
        PrimOp::BytesOfU16Le => "LE 2 bytes",
        PrimOp::BytesOfU32Le => "LE 4 bytes",
        PrimOp::BytesOfU64Le => "LE 8 bytes",
        PrimOp::BufSetU16Le => "`(buf,off,v)` -> `(buf,ok)`",
        PrimOp::BufSetU32Le => "`(buf,off,v)` -> `(buf,ok)`",
        PrimOp::BufSetU64Le => "`(buf,off,v)` -> `(buf,ok)`",
    }
}

fn effects_cell(mask: EffectMask) -> String {
    let names = format_effect_names(mask);
    if names.is_empty() {
        "`[]`".to_string()
    } else {
        format!("`{}`", names.join(" "))
    }
}

fn tys(types: &[Type]) -> String {
    if types.is_empty() {
        "`()`".to_string()
    } else {
        format!(
            "`{}`",
            types.iter().map(format_type).collect::<Vec<_>>().join(" ")
        )
    }
}

fn cap_label(res: &ResourceId) -> String {
    match res {
        ResourceId::TxT(inner) => format!("tx_t {}", format_type(inner)),
        ResourceId::RxT(inner) => format!("rx_t {}", format_type(inner)),
        other => other.name().to_string(),
    }
}

fn format_cap_law(law: CapLaw) -> String {
    match law {
        CapLaw::Preserve => "`preserve`".to_string(),
        CapLaw::MintDerived { parent, child } => {
            format!("`mint {} -> {}`", cap_label(&parent), format_type(&child))
        }
        CapLaw::MintDerived2 { parent, children } => format!(
            "`mint {} -> {}, {}`",
            cap_label(&parent),
            cap_label(&children[0]),
            cap_label(&children[1])
        ),
        CapLaw::Destroy { target } => format!("`destroy {}`", cap_label(&target)),
        CapLaw::DestroyTotal { target } => format!("`destroy total {}`", cap_label(&target)),
        CapLaw::Hand { keep, give } => {
            format!(
                "`hand keep {} give {}`",
                cap_label(&keep),
                format_type(&give)
            )
        }
    }
}

fn resource_rows(filter: Option<EffectMask>) -> Vec<String> {
    let mut rows: Vec<String> = ResourceId::ALL
        .iter()
        .filter(|res| resource_visible(res, filter))
        .map(|res| format_type(&Type::Cap(res.clone())))
        .collect();
    if allowed(EffectMask::HW, filter) {
        rows.extend(parameterized_rows());
    }
    if allowed(EffectMask::SCHED, filter) {
        rows.push("(cap (tx_t <T>))".to_string());
        rows.push("(cap (rx_t <T>))".to_string());
    }
    rows
}

fn resource_visible(res: &ResourceId, filter: Option<EffectMask>) -> bool {
    let Some(filter) = filter else {
        return true;
    };
    if filter == EffectMask::PURE {
        return false;
    }
    BedrockId::ALL.iter().any(|id| {
        allowed(id.effect(), Some(filter)) && type_mentions(&id.input_types(), res)
            || allowed(id.effect(), Some(filter)) && type_mentions(&id.output_types(), res)
    })
}

fn type_mentions(types: &[Type], res: &ResourceId) -> bool {
    types.iter().any(|ty| type_has(ty, res))
}

fn type_has(ty: &Type, res: &ResourceId) -> bool {
    match ty {
        Type::Cap(r) => r == res,
        Type::Sum(variants) => variants
            .iter()
            .any(|fields| fields.iter().any(|field| type_has(field, res))),
        Type::I64 | Type::Bool | Type::Str | Type::Bytes | Type::Buf => false,
    }
}

fn parameterized_rows() -> Vec<String> {
    let samples = [
        ResourceId::Pin(0),
        ResourceId::Pwm(0),
        ResourceId::I2c(0),
        ResourceId::Spi(0),
        ResourceId::Audio(0),
        ResourceId::Led(0),
        ResourceId::Touch(0),
        ResourceId::Display(0),
        ResourceId::Dir(0),
    ];
    samples.iter().map(|res| pattern_cap(res.clone())).collect()
}

fn pattern_cap(res: ResourceId) -> String {
    format_type(&Type::Cap(res)).replacen(":0", ":<n>", 1)
}

fn pattern_types(types: &[Type]) -> String {
    tys(types).replacen(":0", ":<n>", 1)
}

/// A new `ResourceId` variant fails here until it is named. Parameterized families also
/// need a sample in `parameterized_rows`.
fn cover_resources(r: ResourceId) {
    match r {
        ResourceId::Stdout
        | ResourceId::Kv
        | ResourceId::Secret
        | ResourceId::Clock
        | ResourceId::Http
        | ResourceId::Mono
        | ResourceId::Stdin
        | ResourceId::Stderr
        | ResourceId::Log
        | ResourceId::FsRoot
        | ResourceId::File
        | ResourceId::Dns
        | ResourceId::Net
        | ResourceId::NetScoped
        | ResourceId::Conn
        | ResourceId::Listener
        | ResourceId::PublicRng
        | ResourceId::KeyRng
        | ResourceId::NonceCounter
        | ResourceId::Ota
        | ResourceId::Tls
        | ResourceId::Sched
        | ResourceId::Tx
        | ResourceId::Rx
        | ResourceId::Env
        | ResourceId::Proc
        | ResourceId::Child
        | ResourceId::Args
        | ResourceId::Exit
        | ResourceId::KeyStore
        | ResourceId::Window
        | ResourceId::Clipboard
        | ResourceId::Trust
        | ResourceId::Key(_)
        | ResourceId::Pin(_)
        | ResourceId::Pwm(_)
        | ResourceId::I2c(_)
        | ResourceId::Spi(_)
        | ResourceId::Audio(_)
        | ResourceId::Led(_)
        | ResourceId::Touch(_)
        | ResourceId::Display(_)
        | ResourceId::Dir(_)
        | ResourceId::TxOf(_)
        | ResourceId::RxOf(_)
        | ResourceId::TxT(_)
        | ResourceId::RxT(_) => {}
    }
}

// ---------------------------------------------------------------------------------------------
// Tiered guide: `--compact`, `--op`, `--topic`. Everything here is read-only and derives from
// the same enums and tables as `inventory_body`, so it cannot drift from `--inventory`.
// ---------------------------------------------------------------------------------------------

/// Types as bare text: `(cap kv) str`, or `()` when empty.
fn plain_tys(types: &[Type]) -> String {
    if types.is_empty() {
        "()".to_string()
    } else {
        types.iter().map(format_type).collect::<Vec<_>>().join(" ")
    }
}

fn plain_law(law: CapLaw) -> String {
    format_cap_law(law).replace('`', "")
}

fn plain_effects(mask: EffectMask) -> String {
    let names = format_effect_names(mask);
    if names.is_empty() {
        "[]".to_string()
    } else {
        names.join(" ")
    }
}

/// Terse authoring card. With a filter, ops, resources and fixtures shrink to what the effects need.
pub fn compact_markdown(filter: Option<EffectMask>) -> String {
    COMPACT_TEMPLATE
        .replace("{{INVENTORY}}", &compact_inventory(filter))
        .replace("{{FIXTURES}}", &compact_fixtures(filter))
}

fn compact_inventory(filter: Option<EffectMask>) -> String {
    let mut out = String::new();
    out.push_str("## Ops\n");
    let caps: Vec<String> = resource_rows(filter);
    out.push_str(&format!("Caps: {}\n", caps.join(" ")));

    out.push_str("Pure prims, `(prim <name> ..)`, grouped by `in -> out`:\n");
    let mut groups: Vec<(String, Vec<&'static str>)> = Vec::new();
    for op in PrimOp::ALL {
        let sig = format!(
            "{} -> {}",
            plain_tys(op.input_types()),
            plain_tys(op.output_types())
        );
        match groups.iter_mut().find(|(s, _)| *s == sig) {
            Some((_, names)) => names.push(op.name()),
            None => groups.push((sig, vec![op.name()])),
        }
    }
    for (sig, names) in &groups {
        out.push_str(&format!("{sig}: {}\n", names.join(" ")));
    }
    out.push_str("lt: a<b. bytes_slice(b,start,len). div/rem:(ok,v). buf_new:(ok,buf).\n");

    out.push_str("Bedrock, `(bedrock <name> ..)`, `name in -> out`; [..] = non-preserve law:\n");
    let mut by_effect: Vec<(String, Vec<String>)> = Vec::new();
    for id in BedrockId::ALL {
        if !allowed(id.effect(), filter) {
            continue;
        }
        let mut line = format!(
            "{} {} -> {}",
            id.name(),
            plain_tys(&id.input_types()),
            plain_tys(&id.output_types())
        );
        if id.cap_law() != CapLaw::Preserve {
            line.push_str(&format!("  [{}]", plain_law(id.cap_law())));
        }
        if let Some(note) = compact_bedrock_note(*id) {
            line.push_str(&format!("  ; {note}"));
        }
        let key = plain_effects(id.effect());
        match by_effect.iter_mut().find(|(k, _)| *k == key) {
            Some((_, lines)) => lines.push(line),
            None => by_effect.push((key, vec![line])),
        }
    }
    for (effect, lines) in &by_effect {
        if effect == "[]" {
            out.push_str("[] (pure)\n");
        } else {
            out.push_str(&format!("[{effect}]\n"));
        }
        for line in lines {
            out.push_str(line);
            out.push('\n');
        }
    }
    if allowed(EffectMask::HW, filter) {
        out.push_str("[hw] periph ops: see `--op <name>`\n");
    }
    out
}

fn compact_bedrock_note(id: BedrockId) -> Option<&'static str> {
    match id {
        BedrockId::StdoutWrite => Some("buffered"),
        BedrockId::KvGet => Some("0 if missing"),
        BedrockId::KvPut => Some("(cap,key,val)"),
        BedrockId::KvLookup => Some("(found,val)"),
        BedrockId::SecretGet => Some("\"\" if missing"),
        BedrockId::SecretEq => Some("const-time; bytes"),
        BedrockId::ClockNowMs => Some("epoch ms"),
        BedrockId::HttpRespond => Some("(cap,status,body)"),
        _ => None,
    }
}

fn compact_fixtures(filter: Option<EffectMask>) -> String {
    let want: &[&str] = if allowed(EffectMask::IO, filter) {
        &["write_hi.sexpr", "if_flag.sexpr"]
    } else {
        &["par_pure.sexpr"]
    };
    let mut out = String::from("## Examples\n");
    for name in want {
        if let Some((_, src)) = FIXTURES.iter().find(|(n, _)| n == name) {
            out.push_str(&format!("### {name}\n{}", src.trim_end_matches('\n')));
            out.push('\n');
        }
    }
    out
}

/// Exact lookup for one op, across primops, bedrocks, peripheral ops and typed-channel ops.
pub fn op_markdown(query: &str) -> Result<String, String> {
    let q = query.trim();
    let mut out = String::new();
    let full = inventory_body(None);
    let notes = |name: &str| -> String {
        let mut seen: Vec<&str> = Vec::new();
        for par in full.split("\n\n") {
            let par = par.trim();
            if par.is_empty() || par.starts_with('|') || par.starts_with('#') {
                continue;
            }
            if contains_word(par, name) && !seen.contains(&par) {
                seen.push(par);
            }
        }
        seen.join("\n\n")
    };
    let mut push =
        |kind: &str, name: &str, contract: Option<String>, body: String, extra: String| {
            out.push_str(&format!("{name} ({kind})\n"));
            if let Some(c) = contract {
                out.push_str(&format!("contract: {c}\n"));
            }
            out.push_str(&body);
            if !extra.is_empty() {
                out.push_str(&format!("notes: {extra}\n"));
            }
            out.push('\n');
        };
    for op in PrimOp::ALL {
        if op.name() == q {
            push(
                "primop",
                q,
                None,
                format!(
                    "sig: {} -> {}\neffects: []\ncap law: preserve\n",
                    plain_tys(op.input_types()),
                    plain_tys(op.output_types())
                ),
                primop_note(*op).replace('`', ""),
            );
        }
    }
    for id in BedrockId::ALL {
        if id.name() == q || id.contract_id() == q {
            push(
                "bedrock",
                id.name(),
                Some(id.contract_id().to_string()),
                format!(
                    "sig: {} -> {}\neffects: {}\ncap law: {}\n",
                    plain_tys(&id.input_types()),
                    plain_tys(&id.output_types()),
                    plain_effects(id.effect()),
                    plain_law(id.cap_law())
                ),
                notes(id.name()),
            );
        }
    }
    for op in PeriphOp::ALL {
        if op.name() == q || op.contract_id() == q {
            push(
                "peripheral",
                op.name(),
                Some(op.contract_id().to_string()),
                format!(
                    "cap: {}\nsig: {} -> {}\neffects: {}\ncap law: {}\n",
                    pattern_cap(op.cap(0)),
                    pattern_types(&op.input_types(0)).replace('`', ""),
                    pattern_types(&op.output_types(0)).replace('`', ""),
                    plain_effects(op.effect()),
                    plain_law(op.cap_law())
                ),
                notes(op.name()),
            );
        }
    }
    // Typed-channel rows come straight from the inventory table, so `T` placeholders stay exact.
    let typed_rows: Vec<&str> = full
        .lines()
        .skip_while(|l| *l != "## Typed Channels")
        .filter(|l| l.contains(&format!("| `{q}` |")))
        .collect();
    let typed_base: Vec<&str> = full
        .lines()
        .skip_while(|l| *l != "## Typed Channels")
        .filter(|l| l.starts_with(&format!("| `{q}#")))
        .collect();
    let rows: Vec<&str> = typed_rows.into_iter().chain(typed_base).collect();
    if !rows.is_empty() {
        out.push_str(&format!("{q} (typed-channel op, `(typed {q} <T> ..)`)\n"));
        out.push_str("| contract | name | T | in | out | effects | cap law |\n");
        let mut seen: Vec<&str> = Vec::new();
        for row in rows {
            if !seen.contains(&row) {
                seen.push(row);
                out.push_str(row);
                out.push('\n');
            }
        }
        out.push('\n');
    }
    if out.is_empty() {
        return Err(unknown_op_message(q));
    }
    Ok(out.trim_end().to_string() + "\n")
}

fn all_op_names() -> Vec<String> {
    let mut names: Vec<String> = PrimOp::ALL.iter().map(|o| o.name().to_string()).collect();
    names.extend(BedrockId::ALL.iter().map(|i| i.name().to_string()));
    names.extend(PeriphOp::ALL.iter().map(|o| o.name().to_string()));
    names.extend(ChanTypedOp::ALL_KINDS.iter().map(|o| o.name().to_string()));
    names.sort();
    names.dedup();
    names
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

fn unknown_op_message(query: &str) -> String {
    if FORM_HEADS.contains(&query) {
        return format!(
            "'{query}' is a node form, not an op; see the syntax section of `binaric skill --compact`"
        );
    }
    let q = query.to_ascii_lowercase();
    let mut scored: Vec<(usize, String)> = all_op_names()
        .into_iter()
        .filter_map(|name| {
            let low = name.to_ascii_lowercase();
            let dist = edit_distance(&q, &low);
            let substr = !q.is_empty() && (low.contains(&q) || q.contains(&low));
            if substr {
                Some((dist.min(2), name))
            } else if dist <= 3 {
                Some((dist + 1, name))
            } else {
                None
            }
        })
        .collect();
    scored.sort();
    scored.truncate(5);
    if scored.is_empty() {
        format!("unknown op '{query}' (no close matches; `binaric skill --compact` lists the ops)")
    } else {
        let names: Vec<String> = scored.into_iter().map(|(_, n)| n).collect();
        format!("unknown op '{query}'; close matches: {}", names.join(", "))
    }
}

/// One focused section of the full guide.
pub fn topic_markdown(topic: &str) -> Result<String, String> {
    let doc = guide_markdown(None)?;
    let heading = |prefix: &str| -> String {
        let mut out = String::new();
        let mut on = false;
        for line in doc.lines() {
            if line.starts_with("## ") {
                if on {
                    break;
                }
                on = line.starts_with(prefix);
            }
            if on {
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    };
    let paragraphs = |starts: &[&str]| -> String {
        let mut out = String::new();
        for par in doc.split("\n\n") {
            let par = par.trim();
            if starts.iter().any(|s| par.starts_with(s)) && !out.contains(par) {
                out.push_str(par);
                out.push_str("\n\n");
            }
        }
        out
    };
    let lines = |starts: &[&str]| -> String {
        let mut out = String::new();
        for line in doc.lines() {
            if starts.iter().any(|s| line.starts_with(s)) && !out.contains(line) {
                out.push_str(line);
                out.push('\n');
            }
        }
        out
    };
    let body = match topic {
        "project" => heading("## Project Manifest"),
        "pkg" => heading("## Packages"),
        "session" => lines(&["3. A hole", "- `binaric session"]),
        "cloud" => {
            let mut s = lines(&["- `binaric cloud"]);
            s.push('\n');
            s.push_str(&paragraphs(&["On `cloud invoke`"]));
            s
        }
        "key" => paragraphs(&["Key store (", "ECDSA P-384 (", "CNSA 2.0 ("]),
        other => {
            return Err(format!(
                "unknown topic '{other}' (topics: {})",
                TOPICS.join(", ")
            ))
        }
    };
    let body = body.trim();
    if body.is_empty() {
        return Err(format!("topic '{topic}' is empty in SKILL.md"));
    }
    Ok(format!("# topic: {topic}\n\n{body}\n"))
}

fn contains_word(hay: &str, word: &str) -> bool {
    hay.match_indices(word).any(|(i, _)| {
        let before_ok = hay[..i]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        let after_ok = hay[i + word.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        before_ok && after_ok
    })
}

fn replace_region(doc: &str, begin: &str, end: &str, body: &str) -> Result<String, String> {
    let (pre, rest) = split_around(doc, begin, end)?;
    let body = body.trim_end_matches('\n');
    Ok(format!("{pre}{begin}\n{body}\n{end}{rest}"))
}

/// Returns `(before begin, after end)`.
fn split_around<'a>(doc: &'a str, begin: &str, end: &str) -> Result<(&'a str, &'a str), String> {
    let Some(at) = doc.find(begin) else {
        return Err(format!("missing marker {begin}"));
    };
    let pre = &doc[..at];
    let after_begin = &doc[at + begin.len()..];
    let Some(end_at) = after_begin.find(end) else {
        return Err(format!("missing marker {end}"));
    };
    Ok((pre, &after_begin[end_at + end.len()..]))
}

fn skill_path(explicit: Option<&str>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(PathBuf::from(path));
    }
    if let Ok(manifest) = std::env::var("CARGO_MANIFEST_DIR") {
        let path = Path::new(&manifest).join("tools/skill/SKILL.md");
        if path.is_file() {
            return Ok(path);
        }
    }
    let mut dir = std::env::current_dir().map_err(|e| e.to_string())?;
    loop {
        let path = dir.join("tools/skill/SKILL.md");
        if path.is_file() {
            return Ok(path);
        }
        if !dir.pop() {
            break;
        }
    }
    Err("tools/skill/SKILL.md not found; pass --file".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::canonicalize_and_hash;
    use crate::interp::{
        exec_with_resolver, EmptyResolver, HostArg, HostEnv, HostResult, InterpError,
        RecordingHost, SubgraphResolver,
    };
    use crate::ir::{KeyAlg, SubgraphHash};
    use crate::sexpr::{
        parse_program, parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget,
    };
    use std::path::Path;

    #[test]
    fn effect_names_cover_every_known_bit() {
        let mut bits = 0u64;
        for (mask, name) in EFFECTS {
            assert_eq!(mask.0.count_ones(), 1, "{name}");
            bits |= mask.0;
            assert_eq!(format_effect_names(*mask), vec![(*name).to_string()]);
        }
        assert_eq!(bits, EffectMask::ALL_KNOWN_BITS);
    }

    #[test]
    fn primops_match_wire_codes() {
        let mut seen = Vec::new();
        for code in 0..=255 {
            if let Some(op) = PrimOp::from_wire_code(code) {
                assert_eq!(op.wire_code(), code);
                seen.push(op);
            }
        }
        assert_eq!(seen, PrimOp::ALL.to_vec());
    }

    #[test]
    fn periph_matches_wire_codes() {
        let mut seen = Vec::new();
        for code in 0..=255 {
            if let Some(op) = PeriphOp::from_wire_code(code) {
                assert_eq!(op.wire_code(), code);
                seen.push(op);
            }
        }
        assert_eq!(seen, PeriphOp::ALL.to_vec());
    }

    #[test]
    fn every_key_alg_is_a_resource() {
        for alg in KeyAlg::ALL {
            assert!(
                ResourceId::ALL.contains(&ResourceId::Key(*alg)),
                "{}",
                alg.name()
            );
        }
    }

    #[test]
    fn shapes_match_the_contracts() {
        let close = Type::Sum(vec![vec![], vec![Type::Cap(ResourceId::Stdout), Type::I64]]);
        assert_eq!(
            format_type(&BedrockId::StreamClose.output_types()[0]),
            format_type(&close)
        );
        let open = Type::Sum(vec![vec![Type::Cap(ResourceId::File)], vec![Type::I64]]);
        assert_eq!(
            format_type(&BedrockId::FsOpen.output_types()[1]),
            format_type(&open)
        );
    }

    #[test]
    fn inventory_lists_every_contract_and_keeps_the_stamp_under_a_filter() {
        let full = inventory_body(None);
        for op in PrimOp::ALL {
            assert!(full.contains(op.name()), "{}", op.name());
        }
        for id in BedrockId::ALL {
            assert!(full.contains(id.name()), "{}", id.name());
            assert!(full.contains(id.contract_id()), "{}", id.contract_id());
        }
        for op in PeriphOp::ALL {
            assert!(full.contains(op.name()), "{}", op.name());
        }
        for op in ChanTypedOp::ALL_KINDS {
            assert!(full.contains(op.name()), "{}", op.name());
            assert!(
                full.contains(op.base_contract_id()),
                "{}",
                op.base_contract_id()
            );
        }
        assert!(full.contains("proc"));
        assert!(full.contains("env"));
        let filtered = inventory_markdown(Some(EffectMask::IO));
        assert!(filtered.contains(&inventory_stamp()));
        assert!(filtered.contains("stdout_write"));
        assert!(!filtered.contains("kv_get"));
        assert!(!filtered.contains("gpio_set"));
        assert!(!filtered.contains("chan_new_t"));
        assert!(filtered.contains("i64_to_str"));
    }

    #[test]
    fn stable_page_names_every_node_head() {
        check_keywords(&stable_region(SKILL_TEMPLATE).unwrap()).unwrap();
    }

    #[test]
    fn committed_skill_matches_the_generator() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/skill/SKILL.md");
        let disk = fs::read_to_string(&path).unwrap();
        assert_eq!(disk, SKILL_TEMPLATE);
        check_document(&disk).unwrap();
    }

    #[test]
    fn fixture_directory_matches_the_embedded_list() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/skill/fixtures");
        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|ent| ent.unwrap().file_name().into_string().unwrap())
            .filter(|name| name.ends_with(".sexpr"))
            .collect();
        names.sort();
        let mut expected: Vec<String> = FIXTURES
            .iter()
            .map(|(name, _)| (*name).to_string())
            .collect();
        expected.sort();
        assert_eq!(names, expected);
        for (name, src) in FIXTURES {
            let disk = fs::read_to_string(dir.join(name)).unwrap();
            assert_eq!(&disk, src, "{name}");
        }
    }

    fn commit(src: &str) -> crate::hash::CommittedProgram {
        canonicalize_and_hash(&parse_program(src).unwrap_or_else(|e| panic!("{e}\n{src}")))
            .unwrap_or_else(|e| panic!("{e:?}\n{src}"))
    }

    fn run(src: &str, args: Vec<HostArg>, host: &mut dyn HostEnv) -> Vec<HostResult> {
        let prog = commit(src);
        exec_with_resolver(&prog, args, host, &EmptyResolver, 10_000)
            .unwrap_or_else(|e| panic!("{e}\n{src}"))
    }

    struct OneCallee {
        prog: crate::hash::CommittedProgram,
    }

    impl CallTargetResolver for OneCallee {
        fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
            if spec != "write_hi" {
                return Err(format!("unknown callee @{spec}"));
            }
            let body = self
                .prog
                .program
                .regions
                .get(&self.prog.program.body)
                .ok_or("callee missing body")?;
            Ok(ResolvedCallTarget {
                hash: SubgraphHash(self.prog.hash),
                effects: self.prog.program.declared_effects,
                arg_types: body.args.clone(),
                result_types: body.results.clone(),
            })
        }
    }

    impl SubgraphResolver for OneCallee {
        fn resolve(
            &self,
            hash: SubgraphHash,
        ) -> Result<crate::hash::CommittedProgram, InterpError> {
            if hash.0 == self.prog.hash {
                Ok(self.prog.clone())
            } else {
                Err(InterpError::RuntimeError(format!(
                    "unresolved subgraph {}",
                    hash.to_hex()
                )))
            }
        }
    }

    fn fixture(name: &str) -> &'static str {
        FIXTURES
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, src)| *src)
            .unwrap_or_else(|| panic!("missing fixture {name}"))
    }

    #[test]
    fn fixtures_run() {
        let mut host = RecordingHost::default();
        let hello = run(
            fixture("hello_loop.sexpr"),
            vec![HostArg::I64(3), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
        );
        assert_eq!(hello, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert_eq!(host.lines, vec!["hello", "world", "hello"]);

        let mut host = RecordingHost::default();
        let yes = run(
            fixture("if_flag.sexpr"),
            vec![HostArg::Bool(true), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
        );
        assert_eq!(yes, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert_eq!(host.lines, vec!["hello"]);

        let mut host = RecordingHost::default();
        let no = run(
            fixture("if_flag.sexpr"),
            vec![HostArg::Bool(false), HostArg::Cap(ResourceId::Stdout)],
            &mut host,
        );
        assert_eq!(no, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert_eq!(host.lines, vec!["world"]);

        let mut host = RecordingHost::default();
        let par = run(fixture("par_pure.sexpr"), vec![HostArg::I64(6)], &mut host);
        assert_eq!(
            par,
            vec![HostResult::I64(7), HostResult::I64(36), HostResult::I64(5)]
        );

        let mut host = RecordingHost::default();
        let closed = run(
            fixture("close_stdout.sexpr"),
            vec![HostArg::Cap(ResourceId::Stdout)],
            &mut host,
        );
        match &closed[0] {
            HostResult::Sum { tag, fields, .. } => {
                assert_eq!(*tag, 0);
                assert!(fields.is_empty());
            }
            other => panic!("close result {other:?}"),
        }

        let mut host = RecordingHost::default();
        let hi = run(
            fixture("write_hi.sexpr"),
            vec![HostArg::Cap(ResourceId::Stdout)],
            &mut host,
        );
        assert_eq!(hi, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert_eq!(host.lines, vec!["hi"]);

        let callee = OneCallee {
            prog: commit(fixture("write_hi.sexpr")),
        };
        let caller = canonicalize_and_hash(
            &parse_program_with_resolver(fixture("call_write_hi.sexpr"), Some(&callee))
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .unwrap();
        let mut host = RecordingHost::default();
        let called = exec_with_resolver(
            &caller,
            vec![HostArg::Cap(ResourceId::Stdout)],
            &mut host,
            &callee,
            10_000,
        )
        .unwrap();
        assert_eq!(called, vec![HostResult::Cap(ResourceId::Stdout)]);
        assert_eq!(host.lines, vec!["hi"]);

        // v0.15: the helper opens, reads and closes its own file; no cap is in its signature.
        let mut host = RecordingHost::default();
        host.vfs_files
            .insert("a.txt".to_string(), b"hello".to_vec());
        let read = run(
            fixture("close_file_total.sexpr"),
            vec![
                HostArg::Cap(ResourceId::FsRoot),
                HostArg::Bytes(b"a.txt".to_vec()),
            ],
            &mut host,
        );
        assert_eq!(
            read,
            vec![
                HostResult::Cap(ResourceId::FsRoot),
                HostResult::Bool(true),
                HostResult::Bytes(b"hello".to_vec()),
                HostResult::I64(0),
            ]
        );
        assert!(host.vfs_open_files.is_empty(), "the file handle leaked");
        let mut host = RecordingHost::default();
        let missing = run(
            fixture("close_file_total.sexpr"),
            vec![
                HostArg::Cap(ResourceId::FsRoot),
                HostArg::Bytes(b"nope.txt".to_vec()),
            ],
            &mut host,
        );
        assert_eq!(missing[1], HostResult::Bool(false));

        let mut host = RecordingHost::default();
        let signed = run(
            fixture("destroy_key_total.sexpr"),
            vec![
                HostArg::Cap(ResourceId::KeyRng),
                HostArg::Bytes(b"msg".to_vec()),
            ],
            &mut host,
        );
        assert_eq!(signed[1], HostResult::Bool(true));
        assert!(matches!(&signed[2], HostResult::Bytes(sig) if sig.len() == 64));
        assert_eq!(host.crypto_vault.0.key_count(), 0, "the key leaked");

        let mut host = RecordingHost::default();
        let pipe = run(
            fixture("pipeline.sexpr"),
            vec![HostArg::Cap(ResourceId::Sched)],
            &mut host,
        );
        assert_eq!(pipe[1], HostResult::Bytes(b"a".to_vec()));
        assert_eq!(pipe[2], HostResult::Bytes(b"b".to_vec()));
        assert_eq!(pipe[3], HostResult::I64(32));
        for result in [&pipe[4], &pipe[5]] {
            match result {
                HostResult::Sum { tag, .. } => assert_eq!(*tag, 0),
                other => panic!("close sum {other:?}"),
            }
        }
    }
}
