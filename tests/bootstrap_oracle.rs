//! Bootstrap stage 0: the frozen golden corpus and the oracle harness (BOOTSTRAP-PLAN.md §4/§5).
//!
//! This is the drift brake on `hash.rs` and `bytecode.rs`. `tools/bootstrap/corpus/` holds
//! sources plus the artifacts the Rust compiler produced from them: canonical bytes, the
//! BLAKE3, the effect mask, `RecordingHost` results, reject variant kinds, the ten `blake3_ref`
//! graphs, the contract-table blob, and a few BIRC v1 images used as *decode* fixtures (the
//! encoder's output bytes are deliberately not frozen). The test recomputes everything and
//! diffs. `BINARIC_BLESS=1 cargo test --test bootstrap_oracle` regenerates, but refuses unless
//! the header changed (`HASH_FORMAT_VERSION`, domain tag, BIRC magic/version, corpus format) or
//! a row's source changed. See `tools/bootstrap/README.md`.

use binaric::blake3_ref::{blake3_ref_graph, BLAKE3_SUBGRAPH_NAMES};
use binaric::bytecode::{compile_to_bytecode, vm_exec, BytecodeImage};
use binaric::check::CheckError;
use binaric::hash::{
    canonicalize_and_hash, chan_typed_contract_id, decode_and_verify_canonical, CommittedProgram,
    DecodeError, HashError, HASH_DOMAIN_TAG, HASH_FORMAT_VERSION,
};
use binaric::interp::{
    exec_with_resolver, HostArg, HostResult, InterpError, RecordingHost, SubgraphResolver,
};
use binaric::ir::{
    chan_typed_cap_law, chan_typed_input_types, chan_typed_output_types, BedrockId, CapLaw,
    ChanTypedOp, PeriphOp, PrimOp, ResourceId, SubgraphHash, Type,
};
use binaric::sexpr::{parse_program_with_resolver, CallTargetResolver, ResolvedCallTarget};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

const CORPUS_FORMAT: u32 = 1;
const CONTRACT_TABLE_FORMAT: &[u8; 4] = b"BCT1";
const FUEL: u64 = 5_000_000;
/// The accepted rows whose BIRC v1 image is committed as a golden decode fixture.
const BIRC_GOLDENS: [&str; 3] = ["par_pure", "hello_loop", "pipeline"];
/// Reject kinds the plan requires the corpus to cover.
const REQUIRED_REJECT_KINDS: [&str; 6] = [
    "CheckError::HoleForbidden",
    "CheckError::UnconsumedLinear",
    "CheckError::EffectViolation",
    "DecodeError::UnexpectedEof",
    "DecodeError::InvalidDomainTag",
    "DecodeError::TrailingBytes",
];
/// Keys of a `.row` file that are inputs (hand-written); every other key is a blessed artifact.
const INPUT_KEYS: [&str; 7] = [
    "kind",
    "live_source",
    "dep",
    "args",
    "base",
    "stage",
    "mutate",
];

fn bless_requested() -> bool {
    std::env::var("BINARIC_BLESS").is_ok_and(|v| !v.is_empty() && v != "0")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn corpus_dir() -> PathBuf {
    repo_root().join("tools/bootstrap/corpus")
}

fn say(msg: &str) {
    // Written to the real stderr so bless reports show without `--nocapture`.
    let _ = writeln!(std::io::stderr(), "{msg}");
}

// ---------------------------------------------------------------------------------------------
// small text helpers
// ---------------------------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length in {s:?}");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex digit"))
        .collect()
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex(blake3::hash(bytes).as_bytes())
}

/// Leading identifier of a derived `Debug` string: the enum variant name, nothing else.
fn variant_name(debug: &str) -> String {
    debug
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

fn check_kind(e: &CheckError) -> String {
    format!("CheckError::{}", variant_name(&format!("{e:?}")))
}

fn hash_kind(e: &HashError) -> String {
    match e {
        HashError::Check(c) => check_kind(c),
        other => format!("HashError::{}", variant_name(&format!("{other:?}"))),
    }
}

fn decode_kind(e: &DecodeError) -> String {
    match e {
        DecodeError::Check(c) => check_kind(c),
        DecodeError::Hash(h) => hash_kind(h),
        other => format!("DecodeError::{}", variant_name(&format!("{other:?}"))),
    }
}

/// Ordered `key = value` file. Lines starting with `#` and blank lines are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct KvFile {
    entries: Vec<(String, String)>,
}

impl KvFile {
    fn parse(text: &str) -> Self {
        let mut entries = Vec::new();
        for line in text.lines() {
            let t = line.trim_end();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let (k, v) = t
                .split_once('=')
                .unwrap_or_else(|| panic!("malformed row line {line:?}"));
            entries.push((k.trim().to_string(), v.trim().to_string()));
        }
        Self { entries }
    }

    fn all(&self, key: &str) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.all(key).into_iter().next()
    }

    fn inputs(&self) -> Vec<(String, String)> {
        self.entries
            .iter()
            .filter(|(k, _)| INPUT_KEYS.contains(&k.as_str()))
            .cloned()
            .collect()
    }

    fn outputs(&self) -> Vec<(String, String)> {
        self.entries
            .iter()
            .filter(|(k, _)| !INPUT_KEYS.contains(&k.as_str()))
            .cloned()
            .collect()
    }
}

fn render_row(inputs: &[(String, String)], outputs: &[(String, String)]) -> String {
    let mut s = String::new();
    for (k, v) in inputs {
        let _ = writeln!(s, "{k} = {v}");
    }
    s.push_str("# --- artifacts below are blessed (BINARIC_BLESS=1); do not edit by hand ---\n");
    for (k, v) in outputs {
        let _ = writeln!(s, "{k} = {v}");
    }
    s
}

/// Human-readable diff of two artifact lists.
fn diff_outputs(old: &[(String, String)], new: &[(String, String)]) -> Vec<String> {
    fn show(v: &str) -> String {
        if v.len() <= 100 {
            v.to_string()
        } else {
            format!("{}... ({} chars)", &v[..100], v.len())
        }
    }
    let mut out = Vec::new();
    let keys: BTreeSet<&str> = old
        .iter()
        .chain(new.iter())
        .map(|(k, _)| k.as_str())
        .collect();
    for key in keys {
        let o: Vec<&str> = old
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect();
        let n: Vec<&str> = new
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect();
        if o == n {
            continue;
        }
        for i in 0..o.len().max(n.len()) {
            let (a, b) = (o.get(i), n.get(i));
            if a == b {
                continue;
            }
            out.push(format!("  {key}[{i}]"));
            match (a, b) {
                (Some(a), Some(b)) => {
                    out.push(format!("    committed: {}", show(a)));
                    out.push(format!("    actual:    {}", show(b)));
                    if let Some(pos) = a.bytes().zip(b.bytes()).position(|(x, y)| x != y) {
                        out.push(format!("    first differing char at index {pos}"));
                    } else {
                        out.push(format!("    lengths differ ({} vs {})", a.len(), b.len()));
                    }
                }
                (Some(a), None) => out.push(format!("    committed only: {}", show(a))),
                (None, Some(b)) => out.push(format!("    actual only: {}", show(b))),
                (None, None) => {}
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// header
// ---------------------------------------------------------------------------------------------

/// BIRC magic and version, read off a real image (the constants are private to the crate).
fn birc_header_of(image: &BytecodeImage) -> (String, u8) {
    let bytes = image.to_bytes();
    (
        String::from_utf8(bytes[..4].to_vec()).expect("BIRC magic is ASCII"),
        bytes[4],
    )
}

fn expected_header(birc_magic: &str, birc_version: u8) -> String {
    let mut s = String::new();
    s.push_str(
        "# Bootstrap corpus header (BOOTSTRAP-PLAN.md section 4). Blessed; do not edit by hand.\n",
    );
    s.push_str(
        "# A difference here is one of the two reasons BINARIC_BLESS=1 accepts a regeneration.\n",
    );
    let _ = writeln!(s, "corpus_format = {CORPUS_FORMAT}");
    let _ = writeln!(s, "hash_format_version = {HASH_FORMAT_VERSION}");
    let _ = writeln!(
        s,
        "hash_domain_tag = {}",
        std::str::from_utf8(HASH_DOMAIN_TAG).expect("domain tag is ASCII")
    );
    let _ = writeln!(s, "birc_magic = {birc_magic}");
    let _ = writeln!(s, "birc_version = {birc_version}");
    s
}

// ---------------------------------------------------------------------------------------------
// host args / results
// ---------------------------------------------------------------------------------------------

fn parse_arg(tok: &str) -> HostArg {
    let (kind, rest) = tok
        .split_once(':')
        .unwrap_or_else(|| panic!("bad arg token {tok:?}"));
    match kind {
        "i64" => HostArg::I64(rest.parse().expect("i64 arg")),
        "bool" => HostArg::Bool(rest.parse().expect("bool arg")),
        "str" => HostArg::Str(String::from_utf8(unhex(rest)).expect("utf8 str arg")),
        "bytes" => HostArg::Bytes(unhex(rest)),
        "cap" => HostArg::Cap(
            ResourceId::from_name(rest).unwrap_or_else(|| panic!("unknown resource {rest:?}")),
        ),
        other => panic!("unknown arg kind {other:?}"),
    }
}

fn parse_args(line: &str) -> Vec<HostArg> {
    line.split_whitespace().map(parse_arg).collect()
}

fn fmt_result(r: &HostResult) -> String {
    match r {
        HostResult::I64(v) => format!("i64:{v}"),
        HostResult::Bool(v) => format!("bool:{v}"),
        HostResult::Str(s) => format!("str:{}", hex(s.as_bytes())),
        HostResult::Bytes(b) => format!("bytes:{}", hex(b)),
        HostResult::Cap(c) => format!("cap:{}", c.name().replace(' ', "")),
        HostResult::Sum { tag, fields, .. } => {
            let inner: Vec<String> = fields.iter().map(fmt_result).collect();
            format!("sum:{tag}[{}]", inner.join(","))
        }
    }
}

/// `result = <tokens> | <hex of each stdout line>`
fn fmt_run(results: &[HostResult], lines: &[String]) -> String {
    let toks: Vec<String> = results.iter().map(fmt_result).collect();
    let ls: Vec<String> = lines.iter().map(|l| hex(l.as_bytes())).collect();
    format!("{} | {}", toks.join(" "), ls.join(" "))
        .trim_end()
        .to_string()
}

// ---------------------------------------------------------------------------------------------
// names -> committed programs (call targets and the VM's resolver)
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Named {
    by_name: BTreeMap<String, CommittedProgram>,
}

impl CallTargetResolver for Named {
    fn resolve_call_target(&self, spec: &str) -> Result<ResolvedCallTarget, String> {
        let c = self
            .by_name
            .get(spec)
            .ok_or_else(|| format!("unknown callee @{spec}"))?;
        let body = &c.program.regions[&c.program.body];
        Ok(ResolvedCallTarget {
            hash: SubgraphHash(c.hash),
            effects: c.program.declared_effects,
            arg_types: body.args.clone(),
            result_types: body.results.clone(),
        })
    }
}

impl SubgraphResolver for Named {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
        self.by_name
            .values()
            .find(|c| c.hash == hash.0)
            .cloned()
            .ok_or_else(|| InterpError::RuntimeError(format!("unresolved #{}", hash.to_hex())))
    }
}

fn run_interp(
    prog: &CommittedProgram,
    args: Vec<HostArg>,
    resolver: &dyn SubgraphResolver,
) -> (Vec<HostResult>, Vec<String>) {
    let mut host = RecordingHost::default();
    let results = exec_with_resolver(prog, args, &mut host, resolver, FUEL)
        .unwrap_or_else(|e| panic!("interpreter failed: {e}"));
    (results, host.lines)
}

fn run_birc(
    image: &BytecodeImage,
    args: Vec<HostArg>,
    resolver: &dyn SubgraphResolver,
) -> (Vec<HostResult>, Vec<String>) {
    let mut host = RecordingHost::default();
    let results = vm_exec(image, args, &mut host, resolver, FUEL)
        .unwrap_or_else(|e| panic!("BIRC vm failed: {e}"));
    (results, host.lines)
}

// ---------------------------------------------------------------------------------------------
// rows
// ---------------------------------------------------------------------------------------------

struct RowPaths {
    name: String,
    dir: &'static str, // "accept" | "reject"
}

impl RowPaths {
    fn row(&self) -> PathBuf {
        corpus_dir()
            .join(self.dir)
            .join(format!("{}.row", self.name))
    }
    fn snapshot(&self) -> PathBuf {
        corpus_dir()
            .join(self.dir)
            .join(format!("{}.sexpr", self.name))
    }
}

struct Evaluated {
    paths: RowPaths,
    inputs: Vec<(String, String)>,
    committed_outputs: Option<Vec<(String, String)>>,
    outputs: Vec<(String, String)>,
    /// Source text the new artifacts were computed from (live fixture, else the snapshot).
    source: Option<String>,
    snapshot_stale: bool,
    source_changed: bool,
    reject_kind: Option<String>,
}

fn list_rows(dir: &'static str) -> Vec<RowPaths> {
    let mut names: Vec<String> = fs::read_dir(corpus_dir().join(dir))
        .unwrap_or_else(|e| panic!("read corpus dir {dir}: {e}"))
        .filter_map(|e| {
            let n = e.unwrap().file_name().into_string().unwrap();
            n.strip_suffix(".row").map(str::to_string)
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| RowPaths { name, dir })
        .collect()
}

fn read_source(paths: &RowPaths, kv: &KvFile) -> (Option<String>, Option<String>, bool) {
    // (effective source, snapshot text, snapshot stale)
    let snapshot = fs::read_to_string(paths.snapshot()).ok();
    if let Some(live) = kv.get("live_source") {
        let rel = live
            .strip_prefix("fixture:")
            .unwrap_or_else(|| panic!("live_source must be fixture:<file>, got {live:?}"));
        let text = fs::read_to_string(repo_root().join("tools/skill/fixtures").join(rel))
            .unwrap_or_else(|e| panic!("read fixture {rel}: {e}"));
        let stale = snapshot.as_deref() != Some(text.as_str());
        return (Some(text), snapshot, stale);
    }
    (snapshot.clone(), snapshot, false)
}

struct AcceptBuilt {
    committed: CommittedProgram,
    source: String,
}

fn evaluate_accept(
    paths: RowPaths,
    built: &mut BTreeMap<String, AcceptBuilt>,
    all: &BTreeMap<String, KvFile>,
) -> Evaluated {
    let kv = all[&paths.name].clone();
    let (source, _snapshot, snapshot_stale) = read_source(&paths, &kv);
    let source = source.unwrap_or_else(|| panic!("accept row {} has no source", paths.name));

    let mut named = Named::default();
    for dep in kv.all("dep") {
        let b = built
            .get(dep)
            .unwrap_or_else(|| panic!("dep {dep} of {} must be built first", paths.name));
        named.by_name.insert(dep.to_string(), b.committed.clone());
    }
    let program = parse_program_with_resolver(&source, Some(&named))
        .unwrap_or_else(|e| panic!("{}: parse: {e}", paths.name));
    let committed = canonicalize_and_hash(&program)
        .unwrap_or_else(|e| panic!("{}: accepted row must commit: {e:?}", paths.name));

    // The canonical bytes must decode back to the same program hash.
    let round = decode_and_verify_canonical(HASH_FORMAT_VERSION, &committed.canonical_bytes)
        .unwrap_or_else(|e| panic!("{}: canonical round trip: {e}", paths.name));
    assert_eq!(
        round.hash, committed.hash,
        "{}: round-trip hash",
        paths.name
    );

    let mut outputs = vec![
        ("source_blake3".to_string(), blake3_hex(source.as_bytes())),
        (
            "canonical_len".to_string(),
            committed.canonical_bytes.len().to_string(),
        ),
        ("canonical_hex".to_string(), hex(&committed.canonical_bytes)),
        ("hash".to_string(), hex(&committed.hash)),
        (
            "declared_effects".to_string(),
            format!("{:#x}", committed.program.declared_effects.bits()),
        ),
        (
            "derived_effects".to_string(),
            format!("{:#x}", committed.derived_effects.bits()),
        ),
    ];
    for line in kv.all("args") {
        let (results, lines) = run_interp(&committed, parse_args(line), &named);
        outputs.push(("result".to_string(), fmt_run(&results, &lines)));
    }

    let committed_outputs = fs::read_to_string(paths.row())
        .ok()
        .map(|t| KvFile::parse(&t).outputs())
        .filter(|o| !o.is_empty());
    let source_changed = committed_outputs
        .as_ref()
        .and_then(|o| o.iter().find(|(k, _)| k == "source_blake3"))
        .is_none_or(|(_, v)| *v != blake3_hex(source.as_bytes()));

    built.insert(
        paths.name.clone(),
        AcceptBuilt {
            committed,
            source: source.clone(),
        },
    );
    Evaluated {
        inputs: kv.inputs(),
        paths,
        committed_outputs,
        outputs,
        source: Some(source),
        snapshot_stale,
        source_changed,
        reject_kind: None,
    }
}

fn apply_mutation(bytes: &[u8], recipe: &str) -> Vec<u8> {
    let mut v = bytes.to_vec();
    let parts: Vec<&str> = recipe.split(':').collect();
    match parts.as_slice() {
        ["truncate", n] => {
            let n: usize = n.parse().expect("truncate count");
            v.truncate(v.len() - n);
        }
        ["truncate_to", n] => v.truncate(n.parse().expect("truncate_to len")),
        ["append", h] => v.extend_from_slice(&unhex(h)),
        ["xor", off, h] => {
            let off: usize = off.parse().expect("xor offset");
            v[off] ^= unhex(h)[0];
        }
        other => panic!("unknown mutate recipe {other:?}"),
    }
    v
}

fn evaluate_reject(
    paths: RowPaths,
    built: &BTreeMap<String, AcceptBuilt>,
    all: &BTreeMap<String, KvFile>,
) -> Evaluated {
    let kv = all[&paths.name].clone();
    let stage = kv.get("stage").expect("reject row needs stage");
    let mutate = kv.get("mutate");
    let (source, snapshot_stale) = match kv.get("base") {
        Some(base) => (
            built
                .get(base)
                .unwrap_or_else(|| panic!("{}: unknown base {base}", paths.name))
                .source
                .clone(),
            false,
        ),
        None => {
            let (s, _, stale) = read_source(&paths, &kv);
            (
                s.unwrap_or_else(|| panic!("{}: no source", paths.name)),
                stale,
            )
        }
    };
    let program = parse_program_with_resolver(&source, None)
        .unwrap_or_else(|e| panic!("{}: reject sources must parse: {e}", paths.name));

    let kind = match stage {
        "commit" => match canonicalize_and_hash(&program) {
            Ok(_) => panic!("{}: expected a commit-time rejection", paths.name),
            Err(e) => hash_kind(&e),
        },
        "decode" => {
            let committed = canonicalize_and_hash(&program)
                .unwrap_or_else(|e| panic!("{}: decode-stage base must commit: {e:?}", paths.name));
            let blob = match mutate {
                Some(m) => apply_mutation(&committed.canonical_bytes, m),
                None => committed.canonical_bytes.clone(),
            };
            match decode_and_verify_canonical(HASH_FORMAT_VERSION, &blob) {
                Ok(_) => panic!("{}: expected a decode-time rejection", paths.name),
                Err(e) => decode_kind(&e),
            }
        }
        other => panic!("{}: unknown stage {other}", paths.name),
    };

    let fingerprint = format!(
        "{source}\n--\nstage={stage}\nmutate={}\nbase={}",
        mutate.unwrap_or(""),
        kv.get("base").unwrap_or("")
    );
    let source_blake3 = blake3_hex(fingerprint.as_bytes());
    let outputs = vec![
        ("source_blake3".to_string(), source_blake3.clone()),
        ("variant_kind".to_string(), kind.clone()),
    ];
    let committed_outputs = fs::read_to_string(paths.row())
        .ok()
        .map(|t| KvFile::parse(&t).outputs())
        .filter(|o| !o.is_empty());
    let source_changed = committed_outputs
        .as_ref()
        .and_then(|o| o.iter().find(|(k, _)| k == "source_blake3"))
        .is_none_or(|(_, v)| *v != source_blake3);
    Evaluated {
        inputs: kv.inputs(),
        source: if kv.get("base").is_some() {
            None
        } else {
            Some(source)
        },
        paths,
        committed_outputs,
        outputs,
        snapshot_stale,
        source_changed,
        reject_kind: Some(kind),
    }
}

// ---------------------------------------------------------------------------------------------
// ten blake3_ref graphs
// ---------------------------------------------------------------------------------------------

fn blake3_outputs() -> Vec<(String, String)> {
    let g = blake3_ref_graph();
    let mut out = Vec::new();
    for name in BLAKE3_SUBGRAPH_NAMES {
        let h = g.named[name];
        let c = &g.closure[&h];
        assert_eq!(c.hash, h.0);
        let round = decode_and_verify_canonical(HASH_FORMAT_VERSION, &c.canonical_bytes)
            .unwrap_or_else(|e| panic!("blake3_ref {name} round trip: {e}"));
        assert_eq!(round.hash, c.hash);
        out.push((format!("{name}.hash"), hex(&c.hash)));
        out.push((
            format!("{name}.canonical_len"),
            c.canonical_bytes.len().to_string(),
        ));
        out.push((format!("{name}.canonical_hex"), hex(&c.canonical_bytes)));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// contract table
// ---------------------------------------------------------------------------------------------

fn put_u16(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&u16::try_from(v).expect("fits u16").to_le_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u16(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

/// The table's own type grammar, independent of `hash.rs`'s canonical encoding.
fn put_type(out: &mut Vec<u8>, ty: &Type) {
    match ty {
        Type::I64 => out.push(0),
        Type::Bool => out.push(1),
        Type::Str => out.push(2),
        Type::Bytes => out.push(3),
        Type::Buf => out.push(4),
        Type::Cap(r) => {
            out.push(5);
            put_str(out, &r.name());
        }
        Type::Sum(variants) => {
            out.push(6);
            put_u16(out, variants.len());
            for fields in variants {
                put_types(out, fields);
            }
        }
    }
}

fn put_types(out: &mut Vec<u8>, tys: &[Type]) {
    put_u16(out, tys.len());
    for t in tys {
        put_type(out, t);
    }
}

fn put_cap_law(out: &mut Vec<u8>, law: &CapLaw) {
    match law {
        CapLaw::Preserve => out.push(0),
        CapLaw::MintDerived { parent, child } => {
            out.push(1);
            put_str(out, &parent.name());
            put_type(out, child);
        }
        CapLaw::MintDerived2 { parent, children } => {
            out.push(2);
            put_str(out, &parent.name());
            put_str(out, &children[0].name());
            put_str(out, &children[1].name());
        }
        CapLaw::Destroy { target } => {
            out.push(3);
            put_str(out, &target.name());
        }
        CapLaw::Hand { keep, give } => {
            out.push(4);
            put_str(out, &keep.name());
            put_type(out, give);
        }
        CapLaw::DestroyTotal { target } => {
            out.push(5);
            put_str(out, &target.name());
        }
    }
}

/// One table entry: `kind u8, id str, name str, ...payload`. The key is `kind + id`.
fn table_entries() -> Vec<Vec<u8>> {
    let mut entries = Vec::new();
    let head = |kind: u8, id: &str, name: &str| {
        let mut e = vec![kind];
        put_str(&mut e, id);
        put_str(&mut e, name);
        e
    };

    for id in BedrockId::ALL {
        let mut e = head(0, id.contract_id(), id.name());
        put_types(&mut e, &id.input_types());
        put_types(&mut e, &id.output_types());
        e.extend_from_slice(&id.effect().bits().to_le_bytes());
        put_cap_law(&mut e, &id.cap_law());
        entries.push(e);
    }
    for op in PeriphOp::ALL {
        // Instance 0 is the representative: the instance only parameterizes the cap type.
        let mut e = head(1, op.contract_id(), op.name());
        e.push(op.wire_code());
        put_types(&mut e, &op.input_types(0));
        put_types(&mut e, &op.output_types(0));
        e.extend_from_slice(&op.effect().bits().to_le_bytes());
        put_cap_law(&mut e, &op.cap_law());
        entries.push(e);
    }
    // Typed channels are parametric in T. A copy message and a linear message exercise both
    // branches of the contract (bool/errno versus the two-arm linear sum).
    let msgs: [(&str, Type); 2] = [
        ("copy:i64", Type::I64),
        ("linear:cap_tx", Type::Cap(ResourceId::Tx)),
    ];
    for (label, msg) in &msgs {
        for op in ChanTypedOp::ALL_KINDS {
            let id = chan_typed_contract_id(op, msg);
            let mut e = head(2, &id, op.name());
            put_str(&mut e, label);
            e.push(u8::try_from(op.index()).expect("op index"));
            put_u16(&mut e, op.static_words());
            put_types(&mut e, &chan_typed_input_types(op, msg));
            put_types(&mut e, &chan_typed_output_types(op, msg));
            e.extend_from_slice(&op.effect().bits().to_le_bytes());
            put_cap_law(&mut e, &chan_typed_cap_law(op, msg));
            entries.push(e);
        }
    }
    for op in PrimOp::ALL {
        let mut e = head(3, op.name(), op.name());
        e.push(op.wire_code());
        put_types(&mut e, op.input_types());
        put_types(&mut e, op.output_types());
        e.push(u8::from(op.is_pure()));
        entries.push(e);
    }
    entries
}

fn contract_table_blob() -> Vec<u8> {
    let entries = table_entries();
    let mut blob = CONTRACT_TABLE_FORMAT.to_vec();
    blob.extend_from_slice(&u32::try_from(entries.len()).unwrap().to_le_bytes());
    for e in &entries {
        blob.extend_from_slice(&u32::try_from(e.len()).unwrap().to_le_bytes());
        blob.extend_from_slice(e);
    }
    blob
}

/// Splits a blob into `(key, whole entry)`; the key is `kind + id string`.
fn split_table(blob: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    assert_eq!(&blob[..4], CONTRACT_TABLE_FORMAT, "contract table magic");
    let count = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let mut pos = 8;
    let mut out = Vec::new();
    for _ in 0..count {
        let len = u32::from_le_bytes(blob[pos..pos + 4].try_into().unwrap()) as usize;
        let body = blob[pos + 4..pos + 4 + len].to_vec();
        let idlen = u16::from_le_bytes(body[1..3].try_into().unwrap()) as usize;
        let mut key = body[..3 + idlen].to_vec();
        // Typed-channel ids already embed T's hash; the label disambiguates nothing further.
        key.truncate(3 + idlen);
        out.push((key, body));
        pos += 4 + len;
    }
    assert_eq!(pos, blob.len(), "contract table trailing bytes");
    out
}

fn table_outputs(blob: &[u8]) -> Vec<(String, String)> {
    let entries = split_table(blob);
    let mut per_kind = [0usize; 4];
    for (k, _) in &entries {
        per_kind[k[0] as usize] += 1;
    }
    vec![
        ("blake3".to_string(), blake3_hex(blob)),
        ("bytes".to_string(), blob.len().to_string()),
        ("entries".to_string(), entries.len().to_string()),
        ("bedrock_entries".to_string(), per_kind[0].to_string()),
        ("periph_entries".to_string(), per_kind[1].to_string()),
        ("chan_typed_entries".to_string(), per_kind[2].to_string()),
        ("primop_entries".to_string(), per_kind[3].to_string()),
    ]
}

/// Bless may regenerate the table without a header change only if every committed entry is
/// still present, byte for byte (a new contract adds entries; it never edits one).
fn table_is_additive(old: &[u8], new: &[u8]) -> Result<(), String> {
    let new_map: BTreeMap<Vec<u8>, Vec<u8>> = split_table(new).into_iter().collect();
    for (key, body) in split_table(old) {
        let name_len = u16::from_le_bytes(key[1..3].try_into().unwrap()) as usize;
        let id = String::from_utf8_lossy(&key[3..3 + name_len]).into_owned();
        match new_map.get(&key) {
            None => return Err(format!("committed contract entry {id} was removed")),
            Some(b) if *b != body => {
                return Err(format!("committed contract entry {id} changed"));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// the oracle
// ---------------------------------------------------------------------------------------------

struct Write {
    path: PathBuf,
    bytes: Vec<u8>,
}

#[test]
fn bootstrap_oracle() {
    let bless = bless_requested();
    let mut problems: Vec<String> = Vec::new();
    let mut refusals: Vec<String> = Vec::new();
    let mut writes: Vec<Write> = Vec::new();

    // ---- rows -----------------------------------------------------------------------------
    let accept_paths = list_rows("accept");
    let reject_paths = list_rows("reject");
    let mut all_kv: BTreeMap<String, KvFile> = BTreeMap::new();
    for p in accept_paths.iter().chain(reject_paths.iter()) {
        let text = fs::read_to_string(p.row()).unwrap();
        all_kv.insert(p.name.clone(), KvFile::parse(&text));
    }
    assert!(
        accept_paths
            .iter()
            .all(|p| !reject_paths.iter().any(|r| r.name == p.name)),
        "row names must be unique across accept/ and reject/"
    );

    // Order accepted rows so deps come first.
    let mut ordered: Vec<RowPaths> = Vec::new();
    let mut remaining: Vec<RowPaths> = accept_paths;
    while !remaining.is_empty() {
        let placed: BTreeSet<String> = ordered.iter().map(|p| p.name.clone()).collect();
        let (ready, rest): (Vec<_>, Vec<_>) = remaining.into_iter().partition(|p| {
            all_kv[&p.name]
                .all("dep")
                .iter()
                .all(|d| placed.contains(*d))
        });
        assert!(!ready.is_empty(), "dependency cycle among accept rows");
        ordered.extend(ready);
        remaining = rest;
    }

    let mut built: BTreeMap<String, AcceptBuilt> = BTreeMap::new();
    let mut evaluated: Vec<Evaluated> = Vec::new();
    for p in ordered {
        evaluated.push(evaluate_accept(p, &mut built, &all_kv));
    }
    for p in reject_paths {
        evaluated.push(evaluate_reject(p, &built, &all_kv));
    }

    // Plan-required reject coverage.
    let kinds: BTreeSet<String> = evaluated
        .iter()
        .filter_map(|e| e.reject_kind.clone())
        .collect();
    for want in REQUIRED_REJECT_KINDS {
        if !kinds.contains(want) {
            problems.push(format!("no reject row covers required kind {want}"));
        }
    }

    // ---- BIRC: every accepted row compiles, decodes, and runs to the interpreter's results --
    let mut birc_header: Option<(String, u8)> = None;
    for e in evaluated.iter().filter(|e| e.reject_kind.is_none()) {
        let name = &e.paths.name;
        let committed = &built[name].committed;
        let mut named = Named::default();
        for dep in all_kv[name].all("dep") {
            named
                .by_name
                .insert(dep.to_string(), built[dep].committed.clone());
        }
        let image = compile_to_bytecode(committed);
        let hdr = birc_header_of(&image);
        match &birc_header {
            None => birc_header = Some(hdr),
            Some(h) => assert_eq!(*h, hdr, "BIRC header differs between images"),
        }
        let decoded = BytecodeImage::from_bytes(&image.to_bytes())
            .unwrap_or_else(|er| panic!("{name}: BIRC decode of own image: {er}"));
        assert_eq!(
            decoded, image,
            "{name}: BIRC to_bytes/from_bytes round trip"
        );
        for (i, line) in all_kv[name].all("args").into_iter().enumerate() {
            let (r_i, l_i) = run_interp(committed, parse_args(line), &named);
            let (r_b, l_b) = run_birc(&decoded, parse_args(line), &named);
            if (r_i.clone(), l_i.clone()) != (r_b.clone(), l_b.clone()) {
                problems.push(format!(
                    "{name}: BIRC run {i} disagrees with the interpreter\n    interp: {}\n    birc:   {}",
                    fmt_run(&r_i, &l_i),
                    fmt_run(&r_b, &l_b)
                ));
            }
        }
    }
    let (birc_magic, birc_version) = birc_header.expect("at least one accepted row");

    // ---- header ---------------------------------------------------------------------------
    let header_path = corpus_dir().join("HEADER");
    let header_text = expected_header(&birc_magic, birc_version);
    let committed_header = fs::read_to_string(&header_path).ok();
    let header_changed = committed_header.as_deref() != Some(header_text.as_str());
    if header_changed {
        problems.push(format!(
            "corpus HEADER differs from the compiler's constants\n  committed:\n{}\n  actual:\n{}",
            indent(committed_header.as_deref().unwrap_or("(missing)")),
            indent(&header_text)
        ));
        writes.push(Write {
            path: header_path,
            bytes: header_text.clone().into_bytes(),
        });
    }

    // ---- row diffs ------------------------------------------------------------------------
    let mut regenerated_rows: BTreeSet<String> = BTreeSet::new();
    for e in &evaluated {
        let name = &e.paths.name;
        let differs = e.committed_outputs.as_ref() != Some(&e.outputs) || e.snapshot_stale;
        if !differs {
            continue;
        }
        let diff = match &e.committed_outputs {
            Some(old) => diff_outputs(old, &e.outputs),
            None => vec!["  (new row: no committed artifacts)".to_string()],
        };
        let mut msg = format!("row {}/{name}", e.paths.dir);
        if e.snapshot_stale {
            msg.push_str(" [live fixture differs from the corpus copy]");
        }
        msg.push('\n');
        msg.push_str(&diff.join("\n"));
        problems.push(msg.clone());

        let allowed = header_changed || e.source_changed;
        if allowed {
            regenerated_rows.insert(name.clone());
            writes.push(Write {
                path: e.paths.row(),
                bytes: render_row(&e.inputs, &e.outputs).into_bytes(),
            });
            if let (Some(src), true) =
                (&e.source, e.snapshot_stale || e.committed_outputs.is_none())
            {
                writes.push(Write {
                    path: e.paths.snapshot(),
                    bytes: src.clone().into_bytes(),
                });
            }
        } else {
            refusals.push(format!(
                "row {}/{name}: artifacts would change but the header and the row's source are unchanged\n{}",
                e.paths.dir,
                diff.join("\n")
            ));
        }
    }

    // ---- blake3_ref -----------------------------------------------------------------------
    let b3_path = corpus_dir().join("blake3_ref.row");
    let b3_out = blake3_outputs();
    let b3_old = fs::read_to_string(&b3_path)
        .ok()
        .map(|t| KvFile::parse(&t).outputs());
    if b3_old.as_ref() != Some(&b3_out) {
        let diff = match &b3_old {
            Some(old) => diff_outputs(old, &b3_out),
            None => vec!["  (new: no committed artifacts)".to_string()],
        };
        problems.push(format!("blake3_ref closure\n{}", diff.join("\n")));
        if header_changed || b3_old.is_none() {
            writes.push(Write {
                path: b3_path,
                bytes: render_row(&[("kind".into(), "blake3_ref".into())], &b3_out).into_bytes(),
            });
        } else {
            refusals.push(format!(
                "blake3_ref closure: frozen bytes would change with an unchanged header\n{}",
                diff.join("\n")
            ));
        }
    }

    // ---- contract table -------------------------------------------------------------------
    let table_bin = corpus_dir().join("contract_table.bin");
    let table_row = corpus_dir().join("contract_table.row");
    let table_new = contract_table_blob();
    let table_out = table_outputs(&table_new);
    let table_old = fs::read(&table_bin).ok();
    let table_old_out = fs::read_to_string(&table_row)
        .ok()
        .map(|t| KvFile::parse(&t).outputs());
    if table_old.as_deref() != Some(table_new.as_slice())
        || table_old_out.as_ref() != Some(&table_out)
    {
        let diff = match &table_old_out {
            Some(old) => diff_outputs(old, &table_out),
            None => vec!["  (new: no committed table)".to_string()],
        };
        problems.push(format!("contract table\n{}", diff.join("\n")));
        let verdict = match &table_old {
            None => Ok(()),
            Some(_) if header_changed => Ok(()),
            Some(old) => table_is_additive(old, &table_new),
        };
        match verdict {
            Ok(()) => {
                writes.push(Write {
                    path: table_bin,
                    bytes: table_new.clone(),
                });
                writes.push(Write {
                    path: table_row,
                    bytes: render_row(&[("kind".into(), "contract_table".into())], &table_out)
                        .into_bytes(),
                });
            }
            Err(why) => refusals.push(format!(
                "contract table: {why}; only additions (or a header change) may be blessed\n{}",
                diff.join("\n")
            )),
        }
    }

    // ---- BIRC golden decode fixtures --------------------------------------------------------
    for name in BIRC_GOLDENS {
        let path = corpus_dir().join("birc").join(format!("{name}.birc"));
        let committed = &built[name].committed;
        let mut named = Named::default();
        for dep in all_kv[name].all("dep") {
            named
                .by_name
                .insert(dep.to_string(), built[dep].committed.clone());
        }
        let regen = || compile_to_bytecode(committed).to_bytes();
        let Ok(bytes) = fs::read(&path) else {
            problems.push(format!("birc golden {name}: missing"));
            writes.push(Write {
                path,
                bytes: regen(),
            });
            continue;
        };
        let mut stale = false;
        if bytes.len() < 5 || &bytes[..4] != birc_magic.as_bytes() || bytes[4] != birc_version {
            problems.push(format!(
                "birc golden {name}: magic/version differs from the header ({birc_magic} v{birc_version})"
            ));
            stale = true;
        }
        match BytecodeImage::from_bytes(&bytes) {
            Err(e) => {
                problems.push(format!("birc golden {name}: no longer decodes: {e}"));
                stale = true;
            }
            Ok(image) => {
                if image.core_hash.0 != committed.hash {
                    problems.push(format!(
                        "birc golden {name}: core_hash {} != row hash {}",
                        image.core_hash.to_hex(),
                        hex(&committed.hash)
                    ));
                    stale = true;
                } else {
                    for (i, line) in all_kv[name].all("args").into_iter().enumerate() {
                        let (r, l) = run_birc(&image, parse_args(line), &named);
                        let got = fmt_run(&r, &l);
                        let want = &e_result(&evaluated, name)[i];
                        if &got != want {
                            problems.push(format!(
                                "birc golden {name}: run {i} result drifted\n    pinned: {want}\n    actual: {got}"
                            ));
                            stale = true;
                        }
                    }
                }
            }
        }
        if stale {
            if header_changed || regenerated_rows.contains(name) {
                writes.push(Write {
                    path,
                    bytes: regen(),
                });
            } else {
                refusals.push(format!(
                    "birc golden {name}: would regenerate but the header and the row are unchanged"
                ));
            }
        }
    }

    // ---- report ---------------------------------------------------------------------------
    if bless {
        say("== BINARIC_BLESS ==");
        say("reject variant kinds (a rename shows up here):");
        for e in &evaluated {
            if let Some(k) = &e.reject_kind {
                let old = e
                    .committed_outputs
                    .as_ref()
                    .and_then(|o| o.iter().find(|(k, _)| k == "variant_kind"))
                    .map_or("(new)", |(_, v)| v.as_str());
                let mark = if old == k { "" } else { "   <-- CHANGED" };
                say(&format!("  {:<28} {k}{mark}  (was {old})", e.paths.name));
            }
        }
        if !refusals.is_empty() {
            let mut msg = String::from(
                "bless refused: the corpus may only be regenerated when (a) HASH_FORMAT_VERSION, the domain tag, or the BIRC magic/version differs from tools/bootstrap/corpus/HEADER, or (b) a row's .sexpr source changed. Nothing was written.\n",
            );
            msg.push_str(&refusals.join("\n"));
            panic!("{msg}");
        }
        if writes.is_empty() {
            say("nothing to bless: the corpus already matches.");
        }
        for w in &writes {
            if let Some(dir) = w.path.parent() {
                fs::create_dir_all(dir).unwrap();
            }
            fs::write(&w.path, &w.bytes).unwrap();
            say(&format!(
                "wrote {}",
                w.path
                    .strip_prefix(repo_root())
                    .unwrap_or(&w.path)
                    .display()
            ));
        }
        if header_changed {
            say("header changed: all rows regenerated.");
        }
        say("== done; re-run without BINARIC_BLESS to verify ==");
        return;
    }

    if !problems.is_empty() {
        let mut msg = String::from(
            "bootstrap oracle: the frozen corpus no longer matches what the compiler produces.\n",
        );
        msg.push_str(&problems.join("\n"));
        msg.push_str(
            "\n\nIf this is an intended change, see tools/bootstrap/README.md. Bless is accepted only for a HASH_FORMAT_VERSION / domain tag / BIRC change, or an edited .sexpr source: BINARIC_BLESS=1 cargo test --test bootstrap_oracle",
        );
        panic!("{msg}");
    }
}

fn e_result(evaluated: &[Evaluated], name: &str) -> Vec<String> {
    evaluated
        .iter()
        .find(|e| e.paths.name == name)
        .expect("row")
        .outputs
        .iter()
        .filter(|(k, _)| k == "result")
        .map(|(_, v)| v.clone())
        .collect()
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------------------------
// mutation row
// ---------------------------------------------------------------------------------------------

/// Every one-byte mutation of a canonical blob is a `DecodeError`, or decodes to a program whose
/// hash differs from the original's. Exhaustive over every position, two xor masks.
#[test]
fn one_byte_mutation_is_rejected_or_rehashed() {
    for name in ["write_hi", "par_pure"] {
        let src =
            fs::read_to_string(corpus_dir().join("accept").join(format!("{name}.sexpr"))).unwrap();
        let program = parse_program_with_resolver(&src, None).unwrap();
        let committed = canonicalize_and_hash(&program).unwrap();
        let bytes = committed.canonical_bytes.clone();
        let (mut errors, mut rehashed) = (0usize, 0usize);
        for pos in 0..bytes.len() {
            for mask in [0x01u8, 0xff] {
                let mut m = bytes.clone();
                m[pos] ^= mask;
                match decode_and_verify_canonical(HASH_FORMAT_VERSION, &m) {
                    Err(_) => errors += 1,
                    Ok(c) => {
                        assert_ne!(
                            c.hash, committed.hash,
                            "{name}: mutation at {pos} (^{mask:#x}) decoded to the SAME hash"
                        );
                        rehashed += 1;
                    }
                }
            }
        }
        assert_eq!(errors + rehashed, bytes.len() * 2);
        assert!(errors > 0, "{name}: expected some mutations to be rejected");
    }
}
