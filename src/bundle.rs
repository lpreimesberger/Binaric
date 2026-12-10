use crate::hash::{decode_and_verify_canonical, CommittedProgram, DecodeError, HASH_FORMAT_VERSION};
use crate::interp::SubgraphResolver;
use crate::ir::{EffectMask, NodeKind, SubgraphHash, Type};
use crate::store::{Manifest, Store, StoreError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

pub const BUNDLE_MAGIC: [u8; 8] = *b"BINARIC\0";
pub const BUNDLE_VERSION: u16 = 1;
pub const BUNDLE_ID_DOMAIN: &[u8] = b"binaric-bundle-v1";

pub const SEC_ROOTS: u16 = 0x0001;
pub const SEC_INDEX: u16 = 0x0002;
pub const SEC_OBJECTS: u16 = 0x0003;
pub const SEC_IMPORTS: u16 = 0x0004;

pub const SEC_NAMES: u16 = 0x8001;
pub const SEC_SIGNATURES: u16 = 0x8002;
pub const SEC_BUILDS: u16 = 0x8003;
pub const SEC_META: u16 = 0x8004;

pub const SIG_ALG_ED25519: u16 = 1;
pub const SIG_ALG_ML_DSA_87: u16 = 2;

const MAX_SECTIONS: usize = 64;
const MAX_BUNDLE_STRING_LEN: usize = 64 * 1024;
const MAX_BUNDLE_SIG_BYTES: usize = 64 * 1024;

pub fn is_bundle_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= BUNDLE_MAGIC.len() && bytes[..BUNDLE_MAGIC.len()] == BUNDLE_MAGIC
}

pub fn is_critical_section(kind: u16) -> bool {
    (kind & 0x8000) == 0
}

fn section_label(kind: u16) -> String {
    match kind {
        SEC_ROOTS => "roots".to_string(),
        SEC_INDEX => "index".to_string(),
        SEC_OBJECTS => "objects".to_string(),
        SEC_IMPORTS => "imports".to_string(),
        SEC_NAMES => "names".to_string(),
        SEC_SIGNATURES => "signatures".to_string(),
        SEC_BUILDS => "builds".to_string(),
        SEC_META => "meta".to_string(),
        other => format!("0x{other:04x}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootImports {
    pub contracts: Vec<String>,
    pub entry_caps: Vec<String>,
    pub effects: EffectMask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleRoot {
    pub name: String,
    pub hash: SubgraphHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleNameEntry {
    pub name: String,
    pub hash: SubgraphHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleIndexEntry {
    pub hash: SubgraphHash,
    pub offset: u64,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSignature {
    pub alg: u16,
    pub pubkey: Vec<u8>,
    pub sig: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub objects_imported: usize,
    pub roots_mapped: BTreeMap<String, SubgraphHash>,
    pub names_mapped: BTreeMap<String, SubgraphHash>,
    pub skipped_identical: Vec<String>,
    pub namespaced: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInspectRoot {
    pub name: String,
    pub hash: SubgraphHash,
    pub imports: RootImports,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInspectReport {
    pub bundle_id: String,
    pub bundle_version: u16,
    pub hash_version: u32,
    pub file_bytes: usize,
    pub object_count: usize,
    pub objects_bytes: usize,
    pub roots: Vec<BundleInspectRoot>,
    pub names: Vec<BundleNameEntry>,
    pub sidecars_present: Vec<String>,
    pub signature_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub meta: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("invalid bundle magic (expected BINARIC\\0)")]
    InvalidMagic,
    #[error("unsupported bundle version {found} (expected {expected})")]
    UnsupportedBundleVersion { found: u16, expected: u16 },
    #[error("unsupported hash_version {found} in bundle (expected {expected})")]
    UnsupportedHashVersion { found: u32, expected: u32 },
    #[error("container hygiene error: {0}")]
    Hygiene(String),
    #[error("unknown critical section 0x{0:04x}")]
    UnknownCriticalSection(u16),
    #[error("missing critical section {0}")]
    MissingCriticalSection(&'static str),
    #[error("object hash mismatch for #{hash}")]
    HashMismatch { hash: String },
    #[error("failed decoding object #{hash}: {source}")]
    ObjectDecode { hash: String, source: DecodeError },
    #[error("missing callee object #{target} referenced by #{caller}")]
    MissingCallee { caller: String, target: String },
    #[error("link mismatch in #{caller} calling #{target}: {reason}")]
    LinkMismatch {
        caller: String,
        target: String,
        reason: String,
    },
    #[error("call cycle detected involving #{0}")]
    CallCycle(String),
    #[error("unreachable object #{0} not reachable from ROOTS")]
    UnreachableObject(String),
    #[error("IMPORTS section mismatch against recomputed closure imports")]
    ImportsMismatch,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

/// Computes canonical `IMPORTS` (contracts, entry caps in signature order with multiplicity,
/// and least-privilege effect mask) for `root` across its transitive call closure.
pub fn derive_root_imports(
    root: &CommittedProgram,
    resolver: &dyn SubgraphResolver,
) -> Result<RootImports, String> {
    let root_hash = SubgraphHash(root.hash);
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut contracts = BTreeSet::new();
    let mut effects = EffectMask::PURE;

    visited.insert(root_hash);
    queue.push_back(root_hash);

    while let Some(curr) = queue.pop_front() {
        let owned: CommittedProgram;
        let prog = if curr == root_hash {
            root
        } else {
            owned = resolver.resolve(curr).map_err(|e| {
                format!("failed to resolve callee #{}: {e}", curr.to_hex())
            })?;
            if owned.hash != curr.0 {
                return Err(format!(
                    "callee hash mismatch: expected #{}, got #{}",
                    curr.to_hex(),
                    owned.hash_hex()
                ));
            }
            &owned
        };
        for node in prog.program.nodes.values() {
            match &node.kind {
                NodeKind::BedrockCall(id) => {
                    contracts.insert(id.contract_id().to_string());
                    effects = effects.union(id.effect());
                }
                NodeKind::Call { target, .. } => {
                    if visited.insert(*target) {
                        queue.push_back(*target);
                    }
                }
                _ => {}
            }
        }
    }

    let entry_caps = entry_caps_from_program(root);

    Ok(RootImports {
        contracts: contracts.into_iter().collect(),
        entry_caps,
        effects,
    })
}

pub fn derive_root_imports_from_map(
    root_hash: SubgraphHash,
    objects: &BTreeMap<SubgraphHash, CommittedProgram>,
) -> Result<RootImports, String> {
    let root = objects
        .get(&root_hash)
        .ok_or_else(|| format!("missing root object #{}", root_hash.to_hex()))?;
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut contracts = BTreeSet::new();
    let mut effects = EffectMask::PURE;

    visited.insert(root_hash);
    queue.push_back(root_hash);

    while let Some(curr) = queue.pop_front() {
        let prog = objects
            .get(&curr)
            .ok_or_else(|| format!("missing object #{}", curr.to_hex()))?;
        for node in prog.program.nodes.values() {
            match &node.kind {
                NodeKind::BedrockCall(id) => {
                    contracts.insert(id.contract_id().to_string());
                    effects = effects.union(id.effect());
                }
                NodeKind::Call { target, .. } => {
                    if visited.insert(*target) {
                        queue.push_back(*target);
                    }
                }
                _ => {}
            }
        }
    }

    Ok(RootImports {
        contracts: contracts.into_iter().collect(),
        entry_caps: entry_caps_from_program(root),
        effects,
    })
}

fn entry_caps_from_program(prog: &CommittedProgram) -> Vec<String> {
    prog.program
        .regions
        .get(&prog.program.body)
        .map(|body| {
            body.args
                .iter()
                .filter_map(|ty| match ty {
                    Type::Cap(res) => Some(res.name().to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn encode_imports_section(imports: &[RootImports]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(imports.len() as u32).to_le_bytes());
    for imp in imports {
        out.extend_from_slice(&(imp.contracts.len() as u32).to_le_bytes());
        for c in &imp.contracts {
            out.extend_from_slice(&(c.len() as u32).to_le_bytes());
            out.extend_from_slice(c.as_bytes());
        }
        out.extend_from_slice(&(imp.entry_caps.len() as u32).to_le_bytes());
        for cap in &imp.entry_caps {
            out.extend_from_slice(&(cap.len() as u32).to_le_bytes());
            out.extend_from_slice(cap.as_bytes());
        }
        out.extend_from_slice(&imp.effects.bits().to_le_bytes());
    }
    out
}

fn encode_name_hash_section(entries: &[(String, SubgraphHash)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (name, hash) in entries {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&hash.0);
    }
    out
}

struct SecCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SecCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], BundleError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| BundleError::Hygiene("unexpected end of section".to_string()))?;
        if end > self.buf.len() {
            return Err(BundleError::Hygiene("unexpected end of section".to_string()));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u16(&mut self) -> Result<u16, BundleError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, BundleError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, BundleError> {
        let s = self.read_slice(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_hash(&mut self) -> Result<SubgraphHash, BundleError> {
        let s = self.read_slice(32)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(s);
        Ok(SubgraphHash(h))
    }

    fn read_nonempty_name(&mut self) -> Result<String, BundleError> {
        let len = self.read_u32()? as usize;
        if len == 0 {
            return Err(BundleError::Hygiene("empty name entry".to_string()));
        }
        if len > MAX_BUNDLE_STRING_LEN || len > self.remaining() {
            return Err(BundleError::Hygiene(format!(
                "invalid name length {len}"
            )));
        }
        let raw = self.read_slice(len)?;
        std::str::from_utf8(raw)
            .map(str::to_string)
            .map_err(|_| BundleError::Hygiene("invalid UTF-8 name entry".to_string()))
    }
}

fn parse_name_hash_section(
    bytes: &[u8],
    section_name: &'static str,
    require_non_empty: bool,
) -> Result<Vec<(String, SubgraphHash)>, BundleError> {
    let mut cur = SecCursor::new(bytes);
    let count = cur.read_u32()? as usize;
    if require_non_empty && count == 0 {
        return Err(BundleError::Hygiene(format!(
            "{section_name} must contain at least one entry"
        )));
    }
    // Min size per entry: 4 (len) + 1 (char) + 32 (hash) = 37 bytes.
    if count.saturating_mul(37) > cur.remaining() {
        return Err(BundleError::Hygiene(format!(
            "{section_name} count {count} exceeds section length"
        )));
    }
    let mut out = Vec::with_capacity(count);
    let mut prev: Option<String> = None;
    for _ in 0..count {
        let name = cur.read_nonempty_name()?;
        let hash = cur.read_hash()?;
        if let Some(ref p) = prev {
            if name.as_bytes() <= p.as_bytes() {
                return Err(BundleError::Hygiene(format!(
                    "{section_name} entries not strictly sorted and unique ('{name}' after '{p}')"
                )));
            }
        }
        prev = Some(name.clone());
        out.push((name, hash));
    }
    if cur.remaining() != 0 {
        return Err(BundleError::Hygiene(format!(
            "trailing {} byte(s) in {section_name}",
            cur.remaining()
        )));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct Bundle {
    pub bundle_version: u16,
    pub hash_version: u32,
    pub bundle_id: [u8; 32],
    pub roots: Vec<BundleRoot>,
    pub index: Vec<BundleIndexEntry>,
    pub objects: BTreeMap<SubgraphHash, CommittedProgram>,
    pub imports: Vec<(String, RootImports)>,
    pub names: Vec<BundleNameEntry>,
    pub signatures: Vec<BundleSignature>,
    pub meta: Option<String>,
    pub sidecars_present: Vec<String>,
    pub raw_bytes_len: usize,
}

impl Bundle {
    pub fn bundle_id_hex(&self) -> String {
        self.bundle_id.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn signature_status(&self) -> &'static str {
        if self.signatures.is_empty() {
            "unsigned"
        } else {
            "signature present, not verified (treated as unsigned)"
        }
    }

    pub fn is_verified_signed(&self) -> bool {
        false
    }

    pub fn serialize(
        roots: &[(String, SubgraphHash)],
        objects: &BTreeMap<SubgraphHash, CommittedProgram>,
        names: Option<&[(String, SubgraphHash)]>,
        meta: Option<&str>,
    ) -> Result<Vec<u8>, BundleError> {
        Self::serialize_with_sections(roots, objects, names, meta, &[])
    }

    fn serialize_with_sections(
        roots: &[(String, SubgraphHash)],
        objects: &BTreeMap<SubgraphHash, CommittedProgram>,
        names: Option<&[(String, SubgraphHash)]>,
        meta: Option<&str>,
        extra_ancillary: &[(u16, Vec<u8>)],
    ) -> Result<Vec<u8>, BundleError> {
        if roots.is_empty() {
            return Err(BundleError::InvalidArgument(
                "bundle requires at least one root".to_string(),
            ));
        }

        let mut sorted_roots = roots.to_vec();
        sorted_roots.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        for w in sorted_roots.windows(2) {
            if w[0].0 == w[1].0 {
                return Err(BundleError::InvalidArgument(format!(
                    "duplicate root name '{}'",
                    w[0].0
                )));
            }
        }
        for (name, h) in &sorted_roots {
            if name.is_empty() {
                return Err(BundleError::InvalidArgument(
                    "empty root name".to_string(),
                ));
            }
            if !objects.contains_key(h) {
                return Err(BundleError::UnreachableObject(h.to_hex()));
            }
        }
        let root_name_set: BTreeSet<&str> = sorted_roots.iter().map(|(n, _)| n.as_str()).collect();

        // Build canonical INDEX + OBJECTS (already sorted ascending by SubgraphHash because BTreeMap).
        let mut index_bytes = Vec::new();
        index_bytes.extend_from_slice(&(objects.len() as u32).to_le_bytes());
        let mut objects_bytes = Vec::new();
        let entries_vec: Vec<(&SubgraphHash, &CommittedProgram)> = objects.iter().collect();
        for (idx, (&hash, prog)) in entries_vec.iter().enumerate() {
            if prog.hash != hash.0 {
                return Err(BundleError::HashMismatch {
                    hash: hash.to_hex(),
                });
            }
            let offset = objects_bytes.len() as u64;
            let len = u32::try_from(prog.canonical_bytes.len())
                .map_err(|_| BundleError::Hygiene("object exceeds u32 length".to_string()))?;
            index_bytes.extend_from_slice(&hash.0);
            index_bytes.extend_from_slice(&offset.to_le_bytes());
            index_bytes.extend_from_slice(&len.to_le_bytes());

            objects_bytes.extend_from_slice(&prog.canonical_bytes);
            if idx + 1 < entries_vec.len() {
                let pad = (8 - (prog.canonical_bytes.len() % 8)) % 8;
                objects_bytes.extend(std::iter::repeat_n(0u8, pad));
            }
        }

        let roots_bytes = encode_name_hash_section(&sorted_roots);

        let mut derived_imports = Vec::with_capacity(sorted_roots.len());
        for (_, root_hash) in &sorted_roots {
            let imp = derive_root_imports_from_map(*root_hash, objects)
                .map_err(BundleError::InvalidArgument)?;
            derived_imports.push(imp);
        }
        let imports_bytes = encode_imports_section(&derived_imports);

        let mut sections: Vec<(u16, Vec<u8>)> = vec![
            (SEC_ROOTS, roots_bytes),
            (SEC_INDEX, index_bytes),
            (SEC_OBJECTS, objects_bytes),
            (SEC_IMPORTS, imports_bytes),
        ];

        if let Some(raw_names) = names {
            let mut sorted_names: Vec<(String, SubgraphHash)> = raw_names
                .iter()
                .filter(|(n, _)| !root_name_set.contains(n.as_str()))
                .cloned()
                .collect();
            sorted_names.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            for w in sorted_names.windows(2) {
                if w[0].0 == w[1].0 {
                    return Err(BundleError::InvalidArgument(format!(
                        "duplicate name '{}'",
                        w[0].0
                    )));
                }
            }
            for (name, h) in &sorted_names {
                if name.is_empty() {
                    return Err(BundleError::InvalidArgument("empty name".to_string()));
                }
                if !objects.contains_key(h) {
                    return Err(BundleError::Hygiene(format!(
                        "name '{name}' references hash #{} outside closure",
                        h.to_hex()
                    )));
                }
            }
            if !sorted_names.is_empty() {
                sections.push((SEC_NAMES, encode_name_hash_section(&sorted_names)));
            }
        }

        if let Some(meta_text) = meta {
            sections.push((SEC_META, meta_text.as_bytes().to_vec()));
        }

        for (kind, payload) in extra_ancillary {
            if is_critical_section(*kind) {
                return Err(BundleError::InvalidArgument(format!(
                    "extra_ancillary section 0x{kind:04x} must have high bit 0x8000 set"
                )));
            }
            sections.push((*kind, payload.clone()));
        }

        let section_count = u16::try_from(sections.len())
            .map_err(|_| BundleError::Hygiene("too many sections".to_string()))?;
        let header_len = 16usize + (sections.len() * 18);

        let mut out = Vec::new();
        out.extend_from_slice(&BUNDLE_MAGIC);
        out.extend_from_slice(&BUNDLE_VERSION.to_le_bytes());
        out.extend_from_slice(&HASH_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&section_count.to_le_bytes());

        let mut cursor = header_len as u64;
        for (kind, payload) in &sections {
            let len = payload.len() as u64;
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&cursor.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            cursor = cursor
                .checked_add(len)
                .ok_or_else(|| BundleError::Hygiene("bundle size overflow".to_string()))?;
        }
        for (_, payload) in &sections {
            out.extend_from_slice(payload);
        }

        // Self-verify every serialized bundle before returning.
        Self::from_bytes(&out)?;
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BundleError> {
        // Step 1: Header (magic, bundle_version, hash_version).
        if bytes.len() < 16 || bytes[..8] != BUNDLE_MAGIC {
            return Err(BundleError::InvalidMagic);
        }
        let bundle_version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if bundle_version != BUNDLE_VERSION {
            return Err(BundleError::UnsupportedBundleVersion {
                found: bundle_version,
                expected: BUNDLE_VERSION,
            });
        }
        let hash_version = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
        if hash_version != HASH_FORMAT_VERSION {
            return Err(BundleError::UnsupportedHashVersion {
                found: hash_version,
                expected: HASH_FORMAT_VERSION,
            });
        }
        let section_count = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
        if section_count > MAX_SECTIONS {
            return Err(BundleError::Hygiene(format!(
                "section count {section_count} exceeds limit {MAX_SECTIONS}"
            )));
        }
        let table_bytes = section_count
            .checked_mul(18)
            .ok_or_else(|| BundleError::Hygiene("section table overflow".to_string()))?;
        let table_end = 16usize
            .checked_add(table_bytes)
            .ok_or_else(|| BundleError::Hygiene("section table end overflow".to_string()))?;
        if bytes.len() < table_end {
            return Err(BundleError::Hygiene(
                "truncated section table".to_string(),
            ));
        }

        // Step 2: Container hygiene.
        let mut seen_kinds: HashMap<u16, (usize, usize)> = HashMap::new();
        let mut spans: Vec<(usize, usize, u16)> = Vec::with_capacity(section_count);
        let mut sidecars_present = Vec::new();

        for idx in 0..section_count {
            let base = 16 + idx * 18;
            let kind = u16::from_le_bytes([bytes[base], bytes[base + 1]]);
            let offset_u64 = u64::from_le_bytes(bytes[base + 2..base + 10].try_into().unwrap());
            let len_u64 = u64::from_le_bytes(bytes[base + 10..base + 18].try_into().unwrap());

            if seen_kinds.contains_key(&kind) {
                return Err(BundleError::Hygiene(format!(
                    "duplicate section kind 0x{kind:04x}"
                )));
            }
            if is_critical_section(kind)
                && !matches!(kind, SEC_ROOTS | SEC_INDEX | SEC_OBJECTS | SEC_IMPORTS)
            {
                return Err(BundleError::UnknownCriticalSection(kind));
            }
            if !is_critical_section(kind) {
                sidecars_present.push(section_label(kind));
            }

            let end_u64 = offset_u64
                .checked_add(len_u64)
                .ok_or_else(|| BundleError::Hygiene("section span overflow".to_string()))?;
            let offset = usize::try_from(offset_u64)
                .map_err(|_| BundleError::Hygiene("section offset exceeds usize".to_string()))?;
            let end = usize::try_from(end_u64)
                .map_err(|_| BundleError::Hygiene("section end exceeds usize".to_string()))?;
            if offset < table_end || end > bytes.len() {
                return Err(BundleError::Hygiene(format!(
                    "section 0x{kind:04x} span [{offset}..{end}) out of bounds [{table_end}..{})",
                    bytes.len()
                )));
            }

            seen_kinds.insert(kind, (offset, end));
            spans.push((offset, end, kind));
        }

        spans.sort_by_key(|&(start, end, _)| (start, end));
        let mut expected_start = table_end;
        for (start, end, kind) in &spans {
            if *start < expected_start {
                return Err(BundleError::Hygiene(format!(
                    "overlapping section 0x{kind:04x} at offset {start} (previous ended at {expected_start})"
                )));
            }
            if *start > expected_start {
                return Err(BundleError::Hygiene(format!(
                    "covert gap of {} byte(s) before section 0x{kind:04x}",
                    start - expected_start
                )));
            }
            expected_start = *end;
        }
        if expected_start != bytes.len() {
            return Err(BundleError::Hygiene(format!(
                "trailing {} byte(s) after last section",
                bytes.len() - expected_start
            )));
        }

        let roots_span = seen_kinds
            .get(&SEC_ROOTS)
            .copied()
            .ok_or(BundleError::MissingCriticalSection("ROOTS"))?;
        let index_span = seen_kinds
            .get(&SEC_INDEX)
            .copied()
            .ok_or(BundleError::MissingCriticalSection("INDEX"))?;
        let objects_span = seen_kinds
            .get(&SEC_OBJECTS)
            .copied()
            .ok_or(BundleError::MissingCriticalSection("OBJECTS"))?;
        let imports_span = seen_kinds
            .get(&SEC_IMPORTS)
            .copied()
            .ok_or(BundleError::MissingCriticalSection("IMPORTS"))?;

        let roots_bytes = &bytes[roots_span.0..roots_span.1];
        let index_bytes = &bytes[index_span.0..index_span.1];
        let objects_bytes = &bytes[objects_span.0..objects_span.1];
        let imports_bytes = &bytes[imports_span.0..imports_span.1];

        let parsed_roots = parse_name_hash_section(roots_bytes, "ROOTS", true)?;
        let roots: Vec<BundleRoot> = parsed_roots
            .into_iter()
            .map(|(name, hash)| BundleRoot { name, hash })
            .collect();
        let root_names: BTreeSet<&str> = roots.iter().map(|r| r.name.as_str()).collect();

        let mut bundle_id_preimage =
            Vec::with_capacity(BUNDLE_ID_DOMAIN.len() + roots_bytes.len());
        bundle_id_preimage.extend_from_slice(BUNDLE_ID_DOMAIN);
        bundle_id_preimage.extend_from_slice(roots_bytes);
        let bundle_id = *blake3::hash(&bundle_id_preimage).as_bytes();

        // Parse INDEX & check OBJECTS layout + alignment + zero padding.
        let mut idx_cur = SecCursor::new(index_bytes);
        let obj_count = idx_cur.read_u32()? as usize;
        if obj_count == 0 {
            return Err(BundleError::Hygiene("INDEX cannot be empty".to_string()));
        }
        if obj_count.saturating_mul(44) != idx_cur.remaining() {
            return Err(BundleError::Hygiene(format!(
                "INDEX size mismatch: count {obj_count}, remaining {}",
                idx_cur.remaining()
            )));
        }
        let mut index = Vec::with_capacity(obj_count);
        let mut prev_hash: Option<SubgraphHash> = None;
        for _ in 0..obj_count {
            let hash = idx_cur.read_hash()?;
            let offset = idx_cur.read_u64()?;
            let len = idx_cur.read_u32()?;
            if let Some(ph) = prev_hash {
                if hash.0 <= ph.0 {
                    return Err(BundleError::Hygiene(format!(
                        "INDEX hashes not strictly ascending (#{} <= #{})",
                        hash.to_hex(),
                        ph.to_hex()
                    )));
                }
            }
            prev_hash = Some(hash);
            index.push(BundleIndexEntry { hash, offset, len });
        }

        let mut expected_obj_off = 0u64;
        for (i, entry) in index.iter().enumerate() {
            if entry.offset != expected_obj_off {
                return Err(BundleError::Hygiene(format!(
                    "INDEX entry {i} offset {} != expected {expected_obj_off}",
                    entry.offset
                )));
            }
            if entry.len == 0 {
                return Err(BundleError::Hygiene(format!(
                    "INDEX entry {i} has zero length"
                )));
            }
            let end_u64 = entry
                .offset
                .checked_add(u64::from(entry.len))
                .ok_or_else(|| BundleError::Hygiene("object span overflow".to_string()))?;
            let end = usize::try_from(end_u64)
                .map_err(|_| BundleError::Hygiene("object end exceeds usize".to_string()))?;
            if end > objects_bytes.len() {
                return Err(BundleError::Hygiene(format!(
                    "INDEX entry {i} exceeds OBJECTS len {}",
                    objects_bytes.len()
                )));
            }
            if i + 1 < index.len() {
                let pad = (8 - (usize::try_from(end_u64 % 8).unwrap_or(0))) % 8;
                let next_start = end + pad;
                if next_start > objects_bytes.len() {
                    return Err(BundleError::Hygiene(
                        "OBJECTS truncated inside alignment padding".to_string(),
                    ));
                }
                if objects_bytes[end..next_start].iter().any(|&b| b != 0) {
                    return Err(BundleError::Hygiene(format!(
                        "non-zero alignment padding after INDEX entry {i}"
                    )));
                }
                expected_obj_off = next_start as u64;
            } else if end != objects_bytes.len() {
                return Err(BundleError::Hygiene(format!(
                    "trailing {} byte(s) in OBJECTS after last entry",
                    objects_bytes.len() - end
                )));
            }
        }

        let index_set: BTreeSet<SubgraphHash> = index.iter().map(|e| e.hash).collect();
        for r in &roots {
            if !index_set.contains(&r.hash) {
                return Err(BundleError::Hygiene(format!(
                    "root '{}' hash #{} missing from INDEX",
                    r.name,
                    r.hash.to_hex()
                )));
            }
        }

        let names = if let Some((s, e)) = seen_kinds.get(&SEC_NAMES).copied() {
            let parsed = parse_name_hash_section(&bytes[s..e], "NAMES", false)?;
            let mut out = Vec::with_capacity(parsed.len());
            for (name, hash) in parsed {
                if root_names.contains(name.as_str()) {
                    return Err(BundleError::Hygiene(format!(
                        "name '{name}' appears in both ROOTS and NAMES"
                    )));
                }
                if !index_set.contains(&hash) {
                    return Err(BundleError::Hygiene(format!(
                        "NAMES entry '{name}' hash #{} missing from INDEX",
                        hash.to_hex()
                    )));
                }
                out.push(BundleNameEntry { name, hash });
            }
            out
        } else {
            Vec::new()
        };

        let signatures = if let Some((s, e)) = seen_kinds.get(&SEC_SIGNATURES).copied() {
            parse_signatures_section(&bytes[s..e])?
        } else {
            Vec::new()
        };

        let meta = if let Some((s, e)) = seen_kinds.get(&SEC_META).copied() {
            let s = std::str::from_utf8(&bytes[s..e])
                .map_err(|_| BundleError::Hygiene("META section is not valid UTF-8".to_string()))?;
            Some(s.to_string())
        } else {
            None
        };

        // Steps 3–6: BLAKE3 hash check BEFORE parse, then bounded decode + canonical fixed-point + check_commit.
        let mut objects = BTreeMap::new();
        for entry in &index {
            let off = entry.offset as usize;
            let len = entry.len as usize;
            let raw_obj = &objects_bytes[off..off + len];
            if *blake3::hash(raw_obj).as_bytes() != entry.hash.0 {
                return Err(BundleError::HashMismatch {
                    hash: entry.hash.to_hex(),
                });
            }
            let committed = decode_and_verify_canonical(hash_version, raw_obj).map_err(|e| {
                BundleError::ObjectDecode {
                    hash: entry.hash.to_hex(),
                    source: e,
                }
            })?;
            if committed.hash != entry.hash.0 {
                return Err(BundleError::HashMismatch {
                    hash: entry.hash.to_hex(),
                });
            }
            objects.insert(entry.hash, committed);
        }

        // Step 7: Cross-subgraph link check & call-graph DAG acyclicity.
        for (&caller_hash, caller) in &objects {
            for node in caller.program.nodes.values() {
                if let NodeKind::Call {
                    target,
                    arg_types,
                    result_types,
                    effects,
                } = &node.kind
                {
                    let callee = objects.get(target).ok_or_else(|| BundleError::MissingCallee {
                        caller: caller_hash.to_hex(),
                        target: target.to_hex(),
                    })?;
                    let callee_body = callee
                        .program
                        .regions
                        .get(&callee.program.body)
                        .ok_or_else(|| BundleError::LinkMismatch {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                            reason: "callee missing root body".to_string(),
                        })?;
                    if callee_body.args != *arg_types {
                        return Err(BundleError::LinkMismatch {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                            reason: format!(
                                "arg_types mismatch: expected {:?}, got {:?}",
                                arg_types, callee_body.args
                            ),
                        });
                    }
                    if callee_body.results != *result_types {
                        return Err(BundleError::LinkMismatch {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                            reason: format!(
                                "result_types mismatch: expected {:?}, got {:?}",
                                result_types, callee_body.results
                            ),
                        });
                    }
                    if callee.program.declared_effects != *effects {
                        return Err(BundleError::LinkMismatch {
                            caller: caller_hash.to_hex(),
                            target: target.to_hex(),
                            reason: format!(
                                "effects mismatch: call expects {:?}, callee declares {:?}",
                                effects, callee.program.declared_effects
                            ),
                        });
                    }
                }
            }
        }
        check_call_dag(&objects)?;

        // Step 8: Exact closure (every object in INDEX reachable from ROOTS).
        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();
        for r in &roots {
            if reachable.insert(r.hash) {
                queue.push_back(r.hash);
            }
        }
        while let Some(curr) = queue.pop_front() {
            for dep in objects[&curr].program.call_targets() {
                if reachable.insert(dep) {
                    queue.push_back(dep);
                }
            }
        }
        for h in objects.keys() {
            if !reachable.contains(h) {
                return Err(BundleError::UnreachableObject(h.to_hex()));
            }
        }

        // Step 9: Recompute IMPORTS and verify byte-for-byte against stored section.
        let mut recomputed = Vec::with_capacity(roots.len());
        let mut imports = Vec::with_capacity(roots.len());
        for r in &roots {
            let imp = derive_root_imports_from_map(r.hash, &objects)
                .map_err(BundleError::Hygiene)?;
            recomputed.push(imp.clone());
            imports.push((r.name.clone(), imp));
        }
        if encode_imports_section(&recomputed) != imports_bytes {
            return Err(BundleError::ImportsMismatch);
        }

        Ok(Self {
            bundle_version,
            hash_version,
            bundle_id,
            roots,
            index,
            objects,
            imports,
            names,
            signatures,
            meta,
            sidecars_present,
            raw_bytes_len: bytes.len(),
        })
    }

    pub fn export_from_store(
        store: &Store,
        root_specs: &[String],
        strip_names: bool,
        meta: Option<&str>,
    ) -> Result<(Vec<u8>, Self), BundleError> {
        if root_specs.is_empty() {
            return Err(BundleError::InvalidArgument(
                "export requires at least one root name".to_string(),
            ));
        }
        let manifest = store.load_manifest()?;
        let mut roots = Vec::with_capacity(root_specs.len());
        let mut seen_root_names = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut objects: BTreeMap<SubgraphHash, CommittedProgram> = BTreeMap::new();

        for spec in root_specs {
            let hash = store.resolve_name(spec)?;
            if !seen_root_names.insert(spec.clone()) {
                return Err(BundleError::InvalidArgument(format!(
                    "duplicate root '{spec}'"
                )));
            }
            roots.push((spec.clone(), hash));
            if let std::collections::btree_map::Entry::Vacant(e) = objects.entry(hash) {
                let prog = store.get(hash)?;
                e.insert(prog);
                queue.push_back(hash);
            }
        }

        while let Some(curr) = queue.pop_front() {
            let deps = objects[&curr].program.call_targets();
            for dep in deps {
                if let std::collections::btree_map::Entry::Vacant(e) = objects.entry(dep) {
                    let callee = store.get(dep)?;
                    e.insert(callee);
                    queue.push_back(dep);
                }
            }
        }

        let names = if strip_names {
            None
        } else {
            let list: Vec<(String, SubgraphHash)> = manifest
                .names
                .iter()
                .filter(|(n, h)| !seen_root_names.contains(n.as_str()) && objects.contains_key(h))
                .map(|(n, h)| (n.clone(), *h))
                .collect();
            Some(list)
        };

        let raw = Self::serialize(&roots, &objects, names.as_deref(), meta)?;
        let parsed = Self::from_bytes(&raw)?;
        Ok((raw, parsed))
    }

    pub fn import_into_store(
        &self,
        store: &Store,
        force_namespace: Option<&str>,
    ) -> Result<ImportReport, BundleError> {
        let mut manifest = if store.root().join("manifest.json").exists() {
            store.load_manifest()?
        } else {
            Manifest::default()
        };

        // Put objects in topological order (callees before callers) so Store::put link check passes.
        let order = topo_order_objects(&self.objects)?;
        let mut objects_imported = 0usize;
        for hash in order {
            let prog = &self.objects[&hash];
            let existed = store.root().join("objects").join(format!("{}.bin", hash.to_hex())).exists();
            store.put(prog)?;
            if !existed {
                objects_imported += 1;
            }
        }

        let default_ns = force_namespace.unwrap_or_else(|| self.roots[0].name.as_str());
        let mut roots_mapped = BTreeMap::new();
        let mut names_mapped = BTreeMap::new();
        let mut skipped_identical = Vec::new();
        let mut namespaced = Vec::new();

        let all_incoming: Vec<(bool, &str, SubgraphHash)> = self
            .roots
            .iter()
            .map(|r| (true, r.name.as_str(), r.hash))
            .chain(self.names.iter().map(|n| (false, n.name.as_str(), n.hash)))
            .collect();

        for (is_root, orig_name, hash) in all_incoming {
            let target_name = if let Some(ns) = force_namespace {
                let candidate = format!("{ns}/{orig_name}");
                if let Some(&existing) = manifest.names.get(&candidate) {
                    if existing == hash {
                        skipped_identical.push(candidate.clone());
                        if is_root {
                            roots_mapped.insert(orig_name.to_string(), existing);
                        } else {
                            names_mapped.insert(orig_name.to_string(), existing);
                        }
                        continue;
                    }
                    return Err(BundleError::InvalidArgument(format!(
                        "import conflict: namespaced name '{candidate}' already points to #{}",
                        existing.to_hex()
                    )));
                }
                namespaced.push((orig_name.to_string(), candidate.clone()));
                candidate
            } else if let Some(&existing) = manifest.names.get(orig_name) {
                if existing == hash {
                    skipped_identical.push(orig_name.to_string());
                    if is_root {
                        roots_mapped.insert(orig_name.to_string(), existing);
                    } else {
                        names_mapped.insert(orig_name.to_string(), existing);
                    }
                    continue;
                }
                let candidate = format!("{default_ns}/{orig_name}");
                if let Some(&ns_existing) = manifest.names.get(&candidate) {
                    if ns_existing == hash {
                        skipped_identical.push(candidate.clone());
                        if is_root {
                            roots_mapped.insert(orig_name.to_string(), ns_existing);
                        } else {
                            names_mapped.insert(orig_name.to_string(), ns_existing);
                        }
                        continue;
                    }
                    return Err(BundleError::InvalidArgument(format!(
                        "import conflict: '{orig_name}' and fallback '{candidate}' both map to other hashes"
                    )));
                }
                namespaced.push((orig_name.to_string(), candidate.clone()));
                candidate
            } else {
                orig_name.to_string()
            };

            manifest.names.insert(target_name.clone(), hash);
            // Fresh 1-element history for newly imported names (never reaches into publisher history).
            manifest.history.insert(target_name, vec![hash]);
            if is_root {
                roots_mapped.insert(orig_name.to_string(), hash);
            } else {
                names_mapped.insert(orig_name.to_string(), hash);
            }
        }

        store.save_manifest(&manifest)?;
        Ok(ImportReport {
            objects_imported,
            roots_mapped,
            names_mapped,
            skipped_identical,
            namespaced,
        })
    }

    pub fn known_names_map(&self) -> BTreeMap<SubgraphHash, String> {
        let mut map = BTreeMap::new();
        for r in &self.roots {
            map.entry(r.hash).or_insert_with(|| r.name.clone());
        }
        for n in &self.names {
            map.entry(n.hash).or_insert_with(|| n.name.clone());
        }
        map
    }

    pub fn select_root(&self, root_name: Option<&str>) -> Result<(&BundleRoot, &CommittedProgram, &RootImports), BundleError> {
        let chosen = match root_name {
            Some(name) => self
                .roots
                .iter()
                .find(|r| r.name == name)
                .ok_or_else(|| BundleError::InvalidArgument(format!("root '{name}' not found in bundle")))?,
            None => {
                if self.roots.len() == 1 {
                    &self.roots[0]
                } else {
                    let names: Vec<&str> = self.roots.iter().map(|r| r.name.as_str()).collect();
                    return Err(BundleError::InvalidArgument(format!(
                        "bundle has {} roots ({}); specify --root <name>",
                        self.roots.len(),
                        names.join(", ")
                    )));
                }
            }
        };
        let prog = &self.objects[&chosen.hash];
        let imp = &self
            .imports
            .iter()
            .find(|(n, _)| n == &chosen.name)
            .expect("imports matches roots")
            .1;
        Ok((chosen, prog, imp))
    }

    pub fn resolve_name_or_hash(&self, spec: &str) -> Result<SubgraphHash, BundleError> {
        if let Some(r) = self.roots.iter().find(|r| r.name == spec) {
            return Ok(r.hash);
        }
        if let Some(n) = self.names.iter().find(|n| n.name == spec) {
            return Ok(n.hash);
        }
        if spec.len() == 64 {
            if let Ok(h) = SubgraphHash::from_hex(spec) {
                if self.objects.contains_key(&h) {
                    return Ok(h);
                }
            }
        }
        if spec.len() >= 8 && spec.len() < 64 && spec.chars().all(|c| c.is_ascii_hexdigit()) {
            let prefix = spec.to_ascii_lowercase();
            let matches: Vec<SubgraphHash> = self
                .objects
                .keys()
                .copied()
                .filter(|h| h.to_hex().starts_with(&prefix))
                .collect();
            if matches.len() == 1 {
                return Ok(matches[0]);
            }
            if matches.len() > 1 {
                return Err(BundleError::InvalidArgument(format!(
                    "ambiguous hash prefix '{prefix}'"
                )));
            }
        }
        Err(BundleError::InvalidArgument(format!(
            "'{spec}' not found in bundle"
        )))
    }

    pub fn inspect_report(&self) -> BundleInspectReport {
        let roots = self
            .roots
            .iter()
            .zip(self.imports.iter())
            .map(|(r, (_, imp))| BundleInspectRoot {
                name: r.name.clone(),
                hash: r.hash,
                imports: imp.clone(),
            })
            .collect();
        let objects_bytes: usize = self.index.iter().map(|e| e.len as usize).sum();
        BundleInspectReport {
            bundle_id: self.bundle_id_hex(),
            bundle_version: self.bundle_version,
            hash_version: self.hash_version,
            file_bytes: self.raw_bytes_len,
            object_count: self.index.len(),
            objects_bytes,
            roots,
            names: self.names.clone(),
            sidecars_present: self.sidecars_present.clone(),
            signature_status: self.signature_status().to_string(),
            meta: self.meta.clone(),
        }
    }

    /// Test/builder hook for constructing bundles with arbitrary extra ancillary sections.
    pub fn build_with_ancillary_for_test(
        roots: &[(String, SubgraphHash)],
        objects: &BTreeMap<SubgraphHash, CommittedProgram>,
        names: Option<&[(String, SubgraphHash)]>,
        meta: Option<&str>,
        extra_ancillary: &[(u16, Vec<u8>)],
    ) -> Result<Vec<u8>, BundleError> {
        Self::serialize_with_sections(roots, objects, names, meta, extra_ancillary)
    }
}

impl SubgraphResolver for Bundle {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, crate::interp::InterpError> {
        self.objects.get(&hash).cloned().ok_or_else(|| {
            crate::interp::InterpError::RuntimeError(format!(
                "missing bundle object #{}",
                hash.to_hex()
            ))
        })
    }
}

fn parse_signatures_section(bytes: &[u8]) -> Result<Vec<BundleSignature>, BundleError> {
    let mut cur = SecCursor::new(bytes);
    let count = cur.read_u32()? as usize;
    // Min size: alg (2) + pk_len (4) + sig_len (4) = 10 bytes.
    if count.saturating_mul(10) > cur.remaining() {
        return Err(BundleError::Hygiene(format!(
            "SIGNATURES count {count} exceeds section length"
        )));
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let alg = cur.read_u16()?;
        let pk_len = cur.read_u32()? as usize;
        if pk_len > MAX_BUNDLE_SIG_BYTES || pk_len > cur.remaining() {
            return Err(BundleError::Hygiene(format!(
                "invalid signature pubkey len {pk_len}"
            )));
        }
        let pubkey = cur.read_slice(pk_len)?.to_vec();
        let sig_len = cur.read_u32()? as usize;
        if sig_len > MAX_BUNDLE_SIG_BYTES || sig_len > cur.remaining() {
            return Err(BundleError::Hygiene(format!(
                "invalid signature len {sig_len}"
            )));
        }
        let sig = cur.read_slice(sig_len)?.to_vec();
        out.push(BundleSignature { alg, pubkey, sig });
    }
    if cur.remaining() != 0 {
        return Err(BundleError::Hygiene(format!(
            "trailing {} byte(s) in SIGNATURES",
            cur.remaining()
        )));
    }
    Ok(out)
}

fn check_call_dag(objects: &BTreeMap<SubgraphHash, CommittedProgram>) -> Result<(), BundleError> {
    let _ = topo_order_objects(objects)?;
    Ok(())
}

fn topo_order_objects(
    objects: &BTreeMap<SubgraphHash, CommittedProgram>,
) -> Result<Vec<SubgraphHash>, BundleError> {
    // Emit callees before callers via Kahn's algorithm.
    let mut in_deg: BTreeMap<SubgraphHash, usize> = BTreeMap::new();
    let mut callers_of: BTreeMap<SubgraphHash, Vec<SubgraphHash>> = BTreeMap::new();
    for (&h, prog) in objects {
        let deps = prog.program.call_targets();
        if deps.contains(&h) {
            return Err(BundleError::CallCycle(h.to_hex()));
        }
        in_deg.insert(h, deps.len());
        for d in deps {
            callers_of.entry(d).or_default().push(h);
        }
    }

    let mut ready: BTreeSet<SubgraphHash> = in_deg
        .iter()
        .filter_map(|(&h, &deg)| if deg == 0 { Some(h) } else { None })
        .collect();
    let mut order = Vec::with_capacity(objects.len());
    while let Some(curr) = ready.pop_first() {
        order.push(curr);
        if let Some(callers) = callers_of.get(&curr) {
            for &caller in callers {
                if let Some(d) = in_deg.get_mut(&caller) {
                    *d -= 1;
                    if *d == 0 {
                        ready.insert(caller);
                    }
                }
            }
        }
    }
    if order.len() != objects.len() {
        let stuck = in_deg
            .into_iter()
            .find(|(_, d)| *d > 0)
            .map(|(h, _)| h.to_hex())
            .unwrap_or_default();
        return Err(BundleError::CallCycle(stuck));
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::canonicalize_and_hash;
    use crate::ir::{Node, NodeId, Program, SrcPort};

    #[test]
    fn check_call_dag_rejects_self_and_mutual_cycles() {
        let h_a = SubgraphHash([0xA1; 32]);
        let h_b = SubgraphHash([0xB2; 32]);

        let make_caller = |callee: SubgraphHash, my_hash: SubgraphHash| {
            let mut p = Program::new_with_holes(EffectMask::PURE, vec![Type::I64], vec![Type::I64]);
            let b = p.body;
            p.nodes.clear();
            let cid = NodeId(0);
            p.nodes.insert(
                cid,
                Node {
                    id: cid,
                    region: b,
                    kind: NodeKind::Call {
                        target: callee,
                        arg_types: vec![Type::I64],
                        result_types: vec![Type::I64],
                        effects: EffectMask::PURE,
                    },
                    inputs: vec![SrcPort::RegionArg(b, 0)],
                },
            );
            let reg = p.regions.get_mut(&b).unwrap();
            reg.nodes = vec![cid];
            reg.result_srcs = vec![SrcPort::NodeOut(cid, 0)];
            let mut c = canonicalize_and_hash(&p).unwrap();
            c.hash = my_hash.0;
            c
        };

        let mut map = BTreeMap::new();
        map.insert(h_a, make_caller(h_b, h_a));
        map.insert(h_b, make_caller(h_a, h_b));
        assert!(matches!(check_call_dag(&map), Err(BundleError::CallCycle(_))));
    }
}
