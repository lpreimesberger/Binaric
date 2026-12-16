// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::blake3_ref::blake3_hash_digest;
use crate::ir::{EffectMask, SubgraphHash, Type};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastPathKind {
    Blake3Hash,
}

#[derive(Debug, Clone, Copy)]
pub struct FastPathEntry {
    pub name: &'static str,
    pub hash: SubgraphHash,
    pub kind: FastPathKind,
    pub signature: &'static str,
    pub c_symbol: &'static str,
}

pub fn fastpath_table() -> &'static [FastPathEntry] {
    static TABLE: OnceLock<[FastPathEntry; 1]> = OnceLock::new();
    TABLE.get_or_init(|| {
        [FastPathEntry {
            name: "blake3_hash",
            hash: blake3_hash_digest(),
            kind: FastPathKind::Blake3Hash,
            signature: "(bytes) -> (bytes)",
            c_symbol: "binaric_fastpath_blake3_hash",
        }]
    })
}

pub fn lookup_fastpath(hash: SubgraphHash) -> Option<&'static FastPathEntry> {
    fastpath_table().iter().find(|entry| entry.hash == hash)
}

pub fn matches_fastpath_sig(
    entry: &FastPathEntry,
    effects: EffectMask,
    arg_types: &[Type],
    result_types: &[Type],
) -> bool {
    match entry.kind {
        FastPathKind::Blake3Hash => {
            effects.is_pure() && arg_types == [Type::Bytes] && result_types == [Type::Bytes]
        }
    }
}

pub fn eval_fastpath_bytes(kind: FastPathKind, input: &[u8]) -> Vec<u8> {
    match kind {
        FastPathKind::Blake3Hash => blake3::hash(input).as_bytes().to_vec(),
    }
}
