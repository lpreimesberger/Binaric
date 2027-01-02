use crate::fastpath::{eval_fastpath_bytes, lookup_fastpath, matches_fastpath_sig, FastPathKind};
use crate::hash::CommittedProgram;
use crate::interp::{
    eval_carry_bedrock, eval_chan_typed, eval_clipboard_bedrock, eval_tls_accept_with_key,
    eval_total_close, eval_trust_bedrock, eval_ui_bedrock, eval_v019a_bedrock, eval_v019b_bedrock,
    host_unit, make_chan_sum, make_child_wait_sum, resolve_task_target, run_par, run_spawn,
    BudgetGuard, ExecLimits, HostArg, HostEnv, HostResult, InterpError, MemBudget, RunCx,
    SubgraphResolver, TaskState, TokenTracker, TraceRecord, Value,
};
use crate::ir::{
    chan_typed_input_types, chan_typed_output_types, BedrockId, CapWire, Carry, ChanCarryOp,
    ChanTypedOp, EffectMask, KeyAlg, Lit, Node, NodeId, NodeKind, PeriphOp, PrimOp, Program,
    RegionId, ResourceId, SrcPort, SubgraphHash, TotalClose, Type, BIRC_OP_CHAN_CARRY_BASE,
    BIRC_OP_RX_DUP_CARRY_BASE, BIRC_OP_TOTAL_CLOSE_BASE,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BedrockExtOp {
    TraceEmit = 0,
    StreamClose = 1,
    StdinClose = 2,
    StderrClose = 3,
    FsOpen = 4,
    FsSubdir = 5,
    FsRootClose = 6,
    FsRead = 7,
    FsWrite = 8,
    FsSync = 9,
    FsClose = 10,
    FsStat = 11,
    FsList = 12,
    FsRemove = 13,
    FsRename = 14,
    FsMkdir = 15,
    NetResolve = 16,
    NetConnect = 17,
    NetListen = 18,
    NetAccept = 19,
    NetRestrict = 20,
    NetScopedConnect = 21,
    NetScopedClose = 22,
    ConnRead = 23,
    ConnWrite = 24,
    ConnClose = 25,
    ListenerClose = 26,
    UdpSend = 27,
    UdpRecv = 28,
    RandomBytes = 29,
    Sha256 = 30,
    KeygenMlDsa87 = 31,
    SignMlDsa87 = 32,
    VerifyMlDsa87 = 33,
    KeyDestroyMlDsa87 = 34,
    KeygenEd25519 = 35,
    SignEd25519 = 36,
    VerifyEd25519 = 37,
    KeyDestroyEd25519 = 38,
    KeygenAes256Gcm = 39,
    AeadSealAes256Gcm = 40,
    AeadOpenAes256Gcm = 41,
    KeyDestroyAes256Gcm = 42,
    KeygenHmacSha256 = 43,
    HmacSha256Sign = 44,
    HmacSha256Verify = 45,
    KeyDestroyHmacSha256 = 46,
    OtaApply = 47,
    TlsConnect = 48,
    TlsAccept = 49,
    TlsRead = 50,
    TlsWrite = 51,
    TlsClose = 52,
    ChanNew = 53,
    TxDup = 54,
    ChanSend = 55,
    ChanRecv = 56,
    TxClose = 57,
    RxClose = 58,
    EnvGet = 59,
    ProcSpawn = 60,
    ChildWrite = 61,
    ChildCloseStdin = 62,
    ChildRead = 63,
    ChildKill = 64,
    ChildWait = 65,
    /// v0.11 timer.
    ChanSendAfter = 66,
    // v0.11 carrying contracts, `67 + 6 * kind + op` (see `BIRC_OP_CHAN_CARRY_BASE`).
    ChanNewConn = 67,
    TxDupConn = 68,
    ChanSendConn = 69,
    ChanRecvConn = 70,
    TxCloseConn = 71,
    RxCloseConn = 72,
    ChanNewListener = 73,
    TxDupListener = 74,
    ChanSendListener = 75,
    ChanRecvListener = 76,
    TxCloseListener = 77,
    RxCloseListener = 78,
    ChanNewFile = 79,
    TxDupFile = 80,
    ChanSendFile = 81,
    ChanRecvFile = 82,
    TxCloseFile = 83,
    RxCloseFile = 84,
    ChanNewChild = 85,
    TxDupChild = 86,
    ChanSendChild = 87,
    ChanRecvChild = 88,
    TxCloseChild = 89,
    RxCloseChild = 90,
    ChanNewTx = 91,
    TxDupTx = 92,
    ChanSendTx = 93,
    ChanRecvTx = 94,
    TxCloseTx = 95,
    RxCloseTx = 96,
    ChanNewRx = 97,
    TxDupRx = 98,
    ChanSendRx = 99,
    ChanRecvRx = 100,
    TxCloseRx = 101,
    RxCloseRx = 102,
    // v0.12 shared receive queues: `rx_dup` and the six `rx_dup_F` carrying ops (103-109).
    RxDup = 103,
    RxDupConn = 104,
    RxDupListener = 105,
    RxDupFile = 106,
    RxDupChild = 107,
    RxDupTx = 108,
    RxDupRx = 109,
    // v0.15 total destructors (`*_close/2`, `key_destroy_*/2`), `110 + TotalClose::index`.
    TotalCloseStream = 110,
    TotalCloseStdin = 111,
    TotalCloseStderr = 112,
    TotalCloseFsRoot = 113,
    TotalCloseFs = 114,
    TotalCloseNetScoped = 115,
    TotalCloseConn = 116,
    TotalCloseListener = 117,
    TotalCloseTls = 118,
    TotalCloseTx = 119,
    TotalCloseRx = 120,
    TotalTxCloseConn = 121,
    TotalRxCloseConn = 122,
    TotalTxCloseListener = 123,
    TotalRxCloseListener = 124,
    TotalTxCloseFile = 125,
    TotalRxCloseFile = 126,
    TotalTxCloseChild = 127,
    TotalRxCloseChild = 128,
    TotalTxCloseTx = 129,
    TotalRxCloseTx = 130,
    TotalTxCloseRx = 131,
    TotalRxCloseRx = 132,
    TotalKeyDestroyMlDsa87 = 133,
    TotalKeyDestroyEd25519 = 134,
    TotalKeyDestroyAes256Gcm = 135,
    TotalKeyDestroyHmacSha256 = 136,
    /// v0.16 additive bedrocks.
    FsStatV2 = 137,
    ConnPeerAddr = 138,
    GzipCompress = 139,
    GzipDecompress = 140,
    /// v0.17 additive bedrock.
    ConnSetTimeouts = 141,
    /// v0.18 additive bedrocks.
    ArgsCount = 142,
    ArgsGet = 143,
    /// v0.19a CNSA 2.0 primitives (`144..=162`, `V019A_BEDROCKS` order).
    Sha384 = 144,
    Sha512 = 145,
    KeygenHmacSha384 = 146,
    HmacSha384Sign = 147,
    HmacSha384Verify = 148,
    KeyDestroyHmacSha384 = 149,
    KeygenHmacSha512 = 150,
    HmacSha512Sign = 151,
    HmacSha512Verify = 152,
    KeyDestroyHmacSha512 = 153,
    KeygenMlKem1024 = 154,
    MlKem1024Encap = 155,
    MlKem1024Decap = 156,
    KeyDestroyMlKem1024 = 157,
    KeyDestroyKdfSecret = 158,
    HkdfSha384DeriveAes256Gcm = 159,
    HkdfSha384DeriveHmacSha384 = 160,
    HkdfSha512DeriveHmacSha512 = 161,
    HkdfSha384DeriveKdfSecret = 162,
    /// v0.19b `key_open_<alg>` (`163..=170`) and `key_release_<alg>/2` (`171..=178`), in
    /// `KeyAlg::ALL` order (`V019B_BEDROCKS`).
    KeyOpenMlDsa87 = 163,
    KeyOpenEd25519 = 164,
    KeyOpenAes256Gcm = 165,
    KeyOpenHmacSha256 = 166,
    KeyOpenHmacSha384 = 167,
    KeyOpenHmacSha512 = 168,
    KeyOpenMlKem1024 = 169,
    KeyOpenKdfSecret = 170,
    KeyReleaseMlDsa87 = 171,
    KeyReleaseEd25519 = 172,
    KeyReleaseAes256Gcm = 173,
    KeyReleaseHmacSha256 = 174,
    KeyReleaseHmacSha384 = 175,
    KeyReleaseHmacSha512 = 176,
    KeyReleaseMlKem1024 = 177,
    KeyReleaseKdfSecret = 178,
    /// v0.20a (`179..=185`): `keygen_ecdsa_p384`, `sign_ecdsa_p384`, `verify_ecdsa_p384`,
    /// `key_destroy_ecdsa_p384/2`, `key_open_ecdsa_p384`, `key_release_ecdsa_p384/2`,
    /// `tls_accept_with_key`.
    KeygenEcdsaP384 = 179,
    SignEcdsaP384 = 180,
    VerifyEcdsaP384 = 181,
    KeyDestroyEcdsaP384 = 182,
    KeyOpenEcdsaP384 = 183,
    KeyReleaseEcdsaP384 = 184,
    TlsAcceptWithKey = 185,
    /// v0.21a (`186..=190`): the `binaric.ui.*` window contracts.
    UiSize = 186,
    UiSetTitle = 187,
    UiMeasureText = 188,
    UiPresent = 189,
    UiPollEvent = 190,
    /// v0.21b (`191..=196`): retained window images.
    UiImageStat = 191,
    UiImageLoad = 192,
    UiImageCreate = 193,
    UiImageEncodePng = 194,
    UiImageFree = 195,
    UiImageRender = 196,
    /// v0.21c (`197..=198`): the `binaric.ui.clipboard_*` contracts.
    UiClipboardGet = 197,
    UiClipboardSet = 198,
    /// v0.22 (`199`): ML-DSA-87 verify with a caller context.
    VerifyMlDsa87Ctx = 199,
    /// v0.22 (`200..=202`): the read-only `binaric.trust.*` contracts.
    TrustCount = 200,
    TrustLookup = 201,
    TrustAt = 202,
    /// v0.24 (`203`): pure raw DEFLATE.
    InflateRaw = 203,
    /// v0.24 (`204..=207`): window fonts and fullscreen.
    UiFontLoad = 204,
    UiFontFree = 205,
    UiFontMetrics = 206,
    UiSetFullscreen = 207,
    /// v0.25 (`208..=211`): pure CRC-32, fractional UI text, natural font line metrics.
    Crc32 = 208,
    UiMeasureTextFx = 209,
    UiTextAdvances = 210,
    UiFontLineMetrics = 211,
    /// v0.26: per-connection deadline.
    ConnSetDeadline = 212,
    /// v0.26: connects with a timeout.
    NetConnectTimeout = 213,
    NetScopedConnectTimeout = 214,
    /// v0.27: a receive that never waits, and the deferred exit status.
    ChanTryRecv = 215,
    ExitSet = 216,
    /// v0.30: BLAKE3, signing under a context, file locks, directory sync, half-close.
    Blake3 = 217,
    SignMlDsa87Ctx = 218,
    FsLock = 219,
    FsSyncDir = 220,
    ConnShutdown = 221,
    /// v0.34: blocking channel send, and unprivileged echo-only ICMP ping.
    ChanSendWait = 222,
    NetPing = 223,
    NetScopedPing = 224,
}

/// The carrying ops in wire order, so op `67 + i` is `CARRY_EXT_OPS[i]`.
const CARRY_EXT_OPS: [BedrockExtOp; 36] = [
    BedrockExtOp::ChanNewConn,
    BedrockExtOp::TxDupConn,
    BedrockExtOp::ChanSendConn,
    BedrockExtOp::ChanRecvConn,
    BedrockExtOp::TxCloseConn,
    BedrockExtOp::RxCloseConn,
    BedrockExtOp::ChanNewListener,
    BedrockExtOp::TxDupListener,
    BedrockExtOp::ChanSendListener,
    BedrockExtOp::ChanRecvListener,
    BedrockExtOp::TxCloseListener,
    BedrockExtOp::RxCloseListener,
    BedrockExtOp::ChanNewFile,
    BedrockExtOp::TxDupFile,
    BedrockExtOp::ChanSendFile,
    BedrockExtOp::ChanRecvFile,
    BedrockExtOp::TxCloseFile,
    BedrockExtOp::RxCloseFile,
    BedrockExtOp::ChanNewChild,
    BedrockExtOp::TxDupChild,
    BedrockExtOp::ChanSendChild,
    BedrockExtOp::ChanRecvChild,
    BedrockExtOp::TxCloseChild,
    BedrockExtOp::RxCloseChild,
    BedrockExtOp::ChanNewTx,
    BedrockExtOp::TxDupTx,
    BedrockExtOp::ChanSendTx,
    BedrockExtOp::ChanRecvTx,
    BedrockExtOp::TxCloseTx,
    BedrockExtOp::RxCloseTx,
    BedrockExtOp::ChanNewRx,
    BedrockExtOp::TxDupRx,
    BedrockExtOp::ChanSendRx,
    BedrockExtOp::ChanRecvRx,
    BedrockExtOp::TxCloseRx,
    BedrockExtOp::RxCloseRx,
];

/// The `rx_dup_F` carrying ops in [`Carry::ALL`] order, so op `104 + i` is `RX_DUP_EXT_OPS[i]`.
const RX_DUP_EXT_OPS: [BedrockExtOp; 6] = [
    BedrockExtOp::RxDupConn,
    BedrockExtOp::RxDupListener,
    BedrockExtOp::RxDupFile,
    BedrockExtOp::RxDupChild,
    BedrockExtOp::RxDupTx,
    BedrockExtOp::RxDupRx,
];

/// The total destructors in [`TotalClose::ALL`] order, so op `110 + i` is `TOTAL_EXT_OPS[i]`.
const TOTAL_EXT_OPS: [BedrockExtOp; 27] = [
    BedrockExtOp::TotalCloseStream,
    BedrockExtOp::TotalCloseStdin,
    BedrockExtOp::TotalCloseStderr,
    BedrockExtOp::TotalCloseFsRoot,
    BedrockExtOp::TotalCloseFs,
    BedrockExtOp::TotalCloseNetScoped,
    BedrockExtOp::TotalCloseConn,
    BedrockExtOp::TotalCloseListener,
    BedrockExtOp::TotalCloseTls,
    BedrockExtOp::TotalCloseTx,
    BedrockExtOp::TotalCloseRx,
    BedrockExtOp::TotalTxCloseConn,
    BedrockExtOp::TotalRxCloseConn,
    BedrockExtOp::TotalTxCloseListener,
    BedrockExtOp::TotalRxCloseListener,
    BedrockExtOp::TotalTxCloseFile,
    BedrockExtOp::TotalRxCloseFile,
    BedrockExtOp::TotalTxCloseChild,
    BedrockExtOp::TotalRxCloseChild,
    BedrockExtOp::TotalTxCloseTx,
    BedrockExtOp::TotalRxCloseTx,
    BedrockExtOp::TotalTxCloseRx,
    BedrockExtOp::TotalRxCloseRx,
    BedrockExtOp::TotalKeyDestroyMlDsa87,
    BedrockExtOp::TotalKeyDestroyEd25519,
    BedrockExtOp::TotalKeyDestroyAes256Gcm,
    BedrockExtOp::TotalKeyDestroyHmacSha256,
];

impl BedrockExtOp {
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::TraceEmit),
            1 => Some(Self::StreamClose),
            2 => Some(Self::StdinClose),
            3 => Some(Self::StderrClose),
            4 => Some(Self::FsOpen),
            5 => Some(Self::FsSubdir),
            6 => Some(Self::FsRootClose),
            7 => Some(Self::FsRead),
            8 => Some(Self::FsWrite),
            9 => Some(Self::FsSync),
            10 => Some(Self::FsClose),
            11 => Some(Self::FsStat),
            12 => Some(Self::FsList),
            13 => Some(Self::FsRemove),
            14 => Some(Self::FsRename),
            15 => Some(Self::FsMkdir),
            16 => Some(Self::NetResolve),
            17 => Some(Self::NetConnect),
            18 => Some(Self::NetListen),
            19 => Some(Self::NetAccept),
            20 => Some(Self::NetRestrict),
            21 => Some(Self::NetScopedConnect),
            22 => Some(Self::NetScopedClose),
            23 => Some(Self::ConnRead),
            24 => Some(Self::ConnWrite),
            25 => Some(Self::ConnClose),
            26 => Some(Self::ListenerClose),
            27 => Some(Self::UdpSend),
            28 => Some(Self::UdpRecv),
            29 => Some(Self::RandomBytes),
            30 => Some(Self::Sha256),
            31 => Some(Self::KeygenMlDsa87),
            32 => Some(Self::SignMlDsa87),
            33 => Some(Self::VerifyMlDsa87),
            34 => Some(Self::KeyDestroyMlDsa87),
            35 => Some(Self::KeygenEd25519),
            36 => Some(Self::SignEd25519),
            37 => Some(Self::VerifyEd25519),
            38 => Some(Self::KeyDestroyEd25519),
            39 => Some(Self::KeygenAes256Gcm),
            40 => Some(Self::AeadSealAes256Gcm),
            41 => Some(Self::AeadOpenAes256Gcm),
            42 => Some(Self::KeyDestroyAes256Gcm),
            43 => Some(Self::KeygenHmacSha256),
            44 => Some(Self::HmacSha256Sign),
            45 => Some(Self::HmacSha256Verify),
            46 => Some(Self::KeyDestroyHmacSha256),
            47 => Some(Self::OtaApply),
            48 => Some(Self::TlsConnect),
            49 => Some(Self::TlsAccept),
            50 => Some(Self::TlsRead),
            51 => Some(Self::TlsWrite),
            52 => Some(Self::TlsClose),
            53 => Some(Self::ChanNew),
            54 => Some(Self::TxDup),
            55 => Some(Self::ChanSend),
            56 => Some(Self::ChanRecv),
            57 => Some(Self::TxClose),
            58 => Some(Self::RxClose),
            59 => Some(Self::EnvGet),
            60 => Some(Self::ProcSpawn),
            61 => Some(Self::ChildWrite),
            62 => Some(Self::ChildCloseStdin),
            63 => Some(Self::ChildRead),
            64 => Some(Self::ChildKill),
            65 => Some(Self::ChildWait),
            66 => Some(Self::ChanSendAfter),
            67..=102 => Some(CARRY_EXT_OPS[(b - BIRC_OP_CHAN_CARRY_BASE) as usize]),
            103 => Some(Self::RxDup),
            104..=109 => Some(RX_DUP_EXT_OPS[(b - BIRC_OP_RX_DUP_CARRY_BASE) as usize]),
            110..=136 => Some(TOTAL_EXT_OPS[(b - BIRC_OP_TOTAL_CLOSE_BASE) as usize]),
            137 => Some(Self::FsStatV2),
            138 => Some(Self::ConnPeerAddr),
            139 => Some(Self::GzipCompress),
            140 => Some(Self::GzipDecompress),
            141 => Some(Self::ConnSetTimeouts),
            142 => Some(Self::ArgsCount),
            143 => Some(Self::ArgsGet),
            144 => Some(Self::Sha384),
            145 => Some(Self::Sha512),
            146 => Some(Self::KeygenHmacSha384),
            147 => Some(Self::HmacSha384Sign),
            148 => Some(Self::HmacSha384Verify),
            149 => Some(Self::KeyDestroyHmacSha384),
            150 => Some(Self::KeygenHmacSha512),
            151 => Some(Self::HmacSha512Sign),
            152 => Some(Self::HmacSha512Verify),
            153 => Some(Self::KeyDestroyHmacSha512),
            154 => Some(Self::KeygenMlKem1024),
            155 => Some(Self::MlKem1024Encap),
            156 => Some(Self::MlKem1024Decap),
            157 => Some(Self::KeyDestroyMlKem1024),
            158 => Some(Self::KeyDestroyKdfSecret),
            159 => Some(Self::HkdfSha384DeriveAes256Gcm),
            160 => Some(Self::HkdfSha384DeriveHmacSha384),
            161 => Some(Self::HkdfSha512DeriveHmacSha512),
            162 => Some(Self::HkdfSha384DeriveKdfSecret),
            163 => Some(Self::KeyOpenMlDsa87),
            164 => Some(Self::KeyOpenEd25519),
            165 => Some(Self::KeyOpenAes256Gcm),
            166 => Some(Self::KeyOpenHmacSha256),
            167 => Some(Self::KeyOpenHmacSha384),
            168 => Some(Self::KeyOpenHmacSha512),
            169 => Some(Self::KeyOpenMlKem1024),
            170 => Some(Self::KeyOpenKdfSecret),
            171 => Some(Self::KeyReleaseMlDsa87),
            172 => Some(Self::KeyReleaseEd25519),
            173 => Some(Self::KeyReleaseAes256Gcm),
            174 => Some(Self::KeyReleaseHmacSha256),
            175 => Some(Self::KeyReleaseHmacSha384),
            176 => Some(Self::KeyReleaseHmacSha512),
            177 => Some(Self::KeyReleaseMlKem1024),
            178 => Some(Self::KeyReleaseKdfSecret),
            179 => Some(Self::KeygenEcdsaP384),
            180 => Some(Self::SignEcdsaP384),
            181 => Some(Self::VerifyEcdsaP384),
            182 => Some(Self::KeyDestroyEcdsaP384),
            183 => Some(Self::KeyOpenEcdsaP384),
            184 => Some(Self::KeyReleaseEcdsaP384),
            185 => Some(Self::TlsAcceptWithKey),
            186 => Some(Self::UiSize),
            187 => Some(Self::UiSetTitle),
            188 => Some(Self::UiMeasureText),
            189 => Some(Self::UiPresent),
            190 => Some(Self::UiPollEvent),
            191 => Some(Self::UiImageStat),
            192 => Some(Self::UiImageLoad),
            193 => Some(Self::UiImageCreate),
            194 => Some(Self::UiImageEncodePng),
            195 => Some(Self::UiImageFree),
            196 => Some(Self::UiImageRender),
            197 => Some(Self::UiClipboardGet),
            198 => Some(Self::UiClipboardSet),
            199 => Some(Self::VerifyMlDsa87Ctx),
            200 => Some(Self::TrustCount),
            201 => Some(Self::TrustLookup),
            202 => Some(Self::TrustAt),
            203 => Some(Self::InflateRaw),
            204 => Some(Self::UiFontLoad),
            205 => Some(Self::UiFontFree),
            206 => Some(Self::UiFontMetrics),
            207 => Some(Self::UiSetFullscreen),
            208 => Some(Self::Crc32),
            209 => Some(Self::UiMeasureTextFx),
            210 => Some(Self::UiTextAdvances),
            211 => Some(Self::UiFontLineMetrics),
            212 => Some(Self::ConnSetDeadline),
            213 => Some(Self::NetConnectTimeout),
            214 => Some(Self::NetScopedConnectTimeout),
            215 => Some(Self::ChanTryRecv),
            216 => Some(Self::ExitSet),
            217 => Some(Self::Blake3),
            218 => Some(Self::SignMlDsa87Ctx),
            219 => Some(Self::FsLock),
            220 => Some(Self::FsSyncDir),
            221 => Some(Self::ConnShutdown),
            222 => Some(Self::ChanSendWait),
            223 => Some(Self::NetPing),
            224 => Some(Self::NetScopedPing),
            _ => None,
        }
    }

    pub fn from_bedrock_id(id: BedrockId) -> Option<Self> {
        match id {
            BedrockId::TraceEmit => Some(Self::TraceEmit),
            BedrockId::StreamClose => Some(Self::StreamClose),
            BedrockId::StdinClose => Some(Self::StdinClose),
            BedrockId::StderrClose => Some(Self::StderrClose),
            BedrockId::FsOpen => Some(Self::FsOpen),
            BedrockId::FsSubdir => Some(Self::FsSubdir),
            BedrockId::FsRootClose => Some(Self::FsRootClose),
            BedrockId::FsRead => Some(Self::FsRead),
            BedrockId::FsWrite => Some(Self::FsWrite),
            BedrockId::FsSync => Some(Self::FsSync),
            BedrockId::FsClose => Some(Self::FsClose),
            BedrockId::FsStat => Some(Self::FsStat),
            BedrockId::FsList => Some(Self::FsList),
            BedrockId::FsRemove => Some(Self::FsRemove),
            BedrockId::FsRename => Some(Self::FsRename),
            BedrockId::FsMkdir => Some(Self::FsMkdir),
            BedrockId::NetResolve => Some(Self::NetResolve),
            BedrockId::NetConnect => Some(Self::NetConnect),
            BedrockId::NetListen => Some(Self::NetListen),
            BedrockId::NetAccept => Some(Self::NetAccept),
            BedrockId::NetRestrict => Some(Self::NetRestrict),
            BedrockId::NetScopedConnect => Some(Self::NetScopedConnect),
            BedrockId::NetScopedClose => Some(Self::NetScopedClose),
            BedrockId::ConnRead => Some(Self::ConnRead),
            BedrockId::ConnWrite => Some(Self::ConnWrite),
            BedrockId::ConnClose => Some(Self::ConnClose),
            BedrockId::ListenerClose => Some(Self::ListenerClose),
            BedrockId::UdpSend => Some(Self::UdpSend),
            BedrockId::UdpRecv => Some(Self::UdpRecv),
            BedrockId::RandomBytes => Some(Self::RandomBytes),
            BedrockId::Sha256 => Some(Self::Sha256),
            BedrockId::KeygenMlDsa87 => Some(Self::KeygenMlDsa87),
            BedrockId::SignMlDsa87 => Some(Self::SignMlDsa87),
            BedrockId::VerifyMlDsa87 => Some(Self::VerifyMlDsa87),
            BedrockId::KeyDestroyMlDsa87 => Some(Self::KeyDestroyMlDsa87),
            BedrockId::KeygenEd25519 => Some(Self::KeygenEd25519),
            BedrockId::SignEd25519 => Some(Self::SignEd25519),
            BedrockId::VerifyEd25519 => Some(Self::VerifyEd25519),
            BedrockId::KeyDestroyEd25519 => Some(Self::KeyDestroyEd25519),
            BedrockId::KeygenAes256Gcm => Some(Self::KeygenAes256Gcm),
            BedrockId::AeadSealAes256Gcm => Some(Self::AeadSealAes256Gcm),
            BedrockId::AeadOpenAes256Gcm => Some(Self::AeadOpenAes256Gcm),
            BedrockId::KeyDestroyAes256Gcm => Some(Self::KeyDestroyAes256Gcm),
            BedrockId::KeygenHmacSha256 => Some(Self::KeygenHmacSha256),
            BedrockId::HmacSha256Sign => Some(Self::HmacSha256Sign),
            BedrockId::HmacSha256Verify => Some(Self::HmacSha256Verify),
            BedrockId::KeyDestroyHmacSha256 => Some(Self::KeyDestroyHmacSha256),
            BedrockId::OtaApply => Some(Self::OtaApply),
            BedrockId::TlsConnect => Some(Self::TlsConnect),
            BedrockId::TlsAccept => Some(Self::TlsAccept),
            BedrockId::TlsRead => Some(Self::TlsRead),
            BedrockId::TlsWrite => Some(Self::TlsWrite),
            BedrockId::TlsClose => Some(Self::TlsClose),
            BedrockId::ChanNew => Some(Self::ChanNew),
            BedrockId::TxDup => Some(Self::TxDup),
            BedrockId::ChanSend => Some(Self::ChanSend),
            BedrockId::ChanRecv => Some(Self::ChanRecv),
            BedrockId::TxClose => Some(Self::TxClose),
            BedrockId::RxClose => Some(Self::RxClose),
            BedrockId::EnvGet => Some(Self::EnvGet),
            BedrockId::ProcSpawn => Some(Self::ProcSpawn),
            BedrockId::ChildWrite => Some(Self::ChildWrite),
            BedrockId::ChildCloseStdin => Some(Self::ChildCloseStdin),
            BedrockId::ChildRead => Some(Self::ChildRead),
            BedrockId::ChildKill => Some(Self::ChildKill),
            BedrockId::ChildWait => Some(Self::ChildWait),
            BedrockId::ChanSendAfter => Some(Self::ChanSendAfter),
            BedrockId::ChanCarry(op, c) => Some(CARRY_EXT_OPS[c.index() * 6 + op.index()]),
            BedrockId::RxDup => Some(Self::RxDup),
            BedrockId::RxDupOf(c) => Some(RX_DUP_EXT_OPS[c.index()]),
            BedrockId::Total(t) => Some(TOTAL_EXT_OPS[t.index()]),
            BedrockId::FsStatV2 => Some(Self::FsStatV2),
            BedrockId::ConnPeerAddr => Some(Self::ConnPeerAddr),
            BedrockId::GzipCompress => Some(Self::GzipCompress),
            BedrockId::GzipDecompress => Some(Self::GzipDecompress),
            BedrockId::ConnSetTimeouts => Some(Self::ConnSetTimeouts),
            BedrockId::ArgsCount => Some(Self::ArgsCount),
            BedrockId::ArgsGet => Some(Self::ArgsGet),
            BedrockId::Sha384 => Some(Self::Sha384),
            BedrockId::Sha512 => Some(Self::Sha512),
            BedrockId::KeygenHmacSha384 => Some(Self::KeygenHmacSha384),
            BedrockId::HmacSha384Sign => Some(Self::HmacSha384Sign),
            BedrockId::HmacSha384Verify => Some(Self::HmacSha384Verify),
            BedrockId::KeyDestroyHmacSha384 => Some(Self::KeyDestroyHmacSha384),
            BedrockId::KeygenHmacSha512 => Some(Self::KeygenHmacSha512),
            BedrockId::HmacSha512Sign => Some(Self::HmacSha512Sign),
            BedrockId::HmacSha512Verify => Some(Self::HmacSha512Verify),
            BedrockId::KeyDestroyHmacSha512 => Some(Self::KeyDestroyHmacSha512),
            BedrockId::KeygenMlKem1024 => Some(Self::KeygenMlKem1024),
            BedrockId::MlKem1024Encap => Some(Self::MlKem1024Encap),
            BedrockId::MlKem1024Decap => Some(Self::MlKem1024Decap),
            BedrockId::KeyDestroyMlKem1024 => Some(Self::KeyDestroyMlKem1024),
            BedrockId::KeyDestroyKdfSecret => Some(Self::KeyDestroyKdfSecret),
            BedrockId::HkdfSha384DeriveAes256Gcm => Some(Self::HkdfSha384DeriveAes256Gcm),
            BedrockId::HkdfSha384DeriveHmacSha384 => Some(Self::HkdfSha384DeriveHmacSha384),
            BedrockId::HkdfSha512DeriveHmacSha512 => Some(Self::HkdfSha512DeriveHmacSha512),
            BedrockId::HkdfSha384DeriveKdfSecret => Some(Self::HkdfSha384DeriveKdfSecret),
            BedrockId::KeyOpen(KeyAlg::MlDsa87) => Some(Self::KeyOpenMlDsa87),
            BedrockId::KeyOpen(KeyAlg::Ed25519) => Some(Self::KeyOpenEd25519),
            BedrockId::KeyOpen(KeyAlg::Aes256Gcm) => Some(Self::KeyOpenAes256Gcm),
            BedrockId::KeyOpen(KeyAlg::HmacSha256) => Some(Self::KeyOpenHmacSha256),
            BedrockId::KeyOpen(KeyAlg::HmacSha384) => Some(Self::KeyOpenHmacSha384),
            BedrockId::KeyOpen(KeyAlg::HmacSha512) => Some(Self::KeyOpenHmacSha512),
            BedrockId::KeyOpen(KeyAlg::MlKem1024) => Some(Self::KeyOpenMlKem1024),
            BedrockId::KeyOpen(KeyAlg::KdfSecret) => Some(Self::KeyOpenKdfSecret),
            BedrockId::KeyRelease(KeyAlg::MlDsa87) => Some(Self::KeyReleaseMlDsa87),
            BedrockId::KeyRelease(KeyAlg::Ed25519) => Some(Self::KeyReleaseEd25519),
            BedrockId::KeyRelease(KeyAlg::Aes256Gcm) => Some(Self::KeyReleaseAes256Gcm),
            BedrockId::KeyRelease(KeyAlg::HmacSha256) => Some(Self::KeyReleaseHmacSha256),
            BedrockId::KeyRelease(KeyAlg::HmacSha384) => Some(Self::KeyReleaseHmacSha384),
            BedrockId::KeyRelease(KeyAlg::HmacSha512) => Some(Self::KeyReleaseHmacSha512),
            BedrockId::KeyRelease(KeyAlg::MlKem1024) => Some(Self::KeyReleaseMlKem1024),
            BedrockId::KeyRelease(KeyAlg::KdfSecret) => Some(Self::KeyReleaseKdfSecret),
            BedrockId::KeygenEcdsaP384 => Some(Self::KeygenEcdsaP384),
            BedrockId::SignEcdsaP384 => Some(Self::SignEcdsaP384),
            BedrockId::VerifyEcdsaP384 => Some(Self::VerifyEcdsaP384),
            BedrockId::KeyDestroyEcdsaP384 => Some(Self::KeyDestroyEcdsaP384),
            BedrockId::KeyOpen(KeyAlg::EcdsaP384) => Some(Self::KeyOpenEcdsaP384),
            BedrockId::KeyRelease(KeyAlg::EcdsaP384) => Some(Self::KeyReleaseEcdsaP384),
            BedrockId::TlsAcceptWithKey => Some(Self::TlsAcceptWithKey),
            BedrockId::UiSize => Some(Self::UiSize),
            BedrockId::UiSetTitle => Some(Self::UiSetTitle),
            BedrockId::UiMeasureText => Some(Self::UiMeasureText),
            BedrockId::UiPresent => Some(Self::UiPresent),
            BedrockId::UiPollEvent => Some(Self::UiPollEvent),
            BedrockId::UiImageStat => Some(Self::UiImageStat),
            BedrockId::UiImageLoad => Some(Self::UiImageLoad),
            BedrockId::UiImageCreate => Some(Self::UiImageCreate),
            BedrockId::UiImageEncodePng => Some(Self::UiImageEncodePng),
            BedrockId::UiImageFree => Some(Self::UiImageFree),
            BedrockId::UiImageRender => Some(Self::UiImageRender),
            BedrockId::UiClipboardGet => Some(Self::UiClipboardGet),
            BedrockId::UiClipboardSet => Some(Self::UiClipboardSet),
            BedrockId::VerifyMlDsa87Ctx => Some(Self::VerifyMlDsa87Ctx),
            BedrockId::TrustCount => Some(Self::TrustCount),
            BedrockId::TrustLookup => Some(Self::TrustLookup),
            BedrockId::TrustAt => Some(Self::TrustAt),
            BedrockId::InflateRaw => Some(Self::InflateRaw),
            BedrockId::UiFontLoad => Some(Self::UiFontLoad),
            BedrockId::UiFontFree => Some(Self::UiFontFree),
            BedrockId::UiFontMetrics => Some(Self::UiFontMetrics),
            BedrockId::UiSetFullscreen => Some(Self::UiSetFullscreen),
            BedrockId::Crc32 => Some(Self::Crc32),
            BedrockId::UiMeasureTextFx => Some(Self::UiMeasureTextFx),
            BedrockId::UiTextAdvances => Some(Self::UiTextAdvances),
            BedrockId::UiFontLineMetrics => Some(Self::UiFontLineMetrics),
            BedrockId::ConnSetDeadline => Some(Self::ConnSetDeadline),
            BedrockId::NetConnectTimeout => Some(Self::NetConnectTimeout),
            BedrockId::NetScopedConnectTimeout => Some(Self::NetScopedConnectTimeout),
            BedrockId::ChanTryRecv => Some(Self::ChanTryRecv),
            BedrockId::ExitSet => Some(Self::ExitSet),
            BedrockId::Blake3 => Some(Self::Blake3),
            BedrockId::SignMlDsa87Ctx => Some(Self::SignMlDsa87Ctx),
            BedrockId::FsLock => Some(Self::FsLock),
            BedrockId::FsSyncDir => Some(Self::FsSyncDir),
            BedrockId::ConnShutdown => Some(Self::ConnShutdown),
            BedrockId::ChanSendWait => Some(Self::ChanSendWait),
            BedrockId::NetPing => Some(Self::NetPing),
            BedrockId::NetScopedPing => Some(Self::NetScopedPing),
            _ => None,
        }
    }

    pub const fn to_bedrock_id(self) -> BedrockId {
        match self {
            Self::TraceEmit => BedrockId::TraceEmit,
            Self::StreamClose => BedrockId::StreamClose,
            Self::StdinClose => BedrockId::StdinClose,
            Self::StderrClose => BedrockId::StderrClose,
            Self::FsOpen => BedrockId::FsOpen,
            Self::FsSubdir => BedrockId::FsSubdir,
            Self::FsRootClose => BedrockId::FsRootClose,
            Self::FsRead => BedrockId::FsRead,
            Self::FsWrite => BedrockId::FsWrite,
            Self::FsSync => BedrockId::FsSync,
            Self::FsClose => BedrockId::FsClose,
            Self::FsStat => BedrockId::FsStat,
            Self::FsList => BedrockId::FsList,
            Self::FsRemove => BedrockId::FsRemove,
            Self::FsRename => BedrockId::FsRename,
            Self::FsMkdir => BedrockId::FsMkdir,
            Self::NetResolve => BedrockId::NetResolve,
            Self::NetConnect => BedrockId::NetConnect,
            Self::NetListen => BedrockId::NetListen,
            Self::NetAccept => BedrockId::NetAccept,
            Self::NetRestrict => BedrockId::NetRestrict,
            Self::NetScopedConnect => BedrockId::NetScopedConnect,
            Self::NetScopedClose => BedrockId::NetScopedClose,
            Self::ConnRead => BedrockId::ConnRead,
            Self::ConnWrite => BedrockId::ConnWrite,
            Self::ConnClose => BedrockId::ConnClose,
            Self::ListenerClose => BedrockId::ListenerClose,
            Self::UdpSend => BedrockId::UdpSend,
            Self::UdpRecv => BedrockId::UdpRecv,
            Self::RandomBytes => BedrockId::RandomBytes,
            Self::Sha256 => BedrockId::Sha256,
            Self::KeygenMlDsa87 => BedrockId::KeygenMlDsa87,
            Self::SignMlDsa87 => BedrockId::SignMlDsa87,
            Self::VerifyMlDsa87 => BedrockId::VerifyMlDsa87,
            Self::KeyDestroyMlDsa87 => BedrockId::KeyDestroyMlDsa87,
            Self::KeygenEd25519 => BedrockId::KeygenEd25519,
            Self::SignEd25519 => BedrockId::SignEd25519,
            Self::VerifyEd25519 => BedrockId::VerifyEd25519,
            Self::KeyDestroyEd25519 => BedrockId::KeyDestroyEd25519,
            Self::KeygenAes256Gcm => BedrockId::KeygenAes256Gcm,
            Self::AeadSealAes256Gcm => BedrockId::AeadSealAes256Gcm,
            Self::AeadOpenAes256Gcm => BedrockId::AeadOpenAes256Gcm,
            Self::KeyDestroyAes256Gcm => BedrockId::KeyDestroyAes256Gcm,
            Self::KeygenHmacSha256 => BedrockId::KeygenHmacSha256,
            Self::HmacSha256Sign => BedrockId::HmacSha256Sign,
            Self::HmacSha256Verify => BedrockId::HmacSha256Verify,
            Self::KeyDestroyHmacSha256 => BedrockId::KeyDestroyHmacSha256,
            Self::OtaApply => BedrockId::OtaApply,
            Self::TlsConnect => BedrockId::TlsConnect,
            Self::TlsAccept => BedrockId::TlsAccept,
            Self::TlsRead => BedrockId::TlsRead,
            Self::TlsWrite => BedrockId::TlsWrite,
            Self::TlsClose => BedrockId::TlsClose,
            Self::ChanNew => BedrockId::ChanNew,
            Self::TxDup => BedrockId::TxDup,
            Self::ChanSend => BedrockId::ChanSend,
            Self::ChanRecv => BedrockId::ChanRecv,
            Self::TxClose => BedrockId::TxClose,
            Self::RxClose => BedrockId::RxClose,
            Self::EnvGet => BedrockId::EnvGet,
            Self::ProcSpawn => BedrockId::ProcSpawn,
            Self::ChildWrite => BedrockId::ChildWrite,
            Self::ChildCloseStdin => BedrockId::ChildCloseStdin,
            Self::ChildRead => BedrockId::ChildRead,
            Self::ChildKill => BedrockId::ChildKill,
            Self::ChildWait => BedrockId::ChildWait,
            Self::ChanSendAfter => BedrockId::ChanSendAfter,
            Self::RxDup => BedrockId::RxDup,
            Self::RxDupConn => BedrockId::RxDupOf(Carry::Conn),
            Self::RxDupListener => BedrockId::RxDupOf(Carry::Listener),
            Self::RxDupFile => BedrockId::RxDupOf(Carry::File),
            Self::RxDupChild => BedrockId::RxDupOf(Carry::Child),
            Self::RxDupTx => BedrockId::RxDupOf(Carry::Tx),
            Self::RxDupRx => BedrockId::RxDupOf(Carry::Rx),
            Self::TotalCloseStream => BedrockId::Total(TotalClose::Stream),
            Self::TotalCloseStdin => BedrockId::Total(TotalClose::Stdin),
            Self::TotalCloseStderr => BedrockId::Total(TotalClose::Stderr),
            Self::TotalCloseFsRoot => BedrockId::Total(TotalClose::FsRoot),
            Self::TotalCloseFs => BedrockId::Total(TotalClose::Fs),
            Self::TotalCloseNetScoped => BedrockId::Total(TotalClose::NetScoped),
            Self::TotalCloseConn => BedrockId::Total(TotalClose::Conn),
            Self::TotalCloseListener => BedrockId::Total(TotalClose::Listener),
            Self::TotalCloseTls => BedrockId::Total(TotalClose::Tls),
            Self::TotalCloseTx => BedrockId::Total(TotalClose::Tx),
            Self::TotalCloseRx => BedrockId::Total(TotalClose::Rx),
            Self::TotalTxCloseConn => BedrockId::Total(TotalClose::CarryTx(Carry::Conn)),
            Self::TotalRxCloseConn => BedrockId::Total(TotalClose::CarryRx(Carry::Conn)),
            Self::TotalTxCloseListener => BedrockId::Total(TotalClose::CarryTx(Carry::Listener)),
            Self::TotalRxCloseListener => BedrockId::Total(TotalClose::CarryRx(Carry::Listener)),
            Self::TotalTxCloseFile => BedrockId::Total(TotalClose::CarryTx(Carry::File)),
            Self::TotalRxCloseFile => BedrockId::Total(TotalClose::CarryRx(Carry::File)),
            Self::TotalTxCloseChild => BedrockId::Total(TotalClose::CarryTx(Carry::Child)),
            Self::TotalRxCloseChild => BedrockId::Total(TotalClose::CarryRx(Carry::Child)),
            Self::TotalTxCloseTx => BedrockId::Total(TotalClose::CarryTx(Carry::Tx)),
            Self::TotalRxCloseTx => BedrockId::Total(TotalClose::CarryRx(Carry::Tx)),
            Self::TotalTxCloseRx => BedrockId::Total(TotalClose::CarryTx(Carry::Rx)),
            Self::TotalRxCloseRx => BedrockId::Total(TotalClose::CarryRx(Carry::Rx)),
            Self::TotalKeyDestroyMlDsa87 => BedrockId::Total(TotalClose::KeyMlDsa87),
            Self::TotalKeyDestroyEd25519 => BedrockId::Total(TotalClose::KeyEd25519),
            Self::TotalKeyDestroyAes256Gcm => BedrockId::Total(TotalClose::KeyAes256Gcm),
            Self::TotalKeyDestroyHmacSha256 => BedrockId::Total(TotalClose::KeyHmacSha256),
            Self::FsStatV2 => BedrockId::FsStatV2,
            Self::ConnPeerAddr => BedrockId::ConnPeerAddr,
            Self::GzipCompress => BedrockId::GzipCompress,
            Self::GzipDecompress => BedrockId::GzipDecompress,
            Self::ConnSetTimeouts => BedrockId::ConnSetTimeouts,
            Self::ArgsCount => BedrockId::ArgsCount,
            Self::ArgsGet => BedrockId::ArgsGet,
            Self::Sha384 => BedrockId::Sha384,
            Self::Sha512 => BedrockId::Sha512,
            Self::KeygenHmacSha384 => BedrockId::KeygenHmacSha384,
            Self::HmacSha384Sign => BedrockId::HmacSha384Sign,
            Self::HmacSha384Verify => BedrockId::HmacSha384Verify,
            Self::KeyDestroyHmacSha384 => BedrockId::KeyDestroyHmacSha384,
            Self::KeygenHmacSha512 => BedrockId::KeygenHmacSha512,
            Self::HmacSha512Sign => BedrockId::HmacSha512Sign,
            Self::HmacSha512Verify => BedrockId::HmacSha512Verify,
            Self::KeyDestroyHmacSha512 => BedrockId::KeyDestroyHmacSha512,
            Self::KeygenMlKem1024 => BedrockId::KeygenMlKem1024,
            Self::MlKem1024Encap => BedrockId::MlKem1024Encap,
            Self::MlKem1024Decap => BedrockId::MlKem1024Decap,
            Self::KeyDestroyMlKem1024 => BedrockId::KeyDestroyMlKem1024,
            Self::KeyDestroyKdfSecret => BedrockId::KeyDestroyKdfSecret,
            Self::HkdfSha384DeriveAes256Gcm => BedrockId::HkdfSha384DeriveAes256Gcm,
            Self::HkdfSha384DeriveHmacSha384 => BedrockId::HkdfSha384DeriveHmacSha384,
            Self::HkdfSha512DeriveHmacSha512 => BedrockId::HkdfSha512DeriveHmacSha512,
            Self::HkdfSha384DeriveKdfSecret => BedrockId::HkdfSha384DeriveKdfSecret,
            Self::KeyOpenMlDsa87 => BedrockId::KeyOpen(KeyAlg::MlDsa87),
            Self::KeyOpenEd25519 => BedrockId::KeyOpen(KeyAlg::Ed25519),
            Self::KeyOpenAes256Gcm => BedrockId::KeyOpen(KeyAlg::Aes256Gcm),
            Self::KeyOpenHmacSha256 => BedrockId::KeyOpen(KeyAlg::HmacSha256),
            Self::KeyOpenHmacSha384 => BedrockId::KeyOpen(KeyAlg::HmacSha384),
            Self::KeyOpenHmacSha512 => BedrockId::KeyOpen(KeyAlg::HmacSha512),
            Self::KeyOpenMlKem1024 => BedrockId::KeyOpen(KeyAlg::MlKem1024),
            Self::KeyOpenKdfSecret => BedrockId::KeyOpen(KeyAlg::KdfSecret),
            Self::KeyReleaseMlDsa87 => BedrockId::KeyRelease(KeyAlg::MlDsa87),
            Self::KeyReleaseEd25519 => BedrockId::KeyRelease(KeyAlg::Ed25519),
            Self::KeyReleaseAes256Gcm => BedrockId::KeyRelease(KeyAlg::Aes256Gcm),
            Self::KeyReleaseHmacSha256 => BedrockId::KeyRelease(KeyAlg::HmacSha256),
            Self::KeyReleaseHmacSha384 => BedrockId::KeyRelease(KeyAlg::HmacSha384),
            Self::KeyReleaseHmacSha512 => BedrockId::KeyRelease(KeyAlg::HmacSha512),
            Self::KeyReleaseMlKem1024 => BedrockId::KeyRelease(KeyAlg::MlKem1024),
            Self::KeyReleaseKdfSecret => BedrockId::KeyRelease(KeyAlg::KdfSecret),
            Self::KeygenEcdsaP384 => BedrockId::KeygenEcdsaP384,
            Self::SignEcdsaP384 => BedrockId::SignEcdsaP384,
            Self::VerifyEcdsaP384 => BedrockId::VerifyEcdsaP384,
            Self::KeyDestroyEcdsaP384 => BedrockId::KeyDestroyEcdsaP384,
            Self::KeyOpenEcdsaP384 => BedrockId::KeyOpen(KeyAlg::EcdsaP384),
            Self::KeyReleaseEcdsaP384 => BedrockId::KeyRelease(KeyAlg::EcdsaP384),
            Self::TlsAcceptWithKey => BedrockId::TlsAcceptWithKey,
            Self::UiSize => BedrockId::UiSize,
            Self::UiSetTitle => BedrockId::UiSetTitle,
            Self::UiMeasureText => BedrockId::UiMeasureText,
            Self::UiPresent => BedrockId::UiPresent,
            Self::UiPollEvent => BedrockId::UiPollEvent,
            Self::UiImageStat => BedrockId::UiImageStat,
            Self::UiImageLoad => BedrockId::UiImageLoad,
            Self::UiImageCreate => BedrockId::UiImageCreate,
            Self::UiImageEncodePng => BedrockId::UiImageEncodePng,
            Self::UiImageFree => BedrockId::UiImageFree,
            Self::UiImageRender => BedrockId::UiImageRender,
            Self::UiClipboardGet => BedrockId::UiClipboardGet,
            Self::UiClipboardSet => BedrockId::UiClipboardSet,
            Self::VerifyMlDsa87Ctx => BedrockId::VerifyMlDsa87Ctx,
            Self::TrustCount => BedrockId::TrustCount,
            Self::TrustLookup => BedrockId::TrustLookup,
            Self::TrustAt => BedrockId::TrustAt,
            Self::InflateRaw => BedrockId::InflateRaw,
            Self::UiFontLoad => BedrockId::UiFontLoad,
            Self::UiFontFree => BedrockId::UiFontFree,
            Self::UiFontMetrics => BedrockId::UiFontMetrics,
            Self::UiSetFullscreen => BedrockId::UiSetFullscreen,
            Self::Crc32 => BedrockId::Crc32,
            Self::UiMeasureTextFx => BedrockId::UiMeasureTextFx,
            Self::UiTextAdvances => BedrockId::UiTextAdvances,
            Self::UiFontLineMetrics => BedrockId::UiFontLineMetrics,
            Self::ConnSetDeadline => BedrockId::ConnSetDeadline,
            Self::NetConnectTimeout => BedrockId::NetConnectTimeout,
            Self::NetScopedConnectTimeout => BedrockId::NetScopedConnectTimeout,
            Self::ChanTryRecv => BedrockId::ChanTryRecv,
            Self::ExitSet => BedrockId::ExitSet,
            Self::Blake3 => BedrockId::Blake3,
            Self::SignMlDsa87Ctx => BedrockId::SignMlDsa87Ctx,
            Self::FsLock => BedrockId::FsLock,
            Self::FsSyncDir => BedrockId::FsSyncDir,
            Self::ConnShutdown => BedrockId::ConnShutdown,
            Self::ChanSendWait => BedrockId::ChanSendWait,
            Self::NetPing => BedrockId::NetPing,
            Self::NetScopedPing => BedrockId::NetScopedPing,
            carry => {
                let i = (carry as u8 - BIRC_OP_CHAN_CARRY_BASE) as usize;
                BedrockId::ChanCarry(ChanCarryOp::ALL[i % 6], Carry::ALL[i / 6])
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMapEntry {
    pub pc: u32,
    pub byte_offset: u32,
    pub subgraph_hash: SubgraphHash,
    pub region: RegionId,
    pub node: Option<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashProvenance {
    pub pc: u32,
    pub subgraph_hash: SubgraphHash,
    pub region: RegionId,
    pub node: Option<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSiteMeta {
    pub target: SubgraphHash,
    pub arg_types: Vec<Type>,
    pub result_types: Vec<Type>,
    pub effects: EffectMask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Instr {
    ConstI64 {
        dst: u16,
        val: i64,
    },
    ConstBool {
        dst: u16,
        val: bool,
    },
    ConstStr {
        dst: u16,
        str_idx: u16,
    },
    Move {
        dst: u16,
        src: u16,
    },
    PrimOp {
        op: PrimOp,
        dst: u16,
        lhs: u16,
        rhs: u16,
    },
    StdoutWrite {
        cap_dst: u16,
        cap_src: u16,
        msg: u16,
    },
    KvGet {
        cap_dst: u16,
        val_dst: u16,
        cap_src: u16,
        key: u16,
    },
    KvPut {
        cap_dst: u16,
        cap_src: u16,
        key: u16,
        val: u16,
    },
    Call {
        target_idx: u16,
        args: Vec<u16>,
        dsts: Vec<u16>,
    },
    JumpIfFalse {
        cond: u16,
        target_pc: u32,
    },
    JumpIfTrue {
        cond: u16,
        target_pc: u32,
    },
    Jump {
        target_pc: u32,
    },
    Return {
        srcs: Vec<u16>,
    },
    I64ToStr {
        dst: u16,
        src: u16,
    },
    SecretGet {
        cap_dst: u16,
        val_dst: u16,
        cap_src: u16,
        key: u16,
    },
    ClockNowMs {
        cap_dst: u16,
        ts_dst: u16,
        cap_src: u16,
    },
    HttpRespond {
        cap_dst: u16,
        cap_src: u16,
        status: u16,
        body: u16,
    },
    Not {
        dst: u16,
        src: u16,
    },
    ConstBytes {
        dst: u16,
        bytes_idx: u16,
    },
    PrimUnary {
        op: PrimOp,
        dst: u16,
        src: u16,
    },
    PrimMulti {
        op: PrimOp,
        args: Vec<u16>,
        dsts: Vec<u16>,
    },
    KvLookup {
        cap_dst: u16,
        hit_dst: u16,
        val_dst: u16,
        cap_src: u16,
        key: u16,
    },
    SecretEq {
        cap_dst: u16,
        eq_dst: u16,
        cap_src: u16,
        name: u16,
        provided: u16,
    },
    MonoNowNs {
        cap_dst: u16,
        ns_dst: u16,
        cap_src: u16,
    },
    SleepMs {
        cap_dst: u16,
        cap_src: u16,
        ms: u16,
    },
    StreamWrite {
        cap_dst: u16,
        ok_dst: u16,
        n_dst: u16,
        cap_src: u16,
        data: u16,
    },
    StderrWrite {
        cap_dst: u16,
        ok_dst: u16,
        n_dst: u16,
        cap_src: u16,
        data: u16,
    },
    StreamRead {
        cap_dst: u16,
        ok_dst: u16,
        data_dst: u16,
        err_dst: u16,
        cap_src: u16,
        max_len: u16,
    },
    Inject {
        dst: u16,
        sum_idx: u16,
        tag: u16,
        args: Vec<u16>,
    },
    SwitchTag {
        scrutinee: u16,
        targets: Vec<u32>,
    },
    UnpackSum {
        scrutinee: u16,
        expected_tag: u16,
        dsts: Vec<u16>,
    },
    BedrockExt {
        op: BedrockExtOp,
        inputs: Vec<u16>,
        outputs: Vec<u16>,
        meta_a: u32,
        meta_b: u32,
    },
    /// v0.7b hardware contract; `param` is the instance (pin, channel, bus). Opcode 32.
    Periph {
        op: PeriphOp,
        param: u16,
        inputs: Vec<u16>,
        outputs: Vec<u16>,
    },
    /// v0.9a structured fork-join (`NodeKind::Par`). Opcode 33.
    ///
    /// Each branch is its own **frame**: a code range in this image that starts at
    /// `entry_pc` and runs, with a fresh register file of `nregs` registers, until a `Return`
    /// (whose `srcs` are the branch results). Frames sit after the root frame's code (the
    /// compiler appends them after the root `Return`); ordinary control flow never enters
    /// one, only `Par` does. Inside a frame, jump targets are absolute pcs.
    ///
    /// Semantics: branch *i* gets the values of the *parent* registers `args` in its frame
    /// registers `0..args.len()`; when every branch has returned, branch *i*'s results go to
    /// the parent registers `dsts` (same count as its `Return`). Branches are unordered: an
    /// engine may run them concurrently or one after another in index order (the `no_std`
    /// VM runs them in index order). Fuel: each branch starts with the fuel left at the
    /// `Par`, then the sum used is charged (`OutOfFuel` if it exceeds what was left). Every
    /// branch runs to completion; the error of the lowest-index failing branch wins.
    ///
    /// Encoding (all integers little-endian):
    ///
    /// ```text
    /// u8   opcode = 33
    /// u16  branch_count                 1..=64
    /// branch_count times:
    ///   u32  entry_pc                   < code len; the frame's first instruction
    ///   u16  nregs                      frame register count; <= image num_regs,
    ///                                   >= args_len
    ///   u16  args_len, then args_len  x u16   parent registers (each < image num_regs)
    ///   u16  dsts_len, then dsts_len  x u16   parent registers (each < image num_regs)
    /// ```
    ///
    /// Every register named inside a frame is below that frame's `nregs` (writes outside it
    /// are a runtime error in the std VM). `nregs` lets a small VM size the frame window
    /// exactly; the image-wide `num_regs` is the max over the root frame and all branch frames.
    Par {
        branches: Vec<ParBranch>,
    },
    /// v0.9b detached task (`NodeKind::Spawn`). Opcode 34.
    ///
    /// Starts the subgraph `call_targets[target_idx]` (whose `arg_types` are the task's
    /// arguments; its `result_types` are left empty, as a task may return anything) on the
    /// values of `args[1..]`; `args[0]`
    /// is the `Cap<Sched>`. Writes the `Cap<Sched>` back to `sched_dst` and
    /// `Sum[(), (arg_types..., I64 err)]` (`sum_defs[sum_idx]`) to `sum_dst`: tag 0 once the
    /// task is started, tag 1 with every argument handed back if the host refuses.
    ///
    /// Encoding (all integers little-endian):
    ///
    /// ```text
    /// u8   opcode = 34
    /// u16  target_idx                   < call_targets len (result_types empty: unchecked)
    /// u16  sum_idx                      < sum_defs len; == Sum[(), (arg_types..., I64)]
    /// u16  args_len, then args_len x u16   registers: the sched cap, then the task args
    ///                                   (args_len == 1 + arg_types len)
    /// u16  sched_dst
    /// u16  sum_dst
    /// ```
    Spawn {
        target_idx: u16,
        sum_idx: u16,
        args: Vec<u16>,
        sched_dst: u16,
        sum_dst: u16,
    },
    /// v0.13 typed channel (`NodeKind::ChanTyped`). Opcode 35.
    ///
    /// Carries the message type `ty` inline (rather than a closed [`BedrockId`]), because the
    /// op's input/output types and capability law are chosen by `ty`. The compiler interns any
    /// `Sum` in `ty` (and in the op's input/output types) into `sum_defs` before emitting.
    ///
    /// Encoding (all integers little-endian):
    ///
    /// ```text
    /// u8   opcode = 35
    /// u8   op                      ChanTypedOp::index() (0..=14)
    /// u16  arm                     only ops 7-10 (v0.14 event sources)
    /// u16  pin / panel             only ops 8 (gpio_watch_t) and 9 (touch_watch_t)
    /// Type ty                      message type (encoded like a sum field; a Sum is a
    ///                              u16 index into sum_defs)
    /// u16  inputs_len, then inputs_len  x u16   registers
    /// u16  outputs_len, then outputs_len x u16  registers
    /// ```
    ChanTyped {
        op: ChanTypedOp,
        ty: Type,
        inputs: Vec<u16>,
        outputs: Vec<u16>,
    },
}

/// One branch of `Instr::Par`; see its encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParBranch {
    pub entry_pc: u32,
    pub nregs: u16,
    pub args: Vec<u16>,
    pub dsts: Vec<u16>,
}

/// Opcode of `Instr::Par` (v0.9a).
pub const OP_PAR: u8 = 33;
/// Opcode of `Instr::Spawn` (v0.9b).
pub const OP_SPAWN: u8 = 34;
/// Opcode of `Instr::ChanTyped` (v0.13).
pub const OP_CHAN_TYPED: u8 = 35;
/// Most branches a `par` may have (`NodeKind::Par`, checked by the front end too).
pub const PAR_MAX_BRANCHES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytecodeImage {
    pub core_hash: SubgraphHash,
    pub declared_effects: EffectMask,
    pub arg_types: Vec<Type>,
    pub result_types: Vec<Type>,
    pub num_regs: u16,
    #[serde(default)]
    pub sum_defs: Vec<Vec<Vec<Type>>>,
    pub const_strs: Vec<String>,
    #[serde(default)]
    pub const_bytes: Vec<Vec<u8>>,
    pub call_targets: Vec<CallSiteMeta>,
    pub code: Vec<Instr>,
    pub source_map: Vec<SourceMapEntry>,
}

/// Hit, miss, and entry counts for a shared [`ImageCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImageCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
}

/// Compiled callee images keyed by verified BLAKE3 [`SubgraphHash`]. A multi-tenant host
/// shares one cache so identical cells compile once. Call sites still check
/// `declared_effects`, `arg_types`, and `result_types` on every hit, so sharing an
/// `Arc<BytecodeImage>` across tenants is sound.
#[derive(Default)]
pub struct ImageCache {
    images: std::sync::Mutex<HashMap<SubgraphHash, std::sync::Arc<BytecodeImage>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl ImageCache {
    pub fn get(&self, hash: SubgraphHash) -> Option<std::sync::Arc<BytecodeImage>> {
        let found = self.lock().get(&hash).cloned();
        if found.is_some() {
            self.hits.fetch_add(1, AtomicOrdering::Relaxed);
        } else {
            self.misses.fetch_add(1, AtomicOrdering::Relaxed);
        }
        found
    }

    /// Stores `image` unless another thread already did; returns the stored image.
    pub fn insert(
        &self,
        hash: SubgraphHash,
        image: BytecodeImage,
    ) -> std::sync::Arc<BytecodeImage> {
        self.lock()
            .entry(hash)
            .or_insert_with(|| std::sync::Arc::new(image))
            .clone()
    }

    pub fn stats(&self) -> ImageCacheStats {
        ImageCacheStats {
            hits: self.hits.load(AtomicOrdering::Relaxed),
            misses: self.misses.load(AtomicOrdering::Relaxed),
            entries: self.len(),
        }
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops cached images whose hash is not in `live`. Shared cells still referenced by
    /// another tenant stay warm.
    pub fn retain_hashes(&self, live: &HashSet<SubgraphHash>) {
        self.lock().retain(|hash, _| live.contains(hash));
    }

    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<SubgraphHash, std::sync::Arc<BytecodeImage>>> {
        self.images.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The checks `resolve_task_target` makes on a spawn target, for an image taken from the cache.
fn check_spawn_sig(
    image: &BytecodeImage,
    arg_types: &[Type],
    effects: EffectMask,
) -> Result<(), String> {
    if image.declared_effects != effects {
        return Err(format!(
            "spawn target effects mismatch: expected {:?}, got {:?}",
            effects, image.declared_effects
        ));
    }
    if image.arg_types != arg_types {
        return Err(format!(
            "spawn target arg types mismatch: expected {arg_types:?}, got {:?}",
            image.arg_types
        ));
    }
    Ok(())
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BytecodeError {
    #[error("invalid BIRC magic header")]
    InvalidMagic,
    #[error("unsupported BIRC version {0}")]
    UnsupportedVersion(u8),
    #[error("truncated or malformed BIRC bytecode: {0}")]
    Malformed(String),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VmError {
    #[error("VM execution ran out of fuel")]
    OutOfFuel(Option<CrashProvenance>),
    #[error("argument mismatch: {0}")]
    ArgMismatch(String),
    #[error("linear capability token mismatch: {0}")]
    TokenMismatch(String),
    #[error("VM runtime error: {message}")]
    RuntimeError {
        message: String,
        provenance: Option<CrashProvenance>,
    },
    #[error(transparent)]
    Decode(#[from] BytecodeError),
    #[error("VM memory limit exceeded: limit {limit} bytes")]
    MemoryLimitExceeded {
        limit: u64,
        provenance: Option<CrashProvenance>,
    },
}

struct Compiler<'a> {
    ir: &'a Program,
    subgraph_hash: SubgraphHash,
    next_reg: u16,
    sum_defs: Vec<Vec<Vec<Type>>>,
    sum_intern: HashMap<Vec<Vec<Type>>, u16>,
    const_strs: Vec<String>,
    str_intern: HashMap<String, u16>,
    const_bytes: Vec<Vec<u8>>,
    bytes_intern: HashMap<Vec<u8>, u16>,
    call_targets: Vec<CallSiteMeta>,
    code: Vec<Instr>,
    source_map: Vec<SourceMapEntry>,
    port_regs: HashMap<SrcPort, u16>,
    /// `par` branch frames compiled so far, each with frame-local pcs and registers. A
    /// `Par`'s `entry_pc` holds an index into this list until `compile_to_bytecode` lays the
    /// frames out after the root code.
    frames: Vec<CompiledFrame>,
}

/// A `par` branch frame before layout: its own code, source map and register count.
struct CompiledFrame {
    code: Vec<Instr>,
    source_map: Vec<SourceMapEntry>,
    nregs: u16,
}

impl<'a> Compiler<'a> {
    fn new(prog: &'a CommittedProgram) -> Self {
        Self {
            ir: &prog.program,
            subgraph_hash: SubgraphHash(prog.hash),
            next_reg: 0,
            sum_defs: Vec::new(),
            sum_intern: HashMap::new(),
            const_strs: Vec::new(),
            str_intern: HashMap::new(),
            const_bytes: Vec::new(),
            bytes_intern: HashMap::new(),
            call_targets: Vec::new(),
            code: Vec::new(),
            source_map: Vec::new(),
            port_regs: HashMap::new(),
            frames: Vec::new(),
        }
    }

    /// Compiles `region` as a standalone frame (a `par` branch): arguments in registers
    /// `0..nargs`, ends in `Return`, registers allocated on their own. Returns its index.
    fn compile_frame(&mut self, region: RegionId, nargs: usize) -> usize {
        let saved_code = std::mem::take(&mut self.code);
        let saved_map = std::mem::take(&mut self.source_map);
        let saved_next = std::mem::replace(&mut self.next_reg, 0);

        let arg_regs = self.alloc_regs(nargs);
        for (i, r) in arg_regs.into_iter().enumerate() {
            self.port_regs
                .insert(SrcPort::RegionArg(region, i as u16), r);
        }
        let res = self.lower_region(region);
        self.emit(Instr::Return { srcs: res }, region, None);
        let nregs = allocate_registers(&mut self.code, nargs, self.next_reg);

        let frame = CompiledFrame {
            code: std::mem::replace(&mut self.code, saved_code),
            source_map: std::mem::replace(&mut self.source_map, saved_map),
            nregs,
        };
        self.next_reg = saved_next;
        self.frames.push(frame);
        self.frames.len() - 1
    }

    fn intern_type(&mut self, ty: &Type) {
        match ty {
            Type::Sum(variants) => {
                let _ = self.intern_sum(variants);
            }
            // v0.13 typed caps carry a message `Type` payload that itself may be a `Sum`;
            // intern it so `encode_type` can reference it by index.
            Type::Cap(ResourceId::TxT(inner) | ResourceId::RxT(inner)) => {
                self.intern_type(inner);
            }
            _ => {}
        }
    }

    fn intern_sum(&mut self, variants: &[Vec<Type>]) -> u16 {
        if let Some(&idx) = self.sum_intern.get(variants) {
            return idx;
        }
        // Topological order: intern all nested field sums BEFORE assigning parent index.
        for fields in variants {
            for field_ty in fields {
                self.intern_type(field_ty);
            }
        }
        let idx = u16::try_from(self.sum_defs.len()).expect("sum_defs exceeded u16::MAX");
        let owned = variants.to_vec();
        self.sum_defs.push(owned.clone());
        self.sum_intern.insert(owned, idx);
        idx
    }

    fn alloc_reg(&mut self) -> u16 {
        let r = self.next_reg;
        self.next_reg = self
            .next_reg
            .checked_add(1)
            .expect("bytecode register count exceeded u16::MAX");
        r
    }

    fn alloc_regs(&mut self, count: usize) -> Vec<u16> {
        (0..count).map(|_| self.alloc_reg()).collect()
    }

    fn intern_str(&mut self, s: &str) -> u16 {
        if let Some(&idx) = self.str_intern.get(s) {
            return idx;
        }
        let idx =
            u16::try_from(self.const_strs.len()).expect("const string pool exceeded u16::MAX");
        self.const_strs.push(s.to_owned());
        self.str_intern.insert(s.to_owned(), idx);
        idx
    }

    fn intern_bytes(&mut self, b: &[u8]) -> u16 {
        if let Some(&idx) = self.bytes_intern.get(b) {
            return idx;
        }
        let idx =
            u16::try_from(self.const_bytes.len()).expect("const bytes pool exceeded u16::MAX");
        let owned = b.to_vec();
        self.const_bytes.push(owned.clone());
        self.bytes_intern.insert(owned, idx);
        idx
    }

    fn intern_call(&mut self, meta: CallSiteMeta) -> u16 {
        if let Some(pos) = self.call_targets.iter().position(|m| m == &meta) {
            return pos as u16;
        }
        let idx =
            u16::try_from(self.call_targets.len()).expect("call target table exceeded u16::MAX");
        self.call_targets.push(meta);
        idx
    }

    fn emit(&mut self, instr: Instr, region: RegionId, node: Option<NodeId>) -> usize {
        let pc = self.code.len();
        self.code.push(instr);
        self.source_map.push(SourceMapEntry {
            pc: u32::try_from(pc).expect("bytecode pc exceeded u32::MAX"),
            byte_offset: 0,
            subgraph_hash: self.subgraph_hash,
            region,
            node,
        });
        pc
    }

    fn resolve_src(&self, src: SrcPort) -> u16 {
        *self
            .port_regs
            .get(&src)
            .unwrap_or_else(|| panic!("unmapped source port {src:?}"))
    }

    fn topo_sort_region(&self, region_id: RegionId) -> Vec<NodeId> {
        let region = &self.ir.regions[&region_id];
        let node_set: HashSet<NodeId> = region.nodes.iter().copied().collect();
        let mut in_degree: HashMap<NodeId, usize> = HashMap::with_capacity(region.nodes.len());
        let mut adj: HashMap<NodeId, Vec<NodeId>> = HashMap::with_capacity(region.nodes.len());

        for &nid in &region.nodes {
            in_degree.insert(nid, 0);
            adj.insert(nid, Vec::new());
        }

        for &nid in &region.nodes {
            let node = &self.ir.nodes[&nid];
            for &src in &node.inputs {
                if let SrcPort::NodeOut(src_nid, _) = src {
                    assert!(
                        node_set.contains(&src_nid) && src_nid != nid,
                        "invalid intra-region dependency {src_nid:?} -> {nid:?} in {region_id:?}"
                    );
                    adj.get_mut(&src_nid).unwrap().push(nid);
                    *in_degree.get_mut(&nid).unwrap() += 1;
                }
            }
        }

        let mut queue = VecDeque::new();
        for &nid in &region.nodes {
            if in_degree[&nid] == 0 {
                queue.push_back(nid);
            }
        }

        let mut order = Vec::with_capacity(region.nodes.len());
        while let Some(nid) = queue.pop_front() {
            order.push(nid);
            if let Some(deps) = adj.get(&nid) {
                for &dep in deps {
                    let deg = in_degree.get_mut(&dep).unwrap();
                    *deg -= 1;
                    if *deg == 0 {
                        queue.push_back(dep);
                    }
                }
            }
        }

        assert_eq!(
            order.len(),
            region.nodes.len(),
            "cycle detected in {region_id:?}"
        );
        order
    }

    fn lower_region(&mut self, region_id: RegionId) -> Vec<u16> {
        let order = self.topo_sort_region(region_id);
        for nid in order {
            self.lower_node(region_id, nid);
        }
        let region = &self.ir.regions[&region_id];
        region
            .result_srcs
            .iter()
            .map(|&src| self.resolve_src(src))
            .collect()
    }

    fn lower_node(&mut self, region_id: RegionId, nid: NodeId) {
        let node = &self.ir.nodes[&nid];
        let in_regs: Vec<u16> = node.inputs.iter().map(|&s| self.resolve_src(s)).collect();

        match &node.kind {
            NodeKind::Const(lit) => {
                let dst = self.alloc_reg();
                let instr = match lit {
                    Lit::I64(val) => Instr::ConstI64 { dst, val: *val },
                    Lit::Bool(val) => Instr::ConstBool { dst, val: *val },
                    Lit::Str(s) => {
                        let str_idx = self.intern_str(s);
                        Instr::ConstStr { dst, str_idx }
                    }
                    Lit::Bytes(b) => {
                        let bytes_idx = self.intern_bytes(b);
                        Instr::ConstBytes { dst, bytes_idx }
                    }
                };
                self.emit(instr, region_id, Some(nid));
                self.port_regs.insert(SrcPort::NodeOut(nid, 0), dst);
            }
            NodeKind::PrimOp(op) => {
                if *op == PrimOp::I64ToStr {
                    let dst = self.alloc_reg();
                    self.emit(
                        Instr::I64ToStr {
                            dst,
                            src: in_regs[0],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), dst);
                } else if *op == PrimOp::Not {
                    let dst = self.alloc_reg();
                    self.emit(
                        Instr::Not {
                            dst,
                            src: in_regs[0],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), dst);
                } else if matches!(
                    op,
                    PrimOp::BytesLen
                        | PrimOp::BytesOfU8
                        | PrimOp::BytesOfU16Le
                        | PrimOp::BytesOfU32Le
                        | PrimOp::BytesOfU64Le
                        | PrimOp::StrAsBytes
                        | PrimOp::BitNot
                        | PrimOp::BufOfBytes
                        | PrimOp::BufFreeze
                        | PrimOp::Clz
                        | PrimOp::Ctz
                        | PrimOp::Popcnt
                ) {
                    let dst = self.alloc_reg();
                    self.emit(
                        Instr::PrimUnary {
                            op: *op,
                            dst,
                            src: in_regs[0],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), dst);
                } else if op.output_types().len() > 1 {
                    let dsts = self.alloc_regs(op.output_types().len());
                    self.emit(
                        Instr::PrimMulti {
                            op: *op,
                            args: in_regs,
                            dsts: dsts.clone(),
                        },
                        region_id,
                        Some(nid),
                    );
                    for (i, dst) in dsts.into_iter().enumerate() {
                        self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                    }
                } else {
                    let dst = self.alloc_reg();
                    self.emit(
                        Instr::PrimOp {
                            op: *op,
                            dst,
                            lhs: in_regs[0],
                            rhs: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), dst);
                }
            }
            NodeKind::PeriphCall { op, param } => {
                let dsts = self.alloc_regs(op.output_types(*param).len());
                self.emit(
                    Instr::Periph {
                        op: *op,
                        param: *param,
                        inputs: in_regs,
                        outputs: dsts.clone(),
                    },
                    region_id,
                    Some(nid),
                );
                for (i, &r) in dsts.iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), r);
                }
            }
            NodeKind::BedrockCall(id) => match id {
                BedrockId::StdoutWrite => {
                    let cap_dst = self.alloc_reg();
                    self.emit(
                        Instr::StdoutWrite {
                            cap_dst,
                            cap_src: in_regs[0],
                            msg: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                }
                BedrockId::KvGet => {
                    let cap_dst = self.alloc_reg();
                    let val_dst = self.alloc_reg();
                    self.emit(
                        Instr::KvGet {
                            cap_dst,
                            val_dst,
                            cap_src: in_regs[0],
                            key: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), val_dst);
                }
                BedrockId::KvPut => {
                    let cap_dst = self.alloc_reg();
                    self.emit(
                        Instr::KvPut {
                            cap_dst,
                            cap_src: in_regs[0],
                            key: in_regs[1],
                            val: in_regs[2],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                }
                BedrockId::SecretGet => {
                    let cap_dst = self.alloc_reg();
                    let val_dst = self.alloc_reg();
                    self.emit(
                        Instr::SecretGet {
                            cap_dst,
                            val_dst,
                            cap_src: in_regs[0],
                            key: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), val_dst);
                }
                BedrockId::ClockNowMs => {
                    let cap_dst = self.alloc_reg();
                    let ts_dst = self.alloc_reg();
                    self.emit(
                        Instr::ClockNowMs {
                            cap_dst,
                            ts_dst,
                            cap_src: in_regs[0],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), ts_dst);
                }
                BedrockId::HttpRespond => {
                    let cap_dst = self.alloc_reg();
                    self.emit(
                        Instr::HttpRespond {
                            cap_dst,
                            cap_src: in_regs[0],
                            status: in_regs[1],
                            body: in_regs[2],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                }
                BedrockId::KvLookup => {
                    let cap_dst = self.alloc_reg();
                    let hit_dst = self.alloc_reg();
                    let val_dst = self.alloc_reg();
                    self.emit(
                        Instr::KvLookup {
                            cap_dst,
                            hit_dst,
                            val_dst,
                            cap_src: in_regs[0],
                            key: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), hit_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 2), val_dst);
                }
                BedrockId::SecretEq => {
                    let cap_dst = self.alloc_reg();
                    let eq_dst = self.alloc_reg();
                    self.emit(
                        Instr::SecretEq {
                            cap_dst,
                            eq_dst,
                            cap_src: in_regs[0],
                            name: in_regs[1],
                            provided: in_regs[2],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), eq_dst);
                }
                BedrockId::MonoNowNs => {
                    let cap_dst = self.alloc_reg();
                    let ns_dst = self.alloc_reg();
                    self.emit(
                        Instr::MonoNowNs {
                            cap_dst,
                            ns_dst,
                            cap_src: in_regs[0],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), ns_dst);
                }
                BedrockId::SleepMs => {
                    let cap_dst = self.alloc_reg();
                    self.emit(
                        Instr::SleepMs {
                            cap_dst,
                            cap_src: in_regs[0],
                            ms: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                }
                BedrockId::StreamWrite => {
                    let cap_dst = self.alloc_reg();
                    let ok_dst = self.alloc_reg();
                    let n_dst = self.alloc_reg();
                    self.emit(
                        Instr::StreamWrite {
                            cap_dst,
                            ok_dst,
                            n_dst,
                            cap_src: in_regs[0],
                            data: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), ok_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 2), n_dst);
                }
                BedrockId::StderrWrite => {
                    let cap_dst = self.alloc_reg();
                    let ok_dst = self.alloc_reg();
                    let n_dst = self.alloc_reg();
                    self.emit(
                        Instr::StderrWrite {
                            cap_dst,
                            ok_dst,
                            n_dst,
                            cap_src: in_regs[0],
                            data: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), ok_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 2), n_dst);
                }
                BedrockId::StreamRead => {
                    let cap_dst = self.alloc_reg();
                    let ok_dst = self.alloc_reg();
                    let data_dst = self.alloc_reg();
                    let err_dst = self.alloc_reg();
                    self.emit(
                        Instr::StreamRead {
                            cap_dst,
                            ok_dst,
                            data_dst,
                            err_dst,
                            cap_src: in_regs[0],
                            max_len: in_regs[1],
                        },
                        region_id,
                        Some(nid),
                    );
                    self.port_regs.insert(SrcPort::NodeOut(nid, 0), cap_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 1), ok_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 2), data_dst);
                    self.port_regs.insert(SrcPort::NodeOut(nid, 3), err_dst);
                }
                other => {
                    let ext_op = BedrockExtOp::from_bedrock_id(*other)
                        .expect("all non-legacy BedrockId variants must map to BedrockExtOp");
                    let out_tys = other.output_types();
                    let dsts = self.alloc_regs(out_tys.len());
                    let (meta_a, meta_b) = if *other == BedrockId::TraceEmit {
                        (region_id.0, nid.0)
                    } else {
                        let mut sum_meta = 0u32;
                        for ty in &out_tys {
                            self.intern_type(ty);
                            if let Type::Sum(variants) = ty {
                                sum_meta = u32::from(self.intern_sum(variants));
                            }
                        }
                        (sum_meta, 0)
                    };
                    self.emit(
                        Instr::BedrockExt {
                            op: ext_op,
                            inputs: in_regs,
                            outputs: dsts.clone(),
                            meta_a,
                            meta_b,
                        },
                        region_id,
                        Some(nid),
                    );
                    for (i, &r) in dsts.iter().enumerate() {
                        self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), r);
                    }
                }
            },
            NodeKind::Call {
                target,
                arg_types,
                result_types,
                effects,
            } => {
                let target_idx = self.intern_call(CallSiteMeta {
                    target: *target,
                    arg_types: arg_types.clone(),
                    result_types: result_types.clone(),
                    effects: *effects,
                });
                let dsts = self.alloc_regs(result_types.len());
                self.emit(
                    Instr::Call {
                        target_idx,
                        args: in_regs,
                        dsts: dsts.clone(),
                    },
                    region_id,
                    Some(nid),
                );
                for (i, dst) in dsts.into_iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                }
            }
            NodeKind::Spawn {
                target,
                arg_types,
                effects,
            } => {
                let target_idx = self.intern_call(CallSiteMeta {
                    target: *target,
                    arg_types: arg_types.clone(),
                    result_types: Vec::new(),
                    effects: *effects,
                });
                let sum_ty = crate::ir::spawn_result_sum(arg_types);
                self.intern_type(&sum_ty);
                let Type::Sum(variants) = &sum_ty else {
                    unreachable!("spawn_result_sum is a sum")
                };
                let sum_idx = self.intern_sum(variants);
                let sched_dst = self.alloc_reg();
                let sum_dst = self.alloc_reg();
                self.emit(
                    Instr::Spawn {
                        target_idx,
                        sum_idx,
                        args: in_regs,
                        sched_dst,
                        sum_dst,
                    },
                    region_id,
                    Some(nid),
                );
                self.port_regs.insert(SrcPort::NodeOut(nid, 0), sched_dst);
                self.port_regs.insert(SrcPort::NodeOut(nid, 1), sum_dst);
            }
            NodeKind::Gamma {
                branches,
                output_types,
                ..
            } => {
                let pred_reg = in_regs[0];
                let forwarded_regs = &in_regs[1..];
                let gamma_out_regs = self.alloc_regs(output_types.len());

                let jif_pc = self.emit(
                    Instr::JumpIfFalse {
                        cond: pred_reg,
                        target_pc: 0,
                    },
                    region_id,
                    Some(nid),
                );

                // True branch: branches[1]
                for (i, &r) in forwarded_regs.iter().enumerate() {
                    self.port_regs
                        .insert(SrcPort::RegionArg(branches[1], i as u16), r);
                }
                let true_res = self.lower_region(branches[1]);
                for (&dst, &src) in gamma_out_regs.iter().zip(true_res.iter()) {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                }
                let jump_end_pc = self.emit(Instr::Jump { target_pc: 0 }, region_id, Some(nid));

                let false_pc = u32::try_from(self.code.len()).expect("code len exceeded u32::MAX");
                if let Instr::JumpIfFalse { target_pc, .. } = &mut self.code[jif_pc] {
                    *target_pc = false_pc;
                }

                // False branch: branches[0]
                for (i, &r) in forwarded_regs.iter().enumerate() {
                    self.port_regs
                        .insert(SrcPort::RegionArg(branches[0], i as u16), r);
                }
                let false_res = self.lower_region(branches[0]);
                for (&dst, &src) in gamma_out_regs.iter().zip(false_res.iter()) {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                }

                let end_pc = u32::try_from(self.code.len()).expect("code len exceeded u32::MAX");
                if let Instr::Jump { target_pc } = &mut self.code[jump_end_pc] {
                    *target_pc = end_pc;
                }

                for (i, dst) in gamma_out_regs.into_iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                }
            }
            NodeKind::Theta { body, loop_types } => {
                let m = loop_types.len();
                let theta_state_regs = self.alloc_regs(m);
                for (i, (&dst, &src)) in theta_state_regs.iter().zip(in_regs.iter()).enumerate() {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                    self.port_regs
                        .insert(SrcPort::RegionArg(*body, i as u16), dst);
                }

                let loop_start =
                    u32::try_from(self.code.len()).expect("code len exceeded u32::MAX");
                let body_res = self.lower_region(*body);
                let mut cont_reg = body_res[0];
                let next_regs = &body_res[1..];

                // Protect cont_reg if it aliases a loop state register overwritten below.
                if theta_state_regs.contains(&cont_reg) {
                    let saved = self.alloc_reg();
                    self.emit(
                        Instr::Move {
                            dst: saved,
                            src: cont_reg,
                        },
                        region_id,
                        Some(nid),
                    );
                    cont_reg = saved;
                }

                // Parallel-safe loop state update via fresh temporaries.
                let tmp_regs = self.alloc_regs(m);
                for (&dst, &src) in tmp_regs.iter().zip(next_regs.iter()) {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                }
                for (&dst, &src) in theta_state_regs.iter().zip(tmp_regs.iter()) {
                    self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                }

                self.emit(
                    Instr::JumpIfTrue {
                        cond: cont_reg,
                        target_pc: loop_start,
                    },
                    region_id,
                    Some(nid),
                );

                for (i, dst) in theta_state_regs.into_iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                }
            }
            NodeKind::Inject { variants, tag } => {
                let sum_idx = self.intern_sum(variants);
                let dst = self.alloc_reg();
                self.emit(
                    Instr::Inject {
                        dst,
                        sum_idx,
                        tag: *tag,
                        args: in_regs,
                    },
                    region_id,
                    Some(nid),
                );
                self.port_regs.insert(SrcPort::NodeOut(nid, 0), dst);
            }
            NodeKind::Match {
                variants,
                arms,
                output_types,
                ..
            } => {
                let _ = self.intern_sum(variants);
                for ty in output_types {
                    self.intern_type(ty);
                }
                let scrut_reg = in_regs[0];
                let fwd_regs = &in_regs[1..];
                let match_out_regs = self.alloc_regs(output_types.len());

                let switch_pc = self.emit(
                    Instr::SwitchTag {
                        scrutinee: scrut_reg,
                        targets: vec![0; arms.len()],
                    },
                    region_id,
                    Some(nid),
                );

                let mut arm_pcs = Vec::with_capacity(arms.len());
                let mut end_jumps = Vec::with_capacity(arms.len());
                for (tag_idx, &arm_rid) in arms.iter().enumerate() {
                    let arm_pc =
                        u32::try_from(self.code.len()).expect("code len exceeded u32::MAX");
                    arm_pcs.push(arm_pc);

                    let payload_len = variants[tag_idx].len();
                    let payload_regs = self.alloc_regs(payload_len);
                    self.emit(
                        Instr::UnpackSum {
                            scrutinee: scrut_reg,
                            expected_tag: u16::try_from(tag_idx)
                                .expect("arm tag exceeded u16::MAX"),
                            dsts: payload_regs.clone(),
                        },
                        region_id,
                        Some(nid),
                    );
                    for (i, &r) in payload_regs.iter().enumerate() {
                        self.port_regs
                            .insert(SrcPort::RegionArg(arm_rid, i as u16), r);
                    }
                    for (i, &r) in fwd_regs.iter().enumerate() {
                        self.port_regs
                            .insert(SrcPort::RegionArg(arm_rid, (payload_len + i) as u16), r);
                    }

                    let arm_res = self.lower_region(arm_rid);
                    for (&dst, &src) in match_out_regs.iter().zip(arm_res.iter()) {
                        self.emit(Instr::Move { dst, src }, region_id, Some(nid));
                    }
                    if tag_idx + 1 < arms.len() {
                        let jump_pc = self.emit(Instr::Jump { target_pc: 0 }, region_id, Some(nid));
                        end_jumps.push(jump_pc);
                    }
                }

                let end_pc = u32::try_from(self.code.len()).expect("code len exceeded u32::MAX");
                if let Instr::SwitchTag { targets, .. } = &mut self.code[switch_pc] {
                    *targets = arm_pcs;
                }
                for jump_pc in end_jumps {
                    if let Instr::Jump { target_pc } = &mut self.code[jump_pc] {
                        *target_pc = end_pc;
                    }
                }

                for (i, dst) in match_out_regs.into_iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                }
            }
            NodeKind::Hole(_) => {
                panic!("cannot compile uncommitted Hole node {nid:?}");
            }
            NodeKind::Par {
                branches,
                branch_inputs,
                branch_outputs,
            } => {
                let mut par_branches = Vec::with_capacity(branches.len());
                let mut off = 0;
                for (i, &rid) in branches.iter().enumerate() {
                    let n = branch_inputs[i].len();
                    let args = in_regs[off..off + n].to_vec();
                    off += n;
                    let frame = self.compile_frame(rid, n);
                    let dsts = self.alloc_regs(branch_outputs[i].len());
                    par_branches.push(ParBranch {
                        // Frame index until layout (`compile_to_bytecode`).
                        entry_pc: u32::try_from(frame).expect("frame count exceeded u32::MAX"),
                        nregs: 0,
                        args,
                        dsts,
                    });
                }
                let out_regs: Vec<u16> = par_branches
                    .iter()
                    .flat_map(|b| b.dsts.iter().copied())
                    .collect();
                self.emit(
                    Instr::Par {
                        branches: par_branches,
                    },
                    region_id,
                    Some(nid),
                );
                for (i, dst) in out_regs.into_iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), dst);
                }
            }
            // Free at run time: lowering gives each value its own register and emits code in
            // topological order, so aliasing each output to its input register already puts
            // every consumer of a `seq` output after every producer of a `seq` input.
            NodeKind::Seq { .. } => {
                for (i, &r) in in_regs.iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), r);
                }
            }
            NodeKind::ChanTyped { op, msg_ty } => {
                // Intern the message type (and any nested sums it references) so the inline
                // `ty` payload encodes as a sum index when it is a Sum. The op's output sums
                // are interned too: they are referenced by downstream `Match`/`Inject` and by
                // region result types.
                self.intern_type(msg_ty);
                let out_tys = chan_typed_output_types(*op, msg_ty);
                for ty in &out_tys {
                    self.intern_type(ty);
                }
                let dsts = self.alloc_regs(out_tys.len());
                self.emit(
                    Instr::ChanTyped {
                        op: *op,
                        ty: msg_ty.clone(),
                        inputs: in_regs,
                        outputs: dsts.clone(),
                    },
                    region_id,
                    Some(nid),
                );
                for (i, &r) in dsts.iter().enumerate() {
                    self.port_regs.insert(SrcPort::NodeOut(nid, i as u16), r);
                }
            }
        }
    }
}

pub fn compile_to_bytecode(prog: &CommittedProgram) -> BytecodeImage {
    let body_id = prog.program.body;
    let body = &prog.program.regions[&body_id];

    let mut compiler = Compiler::new(prog);
    for ty in &body.args {
        compiler.intern_type(ty);
    }
    for ty in &body.results {
        compiler.intern_type(ty);
    }
    for reg in prog.program.regions.values() {
        for ty in &reg.args {
            compiler.intern_type(ty);
        }
        for ty in &reg.results {
            compiler.intern_type(ty);
        }
    }
    for node in prog.program.nodes.values() {
        for ty in node.input_types() {
            compiler.intern_type(&ty);
        }
        for ty in node.output_types() {
            compiler.intern_type(&ty);
        }
    }

    let arg_regs = compiler.alloc_regs(body.args.len());
    for (i, reg) in arg_regs.into_iter().enumerate() {
        compiler
            .port_regs
            .insert(SrcPort::RegionArg(body_id, i as u16), reg);
    }

    let root_res = compiler.lower_region(body_id);
    compiler.emit(Instr::Return { srcs: root_res }, body_id, None);
    let mut num_regs = allocate_registers(&mut compiler.code, body.args.len(), compiler.next_reg);
    layout_par_frames(&mut compiler, &mut num_regs);

    let mut image = BytecodeImage {
        core_hash: SubgraphHash(prog.hash),
        declared_effects: prog.program.declared_effects,
        arg_types: body.args.clone(),
        result_types: body.results.clone(),
        num_regs,
        sum_defs: compiler.sum_defs,
        const_strs: compiler.const_strs,
        const_bytes: compiler.const_bytes,
        call_targets: compiler.call_targets,
        code: compiler.code,
        source_map: compiler.source_map,
    };

    let offsets = image.instr_byte_offsets();
    for entry in &mut image.source_map {
        entry.byte_offset = offsets[entry.pc as usize];
    }

    image
}

/// Appends the `par` branch frames after the root code: relocates their jumps and source map
/// to absolute pcs, then turns every `Par`'s frame index into the frame's entry pc and
/// register count. `num_regs` becomes the max over all frames.
fn layout_par_frames(compiler: &mut Compiler<'_>, num_regs: &mut u16) {
    let frames = std::mem::take(&mut compiler.frames);
    let mut starts = Vec::with_capacity(frames.len());
    let mut pos = compiler.code.len();
    for f in &frames {
        starts.push(u32::try_from(pos).expect("code len exceeded u32::MAX"));
        pos += f.code.len();
    }
    for (f, &start) in frames.iter().zip(&starts) {
        *num_regs = (*num_regs).max(f.nregs);
        for instr in &f.code {
            let mut instr = instr.clone();
            match &mut instr {
                Instr::Jump { target_pc }
                | Instr::JumpIfFalse { target_pc, .. }
                | Instr::JumpIfTrue { target_pc, .. } => *target_pc += start,
                Instr::SwitchTag { targets, .. } => targets.iter_mut().for_each(|t| *t += start),
                _ => {}
            }
            compiler.code.push(instr);
        }
        for entry in &f.source_map {
            let mut entry = entry.clone();
            entry.pc += start;
            compiler.source_map.push(entry);
        }
    }
    for instr in &mut compiler.code {
        if let Instr::Par { branches } = instr {
            for b in branches {
                let idx = b.entry_pc as usize;
                b.entry_pc = starts[idx];
                b.nregs = frames[idx].nregs;
            }
        }
    }
}

/// Visits every register operand of `instr`; the flag is true for registers it writes.
fn for_each_reg(instr: &mut Instr, f: &mut impl FnMut(&mut u16, bool)) {
    match instr {
        Instr::ConstI64 { dst, .. }
        | Instr::ConstBool { dst, .. }
        | Instr::ConstStr { dst, .. }
        | Instr::ConstBytes { dst, .. } => f(dst, true),
        Instr::Move { dst, src }
        | Instr::I64ToStr { dst, src }
        | Instr::Not { dst, src }
        | Instr::PrimUnary { dst, src, .. } => {
            f(src, false);
            f(dst, true);
        }
        Instr::PrimOp { dst, lhs, rhs, .. } => {
            f(lhs, false);
            f(rhs, false);
            f(dst, true);
        }
        Instr::StdoutWrite {
            cap_dst,
            cap_src,
            msg,
        } => {
            f(cap_src, false);
            f(msg, false);
            f(cap_dst, true);
        }
        Instr::KvGet {
            cap_dst,
            val_dst,
            cap_src,
            key,
        }
        | Instr::SecretGet {
            cap_dst,
            val_dst,
            cap_src,
            key,
        } => {
            f(cap_src, false);
            f(key, false);
            f(cap_dst, true);
            f(val_dst, true);
        }
        Instr::KvPut {
            cap_dst,
            cap_src,
            key,
            val,
        } => {
            f(cap_src, false);
            f(key, false);
            f(val, false);
            f(cap_dst, true);
        }
        Instr::Call { args, dsts, .. }
        | Instr::PrimMulti { args, dsts, .. }
        | Instr::BedrockExt {
            inputs: args,
            outputs: dsts,
            ..
        }
        | Instr::Periph {
            inputs: args,
            outputs: dsts,
            ..
        } => {
            args.iter_mut().for_each(|r| f(r, false));
            dsts.iter_mut().for_each(|r| f(r, true));
        }
        Instr::JumpIfFalse { cond, .. } | Instr::JumpIfTrue { cond, .. } => f(cond, false),
        Instr::Jump { .. } => {}
        Instr::Return { srcs } => srcs.iter_mut().for_each(|r| f(r, false)),
        Instr::ClockNowMs {
            cap_dst,
            ts_dst: out,
            cap_src,
        }
        | Instr::MonoNowNs {
            cap_dst,
            ns_dst: out,
            cap_src,
        } => {
            f(cap_src, false);
            f(cap_dst, true);
            f(out, true);
        }
        Instr::HttpRespond {
            cap_dst,
            cap_src,
            status,
            body,
        } => {
            f(cap_src, false);
            f(status, false);
            f(body, false);
            f(cap_dst, true);
        }
        Instr::KvLookup {
            cap_dst,
            hit_dst,
            val_dst,
            cap_src,
            key,
        } => {
            f(cap_src, false);
            f(key, false);
            f(cap_dst, true);
            f(hit_dst, true);
            f(val_dst, true);
        }
        Instr::SecretEq {
            cap_dst,
            eq_dst,
            cap_src,
            name,
            provided,
        } => {
            f(cap_src, false);
            f(name, false);
            f(provided, false);
            f(cap_dst, true);
            f(eq_dst, true);
        }
        Instr::SleepMs {
            cap_dst,
            cap_src,
            ms,
        } => {
            f(cap_src, false);
            f(ms, false);
            f(cap_dst, true);
        }
        Instr::StreamWrite {
            cap_dst,
            ok_dst,
            n_dst,
            cap_src,
            data,
        }
        | Instr::StderrWrite {
            cap_dst,
            ok_dst,
            n_dst,
            cap_src,
            data,
        } => {
            f(cap_src, false);
            f(data, false);
            f(cap_dst, true);
            f(ok_dst, true);
            f(n_dst, true);
        }
        Instr::StreamRead {
            cap_dst,
            ok_dst,
            data_dst,
            err_dst,
            cap_src,
            max_len,
        } => {
            f(cap_src, false);
            f(max_len, false);
            f(cap_dst, true);
            f(ok_dst, true);
            f(data_dst, true);
            f(err_dst, true);
        }
        Instr::Inject { dst, args, .. } => {
            args.iter_mut().for_each(|r| f(r, false));
            f(dst, true);
        }
        Instr::SwitchTag { scrutinee, .. } => f(scrutinee, false),
        Instr::UnpackSum {
            scrutinee, dsts, ..
        } => {
            f(scrutinee, false);
            dsts.iter_mut().for_each(|r| f(r, true));
        }
        Instr::Spawn {
            args,
            sched_dst,
            sum_dst,
            ..
        } => {
            args.iter_mut().for_each(|r| f(r, false));
            f(sched_dst, true);
            f(sum_dst, true);
        }
        // Only the parent's registers; each branch frame has its own register file.
        Instr::Par { branches } => {
            for b in branches.iter_mut() {
                b.args.iter_mut().for_each(|r| f(r, false));
            }
            for b in branches.iter_mut() {
                b.dsts.iter_mut().for_each(|r| f(r, true));
            }
        }
        Instr::ChanTyped {
            inputs, outputs, ..
        } => {
            inputs.iter_mut().for_each(|r| f(r, false));
            outputs.iter_mut().for_each(|r| f(r, true));
        }
    }
}

fn successors(code: &[Instr], pc: usize) -> Vec<usize> {
    let next = (pc + 1 < code.len()).then_some(pc + 1);
    match &code[pc] {
        Instr::Return { .. } => vec![],
        Instr::Jump { target_pc } => vec![*target_pc as usize],
        Instr::JumpIfFalse { target_pc, .. } | Instr::JumpIfTrue { target_pc, .. } => {
            next.into_iter().chain([*target_pc as usize]).collect()
        }
        Instr::SwitchTag { targets, .. } => targets.iter().map(|&t| t as usize).collect(),
        _ => next.into_iter().collect(),
    }
}

/// Register allocation: lowering gives every value its own register; this pass reuses them.
///
/// Classic liveness over the instruction CFG (loops included), then greedy colouring of the
/// interference graph. Two registers interfere when one is written while the other is live,
/// when both are written by one instruction, or when one is written by an instruction that
/// reads the other (so no engine ever sees an instruction overwrite its own inputs). The
/// program's arguments keep registers `0..args`, where every VM puts them. Registers are
/// clone-on-read and overwrite-on-write in every engine, so reuse never changes behaviour.
fn allocate_registers(code: &mut [Instr], num_args: usize, num_vregs: u16) -> u16 {
    let n = num_vregs as usize;
    let words = n.div_ceil(64).max(1);
    let mut uses = Vec::with_capacity(code.len());
    let mut defs = Vec::with_capacity(code.len());
    for instr in code.iter_mut() {
        let (mut u, mut d) = (Vec::new(), Vec::new());
        for_each_reg(instr, &mut |r, is_def| {
            if is_def {
                d.push(*r)
            } else {
                u.push(*r)
            }
        });
        uses.push(u);
        defs.push(d);
    }
    let succs: Vec<Vec<usize>> = (0..code.len()).map(|pc| successors(code, pc)).collect();

    // live_in[pc] = uses[pc] | (live_out[pc] - defs[pc]); iterate to a fixpoint.
    let mut live_in = vec![vec![0u64; words]; code.len()];
    let mut live_out = vec![vec![0u64; words]; code.len()];
    let mut changed = true;
    while changed {
        changed = false;
        for pc in (0..code.len()).rev() {
            let mut out = vec![0u64; words];
            for &s in &succs[pc] {
                for (o, i) in out.iter_mut().zip(&live_in[s]) {
                    *o |= i;
                }
            }
            let mut inn = out.clone();
            for &d in &defs[pc] {
                inn[d as usize / 64] &= !(1 << (d % 64));
            }
            for &u in &uses[pc] {
                inn[u as usize / 64] |= 1 << (u % 64);
            }
            if inn != live_in[pc] || out != live_out[pc] {
                live_in[pc] = inn;
                live_out[pc] = out;
                changed = true;
            }
        }
    }

    let mut adj = vec![vec![0u64; words]; n];
    let mut link = |a: u16, b: u16| {
        if a != b {
            adj[a as usize][b as usize / 64] |= 1 << (b % 64);
            adj[b as usize][a as usize / 64] |= 1 << (a % 64);
        }
    };
    for pc in 0..code.len() {
        for &d in &defs[pc] {
            for (w, &bits) in live_out[pc].iter().enumerate() {
                let mut bits = bits;
                while bits != 0 {
                    let b = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    link(d, (w * 64 + b) as u16);
                }
            }
            for &o in defs[pc].iter().chain(&uses[pc]) {
                link(d, o);
            }
        }
    }
    for a in 0..num_args {
        for b in 0..num_args {
            link(a as u16, b as u16);
        }
    }

    // Arguments are pre-coloured; the rest take the lowest free colour in order of appearance.
    let mut color: Vec<Option<u16>> = vec![None; n];
    for (a, c) in color.iter_mut().enumerate().take(num_args) {
        *c = Some(a as u16);
    }
    let mut order = Vec::with_capacity(n);
    let mut seen = vec![false; n];
    seen[..num_args].iter_mut().for_each(|s| *s = true);
    for (u, d) in uses.iter().zip(&defs) {
        for &r in d.iter().chain(u) {
            if !std::mem::replace(&mut seen[r as usize], true) {
                order.push(r as usize);
            }
        }
    }
    let mut used = num_args as u16;
    for r in order {
        let mut taken = vec![false; n + 1];
        for (w, &bits) in adj[r].iter().enumerate() {
            let mut bits = bits;
            while bits != 0 {
                let b = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if let Some(c) = color[w * 64 + b] {
                    taken[c as usize] = true;
                }
            }
        }
        let c = taken.iter().position(|t| !t).unwrap() as u16;
        color[r] = Some(c);
        used = used.max(c + 1);
    }
    for instr in code.iter_mut() {
        for_each_reg(instr, &mut |r, _| *r = color[*r as usize].unwrap());
    }
    used
}

const BIRC_MAGIC: &[u8; 4] = b"BIRC";
const BIRC_VERSION: u8 = 1;
const FLAG_SOURCE_MAP: u8 = 1;
const FLAG_BYTES_POOL: u8 = 1 << 1;
const FLAG_SUM_TYPES: u8 = 1 << 2;
const FLAG_PARAM_CAPS: u8 = 1 << 3;

fn type_uses_param_caps(ty: &Type) -> bool {
    match ty {
        // Both parameterized (tag 6) and typed (tag 8) cap encodings require FLAG_PARAM_CAPS,
        // regardless of the (possibly simple) payload type.
        Type::Cap(res) => matches!(
            res.wire_repr(),
            CapWire::Parameterized { .. } | CapWire::Typed { .. }
        ),
        Type::Sum(variants) => variants
            .iter()
            .any(|fields| fields.iter().any(type_uses_param_caps)),
        _ => false,
    }
}

fn encode_type(out: &mut Vec<u8>, ty: &Type, sum_index: &HashMap<&[Vec<Type>], u16>) {
    match ty {
        Type::I64 => out.push(0),
        Type::Bool => out.push(1),
        Type::Str => out.push(2),
        Type::Bytes => out.push(4),
        Type::Buf => out.push(7),
        Type::Cap(res) => match res.wire_repr() {
            CapWire::Simple(code) => {
                out.push(3);
                out.push(code);
            }
            CapWire::Parameterized { family, param } => {
                out.push(6);
                out.push(family);
                out.extend_from_slice(&param.to_le_bytes());
            }
            CapWire::Typed { family, ty } => {
                out.push(8);
                out.push(family);
                encode_type(out, &ty, sum_index);
            }
        },
        Type::Sum(variants) => {
            out.push(5);
            let idx = *sum_index
                .get(variants.as_slice())
                .expect("sum type must be interned before encoding");
            out.extend_from_slice(&idx.to_le_bytes());
        }
    }
}

fn encode_type_list(out: &mut Vec<u8>, types: &[Type], sum_index: &HashMap<&[Vec<Type>], u16>) {
    let len = u16::try_from(types.len()).expect("type list exceeded u16::MAX");
    out.extend_from_slice(&len.to_le_bytes());
    for ty in types {
        encode_type(out, ty, sum_index);
    }
}

fn encode_u16_list(out: &mut Vec<u8>, vals: &[u16]) {
    let len = u16::try_from(vals.len()).expect("register list exceeded u16::MAX");
    out.extend_from_slice(&len.to_le_bytes());
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn encode_prim_op(op: PrimOp) -> u8 {
    op.wire_code()
}

fn decode_prim_op(tag: u8) -> Result<PrimOp, BytecodeError> {
    PrimOp::from_wire_code(tag)
        .ok_or_else(|| BytecodeError::Malformed(format!("unknown PrimOp tag {t}", t = tag)))
}

fn encode_instr(out: &mut Vec<u8>, instr: &Instr, sum_index: &HashMap<&[Vec<Type>], u16>) {
    match instr {
        Instr::ConstI64 { dst, val } => {
            out.push(0);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        }
        Instr::ConstBool { dst, val } => {
            out.push(1);
            out.extend_from_slice(&dst.to_le_bytes());
            out.push(u8::from(*val));
        }
        Instr::ConstStr { dst, str_idx } => {
            out.push(2);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&str_idx.to_le_bytes());
        }
        Instr::Move { dst, src } => {
            out.push(3);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&src.to_le_bytes());
        }
        Instr::PrimOp { op, dst, lhs, rhs } => {
            out.push(4);
            out.push(encode_prim_op(*op));
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&lhs.to_le_bytes());
            out.extend_from_slice(&rhs.to_le_bytes());
        }
        Instr::StdoutWrite {
            cap_dst,
            cap_src,
            msg,
        } => {
            out.push(5);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&msg.to_le_bytes());
        }
        Instr::KvGet {
            cap_dst,
            val_dst,
            cap_src,
            key,
        } => {
            out.push(6);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&val_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&key.to_le_bytes());
        }
        Instr::KvPut {
            cap_dst,
            cap_src,
            key,
            val,
        } => {
            out.push(7);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&val.to_le_bytes());
        }
        Instr::Call {
            target_idx,
            args,
            dsts,
        } => {
            out.push(8);
            out.extend_from_slice(&target_idx.to_le_bytes());
            encode_u16_list(out, args);
            encode_u16_list(out, dsts);
        }
        Instr::JumpIfFalse { cond, target_pc } => {
            out.push(9);
            out.extend_from_slice(&cond.to_le_bytes());
            out.extend_from_slice(&target_pc.to_le_bytes());
        }
        Instr::JumpIfTrue { cond, target_pc } => {
            out.push(10);
            out.extend_from_slice(&cond.to_le_bytes());
            out.extend_from_slice(&target_pc.to_le_bytes());
        }
        Instr::Jump { target_pc } => {
            out.push(11);
            out.extend_from_slice(&target_pc.to_le_bytes());
        }
        Instr::Return { srcs } => {
            out.push(12);
            encode_u16_list(out, srcs);
        }
        Instr::I64ToStr { dst, src } => {
            out.push(13);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&src.to_le_bytes());
        }
        Instr::SecretGet {
            cap_dst,
            val_dst,
            cap_src,
            key,
        } => {
            out.push(14);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&val_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&key.to_le_bytes());
        }
        Instr::ClockNowMs {
            cap_dst,
            ts_dst,
            cap_src,
        } => {
            out.push(15);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&ts_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
        }
        Instr::HttpRespond {
            cap_dst,
            cap_src,
            status,
            body,
        } => {
            out.push(16);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&status.to_le_bytes());
            out.extend_from_slice(&body.to_le_bytes());
        }
        Instr::Not { dst, src } => {
            out.push(17);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&src.to_le_bytes());
        }
        Instr::ConstBytes { dst, bytes_idx } => {
            out.push(18);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&bytes_idx.to_le_bytes());
        }
        Instr::PrimUnary { op, dst, src } => {
            out.push(19);
            out.push(encode_prim_op(*op));
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&src.to_le_bytes());
        }
        Instr::PrimMulti { op, args, dsts } => {
            out.push(20);
            out.push(encode_prim_op(*op));
            encode_u16_list(out, args);
            encode_u16_list(out, dsts);
        }
        Instr::KvLookup {
            cap_dst,
            hit_dst,
            val_dst,
            cap_src,
            key,
        } => {
            out.push(21);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&hit_dst.to_le_bytes());
            out.extend_from_slice(&val_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&key.to_le_bytes());
        }
        Instr::SecretEq {
            cap_dst,
            eq_dst,
            cap_src,
            name,
            provided,
        } => {
            out.push(22);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&eq_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&provided.to_le_bytes());
        }
        Instr::MonoNowNs {
            cap_dst,
            ns_dst,
            cap_src,
        } => {
            out.push(23);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&ns_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
        }
        Instr::SleepMs {
            cap_dst,
            cap_src,
            ms,
        } => {
            out.push(24);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&ms.to_le_bytes());
        }
        Instr::StreamWrite {
            cap_dst,
            ok_dst,
            n_dst,
            cap_src,
            data,
        } => {
            out.push(25);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&ok_dst.to_le_bytes());
            out.extend_from_slice(&n_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&data.to_le_bytes());
        }
        Instr::StderrWrite {
            cap_dst,
            ok_dst,
            n_dst,
            cap_src,
            data,
        } => {
            out.push(26);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&ok_dst.to_le_bytes());
            out.extend_from_slice(&n_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&data.to_le_bytes());
        }
        Instr::StreamRead {
            cap_dst,
            ok_dst,
            data_dst,
            err_dst,
            cap_src,
            max_len,
        } => {
            out.push(27);
            out.extend_from_slice(&cap_dst.to_le_bytes());
            out.extend_from_slice(&ok_dst.to_le_bytes());
            out.extend_from_slice(&data_dst.to_le_bytes());
            out.extend_from_slice(&err_dst.to_le_bytes());
            out.extend_from_slice(&cap_src.to_le_bytes());
            out.extend_from_slice(&max_len.to_le_bytes());
        }
        Instr::Inject {
            dst,
            sum_idx,
            tag,
            args,
        } => {
            out.push(28);
            out.extend_from_slice(&dst.to_le_bytes());
            out.extend_from_slice(&sum_idx.to_le_bytes());
            out.extend_from_slice(&tag.to_le_bytes());
            encode_u16_list(out, args);
        }
        Instr::SwitchTag { scrutinee, targets } => {
            out.push(29);
            out.extend_from_slice(&scrutinee.to_le_bytes());
            let len = u16::try_from(targets.len()).expect("SwitchTag targets exceeded u16::MAX");
            out.extend_from_slice(&len.to_le_bytes());
            for &t in targets {
                out.extend_from_slice(&t.to_le_bytes());
            }
        }
        Instr::UnpackSum {
            scrutinee,
            expected_tag,
            dsts,
        } => {
            out.push(30);
            out.extend_from_slice(&scrutinee.to_le_bytes());
            out.extend_from_slice(&expected_tag.to_le_bytes());
            encode_u16_list(out, dsts);
        }
        Instr::BedrockExt {
            op,
            inputs,
            outputs,
            meta_a,
            meta_b,
        } => {
            out.push(31);
            out.push(*op as u8);
            encode_u16_list(out, inputs);
            encode_u16_list(out, outputs);
            out.extend_from_slice(&meta_a.to_le_bytes());
            out.extend_from_slice(&meta_b.to_le_bytes());
        }
        Instr::Periph {
            op,
            param,
            inputs,
            outputs,
        } => {
            out.push(32);
            out.push(op.wire_code());
            out.extend_from_slice(&param.to_le_bytes());
            encode_u16_list(out, inputs);
            encode_u16_list(out, outputs);
        }
        Instr::Spawn {
            target_idx,
            sum_idx,
            args,
            sched_dst,
            sum_dst,
        } => {
            out.push(OP_SPAWN);
            out.extend_from_slice(&target_idx.to_le_bytes());
            out.extend_from_slice(&sum_idx.to_le_bytes());
            encode_u16_list(out, args);
            out.extend_from_slice(&sched_dst.to_le_bytes());
            out.extend_from_slice(&sum_dst.to_le_bytes());
        }
        Instr::Par { branches } => {
            out.push(OP_PAR);
            let n = u16::try_from(branches.len()).expect("Par branches exceeded u16::MAX");
            out.extend_from_slice(&n.to_le_bytes());
            for b in branches {
                out.extend_from_slice(&b.entry_pc.to_le_bytes());
                out.extend_from_slice(&b.nregs.to_le_bytes());
                encode_u16_list(out, &b.args);
                encode_u16_list(out, &b.dsts);
            }
        }
        Instr::ChanTyped {
            op,
            ty,
            inputs,
            outputs,
        } => {
            out.push(OP_CHAN_TYPED);
            out.push(op.index() as u8);
            // v0.14: the event sources carry static data (arm, then pin/panel) before the
            // type. Ops 0-6 have none, so every v0.13 image is byte-identical.
            if let Some(arm) = op.arm() {
                out.extend_from_slice(&arm.to_le_bytes());
            }
            if let Some(instance) = op.instance() {
                out.extend_from_slice(&instance.to_le_bytes());
            }
            encode_type(out, ty, sum_index);
            encode_u16_list(out, inputs);
            encode_u16_list(out, outputs);
        }
    }
}

fn encode_image(image: &BytecodeImage, include_source_map: bool) -> (Vec<u8>, Vec<u32>) {
    let mut out = Vec::new();
    out.extend_from_slice(BIRC_MAGIC);
    out.push(BIRC_VERSION);
    let mut flags = if include_source_map {
        FLAG_SOURCE_MAP
    } else {
        0
    };
    if !image.const_bytes.is_empty() {
        flags |= FLAG_BYTES_POOL;
    }
    if !image.sum_defs.is_empty() {
        flags |= FLAG_SUM_TYPES;
    }
    let uses_param_caps = image.arg_types.iter().any(type_uses_param_caps)
        || image.result_types.iter().any(type_uses_param_caps)
        || image
            .sum_defs
            .iter()
            .any(|vs| vs.iter().any(|fs| fs.iter().any(type_uses_param_caps)))
        || image.call_targets.iter().any(|ct| {
            ct.arg_types.iter().any(type_uses_param_caps)
                || ct.result_types.iter().any(type_uses_param_caps)
        })
        || image.code.iter().any(|instr| match instr {
            Instr::ChanTyped { ty, .. } => type_uses_param_caps(ty),
            _ => false,
        });
    if uses_param_caps {
        flags |= FLAG_PARAM_CAPS;
    }
    out.push(flags);
    out.extend_from_slice(&image.core_hash.0);
    out.extend_from_slice(&image.declared_effects.bits().to_le_bytes());
    out.extend_from_slice(&image.num_regs.to_le_bytes());

    let mut sum_index: HashMap<&[Vec<Type>], u16> = HashMap::new();
    if !image.sum_defs.is_empty() {
        let sum_count = u16::try_from(image.sum_defs.len()).expect("sum_defs exceeded u16::MAX");
        out.extend_from_slice(&sum_count.to_le_bytes());
        for (sidx, variants) in image.sum_defs.iter().enumerate() {
            let vcount = u16::try_from(variants.len()).expect("sum variants exceeded u16::MAX");
            out.extend_from_slice(&vcount.to_le_bytes());
            for fields in variants {
                encode_type_list(&mut out, fields, &sum_index);
            }
            sum_index.insert(variants.as_slice(), sidx as u16);
        }
    }

    encode_type_list(&mut out, &image.arg_types, &sum_index);
    encode_type_list(&mut out, &image.result_types, &sum_index);

    let str_count = u16::try_from(image.const_strs.len()).expect("const_strs exceeded u16::MAX");
    out.extend_from_slice(&str_count.to_le_bytes());
    for s in &image.const_strs {
        let len = u32::try_from(s.len()).expect("string len exceeded u32::MAX");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    if !image.const_bytes.is_empty() {
        let bytes_count =
            u16::try_from(image.const_bytes.len()).expect("const_bytes exceeded u16::MAX");
        out.extend_from_slice(&bytes_count.to_le_bytes());
        for b in &image.const_bytes {
            let len = u32::try_from(b.len()).expect("byte literal len exceeded u32::MAX");
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(b);
        }
    }

    let call_count =
        u16::try_from(image.call_targets.len()).expect("call_targets exceeded u16::MAX");
    out.extend_from_slice(&call_count.to_le_bytes());
    for meta in &image.call_targets {
        out.extend_from_slice(&meta.target.0);
        encode_type_list(&mut out, &meta.arg_types, &sum_index);
        encode_type_list(&mut out, &meta.result_types, &sum_index);
        out.extend_from_slice(&meta.effects.bits().to_le_bytes());
    }

    let code_count = u32::try_from(image.code.len()).expect("code len exceeded u32::MAX");
    out.extend_from_slice(&code_count.to_le_bytes());
    let mut instr_offsets = Vec::with_capacity(image.code.len());
    for instr in &image.code {
        let offset = u32::try_from(out.len()).expect("bytecode stream exceeded u32::MAX");
        instr_offsets.push(offset);
        encode_instr(&mut out, instr, &sum_index);
    }

    if include_source_map {
        let sm_count = u32::try_from(image.source_map.len()).expect("source_map exceeded u32::MAX");
        out.extend_from_slice(&sm_count.to_le_bytes());
        for entry in &image.source_map {
            out.extend_from_slice(&entry.pc.to_le_bytes());
            out.extend_from_slice(&entry.byte_offset.to_le_bytes());
            out.extend_from_slice(&entry.subgraph_hash.0);
            out.extend_from_slice(&entry.region.0.to_le_bytes());
            match entry.node {
                None => out.push(0),
                Some(nid) => {
                    out.push(1);
                    out.extend_from_slice(&nid.0.to_le_bytes());
                }
            }
        }
    }

    (out, instr_offsets)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_exact(&mut self, n: usize, what: &str) -> Result<&'a [u8], BytecodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| BytecodeError::Malformed(format!("length overflow reading {what}")))?;
        if end > self.bytes.len() {
            return Err(BytecodeError::Malformed(format!(
                "unexpected EOF reading {what} at offset {}",
                self.pos
            )));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self, what: &str) -> Result<u8, BytecodeError> {
        Ok(self.read_exact(1, what)?[0])
    }

    fn read_bool(&mut self, what: &str) -> Result<bool, BytecodeError> {
        match self.read_u8(what)? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(BytecodeError::Malformed(format!(
                "invalid bool byte {b} for {what}"
            ))),
        }
    }

    fn read_u16(&mut self, what: &str) -> Result<u16, BytecodeError> {
        let b: [u8; 2] = self.read_exact(2, what)?.try_into().unwrap();
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self, what: &str) -> Result<u32, BytecodeError> {
        let b: [u8; 4] = self.read_exact(4, what)?.try_into().unwrap();
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self, what: &str) -> Result<u64, BytecodeError> {
        let b: [u8; 8] = self.read_exact(8, what)?.try_into().unwrap();
        Ok(u64::from_le_bytes(b))
    }

    fn read_i64(&mut self, what: &str) -> Result<i64, BytecodeError> {
        let b: [u8; 8] = self.read_exact(8, what)?.try_into().unwrap();
        Ok(i64::from_le_bytes(b))
    }

    fn read_hash(&mut self, what: &str) -> Result<SubgraphHash, BytecodeError> {
        let b: [u8; 32] = self.read_exact(32, what)?.try_into().unwrap();
        Ok(SubgraphHash(b))
    }

    fn read_type(
        &mut self,
        sum_defs: &[Vec<Vec<Type>>],
        allow_param_caps: bool,
    ) -> Result<Type, BytecodeError> {
        match self.read_u8("type tag")? {
            0 => Ok(Type::I64),
            1 => Ok(Type::Bool),
            2 => Ok(Type::Str),
            4 => Ok(Type::Bytes),
            7 => Ok(Type::Buf),
            3 => {
                let code = self.read_u8("resource id")?;
                let res = ResourceId::from_simple_wire(code).ok_or_else(|| {
                    BytecodeError::Malformed(format!("unknown resource id {code}"))
                })?;
                Ok(Type::Cap(res))
            }
            6 => {
                if !allow_param_caps {
                    return Err(BytecodeError::Malformed(
                        "parameterized cap tag 6 without FLAG_PARAM_CAPS".into(),
                    ));
                }
                let family = self.read_u8("resource family")?;
                let param = self.read_u16("resource param")?;
                let res = ResourceId::from_param_wire(family, param).ok_or_else(|| {
                    BytecodeError::Malformed(format!(
                        "unknown parameterized resource ({family}, {param})"
                    ))
                })?;
                Ok(Type::Cap(res))
            }
            8 => {
                if !allow_param_caps {
                    return Err(BytecodeError::Malformed(
                        "typed cap tag 8 without FLAG_PARAM_CAPS".into(),
                    ));
                }
                let family = self.read_u8("typed resource family")?;
                let ty = self.read_type(sum_defs, allow_param_caps)?;
                let res = ResourceId::from_typed_wire(family, &ty).ok_or_else(|| {
                    BytecodeError::Malformed(format!("unknown typed resource family {family}"))
                })?;
                Ok(Type::Cap(res))
            }
            5 => {
                let sidx = self.read_u16("sum_idx")? as usize;
                let variants = sum_defs.get(sidx).ok_or_else(|| {
                    BytecodeError::Malformed(format!(
                        "sum_idx {sidx} out of bounds (sum_defs len={})",
                        sum_defs.len()
                    ))
                })?;
                Ok(Type::Sum(variants.clone()))
            }
            t => Err(BytecodeError::Malformed(format!("unknown type tag {t}"))),
        }
    }

    fn read_type_list(
        &mut self,
        what: &str,
        sum_defs: &[Vec<Vec<Type>>],
        allow_param_caps: bool,
    ) -> Result<Vec<Type>, BytecodeError> {
        let len = self.read_u16(what)? as usize;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.read_type(sum_defs, allow_param_caps)?);
        }
        Ok(out)
    }

    fn read_reg(&mut self, num_regs: u16, what: &str) -> Result<u16, BytecodeError> {
        let r = self.read_u16(what)?;
        if r >= num_regs {
            return Err(BytecodeError::Malformed(format!(
                "register r{r} out of bounds (num_regs={num_regs}) in {what}"
            )));
        }
        Ok(r)
    }

    fn read_reg_list(&mut self, num_regs: u16, what: &str) -> Result<Vec<u16>, BytecodeError> {
        let len = self.read_u16(what)? as usize;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.read_reg(num_regs, what)?);
        }
        Ok(out)
    }

    fn read_instr(
        &mut self,
        num_regs: u16,
        num_strs: usize,
        num_bytes: usize,
        num_calls: usize,
        sum_defs: &[Vec<Vec<Type>>],
        allow_param_caps: bool,
    ) -> Result<Instr, BytecodeError> {
        match self.read_u8("opcode")? {
            0 => Ok(Instr::ConstI64 {
                dst: self.read_reg(num_regs, "ConstI64.dst")?,
                val: self.read_i64("ConstI64.val")?,
            }),
            1 => Ok(Instr::ConstBool {
                dst: self.read_reg(num_regs, "ConstBool.dst")?,
                val: self.read_bool("ConstBool.val")?,
            }),
            2 => {
                let dst = self.read_reg(num_regs, "ConstStr.dst")?;
                let str_idx = self.read_u16("ConstStr.str_idx")?;
                if (str_idx as usize) >= num_strs {
                    return Err(BytecodeError::Malformed(format!(
                        "ConstStr.str_idx {str_idx} out of bounds (len={num_strs})"
                    )));
                }
                Ok(Instr::ConstStr { dst, str_idx })
            }
            3 => Ok(Instr::Move {
                dst: self.read_reg(num_regs, "Move.dst")?,
                src: self.read_reg(num_regs, "Move.src")?,
            }),
            4 => {
                let op = decode_prim_op(self.read_u8("PrimOp.op")?)?;
                Ok(Instr::PrimOp {
                    op,
                    dst: self.read_reg(num_regs, "PrimOp.dst")?,
                    lhs: self.read_reg(num_regs, "PrimOp.lhs")?,
                    rhs: self.read_reg(num_regs, "PrimOp.rhs")?,
                })
            }
            5 => Ok(Instr::StdoutWrite {
                cap_dst: self.read_reg(num_regs, "StdoutWrite.cap_dst")?,
                cap_src: self.read_reg(num_regs, "StdoutWrite.cap_src")?,
                msg: self.read_reg(num_regs, "StdoutWrite.msg")?,
            }),
            6 => Ok(Instr::KvGet {
                cap_dst: self.read_reg(num_regs, "KvGet.cap_dst")?,
                val_dst: self.read_reg(num_regs, "KvGet.val_dst")?,
                cap_src: self.read_reg(num_regs, "KvGet.cap_src")?,
                key: self.read_reg(num_regs, "KvGet.key")?,
            }),
            7 => Ok(Instr::KvPut {
                cap_dst: self.read_reg(num_regs, "KvPut.cap_dst")?,
                cap_src: self.read_reg(num_regs, "KvPut.cap_src")?,
                key: self.read_reg(num_regs, "KvPut.key")?,
                val: self.read_reg(num_regs, "KvPut.val")?,
            }),
            8 => {
                let target_idx = self.read_u16("Call.target_idx")?;
                if (target_idx as usize) >= num_calls {
                    return Err(BytecodeError::Malformed(format!(
                        "Call.target_idx {target_idx} out of bounds (len={num_calls})"
                    )));
                }
                let args = self.read_reg_list(num_regs, "Call.args")?;
                let dsts = self.read_reg_list(num_regs, "Call.dsts")?;
                Ok(Instr::Call {
                    target_idx,
                    args,
                    dsts,
                })
            }
            9 => Ok(Instr::JumpIfFalse {
                cond: self.read_reg(num_regs, "JumpIfFalse.cond")?,
                target_pc: self.read_u32("JumpIfFalse.target_pc")?,
            }),
            10 => Ok(Instr::JumpIfTrue {
                cond: self.read_reg(num_regs, "JumpIfTrue.cond")?,
                target_pc: self.read_u32("JumpIfTrue.target_pc")?,
            }),
            11 => Ok(Instr::Jump {
                target_pc: self.read_u32("Jump.target_pc")?,
            }),
            12 => Ok(Instr::Return {
                srcs: self.read_reg_list(num_regs, "Return.srcs")?,
            }),
            13 => Ok(Instr::I64ToStr {
                dst: self.read_reg(num_regs, "I64ToStr.dst")?,
                src: self.read_reg(num_regs, "I64ToStr.src")?,
            }),
            14 => Ok(Instr::SecretGet {
                cap_dst: self.read_reg(num_regs, "SecretGet.cap_dst")?,
                val_dst: self.read_reg(num_regs, "SecretGet.val_dst")?,
                cap_src: self.read_reg(num_regs, "SecretGet.cap_src")?,
                key: self.read_reg(num_regs, "SecretGet.key")?,
            }),
            15 => Ok(Instr::ClockNowMs {
                cap_dst: self.read_reg(num_regs, "ClockNowMs.cap_dst")?,
                ts_dst: self.read_reg(num_regs, "ClockNowMs.ts_dst")?,
                cap_src: self.read_reg(num_regs, "ClockNowMs.cap_src")?,
            }),
            16 => Ok(Instr::HttpRespond {
                cap_dst: self.read_reg(num_regs, "HttpRespond.cap_dst")?,
                cap_src: self.read_reg(num_regs, "HttpRespond.cap_src")?,
                status: self.read_reg(num_regs, "HttpRespond.status")?,
                body: self.read_reg(num_regs, "HttpRespond.body")?,
            }),
            17 => Ok(Instr::Not {
                dst: self.read_reg(num_regs, "Not.dst")?,
                src: self.read_reg(num_regs, "Not.src")?,
            }),
            18 => {
                let dst = self.read_reg(num_regs, "ConstBytes.dst")?;
                let bytes_idx = self.read_u16("ConstBytes.bytes_idx")?;
                if (bytes_idx as usize) >= num_bytes {
                    return Err(BytecodeError::Malformed(format!(
                        "ConstBytes.bytes_idx {bytes_idx} out of bounds (len={num_bytes})"
                    )));
                }
                Ok(Instr::ConstBytes { dst, bytes_idx })
            }
            19 => Ok(Instr::PrimUnary {
                op: decode_prim_op(self.read_u8("PrimUnary.op")?)?,
                dst: self.read_reg(num_regs, "PrimUnary.dst")?,
                src: self.read_reg(num_regs, "PrimUnary.src")?,
            }),
            20 => {
                let op = decode_prim_op(self.read_u8("PrimMulti.op")?)?;
                let args = self.read_reg_list(num_regs, "PrimMulti.args")?;
                let dsts = self.read_reg_list(num_regs, "PrimMulti.dsts")?;
                Ok(Instr::PrimMulti { op, args, dsts })
            }
            21 => Ok(Instr::KvLookup {
                cap_dst: self.read_reg(num_regs, "KvLookup.cap_dst")?,
                hit_dst: self.read_reg(num_regs, "KvLookup.hit_dst")?,
                val_dst: self.read_reg(num_regs, "KvLookup.val_dst")?,
                cap_src: self.read_reg(num_regs, "KvLookup.cap_src")?,
                key: self.read_reg(num_regs, "KvLookup.key")?,
            }),
            22 => Ok(Instr::SecretEq {
                cap_dst: self.read_reg(num_regs, "SecretEq.cap_dst")?,
                eq_dst: self.read_reg(num_regs, "SecretEq.eq_dst")?,
                cap_src: self.read_reg(num_regs, "SecretEq.cap_src")?,
                name: self.read_reg(num_regs, "SecretEq.name")?,
                provided: self.read_reg(num_regs, "SecretEq.provided")?,
            }),
            23 => Ok(Instr::MonoNowNs {
                cap_dst: self.read_reg(num_regs, "MonoNowNs.cap_dst")?,
                ns_dst: self.read_reg(num_regs, "MonoNowNs.ns_dst")?,
                cap_src: self.read_reg(num_regs, "MonoNowNs.cap_src")?,
            }),
            24 => Ok(Instr::SleepMs {
                cap_dst: self.read_reg(num_regs, "SleepMs.cap_dst")?,
                cap_src: self.read_reg(num_regs, "SleepMs.cap_src")?,
                ms: self.read_reg(num_regs, "SleepMs.ms")?,
            }),
            25 => Ok(Instr::StreamWrite {
                cap_dst: self.read_reg(num_regs, "StreamWrite.cap_dst")?,
                ok_dst: self.read_reg(num_regs, "StreamWrite.ok_dst")?,
                n_dst: self.read_reg(num_regs, "StreamWrite.n_dst")?,
                cap_src: self.read_reg(num_regs, "StreamWrite.cap_src")?,
                data: self.read_reg(num_regs, "StreamWrite.data")?,
            }),
            26 => Ok(Instr::StderrWrite {
                cap_dst: self.read_reg(num_regs, "StderrWrite.cap_dst")?,
                ok_dst: self.read_reg(num_regs, "StderrWrite.ok_dst")?,
                n_dst: self.read_reg(num_regs, "StderrWrite.n_dst")?,
                cap_src: self.read_reg(num_regs, "StderrWrite.cap_src")?,
                data: self.read_reg(num_regs, "StderrWrite.data")?,
            }),
            27 => Ok(Instr::StreamRead {
                cap_dst: self.read_reg(num_regs, "StreamRead.cap_dst")?,
                ok_dst: self.read_reg(num_regs, "StreamRead.ok_dst")?,
                data_dst: self.read_reg(num_regs, "StreamRead.data_dst")?,
                err_dst: self.read_reg(num_regs, "StreamRead.err_dst")?,
                cap_src: self.read_reg(num_regs, "StreamRead.cap_src")?,
                max_len: self.read_reg(num_regs, "StreamRead.max_len")?,
            }),
            28 => {
                let dst = self.read_reg(num_regs, "Inject.dst")?;
                let sum_idx = self.read_u16("Inject.sum_idx")?;
                let tag = self.read_u16("Inject.tag")?;
                let args = self.read_reg_list(num_regs, "Inject.args")?;
                let variants = sum_defs.get(sum_idx as usize).ok_or_else(|| {
                    BytecodeError::Malformed(format!(
                        "Inject.sum_idx {sum_idx} out of bounds (len={})",
                        sum_defs.len()
                    ))
                })?;
                let expected_fields = variants.get(tag as usize).ok_or_else(|| {
                    BytecodeError::Malformed(format!(
                        "Inject.tag {tag} out of bounds for sum_idx {sum_idx} (variants={})",
                        variants.len()
                    ))
                })?;
                if args.len() != expected_fields.len() {
                    return Err(BytecodeError::Malformed(format!(
                        "Inject args len ({}) != expected ({})",
                        args.len(),
                        expected_fields.len()
                    )));
                }
                Ok(Instr::Inject {
                    dst,
                    sum_idx,
                    tag,
                    args,
                })
            }
            29 => {
                let scrutinee = self.read_reg(num_regs, "SwitchTag.scrutinee")?;
                let len = self.read_u16("SwitchTag.targets len")? as usize;
                if len == 0 {
                    return Err(BytecodeError::Malformed(
                        "SwitchTag requires at least 1 target".to_string(),
                    ));
                }
                let mut targets = Vec::with_capacity(len);
                for _ in 0..len {
                    targets.push(self.read_u32("SwitchTag.target_pc")?);
                }
                Ok(Instr::SwitchTag { scrutinee, targets })
            }
            30 => {
                let scrutinee = self.read_reg(num_regs, "UnpackSum.scrutinee")?;
                let expected_tag = self.read_u16("UnpackSum.expected_tag")?;
                let dsts = self.read_reg_list(num_regs, "UnpackSum.dsts")?;
                Ok(Instr::UnpackSum {
                    scrutinee,
                    expected_tag,
                    dsts,
                })
            }
            31 => {
                let op_byte = self.read_u8("BedrockExt.op")?;
                let op = BedrockExtOp::from_u8(op_byte).ok_or_else(|| {
                    BytecodeError::Malformed(format!("unknown BedrockExt op {op_byte}"))
                })?;
                let inputs = self.read_reg_list(num_regs, "BedrockExt.inputs")?;
                let outputs = self.read_reg_list(num_regs, "BedrockExt.outputs")?;
                let meta_a = self.read_u32("BedrockExt.meta_a")?;
                let meta_b = self.read_u32("BedrockExt.meta_b")?;
                let bid = op.to_bedrock_id();
                let exp_ins = bid.input_types();
                let exp_outs = bid.output_types();
                if inputs.len() != exp_ins.len() || outputs.len() != exp_outs.len() {
                    return Err(BytecodeError::Malformed(format!(
                        "BedrockExt {op:?} arity mismatch"
                    )));
                }
                for ty in &exp_outs {
                    if let Type::Sum(variants) = ty {
                        let sidx = meta_a as usize;
                        let actual = sum_defs.get(sidx).ok_or_else(|| {
                            BytecodeError::Malformed(format!(
                                "BedrockExt {op:?} sum_idx {sidx} out of bounds"
                            ))
                        })?;
                        if actual != variants {
                            return Err(BytecodeError::Malformed(format!(
                                "BedrockExt {op:?} sum shape mismatch at sum_idx {sidx}"
                            )));
                        }
                    }
                }
                Ok(Instr::BedrockExt {
                    op,
                    inputs,
                    outputs,
                    meta_a,
                    meta_b,
                })
            }
            32 => {
                let code = self.read_u8("Periph.op")?;
                let op = PeriphOp::from_wire_code(code)
                    .ok_or_else(|| BytecodeError::Malformed(format!("unknown Periph op {code}")))?;
                let param = self.read_u16("Periph.param")?;
                let inputs = self.read_reg_list(num_regs, "Periph.inputs")?;
                let outputs = self.read_reg_list(num_regs, "Periph.outputs")?;
                if inputs.len() != op.input_types(param).len()
                    || outputs.len() != op.output_types(param).len()
                {
                    return Err(BytecodeError::Malformed(format!(
                        "Periph {op:?} arity mismatch"
                    )));
                }
                Ok(Instr::Periph {
                    op,
                    param,
                    inputs,
                    outputs,
                })
            }
            OP_SPAWN => {
                let target_idx = self.read_u16("Spawn.target_idx")?;
                if (target_idx as usize) >= num_calls {
                    return Err(BytecodeError::Malformed(format!(
                        "Spawn.target_idx {target_idx} out of bounds (len={num_calls})"
                    )));
                }
                let sum_idx = self.read_u16("Spawn.sum_idx")?;
                if (sum_idx as usize) >= sum_defs.len() {
                    return Err(BytecodeError::Malformed(format!(
                        "Spawn.sum_idx {sum_idx} out of bounds (len={})",
                        sum_defs.len()
                    )));
                }
                let args = self.read_reg_list(num_regs, "Spawn.args")?;
                if args.is_empty() {
                    return Err(BytecodeError::Malformed(
                        "Spawn.args must start with the sched cap".into(),
                    ));
                }
                let sched_dst = self.read_reg(num_regs, "Spawn.sched_dst")?;
                let sum_dst = self.read_reg(num_regs, "Spawn.sum_dst")?;
                Ok(Instr::Spawn {
                    target_idx,
                    sum_idx,
                    args,
                    sched_dst,
                    sum_dst,
                })
            }
            OP_PAR => {
                let n = self.read_u16("Par.branch_count")? as usize;
                if n == 0 || n > PAR_MAX_BRANCHES {
                    return Err(BytecodeError::Malformed(format!(
                        "Par branch count {n} outside 1..={PAR_MAX_BRANCHES}"
                    )));
                }
                let mut branches = Vec::with_capacity(n);
                for _ in 0..n {
                    let entry_pc = self.read_u32("Par.entry_pc")?;
                    let nregs = self.read_u16("Par.nregs")?;
                    if nregs > num_regs {
                        return Err(BytecodeError::Malformed(format!(
                            "Par frame nregs {nregs} exceeds num_regs {num_regs}"
                        )));
                    }
                    let args = self.read_reg_list(num_regs, "Par.args")?;
                    if args.len() > nregs as usize {
                        return Err(BytecodeError::Malformed(format!(
                            "Par frame takes {} args but has {nregs} registers",
                            args.len()
                        )));
                    }
                    let dsts = self.read_reg_list(num_regs, "Par.dsts")?;
                    branches.push(ParBranch {
                        entry_pc,
                        nregs,
                        args,
                        dsts,
                    });
                }
                Ok(Instr::Par { branches })
            }
            OP_CHAN_TYPED => {
                let op_byte = self.read_u8("ChanTyped.op")?;
                let mut words = [0u16; 2];
                for w in words
                    .iter_mut()
                    .take(ChanTypedOp::static_words_for_index(op_byte as usize))
                {
                    *w = self.read_u16("ChanTyped.static")?;
                }
                let op = ChanTypedOp::from_index(op_byte as usize, words[0], words[1]).ok_or_else(
                    || BytecodeError::Malformed(format!("unknown ChanTyped op {op_byte}")),
                )?;
                let ty = self.read_type(sum_defs, allow_param_caps)?;
                let inputs = self.read_reg_list(num_regs, "ChanTyped.inputs")?;
                let outputs = self.read_reg_list(num_regs, "ChanTyped.outputs")?;
                let exp_ins = chan_typed_input_types(op, &ty);
                let exp_outs = chan_typed_output_types(op, &ty);
                if inputs.len() != exp_ins.len() || outputs.len() != exp_outs.len() {
                    return Err(BytecodeError::Malformed(format!(
                        "ChanTyped {op:?} arity mismatch (ty {ty:?}): got {} in / {} out, \
                         expected {} in / {} out",
                        inputs.len(),
                        outputs.len(),
                        exp_ins.len(),
                        exp_outs.len()
                    )));
                }
                // An image is untrusted input: the arm must exist and carry the source's payload
                // (the checker's rule), or a host would be asked to build an ill-typed message.
                if let Some(payload) = crate::ir::chan_typed_arm_payload(op) {
                    let ok = match (&ty, op.arm()) {
                        (Type::Sum(vs), Some(k)) => vs.get(usize::from(k)) == Some(&payload),
                        _ => false,
                    };
                    if !ok {
                        return Err(BytecodeError::Malformed(format!(
                            "ChanTyped {op:?}: arm does not carry {payload:?} in {ty:?}"
                        )));
                    }
                }
                Ok(Instr::ChanTyped {
                    op,
                    ty,
                    inputs,
                    outputs,
                })
            }
            op => Err(BytecodeError::Malformed(format!("unknown opcode {op}"))),
        }
    }
}

impl BytecodeImage {
    /// Returns the exact byte offset in `to_exec_bytes()` for each instruction in `code`.
    pub fn instr_byte_offsets(&self) -> Vec<u32> {
        encode_image(self, false).1
    }

    pub fn to_exec_bytes(&self) -> Vec<u8> {
        encode_image(self, false).0
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode_image(self, true).0
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BytecodeError> {
        if bytes.len() < 4 {
            if !bytes.is_empty() && !BIRC_MAGIC.starts_with(bytes) {
                return Err(BytecodeError::InvalidMagic);
            }
            return Err(BytecodeError::Malformed("truncated BIRC header".into()));
        }
        if &bytes[..4] != BIRC_MAGIC {
            return Err(BytecodeError::InvalidMagic);
        }

        let mut r = Reader::new(&bytes[4..]);
        let version = r.read_u8("version")?;
        if version != BIRC_VERSION {
            return Err(BytecodeError::UnsupportedVersion(version));
        }

        let flags = r.read_u8("flags")?;
        if flags & !(FLAG_SOURCE_MAP | FLAG_BYTES_POOL | FLAG_SUM_TYPES | FLAG_PARAM_CAPS) != 0 {
            return Err(BytecodeError::Malformed(format!(
                "unsupported BIRC flags 0x{flags:02x}"
            )));
        }
        let allow_param_caps = (flags & FLAG_PARAM_CAPS) != 0;

        let core_hash = r.read_hash("core_hash")?;
        let declared_effects = EffectMask(r.read_u64("declared_effects")?);
        let num_regs = r.read_u16("num_regs")?;

        let sum_defs = if flags & FLAG_SUM_TYPES != 0 {
            let sum_count = r.read_u16("sum_defs len")? as usize;
            let mut defs: Vec<Vec<Vec<Type>>> = Vec::with_capacity(sum_count);
            for sidx in 0..sum_count {
                let vcount = r.read_u16("sum variant count")? as usize;
                if vcount == 0 {
                    return Err(BytecodeError::Malformed(format!(
                        "sum_defs[{sidx}] has 0 variants"
                    )));
                }
                let mut variants = Vec::with_capacity(vcount);
                for _ in 0..vcount {
                    variants.push(r.read_type_list(
                        "sum variant fields",
                        &defs,
                        allow_param_caps,
                    )?);
                }
                defs.push(variants);
            }
            defs
        } else {
            Vec::new()
        };

        let arg_types = r.read_type_list("arg_types", &sum_defs, allow_param_caps)?;
        let result_types = r.read_type_list("result_types", &sum_defs, allow_param_caps)?;

        if arg_types.len() > num_regs as usize {
            return Err(BytecodeError::Malformed(format!(
                "arg_types len ({}) exceeds num_regs ({num_regs})",
                arg_types.len()
            )));
        }

        let str_count = r.read_u16("const_strs len")? as usize;
        let mut const_strs = Vec::with_capacity(str_count);
        for _ in 0..str_count {
            let slen = r.read_u32("const_str len")? as usize;
            let raw = r.read_exact(slen, "const_str bytes")?;
            let s = std::str::from_utf8(raw)
                .map_err(|e| BytecodeError::Malformed(format!("invalid UTF-8 string: {e}")))?;
            const_strs.push(s.to_owned());
        }

        let const_bytes = if flags & FLAG_BYTES_POOL != 0 {
            let bytes_count = r.read_u16("const_bytes len")? as usize;
            let mut out_bytes = Vec::with_capacity(bytes_count);
            for _ in 0..bytes_count {
                let blen = r.read_u32("const_bytes entry len")? as usize;
                let raw = r.read_exact(blen, "const_bytes entry")?;
                out_bytes.push(raw.to_vec());
            }
            out_bytes
        } else {
            Vec::new()
        };

        let call_count = r.read_u16("call_targets len")? as usize;
        let mut call_targets = Vec::with_capacity(call_count);
        for _ in 0..call_count {
            let target = r.read_hash("CallSiteMeta.target")?;
            let ct_args =
                r.read_type_list("CallSiteMeta.arg_types", &sum_defs, allow_param_caps)?;
            let ct_results =
                r.read_type_list("CallSiteMeta.result_types", &sum_defs, allow_param_caps)?;
            let effects = EffectMask(r.read_u64("CallSiteMeta.effects")?);
            call_targets.push(CallSiteMeta {
                target,
                arg_types: ct_args,
                result_types: ct_results,
                effects,
            });
        }

        let code_count = r.read_u32("code len")? as usize;
        let mut code = Vec::with_capacity(code_count);
        for _ in 0..code_count {
            code.push(r.read_instr(
                num_regs,
                const_strs.len(),
                const_bytes.len(),
                call_targets.len(),
                &sum_defs,
                allow_param_caps,
            )?);
        }

        for (pc, instr) in code.iter().enumerate() {
            match instr {
                Instr::JumpIfFalse { target_pc, .. }
                | Instr::JumpIfTrue { target_pc, .. }
                | Instr::Jump { target_pc } => {
                    if (*target_pc as usize) >= code.len() {
                        return Err(BytecodeError::Malformed(format!(
                            "jump at pc {pc} targets out-of-bounds pc {target_pc} (code len={})",
                            code.len()
                        )));
                    }
                }
                Instr::SwitchTag { targets, .. } => {
                    for &t in targets {
                        if (t as usize) >= code.len() {
                            return Err(BytecodeError::Malformed(format!(
                                "switch_tag at pc {pc} targets out-of-bounds pc {t} (code len={})",
                                code.len()
                            )));
                        }
                    }
                }
                Instr::Spawn {
                    target_idx,
                    sum_idx,
                    args,
                    ..
                } => {
                    // `meta.result_types` is not checked: a task may return anything (v0.9b).
                    let meta: &CallSiteMeta = &call_targets[*target_idx as usize];
                    if args.len() != 1 + meta.arg_types.len() {
                        return Err(BytecodeError::Malformed(format!(
                            "spawn at pc {pc} has {} arg registers, expected 1 + {}",
                            args.len(),
                            meta.arg_types.len()
                        )));
                    }
                    let want = crate::ir::spawn_result_sum(&meta.arg_types);
                    let Type::Sum(want) = want else {
                        unreachable!("spawn_result_sum is a sum")
                    };
                    if sum_defs[*sum_idx as usize] != want {
                        return Err(BytecodeError::Malformed(format!(
                            "spawn at pc {pc} sum_idx {sum_idx} shape mismatch"
                        )));
                    }
                }
                Instr::Par { branches } => {
                    for b in branches {
                        if (b.entry_pc as usize) >= code.len() {
                            return Err(BytecodeError::Malformed(format!(
                                "par at pc {pc} enters out-of-bounds pc {} (code len={})",
                                b.entry_pc,
                                code.len()
                            )));
                        }
                    }
                }
                _ => {}
            }
        }

        let source_map = if flags & FLAG_SOURCE_MAP != 0 {
            let sm_count = r.read_u32("source_map len")? as usize;
            let mut entries = Vec::with_capacity(sm_count);
            for _ in 0..sm_count {
                let pc = r.read_u32("SourceMapEntry.pc")?;
                if !code.is_empty() && (pc as usize) >= code.len() {
                    return Err(BytecodeError::Malformed(format!(
                        "SourceMapEntry.pc {pc} out of bounds (code len={})",
                        code.len()
                    )));
                }
                let byte_offset = r.read_u32("SourceMapEntry.byte_offset")?;
                let subgraph_hash = r.read_hash("SourceMapEntry.subgraph_hash")?;
                let region = RegionId(r.read_u32("SourceMapEntry.region")?);
                let node = match r.read_u8("SourceMapEntry.node tag")? {
                    0 => None,
                    1 => Some(NodeId(r.read_u32("SourceMapEntry.node")?)),
                    t => {
                        return Err(BytecodeError::Malformed(format!(
                            "invalid SourceMapEntry.node tag {t}"
                        )));
                    }
                };
                entries.push(SourceMapEntry {
                    pc,
                    byte_offset,
                    subgraph_hash,
                    region,
                    node,
                });
            }
            entries
        } else {
            Vec::new()
        };

        if r.pos != r.bytes.len() {
            return Err(BytecodeError::Malformed(format!(
                "trailing {} byte(s) after BIRC image",
                r.bytes.len() - r.pos
            )));
        }

        Ok(Self {
            core_hash,
            declared_effects,
            arg_types,
            result_types,
            num_regs,
            sum_defs,
            const_strs,
            const_bytes,
            call_targets,
            code,
            source_map,
        })
    }
}

fn value_ty(val: &Value) -> Type {
    match val {
        Value::I64(_) => Type::I64,
        Value::Bool(_) => Type::Bool,
        Value::Str(_) => Type::Str,
        Value::Bytes(_) => Type::Bytes,
        Value::Buf(_) => Type::Buf,
        Value::Cap { resource, .. } => Type::Cap(resource.clone()),
        Value::Sum { variants, .. } => Type::Sum(variants.clone()),
    }
}

fn host_arg_ty(arg: &HostArg) -> Type {
    match arg {
        HostArg::I64(_) => Type::I64,
        HostArg::Bool(_) => Type::Bool,
        HostArg::Str(_) => Type::Str,
        HostArg::Bytes(_) => Type::Bytes,
        HostArg::Cap(r) => Type::Cap(r.clone()),
        HostArg::Sum { variants, .. } => Type::Sum(variants.clone()),
    }
}

fn prov_at(image: &BytecodeImage, pc: usize) -> Option<CrashProvenance> {
    let pc_u32 = u32::try_from(pc).ok()?;
    let entry = image
        .source_map
        .get(pc)
        .filter(|e| e.pc == pc_u32)
        .or_else(|| image.source_map.iter().find(|e| e.pc == pc_u32))?;
    Some(CrashProvenance {
        pc: entry.pc,
        subgraph_hash: entry.subgraph_hash,
        region: entry.region,
        node: entry.node,
    })
}

fn vm_err(image: &BytecodeImage, pc: usize, message: impl Into<String>) -> VmError {
    VmError::RuntimeError {
        message: message.into(),
        provenance: prov_at(image, pc),
    }
}

#[inline]
fn read_reg_ref<'r>(
    regs: &'r [Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
) -> Result<&'r Value, VmError> {
    regs.get(idx as usize)
        .and_then(|slot| slot.as_ref())
        .ok_or_else(|| {
            vm_err(
                image,
                pc,
                format!("read of uninitialized or out-of-bounds r{idx}"),
            )
        })
}

fn read_reg(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
) -> Result<Value, VmError> {
    read_reg_ref(regs, idx, image, pc).cloned()
}

/// Takes a linear `Value::Buf` out of its register (moving it without copying) and clones
/// all other values. Leaves `None` behind when a `Buf` is moved so a malformed image
/// reading it twice fails closed.
fn take_or_clone_reg(
    regs: &mut [Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
) -> Result<Value, VmError> {
    let slot = regs.get_mut(idx as usize).ok_or_else(|| {
        vm_err(
            image,
            pc,
            format!("read of uninitialized or out-of-bounds r{idx}"),
        )
    })?;
    match slot.as_ref() {
        Some(Value::Buf(_)) => Ok(slot.take().unwrap()),
        Some(other) => Ok(other.clone()),
        None => Err(vm_err(
            image,
            pc,
            format!("read of uninitialized or out-of-bounds r{idx}"),
        )),
    }
}

fn read_i64(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<i64, VmError> {
    match read_reg_ref(regs, idx, image, pc)? {
        Value::I64(v) => Ok(*v),
        other => Err(vm_err(
            image,
            pc,
            format!("{role} expected I64, got {other:?}"),
        )),
    }
}

fn read_bool(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<bool, VmError> {
    match read_reg_ref(regs, idx, image, pc)? {
        Value::Bool(v) => Ok(*v),
        other => Err(vm_err(
            image,
            pc,
            format!("{role} expected Bool, got {other:?}"),
        )),
    }
}

/// Borrows the string in a register; no copy of the value.
fn read_str_ref<'r>(
    regs: &'r [Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<&'r str, VmError> {
    match read_reg_ref(regs, idx, image, pc)? {
        Value::Str(s) => Ok(&s[..]),
        other => Err(vm_err(
            image,
            pc,
            format!("{role} expected Str, got {other:?}"),
        )),
    }
}

fn read_str(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<String, VmError> {
    read_str_ref(regs, idx, image, pc, role).map(str::to_owned)
}

/// Borrows the bytes in a register; no copy of the value.
fn read_bytes_ref<'r>(
    regs: &'r [Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<&'r [u8], VmError> {
    match read_reg_ref(regs, idx, image, pc)? {
        Value::Bytes(b) => Ok(&b[..]),
        other => Err(vm_err(
            image,
            pc,
            format!("{role} expected Bytes, got {other:?}"),
        )),
    }
}

fn read_bytes(
    regs: &[Option<Value>],
    idx: u16,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<Vec<u8>, VmError> {
    read_bytes_ref(regs, idx, image, pc, role).map(<[u8]>::to_vec)
}

fn eval_bytecode_prim(
    op: PrimOp,
    args: &[u16],
    regs: &mut [Option<Value>],
    image: &BytecodeImage,
    pc: usize,
    fuel: &mut u64,
) -> Result<Vec<Value>, VmError> {
    let expect = |n: usize| -> Result<(), VmError> {
        if args.len() != n {
            Err(vm_err(
                image,
                pc,
                format!("PrimOp {op:?} expected {n} args, got {}", args.len()),
            ))
        } else {
            Ok(())
        }
    };
    match op {
        PrimOp::BufNew
        | PrimOp::BufOfBytes
        | PrimOp::BufLen
        | PrimOp::BufGet
        | PrimOp::BufSet
        | PrimOp::BufSetU16Le
        | PrimOp::BufSetU32Le
        | PrimOp::BufSetU64Le
        | PrimOp::BufWrite
        | PrimOp::BufRead
        | PrimOp::BufFreeze => {
            expect(op.input_types().len())?;
            let vals = args
                .iter()
                .map(|&r| take_or_clone_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            crate::interp::eval_buf_op(op, vals).map_err(|e| vm_err_from_interp(image, pc, e))
        }
        PrimOp::Add
        | PrimOp::Sub
        | PrimOp::Mul
        | PrimOp::BitAnd
        | PrimOp::Eq
        | PrimOp::Lt
        | PrimOp::BitOr
        | PrimOp::BitXor
        | PrimOp::Shl
        | PrimOp::ShrU
        | PrimOp::ShrS
        | PrimOp::LtU
        | PrimOp::Rotl
        | PrimOp::Rotr => {
            expect(2)?;
            let a = read_i64(regs, args[0], image, pc, "PrimOp lhs")?;
            let b = read_i64(regs, args[1], image, pc, "PrimOp rhs")?;
            let sh = (b & 63) as u32;
            Ok(vec![match op {
                PrimOp::Add => Value::I64(a.wrapping_add(b)),
                PrimOp::Sub => Value::I64(a.wrapping_sub(b)),
                PrimOp::Mul => Value::I64(a.wrapping_mul(b)),
                PrimOp::BitAnd => Value::I64(a & b),
                PrimOp::Eq => Value::Bool(a == b),
                PrimOp::Lt => Value::Bool(a < b),
                PrimOp::BitOr => Value::I64(a | b),
                PrimOp::BitXor => Value::I64(a ^ b),
                PrimOp::Shl => Value::I64(a.wrapping_shl(sh)),
                PrimOp::ShrU => Value::I64(((a as u64).wrapping_shr(sh)) as i64),
                PrimOp::ShrS => Value::I64(a.wrapping_shr(sh)),
                PrimOp::LtU => Value::Bool((a as u64) < (b as u64)),
                PrimOp::Rotl => Value::I64((a as u64).rotate_left(sh) as i64),
                PrimOp::Rotr => Value::I64((a as u64).rotate_right(sh) as i64),
                _ => unreachable!(),
            }])
        }
        PrimOp::BitNot | PrimOp::Clz | PrimOp::Ctz | PrimOp::Popcnt => {
            expect(1)?;
            let a = read_i64(regs, args[0], image, pc, "BitNot src")?;
            Ok(vec![match op {
                PrimOp::BitNot => Value::I64(!a),
                PrimOp::Clz => Value::I64((a as u64).leading_zeros() as i64),
                PrimOp::Ctz => Value::I64((a as u64).trailing_zeros() as i64),
                PrimOp::Popcnt => Value::I64((a as u64).count_ones() as i64),
                _ => unreachable!(),
            }])
        }
        PrimOp::DivS | PrimOp::RemS | PrimOp::DivU | PrimOp::RemU => {
            expect(2)?;
            let a = read_i64(regs, args[0], image, pc, "PrimOp lhs")?;
            let b = read_i64(regs, args[1], image, pc, "PrimOp rhs")?;
            let ok = match op {
                PrimOp::DivS | PrimOp::RemS => !(b == 0 || (a == i64::MIN && b == -1)),
                PrimOp::DivU | PrimOp::RemU => b != 0,
                _ => unreachable!(),
            };
            if !ok {
                return Ok(vec![Value::Bool(false), Value::I64(0)]);
            }
            let out = match op {
                PrimOp::DivS => a / b,
                PrimOp::RemS => a % b,
                PrimOp::DivU => (a as u64 / b as u64) as i64,
                PrimOp::RemU => (a as u64 % b as u64) as i64,
                _ => unreachable!(),
            };
            Ok(vec![Value::Bool(true), Value::I64(out)])
        }
        PrimOp::StrEq | PrimOp::StrConcat => {
            expect(2)?;
            let a = read_str_ref(regs, args[0], image, pc, "Str lhs")?;
            let b = read_str_ref(regs, args[1], image, pc, "Str rhs")?;
            Ok(vec![match op {
                PrimOp::StrEq => Value::Bool(a == b),
                PrimOp::StrConcat => {
                    let needed = (a.len() as u64)
                        .checked_add(b.len() as u64)
                        .ok_or_else(|| vm_err(image, pc, "string concat length overflow"))?;
                    vm_charge(needed, image, pc)?;
                    Value::Str(format!("{a}{b}").into())
                }
                _ => unreachable!(),
            }])
        }
        PrimOp::I64ToStr => {
            expect(1)?;
            let a = read_i64(regs, args[0], image, pc, "I64ToStr src")?;
            let text = a.to_string();
            vm_charge(text.len() as u64, image, pc)?;
            Ok(vec![Value::Str(text.into())])
        }
        PrimOp::Not => {
            expect(1)?;
            let a = read_bool(regs, args[0], image, pc, "Not src")?;
            Ok(vec![Value::Bool(!a)])
        }
        PrimOp::And | PrimOp::Or => {
            expect(2)?;
            let a = read_bool(regs, args[0], image, pc, "BoolOp lhs")?;
            let b = read_bool(regs, args[1], image, pc, "BoolOp rhs")?;
            Ok(vec![Value::Bool(if op == PrimOp::And {
                a && b
            } else {
                a || b
            })])
        }
        PrimOp::BytesLen => {
            expect(1)?;
            let b = read_bytes_ref(regs, args[0], image, pc, "BytesLen src")?;
            Ok(vec![Value::I64(b.len() as i64)])
        }
        PrimOp::BytesEq => {
            expect(2)?;
            let a = read_bytes_ref(regs, args[0], image, pc, "BytesEq lhs")?;
            let b = read_bytes_ref(regs, args[1], image, pc, "BytesEq rhs")?;
            Ok(vec![Value::Bool(a == b)])
        }
        PrimOp::BytesConcat => {
            expect(2)?;
            let a = read_bytes_ref(regs, args[0], image, pc, "BytesConcat lhs")?;
            let b = read_bytes_ref(regs, args[1], image, pc, "BytesConcat rhs")?;
            let needed = a
                .len()
                .checked_add(b.len())
                .ok_or_else(|| vm_err(image, pc, "bytes concat length overflow"))?;
            vm_charge(needed as u64, image, pc)?;
            let mut out = Vec::with_capacity(needed);
            out.extend_from_slice(a);
            out.extend_from_slice(b);
            Ok(vec![Value::Bytes(out.into())])
        }
        PrimOp::BytesAt => {
            expect(2)?;
            let b = read_bytes_ref(regs, args[0], image, pc, "BytesAt bytes")?;
            let idx = read_i64(regs, args[1], image, pc, "BytesAt idx")?;
            if idx < 0 {
                return Ok(vec![Value::Bool(false), Value::I64(0)]);
            }
            if let Some(&byte) = b.get(idx as usize) {
                Ok(vec![Value::Bool(true), Value::I64(byte as i64)])
            } else {
                Ok(vec![Value::Bool(false), Value::I64(0)])
            }
        }
        PrimOp::BytesSlice => {
            expect(3)?;
            let b = read_bytes_ref(regs, args[0], image, pc, "BytesSlice bytes")?;
            let start = read_i64(regs, args[1], image, pc, "BytesSlice start")?;
            let len = read_i64(regs, args[2], image, pc, "BytesSlice len")?;
            if start < 0 || len < 0 {
                return Ok(vec![Value::Bool(false), Value::Bytes(Vec::new().into())]);
            }
            let s = start as usize;
            let l = len as usize;
            match s.checked_add(l) {
                Some(end) if end <= b.len() => {
                    vm_charge(l as u64, image, pc)?;
                    Ok(vec![Value::Bool(true), Value::Bytes(b[s..end].into())])
                }
                _ => Ok(vec![Value::Bool(false), Value::Bytes(Vec::new().into())]),
            }
        }
        PrimOp::BytesOfU8 => {
            expect(1)?;
            let v = read_i64(regs, args[0], image, pc, "BytesOfU8 src")?;
            vm_charge(1, image, pc)?;
            Ok(vec![Value::Bytes(vec![(v & 0xff) as u8].into())])
        }
        PrimOp::BytesOfU16Le | PrimOp::BytesOfU32Le | PrimOp::BytesOfU64Le => {
            expect(1)?;
            let v = read_i64(regs, args[0], image, pc, op.name())?;
            let width = match op {
                PrimOp::BytesOfU16Le => 2,
                PrimOp::BytesOfU32Le => 4,
                PrimOp::BytesOfU64Le => 8,
                _ => unreachable!(),
            };
            vm_charge(width as u64, image, pc)?;
            Ok(vec![Value::Bytes(v.to_le_bytes()[..width].into())])
        }
        PrimOp::BytesU16Le | PrimOp::BytesU32Le | PrimOp::BytesU64Le => {
            expect(2)?;
            let b = read_bytes_ref(regs, args[0], image, pc, op.name())?;
            let off = read_i64(regs, args[1], image, pc, op.name())?;
            let width = match op {
                PrimOp::BytesU16Le => 2,
                PrimOp::BytesU32Le => 4,
                PrimOp::BytesU64Le => 8,
                _ => unreachable!(),
            };
            if let Ok(s) = usize::try_from(off) {
                if let Some(slice) = s.checked_add(width).and_then(|e| b.get(s..e)) {
                    let mut buf = [0u8; 8];
                    buf[..width].copy_from_slice(slice);
                    return Ok(vec![Value::Bool(true), Value::I64(i64::from_le_bytes(buf))]);
                }
            }
            Ok(vec![Value::Bool(false), Value::I64(0)])
        }
        PrimOp::BytesFind | PrimOp::BytesFindAny => {
            expect(3)?;
            let data = read_bytes_ref(regs, args[0], image, pc, op.name())?;
            let start = read_i64(regs, args[1], image, pc, op.name())?;
            let pat = read_bytes_ref(regs, args[2], image, pc, op.name())?;
            let res = if op == PrimOp::BytesFind {
                binaric_embed::bytes_find_fuel(data, start, pat, fuel)
            } else {
                binaric_embed::bytes_find_any_fuel(data, start, pat, fuel)
            };
            let (found, idx) = res.map_err(|()| VmError::OutOfFuel(prov_at(image, pc)))?;
            Ok(vec![Value::Bool(found), Value::I64(idx)])
        }
        PrimOp::StrAsBytes => {
            expect(1)?;
            let s = read_str_ref(regs, args[0], image, pc, "StrAsBytes src")?;
            vm_charge(s.len() as u64, image, pc)?;
            Ok(vec![Value::Bytes(s.as_bytes().into())])
        }
        PrimOp::StrFromBytes => {
            expect(1)?;
            let b = read_bytes_ref(regs, args[0], image, pc, "StrFromBytes src")?;
            match std::str::from_utf8(b) {
                Ok(s) => {
                    vm_charge(s.len() as u64, image, pc)?;
                    Ok(vec![Value::Bool(true), Value::Str(s.into())])
                }
                Err(_) => Ok(vec![Value::Bool(false), Value::Str(String::new().into())]),
            }
        }
    }
}

fn read_cap(
    regs: &[Option<Value>],
    idx: u16,
    expected: ResourceId,
    image: &BytecodeImage,
    pc: usize,
    role: &str,
) -> Result<u64, VmError> {
    match read_reg(regs, idx, image, pc)? {
        Value::Cap { resource, token_id } if resource == expected => Ok(token_id),
        other => Err(vm_err(
            image,
            pc,
            format!("{role} expected Cap<{expected:?}>, got {other:?}"),
        )),
    }
}

fn write_reg(
    regs: &mut [Option<Value>],
    idx: u16,
    val: Value,
    image: &BytecodeImage,
    pc: usize,
) -> Result<(), VmError> {
    let slot = regs
        .get_mut(idx as usize)
        .ok_or_else(|| vm_err(image, pc, format!("write to out-of-bounds r{idx}")))?;
    *slot = Some(val);
    Ok(())
}

fn vm_err_from_interp(image: &BytecodeImage, pc: usize, err: InterpError) -> VmError {
    match err {
        InterpError::TokenMismatch(msg) => VmError::TokenMismatch(msg),
        InterpError::MemoryLimitExceeded { limit } => VmError::MemoryLimitExceeded {
            limit,
            provenance: prov_at(image, pc),
        },
        other => vm_err(image, pc, other.to_string()),
    }
}

fn vm_charged_bytes(
    data: Vec<u8>,
    image: &BytecodeImage,
    pc: usize,
) -> Result<crate::interp::SharedBytes, VmError> {
    crate::interp::charged_bytes(data).map_err(|e| vm_err_from_interp(image, pc, e))
}

fn vm_charged_str(
    data: String,
    image: &BytecodeImage,
    pc: usize,
) -> Result<crate::interp::SharedStr, VmError> {
    crate::interp::charged_str(data).map_err(|e| vm_err_from_interp(image, pc, e))
}

fn vm_charge(needed: u64, image: &BytecodeImage, pc: usize) -> Result<(), VmError> {
    crate::interp::charge_alloc(needed).map_err(|e| vm_err_from_interp(image, pc, e))
}

fn vm_make_mint_sum(
    variants: Vec<Vec<Type>>,
    child_res: ResourceId,
    ok: bool,
    child_tok: u64,
    extra_i64: Option<i64>,
    err: i64,
) -> Value {
    if ok {
        let mut fields = vec![Value::Cap {
            resource: child_res,
            token_id: child_tok,
        }];
        if let Some(v) = extra_i64 {
            fields.push(Value::I64(v));
        }
        Value::Sum {
            variants,
            tag: 0,
            fields,
        }
    } else {
        Value::Sum {
            variants,
            tag: 1,
            fields: vec![Value::I64(err)],
        }
    }
}

fn vm_make_mint_pk_sum(
    variants: Vec<Vec<Type>>,
    child_res: ResourceId,
    ok: bool,
    child_tok: u64,
    pk: Vec<u8>,
    err: i64,
) -> Value {
    if ok {
        Value::Sum {
            variants,
            tag: 0,
            fields: vec![
                Value::Cap {
                    resource: child_res,
                    token_id: child_tok,
                },
                Value::Bytes(pk.into()),
            ],
        }
    } else {
        Value::Sum {
            variants,
            tag: 1,
            fields: vec![Value::I64(err)],
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_vm_bedrock_ext(
    op: BedrockExtOp,
    inputs: &[u16],
    outputs: &[u16],
    meta_a: u32,
    meta_b: u32,
    regs: &mut [Option<Value>],
    image: &BytecodeImage,
    pc: usize,
    host: &mut dyn HostEnv,
    tracker: &mut TokenTracker,
    fuel: &mut u64,
) -> Result<(), VmError> {
    let bid = op.to_bedrock_id();
    let get_sum_variants = || -> Result<Vec<Vec<Type>>, VmError> {
        image
            .sum_defs
            .get(meta_a as usize)
            .cloned()
            .ok_or_else(|| vm_err(image, pc, format!("BedrockExt {op:?} bad sum_idx {meta_a}")))
    };
    let check_live = |tracker: &TokenTracker, res: ResourceId, tok: u64| -> Result<(), VmError> {
        tracker
            .require_live(res, tok)
            .map_err(|e| vm_err_from_interp(image, pc, e))
    };

    match bid {
        BedrockId::TraceEmit => {
            let tok = read_cap(regs, inputs[0], ResourceId::Log, image, pc, "TraceEmit")?;
            check_live(tracker, ResourceId::Log, tok)?;
            let level = read_i64(regs, inputs[1], image, pc, "TraceEmit level")?;
            let msg = read_bytes(regs, inputs[2], image, pc, "TraceEmit msg")?;
            host.trace_emit(TraceRecord {
                subgraph: image.core_hash,
                region: meta_a,
                node: meta_b,
                level,
                msg,
            });
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Log,
                    token_id: tok,
                },
                image,
                pc,
            )?;
        }
        BedrockId::StreamClose
        | BedrockId::StdinClose
        | BedrockId::StderrClose
        | BedrockId::FsRootClose
        | BedrockId::FsClose
        | BedrockId::NetScopedClose
        | BedrockId::ConnClose
        | BedrockId::TlsClose
        | BedrockId::TxClose
        | BedrockId::RxClose
        | BedrockId::ListenerClose
        | BedrockId::KeyDestroyMlDsa87
        | BedrockId::KeyDestroyEd25519
        | BedrockId::KeyDestroyAes256Gcm
        | BedrockId::KeyDestroyHmacSha256 => {
            let crate::ir::CapLaw::Destroy { target } = bid.cap_law() else {
                unreachable!()
            };
            let tok = read_cap(regs, inputs[0], target.clone(), image, pc, bid.name())?;
            check_live(tracker, target.clone(), tok)?;
            let variants = get_sum_variants()?;
            // v0.9b channel ends close through their own host methods.
            let (ok, err) = match target.clone() {
                ResourceId::Tx => host_unit(host.tx_close(tok)),
                ResourceId::Rx => host_unit(host.rx_close(tok)),
                _ => host.cap_close(target.clone(), tok),
            };
            let sum_val = if ok {
                tracker
                    .destroy_live(target, tok)
                    .map_err(|e| vm_err_from_interp(image, pc, e))?;
                Value::Sum {
                    variants,
                    tag: 0,
                    fields: Vec::new(),
                }
            } else {
                Value::Sum {
                    variants,
                    tag: 1,
                    fields: vec![
                        Value::Cap {
                            resource: target,
                            token_id: tok,
                        },
                        Value::I64(err),
                    ],
                }
            };
            write_reg(regs, outputs[0], sum_val, image, pc)?;
        }
        BedrockId::FsOpen => {
            let rtok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsOpen")?;
            check_live(tracker, ResourceId::FsRoot, rtok)?;
            let path = read_bytes(regs, inputs[1], image, pc, "FsOpen path")?;
            let flags = read_i64(regs, inputs[2], image, pc, "FsOpen flags")?;
            let variants = get_sum_variants()?;
            let ftok = tracker.alloc_id();
            let (ok, err) = host.fs_open(rtok, &path, flags, ftok);
            if ok {
                tracker.mint_live(ResourceId::File, ftok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::File, ok, ftok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::FsSubdir => {
            let rtok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsSubdir")?;
            check_live(tracker, ResourceId::FsRoot, rtok)?;
            let path = read_bytes(regs, inputs[1], image, pc, "FsSubdir path")?;
            let variants = get_sum_variants()?;
            let ntok = tracker.alloc_id();
            let (ok, err) = host.fs_subdir(rtok, &path, ntok);
            if ok {
                tracker.mint_live(ResourceId::FsRoot, ntok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::FsRoot, ok, ntok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::FsRead => {
            let ftok = read_cap(regs, inputs[0], ResourceId::File, image, pc, "FsRead")?;
            check_live(tracker, ResourceId::File, ftok)?;
            let max_len = read_i64(regs, inputs[1], image, pc, "FsRead max_len")?;
            let (ok, data, err) = host.fs_read(ftok, max_len);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(data, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::OtaApply => {
            let otok = read_cap(regs, inputs[0], ResourceId::Ota, image, pc, "OtaApply")?;
            check_live(tracker, ResourceId::Ota, otok)?;
            let payload = read_bytes(regs, inputs[1], image, pc, "OtaApply payload")?;
            let (ok, code) = host.ota_apply(&payload);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Ota,
                    token_id: otok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(code), image, pc)?;
        }
        BedrockId::FsWrite => {
            let ftok = read_cap(regs, inputs[0], ResourceId::File, image, pc, "FsWrite")?;
            check_live(tracker, ResourceId::File, ftok)?;
            let data = read_bytes(regs, inputs[1], image, pc, "FsWrite data")?;
            let (ok, n_or_err) = host.fs_write(ftok, &data);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(n_or_err), image, pc)?;
        }
        BedrockId::FsSync => {
            let ftok = read_cap(regs, inputs[0], ResourceId::File, image, pc, "FsSync")?;
            check_live(tracker, ResourceId::File, ftok)?;
            let (ok, err) = host.fs_sync(ftok);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::File,
                    token_id: ftok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::FsStat => {
            let rtok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsStat")?;
            check_live(tracker, ResourceId::FsRoot, rtok)?;
            let path = read_bytes(regs, inputs[1], image, pc, "FsStat path")?;
            let (ok, sz, kind, err) = host.fs_stat(rtok, &path);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(sz), image, pc)?;
            write_reg(regs, outputs[3], Value::I64(kind), image, pc)?;
            write_reg(regs, outputs[4], Value::I64(err), image, pc)?;
        }
        BedrockId::FsStatV2 => {
            let rtok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsStatV2")?;
            check_live(tracker, ResourceId::FsRoot, rtok)?;
            let path = read_bytes(regs, inputs[1], image, pc, "FsStatV2 path")?;
            let (ok, sz, kind, mtime_ms, err) = host.fs_stat_v2(rtok, &path);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(sz), image, pc)?;
            write_reg(regs, outputs[3], Value::I64(kind), image, pc)?;
            write_reg(regs, outputs[4], Value::I64(mtime_ms), image, pc)?;
            write_reg(regs, outputs[5], Value::I64(err), image, pc)?;
        }
        BedrockId::ConnPeerAddr => {
            let ctok = read_cap(regs, inputs[0], ResourceId::Conn, image, pc, "ConnPeerAddr")?;
            check_live(tracker, ResourceId::Conn, ctok)?;
            let (ok, ip, port, err) = host.conn_peer_addr(ctok);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(ip, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(port), image, pc)?;
            write_reg(regs, outputs[4], Value::I64(err), image, pc)?;
        }
        BedrockId::ConnSetTimeouts => {
            let ctok = read_cap(
                regs,
                inputs[0],
                ResourceId::Conn,
                image,
                pc,
                "ConnSetTimeouts",
            )?;
            let read_ms = read_i64(regs, inputs[1], image, pc, "ConnSetTimeouts read_ms")?;
            let write_ms = read_i64(regs, inputs[2], image, pc, "ConnSetTimeouts write_ms")?;
            check_live(tracker, ResourceId::Conn, ctok)?;
            let (ok, err) = host.conn_set_timeouts(ctok, read_ms, write_ms);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::ConnSetDeadline => {
            let ctok = read_cap(
                regs,
                inputs[0],
                ResourceId::Conn,
                image,
                pc,
                "ConnSetDeadline",
            )?;
            let ms = read_i64(regs, inputs[1], image, pc, "ConnSetDeadline ms")?;
            check_live(tracker, ResourceId::Conn, ctok)?;
            let (ok, err) = host.conn_set_deadline(ctok, ms);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::GzipCompress | BedrockId::GzipDecompress | BedrockId::InflateRaw => {
            let data = read_bytes(regs, inputs[0], image, pc, "Gzip data")?;
            let param = read_i64(regs, inputs[1], image, pc, "Gzip param")?;
            let (ok, out, err) = match bid {
                BedrockId::GzipCompress => binaric_crypto_rt::gzip_compress(&data, param),
                BedrockId::InflateRaw => binaric_crypto_rt::inflate_raw(&data, param),
                _ => binaric_crypto_rt::gzip_decompress(&data, param),
            };
            write_reg(regs, outputs[0], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[1],
                Value::Bytes(vm_charged_bytes(out, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::Crc32 => {
            let data = read_bytes_ref(regs, inputs[0], image, pc, "Crc32 data")?;
            let cost = (data.len() as u64) / 256;
            *fuel = fuel
                .checked_sub(cost)
                .ok_or_else(|| VmError::OutOfFuel(prov_at(image, pc)))?;
            let sum = binaric_crypto_rt::crc32(data);
            write_reg(regs, outputs[0], Value::I64(i64::from(sum)), image, pc)?;
        }
        BedrockId::Blake3 => {
            let data = read_bytes_ref(regs, inputs[0], image, pc, "Blake3 data")?;
            let cost = (data.len() as u64) / 64;
            *fuel = fuel
                .checked_sub(cost)
                .ok_or_else(|| VmError::OutOfFuel(prov_at(image, pc)))?;
            let digest = blake3::hash(data).as_bytes().to_vec();
            write_reg(
                regs,
                outputs[0],
                Value::Bytes(vm_charged_bytes(digest, image, pc)?),
                image,
                pc,
            )?;
        }
        BedrockId::FsLock => {
            let tok = read_cap(regs, inputs[0], ResourceId::File, image, pc, "FsLock")?;
            check_live(tracker, ResourceId::File, tok)?;
            let arg = read_i64(regs, inputs[1], image, pc, "FsLock mode")?;
            let (ok, err) = host.fs_lock(tok, arg);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::File,
                    token_id: tok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::FsSyncDir => {
            let tok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsSyncDir")?;
            check_live(tracker, ResourceId::FsRoot, tok)?;
            let arg = read_bytes(regs, inputs[1], image, pc, "FsSyncDir path")?;
            let (ok, err) = host.fs_sync_dir(tok, &arg);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: tok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::ConnShutdown => {
            let tok = read_cap(regs, inputs[0], ResourceId::Conn, image, pc, "ConnShutdown")?;
            check_live(tracker, ResourceId::Conn, tok)?;
            let arg = read_i64(regs, inputs[1], image, pc, "ConnShutdown how")?;
            let (ok, err) = host.conn_shutdown(tok, arg);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: tok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::FsList => {
            let rtok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsList")?;
            check_live(tracker, ResourceId::FsRoot, rtok)?;
            let path = read_bytes(regs, inputs[1], image, pc, "FsList path")?;
            let (ok, data, err) = host.fs_list(rtok, &path);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(data, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::FsRemove => {
            let rtok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsRemove")?;
            check_live(tracker, ResourceId::FsRoot, rtok)?;
            let path = read_bytes(regs, inputs[1], image, pc, "FsRemove path")?;
            let (ok, err) = host.fs_remove(rtok, &path);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::FsRename => {
            let rtok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsRename")?;
            check_live(tracker, ResourceId::FsRoot, rtok)?;
            let from = read_bytes(regs, inputs[1], image, pc, "FsRename from")?;
            let to = read_bytes(regs, inputs[2], image, pc, "FsRename to")?;
            let (ok, err) = host.fs_rename(rtok, &from, &to);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::FsMkdir => {
            let rtok = read_cap(regs, inputs[0], ResourceId::FsRoot, image, pc, "FsMkdir")?;
            check_live(tracker, ResourceId::FsRoot, rtok)?;
            let path = read_bytes(regs, inputs[1], image, pc, "FsMkdir path")?;
            let (ok, err) = host.fs_mkdir(rtok, &path);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::FsRoot,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::NetResolve => {
            let dtok = read_cap(regs, inputs[0], ResourceId::Dns, image, pc, "NetResolve")?;
            check_live(tracker, ResourceId::Dns, dtok)?;
            let name = read_bytes(regs, inputs[1], image, pc, "NetResolve name")?;
            let (ok, addrs, err) = host.net_resolve(dtok, &name);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Dns,
                    token_id: dtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(addrs, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::NetConnect => {
            let ntok = read_cap(regs, inputs[0], ResourceId::Net, image, pc, "NetConnect")?;
            check_live(tracker, ResourceId::Net, ntok)?;
            let h = read_bytes(regs, inputs[1], image, pc, "NetConnect host")?;
            let p = read_i64(regs, inputs[2], image, pc, "NetConnect port")?;
            let variants = get_sum_variants()?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_connect(ntok, &h, p, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Conn, ok, ctok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::NetConnectTimeout => {
            let ntok = read_cap(
                regs,
                inputs[0],
                ResourceId::Net,
                image,
                pc,
                "NetConnectTimeout",
            )?;
            check_live(tracker, ResourceId::Net, ntok)?;
            let h = read_bytes(regs, inputs[1], image, pc, "NetConnectTimeout host")?;
            let p = read_i64(regs, inputs[2], image, pc, "NetConnectTimeout port")?;
            let ms = read_i64(regs, inputs[3], image, pc, "NetConnectTimeout timeout_ms")?;
            let variants = get_sum_variants()?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_connect_timeout(ntok, &h, p, ms, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Conn, ok, ctok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::NetPing | BedrockId::NetScopedPing => {
            let res = if bid == BedrockId::NetPing {
                ResourceId::Net
            } else {
                ResourceId::NetScoped
            };
            let tok = read_cap(regs, inputs[0], res.clone(), image, pc, bid.name())?;
            check_live(tracker, res.clone(), tok)?;
            let h = read_bytes(regs, inputs[1], image, pc, "ping host")?;
            let ms = read_i64(regs, inputs[2], image, pc, "ping timeout_ms")?;
            let (ok, rtt, err) = if bid == BedrockId::NetPing {
                host.net_ping(tok, &h, ms)
            } else {
                host.net_scoped_ping(tok, &h, ms)
            };
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: res,
                    token_id: tok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(rtt), image, pc)?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::NetListen => {
            let ntok = read_cap(regs, inputs[0], ResourceId::Net, image, pc, "NetListen")?;
            check_live(tracker, ResourceId::Net, ntok)?;
            let h = read_bytes(regs, inputs[1], image, pc, "NetListen host")?;
            let p = read_i64(regs, inputs[2], image, pc, "NetListen port")?;
            let variants = get_sum_variants()?;
            let ltok = tracker.alloc_id();
            let (ok, bound_port, err) = host.net_listen(ntok, &h, p, ltok);
            if ok {
                tracker.mint_live(ResourceId::Listener, ltok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(
                    variants,
                    ResourceId::Listener,
                    ok,
                    ltok,
                    Some(bound_port),
                    err,
                ),
                image,
                pc,
            )?;
        }
        BedrockId::NetAccept => {
            let ltok = read_cap(
                regs,
                inputs[0],
                ResourceId::Listener,
                image,
                pc,
                "NetAccept",
            )?;
            check_live(tracker, ResourceId::Listener, ltok)?;
            let variants = get_sum_variants()?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_accept(ltok, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Listener,
                    token_id: ltok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Conn, ok, ctok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::NetRestrict => {
            let ntok = read_cap(regs, inputs[0], ResourceId::Net, image, pc, "NetRestrict")?;
            check_live(tracker, ResourceId::Net, ntok)?;
            let pol = read_bytes(regs, inputs[1], image, pc, "NetRestrict policy")?;
            let variants = get_sum_variants()?;
            let stok = tracker.alloc_id();
            let (ok, err) = host.net_restrict(ntok, &pol, stok);
            if ok {
                tracker.mint_live(ResourceId::NetScoped, stok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::NetScoped, ok, stok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::NetScopedConnect => {
            let stok = read_cap(
                regs,
                inputs[0],
                ResourceId::NetScoped,
                image,
                pc,
                "NetScopedConnect",
            )?;
            check_live(tracker, ResourceId::NetScoped, stok)?;
            let h = read_bytes(regs, inputs[1], image, pc, "NetScopedConnect host")?;
            let p = read_i64(regs, inputs[2], image, pc, "NetScopedConnect port")?;
            let variants = get_sum_variants()?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_scoped_connect(stok, &h, p, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::NetScoped,
                    token_id: stok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Conn, ok, ctok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::NetScopedConnectTimeout => {
            let stok = read_cap(
                regs,
                inputs[0],
                ResourceId::NetScoped,
                image,
                pc,
                "NetScopedConnectTimeout",
            )?;
            check_live(tracker, ResourceId::NetScoped, stok)?;
            let h = read_bytes(regs, inputs[1], image, pc, "NetScopedConnectTimeout host")?;
            let p = read_i64(regs, inputs[2], image, pc, "NetScopedConnectTimeout port")?;
            let ms = read_i64(
                regs,
                inputs[3],
                image,
                pc,
                "NetScopedConnectTimeout timeout_ms",
            )?;
            let variants = get_sum_variants()?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host.net_scoped_connect_timeout(stok, &h, p, ms, ctok);
            if ok {
                tracker.mint_live(ResourceId::Conn, ctok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::NetScoped,
                    token_id: stok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Conn, ok, ctok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::ConnRead => {
            let ctok = read_cap(regs, inputs[0], ResourceId::Conn, image, pc, "ConnRead")?;
            check_live(tracker, ResourceId::Conn, ctok)?;
            let max_len = read_i64(regs, inputs[1], image, pc, "ConnRead max_len")?;
            let (ok, data, err) = host.conn_read(ctok, max_len);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(data, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::ConnWrite => {
            let ctok = read_cap(regs, inputs[0], ResourceId::Conn, image, pc, "ConnWrite")?;
            check_live(tracker, ResourceId::Conn, ctok)?;
            let data = read_bytes(regs, inputs[1], image, pc, "ConnWrite data")?;
            let (ok, n_or_err) = host.conn_write(ctok, &data);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(n_or_err), image, pc)?;
        }
        BedrockId::TlsConnect | BedrockId::TlsAccept => {
            let name = bid.name();
            let ctok = read_cap(regs, inputs[0], ResourceId::Conn, image, pc, name)?;
            check_live(tracker, ResourceId::Conn, ctok)?;
            let server_name = if bid == BedrockId::TlsConnect {
                Some(read_bytes(
                    regs,
                    inputs[1],
                    image,
                    pc,
                    "TlsConnect server_name",
                )?)
            } else {
                None
            };
            let variants = get_sum_variants()?;
            let ttok = tracker.alloc_id();
            let (ok, err) = match &server_name {
                Some(n) => host.tls_connect(ctok, n, ttok),
                None => host.tls_accept(ctok, ttok),
            };
            if ok {
                tracker.mint_live(ResourceId::Tls, ttok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Conn,
                    token_id: ctok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Tls, ok, ttok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::Total(which) => {
            let args = inputs
                .iter()
                .map(|&r| read_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            let outs = eval_total_close(which, &args, host, tracker)
                .map_err(|e| vm_err_from_interp(image, pc, e))?;
            for (&dst, val) in outputs.iter().zip(outs) {
                write_reg(regs, dst, val, image, pc)?;
            }
        }
        // v0.19a: one shared implementation with the interpreter.
        BedrockId::Sha384
        | BedrockId::Sha512
        | BedrockId::KeygenHmacSha384
        | BedrockId::HmacSha384Sign
        | BedrockId::HmacSha384Verify
        | BedrockId::KeyDestroyHmacSha384
        | BedrockId::KeygenHmacSha512
        | BedrockId::HmacSha512Sign
        | BedrockId::HmacSha512Verify
        | BedrockId::KeyDestroyHmacSha512
        | BedrockId::KeygenMlKem1024
        | BedrockId::MlKem1024Encap
        | BedrockId::MlKem1024Decap
        | BedrockId::KeyDestroyMlKem1024
        | BedrockId::KeyDestroyKdfSecret
        | BedrockId::HkdfSha384DeriveAes256Gcm
        | BedrockId::HkdfSha384DeriveHmacSha384
        | BedrockId::HkdfSha512DeriveHmacSha512
        | BedrockId::HkdfSha384DeriveKdfSecret
        | BedrockId::KeygenEcdsaP384
        | BedrockId::SignEcdsaP384
        | BedrockId::VerifyEcdsaP384
        | BedrockId::KeyDestroyEcdsaP384 => {
            let args = inputs
                .iter()
                .map(|&r| read_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            let outs = eval_v019a_bedrock(bid, &args, host, tracker)
                .map_err(|e| vm_err_from_interp(image, pc, e))?;
            for (&dst, val) in outputs.iter().zip(outs) {
                write_reg(regs, dst, val, image, pc)?;
            }
        }
        // v0.19b: `key_open_<alg>` / `key_release_<alg>/2`, shared with the interpreter.
        BedrockId::KeyOpen(_) | BedrockId::KeyRelease(_) => {
            let args = inputs
                .iter()
                .map(|&r| read_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            let outs = eval_v019b_bedrock(bid, &args, host, tracker)
                .map_err(|e| vm_err_from_interp(image, pc, e))?;
            for (&dst, val) in outputs.iter().zip(outs) {
                write_reg(regs, dst, val, image, pc)?;
            }
        }
        BedrockId::UiSize
        | BedrockId::UiSetTitle
        | BedrockId::UiMeasureText
        | BedrockId::UiPresent
        | BedrockId::UiPollEvent
        | BedrockId::UiImageStat
        | BedrockId::UiImageLoad
        | BedrockId::UiImageCreate
        | BedrockId::UiImageEncodePng
        | BedrockId::UiImageFree
        | BedrockId::UiImageRender
        | BedrockId::UiFontLoad
        | BedrockId::UiFontFree
        | BedrockId::UiFontMetrics
        | BedrockId::UiSetFullscreen
        | BedrockId::UiMeasureTextFx
        | BedrockId::UiTextAdvances
        | BedrockId::UiFontLineMetrics => {
            let args = inputs
                .iter()
                .map(|&r| read_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            let outs = eval_ui_bedrock(bid, &args, host, tracker)
                .map_err(|e| vm_err_from_interp(image, pc, e))?;
            for (&dst, val) in outputs.iter().zip(outs) {
                write_reg(regs, dst, val, image, pc)?;
            }
        }
        BedrockId::UiClipboardGet | BedrockId::UiClipboardSet => {
            let args = inputs
                .iter()
                .map(|&r| read_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            let outs = eval_clipboard_bedrock(bid, &args, host, tracker)
                .map_err(|e| vm_err_from_interp(image, pc, e))?;
            for (&dst, val) in outputs.iter().zip(outs) {
                write_reg(regs, dst, val, image, pc)?;
            }
        }
        BedrockId::TrustCount | BedrockId::TrustLookup | BedrockId::TrustAt => {
            let args = inputs
                .iter()
                .map(|&r| read_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            let outs = eval_trust_bedrock(bid, &args, host, tracker)
                .map_err(|e| vm_err_from_interp(image, pc, e))?;
            for (&dst, val) in outputs.iter().zip(outs) {
                write_reg(regs, dst, val, image, pc)?;
            }
        }
        BedrockId::TlsAcceptWithKey => {
            let args = inputs
                .iter()
                .map(|&r| read_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            let outs = eval_tls_accept_with_key(&args, host, tracker)
                .map_err(|e| vm_err_from_interp(image, pc, e))?;
            for (&dst, val) in outputs.iter().zip(outs) {
                write_reg(regs, dst, val, image, pc)?;
            }
        }
        BedrockId::ChanSendAfter | BedrockId::ChanCarry(..) | BedrockId::RxDupOf(..) => {
            let args = inputs
                .iter()
                .map(|&r| read_reg(regs, r, image, pc))
                .collect::<Result<Vec<_>, _>>()?;
            let outs = eval_carry_bedrock(bid, &args, host, tracker)
                .map_err(|e| vm_err_from_interp(image, pc, e))?;
            for (&dst, val) in outputs.iter().zip(outs) {
                write_reg(regs, dst, val, image, pc)?;
            }
        }
        BedrockId::ChanNew => {
            let stok = read_cap(regs, inputs[0], ResourceId::Sched, image, pc, "ChanNew")?;
            check_live(tracker, ResourceId::Sched, stok)?;
            let tx_tok = tracker.alloc_id();
            let rx_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.chan_new(stok, tx_tok, rx_tok));
            if ok {
                tracker.mint_live(ResourceId::Tx, tx_tok);
                tracker.mint_live(ResourceId::Rx, rx_tok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Sched,
                    token_id: stok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                make_chan_sum(ok, tx_tok, rx_tok, err),
                image,
                pc,
            )?;
        }
        BedrockId::TxDup => {
            let ttok = read_cap(regs, inputs[0], ResourceId::Tx, image, pc, "TxDup")?;
            check_live(tracker, ResourceId::Tx, ttok)?;
            let variants = get_sum_variants()?;
            let new_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.tx_dup(ttok, new_tok));
            if ok {
                tracker.mint_live(ResourceId::Tx, new_tok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Tx,
                    token_id: ttok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Tx, ok, new_tok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::RxDup => {
            let rtok = read_cap(regs, inputs[0], ResourceId::Rx, image, pc, "RxDup")?;
            check_live(tracker, ResourceId::Rx, rtok)?;
            let variants = get_sum_variants()?;
            let new_tok = tracker.alloc_id();
            let (ok, err) = host_unit(host.rx_dup(rtok, new_tok));
            if ok {
                tracker.mint_live(ResourceId::Rx, new_tok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Rx,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Rx, ok, new_tok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::ChanSend | BedrockId::ChanSendWait => {
            let ttok = read_cap(regs, inputs[0], ResourceId::Tx, image, pc, bid.name())?;
            check_live(tracker, ResourceId::Tx, ttok)?;
            let msg = read_bytes(regs, inputs[1], image, pc, "ChanSend msg")?;
            let sent = if bid == BedrockId::ChanSendWait {
                host.chan_send_wait(ttok, &msg)
            } else {
                host.chan_send(ttok, &msg)
            };
            let (ok, err) = host_unit(sent);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Tx,
                    token_id: ttok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::ChanRecv | BedrockId::ChanTryRecv => {
            let rtok = read_cap(regs, inputs[0], ResourceId::Rx, image, pc, bid.name())?;
            check_live(tracker, ResourceId::Rx, rtok)?;
            let got = if bid == BedrockId::ChanRecv {
                host.chan_recv(rtok)
            } else {
                host.chan_try_recv(rtok)
            };
            let (ok, data, err) = match got {
                Ok(d) => (true, d, 0),
                Err(e) => (false, Vec::new(), e),
            };
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Rx,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(data, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::ExitSet => {
            let tok = read_cap(regs, inputs[0], ResourceId::Exit, image, pc, "ExitSet")?;
            check_live(tracker, ResourceId::Exit, tok)?;
            let code = read_i64(regs, inputs[1], image, pc, "ExitSet code")?;
            let (ok, err) = match host.exit_set(tok, code) {
                Ok(()) => (true, 0),
                Err(e) => (false, e),
            };
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Exit,
                    token_id: tok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(err), image, pc)?;
        }
        BedrockId::ArgsCount => {
            let tok = read_cap(regs, inputs[0], ResourceId::Args, image, pc, "ArgsCount")?;
            check_live(tracker, ResourceId::Args, tok)?;
            let n = host.args_count(tok);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Args,
                    token_id: tok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::I64(n), image, pc)?;
        }
        BedrockId::ArgsGet => {
            let tok = read_cap(regs, inputs[0], ResourceId::Args, image, pc, "ArgsGet")?;
            check_live(tracker, ResourceId::Args, tok)?;
            let idx = read_i64(regs, inputs[1], image, pc, "ArgsGet idx")?;
            let value = host.args_get(tok, idx);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Args,
                    token_id: tok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(value.is_some()), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(value.unwrap_or_default(), image, pc)?),
                image,
                pc,
            )?;
        }
        BedrockId::EnvGet => {
            let etok = read_cap(regs, inputs[0], ResourceId::Env, image, pc, "EnvGet")?;
            check_live(tracker, ResourceId::Env, etok)?;
            let name = read_bytes(regs, inputs[1], image, pc, "EnvGet name")?;
            let value = host.env_get(etok, &name);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Env,
                    token_id: etok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(value.is_some()), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(value.unwrap_or_default(), image, pc)?),
                image,
                pc,
            )?;
        }
        BedrockId::ProcSpawn => {
            let ptok = read_cap(regs, inputs[0], ResourceId::Proc, image, pc, "ProcSpawn")?;
            check_live(tracker, ResourceId::Proc, ptok)?;
            let exe = read_bytes(regs, inputs[1], image, pc, "ProcSpawn exe")?;
            let argv = read_bytes(regs, inputs[2], image, pc, "ProcSpawn argv")?;
            let env = read_bytes(regs, inputs[3], image, pc, "ProcSpawn env")?;
            let variants = get_sum_variants()?;
            let ctok = tracker.alloc_id();
            let (ok, err) = host_unit(host.proc_spawn(ptok, ctok, &exe, &argv, &env));
            if ok {
                tracker.mint_live(ResourceId::Child, ctok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Proc,
                    token_id: ptok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, ResourceId::Child, ok, ctok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::ChildWrite | BedrockId::ChildCloseStdin | BedrockId::ChildKill => {
            let name = bid.name();
            let ctok = read_cap(regs, inputs[0], ResourceId::Child, image, pc, name)?;
            check_live(tracker, ResourceId::Child, ctok)?;
            let r = match bid {
                BedrockId::ChildWrite => {
                    let data = read_bytes(regs, inputs[1], image, pc, "ChildWrite data")?;
                    host.child_write(ctok, &data)
                }
                BedrockId::ChildCloseStdin => host.child_close_stdin(ctok).map(|()| 0),
                _ => host.child_kill(ctok).map(|()| 0),
            };
            let (ok, n_or_err) = match r {
                Ok(n) => (true, n),
                Err(e) => (false, e),
            };
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Child,
                    token_id: ctok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(n_or_err), image, pc)?;
        }
        BedrockId::ChildRead => {
            let ctok = read_cap(regs, inputs[0], ResourceId::Child, image, pc, "ChildRead")?;
            check_live(tracker, ResourceId::Child, ctok)?;
            let max_len = read_i64(regs, inputs[1], image, pc, "ChildRead max_len")?;
            let (ok, data, err) = match host.child_read(ctok, max_len) {
                Ok(d) => (true, d, 0),
                Err(e) => (false, Vec::new(), e),
            };
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Child,
                    token_id: ctok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(data, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::ChildWait => {
            let ctok = read_cap(regs, inputs[0], ResourceId::Child, image, pc, "ChildWait")?;
            check_live(tracker, ResourceId::Child, ctok)?;
            let r = host.child_wait(ctok);
            if r.is_ok() {
                tracker
                    .destroy_live(ResourceId::Child, ctok)
                    .map_err(|e| vm_err_from_interp(image, pc, e))?;
            }
            write_reg(regs, outputs[0], make_child_wait_sum(r, ctok), image, pc)?;
        }
        BedrockId::TlsRead => {
            let ttok = read_cap(regs, inputs[0], ResourceId::Tls, image, pc, "TlsRead")?;
            check_live(tracker, ResourceId::Tls, ttok)?;
            let max_len = read_i64(regs, inputs[1], image, pc, "TlsRead max_len")?;
            let (ok, data, err) = host.tls_read(ttok, max_len);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Tls,
                    token_id: ttok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(data, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::TlsWrite => {
            let ttok = read_cap(regs, inputs[0], ResourceId::Tls, image, pc, "TlsWrite")?;
            check_live(tracker, ResourceId::Tls, ttok)?;
            let data = read_bytes(regs, inputs[1], image, pc, "TlsWrite data")?;
            let (ok, n_or_err) = host.tls_write(ttok, &data);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Tls,
                    token_id: ttok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(n_or_err), image, pc)?;
        }
        BedrockId::UdpSend => {
            let ntok = read_cap(regs, inputs[0], ResourceId::Net, image, pc, "UdpSend")?;
            check_live(tracker, ResourceId::Net, ntok)?;
            let h = read_bytes(regs, inputs[1], image, pc, "UdpSend host")?;
            let p = read_i64(regs, inputs[2], image, pc, "UdpSend port")?;
            let d = read_bytes(regs, inputs[3], image, pc, "UdpSend data")?;
            let (ok, n_or_err) = host.udp_send(ntok, &h, p, &d);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(regs, outputs[2], Value::I64(n_or_err), image, pc)?;
        }
        BedrockId::UdpRecv => {
            let ntok = read_cap(regs, inputs[0], ResourceId::Net, image, pc, "UdpRecv")?;
            check_live(tracker, ResourceId::Net, ntok)?;
            let bh = read_bytes(regs, inputs[1], image, pc, "UdpRecv bind_host")?;
            let bp = read_i64(regs, inputs[2], image, pc, "UdpRecv bind_port")?;
            let ml = read_i64(regs, inputs[3], image, pc, "UdpRecv max_len")?;
            let tmo = read_i64(regs, inputs[4], image, pc, "UdpRecv timeout_ms")?;
            let (ok, data, ph, pp, err) = host.udp_recv(ntok, &bh, bp, ml, tmo);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::Net,
                    token_id: ntok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(data, image, pc)?),
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[3],
                Value::Bytes(vm_charged_bytes(ph, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[4], Value::I64(pp), image, pc)?;
            write_reg(regs, outputs[5], Value::I64(err), image, pc)?;
        }
        BedrockId::RandomBytes => {
            let rtok = read_cap(
                regs,
                inputs[0],
                ResourceId::PublicRng,
                image,
                pc,
                "RandomBytes",
            )?;
            check_live(tracker, ResourceId::PublicRng, rtok)?;
            let len = read_i64(regs, inputs[1], image, pc, "RandomBytes len")?;
            let (ok, data, err) = host.crypto_random_bytes(rtok, len);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::PublicRng,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(data, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::Sha256 => {
            let data = read_bytes(regs, inputs[0], image, pc, "Sha256 data")?;
            let digest = host.crypto_sha256(&data);
            write_reg(
                regs,
                outputs[0],
                Value::Bytes(vm_charged_bytes(digest, image, pc)?),
                image,
                pc,
            )?;
        }
        BedrockId::KeygenMlDsa87 => {
            let rtok = read_cap(
                regs,
                inputs[0],
                ResourceId::KeyRng,
                image,
                pc,
                "KeygenMlDsa87",
            )?;
            check_live(tracker, ResourceId::KeyRng, rtok)?;
            let variants = get_sum_variants()?;
            let ktok = tracker.alloc_id();
            let (ok, pk, err) = host.crypto_keygen_mldsa87(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::MlDsa87);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_pk_sum(variants, child_res, ok, ktok, pk, err),
                image,
                pc,
            )?;
        }
        BedrockId::SignMlDsa87 => {
            let key_res = ResourceId::Key(KeyAlg::MlDsa87);
            let ktok = read_cap(regs, inputs[0], key_res.clone(), image, pc, "SignMlDsa87")?;
            check_live(tracker, key_res.clone(), ktok)?;
            let msg = read_bytes(regs, inputs[1], image, pc, "SignMlDsa87 msg")?;
            let (ok, sig, err) = host.crypto_sign_mldsa87(ktok, &msg);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(sig, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::SignMlDsa87Ctx => {
            let key_res = ResourceId::Key(KeyAlg::MlDsa87);
            let ktok = read_cap(
                regs,
                inputs[0],
                key_res.clone(),
                image,
                pc,
                "SignMlDsa87Ctx",
            )?;
            check_live(tracker, key_res.clone(), ktok)?;
            let msg = read_bytes(regs, inputs[1], image, pc, "SignMlDsa87Ctx msg")?;
            let ctx = read_bytes(regs, inputs[2], image, pc, "SignMlDsa87Ctx ctx")?;
            let (ok, sig, err) = host.crypto_sign_mldsa87_ctx(ktok, &msg, &ctx);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(sig, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::VerifyMlDsa87 => {
            let pk = read_bytes(regs, inputs[0], image, pc, "VerifyMlDsa87 pk")?;
            let msg = read_bytes(regs, inputs[1], image, pc, "VerifyMlDsa87 msg")?;
            let sig = read_bytes(regs, inputs[2], image, pc, "VerifyMlDsa87 sig")?;
            let valid = host.crypto_verify_mldsa87(&pk, &msg, &sig);
            write_reg(regs, outputs[0], Value::Bool(valid), image, pc)?;
        }
        BedrockId::VerifyMlDsa87Ctx => {
            let pk = read_bytes(regs, inputs[0], image, pc, "VerifyMlDsa87Ctx pk")?;
            let msg = read_bytes(regs, inputs[1], image, pc, "VerifyMlDsa87Ctx msg")?;
            let ctx = read_bytes(regs, inputs[2], image, pc, "VerifyMlDsa87Ctx ctx")?;
            let sig = read_bytes(regs, inputs[3], image, pc, "VerifyMlDsa87Ctx sig")?;
            let valid = host.crypto_verify_mldsa87_ctx(&pk, &msg, &ctx, &sig);
            write_reg(regs, outputs[0], Value::Bool(valid), image, pc)?;
        }
        BedrockId::KeygenEd25519 => {
            let rtok = read_cap(
                regs,
                inputs[0],
                ResourceId::KeyRng,
                image,
                pc,
                "KeygenEd25519",
            )?;
            check_live(tracker, ResourceId::KeyRng, rtok)?;
            let variants = get_sum_variants()?;
            let ktok = tracker.alloc_id();
            let (ok, pk, err) = host.crypto_keygen_ed25519(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::Ed25519);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_pk_sum(variants, child_res, ok, ktok, pk, err),
                image,
                pc,
            )?;
        }
        BedrockId::SignEd25519 => {
            let key_res = ResourceId::Key(KeyAlg::Ed25519);
            let ktok = read_cap(regs, inputs[0], key_res.clone(), image, pc, "SignEd25519")?;
            check_live(tracker, key_res.clone(), ktok)?;
            let msg = read_bytes(regs, inputs[1], image, pc, "SignEd25519 msg")?;
            let (ok, sig, err) = host.crypto_sign_ed25519(ktok, &msg);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(sig, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::VerifyEd25519 => {
            let pk = read_bytes(regs, inputs[0], image, pc, "VerifyEd25519 pk")?;
            let msg = read_bytes(regs, inputs[1], image, pc, "VerifyEd25519 msg")?;
            let sig = read_bytes(regs, inputs[2], image, pc, "VerifyEd25519 sig")?;
            let valid = host.crypto_verify_ed25519(&pk, &msg, &sig);
            write_reg(regs, outputs[0], Value::Bool(valid), image, pc)?;
        }
        BedrockId::KeygenAes256Gcm => {
            let rtok = read_cap(
                regs,
                inputs[0],
                ResourceId::KeyRng,
                image,
                pc,
                "KeygenAes256Gcm",
            )?;
            check_live(tracker, ResourceId::KeyRng, rtok)?;
            let variants = get_sum_variants()?;
            let ktok = tracker.alloc_id();
            let (ok, err) = host.crypto_keygen_aes256gcm(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::Aes256Gcm);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, child_res, ok, ktok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::AeadSealAes256Gcm => {
            let key_res = ResourceId::Key(KeyAlg::Aes256Gcm);
            let ktok = read_cap(
                regs,
                inputs[0],
                key_res.clone(),
                image,
                pc,
                "AeadSealAes256Gcm key",
            )?;
            check_live(tracker, key_res.clone(), ktok)?;
            let ntok = read_cap(
                regs,
                inputs[1],
                ResourceId::NonceCounter,
                image,
                pc,
                "AeadSealAes256Gcm nonce",
            )?;
            check_live(tracker, ResourceId::NonceCounter, ntok)?;
            let aad = read_bytes(regs, inputs[2], image, pc, "AeadSealAes256Gcm aad")?;
            let pt = read_bytes(regs, inputs[3], image, pc, "AeadSealAes256Gcm pt")?;
            let (ok, sealed, err) = host.crypto_aead_seal(ktok, ntok, &aad, &pt);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                Value::Cap {
                    resource: ResourceId::NonceCounter,
                    token_id: ntok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[2], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[3],
                Value::Bytes(vm_charged_bytes(sealed, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[4], Value::I64(err), image, pc)?;
        }
        BedrockId::AeadOpenAes256Gcm => {
            let key_res = ResourceId::Key(KeyAlg::Aes256Gcm);
            let ktok = read_cap(
                regs,
                inputs[0],
                key_res.clone(),
                image,
                pc,
                "AeadOpenAes256Gcm key",
            )?;
            check_live(tracker, key_res.clone(), ktok)?;
            let aad = read_bytes(regs, inputs[1], image, pc, "AeadOpenAes256Gcm aad")?;
            let sealed = read_bytes(regs, inputs[2], image, pc, "AeadOpenAes256Gcm sealed")?;
            let (ok, pt, err) = host.crypto_aead_open(ktok, &aad, &sealed);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(pt, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::KeygenHmacSha256 => {
            let rtok = read_cap(
                regs,
                inputs[0],
                ResourceId::KeyRng,
                image,
                pc,
                "KeygenHmacSha256",
            )?;
            check_live(tracker, ResourceId::KeyRng, rtok)?;
            let variants = get_sum_variants()?;
            let ktok = tracker.alloc_id();
            let (ok, err) = host.crypto_keygen_hmac_sha256(rtok, ktok);
            let child_res = ResourceId::Key(KeyAlg::HmacSha256);
            if ok {
                tracker.mint_live(child_res.clone(), ktok);
            }
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: ResourceId::KeyRng,
                    token_id: rtok,
                },
                image,
                pc,
            )?;
            write_reg(
                regs,
                outputs[1],
                vm_make_mint_sum(variants, child_res, ok, ktok, None, err),
                image,
                pc,
            )?;
        }
        BedrockId::HmacSha256Sign => {
            let key_res = ResourceId::Key(KeyAlg::HmacSha256);
            let ktok = read_cap(
                regs,
                inputs[0],
                key_res.clone(),
                image,
                pc,
                "HmacSha256Sign",
            )?;
            check_live(tracker, key_res.clone(), ktok)?;
            let msg = read_bytes(regs, inputs[1], image, pc, "HmacSha256Sign msg")?;
            let (ok, tag, err) = host.crypto_hmac_sha256_sign(ktok, &msg);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(ok), image, pc)?;
            write_reg(
                regs,
                outputs[2],
                Value::Bytes(vm_charged_bytes(tag, image, pc)?),
                image,
                pc,
            )?;
            write_reg(regs, outputs[3], Value::I64(err), image, pc)?;
        }
        BedrockId::HmacSha256Verify => {
            let key_res = ResourceId::Key(KeyAlg::HmacSha256);
            let ktok = read_cap(
                regs,
                inputs[0],
                key_res.clone(),
                image,
                pc,
                "HmacSha256Verify",
            )?;
            check_live(tracker, key_res.clone(), ktok)?;
            let msg = read_bytes(regs, inputs[1], image, pc, "HmacSha256Verify msg")?;
            let tag = read_bytes(regs, inputs[2], image, pc, "HmacSha256Verify tag")?;
            let valid = host.crypto_hmac_sha256_verify(ktok, &msg, &tag);
            write_reg(
                regs,
                outputs[0],
                Value::Cap {
                    resource: key_res,
                    token_id: ktok,
                },
                image,
                pc,
            )?;
            write_reg(regs, outputs[1], Value::Bool(valid), image, pc)?;
        }
        _ => unreachable!("non-ext BedrockId"),
    }
    Ok(())
}

fn try_eval_fastpath(
    hash: SubgraphHash,
    effects: EffectMask,
    arg_types: &[Type],
    result_types: &[Type],
    args: &[Value],
) -> Option<Vec<Value>> {
    let entry = lookup_fastpath(hash)?;
    if !matches_fastpath_sig(entry, effects, arg_types, result_types) {
        return None;
    }
    match entry.kind {
        FastPathKind::Blake3Hash => {
            if let [Value::Bytes(bytes)] = args {
                Some(vec![Value::Bytes(
                    eval_fastpath_bytes(entry.kind, bytes).into(),
                )])
            } else {
                None
            }
        }
    }
}

fn vm_run_frame<'s, 'e>(
    image: &BytecodeImage,
    args: Vec<Value>,
    host: &mut dyn HostEnv,
    cx: RunCx<'s, 'e>,
    tracker: &mut TokenTracker,
    fuel: &mut u64,
    enable_fastpath: bool,
) -> Result<Vec<Value>, VmError> {
    if enable_fastpath {
        if let Some(out) = try_eval_fastpath(
            image.core_hash,
            image.declared_effects,
            &image.arg_types,
            &image.result_types,
            &args,
        ) {
            return Ok(out);
        }
    }
    vm_run_code(
        image,
        0,
        image.num_regs,
        args,
        host,
        cx,
        tracker,
        fuel,
        enable_fastpath,
    )
}

/// One fuel for a branch to `target_pc` at or before the branching instruction `pc`. Every
/// branch opcode goes through here, so no loop is free. The embed VM charges the same way.
fn charge_backward_branch(
    fuel: &mut u64,
    target_pc: usize,
    image: &BytecodeImage,
    pc: usize,
) -> Result<(), VmError> {
    if target_pc <= pc {
        if *fuel == 0 {
            return Err(VmError::OutOfFuel(prov_at(image, pc)));
        }
        *fuel -= 1;
    }
    Ok(())
}

/// Runs one frame of `image` from `entry_pc` with a fresh `nregs`-register file, arguments in
/// registers `0..args.len()`, until its `Return`. The root frame starts at pc 0; a `par`
/// branch frame starts at its `ParBranch::entry_pc`.
#[allow(clippy::too_many_arguments)]
fn vm_run_code<'s, 'e>(
    image: &BytecodeImage,
    entry_pc: usize,
    nregs: u16,
    args: Vec<Value>,
    host: &mut dyn HostEnv,
    cx: RunCx<'s, 'e>,
    tracker: &mut TokenTracker,
    fuel: &mut u64,
    enable_fastpath: bool,
) -> Result<Vec<Value>, VmError> {
    let _budget_guard = BudgetGuard::enter(cx.budget_arc());
    let resolver = cx.resolver;
    let mut regs: Vec<Option<Value>> = vec![None; nregs as usize];
    if args.len() > regs.len() {
        return Err(vm_err(
            image,
            0,
            format!(
                "frame received {} arg(s) but num_regs={}",
                args.len(),
                regs.len()
            ),
        ));
    }
    for (i, val) in args.into_iter().enumerate() {
        regs[i] = Some(val);
    }

    let mut pc: usize = entry_pc;
    loop {
        let Some(instr) = image.code.get(pc) else {
            return Err(vm_err(
                image,
                pc,
                format!("pc {pc} fell off end of bytecode"),
            ));
        };

        match instr {
            Instr::ConstI64 { dst, val } => {
                write_reg(&mut regs, *dst, Value::I64(*val), image, pc)?;
                pc += 1;
            }
            Instr::ConstBool { dst, val } => {
                write_reg(&mut regs, *dst, Value::Bool(*val), image, pc)?;
                pc += 1;
            }
            Instr::ConstStr { dst, str_idx } => {
                let s = image.const_strs.get(*str_idx as usize).ok_or_else(|| {
                    vm_err(image, pc, format!("const_strs[{str_idx}] out of bounds"))
                })?;
                write_reg(&mut regs, *dst, Value::Str(s.as_str().into()), image, pc)?;
                pc += 1;
            }
            Instr::ConstBytes { dst, bytes_idx } => {
                let b = image.const_bytes.get(*bytes_idx as usize).ok_or_else(|| {
                    vm_err(image, pc, format!("const_bytes[{bytes_idx}] out of bounds"))
                })?;
                write_reg(
                    &mut regs,
                    *dst,
                    Value::Bytes(b.as_slice().into()),
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::Move { dst, src } => {
                let val = take_or_clone_reg(&mut regs, *src, image, pc)?;
                write_reg(&mut regs, *dst, val, image, pc)?;
                pc += 1;
            }
            Instr::PrimOp { op, dst, lhs, rhs } => {
                let mut outs = eval_bytecode_prim(*op, &[*lhs, *rhs], &mut regs, image, pc, fuel)?;
                let out = outs
                    .pop()
                    .ok_or_else(|| vm_err(image, pc, "missing prim output"))?;
                write_reg(&mut regs, *dst, out, image, pc)?;
                pc += 1;
            }
            Instr::PrimUnary { op, dst, src } => {
                let mut outs = eval_bytecode_prim(*op, &[*src], &mut regs, image, pc, fuel)?;
                let out = outs
                    .pop()
                    .ok_or_else(|| vm_err(image, pc, "missing prim output"))?;
                write_reg(&mut regs, *dst, out, image, pc)?;
                pc += 1;
            }
            Instr::PrimMulti { op, args, dsts } => {
                let outs = eval_bytecode_prim(*op, args, &mut regs, image, pc, fuel)?;
                if outs.len() != dsts.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "PrimMulti {op:?} returned {} outputs, expected {}",
                            outs.len(),
                            dsts.len()
                        ),
                    ));
                }
                for (&dst, val) in dsts.iter().zip(outs) {
                    write_reg(&mut regs, dst, val, image, pc)?;
                }
                pc += 1;
            }
            Instr::Not { dst, src } => {
                let a = read_bool(&regs, *src, image, pc, "Not src")?;
                write_reg(&mut regs, *dst, Value::Bool(!a), image, pc)?;
                pc += 1;
            }
            Instr::I64ToStr { dst, src } => {
                let a = read_i64(&regs, *src, image, pc, "I64ToStr src")?;
                let text = a.to_string();
                vm_charge(text.len() as u64, image, pc)?;
                write_reg(&mut regs, *dst, Value::Str(text.into()), image, pc)?;
                pc += 1;
            }
            Instr::KvLookup {
                cap_dst,
                hit_dst,
                val_dst,
                cap_src,
                key,
            } => {
                let token_id = read_cap(&regs, *cap_src, ResourceId::Kv, image, pc, "KvLookup")?;
                let k = read_str(&regs, *key, image, pc, "KvLookup key")?;
                let (hit, v) = host.kv_lookup(&k);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Kv,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *hit_dst, Value::Bool(hit), image, pc)?;
                write_reg(&mut regs, *val_dst, Value::I64(v), image, pc)?;
                pc += 1;
            }
            Instr::SecretEq {
                cap_dst,
                eq_dst,
                cap_src,
                name,
                provided,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Secret, image, pc, "SecretEq")?;
                let nm = read_bytes(&regs, *name, image, pc, "SecretEq name")?;
                let prov = read_bytes(&regs, *provided, image, pc, "SecretEq provided")?;
                let eq = host.secret_eq(&nm, &prov);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Secret,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *eq_dst, Value::Bool(eq), image, pc)?;
                pc += 1;
            }
            Instr::MonoNowNs {
                cap_dst,
                ns_dst,
                cap_src,
            } => {
                let token_id = read_cap(&regs, *cap_src, ResourceId::Mono, image, pc, "MonoNowNs")?;
                let ns = host.mono_now_ns();
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Mono,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *ns_dst, Value::I64(ns), image, pc)?;
                pc += 1;
            }
            Instr::SleepMs {
                cap_dst,
                cap_src,
                ms,
            } => {
                let token_id = read_cap(&regs, *cap_src, ResourceId::Mono, image, pc, "SleepMs")?;
                let ms_v = read_i64(&regs, *ms, image, pc, "SleepMs ms")?;
                host.sleep_ms(ms_v);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Mono,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::StreamWrite {
                cap_dst,
                ok_dst,
                n_dst,
                cap_src,
                data,
            } => {
                let token_id = read_cap(
                    &regs,
                    *cap_src,
                    ResourceId::Stdout,
                    image,
                    pc,
                    "StreamWrite",
                )?;
                let d = read_bytes(&regs, *data, image, pc, "StreamWrite data")?;
                let (ok, n) = host.stream_write(&d);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Stdout,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *ok_dst, Value::Bool(ok), image, pc)?;
                write_reg(&mut regs, *n_dst, Value::I64(n), image, pc)?;
                pc += 1;
            }
            Instr::StderrWrite {
                cap_dst,
                ok_dst,
                n_dst,
                cap_src,
                data,
            } => {
                let token_id = read_cap(
                    &regs,
                    *cap_src,
                    ResourceId::Stderr,
                    image,
                    pc,
                    "StderrWrite",
                )?;
                let d = read_bytes(&regs, *data, image, pc, "StderrWrite data")?;
                let (ok, n) = host.stderr_write(&d);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Stderr,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *ok_dst, Value::Bool(ok), image, pc)?;
                write_reg(&mut regs, *n_dst, Value::I64(n), image, pc)?;
                pc += 1;
            }
            Instr::StreamRead {
                cap_dst,
                ok_dst,
                data_dst,
                err_dst,
                cap_src,
                max_len,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Stdin, image, pc, "StreamRead")?;
                let max_l = read_i64(&regs, *max_len, image, pc, "StreamRead max_len")?;
                let (ok, data, err) = host.stream_read(max_l);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Stdin,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *ok_dst, Value::Bool(ok), image, pc)?;
                write_reg(
                    &mut regs,
                    *data_dst,
                    Value::Bytes(vm_charged_bytes(data, image, pc)?),
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *err_dst, Value::I64(err), image, pc)?;
                pc += 1;
            }
            Instr::SecretGet {
                cap_dst,
                val_dst,
                cap_src,
                key,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Secret, image, pc, "SecretGet")?;
                let k = read_str(&regs, *key, image, pc, "SecretGet key")?;
                let v = host.secret_get(&k);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Secret,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(
                    &mut regs,
                    *val_dst,
                    Value::Str(vm_charged_str(v, image, pc)?),
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::ClockNowMs {
                cap_dst,
                ts_dst,
                cap_src,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Clock, image, pc, "ClockNowMs")?;
                let ms = host.clock_now_ms();
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Clock,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *ts_dst, Value::I64(ms), image, pc)?;
                pc += 1;
            }
            Instr::HttpRespond {
                cap_dst,
                cap_src,
                status,
                body,
            } => {
                let token_id =
                    read_cap(&regs, *cap_src, ResourceId::Http, image, pc, "HttpRespond")?;
                let st = read_i64(&regs, *status, image, pc, "HttpRespond status")?;
                let b = read_str(&regs, *body, image, pc, "HttpRespond body")?;
                host.http_respond(st, &b);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Http,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::StdoutWrite {
                cap_dst,
                cap_src,
                msg,
            } => {
                let token_id = read_cap(
                    &regs,
                    *cap_src,
                    ResourceId::Stdout,
                    image,
                    pc,
                    "StdoutWrite",
                )?;
                let s = read_str(&regs, *msg, image, pc, "StdoutWrite msg")?;
                host.stdout_write(&s);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Stdout,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::KvGet {
                cap_dst,
                val_dst,
                cap_src,
                key,
            } => {
                let token_id = read_cap(&regs, *cap_src, ResourceId::Kv, image, pc, "KvGet")?;
                let k = read_str(&regs, *key, image, pc, "KvGet key")?;
                let v = host.kv_get(&k);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Kv,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                write_reg(&mut regs, *val_dst, Value::I64(v), image, pc)?;
                pc += 1;
            }
            Instr::KvPut {
                cap_dst,
                cap_src,
                key,
                val,
            } => {
                let token_id = read_cap(&regs, *cap_src, ResourceId::Kv, image, pc, "KvPut")?;
                let k = read_str(&regs, *key, image, pc, "KvPut key")?;
                let v = read_i64(&regs, *val, image, pc, "KvPut val")?;
                host.kv_put(&k, v);
                write_reg(
                    &mut regs,
                    *cap_dst,
                    Value::Cap {
                        resource: ResourceId::Kv,
                        token_id,
                    },
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::Call {
                target_idx,
                args: arg_regs,
                dsts,
            } => {
                if *fuel == 0 {
                    return Err(VmError::OutOfFuel(prov_at(image, pc)));
                }
                *fuel -= 1;

                let meta = image
                    .call_targets
                    .get(*target_idx as usize)
                    .ok_or_else(|| {
                        vm_err(
                            image,
                            pc,
                            format!("call_targets[{target_idx}] out of bounds"),
                        )
                    })?;

                if arg_regs.len() != meta.arg_types.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call arg count mismatch: expected {}, got {}",
                            meta.arg_types.len(),
                            arg_regs.len()
                        ),
                    ));
                }
                if dsts.len() != meta.result_types.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call result count mismatch: expected {}, got {}",
                            meta.result_types.len(),
                            dsts.len()
                        ),
                    ));
                }

                let mut call_args = Vec::with_capacity(arg_regs.len());
                for (i, (&r, expected_ty)) in arg_regs.iter().zip(meta.arg_types.iter()).enumerate()
                {
                    let val = take_or_clone_reg(&mut regs, r, image, pc)?;
                    if value_ty(&val) != *expected_ty {
                        return Err(vm_err(
                            image,
                            pc,
                            format!(
                                "Call arg {i}: expected {expected_ty:?}, got {:?}",
                                value_ty(&val)
                            ),
                        ));
                    }
                    call_args.push(val);
                }

                if enable_fastpath {
                    if let Some(fast_outs) = try_eval_fastpath(
                        meta.target,
                        meta.effects,
                        &meta.arg_types,
                        &meta.result_types,
                        &call_args,
                    ) {
                        for (&dst, val) in dsts.iter().zip(fast_outs) {
                            write_reg(&mut regs, dst, val, image, pc)?;
                        }
                        pc += 1;
                        continue;
                    }
                }

                let callee_image = match cx.images.get(meta.target) {
                    Some(img) => img,
                    None => {
                        let callee = resolver.resolve(meta.target).map_err(|e| match e {
                            InterpError::OutOfFuel => VmError::OutOfFuel(prov_at(image, pc)),
                            InterpError::MemoryLimitExceeded { limit } => {
                                VmError::MemoryLimitExceeded {
                                    limit,
                                    provenance: prov_at(image, pc),
                                }
                            }
                            other => vm_err(image, pc, other.to_string()),
                        })?;

                        if callee.hash != meta.target.0 {
                            return Err(vm_err(
                                image,
                                pc,
                                format!(
                                    "Call hash mismatch: expected #{}, got #{}",
                                    meta.target.to_hex(),
                                    callee.hash_hex()
                                ),
                            ));
                        }
                        if !callee.program.regions.contains_key(&callee.program.body) {
                            return Err(vm_err(
                                image,
                                pc,
                                format!("callee missing root region {:?}", callee.program.body),
                            ));
                        }
                        cx.images.insert(meta.target, compile_to_bytecode(&callee))
                    }
                };

                // Per call site, so this runs on a cache hit too.
                if callee_image.declared_effects != meta.effects {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call effects mismatch: expected {:?}, got {:?}",
                            meta.effects, callee_image.declared_effects
                        ),
                    ));
                }
                if callee_image.arg_types != meta.arg_types {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call arg types mismatch: expected {:?}, got {:?}",
                            meta.arg_types, callee_image.arg_types
                        ),
                    ));
                }
                if callee_image.result_types != meta.result_types {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call result types mismatch: expected {:?}, got {:?}",
                            meta.result_types, callee_image.result_types
                        ),
                    ));
                }

                let call_outs = vm_run_frame(
                    &callee_image,
                    call_args,
                    host,
                    cx,
                    tracker,
                    fuel,
                    enable_fastpath,
                )
                .map_err(|err| match err {
                    VmError::OutOfFuel(None) => VmError::OutOfFuel(prov_at(image, pc)),
                    VmError::MemoryLimitExceeded {
                        limit,
                        provenance: None,
                    } => VmError::MemoryLimitExceeded {
                        limit,
                        provenance: prov_at(image, pc),
                    },
                    VmError::RuntimeError {
                        message,
                        provenance: None,
                    } => VmError::RuntimeError {
                        message,
                        provenance: prov_at(image, pc),
                    },
                    other => other,
                })?;

                if call_outs.len() != dsts.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Call returned {} output(s), expected {}",
                            call_outs.len(),
                            dsts.len()
                        ),
                    ));
                }
                for (&dst, val) in dsts.iter().zip(call_outs) {
                    write_reg(&mut regs, dst, val, image, pc)?;
                }
                pc += 1;
            }
            Instr::JumpIfFalse { cond, target_pc } => {
                let b = read_bool(&regs, *cond, image, pc, "JumpIfFalse cond")?;
                if !b {
                    charge_backward_branch(fuel, *target_pc as usize, image, pc)?;
                    pc = *target_pc as usize;
                } else {
                    pc += 1;
                }
            }
            Instr::JumpIfTrue { cond, target_pc } => {
                // Charged whether or not the branch is taken.
                charge_backward_branch(fuel, *target_pc as usize, image, pc)?;
                let b = read_bool(&regs, *cond, image, pc, "JumpIfTrue cond")?;
                if b {
                    pc = *target_pc as usize;
                } else {
                    pc += 1;
                }
            }
            Instr::Jump { target_pc } => {
                charge_backward_branch(fuel, *target_pc as usize, image, pc)?;
                pc = *target_pc as usize;
            }
            Instr::Return { srcs } => {
                let mut results = Vec::with_capacity(srcs.len());
                for &src in srcs {
                    results.push(take_or_clone_reg(&mut regs, src, image, pc)?);
                }
                return Ok(results);
            }
            Instr::Inject {
                dst,
                sum_idx,
                tag,
                args,
            } => {
                let variants = image.sum_defs.get(*sum_idx as usize).ok_or_else(|| {
                    vm_err(image, pc, format!("Inject sum_idx {sum_idx} out of bounds"))
                })?;
                let expected_fields = variants.get(*tag as usize).ok_or_else(|| {
                    vm_err(
                        image,
                        pc,
                        format!("Inject tag {tag} out of bounds for sum_idx {sum_idx}"),
                    )
                })?;
                if args.len() != expected_fields.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "Inject args len ({}) != expected ({})",
                            args.len(),
                            expected_fields.len()
                        ),
                    ));
                }
                let mut fields = Vec::with_capacity(args.len());
                for (i, (&src, exp_ty)) in args.iter().zip(expected_fields.iter()).enumerate() {
                    let v = read_reg(&regs, src, image, pc)?;
                    let actual_ty = value_ty(&v);
                    if actual_ty != *exp_ty {
                        return Err(vm_err(
                            image,
                            pc,
                            format!("Inject field {i}: expected {exp_ty:?}, got {actual_ty:?}"),
                        ));
                    }
                    fields.push(v);
                }
                write_reg(
                    &mut regs,
                    *dst,
                    Value::Sum {
                        variants: variants.clone(),
                        tag: *tag,
                        fields,
                    },
                    image,
                    pc,
                )?;
                pc += 1;
            }
            Instr::SwitchTag { scrutinee, targets } => {
                let tag = match read_reg_ref(&regs, *scrutinee, image, pc)? {
                    Value::Sum { tag, .. } => *tag as usize,
                    other => {
                        return Err(vm_err(
                            image,
                            pc,
                            format!("SwitchTag expected Sum, got {other:?}"),
                        ));
                    }
                };
                let target_pc = *targets.get(tag).ok_or_else(|| {
                    vm_err(
                        image,
                        pc,
                        format!("SwitchTag tag {tag} out of bounds (len={})", targets.len()),
                    )
                })?;
                charge_backward_branch(fuel, target_pc as usize, image, pc)?;
                pc = target_pc as usize;
            }
            Instr::UnpackSum {
                scrutinee,
                expected_tag,
                dsts,
            } => {
                let (tag, fields) = match read_reg(&regs, *scrutinee, image, pc)? {
                    Value::Sum { tag, fields, .. } => (tag, fields),
                    other => {
                        return Err(vm_err(
                            image,
                            pc,
                            format!("UnpackSum expected Sum, got {other:?}"),
                        ));
                    }
                };
                if tag != *expected_tag {
                    return Err(vm_err(
                        image,
                        pc,
                        format!("UnpackSum tag mismatch: expected {expected_tag}, got {tag}"),
                    ));
                }
                if fields.len() != dsts.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "UnpackSum dst len ({}) != payload len ({})",
                            dsts.len(),
                            fields.len()
                        ),
                    ));
                }
                for (&dst, val) in dsts.iter().zip(fields) {
                    write_reg(&mut regs, dst, val, image, pc)?;
                }
                pc += 1;
            }
            Instr::Spawn {
                target_idx,
                sum_idx: _,
                args,
                sched_dst,
                sum_dst,
            } => {
                let meta = image
                    .call_targets
                    .get(*target_idx as usize)
                    .ok_or_else(|| {
                        vm_err(
                            image,
                            pc,
                            format!("call_targets[{target_idx}] out of bounds"),
                        )
                    })?;
                let mut inputs = Vec::with_capacity(args.len());
                for &r in args {
                    inputs.push(read_reg(&regs, r, image, pc)?);
                }
                let (target, task_arg_types, effects) =
                    (meta.target, meta.arg_types.clone(), meta.effects);
                // The task runs a fresh image of the resolved target (as `Call` compiles its
                // callee), owned by the task so it can move to the task's thread.
                let outs = run_spawn(
                    cx,
                    host,
                    tracker,
                    fuel,
                    inputs,
                    &meta.arg_types,
                    move |cx, host, tracker, fuel, args| {
                        let task_image = match cx.images.get(target) {
                            Some(img) => {
                                check_spawn_sig(&img, &task_arg_types, effects)?;
                                img
                            }
                            None => {
                                let callee = resolve_task_target(
                                    cx.resolver,
                                    target,
                                    &task_arg_types,
                                    effects,
                                )?;
                                cx.images.insert(target, compile_to_bytecode(&callee))
                            }
                        };
                        vm_run_frame(&task_image, args, host, cx, tracker, fuel, enable_fastpath)
                            .map_err(|e| e.to_string())
                    },
                )
                .map_err(|e| match e {
                    InterpError::OutOfFuel => VmError::OutOfFuel(prov_at(image, pc)),
                    InterpError::MemoryLimitExceeded { limit } => VmError::MemoryLimitExceeded {
                        limit,
                        provenance: prov_at(image, pc),
                    },
                    other => vm_err_from_interp(image, pc, other),
                })?;
                let mut outs = outs.into_iter();
                let (Some(sched), Some(sum)) = (outs.next(), outs.next()) else {
                    unreachable!("run_spawn returns the sched cap and the sum")
                };
                write_reg(&mut regs, *sched_dst, sched, image, pc)?;
                write_reg(&mut regs, *sum_dst, sum, image, pc)?;
                pc += 1;
            }
            Instr::Par { branches } => {
                let mut branch_args = Vec::with_capacity(branches.len());
                for b in branches {
                    let mut args = Vec::with_capacity(b.args.len());
                    for &r in &b.args {
                        args.push(take_or_clone_reg(&mut regs, r, image, pc)?);
                    }
                    branch_args.push(args);
                }
                let outs = run_par(
                    host,
                    tracker,
                    fuel,
                    branch_args,
                    || VmError::OutOfFuel(prov_at(image, pc)),
                    |i, args, host, tracker, fuel| {
                        let b = &branches[i];
                        let outs = vm_run_code(
                            image,
                            b.entry_pc as usize,
                            b.nregs,
                            args,
                            host,
                            cx,
                            tracker,
                            fuel,
                            enable_fastpath,
                        )?;
                        if outs.len() != b.dsts.len() {
                            return Err(vm_err(
                                image,
                                pc,
                                format!(
                                    "Par branch {i} returned {} value(s), expected {}",
                                    outs.len(),
                                    b.dsts.len()
                                ),
                            ));
                        }
                        Ok(outs)
                    },
                )?;
                let dsts = branches.iter().flat_map(|b| b.dsts.iter().copied());
                for (dst, val) in dsts.zip(outs) {
                    write_reg(&mut regs, dst, val, image, pc)?;
                }
                pc += 1;
            }
            Instr::BedrockExt {
                op,
                inputs,
                outputs,
                meta_a,
                meta_b,
            } => {
                exec_vm_bedrock_ext(
                    *op, inputs, outputs, *meta_a, *meta_b, &mut regs, image, pc, host, tracker,
                    fuel,
                )?;
                pc += 1;
            }
            Instr::ChanTyped {
                op,
                ty,
                inputs,
                outputs,
            } => {
                let args = inputs
                    .iter()
                    .map(|&r| read_reg(&regs, r, image, pc))
                    .collect::<Result<Vec<_>, _>>()?;
                let outs = eval_chan_typed(*op, ty, &args, host, tracker)
                    .map_err(|e| vm_err_from_interp(image, pc, e))?;
                if outs.len() != outputs.len() {
                    return Err(vm_err(
                        image,
                        pc,
                        format!(
                            "ChanTyped {:?} returned {} value(s), expected {}",
                            op,
                            outs.len(),
                            outputs.len()
                        ),
                    ));
                }
                for (&dst, val) in outputs.iter().zip(outs) {
                    write_reg(&mut regs, dst, val, image, pc)?;
                }
                pc += 1;
            }
            Instr::Periph {
                op,
                param,
                inputs,
                outputs,
            } => {
                let res = op.cap(*param);
                let tok = read_cap(&regs, inputs[0], res.clone(), image, pc, op.name())?;
                tracker
                    .require_live(res.clone(), tok)
                    .map_err(|e| vm_err_from_interp(image, pc, e))?;
                let cap = Value::Cap {
                    resource: res,
                    token_id: tok,
                };
                match op {
                    PeriphOp::GpioSet => {
                        let level = read_bool(&regs, inputs[1], image, pc, "gpio_set level")?;
                        host.gpio_set(*param, level);
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                    }
                    PeriphOp::GpioGet => {
                        let level = host.gpio_get(*param);
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(level), image, pc)?;
                    }
                    PeriphOp::PwmSet => {
                        let freq = read_i64(&regs, inputs[1], image, pc, "pwm_set freq_hz")?;
                        let duty = read_i64(&regs, inputs[2], image, pc, "pwm_set duty_bp")?;
                        let (ok, err) = host.pwm_set(*param, freq, duty);
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(&mut regs, outputs[2], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::TonePlay => {
                        let freq = read_i64(&regs, inputs[1], image, pc, "tone_play freq_hz")?;
                        let dur = read_i64(&regs, inputs[2], image, pc, "tone_play duration_ms")?;
                        let vol = read_i64(&regs, inputs[3], image, pc, "tone_play volume_bp")?;
                        let (ok, err) = host.tone_play(*param, freq, dur, vol);
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(&mut regs, outputs[2], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::DrawText => {
                        let x = read_i64(&regs, inputs[1], image, pc, "draw_text x")?;
                        let y = read_i64(&regs, inputs[2], image, pc, "draw_text y")?;
                        let text = read_str(&regs, inputs[3], image, pc, "draw_text text")?;
                        let style = binaric_embed::TextStyle {
                            scale: read_i64(&regs, inputs[4], image, pc, "draw_text scale")?,
                            fg: read_i64(&regs, inputs[5], image, pc, "draw_text fg")?,
                            bg: read_i64(&regs, inputs[6], image, pc, "draw_text bg")?,
                        };
                        let (ok, err) =
                            if style.is_valid() && text.len() <= binaric_embed::TEXT_MAX_BYTES {
                                host.draw_text(*param, x, y, &text, style)
                            } else {
                                (false, crate::interp::ERRNO_EINVAL)
                            };
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(&mut regs, outputs[2], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::DrawText2 => {
                        let x = read_i64(&regs, inputs[1], image, pc, "draw_text/2 x")?;
                        let y = read_i64(&regs, inputs[2], image, pc, "draw_text/2 y")?;
                        let text = read_str(&regs, inputs[3], image, pc, "draw_text/2 text")?;
                        let style = binaric_embed::FontStyle {
                            font: read_i64(&regs, inputs[4], image, pc, "draw_text/2 font")?,
                            size_px: read_i64(&regs, inputs[5], image, pc, "draw_text/2 size_px")?,
                            fg: read_i64(&regs, inputs[6], image, pc, "draw_text/2 fg")?,
                            bg: read_i64(&regs, inputs[7], image, pc, "draw_text/2 bg")?,
                        };
                        let (ok, err) =
                            if style.is_valid() && text.len() <= binaric_embed::TEXT_MAX_BYTES {
                                host.draw_text_px(*param, x, y, &text, style)
                            } else {
                                (false, crate::interp::ERRNO_EINVAL)
                            };
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(&mut regs, outputs[2], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::FileRead => {
                        let name = read_str(&regs, inputs[1], image, pc, "file_read name")?;
                        let offset = read_i64(&regs, inputs[2], image, pc, "file_read offset")?;
                        let len = read_i64(&regs, inputs[3], image, pc, "file_read len")?;
                        let (ok, data, err) =
                            if !binaric_embed::is_short_name(&name) || offset < 0 || len < 0 {
                                (false, Vec::new(), crate::interp::ERRNO_EINVAL)
                            } else {
                                host.file_read(*param, &name, offset, len)
                            };
                        let data = if ok { data } else { Vec::new() };
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(
                            &mut regs,
                            outputs[2],
                            Value::Bytes(vm_charged_bytes(data, image, pc)?),
                            image,
                            pc,
                        )?;
                        write_reg(&mut regs, outputs[3], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::FileWrite => {
                        let name = read_str(&regs, inputs[1], image, pc, "file_write name")?;
                        let data = read_bytes(&regs, inputs[2], image, pc, "file_write data")?;
                        let (ok, err) = if binaric_embed::is_short_name(&name) {
                            host.file_write(*param, &name, &data)
                        } else {
                            (false, crate::interp::ERRNO_EINVAL)
                        };
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(&mut regs, outputs[2], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::FillRect => {
                        let x = read_i64(&regs, inputs[1], image, pc, "fill_rect x")?;
                        let y = read_i64(&regs, inputs[2], image, pc, "fill_rect y")?;
                        let w = read_i64(&regs, inputs[3], image, pc, "fill_rect w")?;
                        let h = read_i64(&regs, inputs[4], image, pc, "fill_rect h")?;
                        let c = read_i64(&regs, inputs[5], image, pc, "fill_rect rgb565")?;
                        let (ok, err) = host.fill_rect(*param, x, y, w, h, c);
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(&mut regs, outputs[2], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::TouchRead => {
                        let (ok, count, x, y, err) = host.touch_read(*param);
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(&mut regs, outputs[2], Value::I64(count), image, pc)?;
                        write_reg(&mut regs, outputs[3], Value::I64(x), image, pc)?;
                        write_reg(&mut regs, outputs[4], Value::I64(y), image, pc)?;
                        write_reg(&mut regs, outputs[5], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::LedWrite => {
                        let rgb = read_bytes(&regs, inputs[1], image, pc, "led_write rgb")?;
                        let (ok, err) = host.led_write(*param, &rgb);
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(&mut regs, outputs[2], Value::I64(err), image, pc)?;
                    }
                    PeriphOp::I2cXfer | PeriphOp::SpiXfer => {
                        let (ok, data, err) = if *op == PeriphOp::I2cXfer {
                            let addr = read_i64(&regs, inputs[1], image, pc, "i2c_xfer addr")?;
                            let wr = read_bytes(&regs, inputs[2], image, pc, "i2c_xfer write")?;
                            let rd = read_i64(&regs, inputs[3], image, pc, "i2c_xfer read_len")?;
                            if rd < 0 {
                                (false, Vec::new(), crate::interp::ERRNO_EINVAL)
                            } else {
                                host.i2c_xfer(*param, addr, &wr, rd)
                            }
                        } else {
                            let tx = read_bytes(&regs, inputs[1], image, pc, "spi_xfer tx")?;
                            host.spi_xfer(*param, &tx)
                        };
                        let data = if ok { data } else { Vec::new() };
                        write_reg(&mut regs, outputs[0], cap, image, pc)?;
                        write_reg(&mut regs, outputs[1], Value::Bool(ok), image, pc)?;
                        write_reg(
                            &mut regs,
                            outputs[2],
                            Value::Bytes(vm_charged_bytes(data, image, pc)?),
                            image,
                            pc,
                        )?;
                        write_reg(&mut regs, outputs[3], Value::I64(err), image, pc)?;
                    }
                }
                pc += 1;
            }
        }
    }
}

fn mint_vm_host_arg(
    arg: HostArg,
    expected_ty: &Type,
    idx: usize,
    tracker: &mut TokenTracker,
    host: &mut dyn HostEnv,
) -> Result<Value, VmError> {
    let actual_ty = host_arg_ty(&arg);
    if actual_ty != *expected_ty {
        return Err(VmError::ArgMismatch(format!(
            "argument {idx}: expected {expected_ty:?}, got {actual_ty:?}"
        )));
    }
    match arg {
        HostArg::I64(v) => Ok(Value::I64(v)),
        HostArg::Bool(v) => Ok(Value::Bool(v)),
        HostArg::Str(s) => Ok(Value::Str(crate::interp::charged_str(s).map_err(
            |e| match e {
                InterpError::MemoryLimitExceeded { limit } => VmError::MemoryLimitExceeded {
                    limit,
                    provenance: None,
                },
                other => VmError::RuntimeError {
                    message: other.to_string(),
                    provenance: None,
                },
            },
        )?)),
        HostArg::Bytes(b) => Ok(Value::Bytes(crate::interp::charged_bytes(b).map_err(
            |e| match e {
                InterpError::MemoryLimitExceeded { limit } => VmError::MemoryLimitExceeded {
                    limit,
                    provenance: None,
                },
                other => VmError::RuntimeError {
                    message: other.to_string(),
                    provenance: None,
                },
            },
        )?)),
        HostArg::Cap(resource) => {
            let token_id = tracker.alloc_id();
            tracker.mint_live(resource.clone(), token_id);
            host.on_root_cap_minted(resource.clone(), token_id);
            Ok(Value::Cap { resource, token_id })
        }
        HostArg::Sum {
            variants,
            tag,
            fields,
        } => {
            let expected_fields = variants.get(tag as usize).ok_or_else(|| {
                VmError::ArgMismatch(format!(
                    "argument {idx}: sum tag {tag} out of bounds for {} variant(s)",
                    variants.len()
                ))
            })?;
            if fields.len() != expected_fields.len() {
                return Err(VmError::ArgMismatch(format!(
                    "argument {idx}: sum variant {tag} expected {} field(s), got {}",
                    expected_fields.len(),
                    fields.len()
                )));
            }
            let mut minted = Vec::with_capacity(fields.len());
            for (field, field_ty) in fields.into_iter().zip(expected_fields.iter()) {
                minted.push(mint_vm_host_arg(field, field_ty, idx, tracker, host)?);
            }
            Ok(Value::Sum {
                variants,
                tag,
                fields: minted,
            })
        }
    }
}

fn collect_vm_tokens(val: &Value, actual_tokens: &mut BTreeMap<(ResourceId, u64), usize>) {
    match val {
        Value::Cap { resource, token_id } => {
            *actual_tokens
                .entry((resource.clone(), *token_id))
                .or_insert(0) += 1;
        }
        Value::Sum { fields, .. } => {
            for f in fields {
                collect_vm_tokens(f, actual_tokens);
            }
        }
        Value::I64(_) | Value::Bool(_) | Value::Str(_) | Value::Bytes(_) | Value::Buf(_) => {}
    }
}

fn vm_value_to_host_result(
    val: Value,
    expected_ty: &Type,
    idx: usize,
) -> Result<HostResult, VmError> {
    let actual_ty = value_ty(&val);
    if actual_ty != *expected_ty {
        return Err(VmError::RuntimeError {
            message: format!("result {idx}: expected {expected_ty:?}, got {actual_ty:?}"),
            provenance: None,
        });
    }
    match val {
        Value::I64(v) => Ok(HostResult::I64(v)),
        Value::Bool(v) => Ok(HostResult::Bool(v)),
        Value::Str(s) => Ok(HostResult::Str(s.into_string())),
        Value::Bytes(b) => Ok(HostResult::Bytes(b.into_vec())),
        Value::Buf(_) => Err(VmError::RuntimeError {
            message: format!("result {idx}: Buf cannot cross the program boundary"),
            provenance: None,
        }),
        Value::Cap { resource, .. } => Ok(HostResult::Cap(resource)),
        Value::Sum {
            variants,
            tag,
            fields,
        } => {
            let expected_fields =
                variants
                    .get(tag as usize)
                    .ok_or_else(|| VmError::RuntimeError {
                        message: format!(
                            "result {idx}: sum tag {tag} out of bounds for {} variant(s)",
                            variants.len()
                        ),
                        provenance: None,
                    })?;
            let mut host_fields = Vec::with_capacity(fields.len());
            for (field, field_ty) in fields.into_iter().zip(expected_fields.iter()) {
                host_fields.push(vm_value_to_host_result(field, field_ty, idx)?);
            }
            Ok(HostResult::Sum {
                variants,
                tag,
                fields: host_fields,
            })
        }
    }
}

pub fn vm_exec(
    image: &BytecodeImage,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    resolver: &dyn SubgraphResolver,
    fuel: u64,
) -> Result<Vec<HostResult>, VmError> {
    vm_exec_with_fastpath(image, args, host, resolver, fuel, true)
}

pub fn vm_exec_with_fastpath(
    image: &BytecodeImage,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    resolver: &dyn SubgraphResolver,
    fuel: u64,
    enable_fastpath: bool,
) -> Result<Vec<HostResult>, VmError> {
    vm_exec_with_options(
        image,
        args,
        host,
        resolver,
        ExecLimits::fuel_only(fuel),
        enable_fastpath,
        None,
    )
}

/// BIRC entry that honors [`ExecLimits`] and an optional shared [`ImageCache`].
///
/// `images: None` allocates a fresh per-run cache (the historical `vm_exec` behavior).
/// A caller-provided cache is borrowed for the run, so a multi-tenant host can compile
/// each verified `SubgraphHash` once.
pub fn vm_exec_with_options(
    image: &BytecodeImage,
    args: Vec<HostArg>,
    host: &mut dyn HostEnv,
    resolver: &dyn SubgraphResolver,
    limits: ExecLimits,
    enable_fastpath: bool,
    images: Option<&ImageCache>,
) -> Result<Vec<HostResult>, VmError> {
    if args.len() != image.arg_types.len() {
        return Err(VmError::ArgMismatch(format!(
            "expected {} argument(s), got {}",
            image.arg_types.len(),
            args.len()
        )));
    }

    let mut fuel = limits.fuel;
    let budget = limits.max_mem_bytes.map(MemBudget::new);
    let _budget_guard = BudgetGuard::enter(budget.clone());

    let mut tracker = TokenTracker::new();
    let mut init_values = Vec::with_capacity(args.len());

    for (idx, (arg, expected_ty)) in args.into_iter().zip(image.arg_types.iter()).enumerate() {
        init_values.push(mint_vm_host_arg(arg, expected_ty, idx, &mut tracker, host)?);
    }

    // v0.9b: the run's task scope (see `interp::RunCx`); tasks' hosts join the root's at the end.
    let tasks = TaskState::default();
    let owned_images;
    let images = match images {
        Some(shared) => shared,
        None => {
            owned_images = ImageCache::default();
            &owned_images
        }
    };
    let results = std::thread::scope(|scope| {
        let res = vm_run_frame(
            image,
            init_values,
            host,
            RunCx::with_budget(resolver, scope, &tasks, images, budget.as_ref()),
            &mut tracker,
            &mut fuel,
            enable_fastpath,
        );
        host.sched_done();
        res
    });
    tasks.join_into(host);
    let results = results?;

    if results.len() != image.result_types.len() {
        return Err(VmError::RuntimeError {
            message: format!(
                "root returned {} value(s), expected {}",
                results.len(),
                image.result_types.len()
            ),
            provenance: None,
        });
    }

    let mut actual_tokens: BTreeMap<(ResourceId, u64), usize> = BTreeMap::new();
    for val in &results {
        collect_vm_tokens(val, &mut actual_tokens);
    }
    let expected_tokens: BTreeMap<(ResourceId, u64), usize> =
        tracker.live.iter().map(|k| (k.clone(), 1usize)).collect();
    if actual_tokens != expected_tokens {
        return Err(VmError::TokenMismatch(format!(
            "expected capability tokens {expected_tokens:?}, got {actual_tokens:?}"
        )));
    }

    let mut host_results = Vec::with_capacity(results.len());
    for (idx, (val, expected_ty)) in results
        .into_iter()
        .zip(image.result_types.iter())
        .enumerate()
    {
        host_results.push(vm_value_to_host_result(val, expected_ty, idx)?);
    }

    Ok(host_results)
}

fn summarize_node(node: &Node) -> String {
    match &node.kind {
        NodeKind::Const(lit) => format!("Const({lit:?})"),
        NodeKind::PrimOp(op) => format!("PrimOp({op:?})"),
        NodeKind::BedrockCall(id) => format!("BedrockCall({id:?})"),
        NodeKind::PeriphCall { op, param } => format!("PeriphCall({op:?}, {param})"),
        NodeKind::Call { target, .. } => format!("Call(#{})", &target.to_hex()[..12]),
        NodeKind::Gamma { branches, .. } => {
            format!("Gamma({:?}, {:?})", branches[0], branches[1])
        }
        NodeKind::Theta { body, .. } => format!("Theta({body:?})"),
        NodeKind::Inject { tag, .. } => format!("Inject({tag})"),
        NodeKind::Match { arms, .. } => format!("Match(arms={})", arms.len()),
        NodeKind::Par { branches, .. } => format!("Par(branches={})", branches.len()),
        NodeKind::Spawn { target, .. } => format!("Spawn(#{})", &target.to_hex()[..12]),
        NodeKind::Hole(ty) => format!("Hole({ty:?})"),
        NodeKind::Seq { types } => format!("Seq({})", types.len()),
        NodeKind::ChanTyped { op, msg_ty } => {
            format!("ChanTyped({}({:?}))", op.name(), msg_ty)
        }
    }
}

pub fn format_provenance(prov: &CrashProvenance, prog: &Program) -> String {
    let hash_hex = prov.subgraph_hash.to_hex();
    match prov.node {
        Some(nid) => match prog.nodes.get(&nid) {
            Some(node) => format!(
                "pc={} subgraph=#{} region={:?} node={:?} ({})",
                prov.pc,
                hash_hex,
                prov.region,
                nid,
                summarize_node(node)
            ),
            None => format!(
                "pc={} subgraph=#{} region={:?} node={:?} (<missing node>)",
                prov.pc, hash_hex, prov.region, nid
            ),
        },
        None => format!(
            "pc={} subgraph=#{} region={:?} node=None (region exit)",
            prov.pc, hash_hex, prov.region
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edit::Editor;
    use crate::hash::canonicalize_and_hash;
    use crate::hello_loop_trace;
    use crate::interp::{EmptyResolver, RecordingHost};
    use crate::ir::Region;

    struct MapResolver(HashMap<SubgraphHash, CommittedProgram>);

    impl SubgraphResolver for MapResolver {
        fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
            self.0.get(&hash).cloned().ok_or_else(|| {
                InterpError::RuntimeError(format!("unresolved subgraph call #{}", hash.to_hex()))
            })
        }
    }

    #[test]
    fn hello_loop_compiles_executes_and_roundtrips() {
        let trace = hello_loop_trace();
        let (_editor, committed) = Editor::replay_trace(&trace).expect("hello_loop replays");
        let image = compile_to_bytecode(&committed);

        let exec_bytes = image.to_exec_bytes();
        let full_bytes = image.to_bytes();
        eprintln!(
            "hello_loop to_exec_bytes().len() = {}, to_bytes().len() = {}",
            exec_bytes.len(),
            full_bytes.len()
        );
        assert!(
            exec_bytes.len() < 512,
            "expected hello_loop exec bytes < 512, got {}",
            exec_bytes.len()
        );
        assert_eq!(exec_bytes[4], 1);
        assert_eq!(exec_bytes[5], 0);
        assert_eq!(full_bytes[4], 1);
        assert_eq!(full_bytes[5], 1);

        // Verify source_map byte offsets match exact instruction positions in to_exec_bytes()
        assert_eq!(image.source_map.len(), image.code.len());
        let offsets = image.instr_byte_offsets();
        for (i, entry) in image.source_map.iter().enumerate() {
            assert_eq!(entry.pc, i as u32);
            assert_eq!(entry.byte_offset, offsets[i]);
            assert!((entry.byte_offset as usize) < exec_bytes.len());
        }

        // Round-trip full bytes (with source map)
        let decoded_full = BytecodeImage::from_bytes(&full_bytes).expect("decode full bytes");
        assert_eq!(decoded_full, image);

        // Round-trip exec bytes (without source map)
        let decoded_exec = BytecodeImage::from_bytes(&exec_bytes).expect("decode exec bytes");
        assert!(decoded_exec.source_map.is_empty());
        assert_eq!(decoded_exec.code, image.code);
        assert_eq!(decoded_exec.const_strs, image.const_strs);

        // Error checks on malformed inputs
        assert_eq!(
            BytecodeImage::from_bytes(b"NOPE"),
            Err(BytecodeError::InvalidMagic)
        );
        let mut bad_ver = exec_bytes.clone();
        bad_ver[4] = 99;
        assert_eq!(
            BytecodeImage::from_bytes(&bad_ver),
            Err(BytecodeError::UnsupportedVersion(99))
        );
        let mut bad_flags = exec_bytes.clone();
        bad_flags[5] = 2;
        assert!(matches!(
            BytecodeImage::from_bytes(&bad_flags),
            Err(BytecodeError::Malformed(_))
        ));
        assert!(matches!(
            BytecodeImage::from_bytes(&exec_bytes[..10]),
            Err(BytecodeError::Malformed(_))
        ));

        for img in [&image, &decoded_full, &decoded_exec] {
            for (n, expected) in [
                (0i64, Vec::<&str>::new()),
                (-2, Vec::new()),
                (3, vec!["hello", "world", "hello"]),
            ] {
                let mut host = RecordingHost::default();
                let res = vm_exec(
                    img,
                    vec![HostArg::I64(n), HostArg::Cap(ResourceId::Stdout)],
                    &mut host,
                    &EmptyResolver,
                    100,
                )
                .expect("hello_loop executes");
                assert_eq!(res, vec![HostResult::Cap(ResourceId::Stdout)]);
                assert_eq!(
                    host.lines,
                    expected
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect::<Vec<_>>()
                );
            }
        }
    }

    #[test]
    fn theta_parallel_swap_does_not_clobber() {
        // Theta loop with state (a, b, rem) -> each iteration swaps (b, a) and decrements rem until rem == 0.
        // Inputs: (10, 20, 3) -> 3 iterations -> odd swaps -> (20, 10, 0).
        let r0 = RegionId(0);
        let r_body = RegionId(1);
        let theta_id = NodeId(0);
        let k_one = NodeId(1);
        let k_zero = NodeId(2);
        let sub_rem = NodeId(3);
        let lt_cont = NodeId(4);

        let mut nodes = BTreeMap::new();
        nodes.insert(
            theta_id,
            Node {
                id: theta_id,
                region: r0,
                kind: NodeKind::Theta {
                    body: r_body,
                    loop_types: vec![Type::I64, Type::I64, Type::I64],
                },
                inputs: vec![
                    SrcPort::RegionArg(r0, 0),
                    SrcPort::RegionArg(r0, 1),
                    SrcPort::RegionArg(r0, 2),
                ],
            },
        );
        nodes.insert(
            k_one,
            Node {
                id: k_one,
                region: r_body,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        nodes.insert(
            k_zero,
            Node {
                id: k_zero,
                region: r_body,
                kind: NodeKind::Const(Lit::I64(0)),
                inputs: vec![],
            },
        );
        nodes.insert(
            sub_rem,
            Node {
                id: sub_rem,
                region: r_body,
                kind: NodeKind::PrimOp(PrimOp::Sub),
                inputs: vec![SrcPort::RegionArg(r_body, 2), SrcPort::NodeOut(k_one, 0)],
            },
        );
        nodes.insert(
            lt_cont,
            Node {
                id: lt_cont,
                region: r_body,
                kind: NodeKind::PrimOp(PrimOp::Lt),
                inputs: vec![SrcPort::NodeOut(k_zero, 0), SrcPort::NodeOut(sub_rem, 0)],
            },
        );

        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64, Type::I64, Type::I64],
                results: vec![Type::I64, Type::I64],
                nodes: vec![theta_id],
                result_srcs: vec![SrcPort::NodeOut(theta_id, 0), SrcPort::NodeOut(theta_id, 1)],
            },
        );
        regions.insert(
            r_body,
            Region {
                id: r_body,
                parent: Some(theta_id),
                args: vec![Type::I64, Type::I64, Type::I64],
                results: vec![Type::Bool, Type::I64, Type::I64, Type::I64],
                // Deliberately reversed order to exercise Kahn's topo sort as well.
                nodes: vec![lt_cont, sub_rem, k_zero, k_one],
                result_srcs: vec![
                    SrcPort::NodeOut(lt_cont, 0),
                    SrcPort::RegionArg(r_body, 1), // b -> a
                    SrcPort::RegionArg(r_body, 0), // a -> b
                    SrcPort::NodeOut(sub_rem, 0),  // rem - 1
                ],
            },
        );

        let committed = canonicalize_and_hash(&Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 2,
            next_node_id: 5,
        })
        .expect("canonicalizes");

        let image = compile_to_bytecode(&committed);
        let mut host = RecordingHost::default();
        let res = vm_exec(
            &image,
            vec![HostArg::I64(10), HostArg::I64(20), HostArg::I64(3)],
            &mut host,
            &EmptyResolver,
            100,
        )
        .expect("executes swap loop");
        assert_eq!(res, vec![HostResult::I64(20), HostResult::I64(10)]);

        let res_even = vm_exec(
            &image,
            vec![HostArg::I64(10), HostArg::I64(20), HostArg::I64(4)],
            &mut host,
            &EmptyResolver,
            100,
        )
        .expect("executes even swap loop");
        assert_eq!(res_even, vec![HostResult::I64(10), HostResult::I64(20)]);
    }

    #[test]
    fn out_of_fuel_provenance_points_to_infinite_theta() {
        let r0 = RegionId(0);
        let r_body = RegionId(1);
        let theta_id = NodeId(0);
        let c_true = NodeId(1);

        let mut nodes = BTreeMap::new();
        nodes.insert(
            theta_id,
            Node {
                id: theta_id,
                region: r0,
                kind: NodeKind::Theta {
                    body: r_body,
                    loop_types: vec![Type::I64],
                },
                inputs: vec![SrcPort::RegionArg(r0, 0)],
            },
        );
        nodes.insert(
            c_true,
            Node {
                id: c_true,
                region: r_body,
                kind: NodeKind::Const(Lit::Bool(true)),
                inputs: vec![],
            },
        );

        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![theta_id],
                result_srcs: vec![SrcPort::NodeOut(theta_id, 0)],
            },
        );
        regions.insert(
            r_body,
            Region {
                id: r_body,
                parent: Some(theta_id),
                args: vec![Type::I64],
                results: vec![Type::Bool, Type::I64],
                nodes: vec![c_true],
                result_srcs: vec![SrcPort::NodeOut(c_true, 0), SrcPort::RegionArg(r_body, 0)],
            },
        );

        let committed = canonicalize_and_hash(&Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 2,
            next_node_id: 2,
        })
        .expect("canonicalizes");

        let image = compile_to_bytecode(&committed);
        let mut host = RecordingHost::default();
        let err = vm_exec(&image, vec![HostArg::I64(42)], &mut host, &EmptyResolver, 5)
            .expect_err("infinite loop must run out of fuel");

        let prov = match err {
            VmError::OutOfFuel(Some(p)) => p,
            other => panic!("expected OutOfFuel with provenance, got {other:?}"),
        };

        assert_eq!(prov.subgraph_hash, SubgraphHash(committed.hash));
        assert_eq!(prov.region, committed.program.body);
        let crashed_node_id = prov.node.expect("provenance must reference theta node");
        assert!(matches!(
            committed.program.nodes[&crashed_node_id].kind,
            NodeKind::Theta { .. }
        ));

        let formatted = format_provenance(&prov, &committed.program);
        assert!(formatted.contains("Theta("));
        assert!(formatted.contains(&committed.hash_hex()));
    }

    #[test]
    fn cross_subgraph_call_and_kv_operations() {
        // Callee: puts ("hits", old + 1) and returns (Cap<Kv>, old + 1)
        let r0 = RegionId(0);
        let c_key = NodeId(0);
        let c_one = NodeId(1);
        let n_get = NodeId(2);
        let n_inc = NodeId(3);
        let n_put = NodeId(4);

        let mut callee_nodes = BTreeMap::new();
        callee_nodes.insert(
            c_key,
            Node {
                id: c_key,
                region: r0,
                kind: NodeKind::Const(Lit::Str("hits".into())),
                inputs: vec![],
            },
        );
        callee_nodes.insert(
            c_one,
            Node {
                id: c_one,
                region: r0,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        callee_nodes.insert(
            n_get,
            Node {
                id: n_get,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::KvGet),
                inputs: vec![SrcPort::RegionArg(r0, 0), SrcPort::NodeOut(c_key, 0)],
            },
        );
        callee_nodes.insert(
            n_inc,
            Node {
                id: n_inc,
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::NodeOut(n_get, 1), SrcPort::NodeOut(c_one, 0)],
            },
        );
        callee_nodes.insert(
            n_put,
            Node {
                id: n_put,
                region: r0,
                kind: NodeKind::BedrockCall(BedrockId::KvPut),
                inputs: vec![
                    SrcPort::NodeOut(n_get, 0),
                    SrcPort::NodeOut(c_key, 0),
                    SrcPort::NodeOut(n_inc, 0),
                ],
            },
        );
        let mut callee_regions = BTreeMap::new();
        callee_regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Kv)],
                results: vec![Type::Cap(ResourceId::Kv), Type::I64],
                nodes: vec![c_key, c_one, n_get, n_inc, n_put],
                result_srcs: vec![SrcPort::NodeOut(n_put, 0), SrcPort::NodeOut(n_inc, 0)],
            },
        );
        let callee = canonicalize_and_hash(&Program {
            declared_effects: EffectMask::KV,
            body: r0,
            regions: callee_regions,
            nodes: callee_nodes,
            next_region_id: 1,
            next_node_id: 5,
        })
        .expect("callee canonicalizes");
        let callee_hash = SubgraphHash(callee.hash);

        // Caller calls callee twice (testing call_targets deduplication and linear Cap<Kv> threading)
        let call1 = NodeId(0);
        let call2 = NodeId(1);
        let mut caller_nodes = BTreeMap::new();
        caller_nodes.insert(
            call1,
            Node {
                id: call1,
                region: r0,
                kind: NodeKind::Call {
                    target: callee_hash,
                    arg_types: vec![Type::Cap(ResourceId::Kv)],
                    result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    effects: EffectMask::KV,
                },
                inputs: vec![SrcPort::RegionArg(r0, 0)],
            },
        );
        caller_nodes.insert(
            call2,
            Node {
                id: call2,
                region: r0,
                kind: NodeKind::Call {
                    target: callee_hash,
                    arg_types: vec![Type::Cap(ResourceId::Kv)],
                    result_types: vec![Type::Cap(ResourceId::Kv), Type::I64],
                    effects: EffectMask::KV,
                },
                inputs: vec![SrcPort::NodeOut(call1, 0)],
            },
        );
        let mut caller_regions = BTreeMap::new();
        caller_regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::Cap(ResourceId::Kv)],
                results: vec![Type::Cap(ResourceId::Kv), Type::I64, Type::I64],
                nodes: vec![call1, call2],
                result_srcs: vec![
                    SrcPort::NodeOut(call2, 0),
                    SrcPort::NodeOut(call1, 1),
                    SrcPort::NodeOut(call2, 1),
                ],
            },
        );
        let caller = canonicalize_and_hash(&Program {
            declared_effects: EffectMask::KV,
            body: r0,
            regions: caller_regions,
            nodes: caller_nodes,
            next_region_id: 1,
            next_node_id: 2,
        })
        .expect("caller canonicalizes");

        let caller_image = compile_to_bytecode(&caller);
        assert_eq!(caller_image.call_targets.len(), 1);

        let mut map = HashMap::new();
        map.insert(callee_hash, callee);
        let resolver = MapResolver(map);

        let mut host = RecordingHost::default();
        host.kv.insert("hits".into(), 10);
        let res = vm_exec(
            &caller_image,
            vec![HostArg::Cap(ResourceId::Kv)],
            &mut host,
            &resolver,
            10,
        )
        .expect("cross-subgraph call executes");
        assert_eq!(
            res,
            vec![
                HostResult::Cap(ResourceId::Kv),
                HostResult::I64(11),
                HostResult::I64(12),
            ]
        );
        assert_eq!(host.kv.get("hits"), Some(&12));

        // Fuel = 1 runs out before the second Call
        let err = vm_exec(
            &caller_image,
            vec![HostArg::Cap(ResourceId::Kv)],
            &mut host,
            &resolver,
            1,
        )
        .expect_err("second call must run out of fuel");
        assert!(matches!(err, VmError::OutOfFuel(Some(_))));

        // Unresolved call returns RuntimeError with provenance
        let err_unres = vm_exec(
            &caller_image,
            vec![HostArg::Cap(ResourceId::Kv)],
            &mut host,
            &EmptyResolver,
            10,
        )
        .expect_err("unresolved call must error");
        assert!(matches!(
            err_unres,
            VmError::RuntimeError {
                provenance: Some(_),
                ..
            }
        ));
    }

    /// Callee `x -> x + 1`: one i64 in, one i64 out, pure.
    fn add_one_program() -> CommittedProgram {
        let r0 = RegionId(0);
        let k_one = NodeId(0);
        let add = NodeId(1);
        let mut nodes = BTreeMap::new();
        nodes.insert(
            k_one,
            Node {
                id: k_one,
                region: r0,
                kind: NodeKind::Const(Lit::I64(1)),
                inputs: vec![],
            },
        );
        nodes.insert(
            add,
            Node {
                id: add,
                region: r0,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(r0, 0), SrcPort::NodeOut(k_one, 0)],
            },
        );
        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![k_one, add],
                result_srcs: vec![SrcPort::NodeOut(add, 0)],
            },
        );
        canonicalize_and_hash(&Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 1,
            next_node_id: 2,
        })
        .expect("add_one canonicalizes")
    }

    /// Caller: `acc = callee(acc)` run 50 times in a theta loop, from its i64 argument.
    fn theta_calls_program(callee: SubgraphHash) -> CommittedProgram {
        let r0 = RegionId(0);
        let r_body = RegionId(1);
        let k_init = NodeId(0);
        let theta = NodeId(1);
        let k_one = NodeId(2);
        let k_fifty = NodeId(3);
        let i_next = NodeId(4);
        let cont = NodeId(5);
        let call = NodeId(6);
        let mut nodes = BTreeMap::new();
        nodes.insert(
            k_init,
            Node {
                id: k_init,
                region: r0,
                kind: NodeKind::Const(Lit::I64(0)),
                inputs: vec![],
            },
        );
        nodes.insert(
            theta,
            Node {
                id: theta,
                region: r0,
                kind: NodeKind::Theta {
                    body: r_body,
                    loop_types: vec![Type::I64, Type::I64],
                },
                inputs: vec![SrcPort::NodeOut(k_init, 0), SrcPort::RegionArg(r0, 0)],
            },
        );
        for (id, lit) in [(k_one, 1), (k_fifty, 50)] {
            nodes.insert(
                id,
                Node {
                    id,
                    region: r_body,
                    kind: NodeKind::Const(Lit::I64(lit)),
                    inputs: vec![],
                },
            );
        }
        nodes.insert(
            i_next,
            Node {
                id: i_next,
                region: r_body,
                kind: NodeKind::PrimOp(PrimOp::Add),
                inputs: vec![SrcPort::RegionArg(r_body, 0), SrcPort::NodeOut(k_one, 0)],
            },
        );
        nodes.insert(
            cont,
            Node {
                id: cont,
                region: r_body,
                kind: NodeKind::PrimOp(PrimOp::Lt),
                inputs: vec![SrcPort::NodeOut(i_next, 0), SrcPort::NodeOut(k_fifty, 0)],
            },
        );
        nodes.insert(
            call,
            Node {
                id: call,
                region: r_body,
                kind: NodeKind::Call {
                    target: callee,
                    arg_types: vec![Type::I64],
                    result_types: vec![Type::I64],
                    effects: EffectMask::PURE,
                },
                inputs: vec![SrcPort::RegionArg(r_body, 1)],
            },
        );
        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![k_init, theta],
                result_srcs: vec![SrcPort::NodeOut(theta, 1)],
            },
        );
        regions.insert(
            r_body,
            Region {
                id: r_body,
                parent: Some(theta),
                args: vec![Type::I64, Type::I64],
                results: vec![Type::Bool, Type::I64, Type::I64],
                nodes: vec![k_one, k_fifty, i_next, cont, call],
                result_srcs: vec![
                    SrcPort::NodeOut(cont, 0),
                    SrcPort::NodeOut(i_next, 0),
                    SrcPort::NodeOut(call, 0),
                ],
            },
        );
        canonicalize_and_hash(&Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 2,
            next_node_id: 7,
        })
        .expect("theta caller canonicalizes")
    }

    /// Caller: two straight-line calls to `callee`, `x -> callee(callee(x))`.
    fn two_calls_program(callee: SubgraphHash) -> CommittedProgram {
        let r0 = RegionId(0);
        let call1 = NodeId(0);
        let call2 = NodeId(1);
        let call_node = |id: NodeId, input: SrcPort| Node {
            id,
            region: r0,
            kind: NodeKind::Call {
                target: callee,
                arg_types: vec![Type::I64],
                result_types: vec![Type::I64],
                effects: EffectMask::PURE,
            },
            inputs: vec![input],
        };
        let mut nodes = BTreeMap::new();
        nodes.insert(call1, call_node(call1, SrcPort::RegionArg(r0, 0)));
        nodes.insert(call2, call_node(call2, SrcPort::NodeOut(call1, 0)));
        let mut regions = BTreeMap::new();
        regions.insert(
            r0,
            Region {
                id: r0,
                parent: None,
                args: vec![Type::I64],
                results: vec![Type::I64],
                nodes: vec![call1, call2],
                result_srcs: vec![SrcPort::NodeOut(call2, 0)],
            },
        );
        canonicalize_and_hash(&Program {
            declared_effects: EffectMask::PURE,
            body: r0,
            regions,
            nodes,
            next_region_id: 1,
            next_node_id: 2,
        })
        .expect("two-call caller canonicalizes")
    }

    #[test]
    fn repeated_call_resolves_callee_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingResolver {
            inner: MapResolver,
            resolves: AtomicUsize,
        }
        impl SubgraphResolver for CountingResolver {
            fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, InterpError> {
                self.resolves.fetch_add(1, Ordering::SeqCst);
                self.inner.resolve(hash)
            }
        }

        let callee = add_one_program();
        let target = SubgraphHash(callee.hash);
        let caller = theta_calls_program(target);
        let image = compile_to_bytecode(&caller);

        let mut map = HashMap::new();
        map.insert(target, callee);
        let resolver = CountingResolver {
            inner: MapResolver(map),
            resolves: AtomicUsize::new(0),
        };
        let mut host = RecordingHost::default();
        let res = vm_exec(&image, vec![HostArg::I64(7)], &mut host, &resolver, 100_000)
            .expect("50 calls execute");
        assert_eq!(res, vec![HostResult::I64(57)]);
        assert_eq!(resolver.resolves.load(Ordering::SeqCst), 1);
    }

    /// Runs `x -> callee(callee(x))` where the second call site's metadata is changed by
    /// `mutate`, and returns the runtime error message.
    fn second_site_error(mutate: impl FnOnce(&mut CallSiteMeta)) -> String {
        let callee = add_one_program();
        let target = SubgraphHash(callee.hash);
        let mut image = compile_to_bytecode(&two_calls_program(target));
        let call_pcs: Vec<usize> = image
            .code
            .iter()
            .enumerate()
            .filter(|(_, i)| matches!(i, Instr::Call { .. }))
            .map(|(pc, _)| pc)
            .collect();
        assert_eq!(call_pcs.len(), 2);

        // Both sites share one call_targets entry; give the second site its own, then mutate it.
        let mut meta = image.call_targets[0].clone();
        mutate(&mut meta);
        image.call_targets.push(meta);
        let new_idx = (image.call_targets.len() - 1) as u16;
        match &mut image.code[call_pcs[1]] {
            Instr::Call { target_idx, .. } => *target_idx = new_idx,
            _ => unreachable!("filtered to Call above"),
        }

        let mut map = HashMap::new();
        map.insert(target, callee);
        let resolver = MapResolver(map);
        let mut host = RecordingHost::default();
        match vm_exec(&image, vec![HostArg::I64(7)], &mut host, &resolver, 1000) {
            Err(VmError::RuntimeError { message, .. }) => message,
            other => panic!("expected a runtime error, got {other:?}"),
        }
    }

    #[test]
    fn cached_callee_still_checks_each_call_site() {
        let msg = second_site_error(|m| m.result_types = vec![Type::Bool]);
        assert!(
            msg.starts_with("Call result types mismatch"),
            "unexpected error: {msg}"
        );

        let msg = second_site_error(|m| m.effects = EffectMask::KV);
        assert!(
            msg.starts_with("Call effects mismatch"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn theta_call_loop_fuel_limit_is_unchanged() {
        let callee = add_one_program();
        let target = SubgraphHash(callee.hash);
        let image = compile_to_bytecode(&theta_calls_program(target));
        let mut map = HashMap::new();
        map.insert(target, callee);
        let resolver = MapResolver(map);
        let run = |fuel: u64| {
            let mut host = RecordingHost::default();
            vm_exec(&image, vec![HostArg::I64(7)], &mut host, &resolver, fuel)
        };

        // FUEL_LIMIT is the smallest fuel that finishes the loop (measured before the change).
        const FUEL_LIMIT: u64 = 100;
        assert_eq!(
            run(FUEL_LIMIT).expect("passes at the limit"),
            vec![HostResult::I64(57)]
        );
        assert!(matches!(run(FUEL_LIMIT - 1), Err(VmError::OutOfFuel(_))));
    }
}
