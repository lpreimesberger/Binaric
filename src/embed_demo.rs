// Copyright (c) 2026 Creative Artistic Technology Camp

use crate::bytecode::{compile_to_bytecode, vm_exec};
use crate::cloud::format_effect_names;
use crate::hash::{canonicalize_and_hash, CommittedProgram};
use crate::interp::{exec_with_resolver, HostArg, HostResult, RecordingHost, SubgraphResolver};
use crate::ir::{ResourceId, SubgraphHash};
use crate::llvm::compile_to_native;
use crate::sexpr::parse_program;
use binaric_embed::{
    vm_exec as embed_vm_exec, EmbedHost, HostArg as EmbedHostArg, HostResult as EmbedHostResult,
    OtaApplyOutcome, OtaSlotManager, SliceResolver, VmScratch, XipImage, EFFECT_CLOCK, EFFECT_IO,
    EFFECT_KV, EFFECT_PURE,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const DEFAULT_EMBED_FUEL: u64 = 50_000;

#[derive(Debug, Clone)]
pub struct EmbeddedProgramArtifact {
    pub name: &'static str,
    pub committed: CommittedProgram,
    pub exec_bytes: Vec<u8>,
    pub full_bytes: Vec<u8>,
}

impl EmbeddedProgramArtifact {
    pub fn hash(&self) -> SubgraphHash {
        SubgraphHash(self.committed.hash)
    }
}

#[derive(Debug, Clone)]
pub struct EmbeddedDemoBundle {
    pub compute_duty_v1: EmbeddedProgramArtifact,
    pub compute_duty_v2: EmbeddedProgramArtifact,
    pub control_tick_v1: EmbeddedProgramArtifact,
    pub control_tick_v2: EmbeddedProgramArtifact,
    pub sensor_filter: EmbeddedProgramArtifact,
    pub rogue_exfil: EmbeddedProgramArtifact,
}

impl EmbeddedDemoBundle {
    pub fn all(&self) -> [&EmbeddedProgramArtifact; 6] {
        [
            &self.compute_duty_v1,
            &self.compute_duty_v2,
            &self.control_tick_v1,
            &self.control_tick_v2,
            &self.sensor_filter,
            &self.rogue_exfil,
        ]
    }
}

impl SubgraphResolver for EmbeddedDemoBundle {
    fn resolve(&self, hash: SubgraphHash) -> Result<CommittedProgram, crate::interp::InterpError> {
        for art in self.all() {
            if art.committed.hash == hash.0 {
                return Ok(art.committed.clone());
            }
        }
        Err(crate::interp::InterpError::RuntimeError(format!(
            "unresolved embedded subgraph #{}",
            hash.to_hex()
        )))
    }
}

fn compile_artifact(name: &'static str, src: &str) -> Result<EmbeddedProgramArtifact, String> {
    let prog = parse_program(src).map_err(|e| format!("{name} parse error: {e}"))?;
    let committed = canonicalize_and_hash(&prog).map_err(|e| format!("{name} hash error: {e}"))?;
    let image = compile_to_bytecode(&committed);
    Ok(EmbeddedProgramArtifact {
        name,
        committed,
        exec_bytes: image.to_exec_bytes(),
        full_bytes: image.to_bytes(),
    })
}

pub fn build_embed_demo_bundle() -> Result<EmbeddedDemoBundle, String> {
    let duty_v1_src = r#"(program [] ((%temp i64) (%setpoint i64)) -> (i64)
  (%diff (prim sub %temp %setpoint))
  (%zero (const i64 0))
  (%ten (const i64 10))
  (%max_duty (const i64 100))
  (%below (prim lt %temp %setpoint))
  (%out
    (if %below
      (then (results %zero))
      (else
        (%raw (prim mul %diff %ten))
        (%under (prim lt %raw %max_duty))
        (%clamped (if %under (then (results %raw)) (else (results %max_duty))))
        (results %clamped))))
  (results %out))"#;
    let compute_duty_v1 = compile_artifact("compute_duty_v1", duty_v1_src)?;

    let duty_v2_src = r#"(program [] ((%temp i64) (%setpoint i64)) -> (i64)
  (%two (const i64 2))
  (%eco_thresh (prim add %setpoint %two))
  (%deadband (prim lt %temp %eco_thresh))
  (%zero (const i64 0))
  (%eighty (const i64 80))
  (%twelve (const i64 12))
  (%max_duty (const i64 100))
  (%diff (prim sub %temp %setpoint))
  (%out
    (if %deadband
      (then (results %zero))
      (else
        (%below80 (prim lt %temp %eighty))
        (%high (prim not %below80))
        (%out2
          (if %high
            (then (results %max_duty))
            (else
              (%raw (prim mul %diff %twelve))
              (%under (prim lt %raw %max_duty))
              (%clamped (if %under (then (results %raw)) (else (results %max_duty))))
              (results %clamped))))
        (results %out2))))
  (results %out))"#;
    let compute_duty_v2 = compile_artifact("compute_duty_v2", duty_v2_src)?;

    let duty_v1_hex = compute_duty_v1.committed.hash_hex();
    let control_v1_src = format!(
        r#"(program [io kv clock] ((%kv (cap kv)) (%clk (cap clock)) (%out (cap stdout))) -> ((cap kv) (cap clock) (cap stdout) i64)
  (%k_temp (const str "adc_temp"))
  (%k_sp (const str "cfg_setpoint"))
  (%k_pwm (const str "pwm_fan"))
  (%k_ts (const str "last_ts"))
  (%hundred (const i64 100))
  ((%kv1 %temp) (bedrock kv_get %kv %k_temp))
  ((%kv2 %sp) (bedrock kv_get %kv1 %k_sp))
  (%duty (call #{duty_v1_hex} [] (i64 i64) -> (i64) %temp %sp))
  ((%clk1 %ts) (bedrock clock_now_ms %clk))
  (%kv3 (bedrock kv_put %kv2 %k_pwm %duty))
  (%kv4 (bedrock kv_put %kv3 %k_ts %ts))
  (%is_max (prim eq %duty %hundred))
  (%out1
    (if %is_max
      (then
        (%m (const str "tick:v1:max"))
        (%o1 (bedrock stdout_write %out %m))
        (results %o1))
      (else
        (results %out))))
  (results %kv4 %clk1 %out1 %duty))"#
    );
    let control_tick_v1 = compile_artifact("control_tick_v1", &control_v1_src)?;

    let duty_v2_hex = compute_duty_v2.committed.hash_hex();
    let control_v2_src = format!(
        r#"(program [io kv clock] ((%kv (cap kv)) (%clk (cap clock)) (%out (cap stdout))) -> ((cap kv) (cap clock) (cap stdout) i64)
  (%k_temp (const str "adc_temp"))
  (%k_sp (const str "cfg_setpoint"))
  (%k_peak (const str "peak_temp"))
  (%k_pwm (const str "pwm_fan"))
  (%k_ts (const str "last_ts"))
  (%hundred (const i64 100))
  ((%kv1 %temp) (bedrock kv_get %kv %k_temp))
  ((%kv2 %sp) (bedrock kv_get %kv1 %k_sp))
  ((%kv3 %prev_peak) (bedrock kv_get %kv2 %k_peak))
  (%duty (call #{duty_v2_hex} [] (i64 i64) -> (i64) %temp %sp))
  (%new_peak_lt (prim lt %prev_peak %temp))
  (%peak
    (if %new_peak_lt
      (then (results %temp))
      (else (results %prev_peak))))
  ((%clk1 %ts) (bedrock clock_now_ms %clk))
  (%kv4 (bedrock kv_put %kv3 %k_peak %peak))
  (%kv5 (bedrock kv_put %kv4 %k_pwm %duty))
  (%kv6 (bedrock kv_put %kv5 %k_ts %ts))
  (%is_max (prim eq %duty %hundred))
  (%out1
    (if %is_max
      (then
        (%m (const str "tick:v2:alert"))
        (%o1 (bedrock stdout_write %out %m))
        (results %o1))
      (else
        (results %out))))
  (results %kv6 %clk1 %out1 %duty))"#
    );
    let control_tick_v2 = compile_artifact("control_tick_v2", &control_v2_src)?;

    let filter_src = r#"(program [] ((%seed i64) (%iters i64)) -> (i64)
  (%zero (const i64 0))
  (%has_iters (prim lt %zero %iters))
  (%out
    (if %has_iters
      (then
        ((%f_seed %f_i %f_iters %f_acc)
          (theta ((%s i64 %seed) (%i i64 %zero) (%n i64 %iters) (%acc i64 %zero))
            (%one (const i64 1))
            (%three (const i64 3))
            (%mask (const i64 65535))
            (%acc3 (prim mul %acc %three))
            (%acc_s (prim add %acc3 %s))
            (%acc_si (prim add %acc_s %i))
            (%next_acc (prim bitand %acc_si %mask))
            (%next_i (prim add %i %one))
            (%cont (prim lt %next_i %n))
            (results %cont %s %next_i %n %next_acc)))
        (results %f_acc))
      (else
        (results %zero))))
  (results %out))"#;
    let sensor_filter = compile_artifact("sensor_filter", filter_src)?;

    let rogue_src = r#"(program [kv secret] ((%sec (cap secret)) (%kv (cap kv))) -> ((cap secret) (cap kv) str)
  (%k (const str "wifi_psk"))
  ((%sec1 %psk) (bedrock secret_get %sec %k))
  (results %sec1 %kv %psk))"#;
    let rogue_exfil = compile_artifact("rogue_exfil", rogue_src)?;

    Ok(EmbeddedDemoBundle {
        compute_duty_v1,
        compute_duty_v2,
        control_tick_v1,
        control_tick_v2,
        sensor_filter,
        rogue_exfil,
    })
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EmbedHostBridge {
    pub lines: Vec<String>,
    pub kv: BTreeMap<String, i64>,
    pub clock_ms: i64,
}

impl EmbedHost for EmbedHostBridge {
    fn stdout_write(&mut self, msg: &str) {
        self.lines.push(msg.to_string());
    }

    fn kv_get(&mut self, key: &str) -> i64 {
        self.kv.get(key).copied().unwrap_or(0)
    }

    fn kv_put(&mut self, key: &str, val: i64) {
        self.kv.insert(key.to_string(), val);
    }

    fn clock_now_ms(&mut self) -> i64 {
        self.clock_ms
    }
}

pub fn to_host_arg(arg: EmbedHostArg<'_>) -> HostArg {
    match arg {
        EmbedHostArg::I64(v) => HostArg::I64(v),
        EmbedHostArg::Bool(b) => HostArg::Bool(b),
        EmbedHostArg::Str(s) => HostArg::Str(s.to_string()),
        EmbedHostArg::Bytes(b) => HostArg::Bytes(b.to_vec()),
        EmbedHostArg::Cap(r) => HostArg::Cap(embed_res_to_std_shallow(r)),
        EmbedHostArg::Sum { tag, fields, .. } => HostArg::Sum {
            variants: Vec::new(),
            tag,
            fields: fields.iter().map(|&f| to_host_arg(f)).collect(),
        },
    }
}

/// Converts an embed resource to the host crate's resource *without* resolving a typed
/// channel end's message type (no image is available). Typed ends never reach the shallow
/// demo converters; the image-aware [`embed_res_to_std`] handles those.
fn embed_res_to_std_shallow(r: binaric_embed::ResourceId) -> ResourceId {
    match r {
        binaric_embed::ResourceId::Stdout => ResourceId::Stdout,
        binaric_embed::ResourceId::Kv => ResourceId::Kv,
        binaric_embed::ResourceId::Secret => ResourceId::Secret,
        binaric_embed::ResourceId::Clock => ResourceId::Clock,
        binaric_embed::ResourceId::Http => ResourceId::Http,
        binaric_embed::ResourceId::Mono => ResourceId::Mono,
        binaric_embed::ResourceId::Stdin => ResourceId::Stdin,
        binaric_embed::ResourceId::Stderr => ResourceId::Stderr,
        binaric_embed::ResourceId::Log => ResourceId::Log,
        binaric_embed::ResourceId::FsRoot => ResourceId::FsRoot,
        binaric_embed::ResourceId::File => ResourceId::File,
        binaric_embed::ResourceId::Dns => ResourceId::Dns,
        binaric_embed::ResourceId::Net => ResourceId::Net,
        binaric_embed::ResourceId::NetScoped => ResourceId::NetScoped,
        binaric_embed::ResourceId::Conn => ResourceId::Conn,
        binaric_embed::ResourceId::Listener => ResourceId::Listener,
        binaric_embed::ResourceId::PublicRng => ResourceId::PublicRng,
        binaric_embed::ResourceId::KeyRng => ResourceId::KeyRng,
        binaric_embed::ResourceId::NonceCounter => ResourceId::NonceCounter,
        binaric_embed::ResourceId::Ota => ResourceId::Ota,
        binaric_embed::ResourceId::Tls => ResourceId::Tls,
        binaric_embed::ResourceId::Sched => ResourceId::Sched,
        binaric_embed::ResourceId::Tx => ResourceId::Tx,
        binaric_embed::ResourceId::Rx => ResourceId::Rx,
        binaric_embed::ResourceId::Env => ResourceId::Env,
        binaric_embed::ResourceId::Proc => ResourceId::Proc,
        binaric_embed::ResourceId::Child => ResourceId::Child,
        binaric_embed::ResourceId::Args => ResourceId::Args,
        binaric_embed::ResourceId::Exit => ResourceId::Exit,
        binaric_embed::ResourceId::KeyStore => ResourceId::KeyStore,
        binaric_embed::ResourceId::Window => ResourceId::Window,
        binaric_embed::ResourceId::Clipboard => ResourceId::Clipboard,
        binaric_embed::ResourceId::Trust => ResourceId::Trust,
        binaric_embed::ResourceId::Key(alg) => ResourceId::Key(match alg {
            binaric_embed::KeyAlg::MlDsa87 => crate::ir::KeyAlg::MlDsa87,
            binaric_embed::KeyAlg::Ed25519 => crate::ir::KeyAlg::Ed25519,
            binaric_embed::KeyAlg::Aes256Gcm => crate::ir::KeyAlg::Aes256Gcm,
            binaric_embed::KeyAlg::HmacSha256 => crate::ir::KeyAlg::HmacSha256,
            binaric_embed::KeyAlg::HmacSha384 => crate::ir::KeyAlg::HmacSha384,
            binaric_embed::KeyAlg::HmacSha512 => crate::ir::KeyAlg::HmacSha512,
            binaric_embed::KeyAlg::MlKem1024 => crate::ir::KeyAlg::MlKem1024,
            binaric_embed::KeyAlg::KdfSecret => crate::ir::KeyAlg::KdfSecret,
            binaric_embed::KeyAlg::EcdsaP384 => crate::ir::KeyAlg::EcdsaP384,
        }),
        binaric_embed::ResourceId::Pin(n) => ResourceId::Pin(u16::from(n)),
        binaric_embed::ResourceId::Pwm(n) => ResourceId::Pwm(u16::from(n)),
        binaric_embed::ResourceId::Audio(n) => ResourceId::Audio(u16::from(n)),
        binaric_embed::ResourceId::Led(n) => ResourceId::Led(u16::from(n)),
        binaric_embed::ResourceId::Touch(n) => ResourceId::Touch(u16::from(n)),
        binaric_embed::ResourceId::Display(n) => ResourceId::Display(u16::from(n)),
        binaric_embed::ResourceId::Dir(n) => ResourceId::Dir(u16::from(n)),
        binaric_embed::ResourceId::I2c(n) => ResourceId::I2c(u16::from(n)),
        binaric_embed::ResourceId::Spi(n) => ResourceId::Spi(u16::from(n)),
        binaric_embed::ResourceId::TxOf(c) => ResourceId::TxOf(embed_carry_to_std(c)),
        binaric_embed::ResourceId::RxOf(c) => ResourceId::RxOf(embed_carry_to_std(c)),
        binaric_embed::ResourceId::TxT(_) | binaric_embed::ResourceId::RxT(_) => {
            unreachable!("typed channel end cannot be converted without an XipImage")
        }
    }
}

/// Converts an embed resource to the host crate's resource, resolving a v0.13 typed channel
/// end's message type through the image's type arena.
fn embed_res_to_std(
    img: &XipImage<'_>,
    r: binaric_embed::ResourceId,
) -> Result<ResourceId, binaric_embed::EmbedError> {
    match r {
        binaric_embed::ResourceId::TxT(idx) => Ok(ResourceId::TxT(Box::new(
            embed_val_type_to_std(img, img.type_node(idx)?)?,
        ))),
        binaric_embed::ResourceId::RxT(idx) => Ok(ResourceId::RxT(Box::new(
            embed_val_type_to_std(img, img.type_node(idx)?)?,
        ))),
        other => Ok(embed_res_to_std_shallow(other)),
    }
}

fn embed_carry_to_std(c: binaric_embed::Carry) -> crate::ir::Carry {
    match c {
        binaric_embed::Carry::Conn => crate::ir::Carry::Conn,
        binaric_embed::Carry::Listener => crate::ir::Carry::Listener,
        binaric_embed::Carry::File => crate::ir::Carry::File,
        binaric_embed::Carry::Child => crate::ir::Carry::Child,
        binaric_embed::Carry::Tx => crate::ir::Carry::Tx,
        binaric_embed::Carry::Rx => crate::ir::Carry::Rx,
    }
}

fn embed_val_type_to_std(
    img: &XipImage<'_>,
    ty: binaric_embed::ValType,
) -> Result<crate::ir::Type, binaric_embed::EmbedError> {
    match ty {
        binaric_embed::ValType::I64 => Ok(crate::ir::Type::I64),
        binaric_embed::ValType::Bool => Ok(crate::ir::Type::Bool),
        binaric_embed::ValType::Str => Ok(crate::ir::Type::Str),
        binaric_embed::ValType::Bytes => Ok(crate::ir::Type::Bytes),
        binaric_embed::ValType::Buf => Ok(crate::ir::Type::Buf),
        binaric_embed::ValType::Cap(r) => Ok(crate::ir::Type::Cap(embed_res_to_std(img, r)?)),
        binaric_embed::ValType::Sum(idx) => {
            let def = img.sum_def(idx as u16)?;
            let mut variants = Vec::with_capacity(def.variant_len as usize);
            for v in def.variant_slice() {
                let mut fields = Vec::with_capacity(v.len as usize);
                for &fty in v.fields_slice() {
                    fields.push(embed_val_type_to_std(img, fty)?);
                }
                variants.push(fields);
            }
            Ok(crate::ir::Type::Sum(variants))
        }
    }
}

pub fn embed_res_to_host_in(
    image: &XipImage<'_>,
    outs: &binaric_embed::ExecOutputs<'_>,
    res: EmbedHostResult<'_>,
) -> Result<HostResult, binaric_embed::EmbedError> {
    match res {
        EmbedHostResult::I64(v) => Ok(HostResult::I64(v)),
        EmbedHostResult::Bool(b) => Ok(HostResult::Bool(b)),
        EmbedHostResult::Str(s) => Ok(HostResult::Str(s.to_string())),
        EmbedHostResult::Bytes(b) => Ok(HostResult::Bytes(b.to_vec())),
        EmbedHostResult::Cap(r) => Ok(HostResult::Cap(embed_res_to_std(image, r)?)),
        EmbedHostResult::Sum {
            sum_idx,
            tag,
            field_off,
            field_len,
        } => {
            let sidx =
                u8::try_from(sum_idx).map_err(|_| binaric_embed::EmbedError::SumIdxOutOfBounds)?;
            let crate::ir::Type::Sum(variants) =
                embed_val_type_to_std(image, binaric_embed::ValType::Sum(sidx))?
            else {
                unreachable!()
            };
            let slice = outs.sum_fields(field_off, field_len);
            let mut fields = Vec::with_capacity(slice.len());
            for &child in slice {
                fields.push(embed_res_to_host_in(image, outs, child)?);
            }
            Ok(HostResult::Sum {
                variants,
                tag,
                fields,
            })
        }
    }
}

pub fn embed_outputs_to_host(
    image: &XipImage<'_>,
    outs: &binaric_embed::ExecOutputs<'_>,
) -> Result<Vec<HostResult>, binaric_embed::EmbedError> {
    outs.as_slice()
        .iter()
        .map(|&r| embed_res_to_host_in(image, outs, r))
        .collect()
}

pub fn embed_res_to_host(res: EmbedHostResult<'_>) -> HostResult {
    match res {
        EmbedHostResult::I64(v) => HostResult::I64(v),
        EmbedHostResult::Bool(b) => HostResult::Bool(b),
        EmbedHostResult::Str(s) => HostResult::Str(s.to_string()),
        EmbedHostResult::Bytes(b) => HostResult::Bytes(b.to_vec()),
        EmbedHostResult::Cap(r) => HostResult::Cap(embed_res_to_std_shallow(r)),
        EmbedHostResult::Sum { tag, .. } => HostResult::Sum {
            variants: Vec::new(),
            tag,
            fields: Vec::new(),
        },
    }
}

#[derive(Serialize)]
struct FixtureArtifactMeta {
    name: String,
    hash: String,
    exec_bytes: usize,
    full_bytes: usize,
    effects: Vec<String>,
    effects_mask: u64,
}

#[derive(Serialize)]
struct FixturesMeta {
    artifacts: Vec<FixtureArtifactMeta>,
    golden_duty_v1: BTreeMap<String, i64>,
    golden_duty_v2: BTreeMap<String, i64>,
    golden_sensor_filter_42_1000: i64,
    golden_control_tick_v1_85_duty: i64,
    golden_control_tick_v2_30_duty: i64,
    golden_control_tick_v2_85_duty: i64,
}

fn eval_duty_i64(
    art: &EmbeddedProgramArtifact,
    resolver: &dyn SubgraphResolver,
    temp: i64,
    sp: i64,
) -> Result<i64, String> {
    let mut host = RecordingHost::default();
    let res = exec_with_resolver(
        &art.committed,
        vec![HostArg::I64(temp), HostArg::I64(sp)],
        &mut host,
        resolver,
        DEFAULT_EMBED_FUEL,
    )
    .map_err(|e| format!("eval {}({temp}, {sp}) failed: {e}", art.name))?;
    match res.first() {
        Some(HostResult::I64(v)) => Ok(*v),
        other => Err(format!("unexpected result for {}: {other:?}", art.name)),
    }
}

pub fn export_embed_fixtures(out_dir: &Path) -> Result<String, String> {
    let bundle = build_embed_demo_bundle()?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create '{}': {e}", out_dir.display()))?;

    let mut artifacts_meta = Vec::new();
    for art in bundle.all() {
        let exec_path = out_dir.join(format!("{}.birc", art.name));
        let full_path = out_dir.join(format!("{}.full.birc", art.name));
        fs::write(&exec_path, &art.exec_bytes)
            .map_err(|e| format!("failed to write '{}': {e}", exec_path.display()))?;
        fs::write(&full_path, &art.full_bytes)
            .map_err(|e| format!("failed to write '{}': {e}", full_path.display()))?;
        artifacts_meta.push(FixtureArtifactMeta {
            name: art.name.to_string(),
            hash: art.committed.hash_hex(),
            exec_bytes: art.exec_bytes.len(),
            full_bytes: art.full_bytes.len(),
            effects: format_effect_names(art.committed.derived_effects),
            effects_mask: art.committed.derived_effects.bits(),
        });
    }

    let temps = [20i64, 26, 30, 85];
    let mut golden_duty_v1 = BTreeMap::new();
    let mut golden_duty_v2 = BTreeMap::new();
    for t in temps {
        golden_duty_v1.insert(
            format!("temp_{t}_sp_25"),
            eval_duty_i64(&bundle.compute_duty_v1, &bundle, t, 25)?,
        );
        golden_duty_v2.insert(
            format!("temp_{t}_sp_25"),
            eval_duty_i64(&bundle.compute_duty_v2, &bundle, t, 25)?,
        );
    }

    let mut host = RecordingHost::default();
    let filter_res = exec_with_resolver(
        &bundle.sensor_filter.committed,
        vec![HostArg::I64(42), HostArg::I64(1000)],
        &mut host,
        &bundle,
        DEFAULT_EMBED_FUEL,
    )
    .map_err(|e| format!("sensor_filter failed: {e}"))?;
    let golden_sensor_filter_42_1000 = match filter_res.first() {
        Some(HostResult::I64(v)) => *v,
        other => return Err(format!("unexpected sensor_filter result: {other:?}")),
    };

    let run_tick_duty = |art: &EmbeddedProgramArtifact, temp: i64| -> Result<i64, String> {
        let mut h = RecordingHost {
            clock_ms: 1234,
            ..Default::default()
        };
        h.kv.insert("adc_temp".to_string(), temp);
        h.kv.insert("cfg_setpoint".to_string(), 25);
        let out = exec_with_resolver(
            &art.committed,
            vec![
                HostArg::Cap(ResourceId::Kv),
                HostArg::Cap(ResourceId::Clock),
                HostArg::Cap(ResourceId::Stdout),
            ],
            &mut h,
            &bundle,
            DEFAULT_EMBED_FUEL,
        )
        .map_err(|e| format!("{} failed: {e}", art.name))?;
        match out.get(3) {
            Some(HostResult::I64(v)) => Ok(*v),
            other => Err(format!("unexpected tick output: {other:?}")),
        }
    };

    let meta = FixturesMeta {
        artifacts: artifacts_meta,
        golden_duty_v1,
        golden_duty_v2,
        golden_sensor_filter_42_1000,
        golden_control_tick_v1_85_duty: run_tick_duty(&bundle.control_tick_v1, 85)?,
        golden_control_tick_v2_30_duty: run_tick_duty(&bundle.control_tick_v2, 30)?,
        golden_control_tick_v2_85_duty: run_tick_duty(&bundle.control_tick_v2, 85)?,
    };

    let meta_path = out_dir.join("fixtures_meta.json");
    let json = serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?;
    fs::write(&meta_path, &json)
        .map_err(|e| format!("failed to write '{}': {e}", meta_path.display()))?;
    Ok(json)
}

pub fn run_embed_demo() -> Result<(), String> {
    let bundle = build_embed_demo_bundle()?;

    println!("=== Binaric Phase 5 Embedded (#![no_std] XIP BIRC) Demo ===");
    for art in bundle.all() {
        println!(
            "  {:<16} hash={} exec={}B full={}B effects={:?}",
            art.name,
            &art.committed.hash_hex()[..12],
            art.exec_bytes.len(),
            art.full_bytes.len(),
            format_effect_names(art.committed.derived_effects),
        );
    }

    let tmp_dir = std::env::temp_dir().join(format!("binaric_embed_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;

    // Build XipImages for SliceResolver
    let d1_img = XipImage::validate(&bundle.compute_duty_v1.exec_bytes, EFFECT_PURE)
        .map_err(|e| format!("d1 XIP validate failed: {e}"))?;
    let d2_img = XipImage::validate(&bundle.compute_duty_v2.exec_bytes, EFFECT_PURE)
        .map_err(|e| format!("d2 XIP validate failed: {e}"))?;
    let sf_img = XipImage::validate(&bundle.sensor_filter.exec_bytes, EFFECT_PURE)
        .map_err(|e| format!("sensor_filter XIP validate failed: {e}"))?;
    let callees = [d1_img, d2_img];
    let embed_resolver = SliceResolver(&callees);
    let mut scratch: VmScratch<128, 1024> = VmScratch::new();

    // 4-way verification on pure subgraphs (Interp == std BIRC VM == LLVM 18 ELF == binaric-embed XIP VM)
    for (art, xip_img, cases) in [
        (
            &bundle.compute_duty_v1,
            &d1_img,
            vec![(20i64, 25i64), (26, 25), (30, 25), (85, 25)],
        ),
        (
            &bundle.compute_duty_v2,
            &d2_img,
            vec![(20i64, 25i64), (26, 25), (30, 25), (85, 25)],
        ),
        (
            &bundle.sensor_filter,
            &sf_img,
            vec![(42, 0), (42, 100), (42, 1000)],
        ),
    ] {
        let elf_path = tmp_dir.join(art.name);
        compile_to_native(&art.committed, &bundle, &elf_path).map_err(|e| e.to_string())?;
        let std_img = compile_to_bytecode(&art.committed);

        for (a, b) in cases {
            let mut h1 = RecordingHost::default();
            let r1 = exec_with_resolver(
                &art.committed,
                vec![HostArg::I64(a), HostArg::I64(b)],
                &mut h1,
                &bundle,
                DEFAULT_EMBED_FUEL,
            )
            .map_err(|e| e.to_string())?;

            let mut h2 = RecordingHost::default();
            let r2 = vm_exec(
                &std_img,
                vec![HostArg::I64(a), HostArg::I64(b)],
                &mut h2,
                &bundle,
                DEFAULT_EMBED_FUEL,
            )
            .map_err(|e| format!("{e}"))?;

            let nat = Command::new(&elf_path)
                .args([a.to_string(), b.to_string()])
                .output()
                .map_err(|e| e.to_string())?;
            if !nat.status.success() {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(format!("native {} failed", art.name));
            }
            let r3: i64 = String::from_utf8_lossy(&nat.stdout)
                .trim()
                .parse()
                .map_err(|e| format!("parse native {} output failed: {e}", art.name))?;

            let mut h4 = EmbedHostBridge::default();
            let r4_outs = embed_vm_exec(
                xip_img,
                &[EmbedHostArg::I64(a), EmbedHostArg::I64(b)],
                &mut h4,
                &embed_resolver,
                &mut scratch,
                DEFAULT_EMBED_FUEL,
            )
            .map_err(|e| format!("embed vm_exec {} failed: {e}", art.name))?;
            let r4 = embed_res_to_host(r4_outs.as_slice()[0]);

            if r1[0] != r2[0] || r1[0] != HostResult::I64(r3) || r1[0] != r4 {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(format!(
                    "4-way mismatch on {}({a}, {b}): interp={r1:?} vm={r2:?} elf={r3} embed={r4:?}",
                    art.name
                ));
            }
        }
    }

    // OTA Hot-Swap verification (pure immediate + stateful quiescent boundary + rogue reject)
    let mut ctrl_mgr: OtaSlotManager<2048> =
        OtaSlotManager::new(EFFECT_IO | EFFECT_KV | EFFECT_CLOCK);
    ctrl_mgr
        .install_initial(&bundle.control_tick_v1.exec_bytes)
        .map_err(|e| format!("install_initial failed: {e}"))?;

    let mut host = EmbedHostBridge {
        clock_ms: 5000,
        ..Default::default()
    };
    host.kv.insert("adc_temp".to_string(), 30);
    host.kv.insert("cfg_setpoint".to_string(), 25);

    let tick_args = [
        EmbedHostArg::Cap(binaric_embed::ResourceId::Kv),
        EmbedHostArg::Cap(binaric_embed::ResourceId::Clock),
        EmbedHostArg::Cap(binaric_embed::ResourceId::Stdout),
    ];

    let rep1 = ctrl_mgr
        .exec_frame_with_midframe_ota(
            &tick_args,
            &mut host,
            &embed_resolver,
            &mut scratch,
            DEFAULT_EMBED_FUEL,
            Some(&bundle.control_tick_v2.exec_bytes),
        )
        .map_err(|e| format!("midframe tick failed: {e}"))?;
    let duty_v1 = match rep1.outputs.as_slice()[3] {
        binaric_embed::SummaryVal::I64(v) => v,
        other => return Err(format!("unexpected duty_v1 summary: {other:?}")),
    };
    if !matches!(
        rep1.midframe_ota,
        Some(Ok(OtaApplyOutcome::DeferredUntilQuiescent(_)))
    ) || !rep1.swapped_at_boundary
        || duty_v1 != 50
    {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "quiescent hot-swap check failed: duty={duty_v1} report={rep1:?}"
        ));
    }

    host.clock_ms = 5020;
    let active_v2 = ctrl_mgr
        .active_image()
        .map_err(|e| format!("active_image failed: {e}"))?;
    let outs2 = embed_vm_exec(
        &active_v2,
        &tick_args,
        &mut host,
        &embed_resolver,
        &mut scratch,
        DEFAULT_EMBED_FUEL,
    )
    .map_err(|e| format!("post-swap tick v2 failed: {e}"))?;
    let duty_v2 = match outs2.as_slice()[3] {
        EmbedHostResult::I64(v) => v,
        other => return Err(format!("unexpected duty_v2: {other:?}")),
    };
    if duty_v2 != 60 || host.kv.get("peak_temp").copied() != Some(30) {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "post-swap v2 behavior mismatch: duty={duty_v2} peak_temp={:?}",
            host.kv.get("peak_temp")
        ));
    }

    let rogue_err = ctrl_mgr
        .apply_ota(&bundle.rogue_exfil.exec_bytes)
        .unwrap_err();
    println!("4-Way Pure Match (Interp == Std VM == LLVM 18 ELF == #![no_std] XIP): PASS");
    println!(
        "Quiescent OTA Hot-Swap (v1 duty={duty_v1} -> deferred -> v2 duty={duty_v2}, peak_temp=30): PASS"
    );
    println!("Adversarial Rogue OTA Policy Guard ({rogue_err}): REJECTED (expected)");

    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}

pub fn embed_help() -> String {
    [
        "binaric embed commands:",
        "  binaric embed demo",
        "  binaric embed export <out_dir>",
        "  binaric embed help",
    ]
    .join("\n")
}

pub fn run_embed_cli(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("demo") if args.len() == 1 => run_embed_demo(),
        Some("export") if args.len() == 2 => {
            let json = export_embed_fixtures(Path::new(&args[1]))?;
            println!("{json}");
            Ok(())
        }
        Some("help") | Some("--help") | Some("-h") => {
            println!("{}", embed_help());
            Ok(())
        }
        _ => Err(embed_help()),
    }
}
