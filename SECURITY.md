# Security Policy

## Supported Versions

| Version | Status | Notes |
| :--- | :--- | :--- |
| Latest `0.1+N` release (`main`) | Supported | Distributed via GitHub Releases, Microsoft Store, and Cloudsmith DEB/RPM. |
| Older `0.1+N` releases | Unsupported | Fixes are not backported. Affected builds print a non-blocking `UPDATE REQUIRED` warning via GHSA runtime advisories. |
| `0.1+DEV` source builds | Best-effort | Tracked on `main`; never matched by `affected_before` runtime advisories. |

## Reporting a Vulnerability

Please **do not** open public GitHub Issues or Discussions for unpatched security vulnerabilities.

- **Primary channel:** GitHub Private Vulnerability Reporting at <https://github.com/lpreimesberger/Binaric/security/advisories/new>.

### What to include

- Affected component (`binaric`, `binaric-ui`, `binaric-embed`, or a Canon cell/package).
- Exact version (`binaric --version` / `binaric-ui --version`) and OS/architecture.
- A minimal reproducer (`.sexpr`/`.bnr` and CLI flags, or a 64-hex BLAKE3 `core_hash`).
- The security boundary violated and the expected vs. observed behavior.

### Cryptographic & Agent Reporting (`binaric-msg-v1`)

Reporters and automated security agents may optionally attach a signed `binaric-msg-v1` advisory envelope created with:

```text
binaric advisory create --target <64-hex-core-hash> --severity security|critical \
    --title <title> --description <description> \
    [--witness w.json] [--embed-bundle closure.bnr] \
    --key auditor.bkey.json --seq 1 -o advisory.bmsg.json
```

A deterministic `--witness` replays in both the interpreter and the BIRC VM against in-memory virtual hosts with zero OS, file system, network, environment, or process access (capped at `10,000,000` fuel and `64 MiB` cumulative allocation).

For embargoed cell disclosure directly to a Canon package author who publishes a disclosure KEM key (`binaric bundle keygen --with-disclosure-kem`), seal the signed envelope with `binaric advisory seal` (`binaric-msg-sealed-v1`, ML-KEM-1024 + AES-256-GCM).

See [`CANON_SECURITY.md`](CANON_SECURITY.md) for envelope formats, authorship rules, witness verification, and sealing workflows.

## Scope & Threat Model

### In Scope

- **Capability & sandbox escapes:**
  - `--fs-root` path traversal, symlink, Windows junction, ADS, or Win32 namespace escapes.
  - `--allow-net` `NetPolicy`, CIDR, `lan`, or DNS-rebinding bypasses.
  - `--allow-env` or `--allow-exec` boundary escapes.
  - `binaric-ui` grant-boundary bypasses.
  - `CapLaw` or effect-system bypasses.
- **Cryptography & verification bypasses:**
  - ML-DSA-87 or Ed25519 signature verification bypasses.
  - `.bnr` bundle, BOTA OTA, `binaric-msg-v1` envelope, or TPM 2.0 attestation verification bypasses.
  - Authorship-rule or waiver-validation bypasses.
- **Memory safety & resource limits:**
  - Undefined behavior or memory-safety bugs in `binaric`, `binaric-ui`, `binaric-embed`, the BIRC VM, or native shims (`llvm_shim.c`, `llvm_shim_win.h`).
  - Bypasses of `--fuel` or allocation caps.
- **Canon cell vulnerabilities:**
  - Security or DoS bugs in official Canon packages and apps (such as `bhttpd` and `binaric-*`).

### Out of Scope

- Behavior resulting from explicitly granting broad capabilities (`--fs-root /`, `--allow-net any`, `--allow-exec` invoking untrusted host tools, `--fuel unlimited`).
- Unreleased or locally modified `0.1+DEV` builds.
- Social engineering, phishing, or DoS against third-party GitHub infrastructure.

## How Advisories & Updates Work

### Runtime & Host Advisories (`binaric`, `binaric-ui`, `binaric-embed`)

Runtime vulnerabilities are published as GitHub Security Advisories (GHSA) on `lpreimesberger/Binaric` alongside a patched `0.1+N` release and a signed ```` ```binaric-msg-v1 ```` `runtime_advisory` block (`binaric advisory runtime-create --markdown`).

- Release builds refresh `github:lpreimesberger/Binaric` at most once every 24 hours (with ETag `If-None-Match` caching).
- When running an affected build, tools print a loud, **non-blocking** `UPDATE REQUIRED` banner to stderr pointing to Microsoft Store and GitHub Releases — execution is never refused so older runtimes remain usable if needed.
- Check on demand with `binaric advisory check-runtime --sync`.
- Disable automatic checks with `--offline`, `BINARIC_NO_UPDATE_CHECK=1`, or `CI`.

### Canon Cell & Package Advisories

Cell and package issues are published as GHSA with signed `binaric-msg-v1` `retract` (`binaric pkg retract ... --superseded-by <hash>`) or auditor `advisory` blocks.

- Sync advisories with `binaric advisory sync` (or list `"advisory_sources"` in `binaric.json`).
- Unwaived `security` and `critical` findings are enforced by `project check`, `check --advisories`, `pkg sync --advisories`, `bundle verify --use-advisory-cache`, and `ota verify --advisories`.

## Response & Disclosure Policy

- **Acknowledgment:** Best-effort within **3–5 business days**.
- **Coordinated disclosure:** Target window of **30–90 days**, depending on severity and downstream impact.

### Nonprofit & Bug Bounty Policy

Binaric is supported by **Creative Artistic Technology Camp (CAT Camp)** (<https://github.com/thatcatcamp>), a 501(c)(3) nonprofit organization. We do **not** offer paid bug bounties. With your consent, we credit reporters in published advisories and release notes, or keep reports anonymous on request.
