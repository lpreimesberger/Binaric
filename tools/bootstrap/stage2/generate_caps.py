"""BCT1 cap-name translation for Stage 2."""

from generate import write

SIMPLE = [
    "stdout", "kv", "secret", "clock", "http", "mono", "stdin", "stderr", "log",
    "fs_root", "file", "dns", "net", "net_scoped", "conn", "listener", "public_rng",
    "key_rng", "nonce_counter", "ota", "tls", "sched", "tx", "rx", "env", "proc",
    "child", "args", "keystore", "window", "clipboard", "trust",
]
KEYS = [
    "key:ml_dsa_87", "key:ed25519", "key:aes_256_gcm", "key:hmac_sha256",
    "key:hmac_sha384", "key:hmac_sha512", "key:ml_kem_1024", "key:kdf_secret",
    "key:ecdsa_p384",
]
HW = ["pin", "pwm", "i2c", "spi", "audio", "led", "touch", "display", "dir"]
CARRY = [("conn", 14), ("listener", 15), ("file", 10), ("child", 26), ("tx", 22), ("rx", 23)]


def hx(s: str) -> str:
    return '#x"' + s.encode().hex() + '"'


def emit_cap() -> None:
    parts = [
        "; Translate a BCT1 cap name to canonical cap bytes. %rw < 0 keeps the parsed instance.",
        "(program [] ((%name bytes) (%rw i64)) -> (bool bytes)",
        "  (%false (const bool false))",
        "  (%true (const bool true))",
        '  (%empty (const bytes #x""))',
        "  (%zero (const i64 0))",
    ]
    prev_hit = "%false"
    prev_bytes = "%empty"
    idx = 0

    def add_match(label: str, encoded_hex: str) -> None:
        nonlocal prev_hit, prev_bytes, idx
        parts.append(f"  (%w{idx} (const bytes {hx(label)}))")
        parts.append(f"  (%e{idx} (prim bytes_eq %name %w{idx}))")
        parts.append(f"  ((%h{idx} %o{idx})")
        parts.append(f"    (if %e{idx}")
        parts.append("      (then")
        parts.append(f"        (%by{idx} (const bytes #x\"{encoded_hex}\"))")
        parts.append(f"        (results %true %by{idx}))")
        parts.append("      (else")
        parts.append(f"        (results {prev_hit} {prev_bytes}))))")
        prev_hit = f"%h{idx}"
        prev_bytes = f"%o{idx}"
        idx += 1

    for code, name in enumerate(SIMPLE):
        add_match(name, f"03{code:02x}")
    for param, name in enumerate(KEYS):
        add_match(name, f"0601{param:02x}00")
    for side, fam in (("tx", 11), ("rx", 12)):
        for cname, wire in CARRY:
            add_match(f"{side}:{cname}", f"06{fam:02x}{wire:02x}00")

    parts += [
        "  ((%ok %out)",
        f"    (if {prev_hit}",
        "      (then",
        f"        (results %true {prev_bytes}))",
        "      (else",
        "        (%nlen (prim bytes_len %name))",
        "        (%colon (const i64 58))",
        "        ((%cpos %found)",
        "          (theta ((%i i64 %zero) (%hitc bool %false))",
        "            (%more (prim lt %i %nlen))",
        "            (%miss (prim not %hitc))",
        "            (%go (prim and %more %miss))",
        "            ((%i2 %h2)",
        "              (if %go",
        "                (then",
        "                  ((%okb %by) (prim bytes_at %name %i))",
        "                  (%isc (prim eq %by %colon))",
        "                  ((%n %h)",
        "                    (if %isc",
        "                      (then (results %i %true))",
        "                      (else",
        "                        (%one (const i64 1))",
        "                        (%j (prim add %i %one))",
        "                        (results %j %false))))",
        "                  (results %n %h))",
        "                (else (results %i %hitc))))",
        "            (%more2 (prim lt %i2 %nlen))",
        "            (%miss2 (prim not %h2))",
        "            (%cont (prim and %more2 %miss2))",
        "            (results %cont %i2 %h2)))",
        "        ((%ok %out)",
        "          (if %found",
        "            (then",
        "              ((%fok %fam) (prim bytes_slice %name %zero %cpos))",
        "              (%one (const i64 1))",
        "              (%istart (prim add %cpos %one))",
        "              (%ilen (prim sub %nlen %istart))",
        "              ((%pok %instb) (prim bytes_slice %name %istart %ilen))",
        "              ((%inst %digits)",
        "                (theta ((%v i64 %zero) (%k i64 %zero))",
        "                  (%more (prim lt %k %ilen))",
        "                  ((%v2 %k2)",
        "                    (if %more",
        "                      (then",
        "                        ((%okd %d) (prim bytes_at %instb %k))",
        "                        (%zeroch (const i64 48))",
        "                        (%nine (const i64 57))",
        "                        (%lo (prim lt %d %zeroch))",
        "                        (%hi (prim lt %nine %d))",
        "                        (%bad (prim or %lo %hi))",
        "                        ((%nv)",
        "                          (if %bad",
        "                            (then (results %v))",
        "                            (else",
        "                              (%ten (const i64 10))",
        "                              (%mul (prim mul %v %ten))",
        "                              (%dig (prim sub %d %zeroch))",
        "                              (%sum (prim add %mul %dig))",
        "                              (results %sum))))",
        "                        (%k3 (prim add %k %one))",
        "                        (results %nv %k3))",
        "                      (else (results %v %k))))",
        "                  (%cont (prim lt %k2 %ilen))",
        "                  (results %cont %v2 %k2)))",
        "              (%rwpos (prim lt %zero %rw))",
        "              (%rwz (prim eq %rw %zero))",
        "              (%use (prim or %rwpos %rwz))",
        "              ((%inst2)",
        "                (if %use",
        "                  (then (results %rw))",
        "                  (else (results %inst))))",
        "              (%fam2 (const i64 2))",
    ]
    # Match hardware family names and emit tag 6.
    prev = None
    for n, fam in enumerate(HW):
        family = n + 2
        parts.append(f"              (%hw{n} (const bytes {hx(fam)}))")
        parts.append(f"              (%he{n} (prim bytes_eq %fam %hw{n}))")
        parts.append(f"              ((%hh{n} %ho{n})")
        parts.append(f"                (if %he{n}")
        parts.append("                  (then")
        parts.append("                    (%tag (const bytes #x\"06\"))")
        parts.append(f"                    (%fb (const bytes #x\"{family:02x}\"))")
        parts.append("                    (%b0 (prim bytes_of_u8 %inst2))")
        parts.append("                    (%sh (const i64 8))")
        parts.append("                    (%hi (prim shr_u %inst2 %sh))")
        parts.append("                    (%b1 (prim bytes_of_u8 %hi))")
        parts.append("                    (%p01 (prim bytes_concat %tag %fb))")
        parts.append("                    (%p02 (prim bytes_concat %p01 %b0))")
        parts.append("                    (%enc (prim bytes_concat %p02 %b1))")
        parts.append("                    (results %true %enc))")
        parts.append("                  (else")
        if prev is None:
            parts.append("                    (results %false %empty))))")
        else:
            parts.append(f"                    (results {prev[0]} {prev[1]}))))")
        prev = (f"%hh{n}", f"%ho{n}")
    parts += [
        f"              (results {prev[0]} {prev[1]}))",
        "            (else",
        "              (results %false %empty))))",
        "        (results %ok %out))))",
        "  (results %ok %out))",
    ]
    write("s2_cap", "\n".join(parts))


def emit_caps() -> None:
    emit_cap()
