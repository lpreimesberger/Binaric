# binaric-zip

A pure-Binaric ZIP reader: list and extract members of an in-memory archive
(`bytes`), stored or deflated, with every read bounds-checked and every
extraction verified against the central directory's size and CRC-32. All cells
have `effects = []`; the only bedrock contract used is
`binaric.compress.inflate_raw/1`.

License: MIT OR Apache-2.0.

Catalog summary: *Pure ZIP reader: list and extract stored/deflate members from
bytes, CRC-checked, fail-closed.*

## API

Flags are `bool`; `ok = false` comes with a non-zero `err`, and all other outputs
are then zero or empty.

| Cell | Signature | Meaning |
| :--- | :--- | :--- |
| `zip_le16` | `(bytes b, i64 off) -> (bool ok, i64 v)` | Bounded little-endian u16. |
| `zip_le32` | `(bytes b, i64 off) -> (bool ok, i64 v)` | Bounded little-endian u32. |
| `zip_crc32` | `(bytes data) -> (i64 crc)` | CRC-32 (reflected, `0xEDB88320`, init/xorout `0xFFFFFFFF`). |
| `zip_open` | `(bytes a) -> (bool ok, i64 cd_offset, i64 entry_count, i64 err)` | Validates the EOCD and walks the whole central directory. |
| `zip_entry` | `(bytes a, i64 entry_off) -> (bool ok, bytes name, i64 method, i64 crc32, i64 csize, i64 usize, i64 local_off, i64 flags, i64 next_off, i64 err)` | One central directory record. |
| `zip_find` | `(bytes a, bytes name) -> (bool ok, i64 entry_off, i64 err)` | Exact byte match. Rejects a directory holding that name twice. |
| `zip_extract` | `(bytes a, i64 entry_off, i64 max_out) -> (bool ok, bytes data, i64 err)` | One member, at most `max_out` bytes (`0..=64 MiB`). |

`zip_eocd` and `zip_record` are internal helpers and are not bundle roots.

To list: `zip_open`, then call `zip_entry` `entry_count` times, starting at
`cd_offset` and following `next_off`. `entry_off` must come from one of those or
from `zip_find`. An offset outside the central directory is rejected, but an
offset inside it that is not a record boundary is only checked for the record
signature.

### Error codes

| Code | Meaning |
| ---: | :--- |
| 2 | `zip_find`: no member with that name. |
| 22 | Malformed or out of bounds: bad or missing signature, truncated directory, offset or length past its bound, local header disagreeing with the central one (method, name), payload overlapping the directory, duplicate name, `max_out` out of range, corrupt deflate stream. |
| 27 | Member larger than `max_out` (declared size, or actual inflated output). |
| 38 | `inflate_raw` not available on this host (embedded build without `gzip`). |
| 74 | CRC-32 or size mismatch. |
| 95 | Unsupported: encryption (flag bits 0, 6, 13), patched data (bit 5), methods other than 0 and 8, ZIP64, multi-disk. |

### Behavior to know

- The end record is the signature nearest the end of the file whose comment
  length ends exactly at end of file. Trailing junk is rejected. A comment may
  contain the signature bytes (Python's `zipfile` cannot open such a file).
- Central directory values are authoritative. Local data-descriptor fields
  (flag bit 3) and local sizes/CRC are ignored.
- Archives with data prepended (self-extractors) whose offsets are not adjusted
  are rejected.
- ZIP64 is rejected: any `0xFFFF`/`0xFFFFFFFF` marker or a ZIP64 locator.
- Names are raw bytes; no character set decoding. They are untrusted: sanitize
  before using one as a path (`..`, leading `/`).
- Only `zip_open` and `zip_find` walk the whole directory. `zip_extract` checks
  the one record it is given. Members that share payload bytes are not detected;
  bound the total yourself when extracting many.

## CRC-32 and fuel

`zip_crc32` reads a 256-entry table stored as four 256-byte `bytes` literals
(byte planes of the 32-bit words, 1 KiB in all), one theta iteration per input
byte. Measured on 300 KB (x86-64, release build, whole `binaric run` process):

| CRC variant | BIRC | interp |
| :--- | ---: | ---: |
| table (used) | 0.32 s | 1.66 s |
| bitwise, 8 steps per byte | 0.59 s | 4.03 s |

The default budget of 10,000 is enough only for small archives. Fuel is about
one unit per byte of extracted output, plus one per comment byte for each call
that locates the end record (`zip_open`, `zip_entry`, `zip_find`,
`zip_extract` each scan once), plus a few per directory entry. Extracting a
300 KB member needs about 310,000. Use `--fuel` sized from your `max_out`, or
`--fuel unlimited` for trusted input.

## Running

Build the toolchain first (`cargo build --release --bin binaric` at the repo
root). The store (`.binaric/`) and `build/` are regenerated from the sources and
are gitignored.

```bash
cd packages/binaric-zip
binaric project import-dir src --store .binaric
binaric project import-dir tests --store .binaric
binaric project check binaric.json
binaric project test binaric.json     # small cases, interp and BIRC must agree
binaric project build --all --path binaric.json
```

`bytes` arguments are hex on the command line (`0x<hex>` or `#x"<hex>"`; other
text is taken as UTF-8). There is no `@file` form, and Linux limits one argument
to 128 KiB, so archives over about 64 KiB cannot be passed this way.

```bash
binaric run build/binaric-zip-tests.bnr --root t_data --engine birc --fuel unlimited \
  0x$(od -An -v -tx1 fixtures/multi.zip | tr -d ' \n') 0x$(printf a.txt | od -An -tx1 | tr -d ' \n') 1048576
```

## Tests

- `./run_tests.sh` runs every case in `fixtures/cases.tsv` on BIRC and interp,
  in a temporary copy.
- `cargo test --test pkg_binaric_zip` (repo root) runs the same cases for CI:
  `project test` on interp and BIRC, then the case table on BIRC.
- `python3 fixtures/gen.py` regenerates the fixtures, `manifest.json`,
  `cases.tsv`, `src/zip_crc32.sexpr` and the `tests` array of `binaric.json`
  (Python standard library only). Expected member contents come from Python's
  `zipfile`.

`t_pad_data` exists because the 65535-byte-comment archive is too long for one
argument: the runner passes its first 135 bytes and the cell appends the comment.
The generator asserts that this equals the committed fixture.

## Publishing (maintainer)

Run from `packages/binaric-zip`. Keys are yours; never commit a `*.bkey.json`.

```bash
binaric project import-dir src --store .binaric
binaric project import-dir tests --store .binaric
binaric project test binaric.json
binaric project build lib --path binaric.json          # build/binaric-zip.bnr (unsigned)

binaric bundle sign build/binaric-zip.bnr --key <author.bkey.json>
binaric pkg record build/binaric-zip.bnr --key <author.bkey.json> \
  --name binaric-zip --seq 1 --license "MIT OR Apache-2.0" \
  --copyright "Copyright (c) 2026 Creative Artistic Technology Camp" \
  --manifest binaric.json \
  --summary "Pure ZIP reader: list and extract stored/deflate members from bytes, CRC-checked, fail-closed." \
  -o build/binaric-zip.pkg.json
binaric pkg catalog-add <catalog_dir> --record build/binaric-zip.pkg.json \
  --bundle build/binaric-zip.bnr --catalog-key <catalog.bkey.json> \
  --author-trust <author.bpub.json>
binaric pkg catalog-export <catalog_dir> -o <static_dir>
```
