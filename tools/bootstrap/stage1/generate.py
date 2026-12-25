#!/usr/bin/env python3
"""Emit Stage 1 pure-Binaric verifier cells under tools/bootstrap/stage1/."""

from pathlib import Path

OUT = Path(__file__).resolve().parent


def write(name: str, text: str) -> None:
    path = OUT / f"{name}.sexpr"
    path.write_text(text.strip() + "\n", encoding="utf-8")
    print(f"wrote {path.name} ({path.stat().st_size} bytes)")


def cell_uint(width: int, nbytes: int) -> None:
    lines = [
        "(program [] ((%b bytes) (%pos i64)) -> (bool i64 i64)",
        "  (%len (prim bytes_len %b))",
        "  (%rem (prim sub %len %pos))",
        f"  (%need (const i64 {nbytes}))",
        "  (%zero (const i64 0))",
        "  (%neg (prim lt %pos %zero))",
        "  (%short (prim lt %rem %need))",
        "  (%bad (prim or %neg %short))",
        "  ((%ok %val %npos)",
        "    (if %bad",
        "      (then",
        "        (%f (const bool false))",
        "        (%z (const i64 0))",
        "        (results %f %z %pos))",
        "      (else",
    ]
    acc = None
    for i in range(nbytes):
        lines.append(f"        (%o{i} (const i64 {i}))")
        lines.append(f"        (%p{i} (prim add %pos %o{i}))")
        lines.append(f"        ((%aok{i} %by{i}) (prim bytes_at %b %p{i}))")
        if i == 0:
            acc = f"%by{i}"
        else:
            lines.append(f"        (%sh{i} (const i64 {8 * i}))")
            lines.append(f"        (%sl{i} (prim shl %by{i} %sh{i}))")
            lines.append(f"        (%or{i} (prim bitor {acc} %sl{i}))")
            acc = f"%or{i}"
    lines += [
        "        (%t (const bool true))",
        "        (%np (prim add %pos %need))",
        f"        (results %t {acc} %np))))",
        "  (results %ok %val %npos))",
    ]
    write(f"s1_u{width}", "\n".join(lines))


def cell_slice() -> None:
    write(
        "s1_slice",
        """
(program [] ((%b bytes) (%pos i64) (%n i64)) -> (bool bytes i64)
  (%len (prim bytes_len %b))
  (%zero (const i64 0))
  (%negp (prim lt %pos %zero))
  (%negn (prim lt %n %zero))
  (%end (prim add %pos %n))
  (%over (prim lt %len %end))
  (%bad0 (prim or %negp %negn))
  (%bad (prim or %bad0 %over))
  ((%ok %out %npos)
    (if %bad
      (then
        (%f (const bool false))
        (%e (const bytes #x""))
        (results %f %e %pos))
      (else
        ((%sok %sl) (prim bytes_slice %b %pos %n))
        (%np (prim add %pos %n))
        (results %sok %sl %np))))
  (results %ok %out %npos))
""",
    )


def cell_append() -> None:
    write(
        "s1_append",
        """
(program [] ((%out bytes) (%chunk buf) (%clen i64) (%piece bytes)) -> (bytes buf i64)
  (%plen (prim bytes_len %piece))
  (%zero (const i64 0))
  (%cap (const i64 32768))
  ((%fout %fchunk %fclen %foff)
    (theta ((%to bytes %out) (%tc buf %chunk) (%tl i64 %clen) (%off i64 %zero))
      (%left (prim sub %plen %off))
      (%more (prim lt %zero %left))
      ((%nto %ntc %ntl %noff)
        (if %more
          (then
            (%space (prim sub %cap %tl))
            (%fits (prim lt %left %space))
            (%take
              (if %fits
                (then (results %left))
                (else (results %space))))
            ((%sok %part) (prim bytes_slice %piece %off %take))
            ((%tc1 %wok) (prim buf_write %tc %tl %part))
            (%tl1 (prim add %tl %take))
            (%full (prim eq %tl1 %cap))
            ((%to2 %tc2 %tl2)
              (if %full
                (then
                  (%frozen (prim buf_freeze %tc1))
                  (%joined (prim bytes_concat %to %frozen))
                  ((%nok %fresh) (prim buf_new %cap %zero))
                  (results %joined %fresh %zero))
                (else
                  (results %to %tc1 %tl1))))
            (%off2 (prim add %off %take))
            (results %to2 %tc2 %tl2 %off2))
          (else
            (results %to %tc %tl %off))))
      (%left2 (prim sub %plen %noff))
      (%cont (prim lt %zero %left2))
      (results %cont %nto %ntc %ntl %noff)))
  (results %fout %fchunk %fclen))
""",
    )


def cell_puts() -> None:
    write(
        "s1_put8",
        """
(program [] ((%out bytes) (%chunk buf) (%clen i64) (%v i64)) -> (bytes buf i64)
  (%byte (prim bytes_of_u8 %v))
  ((%out2 %chunk2 %clen2) (call @s1_append %out %chunk %clen %byte))
  (results %out2 %chunk2 %clen2))
""",
    )
    for width, nbytes in ((16, 2), (32, 4), (64, 8)):
        lines = [
            "(program [] ((%out bytes) (%chunk buf) (%clen i64) (%v i64)) -> (bytes buf i64)"
        ]
        cur = ("%out", "%chunk", "%clen")
        for i in range(nbytes):
            src = "%v"
            if i:
                lines.append(f"  (%sh{i} (const i64 {8 * i}))")
                lines.append(f"  (%sr{i} (prim shr_u %v %sh{i}))")
                src = f"%sr{i}"
            lines.append(f"  (%by{i} (prim bytes_of_u8 {src}))")
            lines.append(
                f"  ((%o{i} %c{i} %l{i}) (call @s1_append {cur[0]} {cur[1]} {cur[2]} %by{i}))"
            )
            cur = (f"%o{i}", f"%c{i}", f"%l{i}")
        lines.append(f"  (results {cur[0]} {cur[1]} {cur[2]}))")
        write(f"s1_put{width}", "\n".join(lines))


def cell_finish() -> None:
    write(
        "s1_finish",
        """
(program [] ((%out bytes) (%chunk buf) (%clen i64)) -> (bytes)
  (%zero (const i64 0))
  (%empty (prim eq %clen %zero))
  (%done
    (if %empty
      (then
        (%drop (prim buf_freeze %chunk))
        (results %out))
      (else
        ((%chunk2 %rok %tail) (prim buf_read %chunk %zero %clen))
        (%drop2 (prim buf_freeze %chunk2))
        (%joined (prim bytes_concat %out %tail))
        (results %joined))))
  (results %done))
""",
    )


def cell_utf8() -> None:
    write(
        "s1_utf8",
        """
(program [] ((%b bytes)) -> (bool)
  ((%ok %s) (prim str_from_bytes %b))
  (results %ok))
""",
    )


def cell_bits() -> None:
    write(
        "s1_bits_ok",
        """
(program [] ((%bits i64) (%known i64)) -> (bool)
  (%inv (prim bitnot %known))
  (%extra (prim bitand %bits %inv))
  (%zero (const i64 0))
  (%ok (prim eq %extra %zero))
  (results %ok))
""",
    )


def main() -> None:
    cell_uint(8, 1)
    cell_uint(16, 2)
    cell_uint(32, 4)
    cell_uint(64, 8)
    cell_slice()
    cell_append()
    cell_puts()
    cell_finish()
    cell_utf8()
    cell_bits()


if __name__ == "__main__":
    main()
