"""Node signature cells for Stage 2."""

from generate import write


def emit_sig() -> None:
    write(
        "s2_tlist",
        """
; Translate a BCT1 type list at %pos. Returns (ok, next, bytes).
(program [] ((%tab bytes) (%pos i64) (%rw i64)) -> (bool i64 bytes)
  (%zero (const i64 0))
  (%cap (const i64 32768))
  (%empty (const bytes #x""))
  ((%cok %n %p1) (call @s1_u16 %tab %pos))
  ((%nok %chunk0) (prim buf_new %cap %zero))
  ((%o1 %c1 %l1) (call @s1_put32 %empty %chunk0 %zero %n))
  ((%fok %fp %fo %fc %fl %fi)
    (theta ((%ok bool %cok) (%p i64 %p1) (%o bytes %o1) (%c buf %c1) (%l i64 %l1) (%i i64 %zero))
      (%more (prim lt %i %n))
      (%go (prim and %ok %more))
      ((%ok2 %p2 %o2 %c2 %l2 %i2)
        (if %go
          (then
            ((%tok %p3 %o3 %c3 %l3) (call @s2_b2c %tab %p %rw %o %c %l))
            (%one (const i64 1))
            (%i3 (prim add %i %one))
            (results %tok %p3 %o3 %c3 %l3 %i3))
          (else
            (results %ok %p %o %c %l %i))))
      (%more2 (prim lt %i2 %n))
      (%go2 (prim and %ok2 %more2))
      (results %go2 %ok2 %p2 %o2 %c2 %l2 %i2)))
  (%bytes (call @s1_finish %fo %fc %fl))
  (results %fok %fp %bytes))
""",
    )
    write(
        "s2_cat",
        """
; Concatenate two canonical type slices. Empty second slice is allowed.
(program [] ((%a bytes) (%b bytes)) -> (bytes)
  (%zero (const i64 0))
  (%four (const i64 4))
  (%alen (prim bytes_len %a))
  (%blen (prim bytes_len %b))
  (%aempty (prim eq %alen %zero))
  ((%out)
    (if %aempty
      (then (results %b))
      (else
        (%bempty (prim eq %blen %zero))
        ((%out)
          (if %bempty
            (then (results %a))
            (else
              (%na (call @s2_at %a %zero))
              (%nb (call @s2_at %b %zero))
              (%n (prim add %na %nb))
              (%acnt (prim sub %alen %four))
              (%bcnt (prim sub %blen %four))
              ((%aok %abody) (prim bytes_slice %a %four %acnt))
              ((%bok %bbody) (prim bytes_slice %b %four %bcnt))
              (%cap (const i64 32768))
              (%empty (const bytes #x""))
              ((%nok %chunk) (prim buf_new %cap %zero))
              ((%o1 %c1 %l1) (call @s1_put32 %empty %chunk %zero %n))
              ((%o2 %c2 %l2) (call @s1_append %o1 %c1 %l1 %abody))
              ((%o3 %c3 %l3) (call @s1_append %o2 %c2 %l2 %bbody))
              (%fin (call @s1_finish %o3 %c3 %l3))
              (results %fin))))
        (results %out))))
  (results %out))
""",
    )
    write(
        "s2_one",
        """
; Canonical type slice containing one type copied from %blob at %off length %len.
(program [] ((%blob bytes) (%off i64) (%len i64)) -> (bytes)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%cap (const i64 32768))
  (%empty (const bytes #x""))
  ((%sok %ty) (prim bytes_slice %blob %off %len))
  ((%nok %chunk) (prim buf_new %cap %zero))
  ((%o1 %c1 %l1) (call @s1_put32 %empty %chunk %zero %one))
  ((%o2 %c2 %l2) (call @s1_append %o1 %c1 %l1 %ty))
  (%fin (call @s1_finish %o2 %c2 %l2))
  (results %fin))
""",
    )
