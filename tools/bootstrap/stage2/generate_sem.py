"""Semantic-pass cells for the Stage 2 checker."""

from generate import Region, finish, program, write


def emit_skip() -> None:
    write(
        "s2_skip",
        """
; Skip one already-validated region. Returns the end offset.
(program [] ((%blob bytes) (%pos i64) (%contracts bytes) (%known i64)) -> (i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%cap (const i64 8192))
  ((%nok %st0) (prim buf_new %cap %zero))
  ; frame: phase, rank, ncount, kids. phase 0 header, 1 node, 2 kids, 3 inputs, 4 results.
  (%st1 (call @s1_fput %st0 %zero %zero %zero))
  ((%fp %fst %fsp)
    (theta ((%p i64 %pos) (%st buf %st1) (%sp i64 %one))
      (%fi (prim sub %sp %one))
      (%w0 (const i64 0))
      ((%stA %phase) (call @s1_fget %st %fi %w0))
      (%w1 (const i64 1))
      ((%stB %rank) (call @s1_fget %stA %fi %w1))
      (%w2 (const i64 2))
      ((%stC %ncount) (call @s1_fget %stB %fi %w2))
      (%w3 (const i64 3))
      ((%stD %kids) (call @s1_fget %stC %fi %w3))
      (%is0 (prim eq %phase %zero))
      ((%np %nst %nsp)
        (if %is0
          (then
            ((%e1 %p1 %na) (call @s2_types %blob %p))
            ((%e2 %p2 %nr) (call @s2_types %blob %p1))
            ((%cok %nc %p3) (call @s1_u32 %blob %p2))
            (%stE (call @s1_fput %stD %fi %w0 %one))
            (%stF (call @s1_fput %stE %fi %w2 %nc))
            (%stG (call @s1_fput %stF %fi %w1 %zero))
            (results %p3 %stG %sp))
          (else
            (%is1 (prim eq %phase %one))
            ((%np %nst %nsp)
              (if %is1
                (then
                  (%done (prim eq %rank %ncount))
                  ((%np %nst %nsp)
                    (if %done
                      (then
                        (%four (const i64 4))
                        (%stE (call @s1_fput %stD %fi %w0 %four))
                        (results %p %stE %sp))
                      (else
                        ((%e %p1 %kind %kids2) (call @s2_pay %blob %p %contracts %known))
                        (%two (const i64 2))
                        (%stE (call @s1_fput %stD %fi %w0 %two))
                        (%stF (call @s1_fput %stE %fi %w3 %kids2))
                        (results %p1 %stF %sp))))
                  (results %np %nst %nsp))
                (else
                  (%two (const i64 2))
                  (%is2 (prim eq %phase %two))
                  ((%np %nst %nsp)
                    (if %is2
                      (then
                        (%more (prim lt %zero %kids))
                        ((%np %nst %nsp)
                          (if %more
                            (then
                              (%k1 (prim sub %kids %one))
                              (%stE (call @s1_fput %stD %fi %w3 %k1))
                              (%stF (call @s1_fput %stE %sp %w0 %zero))
                              (%stG (call @s1_fput %stF %sp %w1 %zero))
                              (%stH (call @s1_fput %stG %sp %w2 %zero))
                              (%stI (call @s1_fput %stH %sp %w3 %zero))
                              (%sp1 (prim add %sp %one))
                              (results %p %stI %sp1))
                            (else
                              (%three (const i64 3))
                              (%stE (call @s1_fput %stD %fi %w0 %three))
                              (results %p %stE %sp))))
                        (results %np %nst %nsp))
                      (else
                        (%three (const i64 3))
                        (%is3 (prim eq %phase %three))
                        ((%np %nst %nsp)
                          (if %is3
                            (then
                              ((%cok %ic %p1) (call @s1_u32 %blob %p))
                              (%bytes (prim mul %ic %three))
                              ; 14-byte edges
                              (%fourteen (const i64 14))
                              (%span (prim mul %ic %fourteen))
                              (%p2 (prim add %p1 %span))
                              (%rank1 (prim add %rank %one))
                              (%stE (call @s1_fput %stD %fi %w1 %rank1))
                              (%stF (call @s1_fput %stE %fi %w0 %one))
                              (results %p2 %stF %sp))
                            (else
                              ((%cok %rc %p1) (call @s1_u32 %blob %p))
                              (%fourteen (const i64 14))
                              (%span (prim mul %rc %fourteen))
                              (%p2 (prim add %p1 %span))
                              (%sp1 (prim sub %sp %one))
                              (results %p2 %stD %sp1))))
                        (results %np %nst %nsp))))
                  (results %np %nst %nsp))))
            (results %np %nst %nsp))))
      (%spz (prim eq %nsp %zero))
      (%cont (prim not %spz))
      (results %cont %np %nst %nsp)))
  (%drop (prim buf_freeze %fst))
  (results %fp))
""",
    )


def emit_check_stub() -> None:
    # Temporary entry: decode only, so the oracle can be wired before semantics land.
    write(
        "s2_check",
        """
(program [] ((%blob bytes) (%contracts bytes)) -> (bool i64 i64)
  (%zero (const i64 0))
  (%known0 (call @s1_mask %contracts))
  (%badmask (prim lt %known0 %zero))
  (%known (prim bitor %known0 %zero))
  (%blen (prim bytes_len %blob))
  (%k19 (const i64 19))
  (%short (prim lt %blen %k19))
  ((%ok %err %eff)
    (if %badmask
      (then
        (%f (const bool false))
        (%e2 (const i64 2))
        (results %f %e2 %zero))
      (else
        ((%ok %err %eff)
          (if %short
            (then
              (%f (const bool false))
              (%e1 (const i64 1))
              (results %f %e1 %zero))
            (else
              (%tok (const i64 0))
              ((%sok %tag) (prim bytes_slice %blob %tok %k19))
              (%want (const bytes #x"62696e617269632d67726170682d76302e3133"))
              (%match (prim bytes_eq %tag %want))
              ((%ok %err %eff)
                (if %match
                  (then
                    ((%eok %bits %p1) (call @s1_u64 %blob %k19))
                    ((%ok %err %eff)
                      (if %eok
                        (then
                          (%bok (call @s1_bits_ok %bits %known))
                          ((%ok %err %eff)
                            (if %bok
                              (then
                                (%k27 (const i64 27))
                                ((%re %rp %starts) (call @s2_walk %blob %k27 %contracts %known))
                                (%rbad (prim lt %zero %re))
                                ((%ok %err %eff)
                                  (if %rbad
                                    (then
                                      (%f (const bool false))
                                      (results %f %re %zero))
                                    (else
                                      (%same (prim eq %rp %blen))
                                      ((%ok %err %eff)
                                        (if %same
                                          (then
                                            (%t (const bool true))
                                            (results %t %zero %bits))
                                          (else
                                            (%f (const bool false))
                                            (%e4 (const i64 4))
                                            (results %f %e4 %zero))))
                                      (results %ok %err %eff))))
                                (results %ok %err %eff))
                              (else
                                (%f (const bool false))
                                (%e2 (const i64 2))
                                (results %f %e2 %zero))))
                          (results %ok %err %eff))
                        (else
                          (%f (const bool false))
                          (%e3 (const i64 3))
                          (results %f %e3 %zero))))
                    (results %ok %err %eff))
                  (else
                    (%f (const bool false))
                    (%e1 (const i64 1))
                    (results %f %e1 %zero))))
              (results %ok %err %eff))))
        (results %ok %err %eff))))
  (results %ok %err %eff))
""",
    )


def emit_find() -> None:
    write(
        "s2_find",
        """
; Find a BCT1 entry. mode 0 matches kind+id, mode 1 matches kind 3 wire code or kind 2 op index.
(program [] ((%tab bytes) (%mode i64) (%kind i64) (%id bytes) (%code i64)) -> (bool i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%k4 (const i64 4))
  (%false (const bool false))
  ((%cok %count %p0) (call @s1_u32 %tab %k4))
  ((%found %at)
    (if %cok
      (then
        ((%ff %fp %fi %fa)
          (theta ((%hit bool %false) (%p i64 %p0) (%i i64 %zero) (%at i64 %zero))
            (%more (prim lt %i %count))
            (%miss (prim not %hit))
            (%go (prim and %more %miss))
            ((%hit2 %p2 %i2 %at2)
              (if %go
                (then
                  ((%eok %elen %ep) (call @s1_u32 %tab %p))
                  (%pend (prim add %ep %elen))
                  (%i3 (prim add %i %one))
                  ((%hit3 %at3)
                    (if %eok
                      (then
                        ((%kok %k) (prim bytes_at %tab %ep))
                        (%samek (prim eq %k %kind))
                        ((%h %a)
                          (if %samek
                            (then
                              (%body (prim add %ep %one))
                              ((%sok %sp) (call @s1_bstr %tab %body))
                              ((%nok %np) (call @s1_bstr %tab %sp))
                              (%m0 (prim eq %mode %zero))
                              ((%h2 %a2)
                                (if %m0
                                  (then
                                    ((%iok %ilen %ip) (call @s1_u16 %tab %body))
                                    ((%sok2 %idb) (prim bytes_slice %tab %ip %ilen))
                                    (%eq (prim bytes_eq %idb %id))
                                    ((%h3 %a3)
                                      (if %eq
                                        (then
                                          (%t (const bool true))
                                          (results %t %ep))
                                        (else
                                          (%f (const bool false))
                                          (results %f %zero))))
                                    (results %h3 %a3))
                                  (else
                                    (%k3 (const i64 3))
                                    (%is3 (prim eq %kind %k3))
                                    ((%h3 %a3)
                                      (if %is3
                                        (then
                                          ((%cok2 %codeb) (prim bytes_at %tab %np))
                                          (%eq (prim eq %codeb %code))
                                          ((%h4 %a4)
                                            (if %eq
                                              (then
                                                (%t (const bool true))
                                                (results %t %ep))
                                              (else
                                                (%f (const bool false))
                                                (results %f %zero))))
                                          (results %h4 %a4))
                                        (else
                                          ((%lok %lp) (call @s1_bstr %tab %np))
                                          ((%opok %opb) (prim bytes_at %tab %lp))
                                          (%eq (prim eq %opb %code))
                                          ((%h4 %a4)
                                            (if %eq
                                              (then
                                                (%t (const bool true))
                                                (results %t %ep))
                                              (else
                                                (%f (const bool false))
                                                (results %f %zero))))
                                          (results %h4 %a4))))
                                    (results %h3 %a3))))
                              (results %h2 %a2))
                            (else
                              (%f (const bool false))
                              (results %f %zero))))
                        (results %h %a))
                      (else
                        (%f (const bool false))
                        (results %f %zero))))
                  (results %hit3 %pend %i3 %at3))
                (else
                  (results %hit %p %i %at))))
            (%more2 (prim lt %i2 %count))
            (%miss2 (prim not %hit2))
            (%cont (prim and %more2 %miss2))
            (results %cont %hit2 %p2 %i2 %at2)))
        (results %ff %fa))
      (else
        (%f (const bool false))
        (results %f %zero))))
  (results %found %at))
""",
    )


def emit_sem() -> None:
    emit_skip()
    emit_find()
    emit_check_stub()
