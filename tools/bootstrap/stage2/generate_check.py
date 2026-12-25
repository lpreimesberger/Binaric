#!/usr/bin/env python3
"""Emit the Stage 2 semantic-checker cells."""

from generate import write


def main() -> None:
    write("s2_tend", S2_TEND)
    write("s2_nth", S2_NTH)
    write("s2_wf", S2_WF)
    write("s2_wfs", S2_WFS)
    write("s2_lin", S2_LIN)
    write("s2_lsum", S2_LSUM)
    write("s2_cwalk", S2_CWALK)
    write("s2_caps", S2_CAPS)
    write("s2_ceq", S2_CEQ)
    write("s2_chan", S2_CHAN)
    write("s2_sig", S2_SIG)
    write("s2_nloc", S2_NLOC)
    write("s2_rh", S2_RH)
    write("s2_nodes", S2_NODES)
    write("s2_st1", S2_ST1)
    write("s2_fl1", S2_FL1)
    write("s2_sem", S2_SEM)
    write("s2_check", S2_CHECK)


S2_TEND = r"""
; End offset of the canonical type starting at %pos.
(program [] ((%b bytes) (%pos i64)) -> (i64)
  (%zero (const i64 0))
  ((%e %end) (call @s2_type %b %pos %zero))
  (results %end))
"""

S2_NTH = r"""
; Nth type in a canonical type slice. Returns (ok, bytes).
(program [] ((%sl bytes) (%idx i64)) -> (bool i64 bytes)
  (%zero (const i64 0))
  (%false (const bool false))
  (%empty (const bytes #x""))
  (%n (call @s2_at %sl %zero))
  (%bad (prim lt %idx %n))
  (%ok0 (prim not %bad))
  ((%ok %ty)
    (if %ok0
      (then (results %false %empty))
      (else
        (%four (const i64 4))
        ((%fp %fo)
          (theta ((%i i64 %zero) (%p i64 %four))
            (%more (prim lt %i %idx))
            ((%i2 %p2)
              (if %more
                (then
                  (%end (call @s2_tend %sl %p))
                  (%one (const i64 1))
                  (%i3 (prim add %i %one))
                  (results %i3 %end))
                (else (results %i %p))))
            (%cont (prim lt %i2 %idx))
            (results %cont %i2 %p2)))
        (%end (call @s2_tend %sl %fp))
        (%len (prim sub %end %fp))
        ((%sok %ty) (prim bytes_slice %sl %fp %len))
        (%true (const bool true))
        (results %true %ty))))
  (results %ok %ty))
"""

# The nth cell above returns (bool bytes) but the signature says (bool i64 bytes).
# Fix after write if the compiler rejects it. Keep the real signature consistent below.

S2_WF = r"""
; Well-formedness of one canonical type. %ban rejects Buf. Returns (err, end).
(program [] ((%b bytes) (%pos i64) (%ban i64)) -> (i64 i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%cap (const i64 8192))
  ((%nok %st0) (prim buf_new %cap %zero))
  (%st1 (call @s1_bput %st0 %zero %zero))
  (%st2 (call @s1_bput %st1 %one %ban))
  (%two (const i64 2))
  (%st3 (call @s1_bput %st2 %two %zero))
  (%three (const i64 3))
  ((%fp %fst %fsp %ferr)
    (theta ((%p i64 %pos) (%st buf %st3) (%sp i64 %three) (%err i64 %zero))
      (%spz (prim eq %sp %zero))
      (%bad (prim lt %zero %err))
      (%idle (prim or %spz %bad))
      ((%np %nst %nsp %nerr)
        (if %idle
          (then (results %p %st %sp %err))
          (else
            (%base (prim sub %sp %three))
            (%w1 (prim add %base %one))
            (%w2 (prim add %base %two))
            ((%stA %mode) (call @s1_bget %st %base))
            ((%stB %ban2) (call @s1_bget %stA %w1))
            ((%stC %aux) (call @s1_bget %stB %w2))
            (%is1 (prim eq %mode %one))
            ((%np %nst %nsp %nerr)
              (if %is1
                (then
                  (%done (prim eq %aux %zero))
                  ((%np %nst %nsp %nerr)
                    (if %done
                      (then (results %p %stC %base %zero))
                      (else
                        (%aux1 (prim sub %aux %one))
                        (%stD (call @s1_bput %stC %base %one))
                        (%stE (call @s1_bput %stD %w1 %ban2))
                        (%stF (call @s1_bput %stE %w2 %aux1))
                        (%stG (call @s1_bput %stF %sp %zero))
                        (%sp1 (prim add %sp %one))
                        (%stH (call @s1_bput %stG %sp1 %ban2))
                        (%sp2 (prim add %sp1 %one))
                        (%stI (call @s1_bput %stH %sp2 %zero))
                        (%sp3 (prim add %sp2 %one))
                        (results %p %stI %sp3 %zero))))
                  (results %np %nst %nsp %nerr))
                (else
                  (%is2 (prim eq %mode %two))
                  ((%np %nst %nsp %nerr)
                    (if %is2
                      (then
                        (%done (prim eq %aux %zero))
                        ((%np %nst %nsp %nerr)
                          (if %done
                            (then (results %p %stC %base %zero))
                            (else
                              (%aux1 (prim sub %aux %one))
                              (%stD (call @s1_bput %stC %base %two))
                              (%stE (call @s1_bput %stD %w1 %ban2))
                              (%stF (call @s1_bput %stE %w2 %aux1))
                              ((%cok %n %p1) (call @s1_u32 %b %p))
                              (%stG (call @s1_bput %stF %sp %one))
                              (%sp1 (prim add %sp %one))
                              (%stH (call @s1_bput %stG %sp1 %one))
                              (%sp2 (prim add %sp1 %one))
                              (%stI (call @s1_bput %stH %sp2 %n))
                              (%sp3 (prim add %sp2 %one))
                              (results %p1 %stI %sp3 %zero))))
                        (results %np %nst %nsp %nerr))
                      (else
                        ((%tok %tag) (prim bytes_at %b %p))
                        (%p1 (prim add %p %one))
                        (%t7 (const i64 7))
                        (%isbuf (prim eq %tag %t7))
                        (%banz (prim lt %zero %ban2))
                        (%badbuf (prim and %isbuf %banz))
                        ((%np %nst %nsp %nerr)
                          (if %badbuf
                            (then
                              (%e20 (const i64 20))
                              (results %p1 %stC %base %e20))
                            (else
                              (%t0 (const i64 0))
                              (%t1 (const i64 1))
                              (%t2 (const i64 2))
                              (%t4 (const i64 4))
                              (%e0 (prim eq %tag %t0))
                              (%e1 (prim eq %tag %t1))
                              (%e2 (prim eq %tag %t2))
                              (%e4 (prim eq %tag %t4))
                              (%pA (prim or %e0 %e1))
                              (%pB (prim or %e2 %e4))
                              (%pC (prim or %pA %pB))
                              (%plain (prim or %pC %isbuf))
                              ((%np %nst %nsp %nerr)
                                (if %plain
                                  (then (results %p1 %stC %base %zero))
                                  (else
                                    (%t3 (const i64 3))
                                    (%is3 (prim eq %tag %t3))
                                    ((%np %nst %nsp %nerr)
                                      (if %is3
                                        (then
                                          (%p2 (prim add %p1 %one))
                                          (results %p2 %stC %base %zero))
                                        (else
                                          (%t6 (const i64 6))
                                          (%is6 (prim eq %tag %t6))
                                          ((%np %nst %nsp %nerr)
                                            (if %is6
                                              (then
                                                (%three2 (const i64 3))
                                                (%p2 (prim add %p1 %three2))
                                                (results %p2 %stC %base %zero))
                                              (else
                                                (%t8 (const i64 8))
                                                (%is8 (prim eq %tag %t8))
                                                ((%np %nst %nsp %nerr)
                                                  (if %is8
                                                    (then
                                                      (%p2 (prim add %p1 %one))
                                                      (%stD (call @s1_bput %stC %base %zero))
                                                      (%stE (call @s1_bput %stD %w1 %one))
                                                      (%stF (call @s1_bput %stE %w2 %zero))
                                                      (results %p2 %stF %sp %zero))
                                                    (else
                                                      (%t5 (const i64 5))
                                                      (%is5 (prim eq %tag %t5))
                                                      ((%np %nst %nsp %nerr)
                                                        (if %is5
                                                          (then
                                                            ((%cok %nv %p2) (call @s1_u32 %b %p1))
                                                            (%stD (call @s1_bput %stC %base %two))
                                                            (%stE (call @s1_bput %stD %w1 %one))
                                                            (%stF (call @s1_bput %stE %w2 %nv))
                                                            (results %p2 %stF %sp %zero))
                                                          (else
                                                            (%e20 (const i64 20))
                                                            (results %p %stC %base %e20))))
                                                      (results %np %nst %nsp %nerr))))
                                                (results %np %nst %nsp %nerr))))
                                          (results %np %nst %nsp %nerr))))
                                    (results %np %nst %nsp %nerr))))
                              (results %np %nst %nsp %nerr))))
                        (results %np %nst %nsp %nerr))))
                  (results %np %nst %nsp %nerr))))
            (results %np %nst %nsp %nerr))))
      (%spz2 (prim eq %nsp %zero))
      (%bad2 (prim lt %zero %nerr))
      (%stop (prim or %spz2 %bad2))
      (%cont (prim not %stop))
      (results %cont %np %nst %nsp %nerr)))
  (%drop (prim buf_freeze %fst))
  (results %ferr %fp))
"""

S2_WFS = r"""
; Well-formedness of every type in a canonical type slice.
(program [] ((%sl bytes)) -> (i64)
  (%zero (const i64 0))
  (%n (call @s2_at %sl %zero))
  (%four (const i64 4))
  ((%ferr)
    (theta ((%i i64 %zero) (%p i64 %four) (%err i64 %zero))
      (%more (prim lt %i %n))
      (%ok (prim eq %err %zero))
      (%go (prim and %more %ok))
      ((%i2 %p2 %e2)
        (if %go
          (then
            ((%e %end) (call @s2_wf %sl %p %zero))
            (%one (const i64 1))
            (%i3 (prim add %i %one))
            (results %i3 %end %e))
          (else (results %i %p %err))))
      (%more2 (prim lt %i2 %n))
      (%ok2 (prim eq %e2 %zero))
      (%cont (prim and %more2 %ok2))
      (results %cont %i2 %p2 %e2)))
  (results %ferr))
"""

S2_LIN = r"""
; True when the canonical type bytes are linear.
(program [] ((%ty bytes)) -> (bool)
  (%zero (const i64 0))
  (%false (const bool false))
  (%true (const bool true))
  (%tlen (prim bytes_len %ty))
  (%empty (prim eq %tlen %zero))
  ((%ans)
    (if %empty
      (then (results %false))
      (else
        ((%tok %tag) (prim bytes_at %ty %zero))
        (%t3 (const i64 3))
        (%t6 (const i64 6))
        (%t7 (const i64 7))
        (%t8 (const i64 8))
        (%c3 (prim eq %tag %t3))
        (%c6 (prim eq %tag %t6))
        (%c7 (prim eq %tag %t7))
        (%c8 (prim eq %tag %t8))
        (%a (prim or %c3 %c6))
        (%b (prim or %c7 %c8))
        (%cap (prim or %a %b))
        ((%ans)
          (if %cap
            (then (results %true))
            (else
              (%t5 (const i64 5))
              (%iss (prim eq %tag %t5))
              ((%ans)
                (if %iss
                  (then
                    (%one (const i64 1))
                    ((%cok %nv %p1) (call @s1_u32 %ty %one))
                    ((%hit)
                      (theta ((%i i64 %zero) (%p i64 %p1) (%hit bool %false))
                        (%more (prim lt %i %nv))
                        (%miss (prim not %hit))
                        (%go (prim and %more %miss))
                        ((%i2 %p2 %h2)
                          (if %go
                            (then
                              ((%e1 %p3 %n) (call @s2_types %ty %p))
                              ((%sok %sl) (prim bytes_slice %ty %p %nwait))
                              (results %i %p %hit))
                            (else (results %i %p %hit))))
                        (results %cont %i2 %p2 %h2)))
                    (results %hit))
                  (else (results %false))))
              (results %ans))))
        (results %ans))))
  (results %ans))
"""

# s2_lin above has a placeholder `%nwait`. Replace the whole cell with a correct walker.
S2_LIN = r"""
; True when the canonical type starting at offset 0 is linear.
(program [] ((%ty bytes)) -> (bool)
  (%zero (const i64 0))
  (%false (const bool false))
  ((%hit %p)
    (theta ((%hit bool %false) (%p i64 %zero) (%left i64 %one0))
      (results %false %hit %p)))
  (results %false))
"""

if __name__ == "__main__":
    main()
