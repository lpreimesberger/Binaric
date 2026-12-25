#!/usr/bin/env python3
"""Emit the fast BCT1 type skippers used by the Stage 2 mask."""

from generate import Region, finish, program, write


def emit_bsum() -> None:
    # Skip one BCT1 sum that starts at %pos (tag already consumed by the caller).
    # The caller passes the position of the tag; this cell consumes tag+body.
    text = r"""
(program [] ((%tab bytes) (%pos i64)) -> (bool i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%two (const i64 2))
  (%five (const i64 5))
  (%six (const i64 6))
  (%false (const bool false))
  (%true (const bool true))
  (%cap (const i64 4096))
  (%tlen (prim bytes_len %tab))
  ((%aok %tag) (prim bytes_at %tab %pos))
  (%issum (prim eq %tag %six))
  ((%ok %next)
    (if %issum
      (then
        (%p1 (prim add %pos %one))
        (%p2 (prim add %p1 %one))
        (%short (prim lt %tlen %p2))
        (%have (prim lt %p1 %tlen))
        (%miss (prim not %have))
        (%bad0 (prim or %short %miss))
        ((%ok2 %next2)
          (if %bad0
            (then (results %false %pos))
            (else
              ((%b0 %lo) (prim bytes_at %tab %p1))
              ((%b1 %hi) (prim bytes_at %tab %p2))
              (%eight (const i64 8))
              (%hs (prim shl %hi %eight))
              (%vc (prim bitor %lo %hs))
              (%p3 (prim add %p2 %one))
              (%nov (prim eq %vc %zero))
              ((%ok3 %next3)
                (if %nov
                  (then (results %true %p3))
                  (else
                    ((%nok %st0) (prim buf_new %cap %zero))
                    (%st1 (call @s1_bput %st0 %zero %one))
                    (%st2 (call @s1_bput %st1 %one %vc))
                    ((%fp %fst %fsp %fbad)
                      (theta ((%p i64 %p3) (%st buf %st2) (%sp i64 %two) (%bad bool %false))
                        (%sp0 (prim eq %sp %zero))
                        (%idle (prim or %sp0 %bad))
                        ((%np %nst %nsp %nbad)
                          (if %idle
                            (then (results %p %st %sp %bad))
                            (else
                              (%ib (prim sub %sp %two))
                              (%ic (prim sub %sp %one))
                              ((%stA %kind) (call @s1_bget %st %ib))
                              ((%stB %count) (call @s1_bget %stA %ic))
                              (%isvar (prim eq %kind %one))
                              ((%np2 %nst2 %nsp2 %nbad2)
                                (if %isvar
                                  (then
                                    (%leftv (prim sub %count %one))
                                    (%last (prim eq %leftv %zero))
                                    ((%npV %nstV %nspV %nbadV)
                                      (if %last
                                        (then (results %p %stB %ib %false))
                                        (else
                                          (%stC (call @s1_bput %stB %ic %leftv))
                                          (%q1 (prim add %p %one))
                                          (%shortf (prim lt %tlen %q1))
                                          (%havef (prim lt %p %tlen))
                                          (%missf (prim not %havef))
                                          (%badf (prim or %shortf %missf))
                                          ((%npF %nstF %nspF %nbadF)
                                            (if %badf
                                              (then (results %p %stC %sp %true))
                                              (else
                                                ((%c0 %clo) (prim bytes_at %tab %p))
                                                ((%c1 %chi) (prim bytes_at %tab %q1))
                                                (%chs (prim shl %chi %eight))
                                                (%fc (prim bitor %clo %chs))
                                                (%q2 (prim add %q1 %one))
                                                (%nz (prim lt %zero %fc))
                                                ((%nstG %nspG)
                                                  (if %nz
                                                    (then
                                                      (%stD (call @s1_bput %stC %sp %zero))
                                                      (%sp1 (prim add %sp %one))
                                                      (%stE (call @s1_bput %stD %sp1 %fc))
                                                      (%sp2 (prim add %sp1 %one))
                                                      (results %stE %sp2))
                                                    (else (results %stC %sp))))
                                                (results %q2 %nstG %nspG %false))))
                                          (results %npF %nstF %nspF %nbadF))))
                                    (results %npV %nstV %nspV %nbadV))
                                  (else
                                    (%zc (prim eq %count %zero))
                                    ((%npT %nstT %nspT %nbadT)
                                      (if %zc
                                        (then (results %p %stB %ib %false))
                                        (else
                                          (%left (prim sub %count %one))
                                          (%stC (call @s1_bput %stB %ic %left))
                                          (%have (prim lt %p %tlen))
                                          ((%np3 %nst3 %nsp3 %nbad3)
                                            (if %have
                                              (then
                                                ((%tok %tg) (prim bytes_at %tab %p))
                                                (%p4 (prim add %p %one))
                                                (%leaf (prim lt %tg %five))
                                                ((%np4 %nst4 %nsp4 %nbad4)
                                                  (if %leaf
                                                    (then (results %p4 %stC %sp %false))
                                                    (else
                                                      (%iscap (prim eq %tg %five))
                                                      ((%np5 %nst5 %nsp5 %nbad5)
                                                        (if %iscap
                                                          (then
                                                            (%p5 (prim add %p4 %one))
                                                            (%shortn (prim lt %tlen %p5))
                                                            (%haven (prim lt %p4 %tlen))
                                                            (%missn (prim not %haven))
                                                            (%badn (prim or %shortn %missn))
                                                            ((%np6 %nb6)
                                                              (if %badn
                                                                (then (results %p4 %true))
                                                                (else
                                                                  ((%d0 %nlo) (prim bytes_at %tab %p4))
                                                                  ((%d1 %nhi) (prim bytes_at %tab %p5))
                                                                  (%nhs (prim shl %nhi %eight))
                                                                  (%nlen (prim bitor %nlo %nhs))
                                                                  (%cp (prim add %p5 %one))
                                                                  (%end (prim add %cp %nlen))
                                                                  (%shortn2 (prim lt %tlen %end))
                                                                  ((%np7 %nb7)
                                                                    (if %shortn2
                                                                      (then (results %cp %true))
                                                                      (else (results %end %false))))
                                                                  (results %np7 %nb7))))
                                                            (results %np6 %stC %sp %nb6))
                                                          (else
                                                            (%nest (prim eq %tg %six))
                                                            ((%np8 %nst8 %nsp8 %nbad8)
                                                              (if %nest
                                                                (then
                                                                  (%p5 (prim add %p4 %one))
                                                                  (%shortv (prim lt %tlen %p5))
                                                                  (%havev (prim lt %p4 %tlen))
                                                                  (%missv (prim not %havev))
                                                                  (%badv (prim or %shortv %missv))
                                                                  ((%np9 %nst9 %nsp9 %nbad9)
                                                                    (if %badv
                                                                      (then (results %p4 %stC %sp %true))
                                                                      (else
                                                                        ((%v0 %vlo) (prim bytes_at %tab %p4))
                                                                        ((%v1 %vhi) (prim bytes_at %tab %p5))
                                                                        (%vhs (prim shl %vhi %eight))
                                                                        (%nvc (prim bitor %vlo %vhs))
                                                                        (%cp (prim add %p5 %one))
                                                                        (%zn (prim eq %nvc %zero))
                                                                        ((%npA %nstA %nspA %nbadA)
                                                                          (if %zn
                                                                            (then (results %cp %stC %sp %false))
                                                                            (else
                                                                              (%stD (call @s1_bput %stC %sp %one))
                                                                              (%sp1 (prim add %sp %one))
                                                                              (%stE (call @s1_bput %stD %sp1 %nvc))
                                                                              (%sp2 (prim add %sp1 %one))
                                                                              (%f1 (prim add %cp %one))
                                                                              (%shortg (prim lt %tlen %f1))
                                                                              (%haveg (prim lt %cp %tlen))
                                                                              (%missg (prim not %haveg))
                                                                              (%badg (prim or %shortg %missg))
                                                                              ((%npB %nstB %nspB %nbadB)
                                                                                (if %badg
                                                                                  (then (results %cp %stE %sp2 %true))
                                                                                  (else
                                                                                    ((%g0 %glo) (prim bytes_at %tab %cp))
                                                                                    ((%g1 %ghi) (prim bytes_at %tab %f1))
                                                                                    (%ghs (prim shl %ghi %eight))
                                                                                    (%nfc (prim bitor %glo %ghs))
                                                                                    (%pF (prim add %f1 %one))
                                                                                    (%nzf (prim lt %zero %nfc))
                                                                                    ((%nstC %nspC)
                                                                                      (if %nzf
                                                                                        (then
                                                                                          (%stF (call @s1_bput %stE %sp2 %zero))
                                                                                          (%sp3 (prim add %sp2 %one))
                                                                                          (%stG (call @s1_bput %stF %sp3 %nfc))
                                                                                          (%sp4 (prim add %sp3 %one))
                                                                                          (results %stG %sp4))
                                                                                        (else (results %stE %sp2))))
                                                                                    (results %pF %nstC %nspC %false))))
                                                                              (results %npB %nstB %nspB %nbadB))))
                                                                          (results %npA %nstA %nspA %nbadA))))
                                                                    (results %np9 %nst9 %nsp9 %nbad9)))
                                                                (else (results %p4 %stC %sp %true))))
                                                            (results %np8 %nst8 %nsp8 %nbad8))))
                                                      (results %np5 %nst5 %nsp5 %nbad5))))
                                                (results %np4 %nst4 %nsp4 %nbad4))
                                              (else (results %p %stC %sp %true))))
                                          (results %np3 %nst3 %nsp3 %nbad3))))
                                    (results %npT %nstT %nspT %nbadT))))
                              (results %np2 %nst2 %nsp2 %nbad2))))
                        (%spz (prim eq %nsp %zero))
                        (%live (prim not %spz))
                        (%good (prim not %nbad))
                        (%cont (prim and %live %good))
                        (results %cont %np %nst %nsp %nbad)))
                    (%drop (prim buf_freeze %fst))
                    (%good2 (prim not %fbad))
                    (results %good2 %fp))))
              (results %ok3 %next3))))
        (results %ok2 %next2))
      (else (results %false %pos))))
  (results %ok %next))
"""
    write("s2_bsum", text)


def emit_bskip() -> None:
    text = r"""
(program [] ((%tab bytes) (%pos i64) (%n i64)) -> (bool i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%five (const i64 5))
  (%six (const i64 6))
  (%false (const bool false))
  (%true (const bool true))
  (%tlen (prim bytes_len %tab))
  ((%fp %fi %fbad)
    (theta ((%p i64 %pos) (%i i64 %zero) (%bad bool %false))
      (%more (prim lt %i %n))
      (%live (prim not %bad))
      (%go (prim and %more %live))
      ((%p2 %i2 %bad2)
        (if %go
          (then
            (%have (prim lt %p %tlen))
            ((%p3 %bad3)
              (if %have
                (then
                  ((%aok %tag) (prim bytes_at %tab %p))
                  (%p1 (prim add %p %one))
                  (%leaf (prim lt %tag %five))
                  ((%p4 %bad4)
                    (if %leaf
                      (then (results %p1 %false))
                      (else
                        (%iscap (prim eq %tag %five))
                        ((%p5 %bad5)
                          (if %iscap
                            (then
                              (%pL (prim add %p1 %one))
                              (%short (prim lt %tlen %pL))
                              (%haveL (prim lt %p1 %tlen))
                              (%miss (prim not %haveL))
                              (%badL (prim or %short %miss))
                              ((%p6 %bad6)
                                (if %badL
                                  (then (results %p1 %true))
                                  (else
                                    ((%c0 %lo) (prim bytes_at %tab %p1))
                                    ((%c1 %hi) (prim bytes_at %tab %pL))
                                    (%eight (const i64 8))
                                    (%hs (prim shl %hi %eight))
                                    (%nlen (prim bitor %lo %hs))
                                    (%cp (prim add %pL %one))
                                    (%end (prim add %cp %nlen))
                                    (%short2 (prim lt %tlen %end))
                                    ((%p7 %bad7)
                                      (if %short2
                                        (then (results %cp %true))
                                        (else (results %end %false))))
                                    (results %p7 %bad7))))
                              (results %p6 %bad6))
                            (else
                              (%issum (prim eq %tag %six))
                              ((%p8 %bad8)
                                (if %issum
                                  (then
                                    ((%sok %sp) (call @s2_bslow %tab %p %one))
                                    (%fail (prim not %sok))
                                    (results %sp %fail))
                                  (else (results %p1 %true))))
                              (results %p8 %bad8))))
                        (results %p5 %bad5))))
                  (results %p4 %bad4))
                (else (results %p %true))))
            (%i3 (prim add %i %one))
            (results %p3 %i3 %bad3))
          (else (results %p %i %bad))))
      (%more2 (prim lt %i2 %n))
      (%live2 (prim not %bad2))
      (%cont (prim and %more2 %live2))
      (results %cont %p2 %i2 %bad2)))
  (%ok (prim not %fbad))
  (results %ok %fp))
"""
    write("s2_bskip", text)


if __name__ == "__main__":
    emit_bskip()
