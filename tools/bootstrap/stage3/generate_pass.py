#!/usr/bin/env python3
"""Emit Stage 3 load, DCE, CSE, and canonicalization cells."""

from generate import OUT, R, Sx, k, program, write


def emit_rid() -> None:
    def build(r: R):
        slen = r.prim("bytes_len", ["%starts"])
        n = r.prim("div_u", [slen, k(r, 4)], 2)[1]

        def body(b: R):
            more = b.prim("lt", ["%i", n])
            miss = b.prim("lt", ["%at", k(b, 0)])
            go = b.prim("and", [more, miss])

            def step(t: R):
                off = t.prim("mul", ["%i", k(t, 4)])
                start = t.call("s2_at", ["%starts", off], 1)[0]
                hit = t.prim("eq", [start, "%pos"])
                at2 = t.iff(hit, lambda u: ["%i"], lambda u: ["%at"], 1)[0]
                return [t.prim("add", ["%i", k(t, 1)]), at2]

            def idle(t: R):
                return ["%i", "%at"]

            stepped = b.iff(go, step, idle, 2)
            cont = b.prim(
                "and",
                [b.prim("lt", [stepped[0], n]), b.prim("lt", [stepped[1], k(b, 0)])],
            )
            return cont, stepped

        fin = r.theta(f"((%i i64 {k(r, 0)}) (%at i64 {k(r, -1)}))", body, 2)
        return [fin[1]]

    write("s3_rid", program("((%starts bytes) (%pos i64)) -> (i64)", build))


def emit_edge() -> None:
    def build(r: R):
        # decode one 14-byte edge; NodeOut ranks become global ids via %base
        kind = r.call("s1_u8", ["%blob", "%p"], 3)
        idx = r.call("s1_u32", ["%blob", r.prim("add", ["%p", k(r, 1)])], 3)
        port = r.call("s1_u16", ["%blob", r.prim("add", ["%p", k(r, 5)])], 3)
        is_node = r.prim("eq", [kind[1], k(r, 1)])
        gid = r.iff(
            is_node,
            lambda t: [t.prim("add", ["%base", idx[1]])],
            lambda t: [idx[1]],
            1,
        )[0]
        nxt = r.prim("add", ["%p", k(r, 14)])
        return [kind[1], gid, port[1], nxt]

    write(
        "s3_edge",
        program("((%blob bytes) (%p i64) (%base i64)) -> (i64 i64 i64 i64)", build),
    )


def emit_load() -> None:
    text = r"""
; Build region, node, child, input, and result tables from a checked blob.
; regs: 8 u32 (start, ncount, first, result_base, parent, owner, live, end)
; nodes: 8 u32 (pos, kind, region, pend, icount, ibase, kids, kbase)
; kids: u32 region ids
; ins/ress: 3 u32 (kind, id, port)
(program [] ((%blob bytes) (%contracts bytes) (%known i64)) -> (bytes bytes bytes bytes bytes i64 i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%four (const i64 4))
  (%k27 (const i64 27))
  (%cap (const i64 32768))
  (%empty (const bytes #x""))
  ((%re %rp %starts) (call @s2_walk %blob %k27 %contracts %known))
  (%ends (call @s2_e2 %blob %contracts %known %starts))
  (%slen (prim bytes_len %starts))
  ((%dok %nreg) (prim div_u %slen %four))
  ((%rok %rch) (prim buf_new %cap %zero))
  ((%nok %nch) (prim buf_new %cap %zero))
  ((%kok %kch) (prim buf_new %cap %zero))
  ((%iok %ich) (prim buf_new %cap %zero))
  ((%sok %sch) (prim buf_new %cap %zero))
  ((%fi %fregs %frl %fnodes %fnl %fkids %fkl %fins %fil %fress %fsl %fnn %fkc %fic %fsc %frbuf %fnbuf %fkbuf %fibuf %fsbuf)
    (theta ((%i i64 %zero) (%regs bytes %empty) (%rl i64 %zero) (%nodes bytes %empty) (%nl i64 %zero) (%kids bytes %empty) (%kl i64 %zero) (%ins bytes %empty) (%il i64 %zero) (%ress bytes %empty) (%sl i64 %zero) (%nn i64 %zero) (%kc i64 %zero) (%ic i64 %zero) (%sc i64 %zero) (%rbuf buf %rch) (%nbuf buf %nch) (%kbuf buf %kch) (%ibuf buf %ich) (%sbuf buf %sch))
      (%more (prim lt %i %nreg))
      ((%i2 %regs2 %rl2 %nodes2 %nl2 %kids2 %kl2 %ins2 %il2 %ress2 %sl2 %nn2 %kc2 %ic2 %sc2 %rbuf2 %nbuf2 %kbuf2 %ibuf2 %sbuf2)
        (if %more
          (then
            (%roff (prim mul %i %four))
            (%start (call @s2_at %starts %roff))
            (%end (call @s2_at %ends %roff))
            ((%args %results %ncount %p0) (call @s2_rh %blob %start))
            (%first (prim bitor %nn %zero))
            ((%fj %fp %fnodes3 %fnl3 %fkids3 %fkl3 %fins3 %fil3 %fnn3 %fkc3 %fic3 %nbuf3 %kbuf3 %ibuf3)
              (theta ((%j i64 %zero) (%p i64 %p0) (%nodes bytes %nodes) (%nl i64 %nl) (%kids bytes %kids) (%kl i64 %kl) (%ins bytes %ins) (%il i64 %il) (%nn i64 %nn) (%kc i64 %kc) (%ic i64 %ic) (%nbuf buf %nbuf) (%kbuf buf %kbuf) (%ibuf buf %ibuf))
                (%morej (prim lt %j %ncount))
                ((%j2 %p2 %nodes4 %nl4 %kids4 %kl4 %ins4 %il4 %nn4 %kc4 %ic4 %nbuf4 %kbuf4 %ibuf4)
                  (if %morej
                    (then
                      ((%pend %kind %kidsn) (call @s2_pskip %blob %p))
                      (%kbase (prim bitor %kc %zero))
                      ((%fk %fq %fkids5 %fkl5 %fkc5 %fkbuf5)
                        (theta ((%k i64 %zero) (%q i64 %pend) (%kids bytes %kids) (%kl i64 %kl) (%kc i64 %kc) (%kbuf buf %kbuf))
                          (%morek (prim lt %k %kidsn))
                          ((%k2 %q2 %kids6 %kl6 %kc6 %kbuf6)
                            (if %morek
                              (then
                                (%cr (call @s3_rid %starts %q))
                                ((%kids7 %kl7 %kbuf7) (call @s3_wr %kids %kbuf %kl %cr))
                                (%coff (prim mul %cr %four))
                                (%cend (call @s2_at %ends %coff))
                                (%k3 (prim add %k %one))
                                (%kc3 (prim add %kc %one))
                                (results %k3 %cend %kids7 %kl7 %kc3 %kbuf7))
                              (else (results %k %q %kids %kl %kc %kbuf))))
                          (%contk (prim lt %k2 %kidsn))
                          (results %contk %k2 %q2 %kids6 %kl6 %kc6 %kbuf6)))
                      ((%cok %icount %iat) (call @s1_u32 %blob %fq))
                      (%ibase (prim bitor %ic %zero))
                      ((%fm %fs %fins5 %fil5 %fic5 %fibuf5)
                        (theta ((%m i64 %zero) (%s i64 %iat) (%ins bytes %ins) (%il i64 %il) (%ic i64 %ic) (%ibuf buf %ibuf))
                          (%morem (prim lt %m %icount))
                          ((%m2 %s2 %ins6 %il6 %ic6 %ibuf6)
                            (if %morem
                              (then
                                ((%ek %eid %eport %en) (call @s3_edge %blob %s %first))
                                ((%ins7 %il7 %ibuf7) (call @s3_wr %ins %ibuf %il %ek))
                                ((%ins8 %il8 %ibuf8) (call @s3_wr %ins7 %ibuf7 %il7 %eid))
                                ((%ins9 %il9 %ibuf9) (call @s3_wr %ins8 %ibuf8 %il8 %eport))
                                (%m3 (prim add %m %one))
                                (%ic3 (prim add %ic %one))
                                (results %m3 %en %ins9 %il9 %ic3 %ibuf9))
                              (else (results %m %s %ins %il %ic %ibuf))))
                          (%contm (prim lt %m2 %icount))
                          (results %contm %m2 %s2 %ins6 %il6 %ic6 %ibuf6)))
                      ((%nodes5 %nl5 %nbuf5) (call @s3_wr %nodes %nbuf %nl %p))
                      ((%nodes6 %nl6 %nbuf6) (call @s3_wr %nodes5 %nbuf5 %nl5 %kind))
                      ((%nodes7 %nl7 %nbuf7) (call @s3_wr %nodes6 %nbuf6 %nl6 %i))
                      ((%nodes8 %nl8 %nbuf8) (call @s3_wr %nodes7 %nbuf7 %nl7 %pend))
                      ((%nodes9 %nl9 %nbuf9) (call @s3_wr %nodes8 %nbuf8 %nl8 %icount))
                      ((%nodes10 %nl10 %nbuf10) (call @s3_wr %nodes9 %nbuf9 %nl9 %ibase))
                      ((%nodes11 %nl11 %nbuf11) (call @s3_wr %nodes10 %nbuf10 %nl10 %kidsn))
                      ((%nodes12 %nl12 %nbuf12) (call @s3_wr %nodes11 %nbuf11 %nl11 %kbase))
                      (%j3 (prim add %j %one))
                      (%nn3 (prim add %nn %one))
                      (results %j3 %fs %nodes12 %nl12 %fkids5 %fkl5 %fins5 %fil5 %nn3 %fkc5 %fic5 %nbuf12 %fkbuf5 %fibuf5))
                    (else (results %j %p %nodes %nl %kids %kl %ins %il %nn %kc %ic %nbuf %kbuf %ibuf))))
                (%contj (prim lt %j2 %ncount))
                (results %contj %j2 %p2 %nodes4 %nl4 %kids4 %kl4 %ins4 %il4 %nn4 %kc4 %ic4 %nbuf4 %kbuf4 %ibuf4)))
            (%rbase (prim bitor %sc %zero))
            ((%cok2 %rcount %rat) (call @s1_u32 %blob %fp))
            ((%fg %fu %fress3 %fsl3 %fsc3 %fsbuf3)
              (theta ((%g i64 %zero) (%u i64 %rat) (%ress bytes %ress) (%sl i64 %sl) (%sc i64 %sc) (%sbuf buf %sbuf))
                (%moreg (prim lt %g %rcount))
                ((%g2 %u2 %ress4 %sl4 %sc4 %sbuf4)
                  (if %moreg
                    (then
                      ((%rk %rid %rport %rn) (call @s3_edge %blob %u %first))
                      ((%ress5 %sl5 %sbuf5) (call @s3_wr %ress %sbuf %sl %rk))
                      ((%ress6 %sl6 %sbuf6) (call @s3_wr %ress5 %sbuf5 %sl5 %rid))
                      ((%ress7 %sl7 %sbuf7) (call @s3_wr %ress6 %sbuf6 %sl6 %rport))
                      (%g3 (prim add %g %one))
                      (%sc3 (prim add %sc %one))
                      (results %g3 %rn %ress7 %sl7 %sc3 %sbuf7))
                    (else (results %g %u %ress %sl %sc %sbuf))))
                (%contg (prim lt %g2 %rcount))
                (results %contg %g2 %u2 %ress4 %sl4 %sc4 %sbuf4)))
            ((%regs3 %rl3 %rbuf3) (call @s3_wr %regs %rbuf %rl %start))
            ((%regs4 %rl4 %rbuf4) (call @s3_wr %regs3 %rbuf3 %rl3 %ncount))
            ((%regs5 %rl5 %rbuf5) (call @s3_wr %regs4 %rbuf4 %rl4 %first))
            ((%regs6 %rl6 %rbuf6) (call @s3_wr %regs5 %rbuf5 %rl5 %rbase))
            ((%regs7 %rl7 %rbuf7) (call @s3_wr %regs6 %rbuf6 %rl6 %zero))
            ((%regs8 %rl8 %rbuf8) (call @s3_wr %regs7 %rbuf7 %rl7 %zero))
            ((%regs9 %rl9 %rbuf9) (call @s3_wr %regs8 %rbuf8 %rl8 %one))
            ((%regs10 %rl10 %rbuf10) (call @s3_wr %regs9 %rbuf9 %rl9 %end))
            (%i3 (prim add %i %one))
            (results %i3 %regs10 %rl10 %fnodes3 %fnl3 %fkids3 %fkl3 %fins3 %fil3 %fress3 %fsl3 %fnn3 %fkc3 %fic3 %fsc3 %rbuf10 %nbuf3 %kbuf3 %ibuf3 %fsbuf3))
          (else (results %i %regs %rl %nodes %nl %kids %kl %ins %il %ress %sl %nn %kc %ic %sc %rbuf %nbuf %kbuf %ibuf %sbuf))))
      (%conti (prim lt %i2 %nreg))
      (results %conti %i2 %regs2 %rl2 %nodes2 %nl2 %kids2 %kl2 %ins2 %il2 %ress2 %sl2 %nn2 %kc2 %ic2 %sc2 %rbuf2 %nbuf2 %kbuf2 %ibuf2 %sbuf2)))
  (%regsF (call @s1_finish %fregs %frbuf %frl))
  (%nodesF (call @s1_finish %fnodes %fnbuf %fnl))
  (%kidsF (call @s1_finish %fkids %fkbuf %fkl))
  (%insF (call @s1_finish %fins %fibuf %fil))
  (%ressF (call @s1_finish %fress %fsbuf %fsl))
  (results %regsF %nodesF %kidsF %insF %ressF %nreg %fnn)
)
"""
    # The hand theta above references %rbuf2 after the theta result names; fix by using the theta outputs directly.
    write("s3_load", text)


def main() -> None:
    emit_rid()
    emit_edge()
    emit_load()


if __name__ == "__main__":
    main()
