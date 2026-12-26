#!/usr/bin/env python3
"""Emit Stage 3 indexing helpers and dead-code elimination."""

from generate import k, program, write


def emit_get() -> None:
    def build(r):
        off = r.prim("mul", ["%i", k(r, 4)])
        return [r.call("s2_at", ["%b", off], 1)[0]]

    write("s3_get", program("((%b bytes) (%i i64)) -> (i64)", build))


def emit_nget() -> None:
    def build(r):
        base = r.prim("mul", ["%ni", k(r, 8)])
        idx = r.prim("add", [base, "%field"])
        return [r.call("s3_get", ["%nodes", idx], 1)[0]]

    write("s3_nget", program("((%nodes bytes) (%ni i64) (%field i64)) -> (i64)", build))


def emit_intr() -> None:
    def build(r):
        kind = r.call("s3_nget", ["%nodes", "%ni", k(r, 1)], 1)[0]
        pos = r.call("s3_nget", ["%nodes", "%ni", k(r, 0)], 1)[0]
        always = r.prim(
            "or",
            [
                r.prim(
                    "or",
                    [
                        r.prim("eq", [kind, k(r, 2)]),
                        r.prim("eq", [kind, k(r, 9)]),
                    ],
                ),
                r.prim(
                    "or",
                    [
                        r.prim(
                            "or",
                            [r.prim("eq", [kind, k(r, 4)]), r.prim("eq", [kind, k(r, 6)])],
                        ),
                        r.prim(
                            "or",
                            [r.prim("eq", [kind, k(r, 12)]), r.prim("eq", [kind, k(r, 13)])],
                        ),
                    ],
                ),
            ],
        )

        def yes(t):
            return [t.konst("bool", "true")]

        def no_always(t):
            control = t.prim(
                "or",
                [
                    t.prim("eq", [kind, k(t, 3)]),
                    t.prim("or", [t.prim("eq", [kind, k(t, 8)]), t.prim("eq", [kind, k(t, 11)])]),
                ],
            )

            def ctrl(u):
                region = u.call("s3_nget", ["%nodes", "%ni", k(u, 2)], 1)[0]
                # effect of this node is the OR of child region effects, precomputed per node? 
                # Caller passes region effects; compute child OR here.
                kidsn = u.call("s3_nget", ["%nodes", "%ni", k(u, 6)], 1)[0]
                kbase = u.call("s3_nget", ["%nodes", "%ni", k(u, 7)], 1)[0]

                def body(b):
                    more = b.prim("lt", ["%k", kidsn])

                    def step(s):
                        child = s.call("s3_get", ["%kids", s.prim("add", [kbase, "%k"])], 1)[0]
                        ce = s.call("s3_get", ["%effs", child], 1)[0]
                        acc = s.prim("bitor", ["%acc", ce])
                        return [s.prim("add", ["%k", k(s, 1)]), acc]

                    def idle(s):
                        return ["%k", "%acc"]

                    stepped = b.iff(more, step, idle, 2)
                    return b.prim("lt", [stepped[0], kidsn]), stepped

                fin = u.theta(
                    f"((%k i64 {k(u, 0)}) (%acc i64 {k(u, 0)}))",
                    body,
                    2,
                )
                impure = u.prim("eq", [fin[1], k(u, 0)])
                impure = u.prim("not", [impure])
                sig = u.call("s2_sig", ["%blob", "%contracts", pos], 5)
                lin_in = u.call("s3_tylin", [sig[1], k(u, 0)], 1)[0]
                lin_out = u.call("s3_tylin", [sig[2], k(u, 0)], 1)[0]
                live = u.prim("or", [impure, u.prim("or", [lin_in, lin_out])])
                return [live]

            def leafish(u):
                is_inj = u.prim("eq", [kind, k(u, 7)])

                def inj(v):
                    pend_payload = v.prim("add", [pos, k(v, 1)])
                    lin, _end = v.call("s2_lin", ["%blob", pend_payload], 2)
                    return [lin]

                def not_inj(v):
                    is_seq = v.prim("eq", [kind, k(v, 10)])

                    def seq(w):
                        return [w.call("s3_tylin", ["%blob", w.prim("add", [pos, k(w, 1)])], 1)[0]]

                    def not_seq(w):
                        is_prim = w.prim("eq", [kind, k(w, 1)])

                        def prim(x):
                            sig = x.call("s2_sig", ["%blob", "%contracts", pos], 5)
                            lin_in = x.call("s3_tylin", [sig[1], k(x, 0)], 1)[0]
                            lin_out = x.call("s3_tylin", [sig[2], k(x, 0)], 1)[0]
                            return [x.prim("or", [lin_in, lin_out])]

                        def dead(x):
                            return [x.konst("bool", "false")]

                        return w.iff(is_prim, prim, dead, 1)

                    return v.iff(is_seq, seq, not_seq, 1)

                return u.iff(is_inj, inj, not_inj, 1)

            return t.iff(control, ctrl, leafish, 1)

        return r.iff(always, yes, no_always, 1)

    write(
        "s3_intr",
        program(
            "((%blob bytes) (%contracts bytes) (%nodes bytes) (%kids bytes) (%effs bytes) (%ni i64)) -> (bool)",
            build,
        ),
    )


def emit_eff() -> None:
    text = r"""
; Region effect masks, one u32 per DFS region. Control nodes OR child region effects.
(program [] ((%blob bytes) (%contracts bytes) (%regs bytes) (%nodes bytes) (%kids bytes) (%nreg i64)) -> (bytes)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%two (const i64 2))
  (%four (const i64 4))
  (%eight (const i64 8))
  (%slots (prim mul %nreg %four))
  (%need (prim add %slots %four))
  ((%bok %buf0) (prim buf_new %need %zero))
  ((%fi %fbuf)
    (theta ((%i i64 %nreg) (%buf buf %buf0))
      (%more (prim lt %zero %i))
      ((%i2 %buf2)
        (if %more
          (then
            (%ri (prim sub %i %one))
            (%base (prim mul %ri %eight))
            (%nci (prim add %base %one))
            (%ncount (call @s3_get %regs %nci))
            (%firsti (prim add %base %two))
            (%first (call @s3_get %regs %firsti))
            ((%fj %facc %fbufj)
              (theta ((%j i64 %zero) (%acc i64 %zero) (%bufj buf %buf))
                (%morej (prim lt %j %ncount))
                ((%j2 %acc2 %bufj2)
                  (if %morej
                    (then
                      (%ni (prim add %first %j))
                      (%kind (call @s3_nget %nodes %ni %one))
                      (%k3 (const i64 3))
                      (%k4 (const i64 4))
                      (%k8 (const i64 8))
                      (%k11 (const i64 11))
                      (%c0 (prim eq %kind %k3))
                      (%c1 (prim eq %kind %k4))
                      (%c2 (prim eq %kind %k8))
                      (%c3 (prim eq %kind %k11))
                      (%c01 (prim or %c0 %c1))
                      (%c23 (prim or %c2 %c3))
                      (%ctrl (prim or %c01 %c23))
                      ((%acc3 %bufj3)
                        (if %ctrl
                          (then
                            (%six (const i64 6))
                            (%seven (const i64 7))
                            (%kidsn (call @s3_nget %nodes %ni %six))
                            (%kbase (call @s3_nget %nodes %ni %seven))
                            ((%fk %facc2 %fbufc)
                              (theta ((%k i64 %zero) (%acc2 i64 %acc) (%bufc buf %bufj))
                                (%morek (prim lt %k %kidsn))
                                ((%k2 %acc4 %bufc2)
                                  (if %morek
                                    (then
                                      (%slot (prim add %kbase %k))
                                      (%child (call @s3_get %kids %slot))
                                      ((%bst %ce) (call @s1_bget %bufc %child))
                                      (%acc5 (prim bitor %acc2 %ce))
                                      (%k3b (prim add %k %one))
                                      (results %k3b %acc5 %bst))
                                    (else (results %k %acc2 %bufc))))
                                (%contk (prim lt %k2 %kidsn))
                                (results %contk %k2 %acc4 %bufc2)))
                            (results %facc2 %fbufc))
                          (else
                            (%pos (call @s3_nget %nodes %ni %zero))
                            ((%err %ins %outs %eff %con) (call @s2_sig %blob %contracts %pos))
                            (%acc5 (prim bitor %acc %eff))
                            (results %acc5 %bufj))))
                      (%j3 (prim add %j %one))
                      (results %j3 %acc3 %bufj3))
                    (else (results %j %acc %bufj))))
                (%contj (prim lt %j2 %ncount))
                (results %contj %j2 %acc2 %bufj2)))
            ((%buf3) (call @s1_bput %fbufj %ri %facc))
            (%i3 (prim sub %i %one))
            (results %i3 %buf3))
          (else (results %i %buf))))
      (%cont (prim lt %zero %i2))
      (results %cont %i2 %buf2)))
  (%done (prim buf_freeze %fbuf))
  (%span (prim mul %nreg %four))
  ((%ok %bytes) (prim bytes_slice %done %zero %span))
  (results %bytes)
)
"""
    write("s3_eff", text)


def main() -> None:
    emit_get()
    emit_nget()
    emit_intr()
    emit_eff()


if __name__ == "__main__":
    main()
