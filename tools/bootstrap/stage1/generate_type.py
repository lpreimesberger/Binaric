#!/usr/bin/env python3
"""Emit s1_step.sexpr and s1_type.sexpr."""
from pathlib import Path

OUT = Path(__file__).resolve().parent


class Stmt:
    def __init__(self, text):
        self.text = text


class If:
    def __init__(self, cond, then, els, binds):
        self.cond = cond
        self.then = then
        self.els = els
        self.binds = binds


class Results:
    def __init__(self, *names):
        self.names = names


def render(nodes, indent):
    lines = []
    pad = "  " * indent
    for node in nodes:
        if isinstance(node, Stmt):
            lines.append(pad + node.text)
        elif isinstance(node, Results):
            lines.append(pad + "(results " + " ".join(node.names) + ")")
        elif isinstance(node, If):
            lines.append(pad + "((" + " ".join(node.binds) + ")")
            lines.append(pad + "  (if " + node.cond)
            lines.append(pad + "    (then")
            lines.extend(render(node.then, indent + 3))
            lines.append(pad + "    )")
            lines.append(pad + "    (else")
            lines.extend(render(node.els, indent + 3))
            lines.append(pad + "    )))")
        else:
            raise TypeError(type(node))
    return lines


B = ["%np", "%nst", "%nsp", "%nerr", "%no", "%nc", "%nl", "%nsum", "%nvc", "%nseen"]


def ret(*names):
    return [Results(*names)]


def mark_root(prefix):
    return [
        Stmt("(%root (prim not %seen))"),
        If("%root", ret("%true"), ret("%seen"), [f"%{prefix}se"]),
    ]


def build():
    unknown = [
        Stmt("(%e9 (const i64 9))"),
        *mark_root("u"),
        Results("%p1", "%st2", "%idx", "%e9", "%oA", "%cA", "%lA", "%rsum", "%rvc", "%use"),
    ]
    sum_push = [
        Stmt("(%dnext (prim add %fdepth %one))"),
        Stmt("(%root (prim not %seen))"),
        If("%root", ret("%one", "%vc", "%true"), ret("%rsum", "%rvc", "%seen"), ["%ns", "%nv", "%nse"]),
        Stmt("(%lim (const i64 16000))"),
        Stmt("(%need (prim add %idx %vc))"),
        Stmt("(%fits (prim lt %need %lim))"),
        Stmt("(%fits2 (prim eq %need %lim))"),
        Stmt("(%fit (prim or %fits %fits2))"),
        If(
            "%fit",
            [
                Stmt("(%eight (const i64 8))"),
                Stmt("(%fd (prim shl %dnext %eight))"),
                Stmt("(%fr (prim bitor %one %fd))"),
                Stmt("(%push0 (const i64 0))"),
                Stmt("((%stB %iB) (theta ((%s buf %st2) (%i i64 %push0)) (%go (prim lt %i %vc)) ((%s2 %i2) (if %go (then (%slot0 (prim sub %vc %i)) (%onep (const i64 1)) (%slot1 (prim sub %slot0 %onep)) (%slot (prim add %idx %slot1)) (%s3 (call @s1_bput %s %slot %fr)) (%i3 (prim add %i %onep)) (results %s3 %i3)) (else (results %s %i)))) (%cont (prim lt %i2 %vc)) (results %cont %s2 %i2)))"),
                Stmt("(%spn (prim add %idx %vc))"),
                Results("%p2", "%stB", "%spn", "%zero", "%oB", "%cB", "%lB", "%ns", "%nv", "%nse"),
            ],
            [Stmt("(%e7 (const i64 7))"), Results("%p2", "%st2", "%idx", "%e7", "%oB", "%cB", "%lB", "%ns", "%nv", "%nse")],
            B,
        ),
        Results(*B),
    ]
    sum_body = [
        Stmt("((%cok %vc %p2) (call @s1_u32 %blob %p1))"),
        If(
            "%cok",
            [
                Stmt("((%oB %cB %lB) (call @s1_put32 %oA %cA %lA %vc))"),
                Stmt("(%vc0 (prim eq %vc %zero))"),
                Stmt("(%k65535 (const i64 65535))"),
                Stmt("(%vc_big (prim lt %k65535 %vc))"),
                If(
                    "%vc0",
                    [Stmt("(%e17 (const i64 17))"), Results("%p2", "%st2", "%idx", "%e17", "%oB", "%cB", "%lB", "%rsum", "%rvc", "%seen")],
                    [
                        If(
                            "%vc_big",
                            [Stmt("(%e7 (const i64 7))"), Results("%p2", "%st2", "%idx", "%e7", "%oB", "%cB", "%lB", "%rsum", "%rvc", "%seen")],
                            [
                                Stmt("(%blen (prim bytes_len %blob))"),
                                Stmt("(%rem (prim sub %blen %p2))"),
                                Stmt("(%k4 (const i64 4))"),
                                Stmt("(%needb (prim mul %vc %k4))"),
                                Stmt("(%short (prim lt %rem %needb))"),
                                If(
                                    "%short",
                                    [Stmt("(%e3 (const i64 3))"), Results("%p2", "%st2", "%idx", "%e3", "%oB", "%cB", "%lB", "%rsum", "%rvc", "%seen")],
                                    sum_push,
                                    B,
                                ),
                                Results(*B),
                            ],
                            B,
                        ),
                        Results(*B),
                    ],
                    B,
                ),
                Results(*B),
            ],
            [Stmt("(%e3 (const i64 3))"), Results("%p1", "%st2", "%idx", "%e3", "%oA", "%cA", "%lA", "%rsum", "%rvc", "%seen")],
            B,
        ),
        Results(*B),
    ]
    typed = [
        Stmt("((%fok %fam %p2) (call @s1_u8 %blob %p1))"),
        If(
            "%fok",
            [
                Stmt("((%oB %cB %lB) (call @s1_put8 %oA %cA %lA %fam))"),
                Stmt("(%dnext (prim add %fdepth %one))"),
                Stmt("(%eight (const i64 8))"),
                Stmt("(%sixteen (const i64 16))"),
                Stmt("(%fd (prim shl %dnext %eight))"),
                Stmt("(%famsh (prim shl %fam %sixteen))"),
                Stmt("(%k3s (const i64 3))"),
                Stmt("(%fr0 (prim bitor %k3s %fd))"),
                Stmt("(%fr (prim bitor %fr0 %famsh))"),
                Stmt("(%ty (prim shl %dnext %eight))"),
                Stmt("(%lim (const i64 16000))"),
                Stmt("(%k2 (const i64 2))"),
                Stmt("(%need (prim add %idx %k2))"),
                Stmt("(%fits (prim lt %need %lim))"),
                If(
                    "%fits",
                    [
                        Stmt("(%stQ (call @s1_bput %st2 %idx %fr))"),
                        Stmt("(%idx1 (prim add %idx %one))"),
                        Stmt("(%stR (call @s1_bput %stQ %idx1 %ty))"),
                        Stmt("(%spn (prim add %idx %k2))"),
                        Results("%p2", "%stR", "%spn", "%zero", "%oB", "%cB", "%lB", "%rsum", "%rvc", "%seen"),
                    ],
                    [Stmt("(%e7 (const i64 7))"), Results("%p2", "%st2", "%idx", "%e7", "%oB", "%cB", "%lB", "%rsum", "%rvc", "%seen")],
                    B,
                ),
                Results(*B),
            ],
            [Stmt("(%e3 (const i64 3))"), Results("%p1", "%st2", "%idx", "%e3", "%oA", "%cA", "%lA", "%rsum", "%rvc", "%seen")],
            B,
        ),
        Results(*B),
    ]
    param_ok = [
        Stmt("(%k1 (const i64 1))"),
        Stmt("(%k9 (const i64 9))"),
        Stmt("(%k10 (const i64 10))"),
        Stmt("(%k11 (const i64 11))"),
        Stmt("(%k12 (const i64 12))"),
        Stmt("(%fam1 (prim eq %fam %k1))"),
        Stmt("(%key_bad (prim lt %k9 %param))"),
        Stmt("(%key_ok0 (prim not %key_bad))"),
        Stmt("(%key_ok (prim and %fam1 %key_ok0))"),
        Stmt("(%ge2 (prim lt %k1 %fam))"),
        Stmt("(%le10a (prim lt %fam %k10))"),
        Stmt("(%eq10 (prim eq %fam %k10))"),
        Stmt("(%mid0 (prim and %ge2 %le10a))"),
        Stmt("(%mid (prim or %mid0 %eq10))"),
        Stmt("(%f11 (prim eq %fam %k11))"),
        Stmt("(%f12 (prim eq %fam %k12))"),
        Stmt("(%carry_f (prim or %f11 %f12))"),
        Stmt("(%k14 (const i64 14))"),
        Stmt("(%k15 (const i64 15))"),
        Stmt("(%k22 (const i64 22))"),
        Stmt("(%k23 (const i64 23))"),
        Stmt("(%k26 (const i64 26))"),
        Stmt("(%c10 (prim eq %param %k10))"),
        Stmt("(%c14 (prim eq %param %k14))"),
        Stmt("(%c15 (prim eq %param %k15))"),
        Stmt("(%c22 (prim eq %param %k22))"),
        Stmt("(%c23 (prim eq %param %k23))"),
        Stmt("(%c26 (prim eq %param %k26))"),
        Stmt("(%ca (prim or %c10 %c14))"),
        Stmt("(%cb (prim or %c15 %c22))"),
        Stmt("(%cc (prim or %c23 %c26))"),
        Stmt("(%cd (prim or %ca %cb))"),
        Stmt("(%carry_p (prim or %cd %cc))"),
        Stmt("(%carry_ok (prim and %carry_f %carry_p))"),
        Stmt("(%ok0 (prim or %key_ok %mid))"),
        Stmt("(%param_ok (prim or %ok0 %carry_ok))"),
        If(
            "%param_ok",
            [
                Stmt("((%oC %cC %lC) (call @s1_put8 %oA %cA %lA %fam))"),
                Stmt("((%oD %cD %lD) (call @s1_put16 %oC %cC %lC %param))"),
                Results("%p3", "%zero", "%oD", "%cD", "%lD"),
            ],
            [Stmt("(%e11 (const i64 11))"), Results("%p3", "%e11", "%oA", "%cA", "%lA")],
            ["%pB", "%eB", "%oB", "%cB", "%lB"],
        ),
        Results("%pB", "%eB", "%oB", "%cB", "%lB"),
    ]
    param = [
        Stmt("((%fok %fam %p2) (call @s1_u8 %blob %p1))"),
        If(
            "%fok",
            [Stmt("((%pok %param %p3) (call @s1_u16 %blob %p2))"), Results("%pok", "%param", "%p3")],
            [Stmt("(%f (const bool false))"), Stmt("(%z (const i64 0))"), Results("%f", "%z", "%p2")],
            ["%pok", "%param", "%p3"],
        ),
        If(
            "%pok",
            param_ok,
            [
                Stmt("(%e3 (const i64 3))"),
                If("%fok", ret("%p2"), ret("%p1"), ["%pmiss"]),
                Results("%pmiss", "%e3", "%oA", "%cA", "%lA"),
            ],
            ["%pB", "%eB", "%oB", "%cB", "%lB"],
        ),
        *mark_root("p"),
        Results("%pB", "%st2", "%idx", "%eB", "%oB", "%cB", "%lB", "%rsum", "%rvc", "%pse"),
    ]
    simple = [
        Stmt("((%cok %code %p2) (call @s1_u8 %blob %p1))"),
        If(
            "%cok",
            [
                Stmt("(%k31 (const i64 31))"),
                Stmt("(%badc (prim lt %k31 %code))"),
                If(
                    "%badc",
                    [Stmt("(%e10 (const i64 10))"), Results("%p2", "%e10", "%oA", "%cA", "%lA")],
                    [Stmt("((%oB %cB %lB) (call @s1_put8 %oA %cA %lA %code))"), Results("%p2", "%zero", "%oB", "%cB", "%lB")],
                    ["%pC", "%eC", "%oC", "%cC", "%lC"],
                ),
                Results("%pC", "%eC", "%oC", "%cC", "%lC"),
            ],
            [Stmt("(%e3 (const i64 3))"), Results("%p1", "%e3", "%oA", "%cA", "%lA")],
            ["%pC", "%eC", "%oC", "%cC", "%lC"],
        ),
        *mark_root("s"),
        Results("%pC", "%st2", "%idx", "%eC", "%oC", "%cC", "%lC", "%rsum", "%rvc", "%sse"),
    ]
    leaf = [*mark_root("l"), Results("%p1", "%st2", "%idx", "%zero", "%oA", "%cA", "%lA", "%rsum", "%rvc", "%lse")]
    tag_dispatch = [
        Stmt("(%k0 (const i64 0))"),
        Stmt("(%k1b (const i64 1))"),
        Stmt("(%k2b (const i64 2))"),
        Stmt("(%k3b (const i64 3))"),
        Stmt("(%k4b (const i64 4))"),
        Stmt("(%k5b (const i64 5))"),
        Stmt("(%k6b (const i64 6))"),
        Stmt("(%k7b (const i64 7))"),
        Stmt("(%k8b (const i64 8))"),
        Stmt("(%t0 (prim eq %tag %k0))"),
        Stmt("(%t1 (prim eq %tag %k1b))"),
        Stmt("(%t2 (prim eq %tag %k2b))"),
        Stmt("(%t4 (prim eq %tag %k4b))"),
        Stmt("(%t7 (prim eq %tag %k7b))"),
        Stmt("(%la (prim or %t0 %t1))"),
        Stmt("(%lb (prim or %t2 %t4))"),
        Stmt("(%lc (prim or %la %lb))"),
        Stmt("(%leaf (prim or %lc %t7))"),
        If(
            "%leaf",
            leaf,
            [
                Stmt("(%is3 (prim eq %tag %k3b))"),
                If(
                    "%is3",
                    simple,
                    [
                        Stmt("(%is6 (prim eq %tag %k6b))"),
                        If(
                            "%is6",
                            param,
                            [
                                Stmt("(%is8 (prim eq %tag %k8b))"),
                                If(
                                    "%is8",
                                    typed,
                                    [
                                        Stmt("(%is5 (prim eq %tag %k5b))"),
                                        If("%is5", sum_body, unknown, B),
                                        Results(*B),
                                    ],
                                    B,
                                ),
                                Results(*B),
                            ],
                            B,
                        ),
                        Results(*B),
                    ],
                    B,
                ),
                Results(*B),
            ],
            B,
        ),
        Results(*B),
    ]
    type_body = [
        Stmt("(%k64 (const i64 64))"),
        Stmt("(%too (prim lt %k64 %fdepth))"),
        If(
            "%too",
            [Stmt("(%e6 (const i64 6))"), Results("%p", "%st2", "%idx", "%e6", "%o", "%c", "%l", "%rsum", "%rvc", "%seen")],
            [
                Stmt("((%rok %tag %p1) (call @s1_u8 %blob %p))"),
                If(
                    "%rok",
                    [Stmt("((%oA %cA %lA) (call @s1_put8 %o %c %l %tag))"), *tag_dispatch],
                    [Stmt("(%e3 (const i64 3))"), Results("%p", "%st2", "%idx", "%e3", "%o", "%c", "%l", "%rsum", "%rvc", "%seen")],
                    B,
                ),
                Results(*B),
            ],
            B,
        ),
        Results(*B),
    ]
    slice_body = [
        Stmt("((%cok %n %p1) (call @s1_u32 %blob %p))"),
        If(
            "%cok",
            [
                Stmt("((%oA %cA %lA) (call @s1_put32 %o %c %l %n))"),
                Stmt("(%k65535 (const i64 65535))"),
                Stmt("(%big (prim lt %k65535 %n))"),
                Stmt("(%blen (prim bytes_len %blob))"),
                Stmt("(%rem (prim sub %blen %p1))"),
                Stmt("(%short (prim lt %rem %n))"),
                If(
                    "%big",
                    [Stmt("(%e7 (const i64 7))"), Results("%p1", "%st2", "%idx", "%e7", "%oA", "%cA", "%lA", "%rsum", "%rvc", "%seen")],
                    [
                        If(
                            "%short",
                            [Stmt("(%e3 (const i64 3))"), Results("%p1", "%st2", "%idx", "%e3", "%oA", "%cA", "%lA", "%rsum", "%rvc", "%seen")],
                            [
                                Stmt("(%nz (prim lt %zero %n))"),
                                If(
                                    "%nz",
                                    [
                                        Stmt("(%sixteen (const i64 16))"),
                                        Stmt("(%eight (const i64 8))"),
                                        Stmt("(%nsh (prim shl %n %sixteen))"),
                                        Stmt("(%fd (prim shl %fdepth %eight))"),
                                        Stmt("(%k2s (const i64 2))"),
                                        Stmt("(%fr0 (prim bitor %k2s %fd))"),
                                        Stmt("(%fr (prim bitor %fr0 %nsh))"),
                                        Stmt("(%stQ (call @s1_bput %st2 %idx %fr))"),
                                        Stmt("(%spn (prim add %idx %one))"),
                                        Results("%p1", "%stQ", "%spn", "%zero", "%oA", "%cA", "%lA", "%rsum", "%rvc", "%seen"),
                                    ],
                                    ret("%p1", "%st2", "%idx", "%zero", "%oA", "%cA", "%lA", "%rsum", "%rvc", "%seen"),
                                    B,
                                ),
                                Results(*B),
                            ],
                            B,
                        ),
                        Results(*B),
                    ],
                    B,
                ),
                Results(*B),
            ],
            [Stmt("(%e3 (const i64 3))"), Results("%p", "%st2", "%idx", "%e3", "%o", "%c", "%l", "%rsum", "%rvc", "%seen")],
            B,
        ),
        Results(*B),
    ]
    rest_body = [
        Stmt("(%left (prim sub %extra %one))"),
        Stmt("(%more (prim lt %zero %left))"),
        If(
            "%more",
            [
                Stmt("(%sixteen (const i64 16))"),
                Stmt("(%eight (const i64 8))"),
                Stmt("(%lsh (prim shl %left %sixteen))"),
                Stmt("(%fd (prim shl %fdepth %eight))"),
                Stmt("(%k2s (const i64 2))"),
                Stmt("(%fr0 (prim bitor %k2s %fd))"),
                Stmt("(%fr (prim bitor %fr0 %lsh))"),
                Stmt("(%stT (call @s1_bput %st2 %idx %fr))"),
                Stmt("(%spa (prim add %idx %one))"),
                Results("%stT", "%spa"),
            ],
            ret("%st2", "%idx"),
            ["%stS", "%spS"],
        ),
        Stmt("(%eight2 (const i64 8))"),
        Stmt("(%fd2 (prim shl %fdepth %eight2))"),
        Stmt("(%stU (call @s1_bput %stS %spS %fd2))"),
        Stmt("(%spb (prim add %spS %one))"),
        Results("%p", "%stU", "%spb", "%zero", "%o", "%c", "%l", "%rsum", "%rvc", "%seen"),
    ]
    check_body = [
        Stmt("(%k13 (const i64 13))"),
        Stmt("(%k14 (const i64 14))"),
        Stmt("(%a (prim eq %extra %k13))"),
        Stmt("(%b (prim eq %extra %k14))"),
        Stmt("(%okf (prim or %a %b))"),
        If("%okf", ret("%zero"), [Stmt("(%e11 (const i64 11))"), Results("%e11")], ["%e"]),
        Results("%p", "%st2", "%idx", "%e", "%o", "%c", "%l", "%rsum", "%rvc", "%seen"),
    ]
    body = [
        Stmt("(%zero (const i64 0))"),
        Stmt("(%one (const i64 1))"),
        Stmt("(%true (const bool true))"),
        Stmt("(%false (const bool false))"),
        Stmt("(%sp0 (prim eq %sp %zero))"),
        Stmt("(%bad (prim lt %zero %err))"),
        Stmt("(%idle (prim or %sp0 %bad))"),
        If(
            "%idle",
            ret("%p", "%st", "%sp", "%err", "%o", "%c", "%l", "%rsum", "%rvc", "%seen"),
            [
                Stmt("(%idx (prim sub %sp %one))"),
                Stmt("((%st2 %frame) (call @s1_bget %st %idx))"),
                Stmt("(%255 (const i64 255))"),
                Stmt("(%eight0 (const i64 8))"),
                Stmt("(%sixteen0 (const i64 16))"),
                Stmt("(%kind (prim bitand %frame %255))"),
                Stmt("(%d1 (prim shr_u %frame %eight0))"),
                Stmt("(%fdepth (prim bitand %d1 %255))"),
                Stmt("(%extra (prim shr_u %frame %sixteen0))"),
                Stmt("(%is_type (prim eq %kind %zero))"),
                If(
                    "%is_type",
                    type_body,
                    [
                        Stmt("(%is_slice (prim eq %kind %one))"),
                        If(
                            "%is_slice",
                            slice_body,
                            [
                                Stmt("(%k2s0 (const i64 2))"),
                                Stmt("(%is_rest (prim eq %kind %k2s0))"),
                                If(
                                    "%is_rest",
                                    rest_body,
                                    [
                                        Stmt("(%k3s0 (const i64 3))"),
                                        Stmt("(%is_chk (prim eq %kind %k3s0))"),
                                        If(
                                            "%is_chk",
                                            check_body,
                                            [Stmt("(%e9 (const i64 9))"), Results("%p", "%st2", "%idx", "%e9", "%o", "%c", "%l", "%rsum", "%rvc", "%seen")],
                                            B,
                                        ),
                                        Results(*B),
                                    ],
                                    B,
                                ),
                                Results(*B),
                            ],
                            B,
                        ),
                        Results(*B),
                    ],
                    B,
                ),
                Results(*B),
            ],
            B,
        ),
        Results(*B),
    ]
    lines = [
        "(program [] ((%blob bytes) (%p i64) (%st buf) (%sp i64) (%err i64) (%o bytes) (%c buf) (%l i64) (%rsum i64) (%rvc i64) (%seen bool)) -> (i64 buf i64 i64 bytes buf i64 i64 i64 bool)"
    ]
    lines.extend(render(body, 1))
    lines.append(")")
    (OUT / "s1_step.sexpr").write_text("\n".join(lines) + "\n")
    (OUT / "s1_type.sexpr").write_text(
        """(program [] ((%blob bytes) (%pos i64) (%depth i64) (%out bytes) (%chunk buf) (%clen i64)) -> (i64 i64 i64 i64 bytes buf i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%false (const bool false))
  (%bytes (const i64 64000))
  (%eight (const i64 8))
  ((%nok %st0) (prim buf_new %bytes %zero))
  (%frame (prim shl %depth %eight))
  (%st1 (call @s1_bput %st0 %zero %frame))
  ((%fp %fst %fsp %ferr %fout %fchunk %fclen %fsum %fvc %fseen)
    (theta ((%p i64 %pos) (%st buf %st1) (%sp i64 %one) (%err i64 %zero) (%o bytes %out) (%c buf %chunk) (%l i64 %clen) (%rsum i64 %zero) (%rvc i64 %zero) (%seen bool %false))
      ((%np %nst %nsp %nerr %no %nc %nl %nsum %nvc %nseen)
        (call @s1_step %blob %p %st %sp %err %o %c %l %rsum %rvc %seen))
      (%spz (prim eq %nsp %zero))
      (%live (prim not %spz))
      (%ok (prim eq %nerr %zero))
      (%cont (prim and %live %ok))
      (results %cont %np %nst %nsp %nerr %no %nc %nl %nsum %nvc %nseen)))
  (%drop (prim buf_freeze %fst))
  (results %ferr %fp %fsum %fvc %fout %fchunk %fclen))
"""
    )
    print("wrote type decoder cells")


if __name__ == "__main__":
    build()
