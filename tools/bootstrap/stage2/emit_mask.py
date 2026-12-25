#!/usr/bin/env python3
"""Emit a tight Stage 2 contract-table mask scanner."""

from pathlib import Path

OUT = Path(__file__).resolve().parent / "s2_mask.sexpr"


class B:
    def __init__(self) -> None:
        self.n = 0
        self.lines: list[str] = []

    def fresh(self) -> str:
        self.n += 1
        return f"%v{self.n}"

    def let(self, expr: str) -> str:
        name = self.fresh()
        self.lines.append(f"({name} {expr})")
        return name

    def lets(self, expr: str, n: int) -> list[str]:
        names = [self.fresh() for _ in range(n)]
        self.lines.append(f"(({' '.join(names)}) {expr})")
        return names

    def iff(self, cond: str, then_fn, else_fn, n: int) -> list[str]:
        names = [self.fresh() for _ in range(n)]
        then_b = B()
        then_b.n = self.n
        then_res = then_fn(then_b)
        self.n = then_b.n
        else_b = B()
        else_b.n = self.n
        else_res = else_fn(else_b)
        self.n = else_b.n
        if len(then_res) != n or len(else_res) != n:
            raise RuntimeError(f"arity {then_res} {else_res}")
        self.lines.append(f"(({' '.join(names)})")
        self.lines.append(f"  (if {cond}")
        self.lines.append("    (then")
        for line in then_b.lines:
            self.lines.append("      " + line)
        self.lines.append(f"      (results {' '.join(then_res)}))")
        self.lines.append("    (else")
        for line in else_b.lines:
            self.lines.append("      " + line)
        self.lines.append(f"      (results {' '.join(else_res)}))))")
        return names


def u16(b: B, pos: str) -> tuple[str, str, str]:
    have0 = b.let(f"(prim lt {pos} %tlen)")
    p1 = b.let(f"(prim add {pos} %one)")
    have1 = b.let(f"(prim lt {p1} %tlen)")
    ok = b.let(f"(prim and {have0} {have1})")

    def good(t: B):
        lo = t.lets(f"(prim bytes_at %tab {pos})", 2)[1]
        hi = t.lets(f"(prim bytes_at %tab {p1})", 2)[1]
        hs = t.let(f"(prim shl {hi} %eight)")
        val = t.let(f"(prim bitor {lo} {hs})")
        nxt = t.let(f"(prim add {p1} %one)")
        return ["%true", val, nxt]

    def bad(t: B):
        return ["%false", "%zero", pos]

    got = b.iff(ok, good, bad, 3)
    return got[0], got[1], got[2]


def u32(b: B, pos: str) -> tuple[str, str, str]:
    ok, lo, p2 = u16(b, pos)
    ok2, hi, p4 = u16(b, p2)
    both = b.let(f"(prim and {ok} {ok2})")
    hs = b.let(f"(prim shl {hi} %sixteen)")
    val = b.let(f"(prim bitor {lo} {hs})")

    def good(t: B):
        return ["%true", val, p4]

    def bad(t: B):
        return ["%false", "%zero", pos]

    got = b.iff(both, good, bad, 3)
    return got[0], got[1], got[2]


def skip_str(b: B, pos: str) -> tuple[str, str]:
    ok, n, p1 = u16(b, pos)
    end = b.let(f"(prim add {p1} {n})")
    short = b.let(f"(prim lt %tlen {end})")
    not_short = b.let(f"(prim not {short})")
    both = b.let(f"(prim and {ok} {not_short})")

    def yes(t: B):
        return ["%true", end]

    def no(t: B):
        return ["%false", pos]

    got = b.iff(both, yes, no, 2)
    return got[0], got[1]


def skip_types(b: B, pos: str) -> tuple[str, str]:
    ok, n, p1 = u16(b, pos)
    got = b.lets(f"(call @s2_bskip %tab {p1} {n})", 2)
    both = b.let(f"(prim and {ok} {got[0]})")

    def yes(t: B):
        return ["%true", got[1]]

    def no(t: B):
        return ["%false", pos]

    out = b.iff(both, yes, no, 2)
    return out[0], out[1]


def skip_one_type(b: B, pos: str) -> tuple[str, str]:
    got = b.lets(f"(call @s2_bskip %tab {pos} %one)", 2)
    return got[0], got[1]


def skip_law(b: B, pos: str) -> tuple[str, str]:
    has = b.let(f"(prim lt {pos} %tlen)")

    def body(t: B):
        law = t.lets(f"(prim bytes_at %tab {pos})", 2)[1]
        p1 = t.let(f"(prim add {pos} %one)")
        is0 = t.let(f"(prim eq {law} %zero)")

        def law0(u: B):
            return ["%true", p1]

        def law_rest(u: B):
            is1 = u.let(f"(prim eq {law} %one)")

            def law1(v: B):
                sok, sp = skip_str(v, p1)

                def after(w: B):
                    return list(skip_one_type(w, sp))

                def fail(w: B):
                    return ["%false", sp]

                return v.iff(sok, after, fail, 2)

            def law_other(v: B):
                is2 = v.let(f"(prim eq {law} %two)")

                def law2(w: B):
                    s1, a = skip_str(w, p1)
                    s2, c = skip_str(w, a)
                    s3, d = skip_str(w, c)
                    ok = w.let(f"(prim and {s1} {s2})")
                    ok2 = w.let(f"(prim and {ok} {s3})")
                    return [ok2, d]

                def law_tail(w: B):
                    is3 = w.let(f"(prim eq {law} %three)")
                    is5 = w.let(f"(prim eq {law} %k5)")
                    str_only = w.let(f"(prim or {is3} {is5})")

                    def law_str(x: B):
                        return list(skip_str(x, p1))

                    def law4or(x: B):
                        is4 = x.let(f"(prim eq {law} %four)")

                        def law4(y: B):
                            sok, sp = skip_str(y, p1)

                            def after(z: B):
                                return list(skip_one_type(z, sp))

                            def fail(z: B):
                                return ["%false", sp]

                            return y.iff(sok, after, fail, 2)

                        def bad(y: B):
                            return ["%false", p1]

                        return x.iff(is4, law4, bad, 2)

                    return w.iff(str_only, law_str, law4or, 2)

                return v.iff(is2, law2, law_tail, 2)

            return u.iff(is1, law1, law_other, 2)

        return t.iff(is0, law0, law_rest, 2)

    def missing(t: B):
        return ["%false", pos]

    got = b.iff(has, body, missing, 2)
    return got[0], got[1]


def u64(b: B, pos: str) -> tuple[str, str, str]:
    ok, lo, p4 = u32(b, pos)
    ok2, hi, p8 = u32(b, p4)
    both = b.let(f"(prim and {ok} {ok2})")
    hs = b.let(f"(prim shl {hi} %thirtytwo)")
    val = b.let(f"(prim bitor {lo} {hs})")

    def good(t: B):
        return ["%true", val, p8]

    def bad(t: B):
        return ["%false", "%zero", pos]

    got = b.iff(both, good, bad, 3)
    return got[0], got[1], got[2]


def entry(b: B, mask: str, p: str) -> list[str]:
    eok, elen, ep = u32(b, p)
    bend = b.let(f"(prim add {ep} {elen})")
    short = b.let(f"(prim lt %tlen {bend})")
    has_kind = b.let(f"(prim lt {ep} {bend})")
    no_kind = b.let(f"(prim not {has_kind})")
    bad_ent = b.let(f"(prim or {short} {no_kind})")
    bad_all = b.let(f"(prim or {bad_ent} {b.let(f'(prim not {eok})')})")

    def fail_entry(t: B):
        return [mask, p, "%true"]

    def parse(t: B):
        kind = t.lets(f"(prim bytes_at %tab {ep})", 2)[1]
        body = t.let(f"(prim add {ep} %one)")
        s1, sp = skip_str(t, body)
        s2, np = skip_str(t, sp)
        names = t.let(f"(prim and {s1} {s2})")

        def named(u: B):
            is3 = u.let(f"(prim eq {kind} %three)")

            def prim_kind(v: B):
                return [mask, "%false"]

            def other(v: B):
                is0 = v.let(f"(prim eq {kind} %zero)")
                is1 = v.let(f"(prim eq {kind} %one)")
                is2 = v.let(f"(prim eq {kind} %two)")

                def k0(w: B):
                    return ["%true", np]

                def not0(w: B):
                    def k1(x: B):
                        p_w = x.let(f"(prim add {np} %one)")
                        has_f = x.let(f"(prim lt {np} %tlen)")

                        def okf(y: B):
                            return ["%true", p_w]

                        def badf(y: B):
                            return ["%false", np]

                        return x.iff(has_f, okf, badf, 2)

                    def not1(x: B):
                        def k2(y: B):
                            ls, lp = skip_str(y, np)
                            p_op = y.let(f"(prim add {lp} %one)")
                            p_ty = y.let(f"(prim add {p_op} %two)")

                            def ok2k(z: B):
                                return ["%true", p_ty]

                            def bad2(z: B):
                                return ["%false", np]

                            return y.iff(ls, ok2k, bad2, 2)

                        def badk(y: B):
                            return ["%false", np]

                        return x.iff(is2, k2, badk, 2)

                    return w.iff(is1, k1, not1, 2)

                wok = v.iff(is0, k0, not0, 2)

                def walked(w: B):
                    t1, p_a = skip_types(w, wok[1])
                    t2, p_b = skip_types(w, p_a)
                    both = w.let(f"(prim and {t1} {t2})")

                    def typed(x: B):
                        uok, bits, up = u64(x, p_b)
                        lok, _lp = skip_law(x, up)
                        good = x.let(f"(prim and {uok} {lok})")

                        def accept(y: B):
                            ored = y.let(f"(prim bitor {mask} {bits})")
                            return [ored, "%false"]

                        def reject(y: B):
                            return [mask, "%true"]

                        return x.iff(good, accept, reject, 2)

                    def reject(x: B):
                        return [mask, "%true"]

                    return w.iff(both, typed, reject, 2)

                def reject(w: B):
                    return [mask, "%true"]

                return v.iff(wok[0], walked, reject, 2)

            got = u.iff(is3, prim_kind, other, 2)
            return [got[0], bend, got[1]]

        def bad_names(u: B):
            return [mask, bend, "%true"]

        return t.iff(names, named, bad_names, 3)

    return b.iff(bad_all, fail_entry, parse, 3)


def main() -> None:
    lines = [
        "; OR of every BCT1 effect field, plus RAW (1<<9). Returns -1 if the table is malformed.",
        "(program [] ((%tab bytes)) -> (i64)",
        "  (%zero (const i64 0))",
        "  (%one (const i64 1))",
        "  (%two (const i64 2))",
        "  (%three (const i64 3))",
        "  (%four (const i64 4))",
        "  (%k5 (const i64 5))",
        "  (%eight (const i64 8))",
        "  (%sixteen (const i64 16))",
        "  (%thirtytwo (const i64 32))",
        "  (%bad (const i64 -1))",
        "  (%false (const bool false))",
        "  (%true (const bool true))",
        "  (%tlen (prim bytes_len %tab))",
        "  (%short (prim lt %tlen %eight))",
        "  ((%mask)",
        "    (if %short",
        "      (then (results %bad))",
        "      (else",
        "        ((%a0 %b0) (prim bytes_at %tab %zero))",
        "        (%o1 (const i64 1))",
        "        ((%a1 %b1) (prim bytes_at %tab %o1))",
        "        (%o2 (const i64 2))",
        "        ((%a2 %b2) (prim bytes_at %tab %o2))",
        "        (%o3 (const i64 3))",
        "        ((%a3 %b3) (prim bytes_at %tab %o3))",
        "        (%m0 (const i64 66))",
        "        (%m1 (const i64 67))",
        "        (%m2 (const i64 84))",
        "        (%m3 (const i64 49))",
        "        (%e0 (prim eq %b0 %m0))",
        "        (%e1 (prim eq %b1 %m1))",
        "        (%e2 (prim eq %b2 %m2))",
        "        (%e3 (prim eq %b3 %m3))",
        "        (%e01 (prim and %e0 %e1))",
        "        (%e23 (prim and %e2 %e3))",
        "        (%magic (prim and %e01 %e23))",
        "        ((%out)",
        "          (if %magic",
        "            (then",
    ]
    head = B()
    cok, count, p0 = u32(head, "%four")
    lines.append("              " + "\n              ".join(head.lines))
    lines += [
        "              ((%mout)",
        f"                (if {cok}",
        "                  (then",
        f"                    ((%fm %fp %fi %fbad)",
        f"                      (theta ((%mask i64 %zero) (%p i64 {p0}) (%i i64 %zero) (%badf bool %false))",
        f"                        (%more (prim lt %i {count}))",
        "                        (%live (prim not %badf))",
        "                        (%go (prim and %more %live))",
        "                        ((%mask2 %p2 %bad2)",
        "                          (if %go",
        "                            (then",
    ]
    step = B()
    step.n = 2000
    got = entry(step, "%mask", "%p")
    for line in step.lines:
        lines.append("                              " + line)
    lines += [
        f"                              (results {got[0]} {got[1]} {got[2]}))",
    ]
    lines += [
        "                            (else (results %mask %p %badf))))",
        "                        (%i3 (prim add %i %one))",
        f"                        (%more2 (prim lt %i3 {count}))",
        "                        (%live2 (prim not %bad2))",
        "                        (%cont (prim and %more2 %live2))",
        "                        (results %cont %mask2 %p2 %i3 %bad2)))",
        "                    ((%final)",
        "                      (if %fbad",
        "                        (then (results %bad))",
        "                        (else",
        "                          (%raw (const i64 512))",
        "                          (%ored (prim bitor %fm %raw))",
        "                          (results %ored))))",
        "                    (results %final))",
        "                  (else (results %bad))))",
        "              (results %mout))",
        "            (else (results %bad))))",
        "        (results %out))))",
        "  (results %mask))",
    ]
    OUT.write_text("\n".join(lines) + "\n")
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
