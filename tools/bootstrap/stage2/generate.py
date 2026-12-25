#!/usr/bin/env python3
"""Emit Stage 2 pure-Binaric semantic checker cells."""

from pathlib import Path

OUT = Path(__file__).resolve().parent


def write(name: str, text: str) -> None:
    path = OUT / f"{name}.sexpr"
    path.write_text(text.strip() + "\n", encoding="utf-8")
    print(f"wrote {path.name} ({path.stat().st_size} bytes)")


class Sx:
    def __init__(self) -> None:
        self.n = 0

    def fresh(self, prefix: str = "v") -> str:
        self.n += 1
        return f"%{prefix}{self.n}"


class Region:
    def __init__(self, sx: Sx) -> None:
        self.sx = sx
        self.lines: list[str] = []

    def let(self, expr: str, prefix: str = "v") -> str:
        name = self.sx.fresh(prefix)
        self.lines.append(f"({name} {expr})")
        return name

    def call(self, callee: str, args: list[str], n: int) -> list[str]:
        names = [self.sx.fresh("c") for _ in range(n)]
        joined = " ".join(names)
        argv = " ".join(args)
        if n == 1:
            self.lines.append(f"(({joined}) (call {callee} {argv}))")
        else:
            self.lines.append(f"(({joined}) (call {callee} {argv}))")
        return names

    def prim(self, op: str, args: list[str], n: int = 1) -> list[str] | str:
        names = [self.sx.fresh("p") for _ in range(n)]
        argv = " ".join(args)
        if n == 1:
            self.lines.append(f"({names[0]} (prim {op} {argv}))")
            return names[0]
        self.lines.append(f"(({' '.join(names)}) (prim {op} {argv}))")
        return names

    def konst(self, kind: str, value: str) -> str:
        return self.let(f"(const {kind} {value})", "k")

    def iff(self, cond: str, then_fn, else_fn, n: int) -> list[str]:
        names = [self.sx.fresh("r") for _ in range(n)]
        then_r = Region(self.sx)
        then_res = then_fn(then_r)
        else_r = Region(self.sx)
        else_res = else_fn(else_r)
        if len(then_res) != n or len(else_res) != n:
            raise RuntimeError("if branch arity mismatch")
        self.lines.append(f"(({' '.join(names)})")
        self.lines.append(f"  (if {cond}")
        self.lines.append("    (then")
        for line in then_r.lines:
            self.lines.append("      " + line)
        self.lines.append(f"      (results {' '.join(then_res)}))")
        self.lines.append("    (else")
        for line in else_r.lines:
            self.lines.append("      " + line)
        self.lines.append(f"      (results {' '.join(else_res)}))))")
        return names


def program(sig: str, build, results_from) -> str:
    sx = Sx()
    body = Region(sx)
    results_from(body, build(body))
    lines = [f"(program [] {sig}"]
    for line in body.lines:
        lines.append("  " + line)
    lines.append(")")
    # results_from already appended results into body.lines
    return "\n".join(lines)


def finish(body: Region, results: list[str]) -> None:
    body.lines.append(f"(results {' '.join(results)})")


def emit_param() -> None:
    def build(r: Region):
        fam, par = "%fam", "%par"
        one = r.konst("i64", "1")
        eleven = r.konst("i64", "11")
        twelve = r.konst("i64", "12")
        eight = r.konst("i64", "8")
        iskey = r.prim("eq", [fam, one])

        def key_then(t: Region):
            hi = t.prim("lt", [eight, par])
            ok = t.prim("not", [hi])
            return [ok]

        def key_else(t: Region):
            ge2 = t.prim("lt", [one, fam])
            le10 = t.prim("lt", [fam, eleven])
            hw = t.prim("and", [ge2, le10])

            def hw_then(u: Region):
                return [u.konst("bool", "true")]

            def hw_else(u: Region):
                tx = u.prim("eq", [fam, eleven])
                rx = u.prim("eq", [fam, twelve])
                carry = u.prim("or", [tx, rx])

                def c_then(v: Region):
                    oks = []
                    for code in ("10", "14", "15", "22", "23", "26"):
                        c = v.konst("i64", code)
                        oks.append(v.prim("eq", [par, c]))
                    a = v.prim("or", [oks[0], oks[1]])
                    b = v.prim("or", [oks[2], oks[3]])
                    c = v.prim("or", [oks[4], oks[5]])
                    ab = v.prim("or", [a, b])
                    return [v.prim("or", [ab, c])]

                def c_else(v: Region):
                    return [v.konst("bool", "false")]

                return u.iff(carry, c_then, c_else, 1)

            return t.iff(hw, hw_then, hw_else, 1)

        return r.iff(iskey, key_then, key_else, 1)

    def results(body: Region, got):
        finish(body, got)

    write("s2_param", program("((%fam i64) (%par i64)) -> (bool)", build, results))


def emit_at() -> None:
    write(
        "s2_at",
        """
(program [] ((%b bytes) (%off i64)) -> (i64)
  (%o1 (const i64 1))
  (%o2 (const i64 2))
  (%o3 (const i64 3))
  (%p1 (prim add %off %o1))
  (%p2 (prim add %off %o2))
  (%p3 (prim add %off %o3))
  ((%a0 %b0) (prim bytes_at %b %off))
  ((%a1 %b1) (prim bytes_at %b %p1))
  ((%a2 %b2) (prim bytes_at %b %p2))
  ((%a3 %b3) (prim bytes_at %b %p3))
  (%s8 (const i64 8))
  (%s16 (const i64 16))
  (%s24 (const i64 24))
  (%c1 (prim shl %b1 %s8))
  (%c2 (prim shl %b2 %s16))
  (%c3 (prim shl %b3 %s24))
  (%v1 (prim bitor %b0 %c1))
  (%v2 (prim bitor %v1 %c2))
  (%v (prim bitor %v2 %c3))
  (results %v))
""",
    )


def emit_tone() -> None:
    """Decode one type tag. (err, end, act, a, b). act 0 done, 3 sum, 8 typed."""

    def build(r: Region):
        blob, pos, depth = "%blob", "%pos", "%depth"
        zero = r.konst("i64", "0")
        k64 = r.konst("i64", "64")
        deep = r.prim("lt", [k64, depth])

        def deep_then(t: Region):
            e6 = t.konst("i64", "6")
            return [e6, pos, zero, zero, zero]

        def deep_else(t: Region):
            tok, tag, p1 = t.call("@s1_u8", [blob, pos], 3)

            def short(u: Region):
                e3 = u.konst("i64", "3")
                return [e3, pos, zero, zero, zero]

            def got(u: Region):
                def plain_or_more(v: Region, tag=tag, p1=p1):
                    tags = {i: v.konst("i64", str(i)) for i in range(9)}
                    eqs = [v.prim("eq", [tag, tags[i]]) for i in (0, 1, 2, 4, 7)]
                    a = v.prim("or", [eqs[0], eqs[1]])
                    b = v.prim("or", [eqs[2], eqs[3]])
                    c = v.prim("or", [a, b])
                    plain = v.prim("or", [c, eqs[4]])

                    def plain_then(w: Region):
                        return [zero, p1, zero, zero, zero]

                    def plain_else(w: Region):
                        is3 = w.prim("eq", [tag, tags[3]])

                        def cap_then(x: Region):
                            cok, code, p2 = x.call("@s1_u8", [blob, p1], 3)

                            def cshort(y: Region):
                                e3 = y.konst("i64", "3")
                                return [e3, p1, zero, zero, zero]

                            def cgot(y: Region):
                                k31 = y.konst("i64", "31")
                                bad = y.prim("lt", [k31, code])

                                def bad_then(z: Region):
                                    e10 = z.konst("i64", "10")
                                    return [e10, p2, zero, zero, zero]

                                def bad_else(z: Region):
                                    return [zero, p2, zero, zero, zero]

                                return y.iff(bad, bad_then, bad_else, 5)

                            return x.iff(cok, cgot, cshort, 5)

                        def cap_else(x: Region):
                            is6 = x.prim("eq", [tag, tags[6]])

                            def p_then(y: Region):
                                fok, fam, p2 = y.call("@s1_u8", [blob, p1], 3)
                                pok, par, p3 = y.call("@s1_u16", [blob, p2], 3)
                                both = y.prim("and", [fok, pok])

                                def pshort(z: Region):
                                    e3 = z.konst("i64", "3")
                                    return [e3, p1, zero, zero, zero]

                                def pgot(z: Region):
                                    okp = z.call("@s2_param", [fam, par], 1)[0]

                                    def ok_then(q: Region):
                                        return [zero, p3, zero, zero, zero]

                                    def ok_else(q: Region):
                                        e11 = q.konst("i64", "11")
                                        return [e11, p3, zero, zero, zero]

                                    return z.iff(okp, ok_then, ok_else, 5)

                                return y.iff(both, pgot, pshort, 5)

                            def p_else(y: Region):
                                is8 = y.prim("eq", [tag, tags[8]])

                                def t_then(z: Region):
                                    fok, fam, p2 = z.call("@s1_u8", [blob, p1], 3)

                                    def tshort(q: Region):
                                        e3 = q.konst("i64", "3")
                                        return [e3, p1, zero, zero, zero]

                                    def tgot(q: Region):
                                        one = q.konst("i64", "1")
                                        d1 = q.prim("add", [depth, one])
                                        act = q.konst("i64", "8")
                                        return [zero, p2, act, fam, d1]

                                    return z.iff(fok, tgot, tshort, 5)

                                def t_else(z: Region):
                                    is5 = z.prim("eq", [tag, tags[5]])

                                    def s_then(q: Region):
                                        cok, nv, p2 = q.call("@s1_u32", [blob, p1], 3)

                                        def sshort(s: Region):
                                            e3 = s.konst("i64", "3")
                                            return [e3, p1, zero, zero, zero]

                                        def sgot(s: Region):
                                            z0 = s.prim("eq", [nv, zero])

                                            def empty(u: Region):
                                                e17 = u.konst("i64", "17")
                                                return [e17, p2, zero, zero, zero]

                                            def nonempty(u: Region):
                                                kmax = u.konst("i64", "65535")
                                                big = u.prim("lt", [kmax, nv])

                                                def big_then(v2: Region):
                                                    e7 = v2.konst("i64", "7")
                                                    return [e7, p2, zero, zero, zero]

                                                def big_else(v2: Region):
                                                    blen = v2.prim("bytes_len", [blob])
                                                    rem = v2.prim("sub", [blen, p2])
                                                    four = v2.konst("i64", "4")
                                                    need = v2.prim("mul", [nv, four])
                                                    shortn = v2.prim("lt", [rem, need])

                                                    def sh_then(w: Region):
                                                        e3 = w.konst("i64", "3")
                                                        return [e3, p2, zero, zero, zero]

                                                    def sh_else(w: Region):
                                                        one = w.konst("i64", "1")
                                                        d1 = w.prim("add", [depth, one])
                                                        act = w.konst("i64", "3")
                                                        return [zero, p2, act, d1, nv]

                                                    return v2.iff(shortn, sh_then, sh_else, 5)

                                                return u.iff(big, big_then, big_else, 5)

                                            return s.iff(z0, empty, nonempty, 5)

                                        return q.iff(cok, sgot, sshort, 5)

                                    def s_else(q: Region):
                                        e9 = q.konst("i64", "9")
                                        return [e9, p1, zero, zero, zero]

                                    return z.iff(is5, s_then, s_else, 5)

                                return y.iff(is8, t_then, t_else, 5)

                            return x.iff(is6, p_then, p_else, 5)

                        return w.iff(is3, cap_then, cap_else, 5)

                    return v.iff(plain, plain_then, plain_else, 5)

                return plain_or_more(u)

            return t.iff(tok, got, short, 5)

        return r.iff(deep, deep_then, deep_else, 5)

    def results(body: Region, got):
        finish(body, got)

    write(
        "s2_tone",
        program("((%blob bytes) (%pos i64) (%depth i64)) -> (i64 i64 i64 i64 i64)", build, results),
    )


def push3(r: Region, st: str, sp: str, mode: str, depth: str, aux: str) -> tuple[str, str]:
    one = r.konst("i64", "1")
    two = r.konst("i64", "2")
    st1 = r.call("@s1_bput", [st, sp, mode], 1)[0]
    w1 = r.prim("add", [sp, one])
    st2 = r.call("@s1_bput", [st1, w1, depth], 1)[0]
    w2 = r.prim("add", [sp, two])
    st3 = r.call("@s1_bput", [st2, w2, aux], 1)[0]
    three = r.konst("i64", "3")
    sp2 = r.prim("add", [sp, three])
    return st3, sp2


def emit_tstep() -> None:
    def build(r: Region):
        blob, p, st, sp, err = "%blob", "%p", "%st", "%sp", "%err"
        zero = r.konst("i64", "0")
        one = r.konst("i64", "1")
        two = r.konst("i64", "2")
        three = r.konst("i64", "3")
        spz = r.prim("eq", [sp, zero])
        bad = r.prim("lt", [zero, err])
        idle = r.prim("or", [spz, bad])

        def idle_then(t: Region):
            return [p, st, sp, err]

        def idle_else(t: Region):
            base = t.prim("sub", [sp, three])
            w1 = t.prim("add", [base, one])
            w2 = t.prim("add", [base, two])
            st1, mode = t.call("@s1_bget", [st, base], 2)
            st2, depth = t.call("@s1_bget", [st1, w1], 2)
            st3, aux = t.call("@s1_bget", [st2, w2], 2)
            m8 = t.konst("i64", "8")
            m3 = t.konst("i64", "3")
            m2 = t.konst("i64", "2")
            m1 = t.konst("i64", "1")
            is8 = t.prim("eq", [mode, m8])

            def m8_then(u: Region):
                f13 = u.konst("i64", "13")
                f14 = u.konst("i64", "14")
                ok13 = u.prim("eq", [depth, f13])
                ok14 = u.prim("eq", [depth, f14])
                ok = u.prim("or", [ok13, ok14])

                def ok_then(v: Region):
                    return [p, st3, base, zero]

                def ok_else(v: Region):
                    e11 = v.konst("i64", "11")
                    return [p, st3, base, e11]

                return u.iff(ok, ok_then, ok_else, 4)

            def m8_else(u: Region):
                is3 = u.prim("eq", [mode, m3])

                def m3_then(v: Region):
                    done = v.prim("eq", [aux, zero])

                    def done_then(w: Region):
                        return [p, st3, base, zero]

                    def done_else(w: Region):
                        aux1 = w.prim("sub", [aux, one])
                        st4, sp1 = push3(w, st3, base, m3, depth, aux1)
                        st5, sp2 = push3(w, st4, sp1, m2, depth, zero)
                        return [p, st5, sp2, zero]

                    return v.iff(done, done_then, done_else, 4)

                def m3_else(v: Region):
                    is2 = v.prim("eq", [mode, m2])

                    def m2_then(w: Region):
                        cok, n, p1 = w.call("@s1_u32", [blob, p], 3)

                        def short(x: Region):
                            e3 = x.konst("i64", "3")
                            return [p, st3, base, e3]

                        def got(x: Region):
                            kmax = x.konst("i64", "65535")
                            big = x.prim("lt", [kmax, n])

                            def big_then(y: Region):
                                e7 = y.konst("i64", "7")
                                return [p1, st3, base, e7]

                            def big_else(y: Region):
                                blen = y.prim("bytes_len", [blob])
                                rem = y.prim("sub", [blen, p1])
                                shortn = y.prim("lt", [rem, n])

                                def sh_then(z: Region):
                                    e3 = z.konst("i64", "3")
                                    return [p1, st3, base, e3]

                                def sh_else(z: Region):
                                    st4, sp1 = push3(z, st3, base, m1, depth, n)
                                    return [p1, st4, sp1, zero]

                                return y.iff(shortn, sh_then, sh_else, 4)

                            return x.iff(big, big_then, big_else, 4)

                        return w.iff(cok, got, short, 4)

                    def m2_else(w: Region):
                        is1 = w.prim("eq", [mode, m1])

                        def m1_then(x: Region):
                            done = x.prim("eq", [aux, zero])

                            def done_then(y: Region):
                                return [p, st3, base, zero]

                            def done_else(y: Region):
                                aux1 = y.prim("sub", [aux, one])
                                st4, sp1 = push3(y, st3, base, m1, depth, aux1)
                                st5, sp2 = push3(y, st4, sp1, zero, depth, zero)
                                return [p, st5, sp2, zero]

                            return x.iff(done, done_then, done_else, 4)

                        def m1_else(x: Region):
                            err1, end, act, a, b = x.call("@s2_tone", [blob, p, depth], 5)
                            bad1 = x.prim("lt", [zero, err1])

                            def bad_then(y: Region):
                                return [end, st3, base, err1]

                            def bad_else(y: Region):
                                is_sum = y.prim("eq", [act, m3])

                                def sum_then(z: Region):
                                    st4, sp1 = push3(z, st3, base, m3, a, b)
                                    return [end, st4, sp1, zero]

                                def sum_else(z: Region):
                                    m8c = z.konst("i64", "8")
                                    is_t = z.prim("eq", [act, m8c])

                                    def t_then(q: Region):
                                        st4, sp1 = push3(q, st3, base, m8c, a, zero)
                                        st5, sp2 = push3(q, st4, sp1, zero, b, zero)
                                        return [end, st5, sp2, zero]

                                    def t_else(q: Region):
                                        return [end, st3, base, zero]

                                    return z.iff(is_t, t_then, t_else, 4)

                                return y.iff(is_sum, sum_then, sum_else, 4)

                            return x.iff(bad1, bad_then, bad_else, 4)

                        return w.iff(is1, m1_then, m1_else, 4)

                    return v.iff(is2, m2_then, m2_else, 4)

                return u.iff(is3, m3_then, m3_else, 4)

            return t.iff(is8, m8_then, m8_else, 4)

        return r.iff(idle, idle_then, idle_else, 4)

    def results(body: Region, got):
        finish(body, got)

    write(
        "s2_tstep",
        program(
            "((%blob bytes) (%p i64) (%st buf) (%sp i64) (%err i64)) -> (i64 buf i64 i64)",
            build,
            results,
        ),
    )


def emit_type_entry(name: str, start_mode: str, header: str) -> None:
    # Shared theta driver. start_mode "type" or "types".
    if start_mode == "type":
        sig = "((%blob bytes) (%pos i64) (%depth i64)) -> (i64 i64)"
    else:
        sig = "((%blob bytes) (%pos i64)) -> (i64 i64 i64)"

    def build(r: Region):
        return []

    text_lines = []
    # Hand the driver; the builder is used for the step cells.
    if start_mode == "type":
        text = """
(program [] ((%blob bytes) (%pos i64) (%depth i64)) -> (i64 i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%two (const i64 2))
  (%three (const i64 3))
  (%cap (const i64 8192))
  ((%nok %st0) (prim buf_new %cap %zero))
  (%st1 (call @s1_bput %st0 %zero %zero))
  (%st2 (call @s1_bput %st1 %one %depth))
  (%st3 (call @s1_bput %st2 %two %zero))
  ((%fp %fst %fsp %ferr)
    (theta ((%p i64 %pos) (%st buf %st3) (%sp i64 %three) (%err i64 %zero))
      ((%np %nst %nsp %nerr) (call @s2_tstep %blob %p %st %sp %err))
      (%spz (prim eq %nsp %zero))
      (%bad (prim lt %zero %nerr))
      (%stop (prim or %spz %bad))
      (%cont (prim not %stop))
      (results %cont %np %nst %nsp %nerr)))
  (%drop (prim buf_freeze %fst))
  (results %ferr %fp))
"""
    else:
        text = """
(program [] ((%blob bytes) (%pos i64)) -> (i64 i64 i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%two (const i64 2))
  (%three (const i64 3))
  (%cap (const i64 8192))
  ((%cok %n %p1) (call @s1_u32 %blob %pos))
  ((%err %end %cnt)
    (if %cok
      (then
        (%kmax (const i64 65535))
        (%big (prim lt %kmax %n))
        ((%err %end %cnt)
          (if %big
            (then
              (%e7 (const i64 7))
              (results %e7 %p1 %n))
            (else
              (%blen (prim bytes_len %blob))
              (%rem (prim sub %blen %p1))
              (%short (prim lt %rem %n))
              ((%err %end %cnt)
                (if %short
                  (then
                    (%e3 (const i64 3))
                    (results %e3 %p1 %n))
                  (else
                    ((%nok %st0) (prim buf_new %cap %zero))
                    (%st1 (call @s1_bput %st0 %zero %one))
                    (%st2 (call @s1_bput %st1 %one %zero))
                    (%st3 (call @s1_bput %st2 %two %n))
                    ((%fp %fst %fsp %ferr)
                      (theta ((%p i64 %p1) (%st buf %st3) (%sp i64 %three) (%err i64 %zero))
                        ((%np %nst %nsp %nerr) (call @s2_tstep %blob %p %st %sp %err))
                        (%spz (prim eq %nsp %zero))
                        (%bad (prim lt %zero %nerr))
                        (%stop (prim or %spz %bad))
                        (%cont (prim not %stop))
                        (results %cont %np %nst %nsp %nerr)))
                    (%drop (prim buf_freeze %fst))
                    (results %ferr %fp %n))))
              (results %err %end %cnt))))
        (results %err %end %cnt))
      (else
        (%e3 (const i64 3))
        (results %e3 %pos %zero))))
  (results %err %end %cnt))
"""
    write(name, text)
    _ = (sig, header, text_lines, build)


def main() -> None:
    emit_param()
    emit_at()
    emit_tone()
    emit_tstep()
    emit_type_entry("s2_type", "type", "")
    emit_type_entry("s2_types", "types", "")
    from generate_walk import emit_all_walk

    emit_all_walk()
    from generate_region import emit_region

    emit_region()
    from generate_sem import emit_sem

    emit_sem()
    from generate_caps import emit_caps

    emit_caps()
    from generate_sig import emit_sig

    emit_sig()


if __name__ == "__main__":
    main()
