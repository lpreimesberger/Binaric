"""Decode-walk cells for the Stage 2 checker."""

from generate import Region, finish, program, write


def emit_utf() -> None:
    def build(r: Region):
        blob, pos = "%blob", "%pos"
        zero = r.konst("i64", "0")
        cok, n, p1 = r.call("@s1_u32", [blob, pos], 3)
        empty = r.konst("bytes", '#x""')

        def short(t: Region):
            e3 = t.konst("i64", "3")
            return [e3, pos, empty]

        def got(t: Region):
            sok, sl, p2 = t.call("@s1_slice", [blob, p1, n], 3)

            def bad(u: Region):
                e3 = u.konst("i64", "3")
                return [e3, p1, empty]

            def ok(u: Region):
                return [zero, p2, sl]

            return t.iff(sok, ok, bad, 3)

        return r.iff(cok, got, short, 3)

    def results(body: Region, got):
        finish(body, got)

    write("s2_raw", program("((%blob bytes) (%pos i64)) -> (i64 i64 bytes)", build, results))


def emit_pay() -> None:
    def build(r: Region):
        blob, pos, contracts, known = "%blob", "%pos", "%contracts", "%known"
        zero = r.konst("i64", "0")
        kok, kind, p0 = r.call("@s1_u8", [blob, pos], 3)

        def short(t: Region):
            e3 = t.konst("i64", "3")
            return [e3, pos, zero, zero]

        def got(t: Region):
            return decode_kind(t, blob, p0, kind, contracts, known, zero)

        return r.iff(kok, got, short, 4)

    def results(body: Region, got):
        finish(body, got)

    write(
        "s2_pay",
        program(
            "((%blob bytes) (%pos i64) (%contracts bytes) (%known i64)) -> (i64 i64 i64 i64)",
            build,
            results,
        ),
    )


def decode_kind(r, blob, p0, kind, contracts, known, zero):
    tags = {i: r.konst("i64", str(i)) for i in range(14)}
    is0 = r.prim("eq", [kind, tags[0]])

    def k0(t: Region):
        return const_payload(t, blob, p0, kind, zero)

    def not0(t: Region):
        is1 = t.prim("eq", [kind, tags[1]])

        def k1(u: Region):
            cok, code, p1 = u.call("@s1_u8", [blob, p0], 3)

            def short(v: Region):
                e3 = v.konst("i64", "3")
                return [e3, p0, kind, zero]

            def got(v: Region):
                hit = v.call("@s1_has_prim", [contracts, code], 1)[0]

                def yes(w: Region):
                    return [zero, p1, kind, zero]

                def no(w: Region):
                    e14 = w.konst("i64", "14")
                    return [e14, p1, kind, zero]

                return v.iff(hit, yes, no, 4)

            return u.iff(cok, got, short, 4)

        def not1(u: Region):
            is2 = u.prim("eq", [kind, tags[2]])

            def k2(v: Region):
                return contract_payload(v, blob, p0, kind, contracts, zero, "0", False)

            def not2(v: Region):
                is3 = v.prim("eq", [kind, tags[3]])

                def k3(w: Region):
                    return gamma_payload(w, blob, p0, kind, zero)

                def not3(w: Region):
                    is4 = w.prim("eq", [kind, tags[4]])

                    def k4(x: Region):
                        return theta_payload(x, blob, p0, kind, zero)

                    def not4(x: Region):
                        is5 = x.prim("eq", [kind, tags[5]])

                        def k5(y: Region):
                            err, end = y.call("@s2_type", [blob, p0, zero], 2)
                            return [err, end, kind, zero]

                        def not5(y: Region):
                            is6 = y.prim("eq", [kind, tags[6]])

                            def k6(z: Region):
                                return call_payload(z, blob, p0, kind, known, zero, True)

                            def not6(z: Region):
                                is7 = z.prim("eq", [kind, tags[7]])

                                def k7(q: Region):
                                    return inject_payload(q, blob, p0, kind, zero)

                                def not7(q: Region):
                                    is8 = q.prim("eq", [kind, tags[8]])

                                    def k8(s: Region):
                                        return match_payload(s, blob, p0, kind, zero)

                                    def not8(s: Region):
                                        is9 = s.prim("eq", [kind, tags[9]])

                                        def k9(u: Region):
                                            return contract_payload(
                                                u, blob, p0, kind, contracts, zero, "1", True
                                            )

                                        def not9(u: Region):
                                            is10 = u.prim("eq", [kind, tags[10]])

                                            def k10(v: Region):
                                                err, end, _n = v.call("@s2_types", [blob, p0], 3)
                                                return [err, end, kind, zero]

                                            def not10(v: Region):
                                                is11 = v.prim("eq", [kind, tags[11]])

                                                def k11(w: Region):
                                                    return par_payload(w, blob, p0, kind, zero)

                                                def not11(w: Region):
                                                    is12 = w.prim("eq", [kind, tags[12]])

                                                    def k12(x: Region):
                                                        return call_payload(
                                                            x, blob, p0, kind, known, zero, False
                                                        )

                                                    def not12(x: Region):
                                                        is13 = x.prim("eq", [kind, tags[13]])

                                                        def k13(y: Region):
                                                            return chan_payload(y, blob, p0, kind, zero)

                                                        def bad(y: Region):
                                                            e12 = y.konst("i64", "12")
                                                            return [e12, p0, kind, zero]

                                                        return x.iff(is13, k13, bad, 4)

                                                    return w.iff(is12, k12, not12, 4)

                                                return v.iff(is11, k11, not11, 4)

                                            return u.iff(is10, k10, not10, 4)

                                        return s.iff(is9, k9, not9, 4)

                                    return q.iff(is8, k8, not8, 4)

                                return z.iff(is7, k7, not7, 4)

                            return y.iff(is6, k6, not6, 4)

                        return x.iff(is5, k5, not5, 4)

                    return w.iff(is4, k4, not4, 4)

                return v.iff(is3, k3, not3, 4)

            return u.iff(is2, k2, not2, 4)

        return t.iff(is1, k1, not1, 4)

    return r.iff(is0, k0, not0, 4)


def const_payload(r, blob, p0, kind, zero):
    lok, lit, p1 = r.call("@s1_u8", [blob, p0], 3)

    def short(t: Region):
        e3 = t.konst("i64", "3")
        return [e3, p0, kind, zero]

    def got(t: Region):
        z = t.konst("i64", "0")
        one = t.konst("i64", "1")
        two = t.konst("i64", "2")
        three = t.konst("i64", "3")
        is0 = t.prim("eq", [lit, z])

        def i64_then(u: Region):
            ok, _v, p2 = u.call("@s1_u64", [blob, p1], 3)

            def bad(v: Region):
                e3 = v.konst("i64", "3")
                return [e3, p1, kind, zero]

            def good(v: Region):
                return [zero, p2, kind, zero]

            return u.iff(ok, good, bad, 4)

        def i64_else(u: Region):
            is1 = u.prim("eq", [lit, one])

            def b_then(v: Region):
                ok, bv, p2 = v.call("@s1_u8", [blob, p1], 3)

                def bad(w: Region):
                    e3 = w.konst("i64", "3")
                    return [e3, p1, kind, zero]

                def good(w: Region):
                    z0 = w.prim("eq", [bv, zero])
                    o1 = w.prim("eq", [bv, one])
                    okb = w.prim("or", [z0, o1])

                    def yes(x: Region):
                        return [zero, p2, kind, zero]

                    def no(x: Region):
                        e16 = x.konst("i64", "16")
                        return [e16, p2, kind, zero]

                    return w.iff(okb, yes, no, 4)

                return v.iff(ok, good, bad, 4)

            def b_else(v: Region):
                is2 = v.prim("eq", [lit, two])

                def s_then(w: Region):
                    err, p2, sl = w.call("@s2_raw", [blob, p1], 3)
                    bad = w.prim("lt", [zero, err])

                    def bad_then(x: Region):
                        return [err, p2, kind, zero]

                    def bad_else(x: Region):
                        utf = x.call("@s1_utf8", [sl], 1)[0]

                        def yes(y: Region):
                            return [zero, p2, kind, zero]

                        def no(y: Region):
                            e8 = y.konst("i64", "8")
                            return [e8, p2, kind, zero]

                        return x.iff(utf, yes, no, 4)

                    return w.iff(bad, bad_then, bad_else, 4)

                def s_else(w: Region):
                    is3 = w.prim("eq", [lit, three])

                    def by_then(x: Region):
                        err, p2, _sl = x.call("@s2_raw", [blob, p1], 3)
                        return [err, p2, kind, zero]

                    def by_else(x: Region):
                        e13 = x.konst("i64", "13")
                        return [e13, p1, kind, zero]

                    return w.iff(is3, by_then, by_else, 4)

                return v.iff(is2, s_then, s_else, 4)

            return u.iff(is1, b_then, b_else, 4)

        return t.iff(is0, i64_then, i64_else, 4)

    return r.iff(lok, got, short, 4)


def contract_payload(r, blob, p0, kind, contracts, zero, kind_s, periph):
    err, p1, sl = r.call("@s2_raw", [blob, p0], 3)
    bad = r.prim("lt", [zero, err])

    def bad_then(t: Region):
        return [err, p1, kind, zero]

    def bad_else(t: Region):
        utf = t.call("@s1_utf8", [sl], 1)[0]

        def no(u: Region):
            e8 = u.konst("i64", "8")
            return [e8, p1, kind, zero]

        def yes(u: Region):
            kk = u.konst("i64", kind_s)
            hit = u.call("@s1_has_id", [contracts, kk, sl], 1)[0]

            def miss(v: Region):
                e15 = v.konst("i64", "15")
                return [e15, p1, kind, zero]

            def hit_then(v: Region):
                if not periph:
                    return [zero, p1, kind, zero]
                ok, _par, p2 = v.call("@s1_u16", [blob, p1], 3)

                def short(w: Region):
                    e3 = w.konst("i64", "3")
                    return [e3, p1, kind, zero]

                def good(w: Region):
                    return [zero, p2, kind, zero]

                return v.iff(ok, good, short, 4)

            return u.iff(hit, hit_then, miss, 4)

        return t.iff(utf, yes, no, 4)

    return r.iff(bad, bad_then, bad_else, 4)


def gamma_payload(r, blob, p0, kind, zero):
    e1, p1, _n1 = r.call("@s2_types", [blob, p0], 3)
    bad1 = r.prim("lt", [zero, e1])

    def b1(t: Region):
        return [e1, p1, kind, zero]

    def ok1(t: Region):
        e2, p2, _n2 = t.call("@s2_types", [blob, p1], 3)
        bad2 = t.prim("lt", [zero, e2])

        def b2(u: Region):
            return [e2, p2, kind, zero]

        def ok2(u: Region):
            two = u.konst("i64", "2")
            return [zero, p2, kind, two]

        return t.iff(bad2, b2, ok2, 4)

    return r.iff(bad1, b1, ok1, 4)


def theta_payload(r, blob, p0, kind, zero):
    err, end, _n = r.call("@s2_types", [blob, p0], 3)
    bad = r.prim("lt", [zero, err])

    def yes(t: Region):
        return [err, end, kind, zero]

    def no(t: Region):
        one = t.konst("i64", "1")
        return [zero, end, kind, one]

    return r.iff(bad, yes, no, 4)


def call_payload(r, blob, p0, kind, known, zero, has_results):
    n32 = r.konst("i64", "32")
    ok, _h, p1 = r.call("@s1_slice", [blob, p0, n32], 3)

    def short(t: Region):
        e3 = t.konst("i64", "3")
        return [e3, p0, kind, zero]

    def got(t: Region):
        e1, p2, _n = t.call("@s2_types", [blob, p1], 3)
        bad1 = t.prim("lt", [zero, e1])

        def b1(u: Region):
            return [e1, p2, kind, zero]

        def ok1(u: Region):
            if has_results:
                e2, p3, _m = u.call("@s2_types", [blob, p2], 3)
            else:
                e2 = u.konst("i64", "0")
                p3 = p2
            bad2 = u.prim("lt", [zero, e2])

            def b2(v: Region):
                return [e2, p3, kind, zero]

            def ok2(v: Region):
                eok, bits, p4 = v.call("@s1_u64", [blob, p3], 3)

                def shortb(w: Region):
                    e3 = w.konst("i64", "3")
                    return [e3, p3, kind, zero]

                def gotb(w: Region):
                    good = w.call("@s1_bits_ok", [bits, known], 1)[0]

                    def yes(x: Region):
                        return [zero, p4, kind, zero]

                    def no(x: Region):
                        e2b = x.konst("i64", "2")
                        return [e2b, p4, kind, zero]

                    return w.iff(good, yes, no, 4)

                return v.iff(eok, gotb, shortb, 4)

            return u.iff(bad2, b2, ok2, 4)

        return t.iff(bad1, b1, ok1, 4)

    return r.iff(ok, got, short, 4)


def inject_payload(r, blob, p0, kind, zero):
    err, end = r.call("@s2_type", [blob, p0, zero], 2)
    bad = r.prim("lt", [zero, err])

    def bad_then(t: Region):
        return [err, end, kind, zero]

    def bad_else(t: Region):
        tagb = t.call("@s2_at1", [blob, p0], 1)[0]
        five = t.konst("i64", "5")
        is_sum = t.prim("eq", [tagb, five])

        def not_sum(u: Region):
            e17 = u.konst("i64", "17")
            return [e17, end, kind, zero]

        def is_sum_then(u: Region):
            one = u.konst("i64", "1")
            at = u.prim("add", [p0, one])
            nv = u.call("@s2_at", [blob, at], 1)[0]
            ok, tag, p2 = u.call("@s1_u16", [blob, end], 3)

            def short(v: Region):
                e3 = v.konst("i64", "3")
                return [e3, end, kind, zero]

            def got(v: Region):
                oob = v.prim("lt", [tag, nv])
                good = v.prim("not", [oob])
                # tag >= nv is out of bounds. lt is tag < nv, so in-bounds when tag < nv.
                inb = v.prim("lt", [tag, nv])

                def yes(w: Region):
                    return [zero, p2, kind, zero]

                def no(w: Region):
                    e17 = w.konst("i64", "17")
                    return [e17, p2, kind, zero]

                _ = (oob, good)
                return v.iff(inb, yes, no, 4)

            return u.iff(ok, got, short, 4)

        return t.iff(is_sum, is_sum_then, not_sum, 4)

    return r.iff(bad, bad_then, bad_else, 4)


def match_payload(r, blob, p0, kind, zero):
    err, end = r.call("@s2_type", [blob, p0, zero], 2)
    bad = r.prim("lt", [zero, err])

    def bad_then(t: Region):
        return [err, end, kind, zero]

    def bad_else(t: Region):
        tagb = t.call("@s2_at1", [blob, p0], 1)[0]
        five = t.konst("i64", "5")
        is_sum = t.prim("eq", [tagb, five])

        def not_sum(u: Region):
            e17 = u.konst("i64", "17")
            return [e17, end, kind, zero]

        def yes(u: Region):
            one = u.konst("i64", "1")
            at = u.prim("add", [p0, one])
            nv = u.call("@s2_at", [blob, at], 1)[0]
            e1, p1, _a = u.call("@s2_types", [blob, end], 3)
            bad1 = u.prim("lt", [zero, e1])

            def b1(v: Region):
                return [e1, p1, kind, zero]

            def ok1(v: Region):
                e2, p2, _b = v.call("@s2_types", [blob, p1], 3)
                bad2 = v.prim("lt", [zero, e2])

                def b2(w: Region):
                    return [e2, p2, kind, zero]

                def ok2(w: Region):
                    return [zero, p2, kind, nv]

                return v.iff(bad2, b2, ok2, 4)

            return u.iff(bad1, b1, ok1, 4)

        return t.iff(is_sum, yes, not_sum, 4)

    return r.iff(bad, bad_then, bad_else, 4)


def par_payload(r, blob, p0, kind, zero):
    cok, n, p1 = r.call("@s1_u32", [blob, p0], 3)

    def short(t: Region):
        e3 = t.konst("i64", "3")
        return [e3, p0, kind, zero]

    def got(t: Region):
        z = t.prim("eq", [n, zero])
        k64 = t.konst("i64", "64")
        big = t.prim("lt", [k64, n])
        bad = t.prim("or", [z, big])

        def bad_then(u: Region):
            e18 = u.konst("i64", "18")
            return [e18, p1, kind, zero]

        def bad_else(u: Region):
            # Decode 2*n type slices with a theta.
            return par_slices(u, blob, p1, n, kind, zero)

        return t.iff(bad, bad_then, bad_else, 4)

    return r.iff(cok, got, short, 4)


def par_slices(r, blob, p1, n, kind, zero):
    two = r.konst("i64", "2")
    total = r.prim("mul", [n, two])
    # theta over slice index
    # We'll emit a nested theta manually via Region lines? Builder has no theta.
    # Use a helper cell s2_pslice instead.
    err, end = r.call("@s2_pslice", [blob, p1, total], 2)
    bad = r.prim("lt", [zero, err])

    def yes(t: Region):
        return [err, end, kind, zero]

    def no(t: Region):
        return [zero, end, kind, n]

    return r.iff(bad, yes, no, 4)


def chan_payload(r, blob, p0, kind, zero):
    cok, op, p1 = r.call("@s1_u8", [blob, p0], 3)

    def short(t: Region):
        e3 = t.konst("i64", "3")
        return [e3, p0, kind, zero]

    def got(t: Region):
        seven = t.konst("i64", "7")
        ten = t.konst("i64", "10")
        eight = t.konst("i64", "8")
        nine = t.konst("i64", "9")
        is7 = t.prim("eq", [op, seven])
        is10 = t.prim("eq", [op, ten])
        one_word = t.prim("or", [is7, is10])
        is8 = t.prim("eq", [op, eight])
        is9 = t.prim("eq", [op, nine])
        two_word = t.prim("or", [is8, is9])

        def after_words(u: Region, pos_after):
            k12 = u.konst("i64", "12")
            too = u.prim("lt", [k12, op])

            def badop(v: Region):
                e18 = v.konst("i64", "18")
                return [e18, pos_after, kind, zero]

            def okop(v: Region):
                err, end = v.call("@s2_type", [blob, pos_after, zero], 2)
                return [err, end, kind, zero]

            return u.iff(too, badop, okop, 4)

        def one_then(u: Region):
            ok, _w, p2 = u.call("@s1_u16", [blob, p1], 3)

            def shortw(v: Region):
                e3 = v.konst("i64", "3")
                return [e3, p1, kind, zero]

            def gotw(v: Region):
                return after_words(v, p2)

            return u.iff(ok, gotw, shortw, 4)

        def one_else(u: Region):
            def two_then(v: Region):
                ok1, _a, p2 = v.call("@s1_u16", [blob, p1], 3)
                ok2, _b, p3 = v.call("@s1_u16", [blob, p2], 3)
                both = v.prim("and", [ok1, ok2])

                def shortw(w: Region):
                    e3 = w.konst("i64", "3")
                    return [e3, p1, kind, zero]

                def gotw(w: Region):
                    return after_words(w, p3)

                return v.iff(both, gotw, shortw, 4)

            def two_else(v: Region):
                return after_words(v, p1)

            return u.iff(two_word, two_then, two_else, 4)

        return t.iff(one_word, one_then, one_else, 4)

    return r.iff(cok, got, short, 4)


def emit_at1() -> None:
    write(
        "s2_at1",
        """
(program [] ((%b bytes) (%off i64)) -> (i64)
  ((%ok %v) (prim bytes_at %b %off))
  (results %v))
""",
    )


def emit_pslice() -> None:
    write(
        "s2_pslice",
        """
(program [] ((%blob bytes) (%pos i64) (%n i64)) -> (i64 i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  ((%ferr %fp %fi)
    (theta ((%err i64 %zero) (%p i64 %pos) (%i i64 %zero))
      (%more (prim lt %i %n))
      (%ok (prim eq %err %zero))
      (%go (prim and %more %ok))
      ((%err2 %p2 %i2)
        (if %go
          (then
            ((%e %p3 %c) (call @s2_types %blob %p))
            (%i3 (prim add %i %one))
            (results %e %p3 %i3))
          (else
            (results %err %p %i))))
      (%more2 (prim lt %i2 %n))
      (%ok2 (prim eq %err2 %zero))
      (%cont (prim and %more2 %ok2))
      (results %cont %err2 %p2 %i2)))
  (results %ferr %fp))
""",
    )


def emit_edge() -> None:
    def build(r: Region):
        blob, pos = "%blob", "%pos"
        nargs, ncount = "%nargs", "%ncount"
        dk, di, dp = "%dk", "%di", "%dp"
        zero = r.konst("i64", "0")
        k0, sk, p1 = r.call("@s1_u8", [blob, pos], 3)
        k1, si, p2 = r.call("@s1_u32", [blob, p1], 3)
        k2, sp, p3 = r.call("@s1_u16", [blob, p2], 3)
        k3, gdk, p4 = r.call("@s1_u8", [blob, p3], 3)
        k4, gdi, p5 = r.call("@s1_u32", [blob, p4], 3)
        k5, gdp, p6 = r.call("@s1_u16", [blob, p5], 3)
        a = r.prim("and", [k0, k1])
        b = r.prim("and", [k2, k3])
        c = r.prim("and", [k4, k5])
        ab = r.prim("and", [a, b])
        allok = r.prim("and", [ab, c])

        def short(t: Region):
            e3 = t.konst("i64", "3")
            return [e3, pos]

        def got(t: Region):
            dok = t.prim("eq", [gdk, dk])
            iok = t.prim("eq", [gdi, di])
            pok = t.prim("eq", [gdp, dp])
            d0 = t.prim("and", [dok, iok])
            dst = t.prim("and", [d0, pok])

            def bad_dst(u: Region):
                e17 = u.konst("i64", "17")
                return [e17, p6]

            def good_dst(u: Region):
                sk0 = u.prim("eq", [sk, zero])

                def src0(v: Region):
                    pz = v.prim("eq", [sp, zero])
                    inn = v.prim("lt", [si, nargs])
                    ok = v.prim("and", [pz, inn])

                    def yes(w: Region):
                        return [zero, p6]

                    def no(w: Region):
                        e17 = w.konst("i64", "17")
                        return [e17, p6]

                    return v.iff(ok, yes, no, 2)

                def not0(v: Region):
                    one = v.konst("i64", "1")
                    sk1 = v.prim("eq", [sk, one])

                    def src1(w: Region):
                        inn = w.prim("lt", [si, ncount])

                        def yes(x: Region):
                            return [zero, p6]

                        def no(x: Region):
                            e17 = x.konst("i64", "17")
                            return [e17, p6]

                        return w.iff(inn, yes, no, 2)

                    def badk(w: Region):
                        e17 = w.konst("i64", "17")
                        return [e17, p6]

                    return v.iff(sk1, src1, badk, 2)

                return u.iff(sk0, src0, not0, 2)

            return t.iff(dst, good_dst, bad_dst, 2)

        return r.iff(allok, got, short, 2)

    def results(body: Region, got):
        finish(body, got)

    write(
        "s2_edge",
        program(
            "((%blob bytes) (%pos i64) (%nargs i64) (%ncount i64) (%dk i64) (%di i64) (%dp i64)) -> (i64 i64)",
            build,
            results,
        ),
    )


def emit_all_walk() -> None:
    emit_utf()
    emit_at1()
    emit_pslice()
    emit_pay()
    emit_edge()
