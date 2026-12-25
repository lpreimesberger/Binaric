"""Region walk for Stage 2 check-encoding decode."""

from generate import Region, finish, program, write


def fget(r: Region, st: str, fi: str, word: str) -> tuple[str, str]:
    st2, val = r.call("@s1_fget", [st, fi, word], 2)
    return st2, val


def fput(r: Region, st: str, fi: str, word: str, val: str) -> str:
    return r.call("@s1_fput", [st, fi, word, val], 1)[0]


def emit_rstep() -> None:
    sig = (
        "((%blob bytes) (%contracts bytes) (%known i64) (%pos i64) (%st buf) (%sp i64) "
        "(%err i64) (%starts bytes) (%chunk buf) (%clen i64) (%regions i64) (%nodes i64)) "
        "-> (i64 buf i64 i64 bytes buf i64 i64 i64)"
    )

    def build(r: Region):
        blob = "%blob"
        contracts = "%contracts"
        known = "%known"
        pos, st, sp, err = "%pos", "%st", "%sp", "%err"
        starts, chunk, clen = "%starts", "%chunk", "%clen"
        regions, nodes = "%regions", "%nodes"
        zero = r.konst("i64", "0")
        one = r.konst("i64", "1")
        spz = r.prim("eq", [sp, zero])
        bad = r.prim("lt", [zero, err])
        idle = r.prim("or", [spz, bad])

        def idle_then(t: Region):
            return [pos, st, sp, err, starts, chunk, clen, regions, nodes]

        def idle_else(t: Region):
            fi = t.prim("sub", [sp, one])
            words = [t.konst("i64", str(i)) for i in range(8)]
            st1, phase = fget(t, st, fi, words[0])
            st2, depth = fget(t, st1, fi, words[1])
            st3, rid = fget(t, st2, fi, words[2])
            st4, rank = fget(t, st3, fi, words[3])
            st5, ncount = fget(t, st4, fi, words[4])
            st6, nargs = fget(t, st5, fi, words[5])
            st7, nres = fget(t, st6, fi, words[6])
            st8, kids = fget(t, st7, fi, words[7])
            is0 = t.prim("eq", [phase, zero])

            def ph0(u: Region):
                return enter_region(
                    u, blob, pos, st8, sp, fi, depth, starts, chunk, clen, regions, nodes, zero, one
                )

            def ph_not0(u: Region):
                is1 = u.prim("eq", [phase, one])

                def ph1(v: Region):
                    done = v.prim("eq", [rank, ncount])

                    def results_phase(w: Region):
                        stn = fput(w, st8, fi, words[0], w.konst("i64", "4"))
                        z = w.konst("i64", "0")
                        stn = fput(w, stn, fi, words[3], z)
                        return [pos, stn, sp, zero, starts, chunk, clen, regions, nodes]

                    def node_phase(w: Region):
                        errp, p1, kind, nk = w.call(
                            "@s2_pay", [blob, pos, contracts, known], 4
                        )
                        badp = w.prim("lt", [zero, errp])

                        def fail(x: Region):
                            return [p1, st8, sp, errp, starts, chunk, clen, regions, nodes]

                        def ok(x: Region):
                            stn = fput(x, st8, fi, words[7], nk)
                            two = x.konst("i64", "2")
                            stn = fput(x, stn, fi, words[0], two)
                            _ = kind
                            return [p1, stn, sp, zero, starts, chunk, clen, regions, nodes]

                        return w.iff(badp, fail, ok, 9)

                    return v.iff(done, results_phase, node_phase, 9)

                def ph_not1(v: Region):
                    two = v.konst("i64", "2")
                    is2 = v.prim("eq", [phase, two])

                    def ph2(w: Region):
                        more = w.prim("lt", [zero, kids])

                        def push_child(x: Region):
                            kids1 = x.prim("sub", [kids, one])
                            stn = fput(x, st8, fi, words[7], kids1)
                            # push child frame at index sp
                            d1 = x.prim("add", [depth, one])
                            z = x.konst("i64", "0")
                            stn = fput(x, stn, sp, words[0], z)
                            stn = fput(x, stn, sp, words[1], d1)
                            stn = fput(x, stn, sp, words[2], regions)
                            stn = fput(x, stn, sp, words[3], z)
                            stn = fput(x, stn, sp, words[4], z)
                            stn = fput(x, stn, sp, words[5], z)
                            stn = fput(x, stn, sp, words[6], z)
                            stn = fput(x, stn, sp, words[7], z)
                            sp1 = x.prim("add", [sp, one])
                            return [pos, stn, sp1, zero, starts, chunk, clen, regions, nodes]

                        def inputs_phase(x: Region):
                            three = x.konst("i64", "3")
                            stn = fput(x, st8, fi, words[0], three)
                            z = x.konst("i64", "0")
                            stn = fput(x, stn, fi, words[7], z)
                            return [pos, stn, sp, zero, starts, chunk, clen, regions, nodes]

                        return w.iff(more, push_child, inputs_phase, 9)

                    def ph_not2(w: Region):
                        three = w.konst("i64", "3")
                        is3 = w.prim("eq", [phase, three])

                        def ph3(x: Region):
                            return read_inputs(
                                x, blob, pos, st8, sp, fi, rank, ncount, nargs, words, zero, one,
                                starts, chunk, clen, regions, nodes,
                            )

                        def ph4(x: Region):
                            return read_results(
                                x, blob, pos, st8, sp, fi, rank, ncount, nargs, nres, words, zero,
                                one, starts, chunk, clen, regions, nodes,
                            )

                        return w.iff(is3, ph3, ph4, 9)

                    return v.iff(is2, ph2, ph_not2, 9)

                return u.iff(is1, ph1, ph_not1, 9)

            _ = (rid, nres)
            return t.iff(is0, ph0, ph_not0, 9)

        return r.iff(idle, idle_then, idle_else, 9)

    def results(body: Region, got):
        finish(body, got)

    write("s2_rstep", program(sig, build, results))


def enter_region(r, blob, pos, st, sp, fi, depth, starts, chunk, clen, regions, nodes, zero, one):
    k64 = r.konst("i64", "64")
    deep = r.prim("lt", [k64, depth])

    def deep_then(t: Region):
        e6 = t.konst("i64", "6")
        return [pos, st, sp, e6, starts, chunk, clen, regions, nodes]

    def deep_else(t: Region):
        kreg = t.konst("i64", "65535")
        full = t.prim("lt", [regions, kreg])
        nofull = t.prim("not", [full])

        def full_then(u: Region):
            e7 = u.konst("i64", "7")
            return [pos, st, sp, e7, starts, chunk, clen, regions, nodes]

        def full_else(u: Region):
            # record start offset
            so, sc, sl = u.call("@s1_put32", [starts, chunk, clen, pos], 3)
            reg2 = u.prim("add", [regions, one])
            e1, p1, nargs = u.call("@s2_types", [blob, pos], 3)
            bad1 = u.prim("lt", [zero, e1])

            def b1(v: Region):
                return [p1, st, sp, e1, so, sc, sl, reg2, nodes]

            def ok1(v: Region):
                e2, p2, nres = v.call("@s2_types", [blob, p1], 3)
                bad2 = v.prim("lt", [zero, e2])

                def b2(w: Region):
                    return [p2, st, sp, e2, so, sc, sl, reg2, nodes]

                def ok2(w: Region):
                    cok, ncount, p3 = w.call("@s1_u32", [blob, p2], 3)

                    def short(x: Region):
                        e3 = x.konst("i64", "3")
                        return [p2, st, sp, e3, so, sc, sl, reg2, nodes]

                    def got(x: Region):
                        kmax = x.konst("i64", "100000")
                        big = x.prim("lt", [kmax, ncount])
                        summed = x.prim("add", [nodes, ncount])
                        big2 = x.prim("lt", [kmax, summed])
                        over = x.prim("or", [big, big2])

                        def over_then(y: Region):
                            e7 = y.konst("i64", "7")
                            return [p3, st, sp, e7, so, sc, sl, reg2, nodes]

                        def over_else(y: Region):
                            blen = y.prim("bytes_len", [blob])
                            rem = y.prim("sub", [blen, p3])
                            five = y.konst("i64", "5")
                            need = y.prim("mul", [ncount, five])
                            shortn = y.prim("lt", [rem, need])

                            def sh_then(z: Region):
                                e3 = z.konst("i64", "3")
                                return [p3, st, sp, e3, so, sc, sl, reg2, nodes]

                            def sh_else(z: Region):
                                nodes2 = z.prim("add", [nodes, ncount])
                                words = [z.konst("i64", str(i)) for i in range(8)]
                                stn = fput(z, st, fi, words[0], one)
                                stn = fput(z, stn, fi, words[2], regions)
                                stn = fput(z, stn, fi, words[4], ncount)
                                stn = fput(z, stn, fi, words[5], nargs)
                                stn = fput(z, stn, fi, words[6], nres)
                                z0 = z.konst("i64", "0")
                                stn = fput(z, stn, fi, words[3], z0)
                                return [p3, stn, sp, zero, so, sc, sl, reg2, nodes2]

                            return y.iff(shortn, sh_then, sh_else, 9)

                        return x.iff(over, over_then, over_else, 9)

                    return w.iff(cok, got, short, 9)

                return v.iff(bad2, b2, ok2, 9)

            return u.iff(bad1, b1, ok1, 9)

        return t.iff(nofull, full_then, full_else, 9)

    return r.iff(deep, deep_then, deep_else, 9)


def read_inputs(r, blob, pos, st, sp, fi, rank, ncount, nargs, words, zero, one, starts, chunk, clen, regions, nodes):
    cok, icount, p1 = r.call("@s1_u32", [blob, pos], 3)

    def short(t: Region):
        e3 = t.konst("i64", "3")
        return [pos, st, sp, e3, starts, chunk, clen, regions, nodes]

    def got(t: Region):
        kmax = t.konst("i64", "65535")
        big = t.prim("lt", [kmax, icount])

        def big_then(u: Region):
            e7 = u.konst("i64", "7")
            return [p1, st, sp, e7, starts, chunk, clen, regions, nodes]

        def big_else(u: Region):
            return edge_loop(
                u, blob, p1, icount, nargs, ncount, zero, rank, zero, st, sp, fi, words, one,
                starts, chunk, clen, regions, nodes, True,
            )

        return t.iff(big, big_then, big_else, 9)

    return r.iff(cok, got, short, 9)


def edge_loop(r, blob, pos, count, nargs, ncount, dst_kind, dst_idx, port0, st, sp, fi, words, one, starts, chunk, clen, regions, nodes, inputs):
    # Call helper s2_eloop
    err, end = r.call(
        "@s2_eloop",
        [blob, pos, nargs, ncount, dst_kind, dst_idx, count],
        2,
    )
    zero = r.konst("i64", "0")
    bad = r.prim("lt", [zero, err])
    _ = port0

    def fail(t: Region):
        return [end, st, sp, err, starts, chunk, clen, regions, nodes]

    def ok(t: Region):
        if inputs:
            rank1 = t.prim("add", [dst_idx, one])
            stn = fput(t, st, fi, words[3], rank1)
            phase1 = t.konst("i64", "1")
            stn = fput(t, stn, fi, words[0], phase1)
            return [end, stn, sp, zero, starts, chunk, clen, regions, nodes]
        # results done: pop frame
        sp1 = t.prim("sub", [sp, one])
        return [end, st, sp1, zero, starts, chunk, clen, regions, nodes]

    return r.iff(bad, fail, ok, 9)


def read_results(r, blob, pos, st, sp, fi, rank, ncount, nargs, nres, words, zero, one, starts, chunk, clen, regions, nodes):
    cok, rc, p1 = r.call("@s1_u32", [blob, pos], 3)
    _ = (fi, words, rank)

    def short(t: Region):
        e3 = t.konst("i64", "3")
        return [pos, st, sp, e3, starts, chunk, clen, regions, nodes]

    def got(t: Region):
        same = t.prim("eq", [rc, nres])

        def bad(u: Region):
            e17 = u.konst("i64", "17")
            return [p1, st, sp, e17, starts, chunk, clen, regions, nodes]

        def good(u: Region):
            onek = u.konst("i64", "1")
            # region id is not passed; result dst_idx is the result index, handled by eloop from 0.
            # We need region id for nothing. dst_kind 1, dst_idx increments, dst_port 0.
            return edge_loop(
                u, blob, p1, rc, nargs, ncount, onek, zero, zero, st, sp, fi, words, one,
                starts, chunk, clen, regions, nodes, False,
            )

        return t.iff(same, good, bad, 9)

    return r.iff(cok, got, short, 9)


def emit_eloop() -> None:
    write(
        "s2_eloop",
        """
; Decode %count edges. dst_idx starts at 0 and increments. dst_port is 0 for results and the port index for inputs.
; %dkind 0 means inputs (dst_idx is node rank, dst_port increments). %dkind 1 means results.
(program [] ((%blob bytes) (%pos i64) (%nargs i64) (%ncount i64) (%dkind i64) (%didx i64) (%count i64)) -> (i64 i64)
  (%zero (const i64 0))
  (%one (const i64 1))
  ((%ferr %fp %fi)
    (theta ((%err i64 %zero) (%p i64 %pos) (%i i64 %zero))
      (%more (prim lt %i %count))
      (%ok (prim eq %err %zero))
      (%go (prim and %more %ok))
      ((%err2 %p2 %i2)
        (if %go
          (then
            (%isz (prim eq %dkind %zero))
            ((%dk %di %dp)
              (if %isz
                (then (results %dkind %didx %i))
                (else (results %dkind %i %zero))))
            ((%e %p3) (call @s2_edge %blob %p %nargs %ncount %dk %di %dp))
            (%i3 (prim add %i %one))
            (results %e %p3 %i3))
          (else
            (results %err %p %i))))
      (%more2 (prim lt %i2 %count))
      (%ok2 (prim eq %err2 %zero))
      (%cont (prim and %more2 %ok2))
      (results %cont %err2 %p2 %i2)))
  (results %ferr %fp))
""",
    )


def emit_walk() -> None:
    write(
        "s2_walk",
        """
; Decode a check-encoding region tree. Returns (err, pos, starts).
(program [] ((%blob bytes) (%pos i64) (%contracts bytes) (%known i64)) -> (i64 i64 bytes)
  (%zero (const i64 0))
  (%one (const i64 1))
  (%cap (const i64 8192))
  (%scap (const i64 32768))
  (%empty (const bytes #x""))
  ((%nok %st0) (prim buf_new %cap %zero))
  ((%cok %chunk0) (prim buf_new %scap %zero))
  (%w0 (const i64 0))
  (%st1 (call @s1_fput %st0 %zero %w0 %zero))
  ((%fp %fst %fsp %ferr %fstart %fchunk %fclen %freg %fnodes)
    (theta ((%p i64 %pos) (%st buf %st1) (%sp i64 %one) (%err i64 %zero) (%starts bytes %empty) (%chunk buf %chunk0) (%clen i64 %zero) (%regions i64 %zero) (%nodes i64 %zero))
      ((%np %nst %nsp %nerr %ns %nc %nl %nr %nn)
        (call @s2_rstep %blob %contracts %known %p %st %sp %err %starts %chunk %clen %regions %nodes))
      (%spz (prim eq %nsp %zero))
      (%bad (prim lt %zero %nerr))
      (%stop (prim or %spz %bad))
      (%cont (prim not %stop))
      (results %cont %np %nst %nsp %nerr %ns %nc %nl %nr %nn)))
  (%drop (prim buf_freeze %fst))
  (%bad2 (prim lt %zero %ferr))
  ((%starts_out)
    (if %bad2
      (then
        (%dropc (prim buf_freeze %fchunk))
        (results %empty))
      (else
        (%fin (call @s1_finish %fstart %fchunk %fclen))
        (results %fin))))
  (results %ferr %fp %starts_out))
""",
    )


def emit_region() -> None:
    emit_eloop()
    emit_rstep()
    emit_walk()
