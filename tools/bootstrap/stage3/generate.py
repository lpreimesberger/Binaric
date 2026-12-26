#!/usr/bin/env python3
"""Emit the Stage 3 pure-Binaric canonicalizer cells."""

from pathlib import Path

OUT = Path(__file__).resolve().parent


class Sx:
    def __init__(self) -> None:
        self.n = 0

    def fresh(self, prefix: str = "v") -> str:
        self.n += 1
        return f"%{prefix}{self.n}"


class R:
    def __init__(self, sx: Sx) -> None:
        self.sx = sx
        self.lines: list[str] = []

    def let(self, expr: str, prefix: str = "v") -> str:
        name = self.sx.fresh(prefix)
        self.lines.append(f"({name} {expr})")
        return name

    def call(self, callee: str, args: list[str], n: int) -> list[str]:
        names = [self.sx.fresh("c") for _ in range(n)]
        argv = " ".join(args)
        target = callee if callee.startswith("@") else f"@{callee}"
        self.lines.append(f"(({' '.join(names)}) (call {target} {argv}))")
        return names

    def prim(self, op: str, args: list[str], n: int = 1):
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
        then_r = R(self.sx)
        then_res = then_fn(then_r)
        else_r = R(self.sx)
        else_res = else_fn(else_r)
        if len(then_res) != n or len(else_res) != n:
            raise RuntimeError(f"if arity {then_res} {else_res}")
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

    def theta(self, header: str, body_fn, n: int) -> list[str]:
        names = [self.sx.fresh("t") for _ in range(n)]
        body = R(self.sx)
        cont, state = body_fn(body)
        if len(state) != n:
            raise RuntimeError(f"theta state {state}")
        self.lines.append(f"(({' '.join(names)})")
        self.lines.append(f"  (theta {header}")
        for line in body.lines:
            self.lines.append("    " + line)
        self.lines.append(f"    (results {cont} {' '.join(state)})))")
        return names


def write(name: str, text: str) -> None:
    path = OUT / f"{name}.sexpr"
    path.write_text(text.strip() + "\n", encoding="utf-8")
    print(f"wrote {path.name} ({path.stat().st_size} bytes)")


def program(sig: str, build) -> str:
    sx = Sx()
    body = R(sx)
    results = build(body)
    lines = [f"(program [] {sig}"]
    for line in body.lines:
        lines.append("  " + line)
    lines.append(f"  (results {' '.join(results)})")
    lines.append(")")
    return "\n".join(lines)


def k(r: R, n: int) -> str:
    return r.konst("i64", str(n))


def emit_wr() -> None:
    def build(r: R):
        out, chunk, clen = r.call("s1_put32", ["%out", "%chunk", "%clen", "%v"], 3)
        return [out, clen, chunk]

    write(
        "s3_wr",
        program("((%out bytes) (%chunk buf) (%clen i64) (%v i64)) -> (bytes i64 buf)", build),
    )


def emit_cmp() -> None:
    def build(r: R):
        la = r.prim("bytes_len", ["%a"])
        lb = r.prim("bytes_len", ["%b"])
        n = r.prim(
            "add",
            [
                r.iff(r.prim("lt", [la, lb]), lambda t: [la], lambda t: [lb], 1)[0],
                k(r, 0),
            ],
        )
        # scan
        def body(b: R):
            more = b.prim("lt", ["%i", n])
            undecided = b.prim("eq", ["%c", k(b, 0)])
            go = b.prim("and", [more, undecided])

            def step(t: R):
                in_a = t.prim("lt", ["%i", la])
                in_b = t.prim("lt", ["%i", lb])

                def both(u: R):
                    aa = u.prim("bytes_at", ["%a", "%i"], 2)[1]
                    bb = u.prim("bytes_at", ["%b", "%i"], 2)[1]
                    lt = u.prim("lt", [aa, bb])
                    gt = u.prim("lt", [bb, aa])

                    def smaller(v: R):
                        return [k(v, -1)]

                    def not_smaller(v: R):
                        return v.iff(gt, lambda w: [k(w, 1)], lambda w: [k(w, 0)], 1)

                    return u.iff(lt, smaller, not_smaller, 1)

                def prefix(u: R):
                    # one side ended: shorter is smaller
                    return u.iff(in_a, lambda v: [k(v, 1)], lambda v: [k(v, -1)], 1)

                both_in = t.prim("and", [in_a, in_b])
                c2 = t.iff(both_in, both, prefix, 1)[0]
                i2 = t.prim("add", ["%i", k(t, 1)])
                return [i2, c2]

            def idle(t: R):
                return ["%i", "%c"]

            stepped = b.iff(go, step, idle, 2)
            cont = b.prim("and", [b.prim("lt", [stepped[0], n]), b.prim("eq", [stepped[1], k(b, 0)])])
            return cont, stepped

        fin = r.theta(f"((%i i64 {k(r, 0)}) (%c i64 {k(r, 0)}))", body, 2)
        # if equal prefix and equal length, 0; the loop writes the decision
        same_len = r.prim("eq", [la, lb])
        decided = r.prim("eq", [fin[1], k(r, 0)])
        need_len = r.prim("and", [decided, r.prim("not", [same_len])])

        def by_len(t: R):
            shorter_a = t.prim("lt", [la, lb])
            return t.iff(shorter_a, lambda u: [k(u, -1)], lambda u: [k(u, 1)], 1)

        return r.iff(need_len, by_len, lambda t: [fin[1]], 1)

    write("s3_cmp", program("((%a bytes) (%b bytes)) -> (i64)", build))


def emit_slice() -> None:
    def build(r: R):
        got = r.prim("bytes_slice", ["%b", "%pos", "%n"], 2)
        return [got[1]]

    write("s3_slice", program("((%b bytes) (%pos i64) (%n i64)) -> (bytes)", build))


def emit_tylin() -> None:
    def build(r: R):
        # any linear type in a canonical type slice at %pos. returns bool
        cnt = r.call("s1_u32", ["%b", "%pos"], 3)
        start = cnt[2]

        def body(b: R):
            more = b.prim("lt", ["%i", cnt[1]])
            clean = b.prim("not", ["%hit"])
            go = b.prim("and", [more, clean])

            def step(t: R):
                lin, end = t.call("s2_lin", ["%b", "%p"], 2)
                hit = t.prim("or", ["%hit", lin])
                i2 = t.prim("add", ["%i", k(t, 1)])
                return [i2, end, hit]

            def idle(t: R):
                return ["%i", "%p", "%hit"]

            stepped = b.iff(go, step, idle, 3)
            cont = b.prim(
                "and",
                [b.prim("lt", [stepped[0], cnt[1]]), b.prim("not", [stepped[2]])],
            )
            return cont, stepped

        fin = r.theta(
            f"((%i i64 {k(r, 0)}) (%p i64 {start}) (%hit bool {r.konst('bool', 'false')}))",
            body,
            3,
        )
        return [fin[2]]

    write("s3_tylin", program("((%b bytes) (%pos i64)) -> (bool)", build))


def main() -> None:
    emit_wr()
    emit_cmp()
    emit_slice()
    emit_tylin()


if __name__ == "__main__":
    main()
