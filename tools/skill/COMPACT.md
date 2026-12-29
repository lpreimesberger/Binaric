# Binaric card
Author `.sexpr` only (never JS/Python/Rust; `.binaric/` is the store). Write via file tool or `<<'EOF'`, never unquoted bash with `(`. `;` starts a comment.

## Syntax
`(program [effects] ((%a T)...) -> (T...) stmt... (results %v...))`
Bind `(%x expr)` or `(%x lit)`; 2+ outputs `((%a %b) expr)`. `(define NAME lit)` before body. Args: `%var`, `?hole`, lits (`42 true "s" #x"ab"`), `define`, or pure 1-out non-linear `prim`/`call`/`if`/`cond` (e.g. `(prim eq (prim add %x 1) 5)`); `str_concat`/`bytes_concat` take 2+. Sugar: `(prim gt|le|ge|gt_u|le_u|ge_u|ne|min|max a b)`. Bind `bedrock`/`spawn`/`seq`/`inject`/`gamma`/`theta`/`match`/`par`, `buf_*`, multi-out (`bytes_at`, `div_*`), or impure/linear/multi-out `call`/`if`/`cond` first. Regions end in `(results ..)`. One sum return: `-> ((sum (i64) (str)))`. Types: `i64 bool str bytes buf (cap R) (sum (T..) (T..))`.
- `(const i64 42)` `(const bool true)` `(const str "a\n")` `(const bytes #x"ab")`
- `(prim add %a %b)` `(bedrock stdout_write %out %msg)` `(periph <op> ..)` `(typed <op> <T> ..)`
- `(call @name %args..)` or `(call #<64hex> ..)`: callee in store first; acyclic, loop via `theta`.
- Bind `(%r (if %c (then .. (results %v)) (else .. (results %v))))`, `((%a %b) (if ..))`, or `(cond (c ..) .. (else ..))` — never bare `(if ..)`; `(select %c %a %b)` picks non-linear values.
- `(gamma %c ((%in T %src)..) -> (T..) (branch false (..) .. (results ..)) (branch true ..))`: false first (`if` = else first).
- `(theta ((%s T %init)..) body.. (results %cont %s0..))` or `(next %cont (f v)..)`: >=1x; `%cont` true repeats; linear in state.
- `(match %sum (arm 0 (%f..) .. (results ..)) (arm 1 ..))`; `(inject (sum () (i64)) 1 %v)`.
- `((%a %b) (par (branch .. (results ..)) (branch ..)))`: disjoint inputs. `(spawn @f [eff] (T..) %sched %args..)` -> `(cap sched)` + sum.
- `((%x1 %y1) (seq %x %y))` orders caps.

## Laws
- `(cap R)` and `buf` are linear: use once (thread, return, destroy, or `buf_freeze`). `if`/`match` capture outer vars used in any branch into all branches; each must consume/return them.
- Close with `/2`: `fs_close/2` etc. return `(bool ok, i64 err)`, no cap back. Never bare `*_close`. For TLS, `seq` `conn_close/2` after `tls_close/2`.
- Errors are values: `bool`, `i64` errno, or `sum`. Fallible prims: `(ok, v)`; `buf`/cap-threading ops return it first.
- `[effects]` covers body and every callee.
- On rejection (`reason`, `legal_ops`, `legal_sources`): apply one, don't rewrite.

## CLI
`binaric check f.sexpr`
`binaric run f.sexpr [--fs-root d] [--fuel n|unlimited] [args..]` (stdout on stdout, `results=[..]` on stderr; caps auto-supplied)
`binaric store put f.sexpr --name n`; `binaric store run n [args..]`
`binaric project import-dir <dir>`; `binaric cloud audit <t> [--allow e] [--deny e]`
`cloud invoke|serve`: caps supplied by type in any arg slot; non-cap `str` args bind `path, query, api-key, body` in order (`--path --query --api-key --body --secret K=V`).

{{INVENTORY}}
{{FIXTURES}}
All ops for these effects are above; only if unlisted: binaric skill --op <a,b> | --topic <project|pkg|session|cloud|key> | --guide
