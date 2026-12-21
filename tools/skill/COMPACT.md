# Binaric card
Author `.sexpr` only (never JS/Python/Rust; `.binaric/` is the object store). Write files with a file-write tool or a single-quoted heredoc `<<'EOF'`, never unquoted bash commands containing `(`. `;` starts a comment.

## Syntax
`(program [effects] ((%a T)...) -> (T...) stmt... (results %v...))`
Bind `(%x expr)`; 2+ outputs `((%a %b) expr)`. Operands: `%var`, `?hole`, inline literals (`42 true "s" #x"ab"`) or nested pure 1-output exprs `(prim eq (prim add %x 1) 5)`; `str_concat`/`bytes_concat` take 2+ operands. Bind `bedrock`/`call`/`if`/`theta`/`match`/`par`, `buf_*` and multi-output prims (`bytes_at`, `div_*`) first. Every region ends with `(results ...)`. One sum return still needs parens: `-> ((sum (i64) (str)))`. Types: `i64 bool str bytes buf (cap R) (sum (T..) (T..))`.
- `(const i64 42)` `(const bool true)` `(const str "a\n")` `(const bytes #x"ab")`
- `(prim add %a %b)` `(bedrock stdout_write %out %msg)` `(periph <op> ..)` `(typed <op> <T> ..)`
- `(call @name %args..)` or `(call #<64hex> ..)`: callee body is in the store (put callees before callers); the call graph is acyclic, so loop with `theta`, not recursion.
- `(if %c (then .. (results %r)) (else .. (results %r)))`; `(select %c %a %b)` picks between two same-typed non-linear values.
- `(gamma %c ((%in T %src)..) -> (T..) (branch false (..) .. (results ..)) (branch true ..))`: false first (`if` = else first).
- `(theta ((%s T %init)..) body.. (results %cont %s0..))`: runs >=1x; `%cont` true repeats; returns state vars (linear must be in state).
- `(match %sum (arm 0 (%f..) .. (results ..)) (arm 1 ..))`; `(inject (sum () (i64)) 1 %v)`.
- `((%a %b) (par (branch .. (results ..)) (branch ..)))`: disjoint inputs. `(spawn @f [eff] (T..) %sched %args..)` -> `(cap sched)` + sum.
- `((%x1 %y1) (seq %x %y))` orders independent caps.

## Laws
- `(cap R)` and `buf` are linear: use each exactly once (thread through ops, return, destroy, or `buf_freeze`). `if`/`match` capture any outer var used in any branch into all branches; each must consume or return it.
- Close with `/2`: `fs_close/2` etc. take the cap and return `(bool ok, i64 err)`, no cap back; the host always releases it. Bare `*_close` are legacy: do not write them. For TLS, `seq` `conn_close/2` after `tls_close/2`.
- Errors are values: `bool`, `i64` errno, or a `sum`. Fallible prims return `(ok, v)`; ops threading a `buf` or cap return it first.
- `[effects]` on `program` covers the body and every callee.
- A rejection gives `reason`, `legal_ops`, `legal_sources`: apply one, do not rewrite from scratch.

## CLI
`binaric check f.sexpr`
`binaric run f.sexpr [--fs-root d] [--fuel n|unlimited] [args..]` (stdout lines on stdout, `results=[..]` on stderr; caps auto-supplied)
`binaric store put f.sexpr --name n` then `binaric store run n [args..]`
`binaric project import-dir <dir>`; `binaric cloud audit <t> [--allow e] [--deny e]`; `cloud invoke|serve`

{{INVENTORY}}
{{FIXTURES}}
More: binaric skill --op <name> | --topic <project|pkg|session|cloud|key> | --guide
