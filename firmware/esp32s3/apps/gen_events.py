#!/usr/bin/env python3
"""Generates events_loop.sexpr: the v0.14 typed-watcher demo for the FNK0104 (silent: no audio).

One typed channel of a 4-arm Sum; `tx_dup_t` copies go to the sources, and a `theta` receives and
matches until the timeout arm:

  arm 0 (Bool, I64)       BOOT button (pin 0, both edges): level + timestamp
  arm 1 (I64, I64, I64)   touch panel 0: count, x, y
  arm 2 ()                `chan_send_after_t` timer (timeout_ms)
  arm 3 (Bytes)           a chunk of serial input (`stdin_watch_t`)

The screen shows the last BOOT level and a press count, the touch count and a dot where each
touch lands, and the last serial chunk as text. Setup is the shape of the phase 24 reference
loop: every failed step closes the live ends, hands every cap back and reports the errno.

Results (at most 16 fit): sched pin:0 touch:0 display:0 mono stdin (caps), gpio events, touch events,
stdin chunks, timeouts (1 on a normal run), errno, four tx close sums, the rx close sum.

  python3 firmware/esp32s3/apps/gen_events.py
"""
import pathlib

APPS = pathlib.Path(__file__).resolve().parent

T = "(sum (bool i64) (i64 i64 i64) () (bytes))"
TXC = f"(sum () ((cap (tx_t {T})) i64))"
RXC = f"(sum () ((cap (rx_t {T})) i64))"
CAPS_TY = "(cap sched) (cap pin:0) (cap touch:0) (cap display:0) (cap mono) (cap stdin)"
NRES = 6 + 5 + 4 + 1
CAPN = ["sched", "pin", "touch", "disp", "mono", "stdin"]


def bail(tag, caps, txs, rx, err):
    out, slots = "", []
    for i, tx in enumerate(txs):
        out += f"(%{tag}c{i} (typed tx_close_t {T} %{tx}))\n"
        slots.append(f"%{tag}c{i}")
    while len(slots) < 4:
        i = len(slots)
        out += f"(%{tag}e{i} (inject {TXC} 0))\n"
        slots.append(f"%{tag}e{i}")
    if rx:
        out += f"(%{tag}rc (typed rx_close_t {T} %{rx}))\n"
    else:
        out += f"(%{tag}rc (inject {RXC} 0))\n"
    out += f"(%{tag}z (const i64 0))\n"
    capl = " ".join(f"%{c}" for c in caps)
    zs = " ".join([f"%{tag}z"] * 4)
    return f"{out}(results {capl} {zs} %{err} {' '.join(slots)} %{tag}rc)"


def step(sid, scrut, ok_vars, ok_body, fail_vars, fail_body):
    outs = " ".join(f"%{sid}_o{i}" for i in range(NRES))
    return (f"(({outs}) (match %{scrut}\n (arm 0 ({ok_vars}) {ok_body})\n"
            f" (arm 1 ({fail_vars}) {fail_body})))\n(results {outs})")


def text(d_in, d_out, x, y, s, scale, fg, tag):
    return f"(({d_out} %{tag}k %{tag}e) (periph draw_text 0 {d_in} {x} {y} {s} {scale} {fg} %zero))"


def number_line(prefix, cnt, d_in, d_out, y, tag):
    return f"""(%{tag}n (prim i64_to_str {cnt}))
(%{tag}l0 (prim str_concat %{prefix} %{tag}n))
(%{tag}l (prim str_concat %{tag}l0 %pad4))
{text(d_in, d_out, "%x8", y, f"%{tag}l", "%sc2", "%white", tag)}"""


LOOP_CONSTS = """(%zero (const i64 0))
    (%one (const i64 1))
    (%three (const i64 3))
    (%six (const i64 6))
    (%x8 (const i64 8))
    (%sc2 (const i64 2))
    (%white (const i64 65535))
    (%green (const i64 2016))
    (%yellow (const i64 65248))
    (%y_boot (const i64 96))
    (%y_press (const i64 120))
    (%y_touch (const i64 150))
    (%y_rx (const i64 184))
    (%s_up (const str "BOOT up  "))
    (%s_down (const str "BOOT down"))
    (%s_presses (const str "presses: "))
    (%s_touches (const str "touches: "))
    (%s_rx (const str "rx: "))
    (%pad4 (const str "    "))
    (%pad32 (const str "                                "))"""


def loop_src(caps):
    """The receive loop; `caps` are the live cap names at that point."""
    d0 = caps[3]
    arm0 = f"""((%a0t %a0inc) (if %lv (then (results %s_up %zero)) (else (results %s_down %one))))
{text("%l_d", "%a0d1", "%x8", "%y_boot", "%a0t", "%sc2", "%white", "a0a")}
(%a0p (prim add %l_p %a0inc))
{number_line("s_presses", "%a0p", "%a0d1", "%a0d2", "%y_press", "a0b")}
(results %a0d2 %one %zero %zero %zero %a0inc %zero %zero)"""
    arm1 = f"""(%a1down (prim lt %zero %cnt))
(%a1dx (prim sub %x %three))
(%a1dy (prim sub %y %three))
(%a1d1 (if %a1down
  (then ((%a1f %a1fk %a1fe) (periph fill_rect 0 %l_d %a1dx %a1dy %six %six %yellow)) (results %a1f))
  (else (results %l_d))))
(%a1inc (if %a1down (then (results %one)) (else (results %zero))))
(%a1a (prim add %l_a %a1inc))
{number_line("s_touches", "%a1a", "%a1d1", "%a1d2", "%y_touch", "a1b")}
(results %a1d2 %zero %one %zero %zero %zero %a1inc %zero)"""
    arm2 = "(results %l_d %zero %zero %zero %one %zero %zero %one)"
    arm3 = f"""((%a3ok %a3s) (prim str_from_bytes %b)) ; not UTF-8: an empty line
(%a3l0 (prim str_concat %s_rx %a3s))
(%a3l (prim str_concat %a3l0 %pad32))
{text("%l_d", "%a3d1", "%x8", "%y_rx", "%a3l", "%one", "%green", "a3a")}
(results %a3d1 %zero %zero %one %zero %zero %zero %zero)"""
    return f"""((%rxf %df %gf %tf %sf %of %pf %af)
  (theta ((%l_rx (cap (rx_t {T})) %rx) (%l_d (cap display:0) %{d0}) (%l_g i64 %zero) (%l_t i64 %zero) (%l_s i64 %zero) (%l_o i64 %zero) (%l_p i64 %zero) (%l_a i64 %zero))
    {LOOP_CONSTS}
    ((%rx1 %ok %msg %err) (typed chan_recv_t {T} %l_rx))
    ; a failed receive (closed or deadlocked: not reachable while the timer is pending) leaves msg
    ; as the sum's default; the loop exits on !ok below
    ((%dd %dg %dt %ds %do %dp %da %dstop) (match %msg
      (arm 0 (%lv %ts) {arm0})
      (arm 1 (%cnt %x %y) {arm1})
      (arm 2 () {arm2})
      (arm 3 (%b) {arm3})))
    (%g2 (prim add %l_g %dg))
    (%t2 (prim add %l_t %dt))
    (%s2 (prim add %l_s %ds))
    (%o2 (prim add %l_o %do))
    (%p2 (prim add %l_p %dp))
    (%a2 (prim add %l_a %da))
    (%nostop (prim eq %dstop %zero))
    (%cont (prim and %ok %nostop))
    (results %cont %rx1 %dd %g2 %t2 %s2 %o2 %p2 %a2)))
(%rcl (typed rx_close_t {T} %rxf))
(%e0 (inject {TXC} 0))
(%e1 (inject {TXC} 0))
(%e2 (inject {TXC} 0))
(%e3 (inject {TXC} 0))
(%ez (const i64 0))
(results %{caps[0]} %{caps[1]} %{caps[2]} %df %{caps[4]} %{caps[5]} %gf %tf %sf %of %ez %e0 %e1 %e2 %e3 %rcl)"""


def gen():
    c = {n: n for n in CAPN}  # current name of each cap
    c["sched"] = "s1"
    c["disp"] = "dI"
    lst = lambda **kw: [({**c, **kw})[n] for n in CAPN]

    # Bottom of the chain first: the timer, then touch, stdin, gpio, the dups, chan_new.
    timer = step("h4", "h4", "", loop_src(lst(mono="mono1", pin="pin1", touch="touch1", stdin="stdin1")),
                 "%tx0c2 %er6",
                 bail("f6", lst(mono="mono1", pin="pin1", touch="touch1", stdin="stdin1"), ["tx0c2"], "rx", "er6"))
    timer = f"((%mono1 %h4) (typed chan_send_after_t {T} 2 %mono %ms %tx0c))\n{timer}"
    stdin = step("h3", "h3", "", timer, "%txC2 %er5",
                 bail("f5", lst(pin="pin1", touch="touch1", stdin="stdin1"), ["tx0c", "txC2"], "rx", "er5"))
    stdin = f"((%stdin1 %h3) (typed stdin_watch_t {T} 3 %stdin %txC))\n{stdin}"
    touch = step("h2", "h2", "", stdin, "%txB2 %er4",
                 bail("f4", lst(pin="pin1", touch="touch1"), ["tx0c", "txB2", "txC"], "rx", "er4"))
    touch = f"((%touch1 %h2) (typed touch_watch_t {T} 1 0 %touch %txB))\n{touch}"
    gpio = step("h1", "h1", "", touch, "%txA2 %er3",
                bail("f3", lst(pin="pin1"), ["tx0c", "txA2", "txB", "txC"], "rx", "er3"))
    gpio = f"((%pin1 %h1) (typed gpio_watch_t {T} 0 0 %pin %edge %txA))\n{gpio}"
    dup3 = step("d3", "d3", "%txC", gpio, "%er2",
                bail("f2", lst(), ["tx0c", "txA", "txB"], "rx", "er2"))
    dup3 = f"((%tx0c %d3) (typed tx_dup_t {T} %tx0b))\n{dup3}"
    dup2 = step("d2", "d2", "%txB", dup3, "%er2b",
                bail("f2b", lst(), ["tx0b", "txA"], "rx", "er2b"))
    dup2 = f"((%tx0b %d2) (typed tx_dup_t {T} %tx0a))\n{dup2}"
    dup1 = step("d1", "d1", "%txA", dup2, "%er1",
                bail("f1", lst(), ["tx0a"], "rx", "er1"))
    dup1 = f"((%tx0a %d1) (typed tx_dup_t {T} %tx0))\n{dup1}"
    new = step("n", "ch", "%tx0 %rx", dup1, "%er0", bail("f0", lst(), [], None, "er0"))

    draw = f"""  ; the first screen
  ((%dA %kA %eA) (periph fill_rect 0 %disp %zero %zero %w240 %h320 %zero))
  {text("%dA", "%dB", "%x8", "%y_title", "%s_title", "%sc3", "%white", "iB")}
  {text("%dB", "%dC", "%x8", "%y_h1", "%s_h1", "%one", "%gray", "iC")}
  {text("%dC", "%dD", "%x8", "%y_h2", "%s_h2", "%one", "%gray", "iD")}
  {text("%dD", "%dI", "%x8", "%y_h3", "%s_h3", "%one", "%gray", "iE")}"""
    consts = """  (%zero (const i64 0))
  (%one (const i64 1))
  (%edge (const i64 3))
  (%x8 (const i64 8))
  (%w240 (const i64 240))
  (%h320 (const i64 320))
  (%sc3 (const i64 3))
  (%white (const i64 65535))
  (%gray (const i64 38069))
  (%y_title (const i64 8))
  (%y_h1 (const i64 44))
  (%y_h2 (const i64 56))
  (%y_h3 (const i64 68))
  (%s_title (const str "v0.14 events"))
  (%s_h1 (const str "press BOOT"))
  (%s_h2 (const str "touch the screen"))
  (%s_h3 (const str "type on serial"))"""
    results_ty = (f"({CAPS_TY} i64 i64 i64 i64 i64 {TXC} {TXC} {TXC} {TXC} {RXC})")
    return f"""; Events: the v0.14 typed-watcher demo (silent). Generated by gen_events.py (see it for the design).
(program [sched hw clock io] ((%s (cap sched)) (%pin (cap pin:0)) (%touch (cap touch:0)) (%disp (cap display:0)) (%mono (cap mono)) (%stdin (cap stdin)) (%ms i64)) -> {results_ty}
{consts}
{draw}
  ((%s1 %ch) (typed chan_new_t {T} %s))
  {new})
"""


if __name__ == '__main__':
    (APPS / 'events_loop.sexpr').write_text(gen())
