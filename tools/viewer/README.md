# Binaric Viewer (prototype)

A read-only, auditor-first viewer for Binaric apps. One static HTML file, no build step, no dependencies. It reads `--graph-json` output (`GRAPH_JSON_v1.md`).

## Use it

```bash
# Double-clickable page with the app baked in (writes app.view.html next to app.bnr)
tools/viewer/view.sh tools/samples/cloud_api.bnr

# Also accepts graph JSON or an edit session
tools/viewer/view.sh tools/samples/hello_loop.graph.json
tools/viewer/view.sh tools/samples/mid_edit.session.json out.html
```

Or open `index.html` directly and drag a `.graph.json` onto it.

`view.sh` uses `tools/bin/binaric` (override with `BINARIC=/path/to/binaric`) and `python3` to inline the JSON.

## What you see

- **Galaxy** (start screen): every function as a planet, laid out left to right by call depth from the entry points (★). The colored ring shows what a function touches (terminal, key-value store, secrets, files, network, crypto, hardware, tasks and channels, processes, environment…); a dashed gray ring means pure. Solid routes are calls; **dashed cyan routes are `spawn`** (a detached task the caller does not wait for). The chips on a route are the capabilities carried along it (a spawn route always carries `sched`).
- **Side panel, nothing selected:** *What can this app do?* What each entry point needs from the host, and every host call in plain language, plus what it touches (including tasks and channels, hardware, and processes), how many detached tasks it spawns and fork-join blocks it runs, and a warning when it reaches hardware.
- **Planet** (double-click a function): its nested regions as boxes. `if / else` arms sit side by side, loops are boxed, and thick colored wires are capabilities (they must be used exactly once). Dashed red boxes are unfinished holes in an edit session. Double-click a `→ call` or `⇢ spawn` node to jump to that function.
- **Concurrency:** a `par` node is drawn like an `if / else` (branches side by side) but in a cyan frame titled `∥ par`, with each branch labelled `branch 0`, `branch 1`…: all branches run at the same time and join when every one has finished. A `spawn` node is a dashed cyan box with a `detached` badge: it starts another function in the background and carries on; its wires show the `Cap<Sched>` it needs. A `seq` node (dotted gray) is an ordering barrier: it computes nothing, it only makes later steps wait for earlier ones.
- **Channels and devices:** typed-channel operations (create, send, receive, close, timers) carry a `typed chan` badge; the event sources (GPIO, touch, typed input) carry `watcher`; anything touching physical hardware also carries `hw` (or a red `RAW` for raw hardware access). Hardware capabilities show their instance (`pin:5` is GPIO pin 5). Contract and capability names the viewer doesn't know yet fall back to a readable generic label.
- **Collapsing big functions:** every block that owns inner regions (`loop`, `if / else`, `match`, `∥ par`) has a ▾ toggle. Collapsed, it becomes one compact box: its label, `kind · N nodes inside`, and colored chips for everything it touches. Its input and output ports stay, so outer wires still connect. When a function has more than 60 nodes, blocks with more than 25 nodes inside start collapsed (outermost first; opening one reveals its inner big blocks still collapsed), so the top level reads at fit zoom. Small functions open fully expanded.
- **Addresses:** every view has a URL such as `#/p/97878660/r0/n1` (function, region, node). Paste it to a navigator LLM to point at an exact node. Collapse state is part of the address: `.../x/12,40` means "only blocks 12 and 40 are expanded, the rest collapsed", `.../c/7,9` means "only 7 and 9 are collapsed", and `x/*` / `c/*` mean all expanded / all collapsed. No suffix means the automatic default. An address that points at a node inside a collapsed block always opens the blocks around it, and the view opens centred on that node. Older addresses keep working.

Controls: scroll to zoom, drag to pan, `F` to fit, `Esc` to go back. Click ▸/▾ (or double-click a block) to expand or collapse it; hold `Shift` to apply it to everything inside too. `E` / `C` (or the **Expand all** / **Collapse all** buttons) open or close every block.

## Design rules

- Untrusted input: data reaches the page only through `textContent`/attributes, never `innerHTML`. `view.sh` escapes `</` in the inlined JSON.
- Planet positions are deterministic (call depth, then entry-first, then name), so the map doesn't reshuffle between opens.
- The space metaphor is how we *think* about it, not a visual theme.
- Lives entirely in `tools/viewer/`; nothing in `src/` depends on it.

## Feedback wanted

1. Does the start screen answer "what can this app do?" without explanation?
2. Are the effect names ("Key-value store", "Secrets"…) the right words for non-Binaric people?
3. Inside a function: is the capability wiring readable, or is it spaghetti?
4. What did you try to click that didn't do anything?

## Not yet

Trace overlay (`trace.jsonl`), live session refresh, search, highlighting unused capabilities (open obligations) on the canvas, editing. Channel wiring between tasks is not drawn: a spawn route shows who starts whom, not who talks to whom over which channel. Region/loop structure of a spawned task is shown only on its own planet. Hardware effect names are generic (a pin is shown as `pin:N`, with no board-specific meaning).
