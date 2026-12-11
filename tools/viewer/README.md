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

- **Galaxy** (start screen): every function as a planet, laid out left to right by call depth from the entry points (★). The colored ring shows what a function touches (terminal, key-value store, secrets, files, network…); a dashed gray ring means pure. Routes are calls, and the chips on a route are the capabilities carried along it.
- **Side panel, nothing selected:** *What can this app do?* What each entry point needs from the host, and every host call in plain language.
- **Planet** (double-click a function): its nested regions as boxes. `if / else` arms sit side by side, loops are boxed, and thick colored wires are capabilities (they must be used exactly once). Dashed red boxes are unfinished holes in an edit session. Double-click a `→ call` node to jump to that function.
- **Addresses:** every view has a URL such as `#/p/97878660/r0/n1` (function, region, node). Paste it to a navigator LLM to point at an exact node.

Controls: scroll to zoom, drag to pan, `F` to fit, `Esc` to go back.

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

Trace overlay (`trace.jsonl`), live session refresh, search, highlighting unused capabilities (open obligations) on the canvas, editing.
