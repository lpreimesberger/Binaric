# binaric-ui

The window shell for Binaric display-list UI apps. An app gets one linear capability,
`(cap window)`: it can draw into its window, keep retained images, and read that window's
events. Clipboard access is a separate capability, granted only with `--allow-clipboard`. Keyless crypto needs no flag. The read-only trust keyring is granted with `--allow-trust` or `--trust-dir`.
No filesystem, network, environment or process access is granted unless
`binaric-ui run --fs-root <dir>` is passed, and an app that asks for any other cap is refused.

```
binaric-ui run app.sexpr
binaric-ui run app.bnr --require-signed --trust author.bpub.json
binaric-ui run app.sexpr --screenshot out.png --events events.json   # no display needed
```

Apps may load their own fonts. Covering the whole screen needs `--fullscreen` or
`--allow-fullscreen`; Alt+F11 or Super+Escape always returns to the window.

The CLI, the events format, fonts and threading are specified in sections 8 and 12 of
[`UI_BEDROCK_v0.21.md`](../../UI_BEDROCK_v0.21.md).

No C libraries are needed to build. On Linux the X11, Wayland and xkbcommon libraries are
loaded at run time, and only to open a window.

## Fonts

`fonts/` holds subsets of DejaVu Sans, Sans Bold and Sans Mono 2.37, renamed `Binaric UI Sans`
and `Binaric UI Mono` so installed copies cannot shadow them. They cover Latin (with
Extended-A), Greek, basic Cyrillic, punctuation, currency, arrows, math operators, box drawing
and common symbols; other characters come from system fonts, if there are any. Their license
(Bitstream Vera and Arev, with the DejaVu changes in the public domain) is DejaVu's own, unchanged,
in [`fonts/LICENSE-DejaVu.txt`](fonts/LICENSE-DejaVu.txt). It is separate from this crate's
`MIT OR Apache-2.0`: ship that file with every copy of the fonts, including binaries that embed
them. `fonts/subset.py` regenerates them.
