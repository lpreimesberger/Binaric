# binaric-ui

The window shell for Binaric display-list UI apps. An app gets one linear capability,
`(cap window)`: it can draw into its window, keep retained images, and read that window's
events. Clipboard access is a separate capability, granted only with `--allow-clipboard`. Keyless crypto needs no flag. The read-only trust keyring is granted with `--allow-trust` or `--trust-dir`.
Filesystem access is granted only with `binaric-ui run --fs-root <dir>` (or a packed app's
`--fs-policy`). The network is granted only with `--allow-net <policy|any>` (`(cap net)`, limited
to the policy) or `--allow-dns` (`(cap dns)`), and tasks and channels only with `--allow-sched`;
the title bar names each, as in `caps=window net(lan) sched`. `(cap exit)`,
which only sets the process exit status (`exit_set`), needs no flag. Environment and process access are
never granted, and an app that asks for any other cap is refused.

```
binaric-ui run app.sexpr
binaric-ui run app.bnr --require-signed --trust author.bpub.json
binaric-ui run app.sexpr --screenshot out.png --events events.json   # no display needed
```

`binaric-ui open app.bnr`, which is what double-clicking a `.bnr` runs once a package is
installed, shows who signed the bundle and what it asks for, and runs it with what you allow.
On Windows `binaric-launcher.exe` does the same without a console window.

Apps may load their own fonts. Covering the whole screen needs `--fullscreen` or
`--allow-fullscreen`; Alt+F11 or Super+Escape always returns to the window.

The CLI, the events format, fonts and threading are specified in sections 8 and 12 of
[`UI_BEDROCK_v0.21.md`](../../UI_BEDROCK_v0.21.md).

No C libraries are needed to build. On Linux the X11, Wayland and xkbcommon libraries are
loaded at run time, and only to open a window.

## Packing an app into one executable

```
binaric-ui pack app.bnr -o my-app --title "My App"
binaric-ui pack viewer.bnr -o viewer --fs-policy arg-file --require-signed --trust author.bpub.json
./viewer notes.txt
```

`pack` copies the running `binaric-ui` and appends the bundle, the trusted keys, the font
license and a manifest. The result runs without Binaric installed (on the host platform it was
packed on, with that platform's usual system libraries). Only `.bnr` bundles can be packed.

Grants are fixed by the pack flags: `--allow-clipboard`, `--allow-trust`, `--allow-mono`,
`--allow-args`, `--allow-net <policy|any>`, `--allow-dns`, `--allow-sched`, `--fullscreen` or `--allow-fullscreen`, and `--fs-policy`. `pack` loads the app under exactly those grants, so an
app that needs more is refused then. The other pack flags are `--root`, `--title`, `--width`,
`--height`, `--engine`, `--fuel`, `--trust` and `--require-signed`.

| `--fs-policy` | The packed app is started as | `(cap fs_root)` is |
| --- | --- | --- |
| `none` (default) | `app` | not granted |
| `arg-dir` | `app <dir>` or `app --fs-root <dir>` | that directory |
| `arg-file` | `app <file>` | a private temporary directory holding a read-only copy of the file |

With `arg-file` a symlink is followed, and must lead to a regular file. The app sees no sibling
of the file, and what it writes is discarded: the directory is removed when the app returns or
fails. A process killed by a signal (Ctrl+C in the terminal included) leaves it behind.

A packed app accepts `--info`, `--license`, `--help`, `--width`, `--height`, `--screenshot
<png>` with `--events <json>`, `--clipboard <text>` (if the clipboard was declared) and
`--trust-dir <dir>` (if trust was declared), and `--trace <json>` / `--frames <dir>` with
`--screenshot`. Packed with `--allow-args`, everything after `--` is the app's `(cap args)`;
without it, arguments after `--` are refused. Everything else is refused. With `--screenshot`, an
app packed with `--fullscreen` starts windowed and may switch.

**Startup errors.** If a packed app cannot start (a missing or unreadable `arg-file` / `arg-dir`
path, no path at all, a failed signature check) and nobody is reading stderr (it is not a
terminal, or the console exists only for this process, as when Windows starts it from
Explorer), the error is also shown in a small window. The message on stderr and exit status 1
are unchanged. Terminal use and `--screenshot` behave as before; set
`BINARIC_UI_NO_ERROR_WINDOW` to keep errors on stderr only.

### Trailer

The file is the host executable, then the payload, then a 60-byte little-endian footer:
`payload_offset u64`, `payload_len u64`, BLAKE3 of the payload (32 bytes), `version u32` = 1 and
the magic `BNRUIPK1`. The payload is a `u32` manifest length, the JSON manifest, the bundle, the
`.bpub.json` keys and `LICENSE-DejaVu.txt`; manifest offsets are relative to the payload.

A file ending in the magic only ever runs as a packed app, and any fault in the trailer is an
error. A file cut short loses the magic, and is then a plain `binaric-ui` with no app in it.
The hash catches damage, not tampering: whoever can rewrite the file can also replace the keys,
the hash and the code. To trust a packed app, check the whole file against a digest or a
platform code signature obtained from its author.

## Fonts

`fonts/` holds subsets of DejaVu Sans, Sans Bold and Sans Mono 2.37, renamed `Binaric UI Sans`
and `Binaric UI Mono` so installed copies cannot shadow them. They cover Latin (with
Extended-A), Greek, basic Cyrillic, punctuation, currency, arrows, math operators, box drawing
and common symbols; other characters come from system fonts, if there are any. Their license
(Bitstream Vera and Arev, with the DejaVu changes in the public domain) is DejaVu's own, unchanged,
in [`fonts/LICENSE-DejaVu.txt`](fonts/LICENSE-DejaVu.txt). It is separate from this crate's
`MIT OR Apache-2.0`: ship that file with every copy of the fonts, including binaries that embed
them. `fonts/subset.py` regenerates them.
