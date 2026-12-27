# Privacy Policy

**Effective date:** December 27, 2026

This policy covers the Binaric toolchain: the `binaric` compiler and tools,
`binaric-runtime`, and `binaric-ui`. It applies however you install them,
including from the Microsoft Store, GitHub Releases, the deb/rpm packages, the
container image, or a build from source. Binaric is published by Creative
Artistic Technology Camp.

## Summary

Binaric does not collect, store, or transmit personal data. It has no
telemetry, no analytics, no crash reporting, no advertising, and no accounts.
It contacts the network only when you run a command that fetches packages.

## What runs on your computer stays on your computer

Everything Binaric produces lives on your own machine: source files, the
object store (`.binaric/`), compiled programs and bundles, edit-session
records, signing keys (kept under your user configuration directory, such as
`~/.config/binaric/keys`), trust lists, and installed agent skills. None of it
is sent anywhere by Binaric. Session statistics shown by `binaric session`
(attempts, accepted and rejected edits) are local counters only.

## When Binaric uses the network

Only these commands make network requests, and only when you run them:

- **Package commands** (`binaric pkg search`, `pkg sync`, and related): download
  the public package directory and package bundles. By default the directory
  is `https://thatcatcamp.github.io/binaric-directory`, hosted on GitHub Pages.
  You can point Binaric at other mirrors. The requests are plain downloads.
  They carry no identifiers, cookies, or information about you or your
  projects. As with any download, the server you contact sees your IP address
  and the files requested. GitHub's handling of that data is governed by the
  [GitHub Privacy Statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).
- **Programs you write or run:** a Binaric program can use the network, files,
  or other resources only through capabilities you explicitly grant when you
  run it (for example `--allow-net`). What such a program does with data is up
  to that program and to you. Running `binaric cloud serve` starts a server
  that you operate.

Binaric never sends your source code, programs, keys, or usage information to
its authors or to any third party.

## Microsoft Store and other distributors

If you install Binaric from the Microsoft Store, Microsoft may collect data
about the installation and updates under the
[Microsoft Privacy Statement](https://privacy.microsoft.com/privacystatement).
The same applies to other distribution channels you choose (GitHub, package
repositories, container registries), each under its own policy. We receive only
the aggregate download or acquisition counts those services show publishers,
never anything that identifies you.

## Children

Binaric does not collect personal information from anyone, including children
under 13.

## Changes

If this policy changes, the new version will be published at this address
with a new effective date. Any change that introduced data collection would
be documented here before it shipped.

## Contact

Questions about this policy: open an issue at
<https://github.com/lpreimesberger/Binaric/issues>.
