# Microsoft Store (MSIX) packaging

`release.yml` job `release-msix` turns the Windows release zips (x64 + arm64)
into one unsigned `binaric-<version>.msixbundle` and attaches it to the GitHub
Release. The Store re-signs packages with Microsoft's certificate, so no
code-signing certificate is needed. The unsigned bundle cannot be sideloaded;
it is the Store upload artifact.

The package installs `binaric`, `binaric-runtime` and `binaric-ui` as terminal
commands (app execution aliases). Each also gets a Start-menu entry (Binaric,
Binaric Runtime, Binaric UI): makeappx allows one alias per Application, and
the Store rejects hidden Applications as "headless apps". Launched from Start,
a tool shows its help and waits for Enter instead of flashing and closing.

It also installs Binaric Launcher (`binaric-launcher.exe`, a GUI-subsystem app
with no alias) as the handler for `.bnr` files. The exe ships in the
`binaric-ui` zip; for older tags without it, `render.py` leaves the launcher and
the association out.

The `runFullTrust` capability triggers a "restricted capability" warning. In
the submission's capability justification, answer: *Binaric is a desktop
command-line toolchain (compiler, runtime, UI shell) packaged as MSIX; it runs
as a full-trust console process launched from a terminal via app execution
aliases. It also includes a full-trust desktop window app, Binaric Launcher,
that opens and runs .bnr files from File Explorer.*

## One-time setup

1. Partner Center: register a developer account, reserve the app name, and
   fill in the listing and age rating. Privacy policy URL:
   https://github.com/lpreimesberger/Binaric/blob/main/PRIVACY.md
2. From **Product identity**, set repository variables:
   `MSIX_DISPLAY_NAME` (the reserved app name, character for character;
   Package/Properties/DisplayName), `MSIX_IDENTITY_NAME` (Package/Identity/Name), `MSIX_PUBLISHER`
   (Package/Identity/Publisher, `CN=...`), `MSIX_PUBLISHER_DISPLAY_NAME`
   (defaults to "Creative Artistic Technology Camp"), and `MSSTORE_PRODUCT_ID`
   (the Store ID, `9N...`). For example:

       gh variable set MSIX_DISPLAY_NAME --body '<the exact reserved app name>'
       gh variable set MSIX_IDENTITY_NAME --body '12345CATCamp.Binaric'
       gh variable set MSIX_PUBLISHER --body 'CN=XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX'
       gh variable set MSSTORE_PRODUCT_ID --body '9NXXXXXXXXXX'

   then rebuild the bundle: `gh workflow run msix.yml -f tag=<latest tag>`.
3. Make the first submission by hand: download the `.msixbundle` from a
   release that ran after step 2 (so the identity matches) and upload it.
4. In Microsoft Entra, register an app, add it to Partner Center
   (Account settings > User management > Microsoft Entra applications, role
   Manager), and set repository secrets `MSSTORE_TENANT_ID`,
   `MSSTORE_CLIENT_ID`, `MSSTORE_CLIENT_SECRET`, `MSSTORE_SELLER_ID`.

After that, every release is submitted as a Store update and goes through
Store certification (hours to a couple of days).

## Local check

`python3 packaging/msix/render.py --arch x64 --version 0.1.32 --stage /tmp/s`
renders the manifest and copies the logos (standard library only). Put a file
named `binaric-launcher.exe` in the stage directory first to include the launcher.
`python3 packaging/test_packaging.py` checks both forms and the Linux files.

## Logos

`Assets/*.png` are rendered from the master `assets/logo/binaric-icon.svg`:

    for p in StoreLogo:50 Square44x44Logo:44 Square150x150Logo:150 BnrFile:256; do
      inkscape assets/logo/binaric-icon.svg -w ${p#*:} -h ${p#*:} -o packaging/msix/Assets/${p%:*}.png
    done

For the Store listing's 1:1 app tile, upload `assets/logo/binaric-icon-300.png`.
