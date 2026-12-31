//! Command-line apps: the command to copy, and running it in a terminal that stays open.

use std::env;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::inspect::{clean, Preflight, Root};
use crate::app::parse_blake3;

/// Hidden `binaric-ui` subcommand the terminal runs: `<file> <root> <blake3>`.
pub const HELPER: &str = "open-in-terminal";

/// `name` as an executable file in `dir`.
fn program_in(dir: &Path, name: &str) -> Option<PathBuf> {
    let path = dir.join(format!("{name}{}", env::consts::EXE_SUFFIX));
    path.is_file().then_some(path)
}

/// `name` in an absolute `PATH` directory: never in the current one, which may be wherever the
/// bundle was downloaded to.
fn on_path(name: &str) -> Option<PathBuf> {
    env::split_paths(&env::var_os("PATH")?)
        .filter(|d| d.is_absolute())
        .find_map(|d| program_in(&d, name))
}

fn beside_us(name: &str) -> Option<PathBuf> {
    program_in(env::current_exe().ok()?.parent()?, name)
}

/// The command-line runner to use, `binaric` for choice.
fn runner() -> Option<PathBuf> {
    ["binaric", "binaric-runtime"]
        .into_iter()
        .find_map(|name| beside_us(name).or_else(|| on_path(name)))
}

/// `binaric run ...` for the user's shell, with a placeholder for each value they must choose.
/// An error if the path cannot be quoted.
pub fn command_line(pre: &Preflight, root: &Root) -> Result<String, String> {
    let name = match runner() {
        Some(p) if p.file_stem() == Some(OsStr::new("binaric-runtime")) => "binaric-runtime",
        _ => "binaric",
    };
    let path = pre.path.to_str().ok_or("the file's path is not text")?;
    let mut out = format!("{name} run {}", quote(path, cfg!(windows))?);
    if pre.roots.len() > 1 {
        out.push_str(&format!(" --root {}", quote(&root.name, cfg!(windows))?));
    }
    for cap in &root.caps {
        let flag = match cap.as_str() {
            "net" => " --allow-net POLICY",
            "dns" => " --allow-dns",
            "sched" => " --allow-sched",
            "fs_root" => " --fs-root DIR",
            "secret" => " --secret KEY=VALUE",
            "kv" => " --kv FILE",
            "http" => " --allow-http",
            "public_rng" | "key_rng" | "nonce_counter" => " --allow-crypto",
            "env" => " --allow-env NAME",
            "proc" => " --allow-exec PATH",
            "keystore" => " --allow-keystore",
            "trust" => " --use-trust-store",
            _ => continue,
        };
        if !out.contains(flag) {
            out.push_str(flag);
        }
    }
    Ok(out)
}

/// One shell word. Names in a bundle and file names are not ours, so whatever a shell might
/// act on is quoted, and what no quoting makes safe to paste is refused.
pub fn quote(word: &str, windows: bool) -> Result<String, String> {
    if clean(word, usize::MAX) != word {
        return Err("a name contains characters that are not safe to paste".to_string());
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+:@".contains(c);
    if !word.is_empty() && !word.starts_with('-') && word.chars().all(plain) {
        return Ok(word.to_string());
    }
    if !windows {
        return Ok(format!("'{}'", word.replace('\'', r"'\''")));
    }
    // Inside double quotes cmd still expands %x% and !x!, and PowerShell $x, ` and the curly
    // quotes it takes for ".
    if word.contains(['"', '%', '!', '$', '`', '\u{201c}', '\u{201d}', '\u{201e}'])
        || word.ends_with('\\')
    {
        return Err("a name contains characters that are not safe to paste".to_string());
    }
    Ok(format!("\"{word}\""))
}

/// Terminal emulators and what goes before the command, which they take as separate words.
const TERMINALS: [(&str, &[&str]); 13] = [
    ("xdg-terminal-exec", &[]),
    ("x-terminal-emulator", &["-e"]),
    ("gnome-terminal", &["--"]),
    ("kgx", &["--"]),
    ("ptyxis", &["--"]),
    ("konsole", &["-e"]),
    ("xfce4-terminal", &["-x"]),
    ("alacritty", &["-e"]),
    ("kitty", &[]),
    ("foot", &[]),
    ("wezterm", &["start", "--"]),
    ("tilix", &["-e"]),
    ("xterm", &["-e"]),
];

/// The console `binaric-ui`: this program, or on Windows the one beside the launcher.
fn helper_program() -> Option<PathBuf> {
    if cfg!(windows) {
        beside_us("binaric-ui")
    } else {
        env::current_exe().ok()
    }
}

/// Whether [`open`] can work here.
pub fn available() -> bool {
    runner().is_some()
        && helper_program().is_some()
        && (cfg!(windows)
            || (cfg!(target_os = "linux") && TERMINALS.iter().any(|(t, _)| on_path(t).is_some())))
}

/// Opens a terminal running the app with nothing granted beyond the terminal itself.
pub fn open(pre: &Preflight, root: &Root) -> Result<(), String> {
    let helper = helper_program().ok_or("binaric-ui was not found")?;
    let words: [OsString; 4] = [
        HELPER.into(),
        pre.path.clone().into(),
        root.name.clone().into(),
        pre.file_hash.clone().into(),
    ];
    let mut command = if cfg!(windows) {
        Command::new(helper)
    } else {
        let (terminal, before) = TERMINALS
            .iter()
            .find_map(|(t, before)| on_path(t).map(|t| (t, before)))
            .ok_or("no terminal was found")?;
        let mut c = Command::new(terminal);
        c.args(*before).arg(helper);
        c
    };
    command.args(words);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x10;
        command.creation_flags(CREATE_NEW_CONSOLE);
    }
    #[cfg(not(windows))]
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .map_err(|e| format!("cannot open a terminal: {e}"))?;
    // Reaps it; the terminal outlives us if we close first.
    std::thread::spawn(move || child.wait());
    Ok(())
}

/// The far side of [`open`], in the new terminal.
pub fn helper(args: &[OsString]) -> Result<u8, String> {
    let [file, root, hash] = args else {
        return Err(format!("usage: binaric-ui {HELPER} <file> <root> <blake3>"));
    };
    let ran = run_here(Path::new(file), root, hash);
    match &ran {
        Ok(status) => println!("\n[finished: {status}]"),
        Err(e) => println!("\nerror: {e}"),
    }
    print!("Press Enter to close.");
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().read_line(&mut String::new());
    Ok(0)
}

fn run_here(file: &Path, root: &OsStr, hash: &OsStr) -> Result<std::process::ExitStatus, String> {
    let want = parse_blake3(hash.to_str().unwrap_or_default())?;
    let raw = std::fs::read(file).map_err(|e| format!("cannot read '{}': {e}", file.display()))?;
    if binaric::ui::blake3_hex(&raw) != want {
        return Err("the file changed after it was opened".to_string());
    }
    let runner = runner().ok_or("binaric is not installed")?;
    println!(
        "Running '{}' with no permissions beyond this terminal.\n",
        clean(&file.to_string_lossy(), 400)
    );
    Command::new(runner)
        .arg("run")
        .arg(file)
        .arg("--root")
        .arg(root)
        .status()
        .map_err(|e| format!("cannot start binaric: {e}"))
}
