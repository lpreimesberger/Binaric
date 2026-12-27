// Copyright (c) 2026 Creative Artistic Technology Camp

//! Start-menu launches on Windows.
//!
//! The Microsoft Store package gives each tool a Start-menu entry. Started
//! from there (or from Explorer), a console program gets a fresh console that
//! closes the moment it exits, so a bare `binaric` would flash its usage text
//! and vanish. These helpers detect that case so the tools can wait for Enter.

/// True when this process is the only one attached to its console, i.e. it was
/// started from the Start menu or Explorer rather than typed into a terminal.
/// Always false off Windows.
#[cfg(windows)]
pub fn launched_into_own_console() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
    }
    let mut pids = [0u32; 2];
    // SAFETY: the buffer holds `pids.len()` u32s; the call writes at most that many.
    let attached = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    attached == 1
}

/// Always false off Windows.
#[cfg(not(windows))]
pub fn launched_into_own_console() -> bool {
    false
}

/// After printing help: if launched into its own console, say how to use the
/// tool from a terminal and wait for Enter so the window stays open.
pub fn pause_if_launched_alone() {
    if launched_into_own_console() {
        println!(
            "\nThis is a command-line tool: open a terminal (Windows Terminal, PowerShell\n\
             or cmd) and run the commands above. Docs: https://github.com/lpreimesberger/Binaric\n\
             \n\
             Press Enter to close."
        );
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}
