//! What opens a double-clicked `.bnr`: [`binaric_ui::launcher`]. On Windows it is a GUI
//! program, so Explorer opens no console; elsewhere `binaric-ui open` does the same.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    binaric_ui::cli::launcher_main();
}
