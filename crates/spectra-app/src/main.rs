// No console window for the player.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() {
    spectra_app::app::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("SPECTRA runs on Windows only");
    std::process::exit(2);
}
