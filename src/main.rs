//! Cipher Watch - See which apps on your PC still use encryption that RSA-breaking attacks could read.
//!
//!   cipher_watch.exe                 open the app
//!   cipher_watch.exe --auto-update   internal: background update check/download
//!   cipher_watch.exe --shots <dir>   write screenshots of made-up scenes, then exit
//!                                 (add --theme dark for the dark look)

#![windows_subsystem = "windows"]

mod app;
mod capture;
mod desktop;
mod export;
mod feedback;
mod i18n;
mod licence;
mod rate;
mod settings;
mod share_card;
mod shots;
mod theme;
mod update;
mod view;

fn main() {
    // First thing, always: Velopack may need to run an install/uninstall/
    // update hook and exit before any of our own argument handling runs.
    update::run_app_hooks();

    let args: Vec<String> = std::env::args().skip(1).collect();

    // The detached child spawned below; must not spawn another.
    if args.first().map(String::as_str) == Some("--auto-update") {
        update::run_background_update();
        return;
    }
    if !args.iter().any(|a| a == "--shots") {
        update::maybe_spawn_background_update();
    }

    if let Err(e) = app::run(args) {
        eprintln!("{e}");
    }
}
