mod advice;
mod cli;
mod history;
mod licenses;
mod settings;
mod metrics;
mod model;
mod ports;
mod scan;
mod space;
mod table;
mod users;
mod ui;

use std::sync::mpsc;

fn main() -> eframe::Result {
    // With a command (`lockscope who /mnt/usb`) it answers in the terminal and never opens a window.
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = cli::run(&args) {
        std::process::exit(code);
    }
    let (commands, command_rx) = mpsc::channel();
    let (updates, update_rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("proc-scan".to_string())
        .spawn(move || scan::serve(command_rx, updates))
        .expect("process scanner thread");

    let options = eframe::NativeOptions {
        viewport: ui::viewport(),
        renderer: eframe::Renderer::Glow,
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "Lockscope",
        options,
        Box::new(move |cc| Ok(Box::new(ui::ProcessApp::new(cc, commands, update_rx)))),
    )
}
