mod history;
mod licenses;
mod settings;
mod metrics;
mod model;
mod ports;
mod scan;
mod table;
mod users;
mod ui;

use std::sync::mpsc;

fn main() -> eframe::Result {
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
