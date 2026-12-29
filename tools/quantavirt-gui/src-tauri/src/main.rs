// Prevents additional console window on Windows in release
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod console;
mod sessions;
mod upload;

use tauri::Manager;

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            #[cfg(debug_assertions)]
            {
                let window = app.get_webview_window("main").unwrap();
                window.open_devtools();
            }
            Ok(())
        })
        .manage(console::Consoles::default())
        .manage(upload::Uploads::default())
        .on_page_load(|webview, payload| {
            if payload.event() == tauri::webview::PageLoadEvent::Started {
                webview.state::<console::Consoles>().new_page();
                webview.state::<upload::Uploads>().new_page();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::api_request,
            console::console_open,
            console::console_send,
            console::console_close,
            upload::upload_open,
            upload::upload_send,
            upload::upload_finish,
            upload::upload_cancel,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
