// Hides the extra console window on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Mutex;

use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, Theme, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder};
use tauri_plugin_opener::OpenerExt;
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

/// Keeps the server's input open. The server stops by itself when this goes away.
struct Server(#[allow(dead_code)] Mutex<CommandChild>);

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let window = open_window(app.handle())?;
            start_server(app.handle(), window)?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Attack Stack could not start");
}

fn open_window(app: &AppHandle) -> tauri::Result<WebviewWindow> {
    let for_links = app.clone();
    let for_new_windows = app.clone();
    WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Attack Stack")
        .theme(Some(Theme::Dark))
        .inner_size(1366.0, 860.0)
        .min_inner_size(400.0, 600.0)
        .on_navigation(move |url| {
            let ours = is_ours(url);
            if !ours {
                open_in_browser(&for_links, url);
            }
            ours
        })
        .on_new_window(move |url, _| {
            open_in_browser(&for_new_windows, &url);
            NewWindowResponse::Deny
        })
        .build()
}

/// The loading page and the local server. Everything else belongs in the browser.
fn is_ours(url: &Url) -> bool {
    matches!(url.scheme(), "tauri" | "blob")
        || matches!(url.host_str(), Some("tauri.localhost" | "127.0.0.1"))
}

fn open_in_browser(app: &AppHandle, url: &Url) {
    if matches!(url.scheme(), "http" | "https") {
        let _ = app.opener().open_url(url.as_str(), None::<&str>);
    }
}

fn start_server(
    app: &AppHandle,
    window: WebviewWindow,
) -> Result<(), Box<dyn std::error::Error>> {
    let (mut events, child) = app
        .shell()
        .sidecar("attack-stack-server")?
        .arg("--desktop")
        .spawn()?;
    app.manage(Server(Mutex::new(child)));

    tauri::async_runtime::spawn(async move {
        let loading_page = window.url().ok();
        while let Some(event) = events.recv().await {
            match event {
                CommandEvent::Stdout(line) => {
                    let line = String::from_utf8_lossy(&line);
                    let address = line.trim().strip_prefix("READY ");
                    if let Some(Ok(url)) = address.map(Url::parse) {
                        let _ = window.navigate(url);
                    }
                }
                CommandEvent::Terminated(_) => {
                    if let Some(mut page) = loading_page {
                        page.set_fragment(Some("failed"));
                        let _ = window.navigate(page);
                    }
                    break;
                }
                _ => {}
            }
        }
    });
    Ok(())
}
