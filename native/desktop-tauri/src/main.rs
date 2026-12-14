// CRACK IT — Tauri desktop shell.
//
// Goals the browser cannot meet:
//  * no network: the Tauri allowlist has no http/shell entries, and the webview
//    gets `connect-src 'none'` from the app's own CSP;
//  * locked memory: passphrases and keys are held in `SecretBox`, which uses
//    mlock/VirtualLock and zeroes on drop;
//  * no temp files: the in-memory viewer writes nothing to disk.
//
// NOTE: this scaffold has not been compiled or run. Build it, then review the
// produced binary and the bundle before use with real data.

#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod secure_mem;

use secure_mem::SecretBox;
use std::sync::Mutex;
use tauri::{Manager, State};

struct VaultMemory {
    /// The unlocked vault key, only while the vault is open.
    master_key: Mutex<Option<SecretBox>>,
}

#[tauri::command]
fn quick_check(locked: bool) -> String {
    format!("CRACK IT shell ready; page reports locked={locked}")
}

/// Hold key bytes in locked memory. Called by the front end only for tests and
/// for shells that do their own cryptography.
#[tauri::command]
fn hold_key(state: State<'_, VaultMemory>, bytes: Vec<u8>) -> bool {
    let mut slot = state.master_key.lock().expect("vault memory poisoned");
    *slot = Some(SecretBox::new(bytes));
    slot.as_ref().map(|b| b.is_locked()).unwrap_or(false)
}

#[tauri::command]
fn drop_key(state: State<'_, VaultMemory>) {
    let mut slot = state.master_key.lock().expect("vault memory poisoned");
    *slot = None; // Drop zeroes the buffer and unlocks the pages.
}

fn main() {
    tauri::Builder::default()
        .manage(VaultMemory {
            master_key: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![quick_check, hold_key, drop_key])
        .setup(|app| {
            let window = app.get_window("main").expect("main window");
            // Never navigate away from the bundled app.
            let _ = window.eval("window.location.hash = ''");
            Ok(())
        })
        .on_window_event(|event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event.event() {
                // Best effort: the web app already locks on pagehide.
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running CRACK IT");
}
