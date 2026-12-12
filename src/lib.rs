pub mod log;
pub mod patch;
pub mod proxy;
pub mod version;

use crate::log::file_log;
use std::ffi::c_void;

const DLL_PROCESS_ATTACH: u32 = 1;
const DLL_PROCESS_DETACH: u32 = 0;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn DisableThreadLibraryCalls(hLibModule: *mut c_void) -> i32;
}

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(hinst: *mut c_void, reason: u32, _reserved: *mut c_void) -> i32 {
    match reason {
        DLL_PROCESS_ATTACH => {
            unsafe {
                DisableThreadLibraryCalls(hinst);
            }
            file_log("[enc] DLL_PROCESS_ATTACH\n");

            match version::detect_version(true) {
                Ok(resolved) => {
                    let mode = if resolved.autoscanned { " (autoscan)" } else { "" };
                    file_log(&format!(
                        "[enc] Detected launcher version: {}{}\n",
                        resolved.version, mode
                    ));
                    if !patch::apply_patches(&resolved) {
                        file_log("[enc] Memory patching failed!\n");
                    }
                }
                Err(err) => {
                    file_log(&format!("[enc] Version check skipped/failed: {err}\n"));
                }
            }
        }
        DLL_PROCESS_DETACH => {
            file_log("[enc] DLL_PROCESS_DETACH\n");
        }
        _ => {}
    }
    1
}
