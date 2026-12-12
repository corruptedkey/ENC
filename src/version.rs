use crate::patch::{CodePatch, autoscan_patches};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::ptr;

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxW(
        hWnd: *mut c_void,
        lpText: *const u16,
        lpCaption: *const u16,
        uType: u32,
    ) -> i32;
}

pub struct StaticPatchSpec {
    pub label: &'static str,
    pub rva: usize,
    pub expected: &'static [u8],
    pub replacement: &'static [u8],
}

pub struct VersionProfile {
    pub version: &'static str,
    pub sha256: &'static str,
    pub patches: &'static [StaticPatchSpec],
}

pub struct ResolvedPatches {
    pub version: String,
    pub patches: Vec<CodePatch>,
    pub autoscanned: bool,
}

const PATCHES_1_2_8_2345: &[StaticPatchSpec] = &[
    StaticPatchSpec {
        label: "pass_check (advisory)",
        rva: 0x1460C4,
        expected: &[0x84, 0xDB, 0x0F, 0x85, 0x31, 0x06, 0x00, 0x00],
        replacement: &[0xB3, 0x01, 0x90, 0xE9, 0x31, 0x06, 0x00, 0x00],
    },
    StaticPatchSpec {
        label: "bios_check",
        rva: 0x13C024,
        expected: &[0x84, 0xDB, 0x74, 0x16],
        replacement: &[0xB3, 0x01, 0x90, 0x90],
    },
    StaticPatchSpec {
        label: "driver_check",
        rva: 0x13BC95,
        expected: &[0x45, 0x84, 0xF6, 0x0F, 0x85, 0xA4, 0x00, 0x00, 0x00],
        replacement: &[0x45, 0x30, 0xF6, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90],
    },
];

const PATCHES_1_2_7_2093: &[StaticPatchSpec] = &[
    StaticPatchSpec {
        label: "pass_check (cbt)",
        rva: 0x129958,
        expected: &[0x84, 0xDB, 0x0F, 0x84, 0xFE, 0x05, 0x00, 0x00],
        replacement: &[0xB3, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90],
    },
    StaticPatchSpec {
        label: "bios_check (cbt)",
        rva: 0x129B30,
        expected: &[0x45, 0x84, 0xFF, 0x0F, 0x84, 0x90, 0x00, 0x00, 0x00],
        replacement: &[0x41, 0xB7, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90],
    },
];

pub const SUPPORTED_VERSIONS: &[VersionProfile] = &[
    VersionProfile {
        version: "1.2.8.2345",
        sha256: "459d9b3100a4ce0a58daf7d1cc19b9a705a84ab351f447dcd7d0ec08702cdcad",
        patches: PATCHES_1_2_8_2345,
    },
    VersionProfile {
        version: "1.2.7.2093",
        sha256: "9f42a00c739a806c5155201a493c275b8d775823527f53686d110df0064d4151",
        patches: PATCHES_1_2_7_2093,
    },
];

pub fn show_error_box(title: &str, message: &str) {
    let wtitle: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let wmsg: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            wmsg.as_ptr(),
            wtitle.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

pub fn compute_current_exe_sha256() -> Result<(String, String), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to get current executable path: {e}"))?;
    let exe_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();

    let mut file = File::open(&exe_path)
        .map_err(|e| format!("Failed to open executable {}: {e}", exe_path.display()))?;

    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file
            .read(&mut buffer)
            .map_err(|e| format!("Failed reading executable: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }

    let hash_hex = format!("{:x}", hasher.finalize());
    Ok((exe_name, hash_hex))
}

pub fn detect_version(show_dialog: bool) -> Result<ResolvedPatches, String> {
    let (exe_name, current_hash) = compute_current_exe_sha256()?;

    if !exe_name.eq_ignore_ascii_case("SilverPalaceLauncherGlobal.exe") {
        return Err(format!(
            "Loaded into non-target executable: {exe_name}. Skipping patches."
        ));
    }

    for profile in SUPPORTED_VERSIONS {
        if current_hash.eq_ignore_ascii_case(profile.sha256) {
            let patches = profile
                .patches
                .iter()
                .map(|p| CodePatch {
                    label: p.label,
                    rva: p.rva,
                    expected: p.expected.to_vec(),
                    replacement: p.replacement.to_vec(),
                })
                .collect();

            return Ok(ResolvedPatches {
                version: format!("v{}", profile.version),
                patches,
                autoscanned: false,
            });
        }
    }

    if let Some(patches) = unsafe { autoscan_patches() } {
        return Ok(ResolvedPatches {
            version: format!("unknown ({})", &current_hash[..8]),
            patches,
            autoscanned: true,
        });
    }

    let supported_info = SUPPORTED_VERSIONS
        .iter()
        .map(|v| format!("  - v{}", v.version))
        .collect::<Vec<_>>()
        .join("\n");

    let error_msg = format!(
        "Unsupported SilverPalaceLauncherGlobal version detected!\n\n\
         Executable: {}\n\
         SHA-256: {}\n\n\
         Supported versions:\n{}\n\n\
         Autoscan failed and ENC initialization has been aborted.",
        exe_name, current_hash, supported_info
    );

    if show_dialog {
        show_error_box("ENC (Element No Check)", &error_msg);
    }
    Err(error_msg)
}
