use crate::log::file_log;
use crate::version::ResolvedPatches;
use std::ffi::c_void;
use std::ptr;

const PAGE_EXECUTE_READWRITE: u32 = 0x40;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut c_void;
    fn GetCurrentProcess() -> *mut c_void;
    fn VirtualProtect(
        lpAddress: *mut c_void,
        dwSize: usize,
        flNewProtect: u32,
        lpflOldProtect: *mut u32,
    ) -> i32;
    fn FlushInstructionCache(
        hProcess: *mut c_void,
        lpBaseAddress: *const c_void,
        dwSize: usize,
    ) -> i32;
}

#[derive(Debug, Clone)]
pub struct CodePatch {
    pub label: &'static str,
    pub rva: usize,
    pub expected: Vec<u8>,
    pub replacement: Vec<u8>,
}

pub unsafe fn patch_text(rva: usize, expected: &[u8], replacement: &[u8]) -> bool {
    if expected.len() != replacement.len() || replacement.is_empty() {
        return false;
    }

    let base = unsafe { GetModuleHandleW(ptr::null()) } as usize;
    if base == 0 {
        return false;
    }

    let target = (base + rva) as *mut c_void;
    let current = unsafe { std::slice::from_raw_parts(target as *const u8, expected.len()) };

    if current == replacement {
        return true;
    }

    if current != expected {
        file_log(&format!(
            "[enc] Byte mismatch at RVA 0x{rva:X}: expected {:02X?}, got {:02X?}\n",
            expected, current
        ));
        return false;
    }

    let mut old_protect: u32 = 0;
    let ok = unsafe {
        VirtualProtect(
            target,
            replacement.len(),
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
    };
    if ok == 0 {
        return false;
    }

    unsafe {
        ptr::copy_nonoverlapping(replacement.as_ptr(), target as *mut u8, replacement.len());
        VirtualProtect(target, replacement.len(), old_protect, &mut old_protect);
        FlushInstructionCache(GetCurrentProcess(), target, replacement.len());
    }

    true
}

pub fn apply_patches(resolved: &ResolvedPatches) -> bool {
    file_log(&format!(
        "[enc] Applying {} memory patches for {}\n",
        resolved.patches.len(),
        resolved.version
    ));

    for p in &resolved.patches {
        let ok = unsafe { patch_text(p.rva, &p.expected, &p.replacement) };
        file_log(&format!(
            "[enc] Patch '{}' at RVA 0x{:X}: {}\n",
            p.label, p.rva, if ok { "OK" } else { "FAILED" }
        ));
        if !ok {
            return false;
        }
    }

    true
}

/// Locates a PE section in the main module by name prefix.
/// Returns (VirtualAddress RVA, VirtualSize).
pub unsafe fn get_section(name_prefix: &str) -> Option<(usize, usize)> {
    unsafe {
        let base = GetModuleHandleW(ptr::null()) as usize;
        if base == 0 {
            return None;
        }

        if ptr::read_unaligned(base as *const u16) != 0x5A4D {
            return None;
        }

        let e_lfanew = ptr::read_unaligned((base + 0x3C) as *const i32) as usize;
        let nt_header = base + e_lfanew;

        if ptr::read_unaligned(nt_header as *const u32) != 0x00004550 {
            return None;
        }

        let num_sections = ptr::read_unaligned((nt_header + 6) as *const u16) as usize;
        let opt_hdr_size = ptr::read_unaligned((nt_header + 20) as *const u16) as usize;
        let sec_table = nt_header + 24 + opt_hdr_size;

        for i in 0..num_sections {
            let sec = sec_table + i * 40;
            let sec_name_bytes = std::slice::from_raw_parts(sec as *const u8, 8);
            let sec_name = std::str::from_utf8(sec_name_bytes)
                .unwrap_or("")
                .trim_end_matches('\0');

            if sec_name == name_prefix {
                let virtual_size = ptr::read_unaligned((sec + 8) as *const u32) as usize;
                let virtual_address = ptr::read_unaligned((sec + 12) as *const u32) as usize;
                return Some((virtual_address, virtual_size));
            }
        }

        None
    }
}

unsafe fn find_bytes_in_section(section_name: &str, needle: &[u8]) -> Vec<usize> {
    unsafe {
        let base = GetModuleHandleW(ptr::null()) as usize;
        if base == 0 || needle.is_empty() {
            return Vec::new();
        }
        let Some((sec_rva, sec_size)) = get_section(section_name) else {
            return Vec::new();
        };
        let slice = std::slice::from_raw_parts((base + sec_rva) as *const u8, sec_size);
        slice
            .windows(needle.len())
            .enumerate()
            .filter_map(|(off, w)| if w == needle { Some(sec_rva + off) } else { None })
            .collect()
    }
}

fn to_utf16_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Finds all `lea reg, [rip + disp32]` references in `.text` pointing to `target_rva`.
unsafe fn find_lea_xrefs(target_rva: usize) -> Vec<usize> {
    unsafe {
        let base = GetModuleHandleW(ptr::null()) as usize;
        let Some((text_rva, text_size)) = get_section(".text") else {
            return Vec::new();
        };
        if base == 0 || text_size < 6 {
            return Vec::new();
        }

        let text_slice = std::slice::from_raw_parts((base + text_rva) as *const u8, text_size);
        let mut xrefs = Vec::new();

        for i in 0..text_slice.len().saturating_sub(6) {
            if text_slice[i] == 0x8D && (text_slice[i + 1] & 0xC7) == 0x05 {
                let disp = i32::from_le_bytes([
                    text_slice[i + 2],
                    text_slice[i + 3],
                    text_slice[i + 4],
                    text_slice[i + 5],
                ]);
                let next_rva = (text_rva + i + 6) as isize;
                if next_rva + (disp as isize) == target_rva as isize {
                    xrefs.push(text_rva + i);
                }
            }
        }

        xrefs
    }
}

unsafe fn autoscan_pass_check(text_rva: usize, text_slice: &[u8]) -> Option<CodePatch> {
    unsafe {
        // Non-CBT 1.2.8+: "hardware server flags met, skip advisory dialog"
        let rdata_matches =
            find_bytes_in_section(".rdata", b"hardware server flags met, skip advisory dialog");
        if rdata_matches.len() == 1 {
            let xrefs = find_lea_xrefs(rdata_matches[0]);
            if xrefs.len() == 1 {
                let xr = xrefs[0];
                let xr_off = xr.checked_sub(text_rva)?;
                let win_start = xr_off.saturating_sub(0x1200);
                if xr_off >= 8 {
                    for j in (win_start..=xr_off - 8).rev() {
                        if text_slice[j..j + 4] == [0x84, 0xDB, 0x0F, 0x85] {
                            let disp = i32::from_le_bytes([
                                text_slice[j + 4],
                                text_slice[j + 5],
                                text_slice[j + 6],
                                text_slice[j + 7],
                            ]);
                            let target = (text_rva + j + 8) as isize + disp as isize;
                            if target >= (xr as isize - 0x140) && target <= xr as isize {
                                let expected = text_slice[j..j + 8].to_vec();
                                let replacement = vec![
                                    0xB3,
                                    0x01,
                                    0x90,
                                    0xE9,
                                    expected[4],
                                    expected[5],
                                    expected[6],
                                    expected[7],
                                ];
                                return Some(CodePatch {
                                    label: "pass_check (advisory)",
                                    rva: text_rva + j,
                                    expected,
                                    replacement,
                                });
                            }
                        }
                    }
                }
            }
        }

        // Legacy CBT fallback: "Your device does not satisfy test requirements"
        let cbt_matches =
            find_bytes_in_section(".rdata", b"start analysis gpu info:");
        if cbt_matches.len() == 1 {
            let xrefs = find_lea_xrefs(cbt_matches[0]);
            if xrefs.len() == 1 {
                let xr = xrefs[0];
                let xr_off = xr.checked_sub(text_rva)?;
                let win_end = (xr_off + 0x200).min(text_slice.len().saturating_sub(8));
                for j in xr_off..win_end {
                    if text_slice[j..j + 4] == [0x84, 0xDB, 0x0F, 0x84] {
                        let expected = text_slice[j..j + 8].to_vec();
                        let replacement = vec![0xB3, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
                        return Some(CodePatch {
                            label: "pass_check (cbt)",
                            rva: text_rva + j,
                            expected,
                            replacement,
                        });
                    }
                }
            }
        }

        None
    }
}

unsafe fn autoscan_bios_check(text_rva: usize, text_slice: &[u8]) -> Option<CodePatch> {
    unsafe {
        let needle = to_utf16_bytes("BIOSCheckDialog");
        let rdata_matches = find_bytes_in_section(".rdata", &needle);
        if rdata_matches.len() != 1 {
            return None;
        }
        let xrefs = find_lea_xrefs(rdata_matches[0]);
        if xrefs.len() != 1 {
            return None;
        }
        let xr = xrefs[0];
        let xr_off = xr.checked_sub(text_rva)?;
        let win_start = xr_off.saturating_sub(0x140);

        if xr_off >= 4 {
            for j in (win_start..=xr_off - 4).rev() {
                if text_slice[j..j + 3] == [0x84, 0xDB, 0x74] {
                    let expected = text_slice[j..j + 4].to_vec();
                    let replacement = vec![0xB3, 0x01, 0x90, 0x90];
                    return Some(CodePatch {
                        label: "bios_check (short)",
                        rva: text_rva + j,
                        expected,
                        replacement,
                    });
                }
                if j + 9 <= xr_off
                    && text_slice[j..j + 5] == [0x45, 0x84, 0xFF, 0x0F, 0x84]
                {
                    let expected = text_slice[j..j + 9].to_vec();
                    let replacement = vec![0x41, 0xB7, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
                    return Some(CodePatch {
                        label: "bios_check (near)",
                        rva: text_rva + j,
                        expected,
                        replacement,
                    });
                }
            }
        }

        None
    }
}

unsafe fn autoscan_driver_check(text_rva: usize, text_slice: &[u8]) -> Option<CodePatch> {
    unsafe {
        let rdata_matches = find_bytes_in_section(
            ".rdata",
            b" enableDriverCheck=false, skip local gpu driver version check",
        );
        if rdata_matches.len() != 1 {
            return None;
        }
        let xrefs = find_lea_xrefs(rdata_matches[0]);
        if xrefs.len() != 1 {
            return None;
        }
        let xr = xrefs[0];
        let xr_off = xr.checked_sub(text_rva)?;
        let win_start = xr_off.saturating_sub(0x140);

        if xr_off >= 9 {
            for j in (win_start..=xr_off - 9).rev() {
                if text_slice[j..j + 5] == [0x45, 0x84, 0xF6, 0x0F, 0x85] {
                    let expected = text_slice[j..j + 9].to_vec();
                    let replacement = vec![0x45, 0x30, 0xF6, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
                    return Some(CodePatch {
                        label: "driver_check",
                        rva: text_rva + j,
                        expected,
                        replacement,
                    });
                }
            }
        }

        None
    }
}

pub unsafe fn autoscan_patches() -> Option<Vec<CodePatch>> {
    unsafe {
        let base = GetModuleHandleW(ptr::null()) as usize;
        if base == 0 {
            return None;
        }
        let (text_rva, text_size) = get_section(".text")?;
        let text_slice = std::slice::from_raw_parts((base + text_rva) as *const u8, text_size);

        let pass = autoscan_pass_check(text_rva, text_slice)?;
        let mut patches = vec![pass];

        if let Some(bios) = autoscan_bios_check(text_rva, text_slice) {
            patches.push(bios);
        }
        if let Some(drv) = autoscan_driver_check(text_rva, text_slice) {
            patches.push(drv);
        }

        Some(patches)
    }
}
