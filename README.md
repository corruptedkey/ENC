# ENC (Element No Check)

In-memory hardware, BIOS, and GPU driver check bypass for Silver Palace Launcher.

## Will I get banned for this?

**No**. We do not inject into the game itself. Only into the launcher.

## How It Works

1. **Transparent Proxy (`winmm.dll`)**: Forwards all 181 exports of `C:\Windows\System32\winmm.dll` (including ordinal `@2`) lazily via x64 `global_asm!` trampolines, preserving full compatibility with `SilverPalaceLauncherGlobal.exe`, `SilverPalaceMonitorGlobal.exe`, `Qt5Core.dll`, and `Qt6Core.dll`.
2. **Target Guarding**: Verifies the host executable is `SilverPalaceLauncherGlobal.exe` before touching memory, so sibling processes (e.g. `SilverPalaceMonitorGlobal.exe`) are unaffected.
3. **Version Matching + Autoscan**:
   - Matches known SHA-256 digests (`v1.2.8.2345` non-CBT, `v1.2.7.2093` CBT).
   - Falls back to `.rdata` / `.text` cross-reference autoscanning on newer launcher builds.
4. **In-Memory Patches**:
   - `pass_check`: Forces the `/api/v2/gpu/check` `pass` check to skip the hardware advisory / blocking `DeviceCheckDialog`.
   - `bios_check`: Forces the CPU/BIOS check to skip `BIOSCheckDialog`.
   - `driver_check`: Skips `tryShowGpuDriverRecommendTip` (`GPUDriverTipDialog`).

## Installation

1. Download from releases or build the .dll yourself.
2. Copy winmm.dll into root launcher folder. (Folder should have SilverPalaceLauncherGlobal.exe in it)
3. Start the launcher normally.

## Building

Requirements: Rustlang

```powershell
cargo build --release
```

Output: `target\release\winmm.dll`
