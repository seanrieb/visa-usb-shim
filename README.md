# VISA USB Shim

MIT-licensed, application-local Windows x64 VISA proxy for running SIGLENT EasyPowerX on Apple Silicon Macs with Parallels Desktop and Windows 11 ARM. It adds configurable USBTMC write-to-read pacing while retaining the installed VISA implementation. Other VISA applications and instruments may benefit, but are not yet validated.

## Problem and evidence

With the SIGLENT SPD3303X-E, USB enumeration and writes worked, but measurement reads issued almost immediately after writes failed with VI_ERROR_IO (0xBFFF003E), taking approximately 18 seconds despite a 7-second configured timeout. Output control was blocked behind those reads. Separate x64 C tests passed 20/20 through the VISA router and 20/20 through the direct Keysight backend with a 100 ms delay. The original Stage 2 shim with 150 ms minimum write-to-read pacing made EasyPowerX responsive in a hardware test on December 3, 2026. Long-duration and firmware-update tests are outstanding. The precise root cause has not been isolated among instrument firmware, VISA, Windows emulation and USB virtualization.

## Known working environment

| Component | Version / requirement |
|---|---|
| Host | Apple Silicon Mac; exact model and macOS version not recorded |
| Hypervisor | Parallels Desktop; exact build not recorded |
| Guest | Windows 11 ARM64; exact OS build not recorded |
| VISA | Keysight IO Libraries Suite 2025, 21.1.209.0 |
| Earlier VISA tested | Keysight IO Libraries Suite 2026 Update 1, 21.4.204; not validated with shim |
| Application | SIGLENT EasyPowerX, AMD64 Qt5 build; exact app version not recorded |
| USB driver | USB Test and Measurement Device (Keysight-Arm) |
| Instrument | SIGLENT SPD3303X-E, hardware V3.0, firmware 1.01.01.02.05 |
| Compiler | Microsoft Visual Studio 2022 / MSVC 19.44.35230, x64 target |

These are observed versions, not minimum requirements. Obtain installers from the vendors: [Parallels](https://www.parallels.com/), [Keysight IO Libraries Suite](https://www.keysight.com/find/iosuite), [SIGLENT downloads](https://siglentna.com/download/), [Visual Studio downloads](https://visualstudio.microsoft.com/downloads/). Use the Keysight 2025 version above when reproducing the test, if available from the vendor. Do not install multiple competing VISA stacks unnecessarily. The shim does not contain or redistribute vendor software.

## Setup

1. Install Windows 11 ARM in Parallels and install Parallels Tools.
2. Install Keysight IO Libraries Suite 2025 and SIGLENT EasyPowerX in the guest. Install the ARM-compatible USB driver using the Keysight installer; reboot if prompted.
3. Connect the power supply via USB and assign the device to Windows in Parallels, not macOS. In Device Manager verify the Keysight-Arm test and measurement device. In Keysight Connection Expert verify USB enumeration. Close other instrument clients before testing.
4. Install Visual Studio 2022 or Build Tools with Desktop development with C++, MSVC x64 build tools and Windows SDK. On ARM use the x64-targeting developer prompt, not the ARM64 target.

## Build

Clone or download this repository. From an x64 Visual Studio Developer Command Prompt:

```cmd
git clone https://github.com/seanrieb/visa-usb-shim.git
cd visa-usb-shim
cl
build.cmd
```

The compiler should report x64. The output is visa64.dll; dumpbin should report machine 8664 and the ten exports. If cl is not found, open the x64 Native Tools Command Prompt for VS 2022 or locate vcvars64.bat under the Visual Studio installation and CALL it. No VISA SDK is needed. This is source distribution; no prebuilt DLL is supplied.

## Install without administrator privileges

Close EasyPowerX. From the repository directory in cmd.exe:

```cmd
where /r "C:\Program Files (x86)" EasyPowerX.exe
robocopy "C:\Program Files (x86)\EasyTools\EasyPowerX" "%USERPROFILE%\EasyPowerX-shim" /E
copy /Y visa64.dll "%USERPROFILE%\EasyPowerX-shim\"
copy /Y visa_proxy.ini "%USERPROFILE%\EasyPowerX-shim\"
cd /d "%USERPROFILE%\EasyPowerX-shim"
EasyPowerX.exe
```

Adjust the source directory if the installer uses another location. Robocopy exit codes 0–7 are nonfatal. Do not overwrite an existing vendor DLL; use a clean test copy. Never place this shim in System32 or replace the installed VISA router.

Verify from PowerShell:

```powershell
(Get-Process EasyPowerX).Modules |
    Where-Object { $_.ModuleName -match 'visa' } |
    Select-Object ModuleName, FileName
```

Both the application-local visa64.dll and the original System32 visa64.dll should be visible, along with Keysight backend modules.

## Configuration

Place visa_proxy.ini beside the shim and restart the application after changes.

| Setting | Default | Meaning |
|---|---|---|
| General / Logging | 1 | Append session and timing diagnostics to visa_proxy.log |
| USB / Enabled | 1 | Enable pacing for matching resources; 0 disables |
| USB / ResourcePrefix | USB0::0x0483::0x7540:: | Case-insensitive VISA resource prefix; matches SPD3303X-E test device IDs without a serial number |
| USB / MinimumWriteReadDelayMs | 150 | Minimum interval after successful write completion before reading |
| USB / MinimumWriteWriteDelayMs | 0 | Optional interval between consecutive writes |

Delay values are limited to 0–5000 ms; out-of-range values revert to defaults. The prefix must start with USB and can be narrowed to an exact resource including serial number. For other devices, copy the resource prefix from Connection Expert; avoid broad matches unless testing intentionally. Logging requires a writable application directory; open count denotes configured read delay, read/write count denotes reported bytes on success. Logs contain no command payloads. Logging and configuration are loaded once per process.

## Validation and troubleshooting

Keep outputs unloaded. Connect in EasyPowerX, verify identity and measurements, exercise both output channels and observe polling for at least five minutes. Repeat after restarting. If the application still stalls, inspect visa_proxy.log and use Keysight IO Monitor to check the delay and VISA status. Check that the USB resource matches the configured prefix and that both DLLs loaded. Try increasing the delay conservatively; change one setting at a time. Do not assume a successful write means the physical output has changed.

To compare with baseline, set Enabled=0, restart, and repeat. To uninstall, close EasyPowerX and delete the copied shim DLL and INI from the test directory or delete the test copy; the original installation remains intact.

## Design and limitations

EasyPowerX -> application-local AMD64 visa64.dll -> original System32 visa64.dll -> Keysight backend -> USBTMC.

The proxy exposes only ten statically imported VISA functions: viOpenDefaultRM, viFindRsrc, viFindNext, viOpen, viClose, viGetAttribute, viSetAttribute, viParseRsrc, viRead and viWrite. Original export ordinals are preserved. It forwards the original parameters and statuses without changing payloads, termination settings or retrying writes. QueryPerformanceCounter and Sleep enforce the remaining interval per tracked session. A process-wide lock serializes tracked USB I/O and open/close operations; this is not a full multi-instrument VISA implementation. Tracking is limited to 128 sessions. Applications importing other VISA functions are not supported without extending the proxy. Timing is per session, not per physical device. LAN/VXI-11 translation is not implemented. Firmware upgrades are unvalidated; do not use this experimental shim for firmware flashing or safety-critical control.

The public source changes the original hardware-tested Stage 2 serial-specific match to a configurable resource prefix. This public revision needs a fresh Windows build and hardware regression test.

## Reporting issues

Include host/guest and Parallels versions, EasyPowerX and VISA versions, instrument model and firmware, resource type, configuration, observed behavior and relevant sanitized log excerpts. Remove serial numbers, IP addresses, usernames and other personal details before uploading logs.

## License

MIT; see [LICENSE](LICENSE). Independent project, not affiliated with or endorsed by SIGLENT, Keysight, Microsoft, Apple or Parallels.
