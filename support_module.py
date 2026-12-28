import os
import re
import sys
import json
import time
import ctypes
import shutil
import zipfile
import platform
import tempfile
import threading
import subprocess
import webbrowser
import urllib.request
from datetime import datetime

if sys.platform == "win32":
    import winreg

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

DNS_PRESETS = [
    {"id": "cloudflare", "title": "Cloudflare DNS", "primary": "1.1.1.1", "secondary": "1.0.0.1", "subtitle": "Primary: 1.1.1.1  |  Secondary: 1.0.0.1", "desc": "Fast, privacy-focused public DNS servers."},
    {"id": "google", "title": "Google DNS", "primary": "8.8.8.8", "secondary": "8.8.4.4", "subtitle": "Primary: 8.8.8.8  |  Secondary: 8.8.4.4", "desc": "Reliable global public DNS servers."},
    {"id": "auto", "title": "Automatic (DHCP)", "primary": "", "secondary": "", "subtitle": "Assigned automatically by your router / ISP", "desc": "Restores Windows default automatic DNS configuration."},
]

VC_WINGET_MAP = {
    ("2008", "x64"): "Microsoft.VCRedist.2008.x64", ("2008", "x86"): "Microsoft.VCRedist.2008.x86",
    ("2010", "x64"): "Microsoft.VCRedist.2010.x64", ("2010", "x86"): "Microsoft.VCRedist.2010.x86",
    ("2012", "x64"): "Microsoft.VCRedist.2012.x64", ("2012", "x86"): "Microsoft.VCRedist.2012.x86",
    ("2013", "x64"): "Microsoft.VCRedist.2013.x64", ("2013", "x86"): "Microsoft.VCRedist.2013.x86",
    ("2015-2022", "x64"): "Microsoft.VCRedist.2015+.x64", ("2015-2022", "x86"): "Microsoft.VCRedist.2015+.x86",
}

PS_BATCH_SCAN = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$out = @{}
$out.cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
$out.gpus = @(Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, @{N='DriverDate';E={if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')}else{''}}})
$vcList = @()
foreach ($up in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
    $hive = if ($up -match 'WOW6432Node') { 'x86' } else { 'x64' }
    Get-ItemProperty -Path $up -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Microsoft Visual C\+\+' } | ForEach-Object {
        $vcList += @{ Name = [string]$_.DisplayName; Version = [string]$_.DisplayVersion; Hive = $hive }
    }
}
$out.vc_list = $vcList
$dotnetDir = 'C:\Program Files\dotnet\shared\Microsoft.WindowsDesktop.App'
$out.dotnet_desktop = if (Test-Path $dotnetDir) { @(Get-ChildItem $dotnetDir -Directory | Select-Object -ExpandProperty Name) } else { @() }
$n35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
$out.net35_installed = [bool]($n35 -and $n35.Install -eq 1)
$dxDlls = @()
foreach ($df in @('d3dx9_43.dll','d3dx10_43.dll','d3dx11_43.dll','xinput1_3.dll','xaudio2_7.dll','d3dcompiler_43.dll','d3dcompiler_47.dll')) {
    $dxDlls += @{ File = $df; Sys64 = [bool](Test-Path (Join-Path $env:WINDIR "System32\$df")); Sys32 = [bool](Test-Path (Join-Path $env:WINDIR "SysWOW64\$df")) }
}
$out.dx_dlls = $dxDlls
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
$out.vbs_status = if ($dg) { $dg.VirtualizationBasedSecurityStatus } else { $null }
$out.hypervisor = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
try { $out.secure_boot = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $out.secure_boot = 'N/A' }
try { $tpm = Get-Tpm -ErrorAction Stop; $out.tpm_present = [bool]$tpm.TpmPresent; $out.tpm_ready = [bool]$tpm.TpmReady } catch { $out.tpm_present = $null; $out.tpm_ready = $null }
$def = Get-MpComputerStatus
$out.def_rt = if ($def) { $def.RealTimeProtectionEnabled } else { $null }
$out.def_tamper = if ($def) { $def.IsTamperProtected } else { $null }
try { $pref = Get-MpPreference -ErrorAction Stop; $out.excl_paths = @($pref.ExclusionPath | Where-Object { $_ }).Count; $out.excl_procs = @($pref.ExclusionProcess | Where-Object { $_ }).Count } catch { $out.excl_paths = $null; $out.excl_procs = $null }
try { $out.threat_count = @(Get-MpThreatDetection -ErrorAction Stop).Count } catch { $out.threat_count = $null }
$out.av3 = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Where-Object { $_.displayName -notlike '*Windows Defender*' } | Select-Object -ExpandProperty displayName)
$out.fw = @(Get-NetFirewallProfile | Select-Object Name, Enabled)
$svcs = @{}
foreach ($n in @('W32Time','LMS','jhi_service','WMIService','vgc','EasyAntiCheat','EasyAntiCheat_EOS','BEService','FACEITService')) {
    $s = Get-Service -Name $n -ErrorAction SilentlyContinue
    if ($s) { $svcs[$n] = $s.Status.ToString() }
}
$out.services = $svcs
$out.drivers = @(Get-CimInstance Win32_SystemDriver -Filter "Name='vgk' OR Name='iqvw64e' OR Name='BEDaisy' OR Name='EasyAntiCheat_EOSSys'" | Select-Object Name, State)
$out.procs = @(Get-Process | Select-Object -ExpandProperty ProcessName -Unique)
$explCount = 0
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
    if ($p -and ($p.PSObject.Properties['MitigationOptions'] -or $p.PSObject.Properties['MitigationAuditOptions'])) { $explCount++ }
}
$out.exploit_overrides = $explCount
$wg = Get-Command winget -ErrorAction SilentlyContinue
$wgPath = if ($wg) { [string]$wg.Source } else { '' }
if (-not $wgPath) { $cand = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winget.exe'; if (Test-Path $cand) { $wgPath = $cand } }
$out.winget_path = $wgPath
Write-Output '###ZERO_JSON###'
$out | ConvertTo-Json -Depth 5 -Compress
"""


def _as_list(val):
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def reg_read(hive, path: str, value_name: str):
    if sys.platform != "win32":
        return None
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return val
    except OSError:
        return None


def get_display_scaling_percent() -> int:
    if sys.platform == "win32":
        try:
            dpi = ctypes.windll.user32.GetDpiForSystem()
            if dpi:
                return int(round((dpi / 96.0) * 100))
        except Exception:
            pass
    return 100


def resolve_winget_exe(hint_path: str = "") -> str:
    if hint_path and os.path.isfile(hint_path):
        return hint_path
    found = shutil.which("winget")
    if found:
        return found
    cand = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "WindowsApps", "winget.exe")
    return cand if os.path.isfile(cand) else ""


def get_desktop_dir() -> str:
    d = os.path.join(os.environ.get("USERPROFILE", os.path.expanduser("~")), "Desktop")
    os.makedirs(d, exist_ok=True)
    return d


# ================= قائمة الـ 32 عنصراً (نفس المثال القديم) =================
def build_support_catalog() -> list:
    return [
        # القسم 1: Runtimes & Core Essentials (6)
        {"id": "vcredist", "section": "MUST FIX — RUNTIMES & ESSENTIALS", "title": "Visual C++ Runtimes", "action": "Install", "help": "Shared Microsoft Visual C++ libraries (2008-2022) required by most games and apps."},
        {"id": "dotnet", "section": "MUST FIX — RUNTIMES & ESSENTIALS", "title": ".NET Runtimes", "action": "Install", "help": "Microsoft execution platform (.NET Framework 3.5/4.8 & .NET 10 Desktop Runtime)."},
        {"id": "directx", "section": "MUST FIX — RUNTIMES & ESSENTIALS", "title": "DirectX Runtime", "action": "Install", "help": "Legacy June 2010 DirectX DLLs (d3dx9_43, xinput1_3, etc.) needed by many games."},
        {"id": "webview2", "section": "MUST FIX — RUNTIMES & ESSENTIALS", "title": "Microsoft Edge WebView2", "action": "Install", "help": "Allows desktop apps and game launchers to render login and store panels."},
        {"id": "gpu_driver", "section": "MUST FIX — RUNTIMES & ESSENTIALS", "title": "Graphics Drivers", "action": "Open", "help": "Checks your active GPU adapter, driver version, and release date."},
        {"id": "win_time", "section": "MUST FIX — RUNTIMES & ESSENTIALS", "title": "Windows Time", "action": "Sync Time", "help": "Keeps Windows clock synced with NTP servers. Wrong time breaks SSL, logins & anti-cheats."},

        # القسم 2: Security, Kernel & Protection (14)
        {"id": "core_isolation", "section": "SECURITY, KERNEL & PROTECTION", "title": "Core Isolation (Memory Integrity)", "action": "Open", "help": "Hypervisor-Enforced Code Integrity (HVCI) isolates kernel memory."},
        {"id": "vbs", "section": "SECURITY, KERNEL & PROTECTION", "title": "Virtualization-Based Security (VBS)", "action": "Open", "help": "Uses hardware virtualization to shield critical Windows memory regions."},
        {"id": "driver_blocklist", "section": "SECURITY, KERNEL & PROTECTION", "title": "Vulnerable Driver Blocklist", "action": "Open", "help": "Blocks known exploitable third-party kernel drivers from loading."},
        {"id": "hyperv", "section": "SECURITY, KERNEL & PROTECTION", "title": "Hyper-V Hypervisor", "action": "Open", "help": "Checks if Windows Hypervisor is active (powers WSL2/VMs, may affect some apps)."},
        {"id": "defender", "section": "SECURITY, KERNEL & PROTECTION", "title": "Windows Defender", "action": "Open", "help": "Read-only check of Real-Time Protection and Tamper Protection."},
        {"id": "defender_excl", "section": "SECURITY, KERNEL & PROTECTION", "title": "Defender Exclusions", "action": "Open", "help": "Count of folders and processes excluded from Microsoft Defender scanning."},
        {"id": "smartscreen", "section": "SECURITY, KERNEL & PROTECTION", "title": "SmartScreen (Reputation Protection)", "action": "Open", "help": "Warns before running unrecognized apps or downloading suspicious files."},
        {"id": "smart_app_ctrl", "section": "SECURITY, KERNEL & PROTECTION", "title": "Smart App Control", "action": "Open", "help": "Windows 11 feature blocking untrusted/unsigned executables based on cloud reputation."},
        {"id": "quarantine", "section": "SECURITY, KERNEL & PROTECTION", "title": "Quarantined Files", "action": "Open", "help": "Checks Defender threat and quarantine detection history."},
        {"id": "uac", "section": "SECURITY, KERNEL & PROTECTION", "title": "User Account Control (UAC)", "action": "Open", "help": "Prompts before programs make administrator-level system changes."},
        {"id": "exploit_prot", "section": "SECURITY, KERNEL & PROTECTION", "title": "Exploit Protection Overrides", "action": "Open", "help": "Custom per-app DEP/ASLR/CFG/SEHOP overrides saved in IFEO."},
        {"id": "firewall", "section": "SECURITY, KERNEL & PROTECTION", "title": "Firewall Rules & Software", "action": "Open", "help": "Confirms Windows Firewall is enabled on Domain, Private, and Public profiles."},
        {"id": "third_av", "section": "SECURITY, KERNEL & PROTECTION", "title": "Third-Party Antivirus", "action": "Open", "help": "Detects non-Microsoft antivirus suites registered in Security Center."},
        {"id": "iqvw64e", "section": "SECURITY, KERNEL & PROTECTION", "title": "Intel Driver (IQVW64E.SYS)", "action": "Folder", "help": "Older Intel network diagnostics driver flagged by Windows blocklist & anti-cheats."},

        # القسم 3: Display, GPU & Overlays (6)
        {"id": "hags", "section": "DISPLAY, GPU & OVERLAYS", "title": "Hardware GPU Scheduling", "action": "Open", "help": "Lets GPU manage its own VRAM scheduling. Required for DLSS Frame Generation."},
        {"id": "gsync_freesync", "section": "DISPLAY, GPU & OVERLAYS", "title": "G-Sync / FreeSync", "action": "Open", "help": "Variable Refresh Rate syncs monitor refresh rate to game FPS."},
        {"id": "display_scaling", "section": "DISPLAY, GPU & OVERLAYS", "title": "Display Scaling", "action": "Open", "help": "Shows Windows DPI scaling percentage (100% is ideal for overlays)."},
        {"id": "amd_antilag", "section": "DISPLAY, GPU & OVERLAYS", "title": "AMD Radeon Anti-Lag", "action": "Open", "help": "AMD driver feature reducing CPU-to-GPU input latency."},
        {"id": "amd_overlay", "section": "DISPLAY, GPU & OVERLAYS", "title": "AMD Overlay & Recording", "action": "Open", "help": "Checks if AMD Adrenalin overlay or instant-replay recording is running."},
        {"id": "nv_overlay", "section": "DISPLAY, GPU & OVERLAYS", "title": "NVIDIA Overlay & Recording", "action": "Open", "help": "Checks if NVIDIA App / ShadowPlay overlay processes are active."},

        # القسم 4: System, Conflicts & Diagnostics (6)
        {"id": "crash_dumps", "section": "SYSTEM, CONFLICTS & DIAGNOSTICS", "title": "Crash Dumps", "action": "Logs", "help": "Scans Minidump (BSOD) and CrashDumps (app crashes)."},
        {"id": "anticheat", "section": "SYSTEM, CONFLICTS & DIAGNOSTICS", "title": "Anti-Cheat Process", "action": "Info", "help": "Read-only check for running anti-cheats (Vanguard, EAC, BattlEye, FACEIT)."},
        {"id": "intel_me", "section": "SYSTEM, CONFLICTS & DIAGNOSTICS", "title": "Intel Management Service", "action": "Open", "help": "Checks Intel ME services (LMS / jhi_service). Shows N/A on AMD CPUs."},
        {"id": "game_booster", "section": "SYSTEM, CONFLICTS & DIAGNOSTICS", "title": "Game Booster Software", "action": "Open", "help": "Detects running third-party boosters that can conflict with anti-cheats."},
        {"id": "fast_startup", "section": "SYSTEM, CONFLICTS & DIAGNOSTICS", "title": "Fast Startup", "action": "Open", "help": "Saves kernel state on Shutdown. Disabling forces a clean driver reload."},
        {"id": "onedrive", "section": "SYSTEM, CONFLICTS & DIAGNOSTICS", "title": "OneDrive", "action": "Open", "help": "Checks if OneDrive is syncing in the background while gaming."},
    ]


def run_support_scan_sync() -> dict:
    ps_data = {}
    if sys.platform == "win32":
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_BATCH_SCAN],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=45, creationflags=CREATE_NO_WINDOW
            )
            txt = (res.stdout or "").strip()
            if "###ZERO_JSON###" in txt:
                ps_data = json.loads(txt.split("###ZERO_JSON###", 1)[1].strip())
        except Exception:
            pass

    results = {}
    admin = is_admin()
    cpu_name = str(ps_data.get("cpu") or "")
    has_intel_cpu = "intel" in cpu_name.lower()
    gpus = [g for g in _as_list(ps_data.get("gpus")) if isinstance(g, dict)]
    gpu_joined = " | ".join(str(g.get("Name") or "") for g in gpus).lower()
    has_amd_gpu = any(k in gpu_joined for k in ("amd", "radeon"))
    has_nv_gpu = "nvidia" in gpu_joined
    procs_lower = {str(p).lower() for p in _as_list(ps_data.get("procs"))}
    svcs = ps_data.get("services") if isinstance(ps_data.get("services"), dict) else {}
    drivers = {str(dr.get("Name", "")).lower(): str(dr.get("State", "")) for dr in _as_list(ps_data.get("drivers")) if isinstance(dr, dict)}
    win_dir = os.environ.get("WINDIR", r"C:\Windows")
    win_build = sys.getwindowsversion().build if sys.platform == "win32" else 0

    # 1. VC++
    vc_found = set()
    for e in _as_list(ps_data.get("vc_list")):
        if not isinstance(e, dict):
            continue
        nm = str(e.get("Name") or "")
        low = nm.lower()
        fam = next((yr for yr in ("2008", "2010", "2012", "2013") if yr in nm), None)
        if not fam and any(k in low for k in ("2015", "2017", "2019", "2022", "2026", "v14")):
            fam = "2015-2022"
        if fam:
            arch = "x64" if ("x64" in low or "amd64" in low) else ("x86" if "x86" in low else str(e.get("Hive") or "x64"))
            vc_found.add((fam, arch))
    missing_vc = [(f, a) for f in ("2008", "2010", "2012", "2013", "2015-2022") for a in ("x64", "x86") if (f, a) not in vc_found]
    results["vcredist"] = ("ready", "All VC++ (2008-2022 x64/x86) installed.") if not missing_vc else ("issue", f"Missing {len(missing_vc)} VC++ package(s).")

    # 2. .NET
    dt = _as_list(ps_data.get("dotnet_desktop"))
    net35 = bool(ps_data.get("net35_installed"))
    missing_dn = []
    if not any(str(v).startswith(("10.", "11.")) for v in dt):
        missing_dn.append(("desktop10", ".NET 10 Desktop", "Microsoft.DotNet.DesktopRuntime.10"))
    if not net35:
        missing_dn.append(("net35", ".NET Framework 3.5", "DISM"))
    results["dotnet"] = ("ready", ".NET 3.5 & Desktop 10 ready.") if not missing_dn else ("check", f"Missing: {', '.join(x[1] for x in missing_dn)}")

    # 3. DirectX
    missing_dx = [str(r.get("File")) for r in _as_list(ps_data.get("dx_dlls")) if isinstance(r, dict) and not (r.get("Sys64") and r.get("Sys32"))]
    results["directx"] = ("ready", "All 7 legacy DirectX DLLs present.") if not missing_dx else ("issue", f"Missing {len(missing_dx)} DirectX DLL(s).")

    # 4. WebView2
    guid = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    wv = (
        reg_read(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{guid}", "pv")
        or reg_read(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\EdgeUpdate\Clients\{guid}", "pv")
        or reg_read(winreg.HKEY_CURRENT_USER, rf"Software\Microsoft\EdgeUpdate\Clients\{guid}", "pv")
    ) if sys.platform == "win32" else None
    missing_wv = not bool(wv)
    results["webview2"] = ("ready", f"Installed (v{wv}).") if wv else ("issue", "WebView2 Runtime missing.")

    # 5. Graphics Drivers
    if gpus:
        p = gpus[0]
        pn = str(p.get("Name") or "Unknown GPU")
        results["gpu_driver"] = ("issue", "Basic Display Adapter active!") if "basic display" in pn.lower() else ("ready", f"{pn} — v{p.get('DriverVersion', 'N/A')}")
    else:
        results["gpu_driver"] = ("check", "No GPU info returned.")

    # 6. Windows Time
    wt = svcs.get("W32Time", "")
    results["win_time"] = ("ready", "W32Time service running.") if wt == "Running" else ("check", f"W32Time: {wt or 'Stopped'}")

    # 7. Core Isolation
    hvci = reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled") if sys.platform == "win32" else None
    results["core_isolation"] = ("ready", "Memory Integrity (HVCI) Enabled.") if hvci == 1 else (("check", "Memory Integrity (HVCI) Disabled.") if hvci == 0 else ("na", "Not set."))

    # 8. VBS
    vbs = ps_data.get("vbs_status")
    results["vbs"] = ("ready", "VBS is active and running.") if vbs == 2 else (("check", "VBS is Disabled/Not running.") if vbs in (0, 1) else ("na", "Unavailable."))

    # 9. Vulnerable Driver Blocklist
    vdb = reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable") if sys.platform == "win32" else None
    results["driver_blocklist"] = ("ready", "Blocklist Enabled.") if vdb == 1 else (("check", "Blocklist Disabled.") if vdb == 0 else ("na", "Not set."))

    # 10. Hyper-V
    hv = ps_data.get("hypervisor")
    results["hyperv"] = ("check", "Hypervisor is ACTIVE.") if hv is True else (("ready", "Hypervisor is OFF.") if hv is False else ("na", "Unavailable."))

    # 11. Defender
    drt = ps_data.get("def_rt")
    av3 = [str(x) for x in _as_list(ps_data.get("av3")) if x]
    if drt is True:
        results["defender"] = ("ready", "Real-Time Protection: On.")
    elif drt is False:
        results["defender"] = ("check", f"Off (3rd-party AV: {av3[0]})") if av3 else ("issue", "Real-Time Protection is OFF.")
    else:
        results["defender"] = ("na", "Unavailable.")

    # 12. Defender Exclusions
    ep, epr = ps_data.get("excl_paths"), ps_data.get("excl_procs")
    results["defender_excl"] = ("check", "Run as Admin to inspect exclusions.") if (ep is None or (not admin and ep == 0 and epr == 0)) else ("ready", f"Paths: {ep}, Processes: {epr}")

    # 13. SmartScreen
    ss = reg_read(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled") if sys.platform == "win32" else None
    results["smartscreen"] = ("ready", f"Enabled ({ss}).") if str(ss).lower() in ("warn", "requireadmin", "on", "block") else ("check", f"State: {ss or 'Default'}")

    # 14. Smart App Control
    if win_build < 22000:
        results["smart_app_ctrl"] = ("na", "Windows 11 feature only.")
    else:
        sac = reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\CI\Policy", "VerifiedAndReputablePolicyState")
        results["smart_app_ctrl"] = ("ready", "Smart App Control is ON.") if sac == 1 else (("check", "Evaluation mode.") if sac == 2 else (("check", "OFF.") if sac == 0 else ("na", "Not set.")))

    # 15. Quarantined Files
    tc = ps_data.get("threat_count")
    results["quarantine"] = ("check", "Run as Admin to verify.") if tc is None else (("ready", "0 detections recorded.") if int(tc) == 0 else ("check", f"{tc} detection(s) found."))

    # 16. UAC
    lua = reg_read(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA") if sys.platform == "win32" else None
    results["uac"] = ("ready", "UAC Enabled.") if lua == 1 else (("check", "UAC Disabled.") if lua == 0 else ("na", "Unavailable."))

    # 17. Exploit Protection Overrides
    ec = int(ps_data.get("exploit_overrides") or 0)
    results["exploit_prot"] = ("ready", "No per-app IFEO overrides.") if ec == 0 else ("check", f"{ec} app(s) have custom overrides.")

    # 18. Firewall
    fws = _as_list(ps_data.get("fw"))
    off_fw = [str(f.get("Name")) for f in fws if isinstance(f, dict) and not f.get("Enabled")]
    results["firewall"] = ("ready", "Enabled on all profiles.") if fws and not off_fw else (("check", f"Disabled: {', '.join(off_fw)}") if off_fw else ("na", "Unavailable."))

    # 19. Third-Party AV
    results["third_av"] = ("check", f"Detected: {', '.join(av3)}") if av3 else ("ready", "No third-party antivirus detected.")

    # 20. IQVW64E.SYS
    iqv_path = os.path.join(win_dir, "System32", "drivers", "iqvw64e.sys")
    results["iqvw64e"] = ("issue", "IQVW64E.SYS detected (vulnerable driver).") if ("iqvw64e" in drivers or os.path.exists(iqv_path)) else ("ready", "Not present on this system.")

    # 21. HAGS
    hags = reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode") if sys.platform == "win32" else None
    results["hags"] = ("ready", "Enabled (HwSchMode=2).") if hags == 2 else (("check", "Disabled (HwSchMode=1).") if hags == 1 else ("na", "Not set."))

    # 22. G-Sync / FreeSync
    if has_nv_gpu:
        results["gsync_freesync"] = ("check", "Verify G-Sync in NVIDIA Control Panel.")
    elif has_amd_gpu:
        results["gsync_freesync"] = ("check", "Verify FreeSync in AMD Adrenalin.")
    else:
        results["gsync_freesync"] = ("na", "No NVIDIA/AMD GPU detected.")

    # 23. Display Scaling
    sc = get_display_scaling_percent()
    results["display_scaling"] = ("ready", "100% (96 DPI).") if sc == 100 else ("check", f"Scaling is {sc}%.")

    # 24. AMD Anti-Lag
    if not has_amd_gpu:
        results["amd_antilag"] = ("na", "No AMD GPU detected.")
    elif any(p in procs_lower for p in ("radeonsoftware", "amdow", "amdrsserv")):
        results["amd_antilag"] = ("check", "AMD Software active — confirm Anti-Lag.")
    else:
        results["amd_antilag"] = ("ready", "AMD Adrenalin overlay not running.")

    # 25. AMD Overlay
    if not has_amd_gpu:
        results["amd_overlay"] = ("na", "No AMD GPU detected.")
    else:
        found = [p for p in ("amdrsserv", "amdow", "amddvr") if p in procs_lower]
        results["amd_overlay"] = ("check", f"Active: {', '.join(found)}") if found else ("ready", "AMD overlay/recording processes not running.")

    # 26. NVIDIA Overlay
    if not has_nv_gpu:
        results["nv_overlay"] = ("na", "No NVIDIA GPU detected.")
    else:
        found = [p for p in ("nvidia overlay", "nvidia share", "nvsphelper64") if p in procs_lower]
        results["nv_overlay"] = ("check", f"NVIDIA Overlay active: {', '.join(found)}") if found else ("ready", "NVIDIA Overlay / ShadowPlay not running.")

    # 27. Crash Dumps
    md_cnt, app_cnt = 0, 0
    md_dir = os.path.join(win_dir, "Minidump")
    app_dir = os.path.join(os.environ.get("LOCALAPPDATA", ""), "CrashDumps")
    if os.path.isdir(md_dir):
        try: md_cnt = len([f for f in os.listdir(md_dir) if f.lower().endswith(".dmp")])
        except Exception: md_cnt = -1
    if os.path.isdir(app_dir):
        try: app_cnt = len([f for f in os.listdir(app_dir) if f.lower().endswith(".dmp")])
        except Exception: pass
    if md_cnt > 0 or app_cnt > 0:
        results["crash_dumps"] = ("check", f"Found {md_cnt if md_cnt>=0 else 'N/A'} minidump(s) and {app_cnt} app crash dump(s).")
    elif md_cnt == -1:
        results["crash_dumps"] = ("check", "Minidump access denied (run as Admin).")
    else:
        results["crash_dumps"] = ("ready", "0 BSOD minidumps and 0 app crash dumps found.")

    # 28. Anti-Cheat Process
    ac_found = [s for s in ("vgc", "EasyAntiCheat", "EasyAntiCheat_EOS", "BEService", "FACEITService") if svcs.get(s) == "Running"]
    if "vgtray" in procs_lower:
        ac_found.append("vgtray")
    results["anticheat"] = ("check", f"Active: {', '.join(ac_found)}") if ac_found else ("ready", "No active kernel anti-cheat services detected.")

    # 29. Intel Management Service
    if not has_intel_cpu:
        results["intel_me"] = ("na", "Non-Intel CPU detected (Intel ME not applicable).")
    else:
        me = [f"{k}:{svcs[k]}" for k in ("LMS", "jhi_service", "WMIService") if k in svcs]
        results["intel_me"] = ("ready", f"Intel services: {', '.join(me)}") if me else ("na", "Intel ME services not installed.")

    # 30. Game Booster
    boosters = [b for b in ("razercortex", "wisegamebooster", "iobitgamebooster", "lagofast", "gearupbooster", "boosterx") if b in procs_lower]
    results["game_booster"] = ("check", f"Running: {', '.join(boosters)}") if boosters else ("ready", "No conflicting game booster apps detected.")

    # 31. Fast Startup
    fs = reg_read(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled") if sys.platform == "win32" else None
    results["fast_startup"] = ("check", "Enabled (may retain stale driver states).") if fs == 1 else (("ready", "Disabled (clean cold boots).") if fs == 0 else ("na", "Not set."))

    # 32. OneDrive
    if "onedrive" in procs_lower:
        results["onedrive"] = ("check", "OneDrive is running in background.")
    elif os.path.exists(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "OneDrive", "OneDrive.exe")):
        results["onedrive"] = ("ready", "Installed but not currently running.")
    else:
        results["onedrive"] = ("na", "OneDrive not installed.")

    return {
        "results": results,
        "missing_vc": missing_vc,
        "missing_dn": missing_dn,
        "missing_dx": missing_dx,
        "missing_wv": missing_wv,
        "winget_exe": resolve_winget_exe(str(ps_data.get("winget_path") or "")),
    }


def open_action_target(check_id: str):
    uri_map = {
        "core_isolation": "windowsdefender://coreisolation/",
        "vbs": "windowsdefender://coreisolation/",
        "driver_blocklist": "windowsdefender://coreisolation/",
        "hyperv": "optionalfeatures.exe",
        "defender": "windowsdefender://threatsettings/",
        "defender_excl": "windowsdefender://threatsettings/",
        "smartscreen": "windowsdefender://appbrowser/",
        "smart_app_ctrl": "windowsdefender://smartapp/",
        "quarantine": "windowsdefender://history/",
        "uac": "UserAccountControlSettings.exe",
        "exploit_prot": "windowsdefender://exploitprotection/",
        "firewall": "firewall.cpl",
        "third_av": "ms-settings:appsfeatures",
        "iqvw64e": os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers"),
        "hags": "ms-settings:display-advancedgraphics",
        "display_scaling": "ms-settings:display",
        "fast_startup": "powercfg.cpl",
        "onedrive": "ms-settings:startupapps",
        "game_booster": "ms-settings:appsfeatures",
        "intel_me": "services.msc",
        "gpu_driver": "devmgmt.msc",
    }
    target = uri_map.get(check_id)
    if target and sys.platform == "win32":
        try:
            os.startfile(target)
        except Exception:
            pass