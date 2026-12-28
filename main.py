import os
import sys
import re
import json
import shutil
import ctypes
import datetime
import platform
import subprocess
import threading
import urllib.request
import webbrowser
import winreg
import psutil
import customtkinter as ctk
from tkinter import messagebox
from PIL import Image, ImageFilter, ImageEnhance
import pywinstyles
import license_system
import support_module as support

# ================= إعداد الإصدار والمظهر والمسارات =================
APP_VERSION = "v0.5"

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def ensure_admin():
    """إعادة تشغيل البرنامج تلقائياً كمسؤول (Administrator) إن لم يكن كذلك."""
    if sys.platform == "win32" and not is_admin():
        try:
            params = " ".join([f'"{a}"' for a in sys.argv])
            ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
            sys.exit(0)
        except Exception:
            pass


def resource_path(relative_path):
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base_path, relative_path)


if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

ASSETS_DIR = resource_path("assets")
LOGO_PATH = os.path.join(ASSETS_DIR, "logo.png")
BG_PATH = os.path.join(ASSETS_DIR, "bg.jpg")
if not os.path.exists(BG_PATH):
    BG_PATH = os.path.join(ASSETS_DIR, "bg.png")

PLAN_LEVELS = {"FREE": 0, "PRO": 1, "ULTRA": 2}
PLAN_COLORS = {"FREE": "#d4d4d8", "PRO": "#fbbf24", "ULTRA": "#38bdf8"}
STATUS_COLORS = {"ready": "#10b981", "check": "#f59e0b", "issue": "#ef4444", "na": "#71717a"}


def get_usage_color(percent: float) -> str:
    if percent >= 90:
        return "#ef4444"
    elif percent >= 60:
        return "#fbbf24"
    return "#4ade80"


def get_real_cpu_name():
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
        name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
        winreg.CloseKey(key)
        return name.strip()
    except Exception:
        return platform.processor()


def get_nvidia_gpu_info():
    try:
        cmd = [
            "nvidia-smi",
            "--query-gpu=name,utilization.gpu,temperature.gpu,memory.used,memory.total",
            "--format=csv,noheader,nounits"
        ]
        creationflags = subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0
        output = subprocess.check_output(cmd, text=True, creationflags=creationflags).strip()
        if not output:
            return None
        parts = [p.strip() for p in output.split(",")]
        return {
            "name": parts[0],
            "usage": float(parts[1]),
            "temp": float(parts[2]),
            "vram_used": float(parts[3]) / 1024,
            "vram_total": float(parts[4]) / 1024
        }
    except Exception:
        return None


# ================= دوال Full Check / Old Fix (11 فحص) =================
PS_HEMOS_SCAN = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$out = @{}

try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop; $out.secure_boot = if ($sb) { 'ON (Enabled)' } else { 'OFF (Disabled)' } }
catch { $out.secure_boot = 'N/A (Run as Admin)' }

$out.boot_state = if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State') { 'Normal (UEFI)' } else { 'Legacy BIOS' }

try {
    $tpm = Get-Tpm -ErrorAction Stop
    if ($tpm.TpmPresent -and $tpm.TpmReady) { $out.tpm = 'ON (Present & Ready)' }
    elseif ($tpm.TpmPresent) { $out.tpm = 'ON (Present, Not Ready)' }
    else { $out.tpm = 'OFF (Not Present)' }
} catch { $out.tpm = 'N/A (Run as Admin)' }

$mp = Get-MpComputerStatus
$out.tamper = if ($mp -and $mp.IsTamperProtected) { 'ON (Blocks Script!)' } else { 'OFF (Disabled)' }
$out.realtime = if ($mp -and $mp.RealTimeProtectionEnabled) { 'ON (Enabled)' } else { 'OFF (Disabled)' }
$out.ioav = if ($mp -and $mp.IoavProtectionEnabled) { 'ON (Enabled)' } else { 'OFF (Disabled)' }
$out.behavior = if ($mp -and $mp.BehaviorMonitorEnabled) { 'ON (Enabled)' } else { 'OFF (Disabled)' }

$hv = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
$out.hyperv = if ($hv) { 'ON (Enabled)' } else { 'OFF (Disabled)' }

$vbl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -Name 'VulnerableDriverBlocklistEnable' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
$out.vuln_block = if ($vbl -eq 1) { 'ON (Enabled)' } else { 'OFF (Disabled)' }

$uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -ErrorAction SilentlyContinue).EnableLUA
$out.uac = if ($uac -eq 1) { 'ON (Enabled)' } else { 'OFF (Disabled)' }

$gm = (Get-ItemProperty 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled' -ErrorAction SilentlyContinue).AutoGameModeEnabled
$out.game_mode = if ($gm -eq 1 -or $null -eq $gm) { 'ON (Enabled)' } else { 'OFF (Disabled)' }

Write-Output '###HEMOS_JSON###'
$out | ConvertTo-Json -Compress
"""


def run_hemos_scan_sync() -> dict:
    if sys.platform != "win32":
        return {}
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", PS_HEMOS_SCAN],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30, creationflags=subprocess.CREATE_NO_WINDOW
        )
        txt = (res.stdout or "").strip()
        if "###HEMOS_JSON###" in txt:
            return json.loads(txt.split("###HEMOS_JSON###", 1)[1].strip())
    except Exception:
        pass
    return {}


def run_hemos_toggle_sync(turn_on: bool) -> tuple:
    val = 1 if turn_on else 0
    mp_flag = "$false" if turn_on else "$true"
    bcd_val = "auto" if turn_on else "off"
    gm_val = 1 if turn_on else 0
    ps = f"""
$ErrorActionPreference = 'Continue'
$log = @()
try {{ Set-MpPreference -DisableRealtimeMonitoring {mp_flag} -ErrorAction Stop; $log += 'Real-Time Protection -> {'ON' if turn_on else 'OFF'}' }} catch {{ $log += 'Real-Time Protection blocked (disable Tamper Protection manually).' }}
try {{ Set-MpPreference -DisableIOAVProtection {mp_flag} -ErrorAction Stop; $log += 'Defender IOAV -> {'ON' if turn_on else 'OFF'}' }} catch {{ $log += 'Defender IOAV blocked.' }}
try {{ Set-MpPreference -DisableBehaviorMonitoring {mp_flag} -ErrorAction Stop; $log += 'Behavior Monitor -> {'ON' if turn_on else 'OFF'}' }} catch {{ $log += 'Behavior Monitor blocked.' }}
try {{ bcdedit /set hypervisorlaunchtype {bcd_val} | Out-Null; $log += 'Hyper-V launch type -> {bcd_val} (reboot required)' }} catch {{ $log += 'Hyper-V change failed (Admin required).' }}
try {{ Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\CI\\Config' -Name 'VulnerableDriverBlocklistEnable' -Value {val} -Type DWord -ErrorAction Stop; $log += 'Vulnerable Blocklist -> {'ON' if turn_on else 'OFF'}' }} catch {{ $log += 'Vulnerable Blocklist failed (Admin required).' }}
try {{ Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value {val} -Type DWord -ErrorAction Stop; $log += 'UAC -> {'ON' if turn_on else 'OFF'} (reboot required)' }} catch {{ $log += 'UAC change failed (Admin required).' }}
try {{ if (-not (Test-Path 'HKCU:\\Software\\Microsoft\\GameBar')) {{ New-Item -Path 'HKCU:\\Software\\Microsoft\\GameBar' -Force | Out-Null }}; Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\GameBar' -Name 'AutoGameModeEnabled' -Value {gm_val} -Type DWord -ErrorAction Stop; $log += 'Game Mode -> {'ON' if turn_on else 'OFF'}' }} catch {{ $log += 'Game Mode change failed.' }}
$log -join "`n"
"""
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30, creationflags=subprocess.CREATE_NO_WINDOW
        )
        out = (res.stdout or res.stderr or "Done.").strip()
        return res.returncode == 0, out
    except Exception as e:
        return False, str(e)


# ================= فحص الألعاب (جميع المنصات) =================
def scan_installed_games():
    found = []
    seen = set()

    def add_game(name, path, launcher):
        clean_name = name.strip()
        key = clean_name.lower()
        if clean_name and key not in seen:
            seen.add(key)
            found.append((f"{clean_name}  [{launcher}]", path))

    drives = [f"{d}:\\" for d in "CDEFGH" if os.path.exists(f"{d}:\\")]

    # 1) Steam
    steam_libraries = set()
    for vdf in [
        r"C:\Program Files (x86)\Steam\steamapps\libraryfolders.vdf",
        r"C:\Program Files\Steam\steamapps\libraryfolders.vdf",
    ]:
        if os.path.exists(vdf):
            try:
                with open(vdf, "r", encoding="utf-8", errors="ignore") as f:
                    for m in re.findall(r'"path"\s+"([^"]+)"', f.read()):
                        steam_libraries.add(os.path.join(m.replace("\\\\", "\\"), "steamapps"))
            except Exception:
                pass
    for d in drives:
        steam_libraries.add(os.path.join(d, "SteamLibrary", "steamapps"))
        steam_libraries.add(os.path.join(d, "Steam", "steamapps"))

    for lib in steam_libraries:
        if not os.path.exists(lib):
            continue
        try:
            for fname in os.listdir(lib):
                if fname.startswith("appmanifest_") and fname.endswith(".acf"):
                    with open(os.path.join(lib, fname), "r", encoding="utf-8", errors="ignore") as f:
                        data = f.read()
                    name_m = re.search(r'"name"\s+"([^"]+)"', data)
                    dir_m = re.search(r'"installdir"\s+"([^"]+)"', data)
                    if name_m:
                        g_name = name_m.group(1)
                        if "Steamworks Common" in g_name or "Proton" in g_name:
                            continue
                        g_path = os.path.join(lib, "common", dir_m.group(1)) if dir_m else lib
                        add_game(g_name, g_path, "Steam")
        except Exception:
            pass

    # 2) Epic Games
    epic_manifests = r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests"
    if os.path.exists(epic_manifests):
        try:
            for fname in os.listdir(epic_manifests):
                if fname.endswith(".item"):
                    with open(os.path.join(epic_manifests, fname), "r", encoding="utf-8", errors="ignore") as f:
                        info = json.load(f)
                    if info.get("DisplayName"):
                        add_game(info["DisplayName"], info.get("InstallLocation", epic_manifests), "Epic")
        except Exception:
            pass

    # 3) Riot Games
    for d in drives:
        for base in [d, os.path.join(d, "Games")]:
            for r_game in ["VALORANT", "League of Legends", "Teamfight Tactics"]:
                r_path = os.path.join(base, "Riot Games", r_game)
                if os.path.exists(r_path):
                    add_game(r_game, r_path, "Riot")

    # 4) Xbox / Microsoft Store
    for d in drives:
        xbox_dir = os.path.join(d, "XboxGames")
        if os.path.exists(xbox_dir):
            try:
                for entry in os.listdir(xbox_dir):
                    full = os.path.join(xbox_dir, entry)
                    if os.path.isdir(full) and entry.lower() not in ("minecraft launcher",):
                        add_game(entry, full, "Xbox")
            except Exception:
                pass

    # 5) EA App / Origin
    for d in drives:
        for sub in ["EA Games", os.path.join("Program Files", "EA Games"), os.path.join("Program Files (x86)", "Origin Games")]:
            ea_dir = os.path.join(d, sub)
            if os.path.exists(ea_dir):
                try:
                    for entry in os.listdir(ea_dir):
                        full = os.path.join(ea_dir, entry)
                        if os.path.isdir(full):
                            add_game(entry, full, "EA")
                except Exception:
                    pass

    # 6) Ubisoft Connect
    for reg_root in [
        r"SOFTWARE\WOW6432Node\Ubisoft\Launcher\Installs",
        r"SOFTWARE\Ubisoft\Launcher\Installs",
    ]:
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_root)
            i = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(key, i)
                    sub_key = winreg.OpenKey(key, sub_name)
                    inst_dir, _ = winreg.QueryValueEx(sub_key, "InstallDir")
                    winreg.CloseKey(sub_key)
                    if inst_dir and os.path.exists(inst_dir):
                        g_name = os.path.basename(inst_dir.rstrip("\\/"))
                        add_game(g_name, inst_dir, "Ubisoft")
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except Exception:
            pass

    # 7) GOG Galaxy
    for reg_root in [
        r"SOFTWARE\WOW6432Node\GOG.com\Games",
        r"SOFTWARE\GOG.com\Games",
    ]:
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_root)
            i = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(key, i)
                    sub_key = winreg.OpenKey(key, sub_name)
                    try:
                        g_name, _ = winreg.QueryValueEx(sub_key, "gameName")
                        inst_dir, _ = winreg.QueryValueEx(sub_key, "path")
                        if g_name and inst_dir and os.path.exists(inst_dir):
                            add_game(g_name, inst_dir, "GOG")
                    except Exception:
                        pass
                    winreg.CloseKey(sub_key)
                    i += 1
                except OSError:
                    break
            winreg.CloseKey(key)
        except Exception:
            pass

    # 8) Amazon Games
    for d in drives:
        amz_dir = os.path.join(d, "Amazon Games", "Library")
        if os.path.exists(amz_dir):
            try:
                for entry in os.listdir(amz_dir):
                    full = os.path.join(amz_dir, entry)
                    if os.path.isdir(full):
                        add_game(entry, full, "Amazon")
            except Exception:
                pass

    found.sort(key=lambda x: x[0].lower())
    return found


def get_game_recommendation(game_name: str, gpu_name: str) -> str:
    clean = game_name.split("  [")[0]
    if clean in ("VALORANT", "Counter-Strike 2", "Overwatch 2", "Apex Legends", "Rocket League"):
        return "Competitive Preset: Low Shadows, Reflex ON, High Textures, Uncapped FPS."
    elif clean in ("Call of Duty", "Fortnite"):
        return "Performance Preset: DLSS Performance/Balanced, Low Volumetrics, Textures Medium."
    return "Balanced Preset: Native QHD/1080p, High Textures, Shadows Medium."


# ================= دوال التعديلات والتنظيف =================
def run_cmd(cmd):
    creationflags = subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, creationflags=creationflags)


def get_temp_folders():
    folders = []
    for p in [os.environ.get("TEMP"), os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Temp")]:
        if p and os.path.exists(p):
            folders.append(p)
    return folders


def calculate_temp_size_mb():
    total_bytes = 0
    for folder in get_temp_folders():
        for root, _, files in os.walk(folder):
            for f in files:
                try:
                    total_bytes += os.path.getsize(os.path.join(root, f))
                except Exception:
                    pass
    return total_bytes / (1024 * 1024)


def clean_temp_files():
    freed_bytes, deleted_count = 0, 0
    for folder in get_temp_folders():
        for entry in os.listdir(folder):
            path = os.path.join(folder, entry)
            try:
                if os.path.isfile(path) or os.path.islink(path):
                    freed_bytes += os.path.getsize(path)
                    os.unlink(path)
                    deleted_count += 1
                elif os.path.isdir(path):
                    freed_bytes += sum(
                        os.path.getsize(os.path.join(r, fn))
                        for r, _, fns in os.walk(path) for fn in fns
                        if os.path.exists(os.path.join(r, fn))
                    )
                    shutil.rmtree(path, ignore_errors=False)
                    deleted_count += 1
            except Exception:
                pass
    return freed_bytes / (1024 * 1024), deleted_count


def flush_dns_cache():
    res = run_cmd("ipconfig /flushdns")
    return (True, "DNS cache flushed successfully.") if res.returncode == 0 else (False, "Failed to flush DNS cache.")


def set_game_dvr(enable_tweak: bool):
    val = 0 if enable_tweak else 1
    try:
        k1 = winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"System\GameConfigStore")
        winreg.SetValueEx(k1, "GameDVR_Enabled", 0, winreg.REG_DWORD, val)
        winreg.CloseKey(k1)
        k2 = winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR")
        winreg.SetValueEx(k2, "AppCaptureEnabled", 0, winreg.REG_DWORD, val)
        winreg.CloseKey(k2)
        return True, "Game DVR setting applied."
    except Exception as e:
        return False, f"Error: {e}"


def set_high_performance_plan(enable_tweak: bool):
    try:
        guid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" if enable_tweak else "381b4222-f694-41f0-9685-ff5bb260df2e"
        run_cmd(f"powercfg -setactive {guid}")
        return True, "Power Plan updated."
    except Exception as e:
        return False, f"Error: {e}"


def set_visual_effects(enable_tweak: bool):
    val = 2 if enable_tweak else 0
    try:
        key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects")
        winreg.SetValueEx(key, "VisualFXSetting", 0, winreg.REG_DWORD, val)
        winreg.CloseKey(key)
        return True, "Visual Effects updated."
    except Exception as e:
        return False, f"Error: {e}"


def set_telemetry(enable_tweak: bool):
    try:
        val = 0 if enable_tweak else 1
        key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\DataCollection")
        winreg.SetValueEx(key, "AllowTelemetry", 0, winreg.REG_DWORD, val)
        winreg.CloseKey(key)
        if enable_tweak:
            run_cmd("sc config DiagTrack start= disabled")
            run_cmd("sc stop DiagTrack")
        else:
            run_cmd("sc config DiagTrack start= auto")
            run_cmd("sc start DiagTrack")
        return True, "Telemetry updated."
    except PermissionError:
        return False, "Run as Administrator to modify Telemetry."
    except Exception as e:
        return False, f"Error: {e}"


def set_network_throttling(enable_tweak: bool):
    try:
        val = 0xFFFFFFFF if enable_tweak else 10
        key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile")
        winreg.SetValueEx(key, "NetworkThrottlingIndex", 0, winreg.REG_DWORD, val)
        winreg.CloseKey(key)
        return True, "Network Throttling optimized." if enable_tweak else "Network Throttling reset."
    except PermissionError:
        return False, "Run as Administrator to modify Network Throttling."
    except Exception as e:
        return False, f"Error: {e}"


def set_msi_mode_gpu(enable_tweak: bool):
    try:
        res = run_cmd('powershell -Command "Get-PnpDevice -Class Display -Status OK | Select-Object -ExpandProperty InstanceId"')
        instance_ids = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        if not instance_ids:
            return False, "No active GPU device found."
        val = 1 if enable_tweak else 0
        applied = 0
        for inst in instance_ids:
            reg_path = rf"SYSTEM\CurrentControlSet\Enum\{inst}\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
            try:
                key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, reg_path)
                winreg.SetValueEx(key, "MSISupported", 0, winreg.REG_DWORD, val)
                winreg.CloseKey(key)
                applied += 1
            except PermissionError:
                return False, "Run as Administrator to enable MSI Mode."
            except Exception:
                pass
        return (True, "MSI Mode updated (restart PC to take effect).") if applied > 0 else (False, "Could not update MSI Mode key.")
    except Exception as e:
        return False, f"Error: {e}"


# ================= التطبيق الرئيسي =================
class ZeroOptimizerApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title(f"Zero Optimizer {APP_VERSION}")
        self.geometry("1160x720")
        self.minsize(980, 640)
        self.configure(fg_color="#000000")
        icon_path = os.path.join(ASSETS_DIR, "logo.ico")
        if os.path.exists(icon_path):
            self.iconbitmap(icon_path)

        try:
            pywinstyles.apply_style(self, "acrylic")
            pywinstyles.change_header_color(self, color="#000000")
        except Exception:
            pass

        self.cpu_name = get_real_cpu_name()
        gpu_data = get_nvidia_gpu_info()
        self.gpu_name = gpu_data["name"] if gpu_data else "GPU Not Detected"

        self.tweak_states = {
            "game_dvr": False, "power_plan": False, "visual_fx": False,
            "telemetry": False, "net_throttle": False, "msi_mode": False,
        }
        self._support_data = None
        self._is_scanning = False
        self._hemos_data = {}
        self._ess_filter = "all"
        self._ess_search = ""
        self._timer_after_id = None
        self._active_scroll = None

        # تفعيل السكرول بعجلة الماوس على أي CTkScrollableFrame نشط
        self.bind_all("<MouseWheel>", self._on_global_mousewheel, add="+")

        # --- تحميل الخلفية مع بلور ناعم ---
        self.original_bg = None
        self.bg_label = None
        if os.path.exists(BG_PATH):
            try:
                img = Image.open(BG_PATH).convert("RGB")
                img = img.filter(ImageFilter.GaussianBlur(radius=10))
                img = ImageEnhance.Brightness(img).enhance(0.25)
                self.original_bg = img
                self.bg_ctk = ctk.CTkImage(light_image=img, dark_image=img, size=(1160, 720))
                self.bg_label = ctk.CTkLabel(self, text="", image=self.bg_ctk, fg_color="#000000")
                self.bg_label.place(x=0, y=0, relwidth=1, relheight=1)
                self.bind("<Configure>", self._resize_bg)
            except Exception:
                pass

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # --- القائمة الجانبية الشفافة ---
        self.sidebar = ctk.CTkFrame(
            self, width=230, corner_radius=12,
            fg_color="#000001", border_width=1, border_color="#3f3f46"
        )
        self.sidebar.grid(row=0, column=0, padx=(16, 8), pady=16, sticky="nsew")
        self.sidebar.grid_rowconfigure(11, weight=1)
        self._make_transparent(self.sidebar, "#000001")

        if os.path.exists(LOGO_PATH):
            try:
                logo_img = Image.open(LOGO_PATH)
                self.logo_ctk = ctk.CTkImage(light_image=logo_img, dark_image=logo_img, size=(84, 84))
                ctk.CTkLabel(self.sidebar, text="", image=self.logo_ctk, fg_color="transparent").grid(row=0, column=0, padx=20, pady=(20, 5))
            except Exception:
                ctk.CTkLabel(self.sidebar, text="ZERO", font=ctk.CTkFont(size=28, weight="bold"), text_color="#e5e7eb").grid(row=0, column=0, padx=20, pady=(25, 5))
        else:
            ctk.CTkLabel(self.sidebar, text="ZERO", font=ctk.CTkFont(size=28, weight="bold"), text_color="#e5e7eb").grid(row=0, column=0, padx=20, pady=(25, 5))

        ctk.CTkLabel(self.sidebar, text="ZERO OPTIMIZER", font=ctk.CTkFont(size=15, weight="bold")).grid(row=1, column=0, padx=20, pady=(0, 2))
        ctk.CTkLabel(self.sidebar, text="PC Performance Suite", font=ctk.CTkFont(size=11), text_color="#a1a1aa").grid(row=2, column=0, padx=20, pady=(0, 18))

        nav_style = {
            "height": 38, "corner_radius": 8, "fg_color": "transparent",
            "hover_color": "#27272a", "border_width": 1, "border_color": "#3f3f46", "anchor": "w"
        }

        self.btn_dashboard = ctk.CTkButton(self.sidebar, text="  Dashboard", command=self.show_dashboard, **nav_style)
        self.btn_dashboard.grid(row=3, column=0, padx=16, pady=4, sticky="ew")

        self.btn_essentials = ctk.CTkButton(self.sidebar, text="  Essentials", command=lambda: self._guard_premium(self.show_essentials, "Essentials"), **nav_style)
        self.btn_essentials.grid(row=4, column=0, padx=16, pady=4, sticky="ew")

        self.btn_optimize = ctk.CTkButton(self.sidebar, text="  Optimize", command=lambda: self._guard_premium(self.show_optimize, "Optimize"), **nav_style)
        self.btn_optimize.grid(row=5, column=0, padx=16, pady=4, sticky="ew")

        self.btn_boost = ctk.CTkButton(self.sidebar, text="  Boost Up", command=lambda: self._guard_premium(self.show_boost, "Boost Up"), **nav_style)
        self.btn_boost.grid(row=6, column=0, padx=16, pady=4, sticky="ew")

        self.btn_games = ctk.CTkButton(self.sidebar, text="  Games", command=lambda: self._guard_premium(self.show_games, "Games"), **nav_style)
        self.btn_games.grid(row=7, column=0, padx=16, pady=4, sticky="ew")

        self.btn_oldfix = ctk.CTkButton(self.sidebar, text="  Old Fix", command=lambda: self._guard_premium(self.show_oldfix, "Old Fix"), **nav_style)
        self.btn_oldfix.grid(row=8, column=0, padx=16, pady=4, sticky="ew")

        self.btn_backups = ctk.CTkButton(self.sidebar, text="  Backups", command=lambda: self._guard_premium(self.show_backups, "Backups"), **nav_style)
        self.btn_backups.grid(row=9, column=0, padx=16, pady=4, sticky="ew")

        self.btn_settings = ctk.CTkButton(self.sidebar, text="  Settings", command=self.show_settings, **nav_style)
        self.btn_settings.grid(row=10, column=0, padx=16, pady=4, sticky="ew")

        lic = license_system.auto_check_hwid()
        plan = lic.get("plan", "FREE").upper()
        self.tier_lbl = ctk.CTkLabel(
            self.sidebar, text=f"● {plan} Tier",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=PLAN_COLORS.get(plan, "#d4d4d8")
        )
        self.tier_lbl.grid(row=12, column=0, padx=20, pady=(10, 0), sticky="w")

        ctk.CTkLabel(
            self.sidebar, text=APP_VERSION,
            font=ctk.CTkFont(size=10), text_color="#71717a"
        ).grid(row=13, column=0, padx=20, pady=(0, 14), sticky="w")

        # --- منطقة المحتوى الرئيسي الشفافة ---
        self.main_frame = ctk.CTkFrame(
            self, corner_radius=12,
            fg_color="#000001", border_width=1, border_color="#3f3f46"
        )
        self.main_frame.grid(row=0, column=1, padx=(8, 16), pady=16, sticky="nsew")
        self.main_frame.grid_columnconfigure((0, 1, 2), weight=1)
        self._make_transparent(self.main_frame, "#000001")

        self.is_dashboard_active = False
        self._last_size = (1160, 720)
        self.show_dashboard()
        self.after(1500, self._check_for_updates_async)

    def _on_global_mousewheel(self, event):
    sc = self._active_scroll
    if sc is not None and sc.winfo_exists():
        try:
            canvas = sc._parent_canvas
            steps = max(1, int(abs(event.delta) / 120))
            direction = -1 if event.delta > 0 else 1
            canvas.yview_scroll(direction * steps * 4, "units")
        except Exception:
            pass

    def _has_paid_plan(self) -> bool:
        lic = license_system.load_license()
        plan = str(lic.get("plan", "FREE")).upper()
        return plan in ("PRO", "ULTRA")

    def _guard_premium(self, fn, page_name: str):
        if self._has_paid_plan():
            fn()
        else:
            self.show_locked_page(page_name)

    def show_locked_page(self, page_name: str):
        self.clear_main()
        card = ctk.CTkFrame(
            self.main_frame, corner_radius=12,
            fg_color="#000001", border_width=1, border_color="#ef4444"
        )
        card.grid(row=2, column=0, columnspan=3, padx=60, pady=120, sticky="ew")
        self._make_transparent(card, "#000001")
        ctk.CTkLabel(card, text="🔒  Locked Feature", font=ctk.CTkFont(size=22, weight="bold"), text_color="#ef4444").pack(pady=(28, 8))
        ctk.CTkLabel(
            card,
            text=f"قسم ({page_name}) مقفل حالياً على باقة FREE.\nيرجى تفعيل اشتراك PRO أو ULTRA من صفحة Settings لفتح جميع الميزات.",
            font=ctk.CTkFont(size=13), text_color="#e4e4e7", justify="center"
        ).pack(pady=(0, 18))
        ctk.CTkButton(
            card, text="Go to Settings", width=160, height=36,
            fg_color="#18181b", border_width=1, border_color="#38bdf8",
            hover_color="#27272a", command=self.show_settings
        ).pack(pady=(0, 28))

    def _make_transparent(self, widget, color):
        try:
            pywinstyles.set_opacity(widget, color=color)
        except Exception:
            pass

    def _resize_bg(self, event):
        if event.widget != self or self.original_bg is None:
            return
        w, h = event.width, event.height
        if w < 100 or h < 100 or (w, h) == self._last_size:
            return
        self._last_size = (w, h)
        resized = self.original_bg.resize((w, h), Image.LANCZOS)
        self.bg_ctk = ctk.CTkImage(light_image=resized, dark_image=resized, size=(w, h))
        self.bg_label.configure(image=self.bg_ctk)

    def clear_main(self):
        self.is_dashboard_active = False
        self._active_scroll = None
        if self._timer_after_id:
            try:
                self.after_cancel(self._timer_after_id)
            except Exception:
                pass
            self._timer_after_id = None
        self.main_frame.grid_rowconfigure(2, weight=0)
        self.main_frame.grid_rowconfigure(3, weight=0)
        self.main_frame.grid_rowconfigure(4, weight=0)
        for widget in self.main_frame.winfo_children():
            widget.destroy()

    def highlight_nav(self, active_btn):
        for btn in [
            self.btn_dashboard, self.btn_essentials, self.btn_optimize,
            self.btn_boost, self.btn_games, self.btn_oldfix,
            self.btn_backups, self.btn_settings
        ]:
            if btn == active_btn:
                btn.configure(border_color="#ffffff", text_color="#ffffff", fg_color="#27272a")
            else:
                btn.configure(border_color="#3f3f46", text_color="#d4d4d8", fg_color="transparent")

    def _get_status_counts(self):
        results = (self._support_data or {}).get("results", {})
        ready = sum(1 for st, _ in results.values() if st == "ready")
        check = sum(1 for st, _ in results.values() if st == "check")
        issue = sum(1 for st, _ in results.values() if st == "issue")
        return ready, check, issue

    def _run_overview_scan_async(self):
        if not self._has_paid_plan():
            self.show_locked_page("Full Scan")
            return
        if self._is_scanning:
            return
        self._is_scanning = True
        for bname in ("btn_dash_scan", "btn_ess_scan"):
            btn = getattr(self, bname, None)
            if btn is not None and btn.winfo_exists():
                btn.configure(text="Scanning...", state="disabled")

        def worker():
            data = support.run_support_scan_sync()

            def done():
                self._support_data = data
                self._is_scanning = False
                r, c, i = self._get_status_counts()
                if hasattr(self, "dash_ready_lbl") and self.dash_ready_lbl.winfo_exists():
                    self.dash_ready_lbl.configure(text=str(r))
                    self.dash_check_lbl.configure(text=str(c))
                    self.dash_issue_lbl.configure(text=str(i))
                if hasattr(self, "ess_status_lbl") and self.ess_status_lbl.winfo_exists():
                    self.ess_status_lbl.configure(
                        text=f"Sync Complete  •  Ready: {r}  |  Check: {c}  |  Issue: {i}",
                        text_color="#4ade80"
                    )
                for bname in ("btn_dash_scan", "btn_ess_scan"):
                    btn = getattr(self, bname, None)
                    if btn is not None and btn.winfo_exists():
                        btn.configure(text="Run Full Scan", state="normal")
                if hasattr(self, "ess_scroll") and self.ess_scroll.winfo_exists():
                    self._render_essentials_list()

            self.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    # ================= Dashboard =================
    def show_dashboard(self):
        self.clear_main()
        self.highlight_nav(self.btn_dashboard)
        self.is_dashboard_active = True

        ctk.CTkLabel(
            self.main_frame, text="Dashboard", font=ctk.CTkFont(size=24, weight="bold")
        ).grid(row=0, column=0, columnspan=2, padx=25, pady=(22, 4), sticky="w")

        self.btn_dash_scan = ctk.CTkButton(
            self.main_frame, text="Run Full Scan", width=135, height=34,
            fg_color="transparent", border_width=1, border_color="#38bdf8", hover_color="#27272a",
            command=self._run_overview_scan_async
        )
        self.btn_dash_scan.grid(row=0, column=2, padx=25, pady=(22, 4), sticky="e")

        sys_info = f"Windows {platform.release()}   •   {self.cpu_name}   •   {self.gpu_name}"
        ctk.CTkLabel(
            self.main_frame, text=sys_info, text_color="#d4d4d8", font=ctk.CTkFont(size=12)
        ).grid(row=1, column=0, columnspan=3, padx=25, pady=(0, 16), sticky="w")

        card_style = {"corner_radius": 10, "fg_color": "#000001", "border_width": 1, "border_color": "#3f3f46"}

        self.cpu_card = ctk.CTkFrame(self.main_frame, **card_style)
        self.cpu_card.grid(row=2, column=0, padx=(25, 10), pady=8, sticky="nsew")
        self._make_transparent(self.cpu_card, "#000001")
        ctk.CTkLabel(self.cpu_card, text="CPU USAGE", font=ctk.CTkFont(size=13, weight="bold"), text_color="#d4d4d8").pack(pady=(18, 4))
        self.cpu_value_lbl = ctk.CTkLabel(self.cpu_card, text="0%", font=ctk.CTkFont(size=36, weight="bold"), text_color="#4ade80")
        self.cpu_value_lbl.pack(pady=4)
        self.cpu_bar = ctk.CTkProgressBar(self.cpu_card, width=180, height=10, progress_color="#4ade80")
        self.cpu_bar.pack(pady=(8, 6))
        self.cpu_bar.set(0)
        ctk.CTkLabel(self.cpu_card, text=f"{psutil.cpu_count(logical=True)} Threads", text_color="#d4d4d8", font=ctk.CTkFont(size=12)).pack(pady=(0, 18))

        self.ram_card = ctk.CTkFrame(self.main_frame, **card_style)
        self.ram_card.grid(row=2, column=1, padx=10, pady=8, sticky="nsew")
        self._make_transparent(self.ram_card, "#000001")
        ctk.CTkLabel(self.ram_card, text="RAM USAGE", font=ctk.CTkFont(size=13, weight="bold"), text_color="#d4d4d8").pack(pady=(18, 4))
        self.ram_value_lbl = ctk.CTkLabel(self.ram_card, text="0%", font=ctk.CTkFont(size=36, weight="bold"), text_color="#4ade80")
        self.ram_value_lbl.pack(pady=4)
        self.ram_bar = ctk.CTkProgressBar(self.ram_card, width=180, height=10, progress_color="#4ade80")
        self.ram_bar.pack(pady=(8, 6))
        self.ram_bar.set(0)
        self.ram_detail_lbl = ctk.CTkLabel(self.ram_card, text="0 / 0 GB", text_color="#d4d4d8", font=ctk.CTkFont(size=12))
        self.ram_detail_lbl.pack(pady=(0, 18))

        self.gpu_card = ctk.CTkFrame(self.main_frame, **card_style)
        self.gpu_card.grid(row=2, column=2, padx=(10, 25), pady=8, sticky="nsew")
        self._make_transparent(self.gpu_card, "#000001")
        ctk.CTkLabel(self.gpu_card, text="GPU USAGE", font=ctk.CTkFont(size=13, weight="bold"), text_color="#d4d4d8").pack(pady=(18, 4))
        self.gpu_value_lbl = ctk.CTkLabel(self.gpu_card, text="0%", font=ctk.CTkFont(size=36, weight="bold"), text_color="#4ade80")
        self.gpu_value_lbl.pack(pady=4)
        self.gpu_bar = ctk.CTkProgressBar(self.gpu_card, width=180, height=10, progress_color="#4ade80")
        self.gpu_bar.pack(pady=(8, 6))
        self.gpu_bar.set(0)
        self.gpu_detail_lbl = ctk.CTkLabel(self.gpu_card, text="Temp: --°C | VRAM: --", text_color="#d4d4d8", font=ctk.CTkFont(size=12))
        self.gpu_detail_lbl.pack(pady=(0, 18))

        ready, check, issue = self._get_status_counts()

        r_card = ctk.CTkFrame(self.main_frame, **card_style)
        r_card.grid(row=3, column=0, padx=(25, 10), pady=14, sticky="nsew")
        self._make_transparent(r_card, "#000001")
        r_top = ctk.CTkFrame(r_card, fg_color="transparent")
        r_top.pack(fill="x", padx=18, pady=(16, 4))
        ctk.CTkLabel(r_top, text="READY", font=ctk.CTkFont(size=12, weight="bold"), text_color="#10b981").pack(side="left")
        ctk.CTkLabel(r_top, text="●", font=ctk.CTkFont(size=16), text_color="#10b981").pack(side="right")
        self.dash_ready_lbl = ctk.CTkLabel(r_card, text=str(ready), font=ctk.CTkFont(size=38, weight="bold"), text_color="#ffffff")
        self.dash_ready_lbl.pack(anchor="w", padx=18, pady=(0, 2))
        ctk.CTkLabel(r_card, text="All checks passed", font=ctk.CTkFont(size=11), text_color="#d4d4d8").pack(anchor="w", padx=18, pady=(0, 16))

        c_card = ctk.CTkFrame(self.main_frame, **card_style)
        c_card.grid(row=3, column=1, padx=10, pady=14, sticky="nsew")
        self._make_transparent(c_card, "#000001")
        c_top = ctk.CTkFrame(c_card, fg_color="transparent")
        c_top.pack(fill="x", padx=18, pady=(16, 4))
        ctk.CTkLabel(c_top, text="CHECK", font=ctk.CTkFont(size=12, weight="bold"), text_color="#f59e0b").pack(side="left")
        ctk.CTkLabel(c_top, text="●", font=ctk.CTkFont(size=16), text_color="#f59e0b").pack(side="right")
        self.dash_check_lbl = ctk.CTkLabel(c_card, text=str(check), font=ctk.CTkFont(size=38, weight="bold"), text_color="#ffffff")
        self.dash_check_lbl.pack(anchor="w", padx=18, pady=(0, 2))
        ctk.CTkLabel(c_card, text="Review recommended", font=ctk.CTkFont(size=11), text_color="#d4d4d8").pack(anchor="w", padx=18, pady=(0, 16))

        i_card = ctk.CTkFrame(self.main_frame, **card_style)
        i_card.grid(row=3, column=2, padx=(10, 25), pady=14, sticky="nsew")
        self._make_transparent(i_card, "#000001")
        i_top = ctk.CTkFrame(i_card, fg_color="transparent")
        i_top.pack(fill="x", padx=18, pady=(16, 4))
        ctk.CTkLabel(i_top, text="ISSUE", font=ctk.CTkFont(size=12, weight="bold"), text_color="#ef4444").pack(side="left")
        ctk.CTkLabel(i_top, text="●", font=ctk.CTkFont(size=16), text_color="#ef4444").pack(side="right")
        self.dash_issue_lbl = ctk.CTkLabel(i_card, text=str(issue), font=ctk.CTkFont(size=38, weight="bold"), text_color="#ffffff")
        self.dash_issue_lbl.pack(anchor="w", padx=18, pady=(0, 2))
        ctk.CTkLabel(i_card, text="Action needed", font=ctk.CTkFont(size=11), text_color="#d4d4d8").pack(anchor="w", padx=18, pady=(0, 16))

        self.update_stats()

    def update_stats(self):
        if not self.is_dashboard_active:
            return
        cpu_pct = psutil.cpu_percent(interval=None)
        cpu_color = get_usage_color(cpu_pct)
        self.cpu_value_lbl.configure(text=f"{cpu_pct:.0f}%", text_color=cpu_color)
        self.cpu_bar.configure(progress_color=cpu_color)
        self.cpu_bar.set(cpu_pct / 100)

        ram = psutil.virtual_memory()
        used_bytes = ram.total - ram.available
        ram_pct = (used_bytes / ram.total) * 100
        ram_color = get_usage_color(ram_pct)
        self.ram_value_lbl.configure(text=f"{ram_pct:.0f}%", text_color=ram_color)
        self.ram_bar.configure(progress_color=ram_color)
        self.ram_bar.set(ram_pct / 100)
        self.ram_detail_lbl.configure(text=f"{used_bytes / (1024**3):.1f} GB / {ram.total / (1024**3):.1f} GB")

        gpu = get_nvidia_gpu_info()
        if gpu:
            gpu_color = get_usage_color(gpu["usage"])
            self.gpu_value_lbl.configure(text=f"{gpu['usage']:.0f}%", text_color=gpu_color)
            self.gpu_bar.configure(progress_color=gpu_color)
            self.gpu_bar.set(gpu["usage"] / 100)
            self.gpu_detail_lbl.configure(text=f"Temp: {gpu['temp']:.0f}°C  |  VRAM: {gpu['vram_used']:.1f}/{gpu['vram_total']:.1f} GB")
        else:
            self.gpu_value_lbl.configure(text="N/A", text_color="#a1a1aa")
            self.gpu_detail_lbl.configure(text="NVIDIA GPU not detected")

        self.after(1000, self.update_stats)
        # ================= Essentials (32 فحصاً + سكرول + شرح منبثق + تثبيت winget) =================
    def show_essentials(self):
        self.clear_main()
        self.highlight_nav(self.btn_essentials)

        ctk.CTkLabel(
            self.main_frame, text="Essentials", font=ctk.CTkFont(size=24, weight="bold")
        ).grid(row=0, column=0, padx=25, pady=(20, 2), sticky="w")

        top_btns = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        top_btns.grid(row=0, column=1, columnspan=2, padx=25, pady=(20, 2), sticky="e")

        self.btn_ess_scan = ctk.CTkButton(
            top_btns, text="Run Full Scan", width=130, height=34,
            fg_color="transparent", border_width=1, border_color="#38bdf8", hover_color="#27272a",
            command=self._run_overview_scan_async
        )
        self.btn_ess_scan.pack(side="left")

        r, c, i = self._get_status_counts()
        self.ess_status_lbl = ctk.CTkLabel(
            self.main_frame,
            text=f"Sync Complete  •  Ready: {r}  |  Check: {c}  |  Issue: {i}" if self._support_data else "Click Run Full Scan to check all 32 system items.",
            text_color="#4ade80" if self._support_data else "#d4d4d8",
            font=ctk.CTkFont(size=12)
        )
        self.ess_status_lbl.grid(row=1, column=0, columnspan=3, padx=25, pady=(0, 8), sticky="w")

        # شريط الفلاتر والبحث
        bar = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        bar.grid(row=2, column=0, columnspan=3, padx=25, pady=(0, 8), sticky="ew")

        filter_order = [
            ("ready", "Ready"),
            ("check", "Check"),
            ("issue", "Issue"),
            ("na", "N/A"),
            ("all", "All"),
        ]
        for f_key, f_lbl in filter_order:
            is_act = (self._ess_filter == f_key)
            ctk.CTkButton(
                bar, text=f_lbl, width=68, height=30, corner_radius=15,
                fg_color="#1d4ed8" if is_act else "transparent",
                border_width=1,
                border_color="#60a5fa" if is_act else "#3f3f46",
                hover_color="#27272a",
                font=ctk.CTkFont(size=11, weight="bold"),
                command=lambda k=f_key: self._set_ess_filter(k)
            ).pack(side="left", padx=(0, 6))

        search_var = ctk.StringVar(value=self._ess_search)
        search_entry = ctk.CTkEntry(
            bar, textvariable=search_var, placeholder_text="Search...",
            width=130, height=30, corner_radius=15, border_color="#3f3f46"
        )
        search_entry.pack(side="left", padx=(8, 0))
        search_var.trace_add("write", lambda *_: self._on_ess_search(search_var.get()))

        def _expand_search(_e=None):
            search_entry.configure(width=260, border_color="#60a5fa")

        def _shrink_search(_e=None):
            if not search_var.get().strip():
                search_entry.configure(width=130, border_color="#3f3f46")

        search_entry.bind("<FocusIn>", _expand_search)
        search_entry.bind("<FocusOut>", _shrink_search)

        self.ess_scroll = ctk.CTkScrollableFrame(self.main_frame, fg_color="transparent")
        self.ess_scroll.grid(row=3, column=0, columnspan=3, padx=20, pady=(0, 14), sticky="nsew")
        self.main_frame.grid_rowconfigure(3, weight=1)
        self._active_scroll = self.ess_scroll
        self._render_essentials_list()

    def _set_ess_filter(self, f_key: str):
        self._ess_filter = f_key
        self.show_essentials()

    def _on_ess_search(self, text: str):
        self._ess_search = text
        self._render_essentials_list()

    def _show_ess_help(self, item: dict, status: str, detail: str):
        win = ctk.CTkToplevel(self)
        win.title(item["title"])
        win.geometry("460x260")
        win.resizable(False, False)
        win.configure(fg_color="#09090b")
        win.grab_set()
        win.focus_force()

        col = STATUS_COLORS.get(status, "#38bdf8")
        ctk.CTkLabel(
            win, text=item["title"],
            font=ctk.CTkFont(size=18, weight="bold"), text_color="#ffffff"
        ).pack(anchor="w", padx=22, pady=(20, 6))

        ctk.CTkLabel(
            win, text=f"Status: {status.upper()}  •  {detail}",
            font=ctk.CTkFont(size=12, weight="bold"), text_color=col, wraplength=410, justify="left"
        ).pack(anchor="w", padx=22, pady=(0, 12))

        ctk.CTkLabel(
            win, text=item.get("help", "System diagnostic check."),
            font=ctk.CTkFont(size=13), text_color="#d4d4d8", wraplength=410, justify="left"
        ).pack(anchor="w", padx=22, pady=(0, 20))

        ctk.CTkButton(
            win, text="Close", width=120, height=34,
            fg_color="#18181b", border_width=1, border_color="#52525b",
            hover_color="#27272a", command=win.destroy
        ).pack(pady=(0, 18))

    def _run_winget_or_url(self, title: str, winget_ids: list, fallback_url: str):
        winget_exe = (self._support_data or {}).get("winget_exe") or shutil.which("winget")
        if winget_exe and winget_ids:
            cmds = " & ".join([f'"{winget_exe}" install -e --id {wid} --accept-package-agreements --accept-source-agreements' for wid in winget_ids])
            try:
                subprocess.Popen(f'start "{title}" cmd /k "{cmds}"', shell=True)
                self.ess_status_lbl.configure(text=f"Installing {title} via winget...", text_color="#38bdf8")
                return
            except Exception as e:
                messagebox.showerror("Install Error", f"Failed to launch installer:\n{e}")
        webbrowser.open(fallback_url)
        self.ess_status_lbl.configure(text=f"Opened official download page for {title}.", text_color="#fbbf24")

    def _handle_ess_action(self, item: dict):
        cid = item["id"]
        if cid == "vcredist":
            missing_vc = (self._support_data or {}).get("missing_vc", [])
            wids = [support.VC_WINGET_MAP[k] for k in missing_vc if k in support.VC_WINGET_MAP]
            if not wids:
                wids = ["Microsoft.VCRedist.2015+.x64", "Microsoft.VCRedist.2015+.x86"]
            self._run_winget_or_url("Visual C++ Runtimes", wids, "https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist")
        elif cid == "dotnet":
            self._run_winget_or_url(".NET Runtimes", ["Microsoft.DotNet.DesktopRuntime.8", "Microsoft.DotNet.DesktopRuntime.10"], "https://dotnet.microsoft.com/en-us/download")
        elif cid == "directx":
            self._run_winget_or_url("DirectX Runtime", ["Microsoft.DirectX"], "https://www.microsoft.com/en-us/download/details.aspx?id=35")
        elif cid == "webview2":
            self._run_winget_or_url("Edge WebView2", ["Microsoft.EdgeWebView2Runtime"], "https://developer.microsoft.com/en-us/microsoft-edge/webview2/")
        elif cid == "crash_dumps":
            md_dir = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Minidump")
            app_dir = os.path.join(os.environ.get("LOCALAPPDATA", ""), "CrashDumps")
            target = md_dir if os.path.isdir(md_dir) else app_dir
            if os.path.isdir(target):
                os.startfile(target)
                self.ess_status_lbl.configure(text=f"Opened crash logs folder: {target}", text_color="#4ade80")
            else:
                messagebox.showinfo("Crash Dumps", "No Minidump or CrashDumps folders found.")
        elif cid == "win_time":
            try:
                subprocess.Popen('cmd /c "sc config W32Time start= auto & net start W32Time & w32tm /resync"', shell=True, creationflags=subprocess.CREATE_NO_WINDOW)
                self.ess_status_lbl.configure(text="Windows Time sync command sent.", text_color="#4ade80")
            except Exception as e:
                self.ess_status_lbl.configure(text=f"Error: {e}", text_color="#ef4444")
        else:
            support.open_action_target(cid)

    def _render_essentials_list(self):
        if not hasattr(self, "ess_scroll") or not self.ess_scroll.winfo_exists():
            return
        for w in self.ess_scroll.winfo_children():
            w.destroy()

        catalog = support.build_support_catalog()
        results = (self._support_data or {}).get("results", {})
        q = (self._ess_search or "").strip().lower()

        last_section = None
        shown = 0
        for item in catalog:
            cid = item["id"]
            val = results.get(cid)
            status, detail = (
                (str(val[0]).lower(), str(val[1]))
                if isinstance(val, (list, tuple)) and len(val) >= 2
                else ("na", "Not scanned yet — click Run Full Scan.")
            )
            if self._ess_filter != "all" and status != self._ess_filter:
                continue
            if q and q not in f"{item['title']} {detail} {item.get('help', '')} {cid}".lower():
                continue

            if item["section"] != last_section:
                last_section = item["section"]
                ctk.CTkLabel(
                    self.ess_scroll, text=last_section,
                    font=ctk.CTkFont(size=11, weight="bold"), text_color="#60a5fa"
                ).pack(anchor="w", padx=10, pady=(12, 4))

            col = STATUS_COLORS.get(status, "#71717a")
            icon_char = "✔" if status == "ready" else ("⚠" if status == "check" else ("✖" if status == "issue" else "—"))
            badge_text = status.upper() if status != "na" else "N/A"

            card = ctk.CTkFrame(
                self.ess_scroll, corner_radius=10, fg_color="#000001",
                border_width=1, border_color="#3f3f46"
            )
            card.pack(fill="x", pady=4, padx=6)
            self._make_transparent(card, "#000001")

            ic_box = ctk.CTkFrame(card, width=34, height=34, corner_radius=8, fg_color="transparent", border_width=1, border_color=col)
            ic_box.pack(side="left", padx=(12, 10), pady=12)
            ic_box.pack_propagate(False)
            ctk.CTkLabel(ic_box, text=icon_char, text_color=col, font=ctk.CTkFont(size=14, weight="bold")).pack(expand=True)

            info = ctk.CTkFrame(card, fg_color="transparent")
            info.pack(side="left", pady=10, fill="x", expand=True)

            title_row = ctk.CTkFrame(info, fg_color="transparent")
            title_row.pack(anchor="w")
            ctk.CTkLabel(title_row, text=item["title"], font=ctk.CTkFont(size=13, weight="bold")).pack(side="left")
            ctk.CTkButton(
                title_row, text="?", width=22, height=22, corner_radius=11,
                fg_color="#18181b", border_width=1, border_color="#38bdf8",
                text_color="#38bdf8", hover_color="#27272a", font=ctk.CTkFont(size=11, weight="bold"),
                command=lambda it=item, st=status, dt=detail: self._show_ess_help(it, st, dt)
            ).pack(side="left", padx=(8, 0))

            ctk.CTkLabel(info, text=detail, font=ctk.CTkFont(size=11), text_color="#d4d4d8").pack(anchor="w")

            ctk.CTkButton(
                card, text=item["action"], width=88, height=30, corner_radius=8,
                fg_color="#18181b", border_width=1, border_color="#a1a1aa",
                text_color="#f4f4f5", hover_color="#27272a",
                font=ctk.CTkFont(size=11, weight="bold"),
                command=lambda it=item: self._handle_ess_action(it)
            ).pack(side="right", padx=(6, 12))

            badge = ctk.CTkFrame(card, width=82, height=26, corner_radius=13, fg_color="transparent", border_width=1, border_color=col)
            badge.pack(side="right", padx=6)
            badge.pack_propagate(False)
            ctk.CTkLabel(badge, text=f"● {badge_text}", text_color=col, font=ctk.CTkFont(size=10, weight="bold")).pack(expand=True)
            shown += 1

        if shown == 0:
            ctk.CTkLabel(
                self.ess_scroll, text="No checks match your current filter/search.",
                text_color="#a1a1aa", font=ctk.CTkFont(size=13)
            ).pack(pady=30)

    # ================= Old Fix =================
    def show_oldfix(self):
        self.clear_main()
        self.highlight_nav(self.btn_oldfix)

        ctk.CTkLabel(
            self.main_frame, text="Old Fix", font=ctk.CTkFont(size=24, weight="bold")
        ).grid(row=0, column=0, columnspan=3, padx=25, pady=(20, 2), sticky="w")
        ctk.CTkLabel(
            self.main_frame, text="Full Check Scan (Test)",
            text_color="#d4d4d8", font=ctk.CTkFont(size=12)
        ).grid(row=1, column=0, columnspan=3, padx=25, pady=(0, 12), sticky="w")

        scan_card = ctk.CTkFrame(
            self.main_frame, corner_radius=12,
            fg_color="#000001", border_width=1, border_color="#3f3f46"
        )
        scan_card.grid(row=2, column=0, columnspan=3, padx=25, pady=(0, 12), sticky="nsew")
        self.main_frame.grid_rowconfigure(2, weight=1)
        self._make_transparent(scan_card, "#000001")

        hdr = ctk.CTkFrame(scan_card, fg_color="transparent")
        hdr.pack(fill="x", padx=18, pady=(12, 6))
        ctk.CTkLabel(hdr, text="FULL CHECK - SCAN", font=ctk.CTkFont(family="Consolas", size=12, weight="bold"), text_color="#38bdf8").pack(side="left")
        self.hemos_status_lbl = ctk.CTkLabel(hdr, text="Ready", font=ctk.CTkFont(family="Consolas", size=11), text_color="#4ade80")
        self.hemos_status_lbl.pack(side="right")

        self.hemos_rows_frame = ctk.CTkFrame(scan_card, fg_color="transparent")
        self.hemos_rows_frame.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        self._render_hemos_rows()

        btn_bar = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        btn_bar.grid(row=3, column=0, columnspan=3, padx=25, pady=(0, 10), sticky="ew")

        ctk.CTkButton(
            btn_bar, text="[1] Refresh Scan", height=38, corner_radius=8,
            fg_color="transparent", border_width=1, border_color="#a1a1aa", hover_color="#27272a",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._run_hemos_scan_async
        ).pack(side="left", padx=(0, 6), expand=True, fill="x")

        ctk.CTkButton(
            btn_bar, text="[2] Turn OFF", height=38, corner_radius=8,
            fg_color="transparent", border_width=1, border_color="#ef4444", text_color="#f87171", hover_color="#27272a",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=lambda: self._run_hemos_toggle_async(False)
        ).pack(side="left", padx=6, expand=True, fill="x")

        ctk.CTkButton(
            btn_bar, text="[3] Turn ON", height=38, corner_radius=8,
            fg_color="transparent", border_width=1, border_color="#10b981", text_color="#4ade80", hover_color="#27272a",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=lambda: self._run_hemos_toggle_async(True)
        ).pack(side="left", padx=6, expand=True, fill="x")

        ctk.CTkButton(
            btn_bar, text="[4] Restart to BIOS (UEFI)", height=38, corner_radius=8,
            fg_color="transparent", border_width=1, border_color="#f59e0b", text_color="#fbbf24", hover_color="#27272a",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._hemos_restart_bios
        ).pack(side="left", padx=6, expand=True, fill="x")

        ctk.CTkButton(
            btn_bar, text="[5] Open Defender Threat Settings", height=38, corner_radius=8,
            fg_color="transparent", border_width=1, border_color="#38bdf8", text_color="#38bdf8", hover_color="#27272a",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=lambda: support.open_action_target("defender")
        ).pack(side="left", padx=(6, 0), expand=True, fill="x")

        self.hemos_out_box = ctk.CTkTextbox(
            self.main_frame, height=110, corner_radius=10,
            fg_color="#000001", border_width=1, border_color="#3f3f46",
            font=ctk.CTkFont(family="Consolas", size=12)
        )
        self.hemos_out_box.grid(row=4, column=0, columnspan=3, padx=25, pady=(0, 18), sticky="ew")
        self._make_transparent(self.hemos_out_box, "#000001")
        self.hemos_out_box.insert("end", "Select an option [1]-[5] above.\n")
        self.hemos_out_box.configure(state="disabled")

        self._run_hemos_scan_async()

    def _render_hemos_rows(self):
        if not hasattr(self, "hemos_rows_frame") or not self.hemos_rows_frame.winfo_exists():
            return
        for w in self.hemos_rows_frame.winfo_children():
            w.destroy()

        items = [
            ("1. Secure Boot", "secure_boot"),
            ("2. Boot State", "boot_state"),
            ("3. TPM", "tpm"),
            ("4. Tamper Protection", "tamper"),
            ("5. Real-Time Protection", "realtime"),
            ("6. Defender IOAV", "ioav"),
            ("7. Behavior Monitor", "behavior"),
            ("8. Hyper-V", "hyperv"),
            ("9. Vulnerable Blocklist", "vuln_block"),
            ("10. UAC", "uac"),
            ("11. Game Mode", "game_mode"),
        ]
        for label, key in items:
            val = str(self._hemos_data.get(key, "Scanning..."))
            col = "#ef4444" if "OFF" in val else ("#4ade80" if ("ON" in val or "Normal" in val) else "#a1a1aa")
            row = ctk.CTkFrame(self.hemos_rows_frame, fg_color="transparent")
            row.pack(fill="x", pady=1)
            ctk.CTkLabel(row, text=f"{label:<26}:", font=ctk.CTkFont(family="Consolas", size=12), text_color="#d4d4d8", anchor="w").pack(side="left")
            ctk.CTkLabel(row, text=val, font=ctk.CTkFont(family="Consolas", size=12, weight="bold"), text_color=col, anchor="w").pack(side="left", padx=8)

    def _hemos_log(self, text: str):
        if hasattr(self, "hemos_out_box") and self.hemos_out_box.winfo_exists():
            self.hemos_out_box.configure(state="normal")
            self.hemos_out_box.delete("1.0", "end")
            self.hemos_out_box.insert("end", text + "\n")
            self.hemos_out_box.configure(state="disabled")

    def _run_hemos_scan_async(self):
        if hasattr(self, "hemos_status_lbl") and self.hemos_status_lbl.winfo_exists():
            self.hemos_status_lbl.configure(text="Scanning...", text_color="#fbbf24")

        def worker():
            data = run_hemos_scan_sync()

            def done():
                self._hemos_data = data
                if hasattr(self, "hemos_status_lbl") and self.hemos_status_lbl.winfo_exists():
                    self.hemos_status_lbl.configure(text="Scan Complete", text_color="#4ade80")
                self._render_hemos_rows()

            self.after(0, done)

        threading.Thread(target=worker, daemon=True).start()

    def _run_hemos_toggle_async(self, turn_on: bool):
        self._hemos_log(f"{'Turning ON' if turn_on else 'Turning OFF'} all supported options... please wait.")

        def worker():
            _ok, out = run_hemos_toggle_sync(turn_on)
            self.after(0, lambda: self._hemos_log(out))
            self.after(0, self._run_hemos_scan_async)

        threading.Thread(target=worker, daemon=True).start()

    def _hemos_restart_bios(self):
        if messagebox.askyesno("Restart to BIOS", "Restart PC directly into BIOS / UEFI in 5 seconds?"):
            try:
                subprocess.Popen("shutdown /r /fw /t 5", shell=True)
                self._hemos_log("Restarting to BIOS/UEFI in 5 seconds...")
            except Exception as e:
                self._hemos_log(f"Error: {e}")

    # ================= Optimize =================
    def show_optimize(self):
        self.clear_main()
        self.highlight_nav(self.btn_optimize)
        lic = license_system.load_license()
        current_plan = lic.get("plan", "FREE").upper()

        ctk.CTkLabel(self.main_frame, text="Optimize", font=ctk.CTkFont(size=24, weight="bold")).grid(row=0, column=0, columnspan=3, padx=25, pady=(25, 4), sticky="w")
        self.opt_status = ctk.CTkLabel(self.main_frame, text=f"Active Plan: {current_plan}", text_color=PLAN_COLORS.get(current_plan, "#d4d4d8"), font=ctk.CTkFont(size=12, weight="bold"))
        self.opt_status.grid(row=1, column=0, columnspan=3, padx=25, pady=(0, 10), sticky="w")

        tweaks = [
            ("game_dvr", "🟢 Disable Game DVR & Background Recording", "إيقاف تسجيل الألعاب بالخلفية لتقليل الاستهلاك.", set_game_dvr),
            ("power_plan", "🟢 High Performance Power Plan", "تفعيل خطة الطاقة القصوى لثبات التردد.", set_high_performance_plan),
            ("visual_fx", "🟢 Optimize Windows Visual Effects", "تقليل الحركات غير الضرورية لسرعة الاستجابة.", set_visual_effects),
            ("telemetry", "🟡 Disable Windows Telemetry", "تقليل خدمات تتبع البيانات في الخلفية.", set_telemetry),
            ("net_throttle", "🟡 Optimize Network Throttling", "تحسين استقرار البنج في الألعاب.", set_network_throttling),
            ("msi_mode", "🔵 Enable MSI Mode (GPU)", "تفعيل Message Signaled Interrupts لتقليل الـ Input Lag.", set_msi_mode_gpu),
        ]

        scroll = ctk.CTkScrollableFrame(self.main_frame, fg_color="transparent")
        scroll.grid(row=2, column=0, columnspan=3, padx=20, pady=5, sticky="nsew")
        self.main_frame.grid_rowconfigure(2, weight=1)
        self._active_scroll = scroll

        for key, title_text, desc_text, action_fn in tweaks:
            row_frame = ctk.CTkFrame(scroll, corner_radius=8, fg_color="#000001", border_width=1, border_color="#3f3f46")
            row_frame.pack(fill="x", pady=6, padx=5)
            self._make_transparent(row_frame, "#000001")
            text_frame = ctk.CTkFrame(row_frame, fg_color="transparent")
            text_frame.pack(side="left", padx=15, pady=12, fill="x", expand=True)
            ctk.CTkLabel(text_frame, text=title_text, font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w")
            ctk.CTkLabel(text_frame, text=desc_text, font=ctk.CTkFont(size=12), text_color="#d4d4d8").pack(anchor="w")

            var = ctk.BooleanVar(value=self.tweak_states.get(key, False))
            ctk.CTkSwitch(
                row_frame, text="", variable=var, progress_color="#38bdf8",
                command=lambda k=key, v=var, fn=action_fn: self.toggle_tweak(k, v.get(), fn)
            ).pack(side="right", padx=15)

    def toggle_tweak(self, key, state, action_fn):
        self.tweak_states[key] = state
        ok, msg = action_fn(state)
        self.opt_status.configure(text=msg, text_color="#4ade80" if ok else "#f87171")

    # ================= Boost Up =================
    def show_boost(self):
        self.clear_main()
        self.highlight_nav(self.btn_boost)
        ctk.CTkLabel(self.main_frame, text="Boost Up", font=ctk.CTkFont(size=24, weight="bold")).grid(row=0, column=0, columnspan=3, padx=25, pady=(25, 4), sticky="w")
        self.boost_status = ctk.CTkLabel(self.main_frame, text="Quick system cleanup before gaming.", text_color="#d4d4d8", font=ctk.CTkFont(size=12))
        self.boost_status.grid(row=1, column=0, columnspan=3, padx=25, pady=(0, 15), sticky="w")

        card_style = {"corner_radius": 10, "fg_color": "#000001", "border_width": 1, "border_color": "#3f3f46"}
        temp_card = ctk.CTkFrame(self.main_frame, **card_style)
        temp_card.grid(row=2, column=0, columnspan=3, padx=25, pady=8, sticky="ew")
        self._make_transparent(temp_card, "#000001")
        t_info = ctk.CTkFrame(temp_card, fg_color="transparent")
        t_info.pack(side="left", padx=18, pady=15)
        ctk.CTkLabel(t_info, text="Temporary Files Cleanup", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w")
        self.temp_size_lbl = ctk.CTkLabel(t_info, text=f"Detected junk: {calculate_temp_size_mb():.1f} MB", font=ctk.CTkFont(size=12), text_color="#d4d4d8")
        self.temp_size_lbl.pack(anchor="w")
        ctk.CTkButton(temp_card, text="Clean Now", width=120, height=36, fg_color="transparent", border_width=1, border_color="#38bdf8", hover_color="#27272a", command=self.run_temp_clean).pack(side="right", padx=18)

        dns_card = ctk.CTkFrame(self.main_frame, **card_style)
        dns_card.grid(row=3, column=0, columnspan=3, padx=25, pady=8, sticky="ew")
        self._make_transparent(dns_card, "#000001")
        d_info = ctk.CTkFrame(dns_card, fg_color="transparent")
        d_info.pack(side="left", padx=18, pady=15)
        ctk.CTkLabel(d_info, text="Flush DNS Cache", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(d_info, text="Clear stale network cache for cleaner routing.", font=ctk.CTkFont(size=12), text_color="#d4d4d8").pack(anchor="w")
        ctk.CTkButton(dns_card, text="Flush DNS", width=120, height=36, fg_color="transparent", border_width=1, border_color="#a78bfa", hover_color="#27272a", command=self.run_flush_dns).pack(side="right", padx=18)

        ram_card = ctk.CTkFrame(self.main_frame, **card_style)
        ram_card.grid(row=4, column=0, columnspan=3, padx=25, pady=8, sticky="ew")
        self._make_transparent(ram_card, "#000001")
        r_info = ctk.CTkFrame(ram_card, fg_color="transparent")
        r_info.pack(side="left", padx=18, pady=15)
        ctk.CTkLabel(r_info, text="Memory Overview", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w")
        ram = psutil.virtual_memory()
        self.boost_ram_lbl = ctk.CTkLabel(r_info, text=f"In Use: {(ram.total - ram.available) / (1024**3):.1f} GB / {ram.total / (1024**3):.1f} GB", font=ctk.CTkFont(size=12), text_color="#d4d4d8")
        self.boost_ram_lbl.pack(anchor="w")
        ctk.CTkButton(ram_card, text="Refresh", width=120, height=36, fg_color="transparent", border_width=1, border_color="#4ade80", hover_color="#27272a", command=self.refresh_boost_ram).pack(side="right", padx=18)

    def run_temp_clean(self):
        freed_mb, count = clean_temp_files()
        self.temp_size_lbl.configure(text=f"Detected junk: {calculate_temp_size_mb():.1f} MB")
        self.boost_status.configure(text=f"Cleaned {count} items — Freed {freed_mb:.1f} MB.", text_color="#4ade80")

    def run_flush_dns(self):
        ok, msg = flush_dns_cache()
        self.boost_status.configure(text=msg, text_color="#4ade80" if ok else "#f87171")

    def refresh_boost_ram(self):
        ram = psutil.virtual_memory()
        self.boost_ram_lbl.configure(text=f"In Use: {(ram.total - ram.available) / (1024**3):.1f} GB / {ram.total / (1024**3):.1f} GB")
        self.boost_status.configure(text="Memory reading refreshed.", text_color="#4ade80")

    # ================= Games =================
    def show_games(self):
        self.clear_main()
        self.highlight_nav(self.btn_games)
        ctk.CTkLabel(self.main_frame, text="Games", font=ctk.CTkFont(size=24, weight="bold")).grid(row=0, column=0, columnspan=2, padx=25, pady=(25, 4), sticky="w")
        ctk.CTkButton(self.main_frame, text="Scan Installed Games", height=36, width=180, fg_color="transparent", border_width=1, border_color="#e5e7eb", hover_color="#27272a", command=self.populate_games_list).grid(row=0, column=2, padx=25, pady=(25, 4), sticky="e")
        self.games_status = ctk.CTkLabel(self.main_frame, text="Scans Steam, Epic, Riot, Xbox, EA, Ubisoft, GOG & Amazon.", text_color="#d4d4d8", font=ctk.CTkFont(size=12))
        self.games_status.grid(row=1, column=0, columnspan=3, padx=25, pady=(0, 10), sticky="w")
        self.games_scroll = ctk.CTkScrollableFrame(self.main_frame, fg_color="transparent")
        self.games_scroll.grid(row=2, column=0, columnspan=3, padx=20, pady=5, sticky="nsew")
        self.main_frame.grid_rowconfigure(2, weight=1)
        self._active_scroll = self.games_scroll

    def populate_games_list(self):
        for w in self.games_scroll.winfo_children():
            w.destroy()
        games = scan_installed_games()
        if not games:
            self.games_status.configure(text="No supported games detected automatically.", text_color="#fbbf24")
            return
        self.games_status.configure(text=f"Found {len(games)} installed game(s).", text_color="#4ade80")
        for g_name, g_path in games:
            card = ctk.CTkFrame(self.games_scroll, corner_radius=8, fg_color="#000001", border_width=1, border_color="#3f3f46")
            card.pack(fill="x", pady=6, padx=5)
            self._make_transparent(card, "#000001")
            info = ctk.CTkFrame(card, fg_color="transparent")
            info.pack(side="left", padx=15, pady=12, fill="x", expand=True)
            ctk.CTkLabel(info, text=g_name, font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w")
            ctk.CTkLabel(info, text=g_path, font=ctk.CTkFont(size=11), text_color="#a1a1aa").pack(anchor="w")
            rec_text = get_game_recommendation(g_name, self.gpu_name)
            ctk.CTkButton(card, text="Recommended Settings", width=155, height=32, fg_color="transparent", border_width=1, border_color="#38bdf8", hover_color="#27272a",
                          command=lambda r=rec_text, n=g_name: self.games_status.configure(text=f"{n} — {r}", text_color="#38bdf8")).pack(side="right", padx=15)

    # ================= Backups =================
    def show_backups(self):
        self.clear_main()
        self.highlight_nav(self.btn_backups)
        ctk.CTkLabel(self.main_frame, text="Backups", font=ctk.CTkFont(size=24, weight="bold")).grid(row=0, column=0, columnspan=3, padx=25, pady=(25, 4), sticky="w")
        self.backup_status = ctk.CTkLabel(self.main_frame, text="Create a Windows Restore Point or export a Registry backup before tweaking.", text_color="#d4d4d8", font=ctk.CTkFont(size=12))
        self.backup_status.grid(row=1, column=0, columnspan=3, padx=25, pady=(0, 15), sticky="w")

        card_style = {"corner_radius": 10, "fg_color": "#000001", "border_width": 1, "border_color": "#3f3f46"}
        rp_card = ctk.CTkFrame(self.main_frame, **card_style)
        rp_card.grid(row=2, column=0, columnspan=3, padx=25, pady=6, sticky="ew")
        self._make_transparent(rp_card, "#000001")
        rp_info = ctk.CTkFrame(rp_card, fg_color="transparent")
        rp_info.pack(side="left", padx=18, pady=14)
        ctk.CTkLabel(rp_info, text="System Restore Point", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w")
        ctk.CTkLabel(rp_info, text="Creates a full Windows restore point (requires Admin).", font=ctk.CTkFont(size=12), text_color="#d4d4d8").pack(anchor="w")
        ctk.CTkButton(rp_card, text="Create Restore Point", width=160, height=36, fg_color="transparent", border_width=1, border_color="#38bdf8", hover_color="#27272a", command=self.create_restore_point).pack(side="right", padx=18)

        reg_card = ctk.CTkFrame(self.main_frame, **card_style)
        reg_card.grid(row=3, column=0, columnspan=3, padx=25, pady=6, sticky="ew")
        self._make_transparent(reg_card, "#000001")
        reg_info = ctk.CTkFrame(reg_card, fg_color="transparent")
        reg_info.pack(side="left", padx=18, pady=14)
        ctk.CTkLabel(reg_info, text="Registry Backup (.reg)", font=ctk.CTkFont(size=15, weight="bold")).pack(anchor="w")
        self.backup_count_lbl = ctk.CTkLabel(reg_info, text="Saved backups: 0", font=ctk.CTkFont(size=12), text_color="#d4d4d8")
        self.backup_count_lbl.pack(anchor="w")
        btn_group = ctk.CTkFrame(reg_card, fg_color="transparent")
        btn_group.pack(side="right", padx=18)
        ctk.CTkButton(btn_group, text="Export Backup", width=120, height=36, fg_color="transparent", border_width=1, border_color="#4ade80", hover_color="#27272a", command=self.export_registry_backup).pack(side="left", padx=(0, 8))
        ctk.CTkButton(btn_group, text="Open Folder", width=105, height=36, fg_color="transparent", border_width=1, border_color="#a1a1aa", hover_color="#27272a", command=self.open_backups_folder).pack(side="left")

        self.backups_scroll = ctk.CTkScrollableFrame(self.main_frame, fg_color="transparent")
        self.backups_scroll.grid(row=4, column=0, columnspan=3, padx=20, pady=10, sticky="nsew")
        self.main_frame.grid_rowconfigure(4, weight=1)
        self._active_scroll = self.backups_scroll
        self.refresh_backups_list()

    def _get_backups_dir(self):
        b_dir = os.path.join(BASE_DIR, "backups")
        os.makedirs(b_dir, exist_ok=True)
        return b_dir

    def create_restore_point(self):
        self.backup_status.configure(text="Creating restore point... (requires Admin)", text_color="#fbbf24")
        try:
            subprocess.Popen(['powershell', '-Command', 'Checkpoint-Computer -Description "ZeroOptimizerBackup" -RestorePointType "MODIFY_SETTINGS"'], shell=True)
            self.backup_status.configure(text="Restore point command sent to Windows.", text_color="#4ade80")
        except Exception as e:
            self.backup_status.configure(text=f"Error: {e}", text_color="#f87171")

    def export_registry_backup(self):
        b_dir = self._get_backups_dir()
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        exported = 0
        for reg_key, fname in [
            (r"HKCU\System\GameConfigStore", f"GameConfigStore_{stamp}.reg"),
            (r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR", f"GameDVR_{stamp}.reg"),
            (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects", f"VisualEffects_{stamp}.reg"),
        ]:
            if run_cmd(f'reg export "{reg_key}" "{os.path.join(b_dir, fname)}" /y').returncode == 0:
                exported += 1
        self.backup_status.configure(text=f"Exported {exported} registry backup file(s).", text_color="#4ade80" if exported > 0 else "#f87171")
        self.refresh_backups_list()

    def open_backups_folder(self):
        try:
            os.startfile(self._get_backups_dir())
        except Exception as e:
            self.backup_status.configure(text=f"Error opening folder: {e}", text_color="#f87171")

    def refresh_backups_list(self):
        for w in self.backups_scroll.winfo_children():
            w.destroy()
        files = sorted([f for f in os.listdir(self._get_backups_dir()) if f.endswith(".reg")], reverse=True)
        self.backup_count_lbl.configure(text=f"Saved backups: {len(files)}")
        for fname in files:
            row = ctk.CTkFrame(self.backups_scroll, corner_radius=8, fg_color="#000001", border_width=1, border_color="#3f3f46")
            row.pack(fill="x", pady=4, padx=5)
            self._make_transparent(row, "#000001")
            ctk.CTkLabel(row, text=f"📄  {fname}", font=ctk.CTkFont(size=12)).pack(side="left", padx=15, pady=10)

    # ================= Settings =================
    def show_settings(self):
        self.clear_main()
        self.highlight_nav(self.btn_settings)
        ctk.CTkLabel(self.main_frame, text="Settings", font=ctk.CTkFont(size=24, weight="bold")).grid(row=0, column=0, columnspan=3, padx=25, pady=(25, 15), sticky="w")

        info_card = ctk.CTkFrame(self.main_frame, corner_radius=10, fg_color="#000001", border_width=1, border_color="#3f3f46")
        info_card.grid(row=1, column=0, columnspan=3, padx=25, pady=8, sticky="ew")
        self._make_transparent(info_card, "#000001")
        ctk.CTkLabel(info_card, text="Version", font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", padx=18, pady=15)
        ctk.CTkLabel(info_card, text=f"Zero Optimizer {APP_VERSION}", font=ctk.CTkFont(size=13), text_color="#d4d4d8").pack(side="right", padx=18)

        lic = license_system.load_license()
        plan = lic.get("plan", "FREE").upper()
        lic_card = ctk.CTkFrame(self.main_frame, corner_radius=10, fg_color="#000001", border_width=1, border_color="#3f3f46")
        lic_card.grid(row=2, column=0, columnspan=3, padx=25, pady=8, sticky="ew")
        self._make_transparent(lic_card, "#000001")
        exp_text = f"   |   Expires: {lic['expires']}" if lic.get("expires") else ""
        self.plan_lbl = ctk.CTkLabel(
            lic_card, text=f"Plan: {plan}{exp_text}   |   HWID: {lic['hwid']}",
            font=ctk.CTkFont(size=13, weight="bold"), text_color=PLAN_COLORS.get(plan, "#d4d4d8")
        )
        self.plan_lbl.pack(anchor="w", padx=18, pady=(14, 6))

        entry_row = ctk.CTkFrame(lic_card, fg_color="transparent")
        entry_row.pack(fill="x", padx=18, pady=(0, 14))
        self.code_entry = ctk.CTkEntry(entry_row, placeholder_text="Enter License Code", width=280)
        self.code_entry.pack(side="left", padx=(0, 10))
        ctk.CTkButton(
            entry_row, text="Redeem Code", width=130, fg_color="transparent",
            border_width=1, border_color="#38bdf8", hover_color="#27272a",
            command=self._handle_redeem
        ).pack(side="left")

        self.lic_status = ctk.CTkLabel(lic_card, text="", font=ctk.CTkFont(size=12))
        self.lic_status.pack(anchor="w", padx=18, pady=(0, 6))

        self.timer_lbl = ctk.CTkLabel(
            lic_card, text="", font=ctk.CTkFont(family="Consolas", size=13, weight="bold"),
            text_color="#38bdf8"
        )
        self.timer_lbl.pack(anchor="w", padx=18, pady=(0, 12))
        self._start_license_timer(lic)

    def _handle_redeem(self):
        code = self.code_entry.get().strip()
        if not code:
            self.lic_status.configure(text="الرجاء إدخال كود التفعيل أولاً.", text_color="#fbbf24")
            return

        self.lic_status.configure(text="جاري التحقق من الكود...", text_color="#38bdf8")
        self.update_idletasks()

        try:
            ok, msg = license_system.redeem_code(code)
        except Exception as e:
            ok, msg = False, f"خطأ أثناء التحقق: {e}"

        if ok:
            self.lic_status.configure(text=msg, text_color="#4ade80")
            lic = license_system.load_license()
            plan = lic.get("plan", "FREE").upper()
            exp_text = f"   |   Expires: {lic['expires']}" if lic.get("expires") else ""
            self.plan_lbl.configure(
                text=f"Plan: {plan}{exp_text}   |   HWID: {lic['hwid']}",
                text_color=PLAN_COLORS.get(plan, "#4ade80")
            )
            self.tier_lbl.configure(text=f"● {plan} Tier", text_color=PLAN_COLORS.get(plan, "#4ade80"))
            self._start_license_timer(lic)
        else:
            err_msg = str(msg) if msg else "الكود غير صالح أو مستخدم مسبقاً."
            if "used" in err_msg.lower() or "already" in err_msg.lower():
                err_msg = "هذا الكود مستخدم مسبقاً على جهاز آخر!"
            self.lic_status.configure(text=err_msg, text_color="#ef4444")

    def _start_license_timer(self, lic: dict):
        if self._timer_after_id:
            try:
                self.after_cancel(self._timer_after_id)
            except Exception:
                pass
            self._timer_after_id = None

        plan = str(lic.get("plan", "FREE")).upper()
        expires_str = lic.get("expires")

        if plan not in ("PRO", "ULTRA") or not expires_str:
            if hasattr(self, "timer_lbl") and self.timer_lbl.winfo_exists():
                self.timer_lbl.configure(text="")
            return

        def _parse_dt(s: str):
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
                try:
                    return datetime.datetime.strptime(s.strip(), fmt)
                except ValueError:
                    continue
            return None

        exp_dt = _parse_dt(str(expires_str))
        if not exp_dt:
            if hasattr(self, "timer_lbl") and self.timer_lbl.winfo_exists():
                self.timer_lbl.configure(text=f"Expires: {expires_str}", text_color="#fbbf24")
            return

        def _tick():
            if not hasattr(self, "timer_lbl") or not self.timer_lbl.winfo_exists():
                return
            now = datetime.datetime.now()
            diff = exp_dt - now
            total_sec = int(diff.total_seconds())
            if total_sec <= 0:
                self.timer_lbl.configure(text="انتهت مدة الاشتراك!", text_color="#ef4444")
                return
            days, rem = divmod(total_sec, 86400)
            hours, rem = divmod(rem, 3600)
            minutes, seconds = divmod(rem, 60)
            self.timer_lbl.configure(
                text=f"الوقت المتبقي ({plan}): {days}d  {hours:02d}h  {minutes:02d}m  {seconds:02d}s",
                text_color=PLAN_COLORS.get(plan, "#38bdf8")
            )
            self._timer_after_id = self.after(1000, _tick)

        _tick()

    # ================= التحديث التلقائي من GitHub =================
    def _check_for_updates_async(self):
        def _ver_tuple(v: str):
            nums = re.findall(r"\d+", str(v))
            return tuple(int(x) for x in nums) if nums else (0,)

        def worker():
            try:
                url = "https://api.github.com/repos/ItsYoHemo/ZeroOptimizer/releases/latest"
                req = urllib.request.Request(url, headers={"User-Agent": "ZeroOptimizer-Updater"})
                with urllib.request.urlopen(req, timeout=6) as resp:
                    data = json.loads(resp.read().decode("utf-8"))

                latest_tag = str(data.get("tag_name", "")).strip()
                if not latest_tag or _ver_tuple(latest_tag) <= _ver_tuple(APP_VERSION):
                    return

                download_url = None
                for asset in data.get("assets", []):
                    if str(asset.get("name", "")).lower().endswith(".exe"):
                        download_url = asset.get("browser_download_url")
                        break

                if not download_url:
                    return

                def prompt():
                    if messagebox.askyesno(
                        "تحديث جديد متوفر!",
                        f"يوجد إصدار جديد من Zero Optimizer ({latest_tag}).\n"
                        f"الإصدار الحالي: {APP_VERSION}\n\n"
                        f"هل تريد تحميل التحديث وتثبيته تلقائياً الآن؟"
                    ):
                        self._download_and_apply_update(download_url, latest_tag)

                self.after(0, prompt)
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _download_and_apply_update(self, download_url: str, new_tag: str):
        if not getattr(sys, "frozen", False):
            messagebox.showinfo(
                "وضع التطوير",
                f"أنت تشغّل الكود مباشرة (main.py) وليس ملف EXE.\nرابط التحديث: {download_url}"
            )
            return

        current_exe = sys.executable
        new_exe = os.path.join(BASE_DIR, f"ZeroOptimizer_{new_tag}.exe")
        bat_path = os.path.join(BASE_DIR, "update_zero.bat")

        def worker():
            try:
                urllib.request.urlretrieve(download_url, new_exe)
                bat_content = f"""@echo off
timeout /t 2 /nobreak >nul
:retry
del /f /q "{current_exe}" >nul 2>&1
if exist "{current_exe}" (
    timeout /t 1 /nobreak >nul
    goto retry
)
move /y "{new_exe}" "{current_exe}" >nul
start "" "{current_exe}"
del "%~f0"
"""
                with open(bat_path, "w", encoding="utf-8") as f:
                    f.write(bat_content)

                subprocess.Popen(
                    ["cmd", "/c", bat_path],
                    creationflags=subprocess.CREATE_NO_WINDOW
                )
                self.after(0, self.destroy)
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("فشل التحديث", f"تعذر تحميل التحديث:\n{e}"))

        threading.Thread(target=worker, daemon=True).start()


if __name__ == "__main__":
    ensure_admin()
    app = ZeroOptimizerApp()
    app.mainloop()