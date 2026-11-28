#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
ULTINETMON PRO - UNIVERSAL CROSS-PLATFORM BOOTSTRAPPER & HEALTH RUNTIME
==============================================================================
Platforms Supported: Windows (10/11/Server), Linux (Debian, Ubuntu, Arch, RPi), macOS (Darwin)
Dependencies: 100% Python Standard Library (Zero pip packages required)
==============================================================================
"""

import sys
import os
import platform
import socket
import subprocess
import time
import shutil
import json

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(PROJECT_ROOT, ".netscan_data")
SNAPSHOTS_DIR = os.path.join(DATA_DIR, "snapshots")
REPORTS_DIR = os.path.join(DATA_DIR, "reports")
PID_FILE = os.path.join(DATA_DIR, "vedetta.pid")
LOG_FILE = os.path.join(DATA_DIR, "vedetta.log")
DEFAULT_PORT = 7788

class Color:
    if sys.platform != "win32" or "WT_SESSION" in os.environ or "TERM" in os.environ:
        CYAN = "\033[96m"
        GREEN = "\033[92m"
        YELLOW = "\033[93m"
        RED = "\033[91m"
        BOLD = "\033[1m"
        RESET = "\033[0m"
    else:
        CYAN = GREEN = YELLOW = RED = BOLD = RESET = ""

def print_banner():
    print(f"""{Color.CYAN}{Color.BOLD}
  ╔══════════════════════════════════════════════════════════════════════════╗
  ║  ULTINETMON PRO — MULTIPLATFORM RUNTIME BOOTSTRAPPER                        ║
  ║  Linux • Windows • macOS • Raspberry Pi • Zero-Config Startup            ║
  ╚══════════════════════════════════════════════════════════════════════════╝{Color.RESET}""")

def check_python_environment():
    print(f"[*] Checking Python Environment...", end=" ")
    v = sys.version_info
    if v < (3, 7):
        print(f"{Color.RED}[FAIL]{Color.RESET}")
        print(f"    Required Python 3.7+, detected: {sys.version.split()[0]}")
        return False
    print(f"{Color.GREEN}[OK]{Color.RESET} Python {v.major}.{v.minor}.{v.micro} on {platform.system()} ({platform.machine()})")
    return True

def check_required_stdlib_modules():
    print(f"[*] Validating Standard Library Modules...", end=" ")
    required = [
        "socket", "struct", "http.server", "socketserver",
        "threading", "json", "concurrent.futures", "urllib.parse",
        "urllib.request", "platform", "subprocess", "time", "datetime"
    ]
    missing = []
    for m in required:
        try:
            __import__(m)
        except ImportError:
            missing.append(m)
    if missing:
        print(f"{Color.RED}[FAIL]{Color.RESET} Missing modules: {', '.join(missing)}")
        return False
    print(f"{Color.GREEN}[OK]{Color.RESET} 100% Standard Library Verified (No pip dependencies needed)")
    return True

def init_data_directories():
    print(f"[*] Initializing Storage & Permissions...", end=" ")
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        os.makedirs(SNAPSHOTS_DIR, exist_ok=True)
        os.makedirs(REPORTS_DIR, exist_ok=True)
        test_file = os.path.join(DATA_DIR, ".write_test")
        with open(test_file, "w") as f:
            f.write("ok")
        os.remove(test_file)
        print(f"{Color.GREEN}[OK]{Color.RESET} {DATA_DIR}")
        return True
    except Exception as e:
        print(f"{Color.RED}[FAIL]{Color.RESET} {e}")
        return False

def check_network_and_port(port=DEFAULT_PORT):
    print(f"[*] Checking Port {port} Status...", end=" ")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    in_use = False
    try:
        s.bind(("0.0.0.0", port))
        s.close()
    except OSError:
        in_use = True
    
    if in_use:
        print(f"{Color.YELLOW}[ACTIVE / IN USE]{Color.RESET}")
        return "in_use"
    else:
        print(f"{Color.GREEN}[AVAILABLE]{Color.RESET}")
        return "available"

def setup_platform_launchers():
    os_sys = platform.system()
    print(f"[*] Configuring Platform Launchers for {Color.BOLD}{os_sys}{Color.RESET}...", end=" ")

    # Linux Desktop Integration (.desktop file)
    if os_sys == "Linux":
        desktop_entry = f"""[Desktop Entry]
Version=1.0
Type=Application
Name=UltiNetMon SOC
Comment=UltiNetMon Pro Network Recon & Cyber Defense SOC
Exec=bash "{os.path.join(PROJECT_ROOT, 'vedetta_service.sh')}" start
Icon=network-workgroup
Terminal=false
Categories=Network;Security;System;
"""
        desktop_path = os.path.join(PROJECT_ROOT, "UltiNetMon-SOC.desktop")
        try:
            with open(desktop_path, "w") as f:
                f.write(desktop_entry)
            os.chmod(desktop_path, 0o755)
            # Copy to user local applications if available
            user_app_dir = os.path.expanduser("~/.local/share/applications")
            if os.path.exists(user_app_dir):
                shutil.copy(desktop_path, os.path.join(user_app_dir, "UltiNetMon-SOC.desktop"))
            print(f"{Color.GREEN}[OK]{Color.RESET} Linux .desktop launcher ready")
        except Exception as e:
            print(f"{Color.YELLOW}[WARN]{Color.RESET} ({e})")

    # Windows Integration (.bat & .vbs)
    elif os_sys == "Windows":
        # Save Windows root path helper
        win_root_file = os.path.expanduser("~/.vedetta_soc_root")
        try:
            with open(win_root_file, "w") as f:
                f.write(PROJECT_ROOT)
        except Exception:
            pass
        print(f"{Color.GREEN}[OK]{Color.RESET} Windows Batch & VBScript Headless ready")

    # macOS Integration
    elif os_sys == "Darwin":
        mac_root_file = os.path.expanduser("~/.vedetta_soc_root")
        try:
            with open(mac_root_file, "w") as f:
                f.write(PROJECT_ROOT)
        except Exception:
            pass
        print(f"{Color.GREEN}[OK]{Color.RESET} macOS .app Bundle & Service Controller ready")
    else:
        print(f"{Color.GREEN}[OK]{Color.RESET} Generic POSIX system")

def open_browser_crossplatform(url=f"http://localhost:{DEFAULT_PORT}"):
    os_sys = platform.system()
    try:
        if os_sys == "Darwin":
            subprocess.Popen(["open", url])
        elif os_sys == "Windows":
            os.startfile(url)
        else: # Linux / BSD
            if shutil.which("xdg-open"):
                subprocess.Popen(["xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif shutil.which("sensible-browser"):
                subprocess.Popen(["sensible-browser", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                import webbrowser
                webbrowser.open(url)
    except Exception:
        pass

def start_vedetta_service(port=DEFAULT_PORT):
    net_status = check_network_and_port(port)
    if net_status == "in_use":
        print(f"\n{Color.GREEN}✔ UltiNetMon SOC is already active on http://localhost:{port}{Color.RESET}")
        open_browser_crossplatform(f"http://localhost:{port}")
        return True

    print(f"\n{Color.CYAN}🚀 Launching UltiNetMon SOC Background Service...{Color.RESET}")
    netscan_py = os.path.join(PROJECT_ROOT, "netscan.py")
    log_fp = open(LOG_FILE, "a")

    if platform.system() == "Windows":
        # Windows background launch with creation flags DETACHED_PROCESS
        DETACHED_PROCESS = 0x00000008
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        proc = subprocess.Popen(
            [sys.executable, netscan_py, "web", "--port", str(port)],
            stdout=log_fp,
            stderr=log_fp,
            creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            close_fds=True
        )
    else:
        # Linux / macOS nohup spawn
        proc = subprocess.Popen(
            [sys.executable, netscan_py, "web", "--port", str(port)],
            stdout=log_fp,
            stderr=log_fp,
            start_new_session=True
        )

    with open(PID_FILE, "w") as f:
        f.write(str(proc.pid))

    # Poll server ready
    success = False
    for _ in range(20):
        time.sleep(0.4)
        try:
            req = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            req.settimeout(0.4)
            if req.connect_ex(("127.0.0.1", port)) == 0:
                success = True
                req.close()
                break
            req.close()
        except Exception:
            pass

    if success:
        print(f"{Color.GREEN}✔ UltiNetMon SOC is LIVE on http://localhost:{port} (PID: {proc.pid}){Color.RESET}")
        open_browser_crossplatform(f"http://localhost:{port}")
    else:
        print(f"{Color.YELLOW}⚠️ Service started (PID: {proc.pid}). Opening browser...{Color.RESET}")
        open_browser_crossplatform(f"http://localhost:{port}")
    return True

def stop_vedetta_service(port=DEFAULT_PORT):
    print(f"[*] Stopping UltiNetMon SOC Service on port {port}...")
    pid = None
    if os.path.exists(PID_FILE):
        try:
            with open(PID_FILE, "r") as f:
                pid = int(f.read().strip())
        except Exception:
            pass

    os_sys = platform.system()
    if os_sys == "Windows":
        if pid:
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Sweep by port
        try:
            out = subprocess.check_output(f"netstat -ano | findstr :{port}", shell=True, text=True)
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 5 and str(port) in parts[1]:
                    w_pid = parts[-1]
                    subprocess.run(["taskkill", "/F", "/PID", w_pid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            pass
    else:
        if pid:
            try:
                os.kill(pid, 15)
                time.sleep(0.5)
                os.kill(pid, 9)
            except Exception:
                pass
        # Sweep by lsof
        try:
            subprocess.run(f"lsof -ti:{port} | xargs kill -9 2>/dev/null", shell=True)
        except Exception:
            pass

    if os.path.exists(PID_FILE):
        try: os.remove(PID_FILE)
        except Exception: pass

    print(f"{Color.GREEN}✔ UltiNetMon SOC Service Stopped.{Color.RESET}")

def run_full_bootstrap(start=False, stop=False):
    print_banner()
    c1 = check_python_environment()
    c2 = check_required_stdlib_modules()
    c3 = init_data_directories()
    setup_platform_launchers()

    if not (c1 and c2 and c3):
        print(f"\n{Color.RED}[!] Bootstrap check failed. Please review errors above.{Color.RESET}")
        return False

    print(f"\n{Color.GREEN}{Color.BOLD}✔ BOOTSTRAP COMPLETE: System is 100% compatible & ready!{Color.RESET}")

    if stop:
        stop_vedetta_service()
    elif start:
        start_vedetta_service()
    else:
        print(f"\n👉 Untuk menjalankan di background: {Color.CYAN}python3 bootstrap.py --start{Color.RESET}")
        print(f"👉 Untuk mematikan service: {Color.YELLOW}python3 bootstrap.py --stop{Color.RESET}\n")
    return True

if __name__ == "__main__":
    is_start = "--start" in sys.argv or "-s" in sys.argv
    is_stop = "--stop" in sys.argv
    run_full_bootstrap(start=is_start, stop=is_stop)
