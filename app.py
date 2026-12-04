"""
Endpoint Drift Detection System - Improved Working Prototype
Author: B.Tech CSE MDC Cybersecurity Project
Description: A beginner-friendly Flask application that captures a trusted baseline
             endpoint configuration (system settings + optional monitored file hash),
             supports manual and automatic background scanning, records scan history,
             and shows in-app notifications when configuration drift is detected.
"""

import os
import sys
import json
import time
import base64
import socket
import secrets
import hashlib
import platform
import threading
import subprocess
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify

app = Flask(__name__)

# Load the Flask secret key from an environment variable when available.
# If not set (such as on a local student laptop), generate a random key for this session
# so we never store a hardcoded secret password inside the source code.
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(24)

# Absolute paths to project data files (always stored next to app.py)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BASELINE_FILE = os.path.join(BASE_DIR, "baseline.json")
SIMULATED_BASELINE_FILE = os.path.join(BASE_DIR, "simulated_baseline.json")
SETTINGS_FILE = os.path.join(BASE_DIR, "settings.json")
HISTORY_FILE = os.path.join(BASE_DIR, "history.json")
LATEST_SCAN_FILE = os.path.join(BASE_DIR, "latest_scan.json")

# The 5 core system configuration fields we monitor for drift
MONITORED_FIELDS = [
    "Operating System",
    "OS Version",
    "Hostname",
    "Processor",
    "Local User Accounts"
]

# Maximum number of recent scan entries to keep in history.json
MAX_HISTORY_ITEMS = 25

# Safety limit for folder monitoring so huge system drives are not scanned by mistake
MAX_FOLDER_FILES = 200

# Real-time background watch interval (in seconds) when Real-Time Watch is enabled
REALTIME_INTERVAL_SECONDS = 5

# Default app settings (automatic real-time monitoring enabled out of the box)
DEFAULT_SETTINGS = {
    "auto_scan_enabled": True,
    "realtime_watch": True,
    "windows_notifications_enabled": True,
    "scan_interval_minutes": 1,
    "monitored_file_path": "",
    "monitored_files": [],
    "monitored_folder": "",
    "last_auto_scan": "Never",
    "active_alert": None
}

# Thread locks to keep background auto-scans and manual web requests safe
_file_lock = threading.Lock()
_scan_execution_lock = threading.Lock()
_scanner_lock = threading.Lock()
_scanner_thread = None
_stop_event = threading.Event()


# ============================================================================
# FEATURE 1: ENDPOINT INFORMATION COLLECTION
# ============================================================================

def get_local_user_accounts():
    """
    Safely collects local Windows user account names using PowerShell.
    Falls back gracefully if PowerShell is unavailable or fails.
    Never collects passwords or sensitive personal data.
    """
    if platform.system().lower() == "windows":
        # 1. Try Windows PowerShell Get-LocalUser (standard on Windows 10/11)
        try:
            cmd = [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-LocalUser | Select-Object -ExpandProperty Name"
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if result.returncode == 0 and result.stdout.strip():
                users = [line.strip() for line in result.stdout.splitlines() if line.strip()]
                return sorted(users)
        except Exception:
            pass

        # 2. Secondary fallback using 'net user' command on Windows
        try:
            result = subprocess.run("net user", capture_output=True, text=True, shell=True, timeout=5)
            if result.returncode == 0:
                lines = result.stdout.splitlines()
                users = []
                capture = False
                for line in lines:
                    if "-----------------" in line:
                        capture = True
                        continue
                    if capture:
                        if "The command completed" in line or not line.strip():
                            break
                        parts = line.split()
                        users.extend(parts)
                if users:
                    return sorted(users)
        except Exception:
            pass

    # 3. Graceful fallback for non-Windows or restricted environments
    return ["StandardUser"]


def get_endpoint_info():
    """
    Collects the current operating system, version, hostname,
    processor info, and local user accounts from the running computer.
    """
    os_name = f"{platform.system()} {platform.release()}".strip()
    os_version = platform.version() or "Unknown"
    hostname = socket.gethostname() or "Unknown"
    processor = platform.processor() or platform.machine() or "Unknown"
    user_accounts = get_local_user_accounts()

    endpoint_info = {
        "Operating System": os_name,
        "OS Version": os_version,
        "Hostname": hostname,
        "Processor": processor,
        "Local User Accounts": user_accounts,
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    return endpoint_info


# ============================================================================
# SELECTED-FILE MONITORING (SHA-256 HASHING)
# ============================================================================

def compute_file_hash(file_path):
    """
    Calculates the SHA-256 hash of a file without storing or uploading its contents.

    What is a SHA-256 hash?
    A SHA-256 hash is like a unique digital fingerprint for a file. Even if a single
    character inside the file is changed, the SHA-256 hash changes completely.
    We read the file in small 4 KB chunks solely to compute this fingerprint and
    immediately discard the chunks—we never store or display the file's contents.
    """
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(4096)
            if not chunk:
                break
            sha256.update(chunk)
    return sha256.hexdigest()


def validate_file_path(raw_path):
    """
    Validates a user-entered file path and computes its SHA-256 hash.
    Returns:
        (file_info_dict, None) if valid and readable.
        (None, error_message) if invalid, missing, a folder, or inaccessible.
    """
    if not raw_path or not raw_path.strip():
        return None, "Please enter a file path to monitor."

    # Remove extra spaces or quotes (helpful when using 'Copy as path' in Windows)
    cleaned_path = raw_path.strip().strip('"').strip("'")
    abs_path = os.path.abspath(os.path.expanduser(cleaned_path))

    if not os.path.exists(abs_path):
        return None, f"File not found: '{abs_path}'. Please check the path and try again."

    if not os.path.isfile(abs_path):
        return None, f"The selected path is a folder, not a file: '{abs_path}'. Please choose a specific file."

    try:
        file_hash = compute_file_hash(abs_path)
        return {"path": abs_path, "sha256": file_hash}, None
    except PermissionError:
        return None, f"Access denied: cannot read '{abs_path}'. Check file permissions."
    except OSError as err:
        return None, f"Could not check file '{abs_path}': {err}"


def _run_tkinter_dialog(dialog_script, parse_json=False):
    """
    Runs a small tkinter filedialog script in a short-lived subprocess so the
    native Windows File Explorer popup opens cleanly on top of the browser
    without causing Flask multi-threading issues.
    Returns ONLY path string(s), never file contents.
    """
    try:
        result = subprocess.run(
            [sys.executable, "-c", dialog_script],
            capture_output=True,
            text=True,
            timeout=120
        )
        if result.returncode != 0:
            return None, "Could not open the File Manager popup. Please paste the path manually."

        output = result.stdout.strip()
        if parse_json:
            selected = json.loads(output) if output else []
            if not selected:
                return None, "CANCELLED"
            return selected, None

        if not output:
            return None, "CANCELLED"
        return output, None
    except subprocess.TimeoutExpired:
        return None, "File selection timed out after 2 minutes. Please try again."
    except Exception as err:
        return None, f"Could not open File Manager popup: {err}"


def open_native_file_dialog():
    """Opens the native File Explorer popup to pick a single file."""
    script = (
        "import tkinter as tk; "
        "from tkinter import filedialog; "
        "root = tk.Tk(); root.withdraw(); root.attributes('-topmost', True); "
        "path = filedialog.askopenfilename(title='Select a File to Monitor'); "
        "root.destroy(); print(path or '')"
    )
    return _run_tkinter_dialog(script, parse_json=False)


def open_native_files_dialog():
    """Opens the native File Explorer popup allowing 1 or multiple files (e.g., 4 files)."""
    script = (
        "import json, tkinter as tk; "
        "from tkinter import filedialog; "
        "root = tk.Tk(); root.withdraw(); root.attributes('-topmost', True); "
        "paths = filedialog.askopenfilenames(title='Select One or More Files to Monitor (Hold Ctrl for Multiple)'); "
        "root.destroy(); print(json.dumps(list(paths)))"
    )
    return _run_tkinter_dialog(script, parse_json=True)


def open_native_folder_dialog():
    """Opens the native File Explorer popup to select a folder to monitor."""
    script = (
        "import tkinter as tk; "
        "from tkinter import filedialog; "
        "root = tk.Tk(); root.withdraw(); root.attributes('-topmost', True); "
        "path = filedialog.askdirectory(title='Select a Folder to Monitor (Detects Added, Missing, or Modified Files)'); "
        "root.destroy(); print(path or '')"
    )
    return _run_tkinter_dialog(script, parse_json=False)


def scan_folder_hashes(raw_folder_path):
    """
    Validates a folder path and computes SHA-256 hashes for every file inside it.
    Stores ONLY the folder path, relative filenames, and SHA-256 hashes—never contents.
    """
    if not raw_folder_path or not raw_folder_path.strip():
        return None, "Please select or enter a folder path to monitor."

    cleaned = raw_folder_path.strip().strip('"').strip("'")
    abs_folder = os.path.abspath(os.path.expanduser(cleaned))

    if not os.path.exists(abs_folder):
        return None, f"Folder not found: '{abs_folder}'."

    if not os.path.isdir(abs_folder):
        return None, f"The selected path is a file, not a folder: '{abs_folder}'."

    file_hashes = {}
    try:
        for root_dir, dirs, filenames in os.walk(abs_folder):
            dirs.sort()
            for fname in sorted(filenames):
                full_path = os.path.join(root_dir, fname)
                rel_path = os.path.relpath(full_path, abs_folder)
                if len(file_hashes) >= MAX_FOLDER_FILES:
                    return None, (
                        f"Selected folder contains more than {MAX_FOLDER_FILES} files. "
                        "Please choose a smaller folder to keep scans fast."
                    )
                file_hashes[rel_path] = compute_file_hash(full_path)
    except PermissionError:
        return None, f"Access denied: cannot read all files in '{abs_folder}'."
    except OSError as err:
        return None, f"Could not read folder '{abs_folder}': {err}"

    return {"folder_path": abs_folder, "files": file_hashes}, None


def check_monitored_file(file_baseline, field_label="Monitored File"):
    """
    Compares a previously recorded file baseline ({'path': ..., 'sha256': ...})
    against the file's current state on disk.
    """
    file_path = file_baseline.get("path", "")
    baseline_hash = file_baseline.get("sha256", "")

    if not file_path or not baseline_hash:
        return {
            "field": field_label,
            "baseline_val": "Incomplete file baseline",
            "current_val": "Cannot verify",
            "status": "MODIFIED",
            "details": "Monitored file baseline entry is incomplete."
        }

    baseline_display = f"{file_path} (SHA-256: {baseline_hash[:12]}...)"

    if not os.path.exists(file_path):
        return {
            "field": field_label,
            "baseline_val": baseline_display,
            "current_val": f"{file_path} (Missing / Removed)",
            "status": "MODIFIED",
            "details": f"Monitored file was removed or moved: {file_path}"
        }

    if not os.path.isfile(file_path):
        return {
            "field": field_label,
            "baseline_val": baseline_display,
            "current_val": f"{file_path} (Not a regular file)",
            "status": "MODIFIED",
            "details": f"Monitored path is no longer a regular file: {file_path}"
        }

    try:
        current_hash = compute_file_hash(file_path)
    except (PermissionError, OSError) as err:
        return {
            "field": field_label,
            "baseline_val": baseline_display,
            "current_val": f"{file_path} (Inaccessible)",
            "status": "MODIFIED",
            "details": f"Monitored file is no longer accessible ({err})."
        }

    current_display = f"{file_path} (SHA-256: {current_hash[:12]}...)"

    if current_hash == baseline_hash:
        return {
            "field": field_label,
            "baseline_val": baseline_display,
            "current_val": current_display,
            "status": "UNCHANGED",
            "details": "File SHA-256 hash matches baseline (no content changes)."
        }

    return {
        "field": field_label,
        "baseline_val": baseline_display,
        "current_val": current_display,
        "status": "MODIFIED",
        "details": f"File contents changed (SHA-256 mismatch): {file_path}"
    }


def check_monitored_folder(folder_baseline):
    """
    Compares all files inside a monitored folder against the saved baseline hashes.
    Detects modified files (SHA-256 mismatch), missing/deleted files, and newly added files.
    Returns a list of result row dicts for the dashboard table.
    """
    folder_path = folder_baseline.get("folder_path", "")
    baseline_files = folder_baseline.get("files", {})

    if not folder_path or not isinstance(baseline_files, dict):
        return [{
            "field": "Monitored Folder",
            "baseline_val": "Incomplete folder baseline",
            "current_val": "Cannot verify",
            "status": "MODIFIED",
            "details": "Monitored folder baseline entry is incomplete."
        }]

    if not os.path.exists(folder_path) or not os.path.isdir(folder_path):
        return [{
            "field": f"Monitored Folder ({os.path.basename(folder_path) or folder_path})",
            "baseline_val": f"{folder_path} ({len(baseline_files)} file(s))",
            "current_val": f"{folder_path} (Missing / Removed)",
            "status": "MODIFIED",
            "details": f"Monitored folder was removed or moved: {folder_path}"
        }]

    current_folder_info, scan_err = scan_folder_hashes(folder_path)
    if scan_err:
        return [{
            "field": f"Monitored Folder ({os.path.basename(folder_path) or folder_path})",
            "baseline_val": f"{folder_path} ({len(baseline_files)} file(s))",
            "current_val": "Inaccessible",
            "status": "MODIFIED",
            "details": scan_err
        }]

    current_files = current_folder_info["files"]
    all_names = sorted(set(baseline_files.keys()) | set(current_files.keys()))

    if not all_names:
        return [{
            "field": f"Monitored Folder ({os.path.basename(folder_path) or folder_path})",
            "baseline_val": f"{folder_path} (0 files)",
            "current_val": f"{folder_path} (0 files)",
            "status": "UNCHANGED",
            "details": "Monitored folder is empty and matches baseline."
        }]

    rows = []
    for rel_name in all_names:
        in_base = rel_name in baseline_files
        in_curr = rel_name in current_files
        field_name = f"Folder File: {rel_name}"

        if in_base and not in_curr:
            rows.append({
                "field": field_name,
                "baseline_val": f"Present (SHA-256: {baseline_files[rel_name][:12]}...)",
                "current_val": "Missing / Deleted",
                "status": "MODIFIED",
                "details": f"File is missing from monitored folder: {rel_name}"
            })
        elif in_curr and not in_base:
            rows.append({
                "field": field_name,
                "baseline_val": "Not in baseline",
                "current_val": f"Added (SHA-256: {current_files[rel_name][:12]}...)",
                "status": "MODIFIED",
                "details": f"New unexpected file added to monitored folder: {rel_name}"
            })
        elif baseline_files[rel_name] != current_files[rel_name]:
            rows.append({
                "field": field_name,
                "baseline_val": f"SHA-256: {baseline_files[rel_name][:12]}...",
                "current_val": f"SHA-256: {current_files[rel_name][:12]}...",
                "status": "MODIFIED",
                "details": f"File contents modified (SHA-256 mismatch): {rel_name}"
            })
        else:
            rows.append({
                "field": field_name,
                "baseline_val": f"SHA-256: {baseline_files[rel_name][:12]}...",
                "current_val": f"SHA-256: {current_files[rel_name][:12]}...",
                "status": "UNCHANGED",
                "details": "File SHA-256 matches baseline."
            })

    return rows


# ============================================================================
# SETTINGS & CHANGE HISTORY STORAGE
# ============================================================================

def load_settings():
    """
    Loads dashboard settings (auto-scan, monitored file path, active alert).
    Falls back to safe defaults if settings.json is missing or damaged.
    """
    settings = dict(DEFAULT_SETTINGS)
    with _file_lock:
        if os.path.exists(SETTINGS_FILE):
            try:
                with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                if isinstance(saved, dict):
                    settings.update(saved)
            except (json.JSONDecodeError, OSError):
                pass
    return settings


def save_settings(settings):
    """Saves dashboard settings safely to settings.json."""
    with _file_lock:
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(settings, f, indent=4)


def load_history():
    """
    Loads recent scan history entries from history.json.
    Returns an empty list if missing or damaged.
    """
    with _file_lock:
        if not os.path.exists(HISTORY_FILE):
            return []
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                return data
        except (json.JSONDecodeError, OSError):
            pass
    return []


def add_history_entry(scan_type, drift_found, status, changed_count, description):
    """
    Adds a new scan summary to the top of history.json and keeps the latest entries.
    """
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan_type": scan_type,
        "drift_found": bool(drift_found),
        "status": status,
        "changed_count": changed_count,
        "description": description
    }
    with _file_lock:
        history = []
        if os.path.exists(HISTORY_FILE):
            try:
                with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, list):
                    history = loaded
            except (json.JSONDecodeError, OSError):
                history = []

        history.insert(0, entry)
        history = history[:MAX_HISTORY_ITEMS]

        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=4)


def clear_history():
    """Clears all recorded scan history entries."""
    with _file_lock:
        with open(HISTORY_FILE, "w", encoding="utf-8") as f:
            json.dump([], f, indent=4)


def save_latest_scan(scan_payload):
    """Stores the most recent scan results so the dashboard displays them automatically."""
    with _file_lock:
        with open(LATEST_SCAN_FILE, "w", encoding="utf-8") as f:
            json.dump(scan_payload, f, indent=4)


def load_latest_scan():
    """Loads the most recent scan results if available and valid."""
    with _file_lock:
        if not os.path.exists(LATEST_SCAN_FILE):
            return None
        try:
            with open(LATEST_SCAN_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "overall_status" in data:
                return data
        except (json.JSONDecodeError, OSError):
            pass
    return None


def clear_latest_scan():
    """Clears cached latest scan results (e.g., when a new baseline is saved)."""
    with _file_lock:
        if os.path.exists(LATEST_SCAN_FILE):
            os.remove(LATEST_SCAN_FILE)


# ============================================================================
# FEATURE 2: BASELINE STORAGE, VALIDATION & LOADING
# ============================================================================

def is_demo_mode_active():
    """Returns True if a temporary simulated baseline file is currently active."""
    return os.path.exists(SIMULATED_BASELINE_FILE)


def save_baseline(data, target_file=BASELINE_FILE):
    """
    Saves the provided endpoint configuration dictionary to JSON.
    By default, saves to baseline.json.
    """
    with _file_lock:
        with open(target_file, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)


def load_baseline(target_file=BASELINE_FILE):
    """
    Loads, parses, and validates a baseline JSON file.
    Returns:
        (data_dict, None) if valid.
        (None, "NOT_FOUND") if file does not exist.
        (None, "MALFORMED") if file contains invalid JSON.
        (None, "INCOMPLETE") if required baseline fields are missing or invalid.
    """
    with _file_lock:
        if not os.path.exists(target_file):
            return None, "NOT_FOUND"

        try:
            with open(target_file, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            return None, "MALFORMED"

    # Validate structure so incomplete baselines fail safely with a helpful message
    if not isinstance(data, dict):
        return None, "INCOMPLETE"

    for field in MONITORED_FIELDS:
        if field not in data or data[field] is None:
            return None, "INCOMPLETE"
        if field == "Local User Accounts":
            if not isinstance(data[field], list):
                return None, "INCOMPLETE"
        elif not str(data[field]).strip():
            return None, "INCOMPLETE"

    # If a monitored file entry exists, verify it is properly structured
    monitored_file = data.get("Monitored File")
    if monitored_file is not None:
        if not isinstance(monitored_file, dict) or not monitored_file.get("path") or not monitored_file.get("sha256"):
            return None, "INCOMPLETE"

    # If multi-file entries exist, verify each entry has path and sha256
    monitored_files = data.get("Monitored Files")
    if monitored_files is not None:
        if not isinstance(monitored_files, list):
            return None, "INCOMPLETE"
        for item in monitored_files:
            if not isinstance(item, dict) or not item.get("path") or not item.get("sha256"):
                return None, "INCOMPLETE"

    # If a monitored folder entry exists, verify it has folder_path and files dict
    monitored_folder = data.get("Monitored Folder")
    if monitored_folder is not None:
        if (
            not isinstance(monitored_folder, dict)
            or not monitored_folder.get("folder_path")
            or not isinstance(monitored_folder.get("files"), dict)
        ):
            return None, "INCOMPLETE"

    return data, None


# ============================================================================
# FEATURE 3 & 4: DRIFT DETECTION COMPARISON ENGINE
# ============================================================================

def detect_drift(baseline_data, current_data):
    """
    Compares the current endpoint configuration (and optional monitored file)
    against the baseline configuration.
    Order of user accounts does NOT cause a false drift.

    Returns:
        results: list of dicts with keys:
                 - field
                 - baseline_val
                 - current_val
                 - status ('UNCHANGED' or 'MODIFIED')
                 - details (string explanation)
        drift_count: integer count of changed items
    """
    results = []
    drift_count = 0

    for field in MONITORED_FIELDS:
        baseline_val = baseline_data.get(field, "N/A")
        current_val = current_data.get(field, "N/A")

        # Special comparison logic for user accounts (list of items)
        if field == "Local User Accounts":
            base_set = set(baseline_val) if isinstance(baseline_val, list) else set()
            curr_set = set(current_val) if isinstance(current_val, list) else set()

            if base_set == curr_set:
                field_status = "UNCHANGED"
                details = "All local accounts match baseline."
            else:
                field_status = "MODIFIED"
                drift_count += 1
                added = sorted(list(curr_set - base_set))
                removed = sorted(list(base_set - curr_set))

                change_notes = []
                if added:
                    change_notes.append(f"Newly Added Accounts: {', '.join(added)}")
                if removed:
                    change_notes.append(f"Removed Accounts: {', '.join(removed)}")
                details = " | ".join(change_notes)

            base_display = ", ".join(sorted(baseline_val)) if isinstance(baseline_val, list) else str(baseline_val)
            curr_display = ", ".join(sorted(current_val)) if isinstance(current_val, list) else str(current_val)

            results.append({
                "field": field,
                "baseline_val": base_display,
                "current_val": curr_display,
                "status": field_status,
                "details": details
            })
        else:
            # Comparison logic for text fields (OS, Version, Hostname, Processor)
            base_str = str(baseline_val).strip()
            curr_str = str(current_val).strip()

            if base_str == curr_str:
                field_status = "UNCHANGED"
                details = "Configuration value matches baseline."
            else:
                field_status = "MODIFIED"
                drift_count += 1
                details = f"Value changed from '{base_str}' to '{curr_str}'"

            results.append({
                "field": field,
                "baseline_val": base_str,
                "current_val": curr_str,
                "status": field_status,
                "details": details
            })

    # Also compare the single selected file (if present)
    if baseline_data.get("Monitored File"):
        file_result = check_monitored_file(baseline_data["Monitored File"])
        if file_result["status"] == "MODIFIED":
            drift_count += 1
        results.append(file_result)

    # Compare multiple selected files (if present)
    if baseline_data.get("Monitored Files"):
        for file_entry in baseline_data["Monitored Files"]:
            fname = os.path.basename(file_entry.get("path", "")) or "File"
            file_result = check_monitored_file(file_entry, field_label=f"Selected File: {fname}")
            if file_result["status"] == "MODIFIED":
                drift_count += 1
            results.append(file_result)

    # Compare all files inside a monitored folder (detects added, missing, or modified files)
    if baseline_data.get("Monitored Folder"):
        folder_rows = check_monitored_folder(baseline_data["Monitored Folder"])
        for row in folder_rows:
            if row["status"] == "MODIFIED":
                drift_count += 1
            results.append(row)

    return results, drift_count


def send_windows_notification(title, message, force=False):
    """
    Opens a visible Windows popup alert box saying 'Drift is detected!' and plays
    a warning chime. Runs in a separate non-blocking process so Flask stays responsive.
    Works even when the browser window is minimized or closed (Windows only).
    Skips automatically during automated unit tests unless force=True.
    """
    if platform.system().lower() != "windows":
        return False

    if app.testing and not force:
        return False

    # Play a clear built-in Windows warning sound (standard library)
    try:
        import winsound
        winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
    except Exception:
        pass

    popup_script = (
        "import tkinter as tk; "
        "from tkinter import messagebox; "
        "root = tk.Tk(); "
        "root.withdraw(); "
        "root.attributes('-topmost', True); "
        f"messagebox.showwarning({str(title)!r}, {str(message)!r}, parent=root); "
        "root.destroy()"
    )

    try:
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(
            [sys.executable, "-c", popup_script],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=creation_flags
        )
        return True
    except Exception:
        return False


def run_drift_scan(scan_type="Manual"):
    """
    Runs a full endpoint scan (used by both manual clicks and automatic scans).
    - Uses simulated_baseline.json when Demo Mode is active (protecting baseline.json).
    - Records the result in history.json.
    - Creates an in-app change notification ONLY when drift is detected.
    """
    with _scan_execution_lock:
        demo_active = is_demo_mode_active()
        target_file = SIMULATED_BASELINE_FILE if demo_active else BASELINE_FILE
        effective_type = "Demo Simulation" if (demo_active and scan_type == "Manual") else scan_type

        baseline_data, error_code = load_baseline(target_file)

        if error_code == "NOT_FOUND":
            add_history_entry(
                effective_type,
                False,
                "BASELINE NOT FOUND",
                0,
                "Scan skipped: baseline.json does not exist yet."
            )
            return {
                "ok": False,
                "overall_status": "BASELINE NOT FOUND",
                "baseline_status": "Not Found",
                "baseline_data": None,
                "current_data": None,
                "scan_results": None,
                "drift_count": 0,
                "error_message": "Baseline file not found. Please click 'Create Baseline' first to establish a trusted state."
            }

        if error_code == "MALFORMED":
            add_history_entry(
                effective_type,
                False,
                "SCAN ERROR",
                0,
                "Scan failed: baseline file is corrupted (invalid JSON)."
            )
            return {
                "ok": False,
                "overall_status": "SCAN ERROR",
                "baseline_status": "Malformed File",
                "baseline_data": None,
                "current_data": None,
                "scan_results": None,
                "drift_count": 0,
                "error_message": "The baseline.json file is corrupted or not valid JSON. Click 'Create Baseline' to recreate a valid baseline."
            }

        if error_code == "INCOMPLETE":
            add_history_entry(
                effective_type,
                False,
                "SCAN ERROR",
                0,
                "Scan failed: baseline file is incomplete (missing required fields)."
            )
            return {
                "ok": False,
                "overall_status": "SCAN ERROR",
                "baseline_status": "Incomplete File",
                "baseline_data": None,
                "current_data": None,
                "scan_results": None,
                "drift_count": 0,
                "error_message": "The baseline.json file is incomplete and missing required configuration fields. Click 'Create Baseline' to rebuild it."
            }

        try:
            current_data = get_endpoint_info()
            results, drift_count = detect_drift(baseline_data, current_data)
            settings = load_settings()

            if drift_count == 0:
                overall_status = "NO DRIFT"
                description = "No changes detected. All monitored items match baseline."

                # Do NOT show a new alert when nothing has changed.
                # If the user ran a manual scan and confirmed everything is clean,
                # clear any old resolved alert.
                if scan_type == "Manual" and settings.get("active_alert") is not None:
                    settings["active_alert"] = None
                    save_settings(settings)

                # Record in history: always for manual/minute-interval scans, and on recovery/initial
                # scan in 5-second real-time mode so history isn't flooded with identical rows.
                history = load_history()
                prev = history[0] if history else None
                should_log = (
                    scan_type != "Automatic"
                    or not settings.get("realtime_watch", True)
                    or prev is None
                    or prev.get("drift_found")
                )
                if should_log:
                    add_history_entry(effective_type, False, overall_status, 0, description)
            else:
                overall_status = "DRIFT DETECTED"
                changed_rows = [r for r in results if r["status"] == "MODIFIED"]
                changed_names = [r["field"] for r in changed_rows]
                change_details = [f"{r['field']}: {r['details']}" for r in changed_rows]
                description = f"Changed: {', '.join(changed_names)} — " + " ; ".join(change_details)

                history = load_history()
                prev = history[0] if history else None
                is_same_auto_drift = (
                    scan_type == "Automatic"
                    and prev is not None
                    and prev.get("drift_found")
                    and prev.get("description") == description
                )

                if not is_same_auto_drift:
                    add_history_entry(effective_type, True, overall_status, drift_count, description)

                    alert_summary = f"Drift found in {drift_count} monitored item(s): {', '.join(changed_names)}"
                    # Save a clear in-app notification explaining what changed
                    settings["active_alert"] = {
                        "timestamp": current_data["Timestamp"],
                        "scan_type": effective_type,
                        "summary": alert_summary,
                        "details": change_details,
                        "is_demo": demo_active
                    }
                    save_settings(settings)

                    # Also open a visible Windows popup dialog + warning sound if enabled
                    if settings.get("windows_notifications_enabled", True):
                        popup_details = "\n".join(f"- {item}" for item in change_details[:5])
                        send_windows_notification(
                            "Drift is Detected!",
                            f"Drift is detected!\n\n{alert_summary}\n\n{popup_details}"
                        )

            save_latest_scan({
                "overall_status": overall_status,
                "drift_count": drift_count,
                "timestamp": current_data["Timestamp"],
                "scan_type": effective_type,
                "scan_results": results,
                "current_data": current_data
            })

            return {
                "ok": True,
                "overall_status": overall_status,
                "baseline_status": "Active Baseline Available",
                "baseline_data": baseline_data,
                "current_data": current_data,
                "scan_results": results,
                "drift_count": drift_count,
                "error_message": None
            }

        except Exception as err:
            add_history_entry(
                effective_type,
                False,
                "SCAN ERROR",
                0,
                f"Scan error: {err}"
            )
            return {
                "ok": False,
                "overall_status": "SCAN ERROR",
                "baseline_status": "Active Baseline Available",
                "baseline_data": baseline_data,
                "current_data": None,
                "scan_results": None,
                "drift_count": 0,
                "error_message": f"Failed to complete scan: {err}"
            }


# ============================================================================
# AUTOMATIC BACKGROUND SCANNER
# ============================================================================

def auto_scan_worker():
    """
    Background loop that automatically monitors the endpoint and selected
    files/folders without requiring the user to click 'Scan Endpoint'.
    Sleeps in 1-second steps so settings changes take effect quickly.
    """
    last_run_monotonic = 0.0

    while not _stop_event.is_set():
        _stop_event.wait(1)
        if _stop_event.is_set():
            break

        settings = load_settings()
        if not settings.get("auto_scan_enabled"):
            last_run_monotonic = time.monotonic()
            continue

        if settings.get("realtime_watch", True):
            interval_seconds = REALTIME_INTERVAL_SECONDS
        else:
            interval_minutes = settings.get("scan_interval_minutes", 5)
            try:
                interval_seconds = max(1, int(interval_minutes)) * 60
            except (TypeError, ValueError):
                interval_seconds = 300

        if time.monotonic() - last_run_monotonic >= interval_seconds:
            last_run_monotonic = time.monotonic()
            # Only auto-scan when a baseline exists (avoid cluttering history beforehand)
            if os.path.exists(BASELINE_FILE) or is_demo_mode_active():
                run_drift_scan(scan_type="Automatic")
                updated = load_settings()
                updated["last_auto_scan"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                save_settings(updated)


def start_auto_scanner():
    """
    Starts the single background scanner thread safely.
    Guarded so Flask's reloader or repeated calls never spawn duplicate threads.
    """
    global _scanner_thread

    # If Flask debug reloader is used, skip starting the thread in the parent watcher process
    if app.debug and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        return

    with _scanner_lock:
        if _scanner_thread is not None and _scanner_thread.is_alive():
            return
        _stop_event.clear()
        _scanner_thread = threading.Thread(
            target=auto_scan_worker,
            daemon=True,
            name="AutoDriftScanner"
        )
        _scanner_thread.start()


# ============================================================================
# HELPER FOR RENDERING THE DASHBOARD
# ============================================================================

def build_dashboard_context(
    baseline_status,
    baseline_time,
    baseline_data,
    scan_results=None,
    overall_status=None,
    drift_count=0,
    current_data=None,
    error_message=None
):
    """Collects common template variables needed to render index.html."""
    settings = load_settings()
    history = load_history()
    demo_mode = is_demo_mode_active()

    # Count 5 system fields + monitored file(s) + monitored folder files
    monitored_count = len(MONITORED_FIELDS)
    if baseline_data:
        if baseline_data.get("Monitored File"):
            monitored_count += 1
        if baseline_data.get("Monitored Files"):
            monitored_count += len(baseline_data["Monitored Files"])
        if baseline_data.get("Monitored Folder"):
            folder_files = baseline_data["Monitored Folder"].get("files", {})
            monitored_count += max(1, len(folder_files))

    return {
        "baseline_status": baseline_status,
        "baseline_time": baseline_time,
        "baseline_data": baseline_data,
        "scan_results": scan_results,
        "overall_status": overall_status,
        "monitored_count": monitored_count,
        "drift_count": drift_count,
        "current_data": current_data,
        "error_message": error_message,
        "settings": settings,
        "history": history,
        "demo_mode": demo_mode
    }


def get_real_baseline_status():
    """Reads the real baseline.json status for dashboard display."""
    baseline_data, error_code = load_baseline(BASELINE_FILE)

    if error_code == "MALFORMED":
        return None, "Malformed File", "N/A", "Warning: baseline.json contains corrupted JSON. Click 'Create Baseline' to rebuild it."
    if error_code == "INCOMPLETE":
        return None, "Incomplete File", "N/A", "Warning: baseline.json is missing required fields. Click 'Create Baseline' to rebuild it."
    if baseline_data is None:
        return None, "Not Found", "N/A", None

    return baseline_data, "Active Baseline Available", baseline_data.get("Timestamp", "Saved"), None


# ============================================================================
# FEATURE 5: WEB ROUTES & CONTROLLERS
# ============================================================================

@app.route("/", methods=["GET"])
def index():
    """Renders the main dashboard page, automatically showing the latest background scan results."""
    baseline_data, baseline_status, baseline_time, load_warning = get_real_baseline_status()

    latest_scan = None
    if not load_warning and (baseline_data is not None or is_demo_mode_active()):
        latest_scan = load_latest_scan()

    context = build_dashboard_context(
        baseline_status=baseline_status,
        baseline_time=baseline_time,
        baseline_data=baseline_data,
        scan_results=latest_scan["scan_results"] if latest_scan else None,
        overall_status=latest_scan["overall_status"] if latest_scan else None,
        drift_count=latest_scan["drift_count"] if latest_scan else 0,
        current_data=latest_scan.get("current_data") if latest_scan else None,
        error_message=load_warning
    )
    return render_template("index.html", **context)


@app.route("/api/live-status", methods=["GET"])
def api_live_status():
    """
    Lightweight status endpoint checked by the browser every few seconds so the
    dashboard updates automatically whenever background monitoring detects drift.
    """
    settings = load_settings()
    latest_scan = load_latest_scan()
    return jsonify({
        "auto_scan_enabled": bool(settings.get("auto_scan_enabled")),
        "realtime_watch": bool(settings.get("realtime_watch", True)),
        "last_scan_timestamp": latest_scan["timestamp"] if latest_scan else "",
        "overall_status": latest_scan["overall_status"] if latest_scan else "",
        "drift_count": latest_scan["drift_count"] if latest_scan else 0,
        "has_alert": bool(settings.get("active_alert"))
    })


def _save_full_baseline(monitored_file_info=None, monitored_files_list=None, monitored_folder_info=None):
    """
    Helper that collects current endpoint settings, attaches optional monitored
    file(s) and/or monitored folder hashes, saves baseline.json, and clears old alerts.
    """
    current_info = get_endpoint_info()
    settings = load_settings()

    # 1. Single or multiple selected files
    if monitored_files_list is not None:
        current_info["Monitored File"] = None
        current_info["Monitored Files"] = monitored_files_list
    elif monitored_file_info is not None:
        current_info["Monitored File"] = monitored_file_info
        current_info["Monitored Files"] = None
    else:
        saved_files = settings.get("monitored_files") or []
        monitored_path = settings.get("monitored_file_path", "").strip()

        if saved_files:
            valid_list = []
            for p in saved_files:
                f_info, f_err = validate_file_path(p)
                if f_err:
                    flash(f"Warning: {f_err}", "warning")
                else:
                    valid_list.append(f_info)
            current_info["Monitored File"] = None
            current_info["Monitored Files"] = valid_list if valid_list else None
        elif monitored_path:
            file_info, file_error = validate_file_path(monitored_path)
            if file_error:
                flash(f"System baseline saved, but selected file could not be included: {file_error}", "warning")
                current_info["Monitored File"] = None
            else:
                current_info["Monitored File"] = file_info
            current_info["Monitored Files"] = None
        else:
            current_info["Monitored File"] = None
            current_info["Monitored Files"] = None

    # 2. Monitored folder (tracks added, missing, and modified files inside)
    if monitored_folder_info is not None:
        current_info["Monitored Folder"] = monitored_folder_info
    else:
        saved_folder = settings.get("monitored_folder", "").strip()
        if saved_folder:
            folder_info, folder_err = scan_folder_hashes(saved_folder)
            if folder_err:
                flash(f"System baseline saved, but monitored folder could not be included: {folder_err}", "warning")
                current_info["Monitored Folder"] = None
            else:
                current_info["Monitored Folder"] = folder_info
        else:
            current_info["Monitored Folder"] = None

    save_baseline(current_info, BASELINE_FILE)

    # Clear old drift alert & cached scan since the user just created a fresh baseline
    settings["active_alert"] = None
    save_settings(settings)
    clear_latest_scan()


def _apply_selected_file(raw_path):
    """
    Validates a single file path, saves it in settings.json, and updates baseline.json
    if a valid baseline already exists.
    """
    file_info, error_msg = validate_file_path(raw_path)
    if error_msg:
        flash(error_msg, "danger")
        return

    settings = load_settings()
    settings["monitored_file_path"] = file_info["path"]
    settings["monitored_files"] = []
    save_settings(settings)

    baseline_data, error_code = load_baseline(BASELINE_FILE)
    if baseline_data is not None and error_code is None:
        baseline_data["Monitored File"] = file_info
        baseline_data["Monitored Files"] = None
        save_baseline(baseline_data, BASELINE_FILE)
        settings["active_alert"] = None
        save_settings(settings)
        clear_latest_scan()
        flash(f"Monitored file saved to baseline: {file_info['path']} (SHA-256 recorded).", "success")
    else:
        flash(f"Selected file verified: {file_info['path']}. Now click 'Create Baseline' to save the full baseline.", "success")


def _apply_selected_files(raw_paths):
    """
    Validates one or multiple selected files (e.g., 4 files), saves their paths,
    and records all their SHA-256 hashes into baseline.json if a baseline exists.
    """
    if len(raw_paths) == 1:
        _apply_selected_file(raw_paths[0])
        return

    valid_files = []
    for p in raw_paths:
        f_info, err = validate_file_path(p)
        if err:
            flash(err, "danger")
            return
        valid_files.append(f_info)

    settings = load_settings()
    settings["monitored_file_path"] = ""
    settings["monitored_files"] = [f["path"] for f in valid_files]
    save_settings(settings)

    baseline_data, error_code = load_baseline(BASELINE_FILE)
    if baseline_data is not None and error_code is None:
        baseline_data["Monitored File"] = None
        baseline_data["Monitored Files"] = valid_files
        save_baseline(baseline_data, BASELINE_FILE)
        settings["active_alert"] = None
        save_settings(settings)
        clear_latest_scan()
        flash(f"Saved {len(valid_files)} monitored files to baseline (SHA-256 hashes recorded).", "success")
    else:
        flash(f"Verified {len(valid_files)} files. Now click 'Create Baseline' to save the full baseline.", "success")


def _apply_selected_folder(raw_folder_path):
    """
    Validates a folder path, computes SHA-256 hashes for every file inside it,
    saves the folder path to settings.json, and updates baseline.json if present.
    """
    folder_info, error_msg = scan_folder_hashes(raw_folder_path)
    if error_msg:
        flash(error_msg, "danger")
        return

    settings = load_settings()
    settings["monitored_folder"] = folder_info["folder_path"]
    save_settings(settings)

    file_count = len(folder_info["files"])
    baseline_data, error_code = load_baseline(BASELINE_FILE)
    if baseline_data is not None and error_code is None:
        baseline_data["Monitored Folder"] = folder_info
        save_baseline(baseline_data, BASELINE_FILE)
        settings["active_alert"] = None
        save_settings(settings)
        clear_latest_scan()
        flash(
            f"Monitored folder saved to baseline: {folder_info['folder_path']} "
            f"({file_count} file(s) hashed with SHA-256).",
            "success"
        )
    else:
        flash(
            f"Folder verified: {folder_info['folder_path']} ({file_count} file(s)). "
            "Now click 'Create Baseline' to save the full baseline.",
            "success"
        )


@app.route("/create-baseline", methods=["POST"])
def create_baseline():
    """
    Collects the current endpoint configuration, includes any monitored file(s)
    or folder hashes if configured, and writes everything to baseline.json.
    """
    try:
        _save_full_baseline()
        flash("Baseline configuration created and saved to baseline.json successfully!", "success")
    except Exception as err:
        flash(f"Error creating baseline: {err}", "danger")

    return redirect(url_for("index"))


@app.route("/create-baseline-with-file", methods=["POST"])
def create_baseline_with_file():
    """
    Opens the native Windows File Manager popup so the user can pick 1 or multiple
    files, then immediately saves the full baseline (system settings + file hashes).
    """
    selected_paths, dialog_error = open_native_files_dialog()
    if dialog_error == "CANCELLED":
        flash("Baseline creation cancelled because no file was selected.", "info")
        return redirect(url_for("index"))
    if dialog_error:
        flash(dialog_error, "warning")
        return redirect(url_for("index"))

    validated = []
    for p in selected_paths:
        f_info, validation_error = validate_file_path(p)
        if validation_error:
            flash(validation_error, "danger")
            return redirect(url_for("index"))
        validated.append(f_info)

    try:
        settings = load_settings()
        if len(validated) == 1:
            settings["monitored_file_path"] = validated[0]["path"]
            settings["monitored_files"] = []
            save_settings(settings)
            _save_full_baseline(monitored_file_info=validated[0])
            flash(f"Baseline created with monitored file: {validated[0]['path']} (SHA-256 recorded)!", "success")
        else:
            settings["monitored_file_path"] = ""
            settings["monitored_files"] = [f["path"] for f in validated]
            save_settings(settings)
            _save_full_baseline(monitored_files_list=validated)
            flash(f"Baseline created with {len(validated)} monitored files (SHA-256 hashes recorded)!", "success")
    except Exception as err:
        flash(f"Error creating baseline: {err}", "danger")

    return redirect(url_for("index"))


@app.route("/create-baseline-with-folder", methods=["POST"])
def create_baseline_with_folder():
    """
    Opens the native Windows Folder Picker popup so the user can choose a folder
    (e.g., containing 4 files) and immediately save the full baseline.
    """
    selected_folder, dialog_error = open_native_folder_dialog()
    if dialog_error == "CANCELLED":
        flash("Baseline creation cancelled because no folder was selected.", "info")
        return redirect(url_for("index"))
    if dialog_error:
        flash(dialog_error, "warning")
        return redirect(url_for("index"))

    folder_info, folder_err = scan_folder_hashes(selected_folder)
    if folder_err:
        flash(folder_err, "danger")
        return redirect(url_for("index"))

    try:
        settings = load_settings()
        settings["monitored_folder"] = folder_info["folder_path"]
        save_settings(settings)

        _save_full_baseline(monitored_folder_info=folder_info)
        flash(
            f"Baseline created with monitored folder: {folder_info['folder_path']} "
            f"({len(folder_info['files'])} file(s) hashed with SHA-256)!",
            "success"
        )
    except Exception as err:
        flash(f"Error creating baseline: {err}", "danger")

    return redirect(url_for("index"))


@app.route("/scan", methods=["POST"])
def scan():
    """Performs a manual endpoint scan without modifying baseline.json."""
    scan_outcome = run_drift_scan(scan_type="Manual")

    # Always show the real baseline card details when available
    real_baseline, _, real_time, _ = get_real_baseline_status()
    shown_baseline = real_baseline or scan_outcome["baseline_data"]
    shown_time = real_time if real_baseline else "N/A"

    context = build_dashboard_context(
        baseline_status=scan_outcome["baseline_status"],
        baseline_time=shown_time,
        baseline_data=shown_baseline,
        scan_results=scan_outcome["scan_results"],
        overall_status=scan_outcome["overall_status"],
        drift_count=scan_outcome["drift_count"],
        current_data=scan_outcome["current_data"],
        error_message=scan_outcome["error_message"]
    )
    return render_template("index.html", **context)


@app.route("/auto-scan", methods=["POST"])
def configure_auto_scan():
    """Saves automatic scan settings (enabled/disabled, real-time 5s watch, Windows popup, or minute interval)."""
    enabled = request.form.get("auto_scan_enabled") == "on"
    realtime = request.form.get("realtime_watch") == "on"
    win_notif = request.form.get("windows_notifications_enabled") == "on"
    raw_interval = request.form.get("scan_interval_minutes", "1").strip()

    try:
        interval = int(raw_interval)
        if interval < 1 or interval > 1440:
            flash("Please choose a scan interval between 1 and 1440 minutes.", "warning")
            return redirect(url_for("index"))
    except ValueError:
        flash("Scan interval must be a whole number of minutes (for example: 1, 5, or 10).", "warning")
        return redirect(url_for("index"))

    settings = load_settings()
    settings["auto_scan_enabled"] = enabled
    settings["realtime_watch"] = realtime
    settings["windows_notifications_enabled"] = win_notif
    settings["scan_interval_minutes"] = interval
    save_settings(settings)

    if enabled:
        start_auto_scanner()
        if realtime:
            flash("Automatic real-time monitoring enabled (checking every 5 seconds).", "success")
        else:
            flash(f"Automatic scanning enabled (every {interval} minute(s)).", "success")
    else:
        flash("Automatic scanning disabled. Manual scanning remains available.", "info")

    return redirect(url_for("index"))


@app.route("/test-alert", methods=["POST"])
def test_windows_alert():
    """Triggers a sample Windows popup dialog + sound so you can test alerts anytime."""
    sent = send_windows_notification(
        "Drift is Detected! (Test)",
        "Drift is detected!\n\nThis is a test popup alert. Any file or system change will show this popup automatically."
    )
    if sent:
        flash("Test Windows popup & sound alert opened on your screen!", "info")
    else:
        flash("Windows desktop popup was skipped (only active on a live Windows desktop session).", "warning")
    return redirect(url_for("index"))


@app.route("/browse-file", methods=["POST"])
def browse_monitored_file():
    """
    Opens the native Windows File Explorer popup so the user can browse and
    choose 1 or multiple files (e.g., 4 files) without typing paths manually.
    """
    selected_paths, dialog_error = open_native_files_dialog()
    if dialog_error == "CANCELLED":
        flash("File selection cancelled.", "info")
        return redirect(url_for("index"))
    if dialog_error:
        flash(dialog_error, "warning")
        return redirect(url_for("index"))

    _apply_selected_files(selected_paths)
    return redirect(url_for("index"))


@app.route("/browse-folder", methods=["POST"])
def browse_monitored_folder():
    """
    Opens the native Windows Folder Picker popup so the user can select a folder
    to monitor all files inside it (detects added, missing, and modified files).
    """
    selected_folder, dialog_error = open_native_folder_dialog()
    if dialog_error == "CANCELLED":
        flash("Folder selection cancelled.", "info")
        return redirect(url_for("index"))
    if dialog_error:
        flash(dialog_error, "warning")
        return redirect(url_for("index"))

    _apply_selected_folder(selected_folder)
    return redirect(url_for("index"))


@app.route("/select-file", methods=["POST"])
def select_monitored_file():
    """
    Saves or clears selected file(s) to monitor for integrity changes.
    Stores only path(s) and SHA-256 hash(es)—never file contents.
    """
    action = request.form.get("action", "save")
    settings = load_settings()

    if action == "clear":
        settings["monitored_file_path"] = ""
        settings["monitored_files"] = []
        save_settings(settings)

        baseline_data, error_code = load_baseline(BASELINE_FILE)
        if baseline_data is not None and error_code is None:
            baseline_data["Monitored File"] = None
            baseline_data["Monitored Files"] = None
            save_baseline(baseline_data, BASELINE_FILE)

        flash("Selected-file monitoring cleared.", "info")
        return redirect(url_for("index"))

    raw_path = request.form.get("monitored_file_path", "")
    _apply_selected_file(raw_path)
    return redirect(url_for("index"))


@app.route("/select-folder", methods=["POST"])
def select_monitored_folder():
    """Saves or clears a monitored folder path."""
    action = request.form.get("action", "save")
    settings = load_settings()

    if action == "clear":
        settings["monitored_folder"] = ""
        save_settings(settings)

        baseline_data, error_code = load_baseline(BASELINE_FILE)
        if baseline_data is not None and error_code is None:
            baseline_data["Monitored Folder"] = None
            save_baseline(baseline_data, BASELINE_FILE)

        flash("Monitored folder cleared.", "info")
        return redirect(url_for("index"))

    raw_folder = request.form.get("monitored_folder", "")
    _apply_selected_folder(raw_folder)
    return redirect(url_for("index"))


@app.route("/dismiss-alert", methods=["POST"])
def dismiss_alert():
    """Dismisses the current in-app change notification alert."""
    settings = load_settings()
    settings["active_alert"] = None
    save_settings(settings)
    return redirect(url_for("index"))


@app.route("/simulate-drift", methods=["POST"])
def simulate_drift():
    """
    SAFE VIVA / DEMO MODE:
    Never modifies the real baseline.json file!
    Instead, creates a temporary simulated_baseline.json copy with altered
    values so 'Scan Endpoint' demonstrates DRIFT DETECTED safely.
    """
    baseline_data, error_code = load_baseline(BASELINE_FILE)
    if error_code == "NOT_FOUND":
        flash("Create a baseline first before simulating drift!", "warning")
        return redirect(url_for("index"))
    if error_code in ("MALFORMED", "INCOMPLETE"):
        flash("Your baseline.json is damaged or incomplete. Click 'Create Baseline' first.", "warning")
        return redirect(url_for("index"))

    try:
        simulated = json.loads(json.dumps(baseline_data))
        simulated["OS Version"] = "10.0.19045-SimulatedOldBuild"

        if isinstance(simulated.get("Local User Accounts"), list):
            simulated["Local User Accounts"].append("demo_unauthorized_user")

        if isinstance(simulated.get("Monitored File"), dict):
            simulated["Monitored File"]["sha256"] = "0" * 64

        if isinstance(simulated.get("Monitored Files"), list) and simulated["Monitored Files"]:
            simulated["Monitored Files"][0]["sha256"] = "0" * 64

        if isinstance(simulated.get("Monitored Folder"), dict):
            folder_files = simulated["Monitored Folder"].get("files", {})
            if folder_files:
                first_name = next(iter(folder_files))
                folder_files[first_name] = "0" * 64

        save_baseline(simulated, SIMULATED_BASELINE_FILE)
        flash(
            "Demo Drift Mode activated using a temporary simulated baseline! "
            "Your real baseline.json is safe and untouched. Click 'Scan Endpoint' to see the drift.",
            "info"
        )
    except Exception as err:
        flash(f"Simulation error: {err}", "danger")

    return redirect(url_for("index"))


@app.route("/reset-demo", methods=["POST"])
def reset_demo():
    """
    Clears temporary demo mode data (simulated_baseline.json) and any active demo alert
    without touching the real baseline.json file.
    """
    with _file_lock:
        if os.path.exists(SIMULATED_BASELINE_FILE):
            os.remove(SIMULATED_BASELINE_FILE)

    settings = load_settings()
    if settings.get("active_alert") and settings["active_alert"].get("is_demo"):
        settings["active_alert"] = None
        save_settings(settings)

    clear_latest_scan()
    flash("Demo data cleared! Scans are back to using your real baseline.json.", "success")
    return redirect(url_for("index"))


@app.route("/clear-history", methods=["POST"])
def clear_scan_history():
    """Clears recent scan history entries from the dashboard."""
    clear_history()
    flash("Scan history cleared.", "info")
    return redirect(url_for("index"))


# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    # Start the single background auto-scanner thread (waits until enabled)
    start_auto_scanner()

    # Do NOT run Flask in debug mode by default for better reliability & security.
    # To enable debug mode manually for troubleshooting, set FLASK_DEBUG=true.
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

    print("=" * 60)
    print(" Endpoint Drift Detection System")
    print(" Server running locally at: http://127.0.0.1:5000")
    print(f" Debug Mode: {'ON' if debug_mode else 'OFF (Production-safe default)'}")
    print(" Press CTRL+C to stop the server")
    print("=" * 60)
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
