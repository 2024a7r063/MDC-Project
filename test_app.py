"""
Automated Verification Suite for Endpoint Drift Detection System
Covers original baseline/scan scenarios plus all new v2.0 features:
- Automatic scanning settings & single-thread duplicate prevention
- In-app change notifications (shown on drift, suppressed when unchanged)
- Selected-file monitoring (SHA-256 hash, path validation, change/removal detection)
- Scan & change history logging
- Protected baseline during Demo Mode & Reset Demo Data
- Incomplete/malformed baseline handling & secure defaults (debug=False)
"""

import os
import json
import tempfile
import unittest
from unittest.mock import patch
import app as drift_app
from app import (
    app,
    MONITORED_FIELDS,
    load_history,
    run_drift_scan,
    start_auto_scanner,
    send_windows_notification,
)


class TestEndpointDriftSystem(unittest.TestCase):

    def setUp(self):
        app.testing = True
        self.client = app.test_client()
        self.test_dir = tempfile.TemporaryDirectory()
        self._orig_paths = (
            drift_app.BASELINE_FILE,
            drift_app.SIMULATED_BASELINE_FILE,
            drift_app.SETTINGS_FILE,
            drift_app.HISTORY_FILE,
            drift_app.LATEST_SCAN_FILE,
        )
        drift_app.BASELINE_FILE = os.path.join(self.test_dir.name, "baseline.json")
        drift_app.SIMULATED_BASELINE_FILE = os.path.join(self.test_dir.name, "simulated_baseline.json")
        drift_app.SETTINGS_FILE = os.path.join(self.test_dir.name, "settings.json")
        drift_app.HISTORY_FILE = os.path.join(self.test_dir.name, "history.json")
        drift_app.LATEST_SCAN_FILE = os.path.join(self.test_dir.name, "latest_scan.json")

    def tearDown(self):
        (
            drift_app.BASELINE_FILE,
            drift_app.SIMULATED_BASELINE_FILE,
            drift_app.SETTINGS_FILE,
            drift_app.HISTORY_FILE,
            drift_app.LATEST_SCAN_FILE,
        ) = self._orig_paths
        self.test_dir.cleanup()

    def test_01_start_without_baseline(self):
        """Scenario 1: Dashboard loads properly when no baseline exists."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        content = response.data.decode("utf-8")
        self.assertIn("Endpoint Drift Detection System", content)
        self.assertIn("Not Found", content)
        self.assertIn("No Baseline Established Yet", content)

    def test_02_create_baseline_successfully(self):
        """Scenario 2: Create a baseline and verify baseline.json is created."""
        response = self.client.post("/create-baseline", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(os.path.exists(drift_app.BASELINE_FILE))

        with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)

        for field in MONITORED_FIELDS:
            self.assertIn(field, data)
            self.assertTrue(data[field], f"Field '{field}' should not be empty")

        content = response.data.decode("utf-8")
        self.assertIn("Active Baseline Available", content)

    def test_03_scan_immediately_no_drift_and_no_alert(self):
        """Scenario 3: Scan immediately after baseline creation -> NO DRIFT and no drift alert."""
        self.client.post("/create-baseline", follow_redirects=True)

        response = self.client.post("/scan")
        self.assertEqual(response.status_code, 200)
        content = response.data.decode("utf-8")
        self.assertIn("NO DRIFT", content)
        self.assertNotIn("DRIFT DETECTED", content)
        self.assertNotIn("Change Notification:", content)

    def test_04_modify_baseline_value(self):
        """Scenario 4: Change a monitored value in baseline."""
        self.client.post("/create-baseline", follow_redirects=True)
        with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["OS Version"] = "99.0.0-CustomTamperedVersion"
        with open(drift_app.BASELINE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)

        with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
            reloaded = json.load(f)
        self.assertEqual(reloaded["OS Version"], "99.0.0-CustomTamperedVersion")

    def test_05_scan_reports_drift_and_notification(self):
        """Scenario 5: Scan detects modified fields and shows clear in-app alert."""
        self.client.post("/create-baseline", follow_redirects=True)
        with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["Hostname"] = "TAMPERED-HOST-XYZ"
        data["OS Version"] = "99.0.0-Tampered"
        with open(drift_app.BASELINE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)

        response = self.client.post("/scan")
        self.assertEqual(response.status_code, 200)
        content = response.data.decode("utf-8")
        self.assertIn("DRIFT DETECTED", content)
        self.assertIn("TAMPERED-HOST-XYZ", content)
        self.assertIn("99.0.0-Tampered", content)
        self.assertIn("Change Notification:", content)
        self.assertIn("Hostname", content)

    def test_05b_simulate_drift_protects_real_baseline_and_resets(self):
        """Scenario 5b: Demo mode uses simulated_baseline.json and never overwrites baseline.json."""
        self.client.post("/create-baseline", follow_redirects=True)
        with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
            original_baseline = f.read()

        sim_response = self.client.post("/simulate-drift", follow_redirects=True)
        self.assertEqual(sim_response.status_code, 200)
        self.assertTrue(os.path.exists(drift_app.SIMULATED_BASELINE_FILE))

        # Verify real baseline.json is completely unchanged
        with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), original_baseline)

        scan_response = self.client.post("/scan")
        content = scan_response.data.decode("utf-8")
        self.assertIn("DRIFT DETECTED", content)
        self.assertIn("10.0.19045-SimulatedOldBuild", content)

        # Reset demo data and verify real baseline is used again
        reset_response = self.client.post("/reset-demo", follow_redirects=True)
        self.assertEqual(reset_response.status_code, 200)
        self.assertFalse(os.path.exists(drift_app.SIMULATED_BASELINE_FILE))

        clean_scan = self.client.post("/scan")
        self.assertIn("NO DRIFT", clean_scan.data.decode("utf-8"))

    def test_06_missing_malformed_and_incomplete_baseline(self):
        """Scenario 6: Verify graceful handling of missing, malformed, or incomplete baselines."""
        # A: Missing baseline
        if os.path.exists(drift_app.BASELINE_FILE):
            os.remove(drift_app.BASELINE_FILE)
        response = self.client.post("/scan")
        self.assertIn("BASELINE NOT FOUND", response.data.decode("utf-8"))

        # B: Malformed JSON
        with open(drift_app.BASELINE_FILE, "w", encoding="utf-8") as f:
            f.write("INVALID_CORRUPTED_JSON{{{[[[")
        response = self.client.post("/scan")
        content = response.data.decode("utf-8")
        self.assertIn("SCAN ERROR", content)
        self.assertIn("corrupted", content)

        # C: Incomplete baseline JSON (valid JSON, missing required fields)
        with open(drift_app.BASELINE_FILE, "w", encoding="utf-8") as f:
            json.dump({"Hostname": "ONLY-ONE-FIELD"}, f)
        response = self.client.post("/scan")
        content = response.data.decode("utf-8")
        self.assertIn("SCAN ERROR", content)
        self.assertIn("incomplete", content)

    def test_07_persistence_after_app_restart(self):
        """Scenario 7: Baseline persists across sessions."""
        self.client.post("/create-baseline", follow_redirects=True)
        fresh_client = app.test_client()
        response = fresh_client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Active Baseline Available", response.data.decode("utf-8"))

    def test_08_selected_file_monitoring_hash_change_and_removal(self):
        """Feature 3: Monitor a file via SHA-256 without storing contents; detect change & removal."""
        with tempfile.TemporaryDirectory() as tmpdir:
            sample_file = os.path.join(tmpdir, "secret_config.txt")
            secret_marker = "DO_NOT_STORE_THIS_CONTENT_IN_BASELINE"
            with open(sample_file, "w", encoding="utf-8") as f:
                f.write(secret_marker)

            # Create baseline first, then select the file
            self.client.post("/create-baseline", follow_redirects=True)
            res = self.client.post(
                "/select-file",
                data={"action": "save", "monitored_file_path": sample_file},
                follow_redirects=True,
            )
            self.assertEqual(res.status_code, 200)
            self.assertIn("Monitored file saved to baseline", res.data.decode("utf-8"))

            # Verify baseline.json stores path and sha256, NEVER file contents
            with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
                raw_baseline = f.read()
            self.assertNotIn(secret_marker, raw_baseline)
            baseline_data = json.loads(raw_baseline)
            self.assertEqual(baseline_data["Monitored File"]["path"], os.path.abspath(sample_file))
            self.assertEqual(len(baseline_data["Monitored File"]["sha256"]), 64)

            # Scan immediately -> NO DRIFT
            clean = self.client.post("/scan")
            self.assertIn("NO DRIFT", clean.data.decode("utf-8"))

            # Modify file content -> DRIFT DETECTED
            with open(sample_file, "w", encoding="utf-8") as f:
                f.write("MODIFIED_CONTENT")
            changed = self.client.post("/scan").data.decode("utf-8")
            self.assertIn("DRIFT DETECTED", changed)
            self.assertIn("File contents changed", changed)

            # Remove file -> DRIFT DETECTED (missing/removed)
            os.remove(sample_file)
            removed = self.client.post("/scan").data.decode("utf-8")
            self.assertIn("DRIFT DETECTED", removed)
            self.assertIn("removed or moved", removed)

            # Invalid path validation
            bad = self.client.post(
                "/select-file",
                data={"action": "save", "monitored_file_path": os.path.join(tmpdir, "does_not_exist.txt")},
                follow_redirects=True,
            )
            self.assertIn("File not found", bad.data.decode("utf-8"))

            # Folder path validation
            folder_res = self.client.post(
                "/select-file",
                data={"action": "save", "monitored_file_path": tmpdir},
                follow_redirects=True,
            )
            self.assertIn("folder, not a file", folder_res.data.decode("utf-8"))

    def test_09_auto_scan_settings_and_no_duplicate_threads(self):
        """Feature 1: Auto-scan configuration works and does not start duplicate threads."""
        res = self.client.post(
            "/auto-scan",
            data={"auto_scan_enabled": "on", "scan_interval_minutes": "2"},
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("Automatic scanning enabled (every 2 minute(s))", res.data.decode("utf-8"))

        # Call start_auto_scanner multiple times and verify only one thread object exists
        start_auto_scanner()
        first_thread = drift_app._scanner_thread
        start_auto_scanner()
        second_thread = drift_app._scanner_thread
        self.assertIsNotNone(first_thread)
        self.assertIs(first_thread, second_thread)
        self.assertTrue(first_thread.is_alive())

        # Invalid interval rejected cleanly
        bad_interval = self.client.post(
            "/auto-scan",
            data={"auto_scan_enabled": "on", "scan_interval_minutes": "0"},
            follow_redirects=True,
        )
        self.assertIn("between 1 and 1440 minutes", bad_interval.data.decode("utf-8"))

        # Disable auto-scan and stop test thread cleanly
        off = self.client.post(
            "/auto-scan",
            data={"scan_interval_minutes": "5"},
            follow_redirects=True,
        )
        self.assertIn("Automatic scanning disabled", off.data.decode("utf-8"))
        drift_app._stop_event.set()
        first_thread.join(timeout=2)

    def test_10_history_and_notifications_behavior(self):
        """Feature 2 & 4: History records every scan; notifications only appear on drift."""
        self.client.post("/create-baseline", follow_redirects=True)

        # Automatic scan with no drift -> history recorded, no notification created
        outcome = run_drift_scan(scan_type="Automatic")
        self.assertEqual(outcome["overall_status"], "NO DRIFT")
        dash = self.client.get("/").data.decode("utf-8")
        self.assertIn("Automatic", dash)
        self.assertNotIn("Change Notification:", dash)

        # Introduce drift and run Automatic scan -> history + notification created
        with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["OS Version"] = "0.0.0-AutoScanDrift"
        with open(drift_app.BASELINE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)

        outcome_drift = run_drift_scan(scan_type="Automatic")
        self.assertEqual(outcome_drift["overall_status"], "DRIFT DETECTED")
        dash_drift = self.client.get("/").data.decode("utf-8")
        self.assertIn("Change Notification:", dash_drift)
        self.assertIn("OS Version", dash_drift)

        # Dismiss alert
        dismissed = self.client.post("/dismiss-alert", follow_redirects=True).data.decode("utf-8")
        self.assertNotIn("Change Notification:", dismissed)

    def test_11_security_defaults(self):
        """Feature 6: Debug mode is disabled by default."""
        self.assertFalse(app.debug)
        self.assertTrue(bool(app.secret_key))

    def test_12_native_file_manager_picker_routes(self):
        """Native File Manager picker routes handle single, multi-file, folder, and cancellation cleanly."""
        with tempfile.TemporaryDirectory() as tmpdir:
            picked_files = []
            for i in range(1, 5):
                fpath = os.path.join(tmpdir, f"file{i}.txt")
                with open(fpath, "w", encoding="utf-8") as f:
                    f.write(f"content-{i}")
                picked_files.append(fpath)

            # Case 1: Pick single file & create baseline
            with patch("app.open_native_files_dialog", return_value=([picked_files[0]], None)):
                res = self.client.post("/create-baseline-with-file", follow_redirects=True)
                self.assertEqual(res.status_code, 200)
                self.assertIn("Baseline created with monitored file", res.data.decode("utf-8"))

            with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            self.assertEqual(saved["Monitored File"]["path"], os.path.abspath(picked_files[0]))

            # Case 2: Pick 4 files & create baseline
            with patch("app.open_native_files_dialog", return_value=(picked_files, None)):
                res_multi = self.client.post("/create-baseline-with-file", follow_redirects=True)
                self.assertIn("4 monitored files", res_multi.data.decode("utf-8"))

            # Modify 1 of the 4 files -> DRIFT DETECTED
            with open(picked_files[2], "w", encoding="utf-8") as f:
                f.write("TAMPERED_FILE_3")
            scan_multi = self.client.post("/scan").data.decode("utf-8")
            self.assertIn("DRIFT DETECTED", scan_multi)
            self.assertIn("file3.txt", scan_multi)

            # Case 3: User cancels File Manager popup
            with patch("app.open_native_files_dialog", return_value=(None, "CANCELLED")):
                res_cancel = self.client.post("/browse-file", follow_redirects=True)
                self.assertIn("File selection cancelled", res_cancel.data.decode("utf-8"))

                res_base_cancel = self.client.post("/create-baseline-with-file", follow_redirects=True)
                self.assertIn("Baseline creation cancelled", res_base_cancel.data.decode("utf-8"))

    def test_13_folder_monitoring_4_files_added_missing_modified_autoscan(self):
        """Folder monitoring with 4 files detects modified, missing, and added files during auto-scan."""
        with tempfile.TemporaryDirectory() as folder:
            files = {}
            for i in range(1, 5):
                fpath = os.path.join(folder, f"doc{i}.txt")
                with open(fpath, "w", encoding="utf-8") as f:
                    f.write(f"SECRET_TEXT_{i}")
                files[f"doc{i}.txt"] = fpath

            # Pick folder and create baseline in one click
            with patch("app.open_native_folder_dialog", return_value=(folder, None)):
                res = self.client.post("/create-baseline-with-folder", follow_redirects=True)
                self.assertEqual(res.status_code, 200)
                self.assertIn("4 file(s) hashed with SHA-256", res.data.decode("utf-8"))

            # Confirm file contents are NOT stored in baseline.json
            with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
                raw = f.read()
            self.assertNotIn("SECRET_TEXT_1", raw)

            # 1. Clean automatic scan -> NO DRIFT
            clean = run_drift_scan(scan_type="Automatic")
            self.assertEqual(clean["overall_status"], "NO DRIFT")

            # 2. Modify 1 file -> Automatic scan detects DRIFT
            with open(files["doc2.txt"], "w", encoding="utf-8") as f:
                f.write("CHANGED_CONTENT")
            mod_scan = run_drift_scan(scan_type="Automatic")
            self.assertEqual(mod_scan["overall_status"], "DRIFT DETECTED")
            self.assertIn("doc2.txt", mod_scan["scan_results"][-3]["field"])

            # 3. Delete 1 file (doc3.txt) + Add 1 new file (extra5.txt) -> Automatic scan detects both!
            os.remove(files["doc3.txt"])
            with open(os.path.join(folder, "extra5.txt"), "w", encoding="utf-8") as f:
                f.write("NEW_UNEXPECTED_FILE")

            combo_scan = run_drift_scan(scan_type="Automatic")
            self.assertEqual(combo_scan["overall_status"], "DRIFT DETECTED")
            dash = self.client.get("/").data.decode("utf-8")
            self.assertIn("Change Notification:", dash)
            self.assertIn("doc2.txt", dash)
            self.assertIn("doc3.txt", dash)
            self.assertIn("extra5.txt", dash)

    def test_14_realtime_auto_scan_and_live_status_without_manual_scan(self):
        """Real-time mode updates dashboard and /api/live-status automatically without manual scan."""
        with tempfile.TemporaryDirectory() as folder:
            sample = os.path.join(folder, "watched.txt")
            with open(sample, "w", encoding="utf-8") as f:
                f.write("original")

            with patch("app.open_native_folder_dialog", return_value=(folder, None)):
                self.client.post("/create-baseline-with-folder", follow_redirects=True)

            # Enable real-time watch mode
            res = self.client.post(
                "/auto-scan",
                data={"auto_scan_enabled": "on", "realtime_watch": "on", "scan_interval_minutes": "1"},
                follow_redirects=True,
            )
            self.assertIn("checking every 5 seconds", res.data.decode("utf-8"))

            # First clean automatic scan logs once; second identical clean scan avoids flooding history
            run_drift_scan(scan_type="Automatic")
            run_drift_scan(scan_type="Automatic")
            self.assertEqual(len(load_history()), 1)

            # Modify file on disk -> automatic scan runs -> GET / shows DRIFT DETECTED without POST /scan
            with open(sample, "w", encoding="utf-8") as f:
                f.write("modified-by-user")
            run_drift_scan(scan_type="Automatic")

            live = json.loads(self.client.get("/api/live-status").data.decode("utf-8"))
            self.assertEqual(live["overall_status"], "DRIFT DETECTED")
            self.assertEqual(live["drift_count"], 1)
            self.assertTrue(live["has_alert"])

            home_html = self.client.get("/").data.decode("utf-8")
            self.assertIn("DRIFT DETECTED", home_html)
            self.assertIn("watched.txt", home_html)
            self.assertIn("Change Notification:", home_html)

    def test_15_windows_desktop_notification_on_drift_only(self):
        """Windows desktop notification fires only when drift is detected and enabled."""
        self.client.post("/create-baseline", follow_redirects=True)

        # No drift -> Windows notification must NOT fire
        with patch("app.send_windows_notification") as mock_notify:
            run_drift_scan(scan_type="Automatic")
            mock_notify.assert_not_called()

        # Introduce drift -> Windows notification MUST fire once
        with open(drift_app.BASELINE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["OS Version"] = "0.0.0-PopupTest"
        with open(drift_app.BASELINE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)

        with patch("app.send_windows_notification") as mock_notify:
            run_drift_scan(scan_type="Automatic")
            mock_notify.assert_called_once()

            # Repeated identical auto-scan does not spam Windows popups
            run_drift_scan(scan_type="Automatic")
            mock_notify.assert_called_once()

        # Test actual send_windows_notification helper with mocked Popen and winsound
        with patch("subprocess.Popen") as mock_popen, patch("winsound.MessageBeep") as mock_beep:
            sent = send_windows_notification("Drift is Detected!", "Drift is detected!", force=True)
            self.assertTrue(sent)
            mock_beep.assert_called_once()
            popup_calls = [
                c for c in mock_popen.call_args_list
                if any("messagebox.showwarning" in str(arg) for arg in c[0][0])
            ]
            self.assertEqual(len(popup_calls), 1)


if __name__ == "__main__":
    print("Executing complete v2.0 test suite for Endpoint Drift Detection System...")
    unittest.main()
