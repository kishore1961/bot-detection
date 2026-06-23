"""
Result Storage System - Multi-Process Safe
Stores every run organized by website with timestamps.
Thread-safe and process-safe for concurrent CLI usage.
"""

import os
import json
import time
import hashlib
import tempfile
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse
from contextlib import contextmanager


class ResultStore:
    """
    Stores scan results organized by website.
    
    SAFE FOR CONCURRENT USE - Run multiple terminals without conflicts!
    
    Structure:
        results/
        ├── {domain}/
        │   ├── runs/
        │   │   └── {timestamp}_{mode}_{pid}/
        │   │       ├── report.json
        │   │       ├── summary.txt
        │   │       ├── meta.json
        │   │       └── bypass_details.json (active only)
        │   ├── latest.json
        │   └── history.json
        └── _index.json
    """

    def __init__(self, base_dir="results", verbose=False, lock_timeout=30):
        self.base_dir = Path(base_dir)
        self.verbose = verbose
        self.lock_timeout = lock_timeout
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self._lock_dir = self.base_dir / ".locks"
        self._lock_dir.mkdir(parents=True, exist_ok=True)

    def _log(self, msg):
        if self.verbose:
            print(f"  [storage] {msg}")

    # ═══════════════════════════════════════════
    # CROSS-PLATFORM FILE LOCKING
    # ═══════════════════════════════════════════

    @contextmanager
    def _file_lock(self, lock_name):
        """
        Cross-platform file lock (works on Windows, Linux, Mac)
        
        Prevents race conditions when multiple terminals run simultaneously.
        """
        lock_file = self._lock_dir / f"{lock_name}.lock"
        lock_fd = None
        
        try:
            # Create/open lock file
            lock_fd = open(lock_file, 'w')
            
            # Try to acquire lock with timeout
            start_time = time.time()
            locked = False
            
            while not locked and (time.time() - start_time) < self.lock_timeout:
                try:
                    if os.name == 'nt':  # Windows
                        import msvcrt
                        msvcrt.locking(lock_fd.fileno(), msvcrt.LK_NBLCK, 1)
                        locked = True
                    else:  # Unix/Linux/Mac
                        import fcntl
                        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked = True
                    
                    if locked:
                        self._log(f"🔒 Lock acquired: {lock_name}")
                        
                except (IOError, OSError, BlockingIOError):
                    # Lock held by another process, wait a bit
                    if not locked and (time.time() - start_time) < self.lock_timeout:
                        time.sleep(0.1)
            
            if not locked:
                raise TimeoutError(
                    f"Could not acquire lock '{lock_name}' after {self.lock_timeout}s. "
                    f"Another terminal may be writing to the same domain."
                )
            
            yield
            
        finally:
            # Release lock
            if lock_fd:
                try:
                    if os.name == 'nt':
                        import msvcrt
                        msvcrt.locking(lock_fd.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
                    self._log(f"🔓 Lock released: {lock_name}")
                except:
                    pass
                lock_fd.close()

    # ═══════════════════════════════════════════
    # SAFE FILE OPERATIONS
    # ═══════════════════════════════════════════

    def _write_json(self, path, data):
        """Write JSON file atomically (prevents partial writes)"""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        
        # Write to temp file first, then atomic rename
        tmp_path = path.with_suffix(f".tmp.{os.getpid()}.{int(time.time()*1000)}")
        try:
            with open(tmp_path, "w") as f:
                json.dump(data, f, indent=2, default=str)
            
            # Atomic rename (replaces old file)
            tmp_path.replace(path)
        finally:
            # Clean up temp file if rename failed
            if tmp_path.exists():
                tmp_path.unlink()

    def _read_json(self, path):
        """Read JSON file"""
        with open(path, "r") as f:
            return json.load(f)

    # ═══════════════════════════════════════════
    # PUBLIC API
    # ═══════════════════════════════════════════

    def save(self, url, results, mode="passive"):
        """
        Save a scan result (MULTI-PROCESS SAFE).
        
        Can be called from multiple terminals simultaneously.
        
        Args:
            url: The target URL that was scanned
            results: The full results dict from orchestrator
            mode: "passive" or "active"
            
        Returns:
            dict with storage paths
        """
        domain = self._extract_domain(url)
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        
        # Add PID to make run_id unique across processes
        pid = os.getpid()
        run_id = f"{timestamp}_{mode}_pid{pid}"

        # Create directory structure
        domain_dir = self.base_dir / domain
        run_dir = domain_dir / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)

        self._log(f"Saving results to: {run_dir}")

        # ── 1. Save full report (no lock needed - unique folder) ──
        report_path = run_dir / "report.json"
        self._write_json(report_path, results)

        # ── 2. Save metadata ──
        meta = self._build_meta(url, domain, results, mode, timestamp, run_id)
        meta_path = run_dir / "meta.json"
        self._write_json(meta_path, meta)

        # ── 3. Save readable summary ──
        summary_path = run_dir / "summary.txt"
        summary_text = self._build_summary(results, meta)
        summary_path.write_text(summary_text)

        # ── 4. Save bypass details separately (active mode) ──
        bypass_path = None
        if mode == "active" and "bypass" in results:
            bypass_path = run_dir / "bypass_details.json"
            self._write_json(bypass_path, results["bypass"])

        # ── 5. Update latest.json (needs lock - shared file) ──
        latest_path = domain_dir / "latest.json"
        with self._file_lock(f"latest_{domain}"):
            self._write_json(latest_path, results)
        self._log(f"Updated latest.json")

        # ── 6. Update history.json (needs lock - shared file) ──
        self._update_history(domain_dir, meta)

        # ── 7. Update global index (needs lock - shared across all domains) ──
        self._update_global_index(domain, meta)

        # ── Print storage info ──
        print(f"\n  💾 Results saved:")
        print(f"     Directory: {run_dir}")
        print(f"     Report:    {report_path.name}")
        print(f"     Summary:   {summary_path.name}")
        if bypass_path:
            print(f"     Bypass:    {bypass_path.name}")
        print()

        return {
            "run_id": run_id,
            "domain": domain,
            "run_dir": str(run_dir),
            "report_path": str(report_path),
            "meta_path": str(meta_path),
            "summary_path": str(summary_path),
            "bypass_path": str(bypass_path) if bypass_path else None,
        }

    def get_history(self, url):
        """Get all past runs for a domain (SAFE)."""
        domain = self._extract_domain(url)
        history_path = self.base_dir / domain / "history.json"
        
        if history_path.exists():
            # Lock while reading to avoid reading during write
            with self._file_lock(f"history_{domain}"):
                return self._read_json(history_path)
        
        return {"domain": domain, "runs": []}

    def get_latest(self, url):
        """Get the latest scan result for a domain (SAFE)."""
        domain = self._extract_domain(url)
        latest_path = self.base_dir / domain / "latest.json"
        
        if latest_path.exists():
            with self._file_lock(f"latest_{domain}"):
                return self._read_json(latest_path)
        
        return None

    def get_run(self, url, run_id):
        """Get a specific run by ID (no lock needed - read-only)."""
        domain = self._extract_domain(url)
        report_path = self.base_dir / domain / "runs" / run_id / "report.json"
        
        if report_path.exists():
            return self._read_json(report_path)
        
        return None

    def list_sites(self):
        """List all sites that have been scanned (SAFE)."""
        index_path = self.base_dir / "_index.json"
        
        if index_path.exists():
            with self._file_lock("global_index"):
                return self._read_json(index_path)
        
        return {"sites": {}}

    def list_runs(self, url):
        """List all runs for a specific site."""
        domain = self._extract_domain(url)
        runs_dir = self.base_dir / domain / "runs"
        
        if not runs_dir.exists():
            return []

        runs = []
        for run_dir in sorted(runs_dir.iterdir()):
            if run_dir.is_dir():
                meta_path = run_dir / "meta.json"
                if meta_path.exists():
                    meta = self._read_json(meta_path)
                    runs.append(meta)
                else:
                    runs.append({
                        "run_id": run_dir.name,
                        "path": str(run_dir),
                    })
        
        return runs

    def compare_runs(self, url, run_id_1, run_id_2):
        """Compare two runs for the same site."""
        r1 = self.get_run(url, run_id_1)
        r2 = self.get_run(url, run_id_2)

        if not r1 or not r2:
            return {"error": "One or both runs not found"}

        return self._build_comparison(r1, r2, run_id_1, run_id_2)

    def rebuild_index(self):
        """
        Rebuild _index.json from filesystem (SAFE).
        Useful if index gets corrupted or for cleanup.
        """
        self._log("Rebuilding global index from filesystem...")
        
        with self._file_lock("global_index"):
            index = {"sites": {}, "total_scans": 0}
            
            for domain_dir in self.base_dir.iterdir():
                if not domain_dir.is_dir() or domain_dir.name.startswith("_") or domain_dir.name.startswith("."):
                    continue
                
                domain = domain_dir.name
                history_path = domain_dir / "history.json"
                
                if not history_path.exists():
                    self._log(f"Skipping {domain} (no history.json)")
                    continue
                
                # Lock domain history while reading
                with self._file_lock(f"history_{domain}"):
                    history = self._read_json(history_path)
                
                latest_path = domain_dir / "latest.json"
                latest_data = {}
                
                if latest_path.exists():
                    with self._file_lock(f"latest_{domain}"):
                        latest_full = self._read_json(latest_path)
                    
                    severity = latest_full.get("severity", {}).get("summary", {})
                    latest_data = {
                        "severity": severity.get("overall_severity"),
                        "score": severity.get("overall_score"),
                        "protection_level": severity.get("protection_level"),
                    }
                
                runs = history.get("runs", [])
                latest_run = runs[-1] if runs else {}
                
                index["sites"][domain] = {
                    "domain": domain,
                    "first_scan": history.get("first_scan"),
                    "last_scan": history.get("last_scan"),
                    "total_runs": history.get("total_runs", 0),
                    "latest": {
                        "run_id": latest_run.get("run_id"),
                        "mode": latest_run.get("mode"),
                        **latest_data,
                    },
                }
            
            index["total_scans"] = sum(s.get("total_runs", 0) for s in index["sites"].values())
            
            index_path = self.base_dir / "_index.json"
            self._write_json(index_path, index)
            
            self._log(f"✅ Index rebuilt: {len(index['sites'])} sites, {index['total_scans']} scans")
        
        return index

    # ═══════════════════════════════════════════
    # INTERNAL METHODS (WITH LOCKING)
    # ═══════════════════════════════════════════

    def _update_history(self, domain_dir, meta):
        """Update the history.json file for a domain (LOCKED)."""
        history_path = domain_dir / "history.json"
        domain = meta.get("domain")
        
        # Lock this domain's history file
        with self._file_lock(f"history_{domain}"):
            if history_path.exists():
                history = self._read_json(history_path)
            else:
                history = {
                    "domain": domain,
                    "first_scan": meta.get("timestamp_iso"),
                    "runs": [],
                }

            # Add this run
            run_entry = {
                "run_id": meta.get("run_id"),
                "timestamp": meta.get("timestamp"),
                "timestamp_iso": meta.get("timestamp_iso"),
                "mode": meta.get("mode"),
                "elapsed_seconds": meta.get("elapsed_seconds"),
                "severity": meta.get("severity_snapshot", {}).get("overall_severity"),
                "score": meta.get("severity_snapshot", {}).get("overall_score"),
                "protection_level": meta.get("severity_snapshot", {}).get("protection_level"),
                "detection_score": meta.get("detection_snapshot", {}).get("final_score"),
                "classification": meta.get("detection_snapshot", {}).get("classification"),
                "content_hash": meta.get("content_hash"),
            }

            if meta.get("bypass_snapshot"):
                run_entry["bypass_difficulty_proven"] = meta["bypass_snapshot"].get("overall_difficulty_proven")

            history["runs"].append(run_entry)
            history["last_scan"] = meta.get("timestamp_iso")
            history["total_runs"] = len(history["runs"])

            self._write_json(history_path, history)
            self._log(f"Updated history: {len(history['runs'])} total runs")

    def _update_global_index(self, domain, meta):
        """Update the global _index.json file (LOCKED)."""
        index_path = self.base_dir / "_index.json"
        
        # Global lock - all processes must wait for this
        with self._file_lock("global_index"):
            if index_path.exists():
                index = self._read_json(index_path)
            else:
                index = {"sites": {}, "total_scans": 0}

            if domain not in index["sites"]:
                index["sites"][domain] = {
                    "domain": domain,
                    "first_scan": meta.get("timestamp_iso"),
                    "total_runs": 0,
                    "latest": {},
                }

            site = index["sites"][domain]
            site["total_runs"] = site.get("total_runs", 0) + 1
            site["last_scan"] = meta.get("timestamp_iso")
            site["latest"] = {
                "run_id": meta.get("run_id"),
                "mode": meta.get("mode"),
                "severity": meta.get("severity_snapshot", {}).get("overall_severity"),
                "score": meta.get("severity_snapshot", {}).get("overall_score"),
                "protection_level": meta.get("severity_snapshot", {}).get("protection_level"),
            }

            index["total_scans"] = sum(s.get("total_runs", 0) for s in index["sites"].values())

            self._write_json(index_path, index)
            self._log(f"Updated global index: {len(index['sites'])} sites, {index['total_scans']} total scans")

    # ═══════════════════════════════════════════
    # HELPER METHODS (unchanged from original)
    # ═══════════════════════════════════════════

    def _extract_domain(self, url):
        """Extract clean domain name for folder naming."""
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path

        if ":" in domain:
            domain = domain.split(":")[0]

        if domain.startswith("www."):
            domain = domain[4:]

        domain = domain.strip("/").strip(".")
        domain = "".join(c if c.isalnum() or c in ".-_" else "_" for c in domain)

        return domain or "unknown"

    def _build_meta(self, url, domain, results, mode, timestamp, run_id):
        """Build metadata for a run."""
        meta_info = results.get("meta", {})
        severity = results.get("severity", {})
        summary = severity.get("summary", {})
        detection = results.get("detection", {})
        bypass = results.get("bypass", {})

        meta = {
            "run_id": run_id,
            "domain": domain,
            "url": url,
            "mode": mode,
            "timestamp": timestamp,
            "timestamp_iso": datetime.now().isoformat(),
            "timestamp_unix": int(time.time()),
            "elapsed_seconds": meta_info.get("elapsed_seconds", 0),
            "modules_run": meta_info.get("modules_run", []),

            "severity_snapshot": {
                "overall_severity": summary.get("overall_severity", "NONE"),
                "overall_score": summary.get("overall_score", 0),
                "protection_level": summary.get("protection_level", "NONE"),
                "bypass_difficulty_estimated": summary.get("bypass_difficulty", "TRIVIAL"),
                "active_layers": summary.get("active_layers", 0),
                "total_layers": summary.get("total_layers", 0),
                "strongest_layer": summary.get("strongest_layer"),
                "weakest_layer": summary.get("weakest_layer"),
            },

            "detection_snapshot": {
                "final_score": detection.get("final_score", 0),
                "classification": detection.get("classification", "NONE"),
                "module_scores": detection.get("module_scores", {}),
            },
        }

        if bypass:
            bp_summary = bypass.get("summary", {})
            meta["bypass_snapshot"] = {
                "total_tests": bp_summary.get("total_tests", 0),
                "passed": bp_summary.get("passed", 0),
                "blocked": bp_summary.get("blocked", 0),
                "overall_difficulty_proven": bp_summary.get("overall_difficulty"),
            }

            module_minimums = {}
            for mod in bypass.get("modules", []):
                name = mod.get("module_name", "unknown")
                module_minimums[name] = {
                    "minimum_bypass": mod.get("minimum_bypass"),
                    "difficulty": mod.get("difficulty"),
                }
            meta["bypass_snapshot"]["module_results"] = module_minimums

        meta["content_hash"] = hashlib.md5(
            json.dumps(results, sort_keys=True, default=str).encode()
        ).hexdigest()

        return meta

    def _build_summary(self, results, meta):
        """Build a human-readable summary text file."""
        lines = []
        lines.append("=" * 60)
        lines.append("BOT MANAGEMENT ASSESSMENT SUMMARY")
        lines.append("=" * 60)
        lines.append("")

        snap = meta.get("severity_snapshot", {})
        det = meta.get("detection_snapshot", {})

        lines.append(f"URL:              {meta.get('url', 'N/A')}")
        lines.append(f"Domain:           {meta.get('domain', 'N/A')}")
        lines.append(f"Mode:             {meta.get('mode', 'passive').upper()}")
        lines.append(f"Timestamp:        {meta.get('timestamp_iso', 'N/A')}")
        lines.append(f"Duration:         {meta.get('elapsed_seconds', 0)}s")
        lines.append(f"Modules:          {', '.join(meta.get('modules_run', []))}")
        lines.append("")
        lines.append("-" * 60)
        lines.append("SEVERITY")
        lines.append("-" * 60)
        lines.append(f"Overall:          {snap.get('overall_severity', 'NONE')} ({snap.get('overall_score', 0)}/100)")
        lines.append(f"Protection:       {snap.get('protection_level', 'NONE')}")
        lines.append(f"Bypass (est):     {snap.get('bypass_difficulty_estimated', 'TRIVIAL')}")
        lines.append(f"Active Layers:    {snap.get('active_layers', 0)}/{snap.get('total_layers', 0)}")
        lines.append(f"Strongest:        {snap.get('strongest_layer', 'N/A')}")
        lines.append(f"Weakest:          {snap.get('weakest_layer', 'N/A')}")
        lines.append("")
        lines.append("-" * 60)
        lines.append("DETECTION")
        lines.append("-" * 60)
        lines.append(f"Score:            {det.get('final_score', 0)}/100")
        lines.append(f"Classification:   {det.get('classification', 'NONE')}")
        lines.append("")

        module_scores = det.get("module_scores", {})
        if module_scores:
            lines.append("Module Scores:")
            for mod, score in sorted(module_scores.items(), key=lambda x: -x[1]):
                bar = "█" * (score // 5) + "░" * (20 - score // 5)
                lines.append(f"  {mod:<20s} [{bar}] {score}")
        lines.append("")

        severity_data = results.get("severity", {})
        layers = severity_data.get("layers", {})
        if layers:
            lines.append("-" * 60)
            lines.append("LAYER BREAKDOWN")
            lines.append("-" * 60)
            for layer_key, layer_data in layers.items():
                name = layer_data.get("name", layer_key)
                sev = layer_data.get("severity", "NONE")
                score = layer_data.get("score", 0)
                active = layer_data.get("active_components", 0)
                total = layer_data.get("total_components", 0)
                lines.append(f"  {name:<25s} {sev:<10s} {score:>3d}/100  ({active}/{total} components)")

                for comp_name, comp_data in layer_data.get("components", {}).items():
                    detected = comp_data.get("detected", False)
                    comp_sev = comp_data.get("severity", "NONE")
                    detail = comp_data.get("detail", "")
                    icon = "■" if detected else "□"
                    label = comp_name.replace("_", " ").title()
                    if detected:
                        lines.append(f"    {icon} {label:<28s} {comp_sev:<8s} {detail}")
                    else:
                        lines.append(f"    {icon} {label:<28s} not detected")

                lines.append("")

        bp_snap = meta.get("bypass_snapshot")
        if bp_snap:
            lines.append("-" * 60)
            lines.append("BYPASS TEST RESULTS (PROVEN)")
            lines.append("-" * 60)
            lines.append(f"Total Tests:      {bp_snap.get('total_tests', 0)}")
            lines.append(f"Passed:           {bp_snap.get('passed', 0)}")
            lines.append(f"Blocked:          {bp_snap.get('blocked', 0)}")
            lines.append(f"Proven Difficulty: {bp_snap.get('overall_difficulty_proven', 'N/A')}")
            lines.append("")

            module_results = bp_snap.get("module_results", {})
            for mod_name, mod_data in module_results.items():
                minimum = mod_data.get("minimum_bypass", "N/A")
                difficulty = mod_data.get("difficulty", "N/A")
                lines.append(f"  {mod_name:<25s} → {difficulty:<12s} (min: {minimum})")

            lines.append("")

            bypass_data = results.get("bypass", {})
            for mod in bypass_data.get("modules", []):
                mod_name = mod.get("module_name", "unknown")
                lines.append(f"  ── {mod_name} ──")
                for test in mod.get("tests", []):
                    technique = test.get("technique", "?")
                    verdict = test.get("verdict", "?")
                    duration = test.get("duration_ms", 0)
                    icon = "✓" if verdict == "PASSED" else "✗" if verdict == "BLOCKED" else "?"
                    is_min = technique == mod.get("minimum_bypass")
                    marker = " ← minimum" if is_min else ""
                    lines.append(f"    {icon} {technique:<42s} {verdict:<8s} ({duration:.0f}ms){marker}")
                lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)

    def _build_comparison(self, r1, r2, id1, id2):
        """Build a comparison between two runs."""
        s1 = r1.get("severity", {}).get("summary", {})
        s2 = r2.get("severity", {}).get("summary", {})
        d1 = r1.get("detection", {})
        d2 = r2.get("detection", {})

        comparison = {
            "run_1": id1,
            "run_2": id2,
            "severity": {
                "overall_severity": {
                    "before": s1.get("overall_severity"),
                    "after": s2.get("overall_severity"),
                    "changed": s1.get("overall_severity") != s2.get("overall_severity"),
                },
                "overall_score": {
                    "before": s1.get("overall_score"),
                    "after": s2.get("overall_score"),
                    "delta": (s2.get("overall_score", 0) or 0) - (s1.get("overall_score", 0) or 0),
                },
                "protection_level": {
                    "before": s1.get("protection_level"),
                    "after": s2.get("protection_level"),
                    "changed": s1.get("protection_level") != s2.get("protection_level"),
                },
                "active_layers": {
                    "before": s1.get("active_layers"),
                    "after": s2.get("active_layers"),
                    "delta": (s2.get("active_layers", 0) or 0) - (s1.get("active_layers", 0) or 0),
                },
            },
            "detection": {
                "final_score": {
                    "before": d1.get("final_score"),
                    "after": d2.get("final_score"),
                    "delta": (d2.get("final_score", 0) or 0) - (d1.get("final_score", 0) or 0),
                },
                "classification": {
                    "before": d1.get("classification"),
                    "after": d2.get("classification"),
                    "changed": d1.get("classification") != d2.get("classification"),
                },
            },
            "module_score_changes": {},
        }

        scores1 = d1.get("module_scores", {})
        scores2 = d2.get("module_scores", {})
        all_modules = set(list(scores1.keys()) + list(scores2.keys()))
        for mod in sorted(all_modules):
            s_before = scores1.get(mod, 0)
            s_after = scores2.get(mod, 0)
            if s_before != s_after:
                comparison["module_score_changes"][mod] = {
                    "before": s_before,
                    "after": s_after,
                    "delta": s_after - s_before,
                }

        layers1 = r1.get("severity", {}).get("layers", {})
        layers2 = r2.get("severity", {}).get("layers", {})
        layer_changes = {}
        for layer_key in set(list(layers1.keys()) + list(layers2.keys())):
            l1 = layers1.get(layer_key, {})
            l2 = layers2.get(layer_key, {})
            sev1 = l1.get("severity", "NONE")
            sev2 = l2.get("severity", "NONE")
            if sev1 != sev2:
                layer_changes[layer_key] = {
                    "before": sev1,
                    "after": sev2,
                    "name": l2.get("name", l1.get("name", layer_key)),
                }
        comparison["layer_changes"] = layer_changes

        return comparison