"""
Orchestrator: Coordinates all detection modules
Phases 1-4: existing detection + severity
Phase 5: bypass testing (active mode only)
Phase 6: storage (always)
"""

import asyncio
import time
from urllib.parse import urlparse

from browser import BrowserManager
from modules.response_diff import ResponseDiffModule
from modules.js_behavior import JSBehaviorModule
from modules.cookie_behavior import CookieBehaviorModule
from modules.fingerprint_detect import FingerprintDetectModule
from modules.event_listener import EventListenerModule
from modules.network_analysis import NetworkAnalysisModule
from modules.challenge_detect import ChallengeDetectModule
from modules.tls_sensitivity import TLSSensitivityModule
from analysis.scoring import ScoringEngine
from report.console import ConsoleReport
from analysis.severity_scorer import SeverityScorer
from storage.store import ResultStore


class Orchestrator:
    """Coordinates all detection modules and produces final report"""

    MODULE_MAP = {
        "response_diff": ResponseDiffModule,
        "js_behavior": JSBehaviorModule,
        "cookies": CookieBehaviorModule,
        "fingerprint": FingerprintDetectModule,
        "events": EventListenerModule,
        "network": NetworkAnalysisModule,
        "challenge": ChallengeDetectModule,
        "tls": TLSSensitivityModule,
    }

    BROWSER_MODULES = {
        "js_behavior", "cookies", "fingerprint",
        "events", "network", "challenge", "response_diff"
    }

    HTTP_ONLY_MODULES = {"tls"}

    def __init__(self, url, verbose=False, timeout=45, headed=False,
                 selected_modules=None, skip_browser=False, output_format="console",
                 mode="passive", no_store=False):
        self.url = url
        self.verbose = verbose
        self.timeout = timeout
        self.headed = headed
        self.skip_browser = skip_browser
        self.output_format = output_format
        self.mode = mode
        self.no_store = no_store
        self.severity_scorer = SeverityScorer(verbose=self.verbose)
        self.result_store = ResultStore(verbose=self.verbose)

        parsed = urlparse(url)
        self.base_url = f"{parsed.scheme}://{parsed.netloc}"

        if selected_modules:
            self.active_modules = [m for m in selected_modules if m in self.MODULE_MAP]
        else:
            self.active_modules = list(self.MODULE_MAP.keys())

        if skip_browser:
            self.active_modules = [m for m in self.active_modules if m in self.HTTP_ONLY_MODULES]

        self.results = {}
        self.scoring_engine = ScoringEngine()

    def _log(self, msg):
        if self.verbose:
            print(f"  [*] {msg}")

    async def run(self):
        """Main execution flow"""
        start_time = time.time()

        print(f"\n{'='*60}")
        print(f"  Bot Management Severity Assessment Tool")
        print(f"  Target: {self.url}")
        print(f"  Mode:   {self.mode.upper()}")
        print(f"{'='*60}\n")

        if self.mode == "active":
            print("  ⚠  ACTIVE MODE: Will send bypass test traffic to target.")
            print("  ⚠  Ensure you have authorization to test this site.\n")

        # ── Phase 1: HTTP-only modules ──
        http_modules = [m for m in self.active_modules if m in self.HTTP_ONLY_MODULES]
        if http_modules:
            print("[Phase 1] Running HTTP-level analysis...")
            for mod_name in http_modules:
                await self._run_module(mod_name)

        # ── Phase 2: Browser-based modules ──
        browser_modules = [m for m in self.active_modules if m in self.BROWSER_MODULES]
        if browser_modules and not self.skip_browser:
            print("[Phase 2] Running browser-level analysis...")
            await self._run_browser_modules(browser_modules)

        # ── Phase 3: Detection scoring ──
        print("[Phase 3] Calculating detection scores...")
        detection_results = self.scoring_engine.calculate(self.results)

        # ── Phase 4: Severity assessment ──
        print("[Phase 4] Assessing severity per layer...")
        severity_results = self.severity_scorer.assess(self.results)

        # ── Phase 5: Bypass testing (active mode only) ──
        bypass_results = None
        if self.mode == "active":
            print("[Phase 5] Running bypass tests...")
            bypass_results = await self._run_bypass_tests()
        else:
            print("[Phase 5] Skipped (passive mode). Use --mode active to enable.")

        # ── Merge results ──
        elapsed = time.time() - start_time

        final_results = {
            "meta": {
                "url": self.url,
                "base_url": self.base_url,
                "elapsed_seconds": round(elapsed, 2),
                "modules_run": self.active_modules,
                "mode": self.mode,
            },
            "severity": severity_results,
            "detection": {
                "final_score": detection_results.get("final_score"),
                "classification": detection_results.get("classification"),
                "module_scores": detection_results.get("module_scores"),
                "capabilities": detection_results.get("capabilities"),
                "all_findings": detection_results.get("all_findings"),
            },
        }

        if bypass_results:
            final_results["bypass"] = bypass_results

        # ── Phase 6: Report ──
        if self.output_format == "console":
            ConsoleReport.render(final_results)

        # ── Phase 7: Storage ──
        if not self.no_store:
            print("[Phase 7] Saving results...")
            storage_info = self.result_store.save(
                url=self.url,
                results=final_results,
                mode=self.mode,
            )
            final_results["storage"] = storage_info

            # Show history summary
            history = self.result_store.get_history(self.url)
            total_runs = history.get("total_runs", 0)
            if total_runs > 1:
                print(f"  📊 This is run #{total_runs} for this site")
                prev_runs = history.get("runs", [])
                if len(prev_runs) >= 2:
                    prev = prev_runs[-2]
                    curr_score = final_results.get("severity", {}).get("summary", {}).get("overall_score", 0)
                    prev_score = prev.get("score", 0)
                    delta = (curr_score or 0) - (prev_score or 0)
                    if delta > 0:
                        print(f"  📈 Score increased: {prev_score} → {curr_score} (+{delta})")
                    elif delta < 0:
                        print(f"  📉 Score decreased: {prev_score} → {curr_score} ({delta})")
                    else:
                        print(f"  📊 Score unchanged: {curr_score}")

        return final_results

    async def _run_module(self, mod_name, browser_mgr=None, page=None,
                          external_scripts=None):
        """Run a single detection module"""
        self._log(f"Running module: {mod_name}")
        try:
            module_class = self.MODULE_MAP[mod_name]
            module = module_class(
                url=self.url,
                base_url=self.base_url,
                verbose=self.verbose,
                timeout=self.timeout
            )

            kwargs = {}
            if browser_mgr:
                kwargs["browser_mgr"] = browser_mgr
            if page:
                kwargs["page"] = page
            if external_scripts is not None:
                kwargs["external_scripts"] = external_scripts

            result = await module.run(**kwargs)
            self.results[mod_name] = result
            status = "✓" if result.get("score", 0) > 0 else "○"
            print(f"  [{status}] {mod_name}: score={result.get('score', 0)}")

        except Exception as e:
            print(f"  [✗] {mod_name}: ERROR - {e}")
            if self.verbose:
                import traceback
                traceback.print_exc()
            self.results[mod_name] = {"score": 0, "error": str(e), "findings": [], "data": {}}

    async def _run_browser_modules(self, module_names):
        """Run all browser-based modules with shared browser"""
        browser_mgr = BrowserManager(
            headed=self.headed,
            verbose=self.verbose
        )

        try:
            await browser_mgr.launch()
            page = await browser_mgr.new_page_with_hooks()

            self._log(f"Navigating to {self.url}")
            await browser_mgr.navigate_and_settle(page, self.url, settle_time=10)

            self._log("Fetching external scripts for analysis...")
            external_scripts = await browser_mgr.get_all_external_scripts(page)
            self._log(f"Fetched {len(external_scripts)} external scripts")

            for mod_name in module_names:
                await self._run_module(
                    mod_name,
                    browser_mgr=browser_mgr,
                    page=page,
                    external_scripts=external_scripts
                )

        finally:
            await browser_mgr.close()

    async def _run_bypass_tests(self):
        """Run all Phase 5 bypass test modules"""
        from modules.bypass import ALL_BYPASS_TESTS
        from modules.bypass.base import BypassModuleReport

        results = {
            "modules": [],
            "summary": {
                "total_tests": 0,
                "passed": 0,
                "blocked": 0,
                "errors": 0,
                "overall_difficulty": None,
            },
        }

        for BypassTestClass in ALL_BYPASS_TESTS:
            test_name = BypassTestClass.__name__
            print(f"  [→] Running: {test_name}")

            try:
                test = BypassTestClass(
                    url=self.url,
                    base_url=self.base_url,
                    verbose=self.verbose,
                    timeout=self.timeout,
                )
                report: BypassModuleReport = await test.run()
                results["modules"].append(report.to_dict())

                for t in report.tests:
                    results["summary"]["total_tests"] += 1
                    if t.verdict.value == "PASSED":
                        results["summary"]["passed"] += 1
                    elif t.verdict.value == "BLOCKED":
                        results["summary"]["blocked"] += 1
                    elif t.verdict.value == "ERROR":
                        results["summary"]["errors"] += 1

                icon = "✓" if report.difficulty.value in ("TRIVIAL", "EASY") else "⚡"
                print(f"  [{icon}] {test_name}: difficulty={report.difficulty.value}, "
                      f"minimum={report.minimum_bypass}")

                for t in report.tests:
                    v_icon = "✓" if t.verdict.value == "PASSED" else "✗" if t.verdict.value == "BLOCKED" else "?"
                    print(f"      {v_icon} {t.technique}: {t.verdict.value}")

            except Exception as e:
                print(f"  [✗] {test_name}: ERROR - {e}")
                if self.verbose:
                    import traceback
                    traceback.print_exc()
                results["summary"]["errors"] += 1
                results["modules"].append({
                    "module_name": test_name,
                    "error": str(e),
                    "tests": [],
                    "difficulty": "ERROR",
                })

        difficulty_order = ["TRIVIAL", "EASY", "MEDIUM", "HARD", "VERY_HARD", "UNBYPASSABLE"]
        difficulties = [m.get("difficulty", "TRIVIAL") for m in results["modules"] if "difficulty" in m]
        if difficulties:
            results["summary"]["overall_difficulty"] = max(
                difficulties,
                key=lambda d: difficulty_order.index(d) if d in difficulty_order else 0,
            )

        return results