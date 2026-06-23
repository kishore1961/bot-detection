"""
Bypass Test 6: Session Persistence
Tests how persistent tracking is across session changes.
"""

import asyncio
import time
import hashlib
from modules.bypass.base import (
    BaseBypassTest, BypassModuleReport, SingleTestResult,
    BypassVerdict, BypassDifficulty,
)

STEALTH = """
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
Object.defineProperty(navigator, 'plugins', {
    get: () => [{ name: 'Chrome PDF Plugin' }, { name: 'Chrome PDF Viewer' }, { name: 'Native Client' }],
});
"""

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
]


class SessionPersistenceTest(BaseBypassTest):

    @property
    def name(self):
        return "session_persistence"

    @property
    def description(self):
        return "Tests how persistent visitor tracking is across session changes"

    async def run(self, **kwargs) -> BypassModuleReport:
        start = time.time()
        report = BypassModuleReport(module_name=self.name, description=self.description)

        tests = [
            ("Baseline visit", {"clear_cookies": False, "ua": USER_AGENTS[0], "new_ctx": False, "baseline": True}),
            ("After cookie deletion", {"clear_cookies": True, "ua": USER_AGENTS[0], "new_ctx": False}),
            ("After User-Agent change", {"clear_cookies": False, "ua": USER_AGENTS[1], "new_ctx": False}),
            ("Cookie deletion + UA change", {"clear_cookies": True, "ua": USER_AGENTS[2], "new_ctx": False}),
            ("New browser context", {"clear_cookies": True, "ua": USER_AGENTS[3], "new_ctx": True}),
        ]

        baseline_tokens = {}
        for technique_name, opts in tests:
            result = await self._session_test(technique_name, opts, baseline_tokens)
            report.tests.append(result)
            if opts.get("baseline"):
                baseline_tokens = result.evidence.get("tracking_tokens", {})

        persistence_tests = [t for t in report.tests if "baseline" not in t.technique.lower()]
        recognized = sum(1 for t in persistence_tests if t.evidence.get("still_recognized", False))

        if recognized == 0:
            report.difficulty = BypassDifficulty.TRIVIAL
            report.minimum_bypass = "Delete cookies"
            report.summary = "Cookie-only tracking. Easily defeated."
        elif recognized <= 1:
            report.difficulty = BypassDifficulty.EASY
            report.minimum_bypass = "Delete cookies + change UA"
            report.summary = "Some persistence beyond cookies."
        elif recognized < len(persistence_tests):
            report.difficulty = BypassDifficulty.MEDIUM
            report.minimum_bypass = "New browser context"
            report.summary = "Fingerprint-based tracking detected."
        else:
            report.difficulty = BypassDifficulty.VERY_HARD
            report.minimum_bypass = "None (all contexts recognized)"
            report.summary = "Extremely persistent tracking. Survives all changes."

        report.duration_ms = (time.time() - start) * 1000
        return report

    async def _session_test(self, technique, opts, baseline_tokens) -> SingleTestResult:
        start = time.time()
        try:
            from playwright.async_api import async_playwright

            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=True,
                    args=["--disable-blink-features=AutomationControlled", "--no-sandbox"],
                )
                context = await browser.new_context(
                    viewport={"width": 1920, "height": 1080},
                    user_agent=opts["ua"],
                )
                await context.add_init_script(STEALTH)
                page = await context.new_page()

                # First visit
                resp = await page.goto(self.url, wait_until="networkidle", timeout=30000)
                await page.wait_for_timeout(2000)
                cookies1 = await context.cookies()
                body1 = await page.content()
                status = resp.status if resp else 0

                tokens1 = self._extract_tokens(cookies1)

                if opts.get("baseline"):
                    await browser.close()
                    return SingleTestResult(
                        technique=technique,
                        verdict=BypassVerdict.PASSED,
                        status_code=status,
                        response_length=len(body1),
                        duration_ms=(time.time() - start) * 1000,
                        evidence={"cookies_count": len(cookies1), "tracking_tokens": tokens1},
                        notes=f"Baseline: {len(cookies1)} cookies",
                    )

                # Apply changes
                if opts.get("clear_cookies"):
                    await context.clear_cookies()
                if opts.get("new_ctx"):
                    await context.close()
                    context = await browser.new_context(
                        viewport={"width": 1920, "height": 1080},
                        user_agent=opts["ua"],
                    )
                    await context.add_init_script(STEALTH)
                    page = await context.new_page()

                # Second visit
                resp2 = await page.goto(self.url, wait_until="networkidle", timeout=30000)
                await page.wait_for_timeout(2000)
                cookies2 = await context.cookies()
                status2 = resp2.status if resp2 else 0

                tokens2 = self._extract_tokens(cookies2)
                recognized = self._check_recognized(baseline_tokens, tokens2)
                blocked = self.is_blocked(status2, await page.content())

                await browser.close()

                return SingleTestResult(
                    technique=technique,
                    verdict=BypassVerdict.BLOCKED if blocked else BypassVerdict.PASSED,
                    status_code=status2,
                    response_length=0,
                    blocked_reason=self.detect_block_reason(status2, "") if blocked else None,
                    duration_ms=(time.time() - start) * 1000,
                    evidence={
                        "still_recognized": recognized,
                        "cookies_before": len(cookies1),
                        "cookies_after": len(cookies2),
                        "tracking_tokens": tokens2,
                    },
                    notes=f"Recognized: {recognized}",
                )
        except Exception as e:
            return SingleTestResult(
                technique=technique, verdict=BypassVerdict.ERROR,
                duration_ms=(time.time() - start) * 1000,
                blocked_reason=str(e), notes=f"{type(e).__name__}: {e}",
            )

    def _extract_tokens(self, cookies):
        tokens = {}
        patterns = ["session", "sid", "token", "uid", "visitor", "track",
                     "_ga", "cf_", "px", "datadome", "incap", "reese84"]
        for c in cookies:
            name = c.get("name", "").lower()
            val = c.get("value", "")
            if any(p in name for p in patterns) or len(val) > 20:
                tokens[c["name"]] = val
        return tokens

    def _check_recognized(self, before, after):
        for name, val in before.items():
            if name in after and after[name] == val:
                return True
        return False