"""
Bypass Test 4: Behavioral Bypass
Tests whether behavioral analysis can be bypassed with simulated actions.
"""

import asyncio
import time
import random
from modules.bypass.base import (
    BaseBypassTest, BypassModuleReport, SingleTestResult,
    BypassVerdict, BypassDifficulty,
)

STEALTH = """
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
Object.defineProperty(navigator, 'plugins', {
    get: () => [{ name: 'Chrome PDF Plugin' }, { name: 'Chrome PDF Viewer' }, { name: 'Native Client' }],
});
Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
"""


class BehaviorBypassTest(BaseBypassTest):

    @property
    def name(self):
        return "behavior_bypass"

    @property
    def description(self):
        return "Tests behavioral monitoring bypass with simulated human actions"

    async def run(self, **kwargs) -> BypassModuleReport:
        start = time.time()
        report = BypassModuleReport(module_name=self.name, description=self.description)

        tests = [
            ("Zero interaction (load only)", "none"),
            ("Robotic mouse movement", "robotic"),
            ("Realistic mouse movement", "realistic"),
            ("Full human simulation", "full"),
        ]

        first_pass = None
        for technique_name, mode in tests:
            result = await self._behavior_test(technique_name, mode)
            report.tests.append(result)
            if result.verdict == BypassVerdict.PASSED and first_pass is None:
                first_pass = technique_name

        if first_pass:
            report.minimum_bypass = first_pass
            if "zero" in first_pass.lower():
                report.difficulty = BypassDifficulty.TRIVIAL
                report.summary = "No behavioral analysis. Page loads without interaction."
            elif "robotic" in first_pass.lower():
                report.difficulty = BypassDifficulty.EASY
                report.summary = "Basic behavioral monitoring. Robotic movement passes."
            elif "realistic" in first_pass.lower():
                report.difficulty = BypassDifficulty.MEDIUM
                report.summary = "Behavioral monitoring detects robotic patterns."
            else:
                report.difficulty = BypassDifficulty.HARD
                report.summary = "Advanced behavioral monitoring. Full simulation required."
        else:
            report.difficulty = BypassDifficulty.VERY_HARD
            report.minimum_bypass = "None (all simulations detected)"
            report.summary = "All behavioral bypass attempts blocked."

        report.duration_ms = (time.time() - start) * 1000
        return report

    async def _behavior_test(self, technique, mode) -> SingleTestResult:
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
                    user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                )
                await context.add_init_script(STEALTH)
                page = await context.new_page()

                response = await page.goto(self.url, wait_until="domcontentloaded", timeout=30000)

                events = 0
                if mode == "robotic":
                    events = await self._robotic_mouse(page)
                elif mode == "realistic":
                    events = await self._realistic_mouse(page)
                elif mode == "full":
                    events = await self._full_human(page)
                else:
                    await page.wait_for_timeout(5000)

                await page.wait_for_timeout(3000)
                body = await page.content()
                status = response.status if response else 0
                await browser.close()

                duration = (time.time() - start) * 1000
                blocked = self.is_blocked(status, body)

                return SingleTestResult(
                    technique=technique,
                    verdict=BypassVerdict.BLOCKED if blocked else BypassVerdict.PASSED,
                    status_code=status,
                    response_length=len(body),
                    blocked_reason=self.detect_block_reason(status, body) if blocked else None,
                    duration_ms=duration,
                    evidence={"interaction_events": events},
                )
        except Exception as e:
            return SingleTestResult(
                technique=technique, verdict=BypassVerdict.ERROR,
                duration_ms=(time.time() - start) * 1000,
                blocked_reason=str(e), notes=f"{type(e).__name__}: {e}",
            )

    async def _robotic_mouse(self, page):
        points = [(100,100),(500,100),(500,500),(100,500),(300,300)]
        for x, y in points:
            await page.mouse.move(x, y)
            await page.wait_for_timeout(100)
        await page.mouse.click(300, 300)
        return len(points) + 1

    async def _realistic_mouse(self, page):
        events = 0
        cx, cy = 960, 540
        for _ in range(4):
            tx, ty = random.randint(200, 1700), random.randint(100, 900)
            for pt in self._bezier(cx, cy, tx, ty, random.randint(15, 25)):
                await page.mouse.move(pt[0], pt[1])
                await page.wait_for_timeout(random.randint(5, 20))
                events += 1
            await page.wait_for_timeout(random.randint(200, 600))
            cx, cy = tx, ty
        await page.mouse.click(cx, cy)
        return events + 1

    async def _full_human(self, page):
        events = 0
        await page.wait_for_timeout(random.randint(1000, 2500))

        cx, cy = 960, 540
        for _ in range(3):
            tx, ty = random.randint(200, 1700), random.randint(100, 900)
            for pt in self._bezier(cx, cy, tx, ty, 18):
                await page.mouse.move(pt[0], pt[1])
                await page.wait_for_timeout(random.randint(5, 15))
                events += 1
            await page.wait_for_timeout(random.randint(300, 800))
            cx, cy = tx, ty

        for _ in range(3):
            await page.mouse.wheel(0, random.randint(100, 400))
            await page.wait_for_timeout(random.randint(500, 1200))
            events += 1

        await page.mouse.wheel(0, -random.randint(50, 150))
        events += 1
        await page.mouse.click(random.randint(300, 1600), random.randint(200, 800))
        events += 1
        await page.wait_for_timeout(random.randint(2000, 4000))

        try:
            inputs = await page.query_selector_all("input[type='text'], input[type='search']")
            if inputs:
                await inputs[0].click()
                for ch in "hello":
                    await page.keyboard.type(ch, delay=random.randint(50, 150))
                    events += 1
        except Exception:
            pass

        return events

    def _bezier(self, x1, y1, x2, y2, steps=20):
        cx = (x1 + x2) / 2 + random.randint(-150, 150)
        cy = (y1 + y2) / 2 + random.randint(-150, 150)
        pts = []
        for i in range(steps + 1):
            t = i / steps
            px = (1-t)**2 * x1 + 2*(1-t)*t * cx + t**2 * x2 + random.randint(-2, 2)
            py = (1-t)**2 * y1 + 2*(1-t)*t * cy + t**2 * y2 + random.randint(-2, 2)
            pts.append((int(px), int(py)))
        return pts