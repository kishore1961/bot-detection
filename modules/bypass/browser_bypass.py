"""
Bypass Test 2: Browser-Level Bypass
Tests headless detection evasion with progressive stealth.
"""

import asyncio
import time
from modules.bypass.base import (
    BaseBypassTest, BypassModuleReport, SingleTestResult,
    BypassVerdict, BypassDifficulty,
)

STEALTH_BASIC = """
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
window.chrome = { runtime: {}, loadTimes: function(){}, csi: function(){}, app: {} };
Object.defineProperty(navigator, 'plugins', {
    get: () => [
        { name: 'Chrome PDF Plugin', filename: 'internal-pdf-viewer' },
        { name: 'Chrome PDF Viewer', filename: 'mhjfbmdgcfjbbpaeojofohoefgiehjai' },
        { name: 'Native Client', filename: 'internal-nacl-plugin' },
    ],
});
Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
Object.defineProperty(navigator, 'platform', { get: () => 'Win32' });
Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 8 });
Object.defineProperty(navigator, 'deviceMemory', { get: () => 8 });
const originalQuery = window.navigator.permissions?.query;
if (originalQuery) {
    window.navigator.permissions.query = (parameters) =>
        parameters.name === 'notifications'
            ? Promise.resolve({ state: Notification.permission })
            : originalQuery(parameters);
}
"""

STEALTH_ADVANCED = STEALTH_BASIC + """
const getParameter = WebGLRenderingContext.prototype.getParameter;
WebGLRenderingContext.prototype.getParameter = function(param) {
    if (param === 37445) return 'Intel Inc.';
    if (param === 37446) return 'Intel Iris OpenGL Engine';
    return getParameter.call(this, param);
};
const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
HTMLCanvasElement.prototype.toDataURL = function(type) {
    const ctx = this.getContext('2d');
    if (ctx) {
        const img = ctx.getImageData(0, 0, this.width, this.height);
        for (let i = 0; i < img.data.length; i += 100) {
            img.data[i] = img.data[i] ^ 1;
        }
        ctx.putImageData(img, 0, 0);
    }
    return origToDataURL.call(this, type);
};
"""


class BrowserBypassTest(BaseBypassTest):

    @property
    def name(self):
        return "browser_bypass"

    @property
    def description(self):
        return "Tests browser-level bot detection bypass with stealth techniques"

    async def run(self, **kwargs) -> BypassModuleReport:
        start = time.time()
        report = BypassModuleReport(module_name=self.name, description=self.description)

        tests = [
            ("Headless Chromium (default)", True, None),
            ("Headless + basic stealth", True, STEALTH_BASIC),
            ("Headless + advanced stealth", True, STEALTH_ADVANCED),
        ]

        first_pass = None
        for technique_name, headless, stealth_js in tests:
            result = await self._browser_test(technique_name, headless, stealth_js)
            report.tests.append(result)
            if result.verdict == BypassVerdict.PASSED and first_pass is None:
                first_pass = technique_name

        if first_pass:
            report.minimum_bypass = first_pass
            if "default" in first_pass.lower():
                report.difficulty = BypassDifficulty.TRIVIAL
                report.summary = "No headless detection. Default headless passes."
            elif "basic" in first_pass.lower():
                report.difficulty = BypassDifficulty.MEDIUM
                report.summary = "Basic headless detection. Simple stealth patches bypass."
            else:
                report.difficulty = BypassDifficulty.HARD
                report.summary = "Advanced headless detection. Canvas/WebGL spoofing needed."
        else:
            report.difficulty = BypassDifficulty.VERY_HARD
            report.minimum_bypass = "None (all browser techniques blocked)"
            report.summary = "All browser bypass techniques failed."

        report.duration_ms = (time.time() - start) * 1000
        return report

    async def _browser_test(self, technique, headless, stealth_js) -> SingleTestResult:
        start = time.time()
        try:
            from playwright.async_api import async_playwright

            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=headless,
                    args=[
                        "--disable-blink-features=AutomationControlled",
                        "--no-sandbox",
                        "--disable-dev-shm-usage",
                        "--window-size=1920,1080",
                    ],
                )
                context = await browser.new_context(
                    viewport={"width": 1920, "height": 1080},
                    user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                    locale="en-US",
                    timezone_id="America/New_York",
                )

                if stealth_js:
                    await context.add_init_script(stealth_js)

                page = await context.new_page()
                response = await page.goto(self.url, wait_until="networkidle", timeout=30000)
                await page.wait_for_timeout(3000)

                body = await page.content()
                status = response.status if response else 0
                title = await page.title()
                webdriver_val = await page.evaluate("() => navigator.webdriver")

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
                    evidence={
                        "title": title,
                        "webdriver_detected": webdriver_val is True,
                        "body_preview": body[:300],
                    },
                )
        except Exception as e:
            return SingleTestResult(
                technique=technique,
                verdict=BypassVerdict.ERROR,
                duration_ms=(time.time() - start) * 1000,
                blocked_reason=str(e),
                notes=f"{type(e).__name__}: {e}",
            )