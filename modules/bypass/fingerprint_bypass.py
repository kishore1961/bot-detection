"""
Bypass Test 3: Fingerprint Spoofing
Tests whether fingerprint-based tracking can be defeated.
"""

import asyncio
import time
import random
from modules.bypass.base import (
    BaseBypassTest, BypassModuleReport, SingleTestResult,
    BypassVerdict, BypassDifficulty,
)

BASE_STEALTH = """
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
Object.defineProperty(navigator, 'plugins', {
    get: () => [{ name: 'Chrome PDF Plugin' }, { name: 'Chrome PDF Viewer' }, { name: 'Native Client' }],
});
Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
"""

CANVAS_SPOOF = """
const _toDataURL = HTMLCanvasElement.prototype.toDataURL;
HTMLCanvasElement.prototype.toDataURL = function(type) {
    const ctx = this.getContext('2d');
    if (ctx) {
        const img = ctx.getImageData(0, 0, this.width, this.height);
        for (let i = 0; i < img.data.length; i += 4) { img.data[i] = (img.data[i] + %d) %% 256; }
        ctx.putImageData(img, 0, 0);
    }
    return _toDataURL.call(this, type);
};
"""

WEBGL_SPOOF = """
const _getParam = WebGLRenderingContext.prototype.getParameter;
WebGLRenderingContext.prototype.getParameter = function(p) {
    if (p === 37445) return 'Google Inc. (NVIDIA)';
    if (p === 37446) return 'ANGLE (NVIDIA GeForce GTX 1080 Ti)';
    return _getParam.call(this, p);
};
"""

AUDIO_SPOOF = """
const _getChannelData = AudioBuffer.prototype.getChannelData;
AudioBuffer.prototype.getChannelData = function(ch) {
    const data = _getChannelData.call(this, ch);
    for (let i = 0; i < data.length; i += 100) { data[i] = data[i] + %f; }
    return data;
};
"""


class FingerprintBypassTest(BaseBypassTest):

    @property
    def name(self):
        return "fingerprint_bypass"

    @property
    def description(self):
        return "Tests whether browser fingerprinting can be spoofed"

    async def run(self, **kwargs) -> BypassModuleReport:
        start = time.time()
        report = BypassModuleReport(module_name=self.name, description=self.description)

        shift = random.randint(1, 10)
        audio_shift = random.uniform(0.00001, 0.0001)

        tests = [
            ("Normal fingerprint (baseline)", BASE_STEALTH),
            ("Spoofed canvas", BASE_STEALTH + CANVAS_SPOOF % shift),
            ("Spoofed WebGL", BASE_STEALTH + WEBGL_SPOOF),
            ("Spoofed audio", BASE_STEALTH + AUDIO_SPOOF % audio_shift),
            ("All fingerprints spoofed", BASE_STEALTH + (CANVAS_SPOOF % shift) + WEBGL_SPOOF + (AUDIO_SPOOF % audio_shift)),
        ]

        for technique_name, js in tests:
            result = await self._fp_test(technique_name, js)
            report.tests.append(result)

        spoofed = [t for t in report.tests if "baseline" not in t.technique.lower()]
        passed = [t for t in spoofed if t.verdict == BypassVerdict.PASSED]
        blocked = [t for t in spoofed if t.verdict == BypassVerdict.BLOCKED]

        if len(passed) == len(spoofed):
            report.difficulty = BypassDifficulty.EASY
            report.minimum_bypass = "Any fingerprint spoofing"
            report.summary = "Fingerprinting fully spoofable. No integrity validation."
        elif passed:
            report.difficulty = BypassDifficulty.MEDIUM
            report.minimum_bypass = passed[0].technique
            report.summary = f"Partial spoofing works. Minimum: {passed[0].technique}"
        else:
            report.difficulty = BypassDifficulty.VERY_HARD
            report.minimum_bypass = "None (spoofing detected)"
            report.summary = "All fingerprint spoofing detected."

        report.duration_ms = (time.time() - start) * 1000
        return report

    async def _fp_test(self, technique, inject_js) -> SingleTestResult:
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
                await context.add_init_script(inject_js)
                page = await context.new_page()

                response = await page.goto(self.url, wait_until="networkidle", timeout=30000)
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
                )
        except Exception as e:
            return SingleTestResult(
                technique=technique, verdict=BypassVerdict.ERROR,
                duration_ms=(time.time() - start) * 1000,
                blocked_reason=str(e), notes=f"{type(e).__name__}: {e}",
            )