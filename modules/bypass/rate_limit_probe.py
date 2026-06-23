"""
Bypass Test 5: Rate Limit Probing
Finds the rate limiting threshold.
"""

import asyncio
import time
from modules.bypass.base import (
    BaseBypassTest, BypassModuleReport, SingleTestResult,
    BypassVerdict, BypassDifficulty,
)


class RateLimitProbe(BaseBypassTest):

    @property
    def name(self):
        return "rate_limit_probe"

    @property
    def description(self):
        return "Probes rate limiting thresholds by increasing request frequency"

    async def run(self, **kwargs) -> BypassModuleReport:
        start = time.time()
        report = BypassModuleReport(module_name=self.name, description=self.description)

        rate_tests = [
            (1, 5),    # 1 req/sec for 5s
            (5, 3),    # 5 req/sec for 3s
            (10, 3),   # 10 req/sec for 3s
            (20, 2),   # 20 req/sec for 2s
        ]

        threshold = None
        for rate, duration in rate_tests:
            technique = f"{rate} req/sec (for {duration}s)"
            result = await self._probe(technique, rate, duration)
            report.tests.append(result)
            if result.verdict == BypassVerdict.BLOCKED and threshold is None:
                threshold = rate

        if threshold:
            report.minimum_bypass = f"Stay below {threshold} req/sec"
            if threshold <= 5:
                report.difficulty = BypassDifficulty.HARD
            elif threshold <= 10:
                report.difficulty = BypassDifficulty.MEDIUM
            else:
                report.difficulty = BypassDifficulty.EASY
            report.summary = f"Rate limit threshold at {threshold} req/sec."
        else:
            report.difficulty = BypassDifficulty.TRIVIAL
            report.minimum_bypass = "No rate limiting detected"
            report.summary = "No rate limiting detected up to 20 req/sec."

        report.duration_ms = (time.time() - start) * 1000
        return report

    async def _probe(self, technique, rate, duration_secs) -> SingleTestResult:
        start = time.time()
        total = rate * duration_secs
        interval = 1.0 / rate if rate > 0 else 1.0
        blocked_count = 0
        statuses = {}

        try:
            for i in range(total):
                req_start = time.time()
                sc, _, is_blocked = await asyncio.to_thread(self._send_one)
                statuses[sc] = statuses.get(sc, 0) + 1
                if is_blocked:
                    blocked_count += 1

                elapsed = time.time() - req_start
                sleep = max(0, interval - elapsed)
                if sleep > 0:
                    await asyncio.sleep(sleep)

            duration = (time.time() - start) * 1000
            ratio = blocked_count / total if total > 0 else 0
            is_blocked = ratio > 0.3

            return SingleTestResult(
                technique=technique,
                verdict=BypassVerdict.BLOCKED if is_blocked else BypassVerdict.PASSED,
                status_code=max(statuses, key=statuses.get) if statuses else 0,
                blocked_reason=f"{blocked_count}/{total} blocked ({ratio:.0%})" if is_blocked else None,
                duration_ms=duration,
                evidence={"total": total, "blocked": blocked_count, "ratio": round(ratio, 3), "statuses": statuses},
                notes=f"Sent {total} at {rate}/sec. {blocked_count} blocked.",
            )
        except Exception as e:
            return SingleTestResult(
                technique=technique, verdict=BypassVerdict.ERROR,
                duration_ms=(time.time() - start) * 1000,
                blocked_reason=str(e), notes=f"{type(e).__name__}: {e}",
            )

    def _send_one(self):
        try:
            from curl_cffi import requests as cffi_req
            resp = cffi_req.get(self.url, impersonate="chrome124", timeout=10, allow_redirects=True)
            blocked = self.is_blocked(resp.status_code, resp.text)
            return resp.status_code, resp.text, blocked
        except ImportError:
            import requests as req_lib
            resp = req_lib.get(self.url, timeout=10, allow_redirects=True,
                               headers={"User-Agent": "Mozilla/5.0 Chrome/124.0.0.0"})
            blocked = self.is_blocked(resp.status_code, resp.text)
            return resp.status_code, resp.text, blocked
        except Exception:
            return 0, "", True