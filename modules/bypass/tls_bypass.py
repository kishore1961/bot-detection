"""
Bypass Test 1: TLS Fingerprint Bypass
Tests whether the site blocks based on TLS fingerprinting (JA3/JA4).
"""

import asyncio
import time
from modules.bypass.base import (
    BaseBypassTest, BypassModuleReport, SingleTestResult,
    BypassVerdict, BypassDifficulty,
)


class TLSBypassTest(BaseBypassTest):

    @property
    def name(self):
        return "tls_bypass"

    @property
    def description(self):
        return "Tests TLS fingerprint sensitivity by trying different TLS clients"

    async def run(self, **kwargs) -> BypassModuleReport:
        start = time.time()
        report = BypassModuleReport(module_name=self.name, description=self.description)

        tests = [
            ("Python requests (default TLS)", self._test_python_requests),
            ("Python urllib (default TLS)", self._test_urllib),
            ("curl_cffi Chrome impersonation", self._test_cffi_chrome),
            ("curl_cffi Firefox impersonation", self._test_cffi_firefox),
            ("curl_cffi Safari impersonation", self._test_cffi_safari),
        ]

        first_pass = None
        for technique_name, test_func in tests:
            result = await self._run_single(technique_name, test_func)
            report.tests.append(result)
            if result.verdict == BypassVerdict.PASSED and first_pass is None:
                first_pass = technique_name

        if first_pass:
            report.minimum_bypass = first_pass
            if "Python" in first_pass:
                report.difficulty = BypassDifficulty.TRIVIAL
                report.summary = "No TLS fingerprinting. Default Python TLS passes."
            else:
                report.difficulty = BypassDifficulty.EASY
                report.summary = f"TLS fingerprinting present. {first_pass} bypasses it."
        else:
            report.difficulty = BypassDifficulty.MEDIUM
            report.minimum_bypass = "Browser required (TLS alone insufficient)"
            report.summary = "All TLS-level requests blocked. Browser required."

        report.duration_ms = (time.time() - start) * 1000
        return report

    async def _run_single(self, technique, test_func) -> SingleTestResult:
        start = time.time()
        try:
            status, body, headers = await asyncio.to_thread(test_func)
            duration = (time.time() - start) * 1000
            blocked = self.is_blocked(status, body, headers)

            return SingleTestResult(
                technique=technique,
                verdict=BypassVerdict.BLOCKED if blocked else BypassVerdict.PASSED,
                status_code=status,
                response_length=len(body) if body else 0,
                blocked_reason=self.detect_block_reason(status, body) if blocked else None,
                duration_ms=duration,
                evidence={"body_preview": (body or "")[:200]},
            )
        except Exception as e:
            return SingleTestResult(
                technique=technique,
                verdict=BypassVerdict.ERROR,
                duration_ms=(time.time() - start) * 1000,
                blocked_reason=str(e),
                notes=f"{type(e).__name__}: {e}",
            )

    def _test_python_requests(self):
        import requests as req_lib
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
        }
        resp = req_lib.get(self.url, headers=headers, timeout=15, allow_redirects=True)
        return resp.status_code, resp.text, dict(resp.headers)

    def _test_urllib(self):
        import urllib.request
        import ssl
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
            "Accept": "text/html",
        }
        req = urllib.request.Request(self.url, headers=headers)
        ctx = ssl.create_default_context()
        resp = urllib.request.urlopen(req, context=ctx, timeout=15)
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body, dict(resp.headers)

    def _test_cffi_chrome(self):
        """Test with Chrome TLS fingerprint"""
        from curl_cffi import requests as cffi_req
        resp = cffi_req.get(
            self.url, 
            impersonate="chrome124",  # ✅ Fixed: specific version
            timeout=15, 
            allow_redirects=True
        )
        return resp.status_code, resp.text, dict(resp.headers)

    def _test_cffi_firefox(self):
        """Test with Firefox TLS fingerprint"""
        from curl_cffi import requests as cffi_req
        resp = cffi_req.get(
            self.url, 
            impersonate="firefox120",  # ✅ Fixed: was "firefox" (invalid)
            timeout=15, 
            allow_redirects=True,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0"
            }
        )
        return resp.status_code, resp.text, dict(resp.headers)

    def _test_cffi_safari(self):
        """Test with Safari TLS fingerprint"""
        from curl_cffi import requests as cffi_req
        resp = cffi_req.get(
            self.url, 
            impersonate="safari17_0",  # ✅ Fixed: was "safari" (invalid)
            timeout=15, 
            allow_redirects=True,
            headers={
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15"
            }
        )
        return resp.status_code, resp.text, dict(resp.headers)