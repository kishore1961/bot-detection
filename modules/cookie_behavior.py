"""
Module 3: Cookie Behavior Analysis
Detects JS-generated cookies, cookie entropy, and cookie-gating
"""

import hashlib
import asyncio
from modules.base import BaseModule
from utils.http_client import HTTPClient
from analysis.entropy import calculate_entropy


class CookieBehaviorModule(BaseModule):
    NAME = "cookie_behavior"
    DESCRIPTION = "Cookie behavior analysis (JS cookies, entropy, gating)"
    WEIGHT = 10

    async def run(self, **kwargs):
        page = kwargs.get("page")
        browser_mgr = kwargs.get("browser_mgr")

        if not page:
            return self._build_result(data={"error": "No browser page available"})

        http_client = HTTPClient(verbose=self.verbose)
        data = {}

        # ── Step 1: Get server-set cookies (from HTTP response) ──
        self._log("Getting server-set cookies via HTTP...")
        http_response = await http_client.get_browser_tls(self.url)
        server_cookies = http_response.get("cookies", {})
        data["server_cookies"] = server_cookies

        # ── Step 2: Get browser cookies (after JS execution) ──
        self._log("Getting browser cookies after JS execution...")
        browser_cookies = await page.evaluate("""
            () => {
                const cookies = {};
                document.cookie.split(';').forEach(c => {
                    const parts = c.trim().split('=');
                    if (parts.length >= 2) {
                        cookies[parts[0].trim()] = parts.slice(1).join('=').trim();
                    }
                });
                return cookies;
            }
        """)
        data["browser_cookies"] = browser_cookies

        # ── Step 3: Find JS-generated cookies ──
        server_cookie_names = set(server_cookies.keys())
        browser_cookie_names = set(browser_cookies.keys())
        js_generated = browser_cookie_names - server_cookie_names

        data["js_generated_cookies"] = {
            name: browser_cookies[name] for name in js_generated
        }

        if js_generated:
            self.score += min(len(js_generated) * 10, 30)
            self.add_finding(
                f"{len(js_generated)} JavaScript-generated cookie(s) detected",
                severity="high",
                evidence=list(js_generated)
            )

        # ── Step 4: Analyze cookie value entropy ──
        self._log("Analyzing cookie entropy...")
        high_entropy_cookies = []
        for name, value in browser_cookies.items():
            if len(value) > 10:
                entropy = calculate_entropy(value)
                if entropy > 4.0:  # High entropy threshold
                    high_entropy_cookies.append({
                        "name": name,
                        "entropy": round(entropy, 2),
                        "value_length": len(value),
                        "js_generated": name in js_generated,
                    })

        data["high_entropy_cookies"] = high_entropy_cookies

        if high_entropy_cookies:
            js_high_entropy = [c for c in high_entropy_cookies if c["js_generated"]]
            if js_high_entropy:
                self.score += 20
                self.add_finding(
                    f"{len(js_high_entropy)} JS-generated high-entropy cookie(s) "
                    f"(likely fingerprint/token)",
                    severity="high",
                    evidence=js_high_entropy
                )

        # ── Step 5: Cookie regeneration test ──
        self._log("Testing cookie regeneration...")
        regen_data = await self._test_cookie_regeneration(page)
        data["regeneration"] = regen_data

        # ── Step 6: Cookie gating test ──
        self._log("Testing cookie gating (access without cookies)...")
        gating_data = await self._test_cookie_gating(http_client, browser_cookies)
        data["gating"] = gating_data

        # Cap score
        self.score = min(self.score, 100)

        return self._build_result(data=data)

    async def _test_cookie_regeneration(self, page):
        """Delete cookies and reload to see if they regenerate"""
        # Get cookies before
        cookies_before = await page.evaluate("() => document.cookie")

        # Delete all cookies
        await page.evaluate("""
            () => {
                document.cookie.split(';').forEach(c => {
                    const name = c.split('=')[0].trim();
                    document.cookie = name + '=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/';
                });
            }
        """)

        # Reload page
        try:
            await page.reload(wait_until="networkidle", timeout=15000)
            await asyncio.sleep(3)
        except Exception:
            await asyncio.sleep(5)

        # Get cookies after
        cookies_after = await page.evaluate("""
            () => {
                const cookies = {};
                document.cookie.split(';').forEach(c => {
                    const parts = c.trim().split('=');
                    if (parts.length >= 2) {
                        cookies[parts[0].trim()] = parts.slice(1).join('=').trim();
                    }
                });
                return cookies;
            }
        """)

        regenerated = len(cookies_after) > 0
        if regenerated:
            self.score += 10
            self.add_finding(
                f"Cookies regenerated after deletion ({len(cookies_after)} cookies)",
                severity="medium",
                evidence={"count": len(cookies_after)}
            )

        return {
            "cookies_regenerated": regenerated,
            "count_after_regen": len(cookies_after),
        }

    async def _test_cookie_gating(self, http_client, browser_cookies):
        """Test if site requires cookies for access"""
        # Request without any cookies
        response_no_cookies = await http_client.get_browser_tls(self.url)

        # Request with browser cookies
        response_with_cookies = await http_client.get_browser_tls(
            self.url, cookies=browser_cookies
        )

        no_cookie_status = response_no_cookies.get("status")
        with_cookie_status = response_with_cookies.get("status")

        gated = False
        if no_cookie_status != with_cookie_status:
            gated = True
            self.score += 15
            self.add_finding(
                "Cookie gating detected: different response without cookies",
                severity="high",
                evidence={
                    "without_cookies": no_cookie_status,
                    "with_cookies": with_cookie_status,
                }
            )

        return {
            "gated": gated,
            "status_without_cookies": no_cookie_status,
            "status_with_cookies": with_cookie_status,
        }