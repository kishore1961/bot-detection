"""
Module 7: Challenge Detection
Detects JS challenges, CAPTCHAs, proof-of-work by triggering suspicious behavior
"""

import asyncio
from modules.base import BaseModule
from utils.http_client import HTTPClient


class ChallengeDetectModule(BaseModule):
    NAME = "challenge_detect"
    DESCRIPTION = "Challenge page and CAPTCHA detection"
    WEIGHT = 5

    async def run(self, **kwargs):
        page = kwargs.get("page")
        browser_mgr = kwargs.get("browser_mgr")

        http_client = HTTPClient(verbose=self.verbose)
        data = {}

        # ── Step 1: Check current page for challenge indicators ──
        self._log("Checking page for challenge indicators...")
        if page:
            challenge_check = await self._check_page_for_challenges(page)
            data["current_page"] = challenge_check

        # ── Step 2: Send a suspicious request and see if challenge triggers ──
        self._log("Sending suspicious requests to trigger challenges...")
        trigger_results = await self._trigger_challenge(http_client)
        data["trigger_tests"] = trigger_results

        # ── Step 3: Check for invisible challenges ──
        if page:
            self._log("Checking for invisible/transparent challenges...")
            invisible = await self._check_invisible_challenges(page)
            data["invisible_challenges"] = invisible

        self.score = min(self.score, 100)
        return self._build_result(data=data)

    async def _check_page_for_challenges(self, page):
        """Check current page content for challenge elements"""
        result = await page.evaluate("""
            () => {
                const html = document.documentElement.innerHTML.toLowerCase();
                const body = document.body ? document.body.innerText.toLowerCase() : '';
                
                return {
                    // CAPTCHA presence
                    has_captcha_iframe: !!document.querySelector(
                        'iframe[src*="captcha"], iframe[src*="challenge"]'
                    ),
                    has_captcha_div: !!document.querySelector(
                        '[class*="captcha"], [id*="captcha"], [class*="challenge"]'
                    ),
                    has_captcha_text: body.includes('captcha') || 
                                     body.includes('verify you are human') ||
                                     body.includes('bot detection') ||
                                     body.includes('please verify') ||
                                     body.includes('security check') ||
                                     body.includes('checking your browser') ||
                                     body.includes('just a moment') ||
                                     body.includes('please wait'),
                    
                    // JS challenge indicators
                    has_meta_refresh: !!document.querySelector('meta[http-equiv="refresh"]'),
                    has_noscript_warning: !!document.querySelector('noscript'),
                    
                    // Page structure analysis
                    body_text_length: body.length,
                    total_elements: document.querySelectorAll('*').length,
                    form_count: document.querySelectorAll('form').length,
                    input_count: document.querySelectorAll('input').length,
                    iframe_count: document.querySelectorAll('iframe').length,
                    
                    // Minimal page (challenge pages have very little content)
                    is_minimal_page: document.querySelectorAll('*').length < 50 &&
                                    body.length < 500,
                    
                    // Title hints
                    title: document.title,
                    title_suspicious: /challenge|security|verify|checking|wait|moment/i
                                     .test(document.title),
                };
            }
        """)

        if result.get("has_captcha_iframe") or result.get("has_captcha_div"):
            self.score += 20
            self.add_finding(
                "CAPTCHA element detected on page",
                severity="high",
                evidence=result
            )

        if result.get("has_captcha_text"):
            self.score += 15
            self.add_finding(
                "Challenge/verification text found on page",
                severity="high",
                evidence={"text_indicators": True}
            )

        if result.get("is_minimal_page") and result.get("title_suspicious"):
            self.score += 20
            self.add_finding(
                "Page appears to be a challenge/interstitial page",
                severity="high",
                evidence={
                    "title": result["title"],
                    "elements": result["total_elements"],
                    "text_length": result["body_text_length"],
                }
            )

        return result

    async def _trigger_challenge(self, http_client):
        """Send suspicious requests - only flag REAL blocks/challenges"""
        results = {}

        # Test 1: Rapid requests - only flag actual 429/403
        self._log("Test: Rapid requests...")
        rapid_results = []
        for i in range(5):
            resp = await http_client.get_browser_tls(self.url)
            rapid_results.append(resp.get("status"))

        results["rapid_requests"] = rapid_results

        # Only flag if we get ACTUAL block status codes
        block_count = sum(1 for s in rapid_results if s in (403, 429, 503))
        if block_count >= 2:
            self.score += 15
            self.add_finding(
                f"Rapid requests triggered blocking "
                f"({block_count}/{len(rapid_results)} requests blocked)",
                severity="high",
                evidence={"statuses": rapid_results, "block_count": block_count}
            )

        # Test 2: Headless detection - compare by STATUS CODE and SIGNIFICANT length diff
        self._log("Test: Headless browser detection...")
        resp_raw = await http_client.get_raw(self.url)
        resp_tls = await http_client.get_browser_tls(self.url)

        raw_status = resp_raw.get("status")
        tls_status = resp_tls.get("status")
        raw_length = resp_raw.get("body_length", 0)
        tls_length = resp_tls.get("body_length", 0)

        results["headless_test"] = {
            "raw_status": raw_status,
            "tls_status": tls_status,
            "raw_length": raw_length,
            "tls_length": tls_length,
        }

        # Only flag if status codes differ (actual blocking)
        if raw_status != tls_status:
            if raw_status in (403, 429, 503) and tls_status == 200:
                results["headless_detected"] = True
                self.score += 15
                self.add_finding(
                    f"Non-browser client BLOCKED (status {raw_status}), "
                    f"browser TLS client ALLOWED (status {tls_status})",
                    severity="high",
                    evidence={
                        "raw_status": raw_status,
                        "tls_status": tls_status,
                    }
                )
        elif raw_length > 0 and tls_length > 0:
            # Same status but check for SIGNIFICANT length difference
            max_len = max(raw_length, tls_length)
            diff_ratio = abs(raw_length - tls_length) / max_len if max_len > 0 else 0

            if diff_ratio > 0.5:
                # More than 50% size difference with same status = challenge page
                shorter = "raw" if raw_length < tls_length else "tls"

                # Check if shorter response looks like a challenge page
                shorter_resp = resp_raw if shorter == "raw" else resp_tls
                snippet = shorter_resp.get("body_snippet", "").lower()

                challenge_keywords = [
                    "challenge", "verify", "checking", "please wait",
                    "moment", "security", "blocked", "denied",
                    "captcha", "bot", "automated"
                ]

                if any(kw in snippet for kw in challenge_keywords):
                    results["headless_detected"] = True
                    self.score += 10
                    self.add_finding(
                        f"Non-browser client gets challenge/block page "
                        f"({diff_ratio:.0%} content difference)",
                        severity="medium",
                        evidence={
                            "raw_length": raw_length,
                            "tls_length": tls_length,
                            "diff_ratio": round(diff_ratio, 2),
                        }
                    )
            # Small differences (< 50%) are NOT flagged
            # They are normal dynamic content variations

        return results

    async def _check_invisible_challenges(self, page):
        """Check for invisible/transparent challenge mechanisms"""
        result = await page.evaluate("""
            () => {
                const results = {
                    hidden_iframes: [],
                    hidden_forms: [],
                    invisible_elements: [],
                    proof_of_work: false,
                };
                
                // Hidden iframes (invisible challenges)
                document.querySelectorAll('iframe').forEach(iframe => {
                    const style = window.getComputedStyle(iframe);
                    const rect = iframe.getBoundingClientRect();
                    if (rect.width <= 1 || rect.height <= 1 ||
                        style.display === 'none' || style.visibility === 'hidden' ||
                        style.opacity === '0') {
                        results.hidden_iframes.push({
                            src: iframe.src,
                            width: rect.width,
                            height: rect.height,
                        });
                    }
                });
                
                // Hidden forms (challenge submission)
                document.querySelectorAll('form').forEach(form => {
                    const style = window.getComputedStyle(form);
                    if (style.display === 'none' || style.visibility === 'hidden') {
                        results.hidden_forms.push({
                            action: form.action,
                            method: form.method,
                            inputs: Array.from(form.querySelectorAll('input')).map(
                                i => ({name: i.name, type: i.type})
                            ),
                        });
                    }
                });
                
                // Check for proof-of-work (heavy computation in scripts)
                const scripts = Array.from(document.querySelectorAll('script:not([src])'))
                    .map(s => s.textContent).join(' ');
                
                results.proof_of_work = /while\s*\(.*\)\s*\{/.test(scripts) &&
                    (/sha256|sha1|hash|crypto|digest/i.test(scripts) ||
                     /nonce|proof|work|solve|compute/i.test(scripts));
                
                return results;
            }
        """)

        if result.get("hidden_iframes"):
            self.score += 15
            self.add_finding(
                f"{len(result['hidden_iframes'])} hidden iframe(s) detected "
                f"(invisible challenge mechanism)",
                severity="high",
                evidence=result["hidden_iframes"]
            )

        if result.get("hidden_forms"):
            self.score += 10
            self.add_finding(
                f"{len(result['hidden_forms'])} hidden form(s) detected",
                severity="medium",
                evidence=result["hidden_forms"]
            )

        if result.get("proof_of_work"):
            self.score += 20
            self.add_finding(
                "Proof-of-work challenge pattern detected in scripts",
                severity="critical"
            )

        return result