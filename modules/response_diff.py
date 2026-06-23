"""
Module 1: Response Differential Analysis
Fixed: Smarter comparison that ignores normal dynamic content
"""

import hashlib
import asyncio
from modules.base import BaseModule
from utils.http_client import HTTPClient


class ResponseDiffModule(BaseModule):
    NAME = "response_diff"
    DESCRIPTION = "Response differential analysis across client types"
    WEIGHT = 15

    # Minimum body length difference ratio to consider significant
    SIGNIFICANT_LENGTH_RATIO = 0.15  # 15% difference
    # Minimum absolute length difference
    SIGNIFICANT_LENGTH_DIFF = 500  # 500 bytes

    async def run(self, **kwargs):
        page = kwargs.get("page")
        browser_mgr = kwargs.get("browser_mgr")

        http_client = HTTPClient(verbose=self.verbose)
        responses = {}

        # ── Send requests from different identities ──
        self._log("Sending raw Python HTTP request...")
        responses["raw_python"] = await http_client.get_raw(self.url)

        self._log("Sending browser-TLS request (curl_cffi)...")
        responses["browser_tls"] = await http_client.get_browser_tls(self.url)

        self._log("Sending minimal headers request...")
        responses["minimal"] = await http_client.get_minimal(self.url)

        self._log("Sending bot User-Agent request...")
        responses["bot_ua"] = await http_client.get_with_bot_ua(self.url)

        self._log("Sending no User-Agent request...")
        responses["no_ua"] = await http_client.get_no_ua(self.url)

        # Browser response
        if page:
            self._log("Getting browser response...")
            try:
                browser_content = await page.content()
                responses["real_browser"] = {
                    "status": 200,
                    "body_hash": hashlib.sha256(browser_content.encode()).hexdigest(),
                    "body_length": len(browser_content),
                    "body_snippet": browser_content[:500],
                }
            except Exception as e:
                self._log(f"Browser content error: {e}")

        # ── Analysis ──
        data = self._analyze_responses(responses)
        return self._build_result(data=data)

    def _analyze_responses(self, responses):
        """Compare responses with smarter difference detection"""
        status_map = {}
        length_map = {}
        hash_map = {}

        for name, resp in responses.items():
            if resp and not resp.get("error"):
                status_map[name] = resp.get("status")
                length_map[name] = resp.get("body_length", 0)
                hash_map[name] = resp.get("body_hash")

        # ══════════════════════════════════════════════════
        # CHECK 1: Status code differences (STRONG signal)
        # ══════════════════════════════════════════════════
        unique_statuses = set(s for s in status_map.values() if s is not None)

        if len(unique_statuses) > 1:
            # Check if any client gets blocked (403/429/503)
            blocked_clients = {
                name: status for name, status in status_map.items()
                if status in (403, 429, 503)
            }
            allowed_clients = {
                name: status for name, status in status_map.items()
                if status == 200
            }

            if blocked_clients and allowed_clients:
                self.score += 30
                self.add_finding(
                    f"Some clients BLOCKED, others ALLOWED - "
                    f"blocked: {list(blocked_clients.keys())}, "
                    f"allowed: {list(allowed_clients.keys())}",
                    severity="high",
                    evidence={"blocked": blocked_clients, "allowed": allowed_clients}
                )

        # ══════════════════════════════════════════════════════
        # CHECK 2: Significant body length differences
        # (NOT just any hash difference)
        # ══════════════════════════════════════════════════════
        if len(length_map) >= 2:
            lengths = list(length_map.values())
            max_len = max(lengths) if lengths else 0
            min_len = min(lengths) if lengths else 0

            if max_len > 0:
                length_diff_ratio = (max_len - min_len) / max_len
                length_diff_abs = max_len - min_len

                if (length_diff_ratio > self.SIGNIFICANT_LENGTH_RATIO and
                        length_diff_abs > self.SIGNIFICANT_LENGTH_DIFF):

                    # Find which client gets the short response
                    short_client = min(length_map, key=length_map.get)
                    long_client = max(length_map, key=length_map.get)

                    # Only flag if raw/bot gets shorter (block page)
                    # or dramatically different page
                    if short_client in ("raw_python", "bot_ua", "no_ua", "minimal"):
                        self.score += 20
                        self.add_finding(
                            f"Significant content difference: "
                            f"{short_client} gets {length_map[short_client]} bytes vs "
                            f"{long_client} gets {length_map[long_client]} bytes "
                            f"({length_diff_ratio:.0%} difference)",
                            severity="high",
                            evidence={
                                "short_client": short_client,
                                "short_length": length_map[short_client],
                                "long_client": long_client,
                                "long_length": length_map[long_client],
                                "ratio": round(length_diff_ratio, 2),
                            }
                        )
                    elif length_diff_ratio > 0.5:
                        # More than 50% difference for any client pair
                        self.score += 10
                        self.add_finding(
                            f"Large content variation between clients "
                            f"({length_diff_ratio:.0%} difference)",
                            severity="medium",
                            evidence=length_map
                        )
                # Small differences (< 15%) are NORMAL (timestamps, tokens, etc.)
                # We intentionally do NOT flag these

        # ══════════════════════════════════════════════════════════
        # CHECK 3: Raw Python blocked but browser TLS works
        # ══════════════════════════════════════════════════════════
        raw_status = status_map.get("raw_python")
        browser_tls_status = status_map.get("browser_tls")
        browser_status = status_map.get("real_browser")

        if raw_status and raw_status in (403, 429, 503):
            if browser_tls_status == 200:
                self.score += 25
                self.add_finding(
                    "Raw Python HTTP BLOCKED, browser TLS ALLOWED - "
                    "TLS fingerprinting active",
                    severity="high",
                    evidence={"raw": raw_status, "browser_tls": browser_tls_status}
                )
            elif browser_status == 200:
                self.score += 20
                self.add_finding(
                    "Raw Python HTTP BLOCKED, real browser ALLOWED",
                    severity="high",
                    evidence={"raw": raw_status, "browser": browser_status}
                )

        # ══════════════════════════════════════════════════════════
        # CHECK 4: Bot UA specifically blocked
        # ══════════════════════════════════════════════════════════
        bot_status = status_map.get("bot_ua")
        if bot_status and bot_status in (403, 429, 503):
            normal_status = status_map.get("browser_tls", status_map.get("raw_python"))
            if normal_status and normal_status == 200:
                self.score += 15
                self.add_finding(
                    "Bot User-Agent specifically BLOCKED",
                    severity="medium",
                    evidence={"bot_ua": bot_status, "normal": normal_status}
                )

        # Cap score
        self.score = min(self.score, 100)

        # Safely compute length variation
        valid_lengths = [v for v in length_map.values() if v is not None and isinstance(v, (int, float))]
        max_len_val = max(valid_lengths) if valid_lengths else 0
        min_len_val = min(valid_lengths) if valid_lengths else 0

        return {
            "responses": {
                name: {
                    "status": resp.get("status"),
                    "body_length": resp.get("body_length"),
                    "body_hash": resp.get("body_hash"),
                    "error": resp.get("error"),
                }
                for name, resp in responses.items() if resp
            },
            "unique_statuses": list(unique_statuses),
            "length_variation": {
                "max": max_len_val,
                "min": min_len_val,
                "ratio": round(
                    (max_len_val - min_len_val) / max(max_len_val, 1), 2
                ),
            },
        }