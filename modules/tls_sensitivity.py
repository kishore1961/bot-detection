"""
Module 8: TLS Sensitivity Analysis
Tests if site responds differently to different TLS fingerprints
"""

import asyncio
from modules.base import BaseModule
from utils.http_client import HTTPClient


class TLSSensitivityModule(BaseModule):
    NAME = "tls_sensitivity"
    DESCRIPTION = "TLS and HTTP/2 fingerprint sensitivity analysis"
    WEIGHT = 5

    async def run(self, **kwargs):
        http_client = HTTPClient(verbose=self.verbose)
        data = {"tls_tests": {}, "analysis": {}}

        # ── Test 1: Python default TLS ──
        self._log("Testing with Python default TLS...")
        data["tls_tests"]["python_default"] = await http_client.get_raw(self.url)

        # ── Test 2: Chrome TLS fingerprint ──
        self._log("Testing with Chrome TLS fingerprint...")
        data["tls_tests"]["chrome"] = await http_client.get_browser_tls(
            self.url, impersonate="chrome120"
        )

        # ── Test 3: Firefox TLS fingerprint ──
        self._log("Testing with Firefox TLS fingerprint...")
        data["tls_tests"]["firefox"] = await http_client.get_browser_tls(
            self.url, impersonate="firefox"
        )

        # ── Test 4: Safari TLS fingerprint ──
        self._log("Testing with Safari TLS fingerprint...")
        data["tls_tests"]["safari"] = await http_client.get_browser_tls(
            self.url, impersonate="safari"
        )

        # ── Test 5: Old/weak TLS ──
        self._log("Testing with minimal/old TLS...")
        data["tls_tests"]["minimal"] = await http_client.get_minimal_tls(self.url)

        # ── Analysis ──
        statuses = {}
        for name, result in data["tls_tests"].items():
            if result and not result.get("error"):
                statuses[name] = result.get("status")

        data["analysis"]["statuses"] = statuses
        unique_statuses = set(statuses.values())
        data["analysis"]["unique_statuses"] = len(unique_statuses)

        if len(unique_statuses) > 1:
            # Different TLS fingerprints get different responses
            python_status = statuses.get("python_default")
            chrome_status = statuses.get("chrome")

            if python_status and chrome_status and python_status != chrome_status:
                self.score += 40
                self.add_finding(
                    "TLS fingerprinting detected: Python TLS blocked, browser TLS allowed",
                    severity="critical",
                    evidence=statuses
                )

            # Check if all browsers work but python doesn't
            browser_statuses = {k: v for k, v in statuses.items()
                               if k != "python_default" and k != "minimal"}
            browser_unique = set(browser_statuses.values())

            if len(browser_unique) == 1 and python_status not in browser_unique:
                self.score += 30
                self.add_finding(
                    "Non-browser TLS fingerprints are treated differently",
                    severity="high",
                    evidence=statuses
                )

            # Check if different browsers get different treatment
            if len(browser_unique) > 1:
                self.score += 20
                self.add_finding(
                    "Different browser TLS fingerprints get different responses",
                    severity="high",
                    evidence=browser_statuses
                )
        else:
            data["analysis"]["conclusion"] = "No TLS sensitivity detected"

        # ── Content length comparison ──
        content_lengths = {}
        for name, result in data["tls_tests"].items():
            if result and not result.get("error"):
                content_lengths[name] = result.get("body_length", 0)

        unique_lengths = set(content_lengths.values())
        if len(unique_lengths) > 1:
            # Same status but different content
            if len(unique_statuses) == 1:
                self.score += 15
                self.add_finding(
                    "Same status but different content for different TLS fingerprints",
                    severity="medium",
                    evidence=content_lengths
                )

        data["analysis"]["content_lengths"] = content_lengths

        self.score = min(self.score, 100)
        return self._build_result(data=data)