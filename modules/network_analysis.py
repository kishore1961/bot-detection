"""
Module 6: Network Call Analysis
Analyzes outgoing network requests for data collection patterns
"""

from urllib.parse import urlparse
from modules.base import BaseModule
from analysis.entropy import calculate_entropy


class NetworkAnalysisModule(BaseModule):
    NAME = "network_analysis"
    DESCRIPTION = "Network request analysis for data collection detection"
    WEIGHT = 10

    async def run(self, **kwargs):
        page = kwargs.get("page")
        browser_mgr = kwargs.get("browser_mgr")

        if not page or not browser_mgr:
            return self._build_result(data={"error": "No browser available"})

        # ── Get captured network data ──
        collected = browser_mgr.get_collected_data()
        requests = collected.get("network_requests", [])
        responses = collected.get("network_responses", [])

        data = {
            "total_requests": len(requests),
            "total_responses": len(responses),
        }

        target_domain = urlparse(self.url).netloc

        # ── Categorize requests ──
        self._log(f"Analyzing {len(requests)} network requests...")

        post_requests = []
        third_party_posts = []
        beacon_requests = []
        suspicious_requests = []

        for req in requests:
            req_domain = urlparse(req.get("url", "")).netloc
            method = req.get("method", "GET")
            post_data = req.get("post_data")
            resource_type = req.get("resource_type", "")

            # ── POST requests ──
            if method == "POST":
                post_entry = {
                    "url": req["url"],
                    "domain": req_domain,
                    "post_data_length": len(post_data) if post_data else 0,
                    "is_third_party": req_domain != target_domain,
                    "resource_type": resource_type,
                }

                # Calculate entropy of post data
                if post_data and len(post_data) > 20:
                    post_entry["post_data_entropy"] = round(
                        calculate_entropy(post_data), 2
                    )

                post_requests.append(post_entry)

                # Third-party POST (data exfiltration)
                if req_domain != target_domain and req_domain:
                    third_party_posts.append(post_entry)

            # ── XHR/Fetch with no user interaction ──
            if resource_type in ("xhr", "fetch"):
                is_suspicious = False
                reasons = []

                # Large POST body
                if method == "POST" and post_data and len(post_data) > 500:
                    is_suspicious = True
                    reasons.append(f"large_post_body ({len(post_data)} bytes)")

                # High entropy POST body
                if post_data and len(post_data) > 20:
                    entropy = calculate_entropy(post_data)
                    if entropy > 4.5:
                        is_suspicious = True
                        reasons.append(f"high_entropy_body ({entropy:.2f})")

                # Third party destination
                if req_domain != target_domain and req_domain:
                    is_suspicious = True
                    reasons.append("third_party_destination")

                if is_suspicious:
                    suspicious_requests.append({
                        "url": req["url"],
                        "method": method,
                        "reasons": reasons,
                        "post_data_length": len(post_data) if post_data else 0,
                    })

        data["post_requests"] = len(post_requests)
        data["third_party_posts"] = len(third_party_posts)
        data["suspicious_requests"] = suspicious_requests

        # ── Check for collector-like endpoints ──
        collector_endpoints = []
        for req in requests:
            url_lower = req.get("url", "").lower()
            path = urlparse(url_lower).path

            # Heuristic: collector endpoint patterns
            collector_signals = 0
            if req.get("method") == "POST":
                collector_signals += 1
            if any(kw in path for kw in [
                "collect", "beacon", "sensor", "telemetry", "track",
                "pixel", "event", "log", "report", "analytics", "monitor"
            ]):
                collector_signals += 2
            if req.get("post_data") and len(req.get("post_data", "")) > 200:
                collector_signals += 1

            if collector_signals >= 3:
                collector_endpoints.append({
                    "url": req["url"],
                    "method": req.get("method"),
                    "signals": collector_signals,
                })

        data["collector_endpoints"] = collector_endpoints

        # ── Scoring ──
        if suspicious_requests:
            self.score += min(len(suspicious_requests) * 10, 30)
            self.add_finding(
                f"{len(suspicious_requests)} suspicious outgoing request(s) detected",
                severity="high",
                evidence=suspicious_requests[:10]
            )

        if third_party_posts:
            self.score += min(len(third_party_posts) * 15, 30)
            self.add_finding(
                f"{len(third_party_posts)} third-party POST request(s) "
                f"(data exfiltration to external domain)",
                severity="high",
                evidence=[{
                    "url": p["url"],
                    "data_size": p["post_data_length"]
                } for p in third_party_posts[:10]]
            )

        if collector_endpoints:
            self.score += 20
            self.add_finding(
                f"{len(collector_endpoints)} collector-like endpoint(s) detected",
                severity="high",
                evidence=collector_endpoints
            )

        # ── Check for WebSocket connections ──
        ws_requests = [r for r in requests if r.get("url", "").startswith("wss://") or
                       r.get("url", "").startswith("ws://")]
        if ws_requests:
            data["websocket_connections"] = len(ws_requests)
            self.score += 10
            self.add_finding(
                f"{len(ws_requests)} WebSocket connection(s) (real-time monitoring)",
                severity="medium",
                evidence=[r["url"] for r in ws_requests]
            )

        self.score = min(self.score, 100)
        return self._build_result(data=data)