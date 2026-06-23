"""
Scoring Engine - Fixed
Better weights, correlation bonuses, capability-based scoring
"""


class ScoringEngine:
    """Combines module scores into final bot management assessment"""

    WEIGHTS = {
        "response_diff": 12,
        "js_behavior": 22,
        "cookies": 8,
        "fingerprint": 22,
        "events": 18,
        "network": 8,
        "challenge": 5,
        "tls": 5,
    }

    CLASSIFICATIONS = [
        (0, 15, "NONE", "No bot management detected"),
        (16, 30, "UNLIKELY", "Bot management unlikely but some signals present"),
        (31, 45, "POSSIBLE", "Bot management possibly present"),
        (46, 65, "LIKELY", "Bot management likely present"),
        (66, 80, "CONFIRMED", "Bot management confirmed"),
        (81, 100, "ADVANCED", "Advanced bot management confirmed"),
    ]

    STRENGTH_LEVELS = [
        (0, 15, "NONE"),
        (16, 35, "BASIC"),
        (36, 55, "MODERATE"),
        (56, 75, "STRONG"),
        (76, 100, "ENTERPRISE"),
    ]

    def calculate(self, module_results):
        """Calculate final score with correlation bonuses"""

        # ── Base weighted score ──
        total_weight = 0
        weighted_score = 0
        module_scores = {}

        for mod_name, result in module_results.items():
            weight = self.WEIGHTS.get(mod_name, 10)
            score = result.get("score", 0)
            module_scores[mod_name] = score
            weighted_score += score * weight
            total_weight += weight

        if total_weight > 0:
            base_score = round(weighted_score / total_weight)
        else:
            base_score = 0

        # ── Correlation bonuses ──
        # Multiple signals from different modules = much more confident
        bonus = 0
        active_modules = sum(1 for s in module_scores.values() if s > 15)

        if active_modules >= 5:
            bonus += 20  # 5+ modules detecting something = strong signal
        elif active_modules >= 4:
            bonus += 15
        elif active_modules >= 3:
            bonus += 10
        elif active_modules >= 2:
            bonus += 5

        # Specific high-value combinations
        fp_score = module_scores.get("fingerprint", 0)
        event_score = module_scores.get("events", 0)
        js_score = module_scores.get("js_behavior", 0)
        network_score = module_scores.get("network", 0)
        cookie_score = module_scores.get("cookies", 0)
        response_score = module_scores.get("response_diff", 0)

        # Fingerprinting + behavioral monitoring = definite bot management
        if fp_score >= 30 and event_score >= 30:
            bonus += 15

        # JS obfuscation + data collection = bot management
        if js_score >= 30 and network_score >= 30:
            bonus += 10

        # Response differential + cookies = detection active
        if response_score >= 20 and cookie_score >= 15:
            bonus += 5

        # High single-module score should pull up overall
        max_module_score = max(module_scores.values()) if module_scores else 0
        if max_module_score >= 70:
            bonus += 10
        elif max_module_score >= 50:
            bonus += 5

        final_score = min(base_score + bonus, 100)

        # ── Classify ──
        classification = "UNKNOWN"
        classification_desc = "Unknown"
        for low, high, label, desc in self.CLASSIFICATIONS:
            if low <= final_score <= high:
                classification = label
                classification_desc = desc
                break

        strength = "UNKNOWN"
        for low, high, label in self.STRENGTH_LEVELS:
            if low <= final_score <= high:
                strength = label
                break

        # ── Collect findings ──
        all_findings = []
        for mod_name, result in module_results.items():
            for finding in result.get("findings", []):
                finding["module"] = mod_name
                all_findings.append(finding)

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 5))

        # ── Capabilities ──
        capabilities = self._detect_capabilities(module_results)

        return {
            "final_score": final_score,
            "base_score": base_score,
            "correlation_bonus": bonus,
            "classification": classification,
            "classification_description": classification_desc,
            "strength": strength,
            "module_scores": module_scores,
            "active_modules": active_modules,
            "all_findings": all_findings,
            "capabilities": capabilities,
            "modules": module_results,
        }

    def _detect_capabilities(self, module_results):
        """Detect specific bot management capabilities"""
        capabilities = {
            "tls_fingerprinting": False,
            "js_challenge": False,
            "browser_fingerprinting": False,
            "behavioral_monitoring": False,
            "device_fingerprinting": False,
            "data_collection": False,
            "cookie_tracking": False,
            "captcha": False,
            "proof_of_work": False,
            "dom_monitoring": False,
            "bot_detection_code": False,
            "script_obfuscation": False,
        }

        # TLS
        tls = module_results.get("tls", {})
        if tls.get("score", 0) > 20:
            capabilities["tls_fingerprinting"] = True

        # Challenge
        challenge = module_results.get("challenge", {})
        if challenge.get("score", 0) > 10:
            capabilities["js_challenge"] = True
        for f in challenge.get("findings", []):
            desc = f.get("description", "").lower()
            if "captcha" in desc:
                capabilities["captcha"] = True
            if "proof-of-work" in desc:
                capabilities["proof_of_work"] = True

        # Fingerprint
        fp = module_results.get("fingerprint", {})
        fp_data = fp.get("data", {})
        techniques = fp_data.get("techniques_detected", [])
        if len(techniques) >= 2:
            capabilities["browser_fingerprinting"] = True
            capabilities["device_fingerprinting"] = True
        elif len(techniques) >= 1:
            capabilities["browser_fingerprinting"] = True

        # Events
        events = module_results.get("events", {})
        if events.get("score", 0) > 20:
            capabilities["behavioral_monitoring"] = True
        events_data = events.get("data", {})
        if events_data.get("mutation_observers", 0) > 0:
            capabilities["dom_monitoring"] = True

        # Network
        network = module_results.get("network", {})
        if network.get("score", 0) > 15:
            capabilities["data_collection"] = True

        # Cookies
        cookies = module_results.get("cookies", {})
        if cookies.get("score", 0) > 10:
            capabilities["cookie_tracking"] = True

        # JS behavior
        js = module_results.get("js_behavior", {})
        js_data = js.get("data", {})
        if js_data.get("bot_detection_code", {}).get("total_patterns", 0) > 0:
            capabilities["bot_detection_code"] = True
        ext = js_data.get("external_scripts", {})
        if ext.get("obfuscated_scripts"):
            capabilities["script_obfuscation"] = True
        obf = js_data.get("obfuscation", [])
        if obf:
            capabilities["script_obfuscation"] = True

        return capabilities