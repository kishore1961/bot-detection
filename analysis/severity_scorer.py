"""
Severity Scorer
Reads detection module results and produces per-layer severity assessment.
This is the BRAIN of the severity system.

It does NOT change detection logic.
It INTERPRETS detection results into severity levels.
"""

from models.severity import (
    Severity, BypassDifficulty,
    LAYERS, COMBO_RULES, LAYER_SYNERGY_RULES, BYPASS_ESTIMATION_RULES,
    boost_severity, max_severity, min_severity_nonzero, severity_to_score,
)


class SeverityScorer:
    """
    Takes module results from detection phase.
    Produces per-layer severity assessment.
    """

    def __init__(self, verbose=False):
        self.verbose = verbose

    def _log(self, msg):
        if self.verbose:
            print(f"  [severity] {msg}")

    def assess(self, module_results):
        """
        Main entry point.

        Args:
            module_results: dict of module_name -> result dict
                Each result has: score, findings, data

        Returns:
            Severity assessment dict
        """

        # ── Step 1: Extract component evidence ──
        self._log("Extracting component evidence from module results...")
        components = self._extract_components(module_results)

        # ── Step 2: Calculate component severities ──
        self._log("Calculating component severities...")
        component_severities = self._calculate_component_severities(components)

        # ── Step 3: Build layers ──
        self._log("Building layer assessments...")
        layers = self._build_layers(component_severities)

        # ── Step 4: Calculate overall severity ──
        self._log("Calculating overall severity...")
        overall = self._calculate_overall(layers)

        # ── Step 5: Estimate bypass difficulty ──
        self._log("Estimating bypass difficulty...")
        bypass = self._estimate_bypass_difficulty(layers)

        # ── Step 6: Build severity matrix ──
        severity_matrix = self._build_severity_matrix(layers, component_severities)

        # ── Build final result ──
        layer_severities = {
            name: data["severity"] for name, data in layers.items()
        }

        active_layers = [
            name for name, data in layers.items()
            if data["severity"] > Severity.NONE
        ]

        weakest = None
        strongest = None
        if active_layers:
            weakest = min(active_layers, key=lambda n: layers[n]["severity"])
            strongest = max(active_layers, key=lambda n: layers[n]["severity"])

        return {
            "summary": {
                "overall_severity": overall["severity"].label,
                "overall_score": overall["score"],
                "bypass_difficulty": bypass["difficulty"].label,
                "bypass_difficulty_description": bypass["difficulty"].description,
                "bypass_tools": bypass["difficulty"].tools,
                "protection_level": overall["protection_level"],
                "active_layers": len(active_layers),
                "total_layers": len(LAYERS),
                "weakest_layer": weakest,
                "strongest_layer": strongest,
                "weakest_layer_severity": layers[weakest]["severity"].label if weakest else "NONE",
                "strongest_layer_severity": layers[strongest]["severity"].label if strongest else "NONE",
            },
            "layers": {
                name: {
                    "name": LAYERS[name]["name"],
                    "description": LAYERS[name]["description"],
                    "severity": data["severity"].label,
                    "severity_value": data["severity"].value,
                    "score": data["score"],
                    "components": data["components"],
                    "active_components": data["active_components"],
                    "total_components": data["total_components"],
                    "combos_triggered": data["combos_triggered"],
                }
                for name, data in layers.items()
            },
            "severity_matrix": severity_matrix,
            "bypass_estimation": {
                "difficulty": bypass["difficulty"].label,
                "difficulty_value": bypass["difficulty"].value,
                "description": bypass["difficulty"].description,
                "tools_needed": bypass["difficulty"].tools,
                "reasoning": bypass["reasoning"],
            },
        }

    # ══════════════════════════════════════════════════════════
    # STEP 1: EXTRACT COMPONENT EVIDENCE
    # ══════════════════════════════════════════════════════════

    def _extract_components(self, module_results):
        """
        Read module data and extract evidence for each component.
        Returns dict of component_name -> evidence dict
        """
        components = {}

        # ── From tls_sensitivity ──
        tls = module_results.get("tls", {})
        tls_data = tls.get("data", {})
        tls_analysis = tls_data.get("analysis", {})
        tls_statuses = tls_analysis.get("statuses", {})

        components["tls_fingerprinting"] = {
            "detected": tls.get("score", 0) > 0,
            "score": tls.get("score", 0),
            "python_blocked": tls_statuses.get("python_default") in (403, 429, 503),
            "browser_tls_works": tls_statuses.get("chrome") == 200,
            "different_statuses": tls_analysis.get("unique_statuses", 1) > 1,
            "different_content": len(set(
                (tls_analysis.get("content_lengths") or {}).values()
            )) > 1,
        }

        # ── From response_diff ──
        resp = module_results.get("response_diff", {})
        resp_data = resp.get("data", {})
        responses = resp_data.get("responses", {})

        raw_status = (responses.get("raw_python") or {}).get("status")
        browser_status = (responses.get("real_browser") or {}).get("status")
        bot_ua_status = (responses.get("bot_ua") or {}).get("status")

        components["response_discrimination"] = {
            "detected": resp.get("score", 0) >= 20,
            "score": resp.get("score", 0) if resp.get("score", 0) >= 20 else 0,
            "raw_blocked": raw_status in (403, 429, 503),
            "bot_ua_blocked": bot_ua_status in (403, 429, 503),
            "browser_works": browser_status == 200,
            "content_differs": len(resp_data.get("unique_statuses", [])) > 1,
            "unique_statuses": len(resp_data.get("unique_statuses", [1])),
        }

        # ── From challenge_detect ──
        # MUST come before js_challenge since js_challenge uses these variables
        challenge = module_results.get("challenge", {})
        challenge_data = challenge.get("data", {})
        trigger_tests = challenge_data.get("trigger_tests", {})
        rapid_results = trigger_tests.get("rapid_requests", [])
        current_page = challenge_data.get("current_page", {})
        invisible = challenge_data.get("invisible_challenges", {})

        # ── Rate limiting ──
        components["rate_limiting"] = {
            "detected": any(s in (403, 429, 503) for s in rapid_results) if rapid_results else False,
            "score": 50 if any(s in (429,) for s in rapid_results) else 0,
            "blocked_statuses": [s for s in rapid_results if s in (403, 429, 503)],
        }

        # ── JS Challenge ──
        js_challenge_detected = (
            current_page.get("has_captcha_text", False) or
            current_page.get("is_minimal_page", False) or
            current_page.get("has_meta_refresh", False) or
            (trigger_tests.get("headless_detected", False) and
             challenge.get("score", 0) >= 15)
        )

        components["js_challenge"] = {
            "detected": js_challenge_detected,
            "score": challenge.get("score", 0) if js_challenge_detected else 0,
            "has_text_challenge": current_page.get("has_captcha_text", False),
            "has_meta_refresh": current_page.get("has_meta_refresh", False),
            "is_interstitial": current_page.get("is_minimal_page", False),
            "headless_detected": trigger_tests.get("headless_detected", False),
        }

        # ── CAPTCHA ──
        components["captcha"] = {
            "detected": (
                current_page.get("has_captcha_iframe", False) or
                current_page.get("has_captcha_div", False)
            ),
            "score": 80 if current_page.get("has_captcha_iframe", False) else 0,
        }

        # ── Proof of Work ──
        components["proof_of_work"] = {
            "detected": invisible.get("proof_of_work", False) if invisible else False,
            "score": 90 if (invisible or {}).get("proof_of_work", False) else 0,
        }

        # ── From js_behavior ──
        js = module_results.get("js_behavior", {})
        js_data = js.get("data", {})
        bot_code = js_data.get("bot_detection_code", {})
        ext_scripts = js_data.get("external_scripts", {})
        obf_data = js_data.get("obfuscation", [])

        bot_patterns = bot_code.get("patterns_found", {}) if bot_code else {}

        components["environment_checks"] = {
            "detected": bool(bot_patterns),
            "score": min(len(bot_patterns) * 10, 100),
            "patterns_found": bot_patterns,
            "checks_webdriver": "webdriver_check" in bot_patterns,
            "checks_phantom": "phantom_check" in bot_patterns,
            "checks_selenium": "selenium_check" in bot_patterns,
            "checks_headless": "headless_check" in bot_patterns,
            "total_patterns": len(bot_patterns),
        }

        components["script_obfuscation"] = {
            "detected": bool(ext_scripts.get("obfuscated_scripts", [])) or bool(obf_data),
            "score": js.get("score", 0),
            "obfuscated_count": len(ext_scripts.get("obfuscated_scripts", [])),
            "max_confidence": max(
                [s.get("obfuscation_confidence", 0)
                 for s in ext_scripts.get("obfuscated_scripts", [])] or [0]
            ),
            "large_scripts": len(ext_scripts.get("large_scripts", [])),
        }

        # ── From fingerprint_detect ──
        fp = module_results.get("fingerprint", {})
        fp_data = fp.get("data", {})
        techniques = fp_data.get("techniques_detected", [])

        for technique, component_name in [
            ("canvas_fingerprinting", "canvas"),
            ("webgl_fingerprinting", "webgl"),
            ("audio_fingerprinting", "audio"),
            ("font_fingerprinting", "fonts"),
            ("font_api_fingerprinting", "fonts"),
            ("navigator_profiling", "navigator_profiling"),
            ("screen_fingerprinting", "screen_display"),
            ("timezone_fingerprinting", "timezone_locale"),
            ("hardware_fingerprinting", "navigator_profiling"),
            ("plugin_enumeration", "navigator_profiling"),
            ("webdriver_check", "environment_checks"),
            ("headless_detection", "environment_checks"),
        ]:
            if technique in techniques:
                if component_name not in components:
                    components[component_name] = {
                        "detected": False, "score": 0
                    }
                components[component_name]["detected"] = True
                components[component_name]["score"] = max(
                    components[component_name].get("score", 0), 60
                )

        # Ensure all fingerprint components exist
        for comp in ["canvas", "webgl", "audio", "fonts",
                     "navigator_profiling", "screen_display", "timezone_locale"]:
            if comp not in components:
                components[comp] = {"detected": False, "score": 0}

        # Add hook-level evidence if available
        canvas_hook = fp_data.get("canvas_hook", {})
        if canvas_hook and canvas_hook.get("events", 0) > 0:
            components["canvas"]["detected"] = True
            components["canvas"]["runtime_confirmed"] = True
            components["canvas"]["score"] = max(components["canvas"]["score"], 80)

        webgl_hook = fp_data.get("webgl_hook", {})
        if webgl_hook and webgl_hook.get("params"):
            components["webgl"]["detected"] = True
            components["webgl"]["runtime_confirmed"] = True
            components["webgl"]["score"] = max(components["webgl"]["score"], 80)

        audio_hook = fp_data.get("audio_hook", {})
        if audio_hook and audio_hook.get("events", 0) > 0:
            components["audio"]["detected"] = True
            components["audio"]["runtime_confirmed"] = True
            components["audio"]["score"] = max(components["audio"]["score"], 80)

        nav_data = fp_data.get("navigator_accesses", 0)
        nav_props = fp_data.get("navigator_properties_accessed", [])
        if nav_data and nav_data > 3:
            components["navigator_profiling"]["detected"] = True
            components["navigator_profiling"]["score"] = max(
                components["navigator_profiling"]["score"],
                min(nav_data * 10, 80)
            )
            components["navigator_profiling"]["properties_accessed"] = nav_props

        # ── From event_listener ──
        events = module_results.get("events", {})
        events_data = events.get("data", {})
        monitored = set(events_data.get("monitored_behavioral_events", []))
        script_events = set(events_data.get("script_behavioral_events", []))
        all_events = monitored | script_events

        mouse_events = all_events & {
            'mousemove', 'mousedown', 'mouseup', 'pointermove', 'pointerdown'
        }
        keyboard_events = all_events & {'keydown', 'keyup', 'keypress'}
        touch_events = all_events & {'touchstart', 'touchmove', 'touchend'}
        scroll_events = all_events & {'scroll', 'wheel'}
        visibility_events = all_events & {
            'visibilitychange', 'focus', 'blur', 'pagehide', 'pageshow'
        }

        components["mouse_tracking"] = {
            "detected": bool(mouse_events),
            "score": min(len(mouse_events) * 20, 100) if mouse_events else 0,
            "events": list(mouse_events),
        }
        components["keyboard_tracking"] = {
            "detected": bool(keyboard_events),
            "score": min(len(keyboard_events) * 25, 100) if keyboard_events else 0,
            "events": list(keyboard_events),
        }
        components["touch_tracking"] = {
            "detected": bool(touch_events),
            "score": min(len(touch_events) * 25, 80) if touch_events else 0,
            "events": list(touch_events),
        }
        components["scroll_tracking"] = {
            "detected": bool(scroll_events),
            "score": min(len(scroll_events) * 25, 60) if scroll_events else 0,
            "events": list(scroll_events),
        }
        components["visibility_tracking"] = {
            "detected": bool(visibility_events),
            "score": min(len(visibility_events) * 20, 80) if visibility_events else 0,
            "events": list(visibility_events),
        }
        components["dom_monitoring"] = {
            "detected": events_data.get("mutation_observers", 0) > 0,
            "score": 70 if events_data.get("mutation_observers", 0) > 0 else 0,
            "observer_count": events_data.get("mutation_observers", 0),
        }

        # ── From network_analysis ──
        network = module_results.get("network", {})
        network_data = network.get("data", {})

        components["collector_endpoints"] = {
            "detected": bool(network_data.get("collector_endpoints", [])),
            "score": min(
                len(network_data.get("collector_endpoints", [])) * 25, 100
            ),
            "count": len(network_data.get("collector_endpoints", [])),
        }
        components["third_party_exfiltration"] = {
            "detected": network_data.get("third_party_posts", 0) > 0,
            "score": min(network_data.get("third_party_posts", 0) * 15, 100),
            "count": network_data.get("third_party_posts", 0),
        }
        components["websocket_monitoring"] = {
            "detected": bool(network_data.get("websocket_connections", 0)),
            "score": 80 if network_data.get("websocket_connections", 0) else 0,
            "count": network_data.get("websocket_connections", 0),
        }

        # ── From cookie_behavior ──
        cookies = module_results.get("cookies", {})
        cookies_data = cookies.get("data", {})

        js_cookies = cookies_data.get("js_generated_cookies", {})
        high_entropy = cookies_data.get("high_entropy_cookies", [])
        gating = cookies_data.get("gating", {})

        components["js_cookie_tracking"] = {
            "detected": bool(js_cookies),
            "score": min(len(js_cookies) * 20, 80),
            "js_cookie_count": len(js_cookies),
            "high_entropy_count": len(high_entropy),
        }
        components["cookie_gating"] = {
            "detected": (gating or {}).get("gated", False),
            "score": 70 if (gating or {}).get("gated", False) else 0,
        }

        return components



    # ══════════════════════════════════════════════════════════
    # STEP 2: CALCULATE COMPONENT SEVERITIES
    # ══════════════════════════════════════════════════════════

    def _calculate_component_severities(self, components):
        """
        Convert component evidence into severity levels.
        """
        severities = {}

        for name, evidence in components.items():
            if not evidence.get("detected", False):
                severities[name] = {
                    "severity": Severity.NONE,
                    "detected": False,
                    "detail": "Not detected",
                }
                continue

            score = evidence.get("score", 0)
            severity = Severity.from_score(score)

            # Build human-readable detail
            detail = self._build_component_detail(name, evidence)

            severities[name] = {
                "severity": severity,
                "detected": True,
                "score": score,
                "detail": detail,
                "evidence": {
                    k: v for k, v in evidence.items()
                    if k not in ("detected", "score")
                    and not isinstance(v, (list, dict))  # Keep simple values
                },
            }

        return severities

    def _build_component_detail(self, name, evidence):
        """Generate human-readable detail for a component"""
        details = {
            "tls_fingerprinting": lambda e: (
                "Blocks non-browser TLS, allows browser TLS"
                if e.get("python_blocked") and e.get("browser_tls_works")
                else "Differentiates TLS fingerprints"
                if e.get("different_statuses")
                else "TLS sensitivity detected"
            ),
            "response_discrimination": lambda e: (
                "Blocks raw HTTP clients and bot user agents"
                if e.get("raw_blocked") and e.get("bot_ua_blocked")
                else "Blocks raw HTTP clients"
                if e.get("raw_blocked")
                else "Different content for different client types"
            ),
            "rate_limiting": lambda e: (
                f"Rate limiting triggered ({len(e.get('blocked_statuses', []))} blocks in rapid test)"
            ),
            "js_challenge": lambda e: (
                "Headless browser detection active"
                if e.get("headless_detected")
                else "JavaScript challenge page detected"
                if e.get("is_interstitial")
                else "Browser verification challenge present"
            ),
            "captcha": lambda e: "CAPTCHA challenge detected on page",
            "proof_of_work": lambda e: "Proof-of-work computation challenge detected",
            "environment_checks": lambda e: (
                f"{e.get('total_patterns', 0)} bot detection patterns "
                f"(webdriver: {'✓' if e.get('checks_webdriver') else '✗'}, "
                f"headless: {'✓' if e.get('checks_headless') else '✗'})"
            ),
            "canvas": lambda e: (
                "Runtime canvas fingerprinting confirmed"
                if e.get("runtime_confirmed")
                else "Canvas fingerprinting code detected"
            ),
            "webgl": lambda e: (
                "Runtime WebGL parameter extraction confirmed"
                if e.get("runtime_confirmed")
                else "WebGL fingerprinting code detected"
            ),
            "audio": lambda e: (
                "Runtime audio fingerprinting confirmed"
                if e.get("runtime_confirmed")
                else "Audio fingerprinting code detected"
            ),
            "fonts": lambda e: "Font enumeration fingerprinting detected",
            "navigator_profiling": lambda e: (
                f"{len(e.get('properties_accessed', []))} navigator properties profiled"
                if e.get("properties_accessed")
                else "Navigator property profiling detected"
            ),
            "screen_display": lambda e: "Screen/display fingerprinting detected",
            "timezone_locale": lambda e: "Timezone/locale fingerprinting detected",
            "mouse_tracking": lambda e: (
                f"Mouse events monitored: {', '.join(e.get('events', []))}"
            ),
            "keyboard_tracking": lambda e: (
                f"Keyboard events monitored: {', '.join(e.get('events', []))}"
            ),
            "touch_tracking": lambda e: (
                f"Touch events monitored: {', '.join(e.get('events', []))}"
            ),
            "scroll_tracking": lambda e: (
                f"Scroll events monitored: {', '.join(e.get('events', []))}"
            ),
            "visibility_tracking": lambda e: (
                f"Visibility events monitored: {', '.join(e.get('events', []))}"
            ),
            "dom_monitoring": lambda e: (
                f"MutationObserver active ({e.get('observer_count', 0)} observers)"
            ),
            "collector_endpoints": lambda e: (
                f"{e.get('count', 0)} collector endpoint(s) detected"
            ),
            "third_party_exfiltration": lambda e: (
                f"{e.get('count', 0)} third-party POST request(s) sending data"
            ),
            "websocket_monitoring": lambda e: (
                f"{e.get('count', 0)} WebSocket connection(s) for real-time monitoring"
            ),
            "js_cookie_tracking": lambda e: (
                f"{e.get('js_cookie_count', 0)} JS-generated cookies "
                f"({e.get('high_entropy_count', 0)} high entropy)"
            ),
            "cookie_gating": lambda e: "Access requires bot management cookies",
            "script_obfuscation": lambda e: (
                f"{e.get('obfuscated_count', 0)} obfuscated scripts "
                f"(max confidence: {e.get('max_confidence', 0)}%)"
            ),
        }

        builder = details.get(name, lambda e: f"{name} detected")
        try:
            return builder(evidence)
        except Exception:
            return f"{name} detected"

    # ══════════════════════════════════════════════════════════
    # STEP 3: BUILD LAYERS
    # ══════════════════════════════════════════════════════════

    def _build_layers(self, component_severities):
        """
        Group components into layers and calculate layer severity.
        """
        layers = {}

        for layer_name, layer_def in LAYERS.items():
            layer_components = {}
            detected_components = []
            component_severity_values = []

            for comp_name in layer_def["components"]:
                comp = component_severities.get(comp_name, {
                    "severity": Severity.NONE,
                    "detected": False,
                    "detail": "Not detected",
                })

                layer_components[comp_name] = {
                    "detected": comp["detected"],
                    "severity": comp["severity"].label,
                    "severity_value": comp["severity"].value,
                    "detail": comp.get("detail", ""),
                    "evidence": comp.get("evidence", {}),
                }

                if comp["detected"]:
                    detected_components.append(comp_name)
                    component_severity_values.append(comp["severity"])

            # Calculate layer severity
            if not detected_components:
                layer_severity = Severity.NONE
            else:
                # Base: max component severity
                layer_severity = max(component_severity_values)

                # Depth bonus: more components = stronger layer
                if len(detected_components) >= 4:
                    layer_severity = boost_severity(layer_severity, 1)
                elif len(detected_components) >= 3:
                    # Only boost if max is at least MEDIUM
                    if layer_severity >= Severity.MEDIUM:
                        layer_severity = boost_severity(layer_severity, 1)

                # Combo bonuses
                combos = COMBO_RULES.get(layer_name, {})
                combos_triggered = []
                for combo_name, combo_def in combos.items():
                    required = combo_def["requires"]
                    if all(r in detected_components for r in required):
                        combos_triggered.append({
                            "name": combo_name,
                            "description": combo_def["description"],
                            "boost": combo_def["boost"],
                        })
                        layer_severity = boost_severity(
                            layer_severity, combo_def["boost"]
                        )

            # Calculate layer score (0-100)
            layer_score = severity_to_score(layer_severity)
            if detected_components:
                # Adjust score based on component density
                density = len(detected_components) / len(layer_def["components"])
                layer_score = int(layer_score * (0.7 + 0.3 * density))

            layers[layer_name] = {
                "severity": layer_severity,
                "score": layer_score,
                "components": layer_components,
                "active_components": len(detected_components),
                "total_components": len(layer_def["components"]),
                "detected_component_names": detected_components,
                "combos_triggered": combos_triggered
                    if 'combos_triggered' in dir() else [],
            }
            # Fix: ensure combos_triggered is set
            layers[layer_name]["combos_triggered"] = (
                combos_triggered if detected_components else []
            )

        return layers
    
    def _build_layers(self, component_severities):
        """
        Group components into layers and calculate layer severity.
        """
        layers = {}

        for layer_name, layer_def in LAYERS.items():
            layer_components = {}
            detected_components = []
            component_severity_values = []

            for comp_name in layer_def["components"]:
                comp = component_severities.get(comp_name, {
                    "severity": Severity.NONE,
                    "detected": False,
                    "detail": "Not detected",
                })

                # ── THRESHOLD: Don't count very weak detections ──
                # A component with score < 20 is likely noise/false positive
                # Only count it as detected if score >= 20
                effective_detected = (
                    comp["detected"] and
                    comp.get("score", 0) >= 20
                )

                layer_components[comp_name] = {
                    "detected": effective_detected,
                    "severity": comp["severity"].label if effective_detected else "NONE",
                    "severity_value": comp["severity"].value if effective_detected else 0,
                    "detail": comp.get("detail", "") if effective_detected else "Not detected",
                    "evidence": comp.get("evidence", {}) if effective_detected else {},
                }

                if effective_detected:
                    detected_components.append(comp_name)
                    component_severity_values.append(comp["severity"])

            # Calculate layer severity (rest stays same as before)
            if not detected_components:
                layer_severity = Severity.NONE
            else:
                layer_severity = max(component_severity_values)

                if len(detected_components) >= 4:
                    layer_severity = boost_severity(layer_severity, 1)
                elif len(detected_components) >= 3:
                    if layer_severity >= Severity.MEDIUM:
                        layer_severity = boost_severity(layer_severity, 1)

                combos = COMBO_RULES.get(layer_name, {})
                combos_triggered = []
                for combo_name, combo_def in combos.items():
                    required = combo_def["requires"]
                    if all(r in detected_components for r in required):
                        combos_triggered.append({
                            "name": combo_name,
                            "description": combo_def["description"],
                            "boost": combo_def["boost"],
                        })
                        layer_severity = boost_severity(
                            layer_severity, combo_def["boost"]
                        )

            layer_score = severity_to_score(layer_severity)
            if detected_components:
                density = len(detected_components) / len(layer_def["components"])
                layer_score = int(layer_score * (0.7 + 0.3 * density))

            layers[layer_name] = {
                "severity": layer_severity,
                "score": layer_score,
                "components": layer_components,
                "active_components": len(detected_components),
                "total_components": len(layer_def["components"]),
                "detected_component_names": detected_components,
                "combos_triggered": combos_triggered if detected_components else [],
            }

        return layers

    # ══════════════════════════════════════════════════════════
    # STEP 4: CALCULATE OVERALL SEVERITY
    # ══════════════════════════════════════════════════════════

    def _calculate_overall(self, layers):
        """Calculate overall severity from layer severities"""

        layer_severities = {
            name: data["severity"] for name, data in layers.items()
        }
        active_layers = {
            name: sev for name, sev in layer_severities.items()
            if sev > Severity.NONE
        }

        if not active_layers:
            return {
                "severity": Severity.NONE,
                "score": 0,
                "protection_level": "NONE",
            }

        # ── Factor 1: Max layer severity ──
        max_sev = max(active_layers.values())

        # ── Factor 2: Depth (number of active layers) ──
        depth = len(active_layers)

        # ── Factor 3: Weighted average ──
        weighted_sum = 0
        total_weight = 0
        for name, sev in layer_severities.items():
            weight = LAYERS[name]["weight"]
            weighted_sum += sev.value * weight
            total_weight += weight

        weighted_avg = weighted_sum / total_weight if total_weight > 0 else 0

        # ── Factor 4: Weakest link ──
        weakest_sev = min(active_layers.values())

        # ── Factor 5: Synergy bonuses ──
        synergy_boost = 0
        for rule_name, rule in LAYER_SYNERGY_RULES.items():
            required_layers = rule["requires"]
            min_sev = rule["min_severity"]

            # Check if all required layers meet minimum severity
            if all(
                layer_severities.get(l, Severity.NONE) >= min_sev
                for l in required_layers
            ):
                synergy_boost += rule["boost"]
                self._log(f"Synergy triggered: {rule['description']} (+{rule['boost']})")

        # ── Combine factors ──
        # Base score from weighted average (0-4 scale → 0-100)
        base_score = (weighted_avg / 4) * 100

        # Depth bonus
        depth_bonus = depth * 4  # Up to 20 for 5 layers

        # Synergy bonus
        synergy_bonus = min(synergy_boost * 5, 20)

        # Weakest link penalty (if big gap between strongest and weakest)
        gap = max_sev.value - weakest_sev.value
        weakness_penalty = gap * 3  # Penalize uneven protection

        final_score = int(min(
            base_score + depth_bonus + synergy_bonus - weakness_penalty,
            100
        ))
        final_score = max(final_score, 0)

        # Determine overall severity from score
        overall_severity = Severity.from_score(final_score)

        # But don't let overall exceed max layer + 1
        # (overall shouldn't be higher than what's actually detected)
        if overall_severity.value > max_sev.value + 1:
            overall_severity = Severity(max_sev.value + 1)

        # Protection level label
        if final_score >= 80:
            protection_level = "ENTERPRISE"
        elif final_score >= 60:
            protection_level = "ADVANCED"
        elif final_score >= 40:
            protection_level = "STANDARD"
        elif final_score >= 20:
            protection_level = "BASIC"
        else:
            protection_level = "MINIMAL"

        return {
            "severity": overall_severity,
            "score": final_score,
            "protection_level": protection_level,
        }

    # ══════════════════════════════════════════════════════════
    # STEP 5: ESTIMATE BYPASS DIFFICULTY
    # ══════════════════════════════════════════════════════════

    def _estimate_bypass_difficulty(self, layers):
        """
        Estimate how hard it would be to bypass the protection.
        Based on what layers are present and their severity.
        """
        layer_severities = {
            name: data["severity"] for name, data in layers.items()
        }

        reasoning = []

        # Check CAPTCHA/proof-of-work first (hardest to bypass)
        captcha = layers.get("browser_verification", {}).get("components", {}).get("captcha", {})
        pow_comp = layers.get("browser_verification", {}).get("components", {}).get("proof_of_work", {})

        if (captcha.get("detected") or pow_comp.get("detected")):
            reasoning.append("CAPTCHA or proof-of-work requires human interaction or solving service")
            return {
                "difficulty": BypassDifficulty.NEAR_IMPOSSIBLE,
                "reasoning": reasoning,
            }

        # Apply estimation rules
        for rule in BYPASS_ESTIMATION_RULES:
            if rule["condition"](layer_severities):
                difficulty = rule["difficulty"]

                # Build reasoning
                if difficulty >= BypassDifficulty.EXPERT:
                    reasoning.append(
                        "Behavioral analysis + fingerprinting requires "
                        "human-like behavior simulation"
                    )
                if difficulty >= BypassDifficulty.HARD:
                    if layer_severities.get("fingerprinting", Severity.NONE) >= Severity.HIGH:
                        reasoning.append("Strong fingerprinting requires stealth browser with spoofing")
                    if layer_severities.get("behavioral_analysis", Severity.NONE) >= Severity.MEDIUM:
                        reasoning.append("Behavioral monitoring requires realistic interaction patterns")
                if difficulty >= BypassDifficulty.MODERATE:
                    if layer_severities.get("browser_verification", Severity.NONE) >= Severity.MEDIUM:
                        reasoning.append("Browser verification requires actual browser (not HTTP client)")
                if difficulty >= BypassDifficulty.EASY:
                    if layer_severities.get("network", Severity.NONE) >= Severity.MEDIUM:
                        reasoning.append("TLS fingerprinting requires browser-like TLS (curl_cffi)")

                if not reasoning:
                    reasoning.append("Basic protection can be bypassed with simple tools")

                return {
                    "difficulty": difficulty,
                    "reasoning": reasoning,
                }

        return {
            "difficulty": BypassDifficulty.TRIVIAL,
            "reasoning": ["No significant protection detected"],
        }

    # ══════════════════════════════════════════════════════════
    # STEP 6: BUILD SEVERITY MATRIX
    # ══════════════════════════════════════════════════════════

    def _build_severity_matrix(self, layers, component_severities):
        """Build multi-dimensional severity assessment"""

        layer_severities = {
            name: data["severity"] for name, data in layers.items()
        }
        active_layers = sum(
            1 for s in layer_severities.values() if s > Severity.NONE
        )

        # Detection depth
        if active_layers >= 5:
            depth = "CRITICAL"
        elif active_layers >= 4:
            depth = "HIGH"
        elif active_layers >= 3:
            depth = "MEDIUM"
        elif active_layers >= 1:
            depth = "LOW"
        else:
            depth = "NONE"

        # Sophistication (based on advanced techniques)
        sophistication_signals = 0
        if any(
            component_severities.get(c, {}).get("detected", False)
            for c in ["audio", "webgl"]
        ):
            sophistication_signals += 1
        if component_severities.get("script_obfuscation", {}).get("detected", False):
            sophistication_signals += 1
        if component_severities.get("dom_monitoring", {}).get("detected", False):
            sophistication_signals += 1
        if component_severities.get("proof_of_work", {}).get("detected", False):
            sophistication_signals += 1
        if component_severities.get("websocket_monitoring", {}).get("detected", False):
            sophistication_signals += 1
        if component_severities.get("environment_checks", {}).get("score", 0) > 50:
            sophistication_signals += 1

        if sophistication_signals >= 4:
            sophistication = "CRITICAL"
        elif sophistication_signals >= 3:
            sophistication = "HIGH"
        elif sophistication_signals >= 2:
            sophistication = "MEDIUM"
        elif sophistication_signals >= 1:
            sophistication = "LOW"
        else:
            sophistication = "NONE"

        # Response effectiveness
        response_signals = 0
        if component_severities.get("tls_fingerprinting", {}).get("detected", False):
            response_signals += 1
        if component_severities.get("js_challenge", {}).get("detected", False):
            response_signals += 1
        if component_severities.get("cookie_gating", {}).get("detected", False):
            response_signals += 1
        if component_severities.get("captcha", {}).get("detected", False):
            response_signals += 1
        if component_severities.get("rate_limiting", {}).get("detected", False):
            response_signals += 1

        if response_signals >= 4:
            response_effectiveness = "CRITICAL"
        elif response_signals >= 3:
            response_effectiveness = "HIGH"
        elif response_signals >= 2:
            response_effectiveness = "MEDIUM"
        elif response_signals >= 1:
            response_effectiveness = "LOW"
        else:
            response_effectiveness = "NONE"

        return {
            "detection_depth": depth,
            "detection_depth_detail": f"{active_layers}/{len(LAYERS)} layers active",
            "sophistication": sophistication,
            "sophistication_detail": f"{sophistication_signals} advanced technique(s)",
            "response_effectiveness": response_effectiveness,
            "response_effectiveness_detail": f"{response_signals} enforcement mechanism(s)",
        }