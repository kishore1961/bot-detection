"""
Module 2: JavaScript Behavior Analysis
Fixed: Now analyzes EXTERNAL scripts, not just inline
"""

import re
from modules.base import BaseModule
from analysis.entropy import calculate_entropy
from analysis.obfuscation import detect_obfuscation


class JSBehaviorModule(BaseModule):
    NAME = "js_behavior"
    DESCRIPTION = "JavaScript behavior and obfuscation analysis"
    WEIGHT = 20

    async def run(self, **kwargs):
        page = kwargs.get("page")
        browser_mgr = kwargs.get("browser_mgr")
        external_scripts = kwargs.get("external_scripts", [])

        if not page:
            return self._build_result(data={"error": "No browser page available"})

        data = {}

        # ── Step 1: Get all script elements (inline + external URLs) ──
        self._log("Analyzing scripts on page...")
        scripts_info = await self._analyze_scripts(page)
        data["scripts"] = scripts_info

        # ── Step 2: Analyze EXTERNAL script content ──
        self._log(f"Analyzing {len(external_scripts)} external scripts...")
        external_analysis = self._analyze_external_scripts(external_scripts)
        data["external_scripts"] = external_analysis

        # ── Step 3: Check obfuscation in ALL scripts (inline + external) ──
        self._log("Checking for obfuscated code...")
        obfuscation_results = await self._check_obfuscation_all(page, external_scripts)
        data["obfuscation"] = obfuscation_results

        # ── Step 4: Check for fingerprinting keywords in ALL scripts ──
        self._log("Scanning for fingerprinting technique keywords...")
        fp_keywords = await self._check_fingerprint_keywords_all(page, external_scripts)
        data["fingerprint_keywords"] = fp_keywords

        # ── Step 5: Check for data collection patterns in ALL scripts ──
        self._log("Checking for data collection patterns...")
        collection_patterns = await self._check_collection_patterns_all(page, external_scripts)
        data["collection_patterns"] = collection_patterns

        # ── Step 6: Check for bot detection specific code ──
        self._log("Checking for bot detection code patterns...")
        bot_detection = self._check_bot_detection_code(external_scripts)
        data["bot_detection_code"] = bot_detection

        return self._build_result(data=data)

    async def _analyze_scripts(self, page):
        """Analyze all scripts on the page"""
        scripts = await page.evaluate("""
            () => {
                const results = {
                    inline_scripts: [],
                    external_scripts: [],
                    total_inline: 0,
                    total_external: 0,
                    total_inline_size: 0,
                };
                
                document.querySelectorAll('script').forEach(script => {
                    if (script.src) {
                        results.external_scripts.push({
                            src: script.src,
                            async: script.async,
                            defer: script.defer,
                            type: script.type || 'text/javascript',
                        });
                        results.total_external++;
                    } else if (script.textContent.trim()) {
                        const content = script.textContent.trim();
                        results.inline_scripts.push({
                            length: content.length,
                            snippet: content.substring(0, 200),
                            type: script.type || 'text/javascript',
                        });
                        results.total_inline++;
                        results.total_inline_size += content.length;
                    }
                });
                
                return results;
            }
        """)

        large_inline = [s for s in scripts["inline_scripts"] if s["length"] > 5000]
        if large_inline:
            self.score += min(len(large_inline) * 10, 20)
            self.add_finding(
                f"{len(large_inline)} large inline script(s) detected (>5KB each)",
                severity="medium",
                evidence=[{"length": s["length"], "snippet": s["snippet"][:100]}
                          for s in large_inline]
            )

        return scripts

    def _analyze_external_scripts(self, external_scripts):
        """Analyze fetched external script content"""
        results = {
            "total": len(external_scripts),
            "large_scripts": [],
            "obfuscated_scripts": [],
            "suspicious_scripts": [],
        }

        for script in external_scripts:
            content = script.get("content", "")
            url = script.get("url", "")
            length = script.get("length", 0)

            if not content or length < 100:
                continue

            # Large external scripts (bot management scripts are typically large)
            if length > 50000:
                results["large_scripts"].append({
                    "url": url,
                    "length": length,
                })

            # Check obfuscation
            obf = detect_obfuscation(content)
            if obf.get("is_obfuscated"):
                results["obfuscated_scripts"].append({
                    "url": url,
                    "length": length,
                    "obfuscation_confidence": obf["confidence"],
                    "techniques": obf["techniques"],
                })

        # Score large obfuscated external scripts
        if results["obfuscated_scripts"]:
            max_conf = max(s["obfuscation_confidence"] for s in results["obfuscated_scripts"])
            if max_conf >= 50:
                self.score += 25
                self.add_finding(
                    f"{len(results['obfuscated_scripts'])} heavily obfuscated external "
                    f"script(s) detected (max confidence: {max_conf}%)",
                    severity="high",
                    evidence=results["obfuscated_scripts"][:5]
                )
            elif max_conf >= 25:
                self.score += 10
                self.add_finding(
                    f"{len(results['obfuscated_scripts'])} obfuscated external "
                    f"script(s) detected",
                    severity="medium",
                    evidence=results["obfuscated_scripts"][:5]
                )

        if results["large_scripts"]:
            # Large external scripts are common for bot management
            very_large = [s for s in results["large_scripts"] if s["length"] > 100000]
            if very_large:
                self.score += 10
                self.add_finding(
                    f"{len(very_large)} very large external script(s) (>100KB)",
                    severity="medium",
                    evidence=very_large[:5]
                )

        return results

    async def _check_obfuscation_all(self, page, external_scripts):
        """Check obfuscation in both inline and external scripts"""
        results = []

        # Inline scripts
        inline_obf = await page.evaluate("""
            () => {
                const results = [];
                document.querySelectorAll('script:not([src])').forEach(script => {
                    const code = script.textContent.trim();
                    if (code.length < 100) return;
                    
                    const analysis = {
                        length: code.length,
                        source: 'inline',
                        hex_strings: (code.match(/\\\\x[0-9a-f]{2}/gi) || []).length,
                        unicode_escapes: (code.match(/\\\\u[0-9a-f]{4}/gi) || []).length,
                        long_strings: (code.match(/['"][A-Za-z0-9+/=]{50,}['"]/g) || []).length,
                        eval_calls: (code.match(/\\beval\\s*\\(/g) || []).length,
                        function_constructor: (code.match(/new\\s+Function\\s*\\(/g) || []).length,
                        atob_calls: (code.match(/\\batob\\s*\\(/g) || []).length,
                        from_char_code: (code.match(/fromCharCode/g) || []).length,
                    };
                    
                    analysis.obfuscation_score = 0;
                    if (analysis.hex_strings > 10) analysis.obfuscation_score += 20;
                    if (analysis.unicode_escapes > 10) analysis.obfuscation_score += 20;
                    if (analysis.long_strings > 3) analysis.obfuscation_score += 15;
                    if (analysis.eval_calls > 0) analysis.obfuscation_score += 25;
                    if (analysis.function_constructor > 0) analysis.obfuscation_score += 25;
                    if (analysis.atob_calls > 2) analysis.obfuscation_score += 15;
                    if (analysis.from_char_code > 5) analysis.obfuscation_score += 15;
                    
                    if (analysis.obfuscation_score > 0) {
                        results.push(analysis);
                    }
                });
                return results;
            }
        """)
        results.extend(inline_obf)

        # External scripts (already analyzed in _analyze_external_scripts)
        # Add their obfuscation data
        for script in external_scripts:
            content = script.get("content", "")
            if not content or len(content) < 100:
                continue
            obf = detect_obfuscation(content)
            if obf.get("is_obfuscated"):
                results.append({
                    "source": "external",
                    "url": script.get("url", ""),
                    "length": len(content),
                    "obfuscation_score": obf["confidence"],
                    "techniques": obf["techniques"],
                })

        return results

    async def _check_fingerprint_keywords_all(self, page, external_scripts):
        """Scan ALL scripts for fingerprinting keywords"""

        TECHNIQUE_KEYWORDS = [
            # Canvas fingerprinting
            'toDataURL', 'toBlob', 'getImageData',
            # WebGL fingerprinting
            'UNMASKED_VENDOR', 'UNMASKED_RENDERER', 'getShaderPrecisionFormat',
            # Audio fingerprinting
            'AudioContext', 'OfflineAudioContext', 'createOscillator',
            'createDynamicsCompressor', 'createAnalyser',
            # Browser/device fingerprinting
            'hardwareConcurrency', 'deviceMemory', 'maxTouchPoints',
            'colorDepth', 'pixelDepth',
            # Bot detection
            'webdriver', 'phantom', 'selenium', 'puppeteer',
            'headless', '__nightmare', 'domAutomation',
            'callPhantom', '_phantom',
            # Behavioral
            'mousemove', 'touchstart', 'pointermove',
            'visibilitychange', 'deviceorientation',
            # Data collection
            'sendBeacon', 'WebSocket',
            # Fingerprint technique names
            'fingerprint', 'fp_collect', 'device_id', 'browser_id',
            'client_id', 'visitor_id', 'session_id',
            'canvas2d', 'webgl_fp', 'audio_fp',
        ]

        # Check inline scripts
        inline_results = await page.evaluate("""
            (keywords) => {
                const allCode = Array.from(document.querySelectorAll('script:not([src])'))
                    .map(s => s.textContent)
                    .join(' ');
                
                const found = {};
                keywords.forEach(kw => {
                    const regex = new RegExp(kw.replace('.', '\\\\.'), 'gi');
                    const matches = allCode.match(regex);
                    if (matches) {
                        found[kw] = matches.length;
                    }
                });
                
                return {
                    source: 'inline',
                    keywords_found: found,
                    total_unique: Object.keys(found).length,
                    total_occurrences: Object.values(found).reduce((a, b) => a + b, 0),
                };
            }
        """, TECHNIQUE_KEYWORDS)

        # Check external scripts
        external_found = {}
        for script in external_scripts:
            content = script.get("content", "")
            if not content:
                continue
            for kw in TECHNIQUE_KEYWORDS:
                count = content.lower().count(kw.lower())
                if count > 0:
                    if kw not in external_found:
                        external_found[kw] = 0
                    external_found[kw] += count

        external_results = {
            "source": "external",
            "keywords_found": external_found,
            "total_unique": len(external_found),
            "total_occurrences": sum(external_found.values()) if external_found else 0,
        }

        # Combine
        all_keywords = {}
        for kw, count in inline_results.get("keywords_found", {}).items():
            all_keywords[kw] = all_keywords.get(kw, 0) + count
        for kw, count in external_found.items():
            all_keywords[kw] = all_keywords.get(kw, 0) + count

        total_unique = len(all_keywords)
        total_occurrences = sum(all_keywords.values()) if all_keywords else 0

        combined = {
            "inline": inline_results,
            "external": external_results,
            "combined_keywords": all_keywords,
            "combined_unique": total_unique,
            "combined_occurrences": total_occurrences,
        }

        # Score
        if total_unique >= 15:
            self.score += 25
            self.add_finding(
                f"{total_unique} fingerprinting/bot-detection keywords found across all scripts "
                f"({total_occurrences} total occurrences)",
                severity="high",
                evidence=dict(sorted(all_keywords.items(), key=lambda x: -x[1])[:20])
            )
        elif total_unique >= 8:
            self.score += 15
            self.add_finding(
                f"{total_unique} fingerprinting/bot-detection keywords found",
                severity="medium",
                evidence=dict(sorted(all_keywords.items(), key=lambda x: -x[1])[:15])
            )
        elif total_unique >= 4:
            self.score += 8
            self.add_finding(
                f"{total_unique} fingerprinting keywords found",
                severity="low",
                evidence=all_keywords
            )

        return combined

    async def _check_collection_patterns_all(self, page, external_scripts):
        """Check data collection patterns in ALL scripts"""
        inline_patterns = await page.evaluate("""
            () => {
                const allCode = Array.from(document.querySelectorAll('script:not([src])'))
                    .map(s => s.textContent)
                    .join(' ');
                
                return {
                    has_xhr: /new\\s+XMLHttpRequest/i.test(allCode),
                    has_fetch: /\\bfetch\\s*\\(/i.test(allCode),
                    has_sendbeacon: /sendBeacon/i.test(allCode),
                    has_websocket: /new\\s+WebSocket/i.test(allCode),
                    json_stringify_count: (allCode.match(/JSON\\.stringify/g) || []).length,
                    has_btoa: /\\bbtoa\\s*\\(/i.test(allCode),
                    has_encode_uri: /encodeURIComponent/i.test(allCode),
                    has_collector: /collect(or|ion|ed|ing)/i.test(allCode),
                    has_beacon: /beacon/i.test(allCode),
                    has_telemetry: /telemetr/i.test(allCode),
                    has_sensor: /sensor/i.test(allCode),
                    has_challenge: /challenge/i.test(allCode),
                };
            }
        """)

        # Also check external scripts
        external_patterns = {
            "has_xhr": False, "has_fetch": False, "has_sendbeacon": False,
            "has_websocket": False, "json_stringify_count": 0,
            "has_btoa": False, "has_collector": False, "has_beacon": False,
            "has_telemetry": False, "has_sensor": False, "has_challenge": False,
        }

        for script in external_scripts:
            content = script.get("content", "").lower()
            if not content:
                continue
            if "xmlhttprequest" in content:
                external_patterns["has_xhr"] = True
            if "fetch(" in content:
                external_patterns["has_fetch"] = True
            if "sendbeacon" in content:
                external_patterns["has_sendbeacon"] = True
            if "websocket" in content:
                external_patterns["has_websocket"] = True
            external_patterns["json_stringify_count"] += content.count("json.stringify")
            if "btoa(" in content:
                external_patterns["has_btoa"] = True
            if re.search(r'collect(or|ion|ed|ing)', content):
                external_patterns["has_collector"] = True
            if "beacon" in content:
                external_patterns["has_beacon"] = True
            if "telemetr" in content:
                external_patterns["has_telemetry"] = True
            if "sensor" in content:
                external_patterns["has_sensor"] = True
            if "challenge" in content:
                external_patterns["has_challenge"] = True

        # Merge
        merged = {}
        for key in inline_patterns:
            if isinstance(inline_patterns[key], bool):
                merged[key] = inline_patterns[key] or external_patterns.get(key, False)
            else:
                merged[key] = inline_patterns[key] + external_patterns.get(key, 0)

        merged["source_inline"] = inline_patterns
        merged["source_external"] = external_patterns

        # Score
        collection_signals = sum([
            merged.get("has_xhr", False),
            merged.get("has_fetch", False),
            merged.get("has_sendbeacon", False),
            merged.get("has_websocket", False),
            merged.get("has_collector", False),
            merged.get("has_beacon", False),
            merged.get("has_telemetry", False),
            merged.get("has_sensor", False),
            merged.get("has_challenge", False),
        ])

        if collection_signals >= 5:
            self.score += 20
            self.add_finding(
                f"{collection_signals} data collection/bot-management patterns found in scripts",
                severity="high",
                evidence=merged
            )
        elif collection_signals >= 3:
            self.score += 10
            self.add_finding(
                f"{collection_signals} data collection patterns found",
                severity="medium",
                evidence=merged
            )
        elif collection_signals >= 1:
            self.score += 3
            self.add_finding(
                f"{collection_signals} data collection patterns found",
                severity="low",
                evidence=merged
            )

        self.score = min(self.score, 100)
        return merged

    def _check_bot_detection_code(self, external_scripts):
        """Check for specific bot detection code patterns in external scripts"""
        patterns = {
            # Automation detection
            "webdriver_check": r'webdriver|__webdriver|navigator\.webdriver',
            "phantom_check": r'callPhantom|_phantom|phantom',
            "selenium_check": r'selenium|__selenium|__webdriver_evaluate',
            "puppeteer_check": r'puppeteer|__puppeteer',
            "headless_check": r'headless|HeadlessChrome',
            "automation_check": r'domAutomation|domAutomationController',
            "nightmare_check": r'__nightmare',
            "webdriver_keys": r'__driver_evaluate|__webdriver_evaluate|__driver_unwrapped',

            # Fingerprinting patterns
            "canvas_fp": r'toDataURL|toBlob.*canvas|getImageData.*canvas',
            "webgl_fp": r'UNMASKED_VENDOR|UNMASKED_RENDERER|getShaderPrecisionFormat',
            "audio_fp": r'OfflineAudioContext|createOscillator.*createDynamicsCompressor',
            "font_fp": r'fonts\.check|offsetWidth.*fontFamily',

            # Behavioral monitoring
            "mouse_tracking": r'mousemove.*addEventListener|addEventListener.*mousemove',
            "keyboard_tracking": r'keydown.*addEventListener|addEventListener.*keydown',
            "touch_tracking": r'touchstart.*addEventListener|addEventListener.*touchstart',

            # Data collection
            "sensor_data": r'sensor_data|sensorData|sensor\.data',
            "device_data": r'deviceData|device_data|getDeviceData',
            "collect_data": r'collectData|collect_data|dataCollect',
        }

        results = {
            "patterns_found": {},
            "scripts_with_patterns": [],
            "total_patterns": 0,
        }

        for script in external_scripts:
            content = script.get("content", "")
            url = script.get("url", "")
            if not content or len(content) < 100:
                continue

            script_patterns = []
            for pattern_name, regex in patterns.items():
                if re.search(regex, content, re.IGNORECASE):
                    script_patterns.append(pattern_name)
                    results["patterns_found"][pattern_name] = \
                        results["patterns_found"].get(pattern_name, 0) + 1

            if script_patterns:
                results["scripts_with_patterns"].append({
                    "url": url,
                    "length": len(content),
                    "patterns": script_patterns,
                })

        results["total_patterns"] = len(results["patterns_found"])

        # Score
        total = results["total_patterns"]
        if total >= 8:
            self.score += 25
            self.add_finding(
                f"{total} bot detection code patterns found in external scripts",
                severity="critical",
                evidence=results["patterns_found"]
            )
        elif total >= 4:
            self.score += 15
            self.add_finding(
                f"{total} bot detection code patterns found in external scripts",
                severity="high",
                evidence=results["patterns_found"]
            )
        elif total >= 2:
            self.score += 8
            self.add_finding(
                f"{total} bot detection code patterns found",
                severity="medium",
                evidence=results["patterns_found"]
            )

        return results