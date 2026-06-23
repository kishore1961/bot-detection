"""
Module 4: Fingerprint Collection Detection
Fixed: Better hook data retrieval, fallback detection via script analysis
"""

from modules.base import BaseModule
from analysis.obfuscation import detect_obfuscation


class FingerprintDetectModule(BaseModule):
    NAME = "fingerprint_detect"
    DESCRIPTION = "Fingerprint collection technique detection"
    WEIGHT = 20

    async def run(self, **kwargs):
        page = kwargs.get("page")
        browser_mgr = kwargs.get("browser_mgr")
        external_scripts = kwargs.get("external_scripts", [])

        if not page:
            return self._build_result(data={"error": "No browser page available"})

        self._techniques = []
        data = {"techniques_detected": []}

        # ── Method 1: Get data from our injected hooks ──
        self._log("Retrieving fingerprint hook data...")
        hook_data = await page.evaluate("""
            () => {
                return window.__BOTDETECT_DATA__ ?
                    window.__BOTDETECT_DATA__.fingerprinting : null;
            }
        """)

        if hook_data:
            self._log("Hook data found, analyzing...")
            self._analyze_hook_data(hook_data, data)
        else:
            self._log("No hook data (hooks may not have captured activity)")

        # ── Method 2: Check via console logs from hooks ──
        if browser_mgr:
            console_logs = browser_mgr.get_collected_data().get("console_logs", [])
            self._log(f"Analyzing {len(console_logs)} console log entries...")
            self._analyze_console_logs(console_logs, data)

        # ── Method 3: Fallback - analyze scripts for fingerprinting CODE ──
        # This works even if hooks didn't capture the activity
        self._log("Analyzing scripts for fingerprinting code patterns...")
        await self._analyze_scripts_for_fingerprinting(page, external_scripts, data)

        # ── Method 4: Check for navigator property access ──
        self._log("Checking navigator property accesses...")
        nav_data = await page.evaluate("""
            () => {
                return window.__BOTDETECT_DATA__ ?
                    window.__BOTDETECT_DATA__.navigator_accesses : null;
            }
        """)
        if nav_data:
            self._analyze_navigator_accesses(nav_data, data)

        # ── Method 5: Check screen/window property accesses ──
        screen_data = await page.evaluate("""
            () => {
                if (!window.__BOTDETECT_DATA__) return null;
                return {
                    screen: window.__BOTDETECT_DATA__.screen_accesses || [],
                    window: window.__BOTDETECT_DATA__.window_accesses || [],
                };
            }
        """)
        if screen_data:
            self._analyze_screen_accesses(screen_data, data)

        # ── Overall assessment ──
        data["techniques_detected"] = self._techniques
        total_techniques = len(set(self._techniques))
        data["total_techniques"] = total_techniques

        if total_techniques >= 4:
            self.score += 30
            self.add_finding(
                f"{total_techniques} fingerprinting techniques detected - "
                f"strong bot management indicator",
                severity="critical",
                evidence=list(set(self._techniques))
            )
        elif total_techniques >= 2:
            self.score += 15
            self.add_finding(
                f"{total_techniques} fingerprinting techniques detected",
                severity="high",
                evidence=list(set(self._techniques))
            )
        elif total_techniques == 1:
            self.score += 5
            self.add_finding(
                "1 fingerprinting technique detected",
                severity="medium",
                evidence=self._techniques
            )

        self.score = min(self.score, 100)
        return self._build_result(data=data)

    def _analyze_hook_data(self, hook_data, data):
        """Analyze data from JS hooks"""
        # Canvas
        canvas_events = hook_data.get("canvas", [])
        if canvas_events:
            actions = [e.get("action", "") for e in canvas_events]
            has_context = any("getContext" in a for a in actions)
            has_extract = any(a in ("toDataURL", "toBlob", "getImageData") for a in actions)
            if has_context and has_extract:
                self.score += 20
                self.add_finding("Canvas fingerprinting detected via hooks",
                               severity="high", evidence={"actions": actions[:10]})
                self._techniques.append("canvas_fingerprinting")
            data["canvas_hook"] = {"events": len(canvas_events), "actions": actions[:20]}

        # WebGL
        webgl_events = hook_data.get("webgl", [])
        if webgl_events:
            details = [e.get("detail", "") for e in webgl_events]
            fp_params = [d for d in details if any(p in d for p in
                        ["VENDOR", "RENDERER", "VERSION", "UNMASKED"])]
            if fp_params:
                self.score += 20
                self.add_finding("WebGL fingerprinting detected via hooks",
                               severity="high", evidence=fp_params)
                self._techniques.append("webgl_fingerprinting")
            data["webgl_hook"] = {"events": len(webgl_events), "params": fp_params}

        # Audio
        audio_events = hook_data.get("audio", [])
        if audio_events:
            actions = [e.get("action", "") for e in audio_events]
            has_context = any("constructor" in a for a in actions)
            has_nodes = any(a in ("createOscillator", "createDynamicsCompressor", "createAnalyser")
                          for a in actions)
            if has_context and has_nodes:
                self.score += 20
                self.add_finding("Audio fingerprinting detected via hooks",
                               severity="high", evidence={"actions": actions})
                self._techniques.append("audio_fingerprinting")
            data["audio_hook"] = {"events": len(audio_events)}

        # Fonts
        font_events = hook_data.get("fonts", [])
        if font_events:
            for event in font_events:
                if "rapid_offsetWidth" in event.get("action", ""):
                    self.score += 15
                    self.add_finding("Font enumeration fingerprinting detected via hooks",
                                   severity="high")
                    self._techniques.append("font_fingerprinting")
                    break
            data["fonts_hook"] = {"events": len(font_events)}

    def _analyze_console_logs(self, console_logs, data):
        """Analyze console logs from our hooks for fingerprint activity"""
        fp_logs = [log for log in console_logs if any(kw in log.lower() for kw in
                   ["canvas", "webgl", "audio", "navigator", "fingerprint",
                    "getparameter", "todataurl", "getimagedata"])]

        if fp_logs:
            data["console_fp_signals"] = len(fp_logs)

            # Detect specific techniques from logs
            for log in fp_logs:
                log_lower = log.lower()
                if "todataurl" in log_lower or "getimagedata" in log_lower:
                    if "canvas_fingerprinting" not in self._techniques:
                        self._techniques.append("canvas_fingerprinting")
                        self.score += 15
                if "unmasked" in log_lower or "getparameter" in log_lower:
                    if "webgl_fingerprinting" not in self._techniques:
                        self._techniques.append("webgl_fingerprinting")
                        self.score += 15
                if "audiocontext" in log_lower or "oscillator" in log_lower:
                    if "audio_fingerprinting" not in self._techniques:
                        self._techniques.append("audio_fingerprinting")
                        self.score += 15
                if "navigator.webdriver" in log_lower:
                    if "webdriver_check" not in self._techniques:
                        self._techniques.append("webdriver_check")
                        self.score += 10
                if "navigator.plugins" in log_lower:
                    if "plugin_enumeration" not in self._techniques:
                        self._techniques.append("plugin_enumeration")
                        self.score += 5
                if "navigator.hardwareconcurrency" in log_lower or \
                   "navigator.devicememory" in log_lower:
                    if "hardware_fingerprinting" not in self._techniques:
                        self._techniques.append("hardware_fingerprinting")
                        self.score += 5

    async def _analyze_scripts_for_fingerprinting(self, page, external_scripts, data):
        """
        Fallback: analyze script SOURCE CODE for fingerprinting patterns.
        Even if hooks didn't fire, the code is still there.
        """
        # Fingerprinting code patterns (regex)
        FP_PATTERNS = {
            "canvas_fingerprinting": [
                r'toDataURL\s*\(',
                r'getImageData\s*\(',
                r'fillText\s*\([^)]*\).*toDataURL',
            ],
            "webgl_fingerprinting": [
                r'UNMASKED_VENDOR_WEBGL|UNMASKED_RENDERER_WEBGL',
                r'getParameter\s*\(\s*(37445|37446|7937|7936)',
                r'getSupportedExtensions\s*\(',
                r'getShaderPrecisionFormat',
            ],
            "audio_fingerprinting": [
                r'OfflineAudioContext',
                r'createOscillator\s*\(.*createDynamicsCompressor',
                r'AudioContext.*createAnalyser',
            ],
            "font_fingerprinting": [
                r'fonts\.check\s*\(',
                r'offsetWidth.*fontFamily|fontFamily.*offsetWidth',
            ],
            "webdriver_detection": [
                r'navigator\s*\.\s*webdriver',
                r'__webdriver_evaluate',
                r'domAutomation',
            ],
            "headless_detection": [
                r'HeadlessChrome',
                r'headless',
                r'phantom|PhantomJS',
            ],
            "plugin_enumeration": [
                r'navigator\s*\.\s*plugins\s*[\.\[]',
                r'navigator\s*\.\s*mimeTypes',
            ],
            "hardware_fingerprinting": [
                r'hardwareConcurrency',
                r'deviceMemory',
                r'maxTouchPoints',
            ],
            "screen_fingerprinting": [
                r'screen\s*\.\s*(?:width|height|colorDepth|pixelDepth|availWidth)',
                r'devicePixelRatio',
            ],
            "timezone_fingerprinting": [
                r'getTimezoneOffset\s*\(',
                r'Intl\s*\.\s*DateTimeFormat',
                r'resolvedOptions.*timeZone',
            ],
        }

        import re

        all_code = ""

        # Gather inline script code
        inline_code = await page.evaluate("""
            () => {
                return Array.from(document.querySelectorAll('script:not([src])'))
                    .map(s => s.textContent)
                    .join('\\n');
            }
        """)
        all_code += inline_code + "\n"

        # Gather external script code
        for script in external_scripts:
            content = script.get("content", "")
            if content:
                all_code += content + "\n"

        # Search for patterns
        found_techniques = {}
        for technique, patterns in FP_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, all_code, re.IGNORECASE | re.DOTALL):
                    if technique not in found_techniques:
                        found_techniques[technique] = []
                    found_techniques[technique].append(pattern)
                    break  # One match per technique is enough

        data["script_analysis_techniques"] = found_techniques

        for technique in found_techniques:
            if technique not in self._techniques:
                self._techniques.append(technique)
                # Score based on technique type
                if technique in ("canvas_fingerprinting", "webgl_fingerprinting",
                                "audio_fingerprinting"):
                    self.score += 15
                elif technique in ("webdriver_detection", "headless_detection"):
                    self.score += 10
                elif technique in ("font_fingerprinting", "plugin_enumeration"):
                    self.score += 8
                else:
                    self.score += 5

        if found_techniques:
            self.add_finding(
                f"{len(found_techniques)} fingerprinting techniques found in script source code",
                severity="high",
                evidence=found_techniques
            )

    def _analyze_navigator_accesses(self, nav_data, data):
        """Analyze navigator property accesses"""
        data["navigator_accesses"] = len(nav_data)

        # Unique properties accessed
        properties = set()
        for access in nav_data:
            prop = access.get("property", "")
            properties.add(prop)

        data["navigator_properties_accessed"] = list(properties)

        # Fingerprint-significant properties
        fp_properties = properties & {
            'webdriver', 'plugins', 'languages', 'platform',
            'hardwareConcurrency', 'deviceMemory', 'maxTouchPoints',
            'vendor', 'appVersion', 'connection', 'getBattery',
            'mediaDevices',
        }

        if len(fp_properties) >= 5:
            self.score += 15
            self.add_finding(
                f"{len(fp_properties)} fingerprint-significant navigator properties accessed",
                severity="high",
                evidence=list(fp_properties)
            )
            if "navigator_profiling" not in self._techniques:
                self._techniques.append("navigator_profiling")
        elif len(fp_properties) >= 3:
            self.score += 8
            self.add_finding(
                f"{len(fp_properties)} navigator properties accessed for fingerprinting",
                severity="medium",
                evidence=list(fp_properties)
            )

    def _analyze_screen_accesses(self, screen_data, data):
        """Analyze screen/window property accesses"""
        screen_accesses = screen_data.get("screen", [])
        window_accesses = screen_data.get("window", [])

        total = len(screen_accesses) + len(window_accesses)
        data["screen_window_accesses"] = total

        if total >= 5:
            self.score += 5
            if "screen_fingerprinting" not in self._techniques:
                self._techniques.append("screen_fingerprinting")

    def _build_result(self, data=None):
        if data:
            data["techniques_detected"] = list(set(self._techniques))
            data["total_techniques"] = len(set(self._techniques))
        return super()._build_result(data=data)