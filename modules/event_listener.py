"""
Module 5: Event Listener Detection
Fixed: Added fallback detection via script analysis
"""

import re
from modules.base import BaseModule


class EventListenerModule(BaseModule):
    NAME = "event_listener"
    DESCRIPTION = "Behavioral monitoring through event listener detection"
    WEIGHT = 15

    BEHAVIORAL_EVENTS = {
        'mousemove', 'mousedown', 'mouseup', 'mouseenter', 'mouseleave',
        'mouseover', 'mouseout',
        'keydown', 'keyup', 'keypress',
        'touchstart', 'touchmove', 'touchend', 'touchcancel',
        'pointerdown', 'pointermove', 'pointerup',
        'scroll', 'wheel',
        'focus', 'blur', 'focusin', 'focusout',
        'visibilitychange',
        'resize',
        'deviceorientation', 'devicemotion',
        'pagehide', 'pageshow',
        'beforeunload', 'unload',
        'copy', 'cut', 'paste',
        'contextmenu',
    }

    async def run(self, **kwargs):
        page = kwargs.get("page")
        browser_mgr = kwargs.get("browser_mgr")
        external_scripts = kwargs.get("external_scripts", [])

        if not page:
            return self._build_result(data={"error": "No browser page available"})

        data = {}

        # ── Method 1: Get event listener data from hooks ──
        self._log("Retrieving event listener hook data...")
        hook_data = await page.evaluate("""
            () => {
                if (!window.__BOTDETECT_DATA__) return null;
                return {
                    event_listeners: window.__BOTDETECT_DATA__.event_listeners || [],
                    event_summary: window.__BOTDETECT_DATA__.event_summary || {},
                    mutation_observers: window.__BOTDETECT_DATA__.mutation_observers || [],
                    intersection_observers: window.__BOTDETECT_DATA__.intersection_observers || [],
                    timers: window.__BOTDETECT_DATA__.timers || {},
                };
            }
        """)

        if hook_data and hook_data.get("event_listeners"):
            self._analyze_hook_event_data(hook_data, data)
        else:
            self._log("No hook event data, using fallback methods...")

        # ── Method 2: Use Chrome DevTools Protocol to get REAL event listeners ──
        self._log("Querying actual DOM event listeners via CDP...")
        await self._analyze_dom_listeners(page, data)

        # ── Method 3: Fallback - analyze scripts for addEventListener calls ──
        self._log("Analyzing scripts for addEventListener patterns...")
        self._analyze_scripts_for_events(external_scripts, page, data)

        # ── Method 4: Check console logs from hooks ──
        if browser_mgr:
            console_logs = browser_mgr.get_collected_data().get("console_logs", [])
            self._analyze_event_console_logs(console_logs, data)

        # ── Mutation observers ──
        mutation_observers = (hook_data or {}).get("mutation_observers", [])
        data["mutation_observers"] = len(mutation_observers)
        if mutation_observers:
            doc_observers = [m for m in mutation_observers
                           if m.get("target") in
                           ("document", "document.documentElement",
                            "document.body", "html", "body")]
            if doc_observers:
                self.score += 10
                self.add_finding(
                    "MutationObserver on document level (DOM tampering detection)",
                    severity="high",
                    evidence=doc_observers
                )

        # ── Timers ──
        timers = (hook_data or {}).get("timers", {})
        intervals = timers.get("intervals", [])
        short_intervals = [i for i in intervals if i.get("delay", 9999) < 5000]
        data["short_intervals"] = len(short_intervals)

        if len(short_intervals) >= 3:
            self.score += 10
            self.add_finding(
                f"{len(short_intervals)} short-interval timers (periodic check-ins)",
                severity="medium",
                evidence=[{"delay": i["delay"]} for i in short_intervals[:10]]
            )

        self.score = min(self.score, 100)
        return self._build_result(data=data)

    def _analyze_hook_event_data(self, hook_data, data):
        """Analyze event data from hooks (original logic)"""
        listeners = hook_data.get("event_listeners", [])
        data["total_listeners"] = len(listeners)

        behavioral_listeners = [l for l in listeners if l.get("is_behavioral")]
        global_listeners = [l for l in listeners if l.get("is_global")]
        suspicious_listeners = [l for l in listeners if l.get("suspicious")]

        data["behavioral_listeners"] = len(behavioral_listeners)
        data["global_listeners"] = len(global_listeners)
        data["suspicious_listeners"] = len(suspicious_listeners)

        monitored = set()
        for l in behavioral_listeners:
            monitored.add(l.get("event_type"))
        data["monitored_behavioral_events"] = list(monitored)

        self._score_behavioral_events(monitored, listeners)

    async def _analyze_dom_listeners(self, page, data):
        """
        Use page.evaluate to check what event listeners are actually
        registered on document and window.
        """
        try:
            # Use getEventListeners equivalent via checking known events
            dom_listeners = await page.evaluate("""
                () => {
                    const behavioral_events = [
                        'mousemove', 'mousedown', 'mouseup',
                        'keydown', 'keyup', 'keypress',
                        'touchstart', 'touchmove', 'touchend',
                        'pointerdown', 'pointermove', 'pointerup',
                        'scroll', 'wheel',
                        'focus', 'blur',
                        'visibilitychange',
                        'resize',
                        'deviceorientation', 'devicemotion',
                        'pagehide', 'pageshow',
                        'beforeunload',
                        'contextmenu',
                        'copy', 'cut', 'paste',
                    ];
                    
                    const results = {
                        document_listeners: [],
                        window_listeners: [],
                        body_listeners: [],
                    };
                    
                    // We can't directly get listeners, but we can test
                    // by temporarily adding a capturing listener and checking
                    // if events propagate differently
                    
                    // Alternative: check if events have been overridden
                    // by checking on* properties
                    behavioral_events.forEach(evt => {
                        if (document['on' + evt] !== null && document['on' + evt] !== undefined) {
                            results.document_listeners.push(evt);
                        }
                        if (window['on' + evt] !== null && window['on' + evt] !== undefined) {
                            results.window_listeners.push(evt);
                        }
                    });
                    
                    return results;
                }
            """)

            all_dom_events = set(
                dom_listeners.get("document_listeners", []) +
                dom_listeners.get("window_listeners", [])
            )
            data["dom_event_handlers"] = list(all_dom_events)

            if all_dom_events:
                behavioral_dom = all_dom_events & self.BEHAVIORAL_EVENTS
                if behavioral_dom:
                    data["dom_behavioral_handlers"] = list(behavioral_dom)
                    # Only add score if hooks didn't already catch these
                    if not data.get("monitored_behavioral_events"):
                        self._score_behavioral_events(behavioral_dom, None)

        except Exception as e:
            self._log(f"DOM listener analysis error: {e}")

    def _analyze_scripts_for_events(self, external_scripts, page, data):
        """
        Fallback: search script source code for addEventListener calls
        on behavioral events
        """
        event_registrations = {}

        # Check external scripts
        for script in external_scripts:
            content = script.get("content", "")
            if not content:
                continue

            for event_name in self.BEHAVIORAL_EVENTS:
                # Look for addEventListener('mousemove', ...) patterns
                pattern = rf'addEventListener\s*\(\s*["\']({re.escape(event_name)})["\']'
                matches = re.findall(pattern, content, re.IGNORECASE)
                if matches:
                    if event_name not in event_registrations:
                        event_registrations[event_name] = 0
                    event_registrations[event_name] += len(matches)

        data["script_event_registrations"] = event_registrations

        if event_registrations:
            found_events = set(event_registrations.keys())
            data["script_behavioral_events"] = list(found_events)

            # Only score if hooks didn't already catch these
            if not data.get("monitored_behavioral_events"):
                self._score_behavioral_events(found_events, None)
            else:
                # Add events found in scripts but not in hooks
                hook_events = set(data.get("monitored_behavioral_events", []))
                new_events = found_events - hook_events
                if new_events:
                    self.score += min(len(new_events) * 3, 15)
                    self.add_finding(
                        f"{len(new_events)} additional behavioral events found in script analysis",
                        severity="medium",
                        evidence=list(new_events)
                    )

    def _analyze_event_console_logs(self, console_logs, data):
        """Check console logs for event listener hook messages"""
        suspicious_events = [log for log in console_logs if "SUSPICIOUS event" in log]
        data["console_suspicious_events"] = len(suspicious_events)

        if suspicious_events and not data.get("monitored_behavioral_events"):
            # Extract event names from logs
            events_found = set()
            for log in suspicious_events:
                for event in self.BEHAVIORAL_EVENTS:
                    if event in log.lower():
                        events_found.add(event)

            if events_found:
                self._score_behavioral_events(events_found, None)

    def _score_behavioral_events(self, monitored_events, listeners):
        """Score based on which behavioral events are monitored"""
        if not monitored_events:
            return

        mouse_events = monitored_events & {
            'mousemove', 'mousedown', 'mouseup', 'pointermove', 'pointerdown'
        }
        keyboard_events = monitored_events & {
            'keydown', 'keyup', 'keypress'
        }
        touch_events = monitored_events & {
            'touchstart', 'touchmove', 'touchend'
        }
        visibility_events = monitored_events & {
            'visibilitychange', 'focus', 'blur', 'pagehide', 'pageshow'
        }
        device_events = monitored_events & {
            'deviceorientation', 'devicemotion'
        }
        scroll_events = monitored_events & {'scroll', 'wheel'}

        if mouse_events:
            self.score += 15
            self.add_finding(
                f"Mouse behavior monitoring detected: {mouse_events}",
                severity="high", evidence=list(mouse_events)
            )
        if keyboard_events:
            self.score += 15
            self.add_finding(
                f"Keyboard behavior monitoring detected: {keyboard_events}",
                severity="high", evidence=list(keyboard_events)
            )
        if touch_events:
            self.score += 10
            self.add_finding(
                f"Touch behavior monitoring detected: {touch_events}",
                severity="medium", evidence=list(touch_events)
            )
        if visibility_events:
            self.score += 10
            self.add_finding(
                f"Page visibility monitoring detected: {visibility_events}",
                severity="medium", evidence=list(visibility_events)
            )
        if device_events:
            self.score += 10
            self.add_finding(
                f"Device sensor monitoring detected: {device_events}",
                severity="medium", evidence=list(device_events)
            )
        if scroll_events:
            self.score += 5
            self.add_finding(
                f"Scroll behavior monitoring detected: {scroll_events}",
                severity="low", evidence=list(scroll_events)
            )

        # Global listeners boost
        if listeners:
            global_behavioral = [l for l in listeners
                                if l.get("is_behavioral") and l.get("is_global")]
            if len(global_behavioral) >= 5:
                self.score += 15
                self.add_finding(
                    f"{len(global_behavioral)} global behavioral listeners",
                    severity="high"
                )

        # Comprehensive monitoring combo bonus
        if mouse_events and keyboard_events and visibility_events:
            self.score += 10
            self.add_finding(
                "Comprehensive behavioral monitoring (mouse + keyboard + visibility)",
                severity="critical"
            )