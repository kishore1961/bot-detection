"""
Browser management using Playwright
Fixed: Hook persistence, multi-page capture, timing
"""

import asyncio
import json
from pathlib import Path
from playwright.async_api import async_playwright
import time

class BrowserManager:
    """Manages Playwright browser lifecycle and hook injection"""

    HOOKS_DIR = Path(__file__).parent / "hooks"

    def __init__(self, headed=False, verbose=False):
        self.headed = headed
        self.verbose = verbose
        self.playwright = None
        self.browser = None
        self.context = None
        self._collected_data = {
            "network_requests": [],
            "network_responses": [],
            "console_logs": [],
            "page_navigations": [],
            "challenge_pages": [],
        }
        self._hooks_code = {}
        self._load_hooks()

    def _log(self, msg):
        if self.verbose:
            print(f"    [browser] {msg}")

    def _load_hooks(self):
        """Pre-load all hook files"""
        for hook_file in ["navigator_hooks.js", "api_hooks.js", "event_hooks.js"]:
            hook_path = self.HOOKS_DIR / hook_file
            if hook_path.exists():
                self._hooks_code[hook_file] = hook_path.read_text()
            else:
                self._log(f"WARNING: Hook file not found: {hook_file}")

    async def launch(self):
        """Launch browser with anti-detection measures"""
        self._log("Launching browser...")
        self.playwright = await async_playwright().start()

        self.browser = await self.playwright.chromium.launch(
            headless=not self.headed,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--disable-dev-shm-usage",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-infobars",
                "--window-size=1920,1080",
                "--disable-extensions",
                "--disable-web-security",          # Allow cross-origin for hook analysis
                "--disable-features=IsolateOrigins,site-per-process",
            ]
        )

        self.context = await self.browser.new_context(
            viewport={"width": 1920, "height": 1080},
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            locale="en-US",
            timezone_id="America/New_York",
            color_scheme="light",
            java_script_enabled=True,
            bypass_csp=True,  # CRITICAL: bypass CSP so our hooks work
        )

        # ── Add hooks at CONTEXT level so they persist across navigations ──
        for hook_name, hook_code in self._hooks_code.items():
            await self.context.add_init_script(hook_code)
            self._log(f"Injected hook at context level: {hook_name}")

        # Anti-detection init script at context level
        await self.context.add_init_script("""
            Object.defineProperty(navigator, 'webdriver', {
                get: () => undefined
            });
            if (!window.chrome) {
                window.chrome = {
                    runtime: {},
                    loadTimes: function() { return {}; },
                    csi: function() { return {}; },
                    app: { isInstalled: false }
                };
            }
            const originalQuery = window.navigator.permissions?.query;
            if (originalQuery) {
                window.navigator.permissions.query = (parameters) => (
                    parameters.name === 'notifications' ?
                    Promise.resolve({ state: Notification.permission }) :
                    originalQuery(parameters)
                );
            }
        """)

        self._log("Browser launched with context-level hooks")

    async def new_page_with_hooks(self):
        """Create a new page with network interception"""
        page = await self.context.new_page()

        # ── Network interception ──
        page.on("request", lambda req: self._on_request(req))
        page.on("response", lambda resp: self._on_response(resp))
        page.on("console", lambda msg: self._on_console(msg))

        # ── Track navigations (challenge redirects) ──
        page.on("framenavigated", lambda frame: self._on_navigation(frame))

        self._log("Page created with hooks")
        return page

    async def navigate(self, page, url, wait_until="load"):
        """Navigate and capture challenge pages during redirect chain"""
        self._log(f"[{time.time()}] Starting navigation to {url}")
        try:
            # Capture content DURING navigation (before final page)
            # This catches challenge/interstitial pages
            navigation_snapshots = []

            async def capture_snapshot():
                """Periodically capture page state during navigation"""
                for i in range(5):  # Check every 1s for 10s
                    await asyncio.sleep(1)
                    try:
                        # Check if we're done navigating
                        if 'cloudflare' not in page.url.lower():
                            break  # Stop early if not on challenge page
                        current_url = page.url
                        title = await page.title()
                        content_length = await page.evaluate("() => document.documentElement.innerHTML.length")
                        body_text = await page.evaluate(
                            "() => (document.body ? document.body.innerText.substring(0, 500) : '')"
                        )
                        navigation_snapshots.append({
                            "url": current_url,
                            "title": title,
                            "content_length": content_length,
                            "body_text": body_text,
                            "timestamp": i,
                        })
                    except Exception:
                        pass

            # Start snapshot capture in background
            snapshot_task = asyncio.create_task(capture_snapshot())

            # Navigate
            self._log(f"[{time.time()}] Calling page.goto()...")

            await page.goto(url, wait_until="load", timeout=15000)
            self._log(f"Navigated to {url}")

            # Wait for snapshots to complete
            self._log(f"[{time.time()}] Starting snapshots...")
            await snapshot_task

            # Store snapshots for analysis
            self._collected_data["page_navigations"] = navigation_snapshots

            # Check if any snapshot looks like a challenge page
            for snap in navigation_snapshots:
                body = snap.get("body_text", "").lower()
                title = snap.get("title", "").lower()
                if any(kw in body or kw in title for kw in [
                    "checking", "verify", "challenge", "moment",
                    "please wait", "security", "bot", "human"
                ]):
                    self._collected_data["challenge_pages"].append(snap)
                    self._log(f"Challenge page detected during navigation: {snap['title']}")

            self._log(f"[{time.time()}] ✅ Snapshots done")

        except Exception as e:
            self._log(f"Navigation error (may be expected): {e}")
            await asyncio.sleep(5)

    async def navigate_and_settle(self, page, url, settle_time=8):
        start_url = url
        start_time = time.time()
        max_wait = 60  # 60 second absolute maximum
        
        await self.navigate(page, url)
        
        # Check if stuck in challenge loop
        challenge_count = 0
        while time.time() - start_time < max_wait:
            await asyncio.sleep(2)
            
            current_url = page.url
            title = await page.title()
            
            # Detect challenge page
            if any(word in title.lower() for word in ['checking', 'moment', 'verify']):
                challenge_count += 1
                self._log(f"Challenge detected (#{challenge_count}): {title}")
                
                if challenge_count > 5:
                    raise Exception("Stuck in challenge loop - giving up")
                
                # Wait a bit more
                await asyncio.sleep(3)
            else:
                # Success - no more challenges
                self._log(f"Settled on: {title}")
                return
        
        raise Exception(f"Timeout after {max_wait}s - still on challenge")

    def _on_request(self, request):
        """Capture outgoing requests"""
        try:
            self._collected_data["network_requests"].append({
                "url": request.url,
                "method": request.method,
                "headers": dict(request.headers),
                "post_data": request.post_data,
                "resource_type": request.resource_type,
            })
        except Exception:
            pass

    def _on_response(self, response):
        """Capture incoming responses"""
        try:
            self._collected_data["network_responses"].append({
                "url": response.url,
                "status": response.status,
                "headers": dict(response.headers),
            })
        except Exception:
            pass

    def _on_console(self, msg):
        """Capture console messages"""
        try:
            text = msg.text
            if "[BOTDETECT]" in text:
                self._collected_data["console_logs"].append(text)
        except Exception:
            pass

    def _on_navigation(self, frame):
        """Track frame navigations"""
        try:
            if frame == frame.page.main_frame:
                self._log(f"Navigation detected: {frame.url}")
        except Exception:
            pass

    def get_collected_data(self):
        """Return all data collected"""
        return self._collected_data

    async def get_hook_data(self, page):
        """Retrieve data collected by injected JavaScript hooks"""
        try:
            data = await page.evaluate("""
                () => {
                    return window.__BOTDETECT_DATA__ || {};
                }
            """)
            return data
        except Exception as e:
            self._log(f"Error getting hook data: {e}")
            return {}

    async def get_all_external_scripts(self, page):
        """Fetch and return content of all external scripts"""
        scripts = []
        try:
            script_urls = await page.evaluate("""
                () => {
                    return Array.from(document.querySelectorAll('script[src]'))
                        .map(s => s.src)
                        .filter(s => s.startsWith('http'));
                }
            """)

            for url in script_urls:
                try:
                    # Use page.evaluate with fetch to get script content
                    # This respects CORS since we're in page context
                    content = await page.evaluate("""
                        async (url) => {
                            try {
                                const resp = await fetch(url, {credentials: 'omit'});
                                if (resp.ok) {
                                    const text = await resp.text();
                                    return { url: url, content: text, length: text.length };
                                }
                                return { url: url, error: 'HTTP ' + resp.status, length: 0 };
                            } catch(e) {
                                return { url: url, error: e.toString(), length: 0 };
                            }
                        }
                    """, url)
                    scripts.append(content)
                except Exception:
                    scripts.append({"url": url, "error": "fetch_failed", "length": 0})

        except Exception as e:
            self._log(f"Error fetching external scripts: {e}")

        return scripts

    async def close(self):
        """Clean up"""
        if self.browser:
            await self.browser.close()
        if self.playwright:
            await self.playwright.stop()
        self._log("Browser closed")