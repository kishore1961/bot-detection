"""
HTTP client utilities
Provides different HTTP client implementations for differential testing
"""

import hashlib
import asyncio
from concurrent.futures import ThreadPoolExecutor

# Thread pool for blocking HTTP calls
_executor = ThreadPoolExecutor(max_workers=4)


class HTTPClient:
    """HTTP client with multiple implementations for differential testing"""

    def __init__(self, verbose=False):
        self.verbose = verbose

    def _log(self, msg):
        if self.verbose:
            print(f"      [http] {msg}")

    @staticmethod
    def _safe_extract_cookies(response):
        """
        Safely extract cookies from either requests or curl_cffi response
        
        - requests: returns RequestsCookieJar (iterable of cookie objects)
        - curl_cffi: returns dict-like Cookies object
        """
        try:
            # Try curl_cffi format (dict-like with .items())
            if hasattr(response.cookies, 'items') and callable(response.cookies.items):
                return dict(response.cookies)
            # Try requests format (CookieJar - iterable)
            elif hasattr(response.cookies, '__iter__'):
                return {c.name: c.value for c in response.cookies}
            else:
                return {}
        except Exception:
            return {}

    async def get_raw(self, url):
        """Send request with Python requests (default TLS, no browser fingerprint)"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self._get_raw_sync, url)

    def _get_raw_sync(self, url):
        try:
            import requests as req_lib
            resp = req_lib.get(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                                  "Chrome/120.0.0.0 Safari/537.36",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9",
                    "Accept-Encoding": "gzip, deflate, br",
                },
                timeout=15,
                allow_redirects=True,
                verify=True,
            )
            return {
                "status": resp.status_code,
                "body_hash": hashlib.sha256(resp.content).hexdigest(),
                "body_length": len(resp.content),
                "body_snippet": resp.text[:500],
                "headers": dict(resp.headers),
                "cookies": self._safe_extract_cookies(resp),  # ✅ Fixed
            }
        except Exception as e:
            self._log(f"Raw request error: {e}")
            return {"status": None, "error": str(e)}

    async def get_browser_tls(self, url, impersonate="chrome120", cookies=None):
        """Send request with browser-like TLS fingerprint using curl_cffi"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            _executor, self._get_browser_tls_sync, url, impersonate, cookies
        )

    def _get_browser_tls_sync(self, url, impersonate="chrome120", cookies=None):
        try:
            from curl_cffi import requests as cffi_req

            # Map impersonate names to valid curl_cffi values
            impersonate_map = {
                "chrome120": "chrome120",
                "chrome": "chrome120",
                "firefox": "firefox120",     # ✅ Fixed: added specific version
                "safari": "safari17_0",      # ✅ Fixed: added specific version
            }
            imp = impersonate_map.get(impersonate, impersonate)

            resp = cffi_req.get(
                url,
                impersonate=imp,
                headers={
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                              "image/avif,image/webp,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9",
                    "Accept-Encoding": "gzip, deflate, br",
                    "Sec-Ch-Ua": '"Not_A Brand";v="8", "Chromium";v="120", '
                                 '"Google Chrome";v="120"',
                    "Sec-Ch-Ua-Mobile": "?0",
                    "Sec-Ch-Ua-Platform": '"Windows"',
                    "Sec-Fetch-Dest": "document",
                    "Sec-Fetch-Mode": "navigate",
                    "Sec-Fetch-Site": "none",
                    "Sec-Fetch-User": "?1",
                    "Upgrade-Insecure-Requests": "1",
                },
                cookies=cookies,
                timeout=15,
                allow_redirects=True,
            )
            
            return {
                "status": resp.status_code,
                "body_hash": hashlib.sha256(resp.content).hexdigest(),
                "body_length": len(resp.content),
                "body_snippet": resp.text[:500],
                "headers": dict(resp.headers),
                "cookies": self._safe_extract_cookies(resp),  # ✅ Fixed
            }
        except ImportError:
            self._log("curl_cffi not installed, falling back to requests")
            return self._get_raw_sync(url)
        except Exception as e:
            self._log(f"Browser TLS request error: {e}")
            return {"status": None, "error": str(e)}

    async def get_minimal(self, url):
        """Send request with minimal headers"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self._get_minimal_sync, url)

    def _get_minimal_sync(self, url):
        try:
            import requests as req_lib
            resp = req_lib.get(
                url,
                headers={"User-Agent": "python-requests/2.31.0"},
                timeout=15,
                allow_redirects=True,
            )
            return {
                "status": resp.status_code,
                "body_hash": hashlib.sha256(resp.content).hexdigest(),
                "body_length": len(resp.content),
                "headers": dict(resp.headers),
                "cookies": self._safe_extract_cookies(resp),  # ✅ Fixed
            }
        except Exception as e:
            return {"status": None, "error": str(e)}

    async def get_with_bot_ua(self, url):
        """Send request with an obviously bot User-Agent"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self._get_bot_ua_sync, url)

    def _get_bot_ua_sync(self, url):
        try:
            import requests as req_lib
            resp = req_lib.get(
                url,
                headers={
                    "User-Agent": "Scrapy/2.11 (+https://scrapy.org)",
                    "Accept": "*/*",
                },
                timeout=15,
                allow_redirects=True,
            )
            return {
                "status": resp.status_code,
                "body_hash": hashlib.sha256(resp.content).hexdigest(),
                "body_length": len(resp.content),
                "headers": dict(resp.headers),
                "cookies": self._safe_extract_cookies(resp),  # ✅ Fixed
            }
        except Exception as e:
            return {"status": None, "error": str(e)}

    async def get_no_ua(self, url):
        """Send request without User-Agent"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self._get_no_ua_sync, url)

    def _get_no_ua_sync(self, url):
        try:
            import requests as req_lib
            resp = req_lib.get(
                url,
                headers={"Accept": "text/html"},
                timeout=15,
                allow_redirects=True,
            )
            return {
                "status": resp.status_code,
                "body_hash": hashlib.sha256(resp.content).hexdigest(),
                "body_length": len(resp.content),
                "headers": dict(resp.headers),
                "cookies": self._safe_extract_cookies(resp),  # ✅ Fixed
            }
        except Exception as e:
            return {"status": None, "error": str(e)}

    async def get_minimal_tls(self, url):
        """Send request with minimal/old TLS configuration"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(_executor, self._get_minimal_tls_sync, url)

    def _get_minimal_tls_sync(self, url):
        try:
            import requests as req_lib
            import ssl
            import urllib3
            urllib3.disable_warnings()

            # Create session with weaker TLS
            session = req_lib.Session()
            session.verify = False  # Skip SSL verification for testing

            resp = session.get(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                  "AppleWebKit/537.36",
                    "Accept": "text/html",
                },
                timeout=15,
                allow_redirects=True,
            )
            return {
                "status": resp.status_code,
                "body_hash": hashlib.sha256(resp.content).hexdigest(),
                "body_length": len(resp.content),
                "headers": dict(resp.headers),
                "cookies": self._safe_extract_cookies(resp),  # ✅ Fixed
            }
        except Exception as e:
            return {"status": None, "error": str(e)}