"""
Phase 3: Bypass Testing Modules
Actively tests each protection layer to prove bypass difficulty.
"""

from modules.bypass.tls_bypass import TLSBypassTest
from modules.bypass.browser_bypass import BrowserBypassTest
from modules.bypass.fingerprint_bypass import FingerprintBypassTest
from modules.bypass.behavior_bypass import BehaviorBypassTest
from modules.bypass.rate_limit_probe import RateLimitProbe
from modules.bypass.session_persistence import SessionPersistenceTest

ALL_BYPASS_TESTS = [
    TLSBypassTest,
    BrowserBypassTest,
    FingerprintBypassTest,
    BehaviorBypassTest,
    RateLimitProbe,
    SessionPersistenceTest,
]