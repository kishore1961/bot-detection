"""
Severity model definitions
Defines severity levels, protection layers, components,
and mapping rules for the severity assessment system.
"""

from enum import IntEnum


class Severity(IntEnum):
    """Severity levels for components and layers"""
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_score(cls, score):
        """Convert a 0-100 score to severity level"""
        if score <= 0:
            return cls.NONE
        elif score <= 25:
            return cls.LOW
        elif score <= 50:
            return cls.MEDIUM
        elif score <= 75:
            return cls.HIGH
        else:
            return cls.CRITICAL

    @property
    def label(self):
        return self.name

    @property
    def description(self):
        descriptions = {
            0: "Not detected",
            1: "Basic protection, easily bypassed",
            2: "Moderate protection, requires some effort to bypass",
            3: "Strong protection, requires specialized tools",
            4: "Maximum protection, extremely difficult to bypass",
        }
        return descriptions.get(self.value, "Unknown")


class BypassDifficulty(IntEnum):
    """How hard it is to bypass the protection"""
    TRIVIAL = 0      # curl or basic HTTP client works
    EASY = 1         # Browser TLS impersonation needed (curl_cffi)
    MODERATE = 2     # Headless browser needed
    HARD = 3         # Stealth browser + cookie handling needed
    EXPERT = 4       # Real browser + behavior simulation + residential IP
    NEAR_IMPOSSIBLE = 5  # Requires actual human interaction

    @property
    def label(self):
        return self.name.replace("_", " ")

    @property
    def description(self):
        descriptions = {
            0: "Simple HTTP client can bypass",
            1: "Browser TLS impersonation needed (curl_cffi)",
            2: "Headless browser required",
            3: "Stealth browser with cookie/session handling needed",
            4: "Real browser with human-like behavior simulation required",
            5: "Requires actual human interaction, automated bypass nearly impossible",
        }
        return descriptions.get(self.value, "Unknown")

    @property
    def tools(self):
        """What tools can achieve this bypass level"""
        tool_map = {
            0: ["curl", "wget", "Python requests"],
            1: ["curl_cffi", "tls_client", "got-scraping"],
            2: ["Playwright headless", "Puppeteer headless", "Selenium"],
            3: ["Playwright stealth", "undetected-chromedriver", "Puppeteer extra stealth"],
            4: ["Headed browser + mouse simulation + typing simulation + residential proxy"],
            5: ["Manual human interaction", "CAPTCHA solving services"],
        }
        return tool_map.get(self.value, [])


# ══════════════════════════════════════════════════════════
# LAYER AND COMPONENT DEFINITIONS
# ══════════════════════════════════════════════════════════

# The 5 protection layers
LAYERS = {
    "network": {
        "name": "Network",
        "description": "Network-level protection (TLS, IP, rate limiting)",
        "weight": 15,
        "components": [
            "tls_fingerprinting",
            "response_discrimination",
            "rate_limiting",
        ],
    },
    "browser_verification": {
        "name": "Browser Verification",
        "description": "Browser environment verification and challenges",
        "weight": 15,
        "components": [
            "js_challenge",
            "environment_checks",
            "captcha",
            "proof_of_work",
        ],
    },
    "fingerprinting": {
        "name": "Fingerprinting",
        "description": "Device and browser fingerprint collection",
        "weight": 25,
        "components": [
            "canvas",
            "webgl",
            "audio",
            "fonts",
            "navigator_profiling",
            "screen_display",
            "timezone_locale",
        ],
    },
    "behavioral_analysis": {
        "name": "Behavioral Analysis",
        "description": "User behavior monitoring and analysis",
        "weight": 25,
        "components": [
            "mouse_tracking",
            "keyboard_tracking",
            "touch_tracking",
            "scroll_tracking",
            "visibility_tracking",
            "dom_monitoring",
        ],
    },
    "data_collection": {
        "name": "Data Collection",
        "description": "Data collection, transmission, and enforcement infrastructure",
        "weight": 20,
        "components": [
            "collector_endpoints",
            "third_party_exfiltration",
            "websocket_monitoring",
            "js_cookie_tracking",
            "cookie_gating",
            "script_obfuscation",
        ],
    },
}

# Combo definitions - specific component combinations that boost severity
COMBO_RULES = {
    "fingerprinting": {
        "robust_fingerprinting": {
            "requires": ["canvas", "webgl"],
            "boost": 1,  # Boost layer severity by 1 level
            "description": "Robust fingerprinting (canvas + WebGL)",
        },
        "full_fingerprint_suite": {
            "requires": ["canvas", "webgl", "audio"],
            "boost": 2,
            "description": "Full fingerprint suite (canvas + WebGL + audio)",
        },
        "deep_profiling": {
            "requires": ["canvas", "webgl", "navigator_profiling", "screen_display"],
            "boost": 1,
            "description": "Deep device profiling",
        },
    },
    "behavioral_analysis": {
        "comprehensive_input_monitoring": {
            "requires": ["mouse_tracking", "keyboard_tracking"],
            "boost": 1,
            "description": "Comprehensive input monitoring (mouse + keyboard)",
        },
        "full_behavioral_suite": {
            "requires": ["mouse_tracking", "keyboard_tracking", "visibility_tracking"],
            "boost": 2,
            "description": "Full behavioral suite (mouse + keyboard + visibility)",
        },
        "mobile_aware": {
            "requires": ["mouse_tracking", "touch_tracking"],
            "boost": 1,
            "description": "Mobile-aware behavioral monitoring",
        },
    },
    "data_collection": {
        "professional_pipeline": {
            "requires": ["collector_endpoints", "third_party_exfiltration", "script_obfuscation"],
            "boost": 1,
            "description": "Professional data collection pipeline",
        },
        "real_time_monitoring": {
            "requires": ["collector_endpoints", "websocket_monitoring"],
            "boost": 1,
            "description": "Real-time monitoring capability",
        },
    },
    "network": {
        "strong_network": {
            "requires": ["tls_fingerprinting", "response_discrimination"],
            "boost": 1,
            "description": "Strong network-level discrimination",
        },
    },
    "browser_verification": {
        "layered_challenge": {
            "requires": ["js_challenge", "captcha"],
            "boost": 1,
            "description": "Layered challenge system (JS + CAPTCHA)",
        },
        "hardened_verification": {
            "requires": ["js_challenge", "environment_checks", "proof_of_work"],
            "boost": 2,
            "description": "Hardened browser verification",
        },
    },
}

# Layer synergy rules - combinations of layers that boost overall severity
LAYER_SYNERGY_RULES = {
    "fingerprint_behavioral": {
        "requires": ["fingerprinting", "behavioral_analysis"],
        "min_severity": Severity.MEDIUM,
        "boost": 1,
        "description": "Fingerprinting + Behavioral = hard to fake identity",
    },
    "full_client_analysis": {
        "requires": ["fingerprinting", "behavioral_analysis", "data_collection"],
        "min_severity": Severity.MEDIUM,
        "boost": 2,
        "description": "Full client analysis pipeline",
    },
    "defense_in_depth": {
        "requires": ["network", "browser_verification", "fingerprinting", "behavioral_analysis"],
        "min_severity": Severity.LOW,
        "boost": 2,
        "description": "Defense in depth (4+ layers)",
    },
    "complete_protection": {
        "requires": ["network", "browser_verification", "fingerprinting",
                     "behavioral_analysis", "data_collection"],
        "min_severity": Severity.LOW,
        "boost": 3,
        "description": "Complete protection (all 5 layers)",
    },
}

# Bypass difficulty estimation rules
# Based on what layers are present and their severity
BYPASS_ESTIMATION_RULES = [
    # Order matters - first matching rule wins (most restrictive first)
    {
        "condition": lambda layers: (
            layers.get("behavioral_analysis", Severity.NONE) >= Severity.HIGH and
            layers.get("fingerprinting", Severity.NONE) >= Severity.HIGH
        ),
        "difficulty": BypassDifficulty.EXPERT,
    },
    {
        "condition": lambda layers: (
            layers.get("behavioral_analysis", Severity.NONE) >= Severity.MEDIUM
        ),
        "difficulty": BypassDifficulty.HARD,
    },
    {
        "condition": lambda layers: (
            layers.get("fingerprinting", Severity.NONE) >= Severity.HIGH or
            layers.get("browser_verification", Severity.NONE) >= Severity.HIGH
        ),
        "difficulty": BypassDifficulty.HARD,
    },
    {
        "condition": lambda layers: (
            layers.get("browser_verification", Severity.NONE) >= Severity.MEDIUM or
            layers.get("fingerprinting", Severity.NONE) >= Severity.MEDIUM
        ),
        "difficulty": BypassDifficulty.MODERATE,
    },
    {
        "condition": lambda layers: (
            layers.get("network", Severity.NONE) >= Severity.MEDIUM
        ),
        "difficulty": BypassDifficulty.EASY,
    },
    {
        "condition": lambda layers: (
            layers.get("network", Severity.NONE) >= Severity.LOW or
            layers.get("browser_verification", Severity.NONE) >= Severity.LOW
        ),
        "difficulty": BypassDifficulty.EASY,
    },
    {
        "condition": lambda layers: True,  # Default
        "difficulty": BypassDifficulty.TRIVIAL,
    },
]


def severity_to_score(severity):
    """Convert severity level to a 0-100 score range"""
    score_ranges = {
        Severity.NONE: 0,
        Severity.LOW: 20,
        Severity.MEDIUM: 45,
        Severity.HIGH: 70,
        Severity.CRITICAL: 90,
    }
    return score_ranges.get(severity, 0)


def max_severity(*severities):
    """Return the highest severity from a list"""
    if not severities:
        return Severity.NONE
    valid = [s for s in severities if s is not None]
    return max(valid) if valid else Severity.NONE


def min_severity_nonzero(*severities):
    """Return the lowest non-NONE severity"""
    valid = [s for s in severities if s is not None and s > Severity.NONE]
    return min(valid) if valid else Severity.NONE


def boost_severity(severity, boost_levels):
    """Boost severity by N levels, capped at CRITICAL"""
    new_value = min(severity.value + boost_levels, Severity.CRITICAL.value)
    return Severity(new_value)