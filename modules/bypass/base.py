"""
Base class for all bypass test modules.
Completely independent from detection BaseModule.
Different interface, different purpose.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Dict, Any
import time
import logging


class BypassVerdict(Enum):
    PASSED = "PASSED"
    BLOCKED = "BLOCKED"
    PARTIAL = "PARTIAL"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class BypassDifficulty(Enum):
    TRIVIAL = "TRIVIAL"
    EASY = "EASY"
    MEDIUM = "MEDIUM"
    HARD = "HARD"
    VERY_HARD = "VERY_HARD"
    UNBYPASSABLE = "UNBYPASSABLE"


@dataclass
class SingleTestResult:
    """Result of one bypass technique attempt."""
    technique: str
    verdict: BypassVerdict
    status_code: Optional[int] = None
    response_length: Optional[int] = None
    blocked_reason: Optional[str] = None
    duration_ms: float = 0
    evidence: Dict[str, Any] = field(default_factory=dict)
    notes: str = ""


@dataclass
class BypassModuleReport:
    """Full report from one bypass test module."""
    module_name: str
    description: str
    tests: List[SingleTestResult] = field(default_factory=list)
    minimum_bypass: Optional[str] = None
    difficulty: BypassDifficulty = BypassDifficulty.UNBYPASSABLE
    summary: str = ""
    error: Optional[str] = None
    duration_ms: float = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module_name": self.module_name,
            "description": self.description,
            "tests": [
                {
                    "technique": t.technique,
                    "verdict": t.verdict.value,
                    "status_code": t.status_code,
                    "response_length": t.response_length,
                    "blocked_reason": t.blocked_reason,
                    "duration_ms": round(t.duration_ms, 2),
                    "evidence": t.evidence,
                    "notes": t.notes,
                }
                for t in self.tests
            ],
            "minimum_bypass": self.minimum_bypass,
            "difficulty": self.difficulty.value,
            "summary": self.summary,
            "error": self.error,
            "duration_ms": round(self.duration_ms, 2),
        }


class BaseBypassTest(ABC):
    """Abstract base for all bypass tests."""

    def __init__(self, url, base_url, verbose=False, timeout=45):
        self.url = url
        self.base_url = base_url
        self.verbose = verbose
        self.timeout = timeout

    def _log(self, msg):
        if self.verbose:
            print(f"    [bypass.{self.name}] {msg}")

    @property
    @abstractmethod
    def name(self) -> str:
        pass

    @property
    @abstractmethod
    def description(self) -> str:
        pass

    @abstractmethod
    async def run(self, **kwargs) -> BypassModuleReport:
        pass

    def is_blocked(self, status_code, body, headers=None):
        """Determine if a response indicates blocking."""
        if status_code in (403, 429, 503, 406, 409):
            return True

        if status_code == 200 and body:
            block_signals = [
                "captcha", "challenge", "blocked", "access denied",
                "please verify", "checking your browser", "ray id",
                "attention required", "just a moment",
                "pardon our interruption", "bot detection",
                "are you a robot", "recaptcha", "hcaptcha",
                "cf-browser-verification", "px-captcha",
                "please wait", "security check",
            ]
            body_lower = body.lower()
            for signal in block_signals:
                if signal in body_lower:
                    return True

        return False

    def detect_block_reason(self, status_code, body, headers=None):
        """Try to identify WHY the request was blocked."""
        if status_code == 403:
            return "HTTP 403 Forbidden"
        if status_code == 429:
            return "HTTP 429 Rate Limited"
        if status_code == 503:
            return "HTTP 503 Service Unavailable (challenge)"

        body_lower = body.lower() if body else ""
        if "captcha" in body_lower or "recaptcha" in body_lower:
            return "CAPTCHA challenge"
        if "checking your browser" in body_lower or "just a moment" in body_lower:
            return "Browser verification (Cloudflare-style)"
        if "pardon our interruption" in body_lower:
            return "Bot detection (Akamai-style)"
        if "access denied" in body_lower:
            return "Access denied"
        if "blocked" in body_lower:
            return "Block page"
        return "Unknown block"