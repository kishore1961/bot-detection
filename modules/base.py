"""
Base module class
All detection modules inherit from this
"""

from abc import ABC, abstractmethod


class BaseModule(ABC):
    """Base class for all detection modules"""

    NAME = "base"
    DESCRIPTION = "Base module"
    WEIGHT = 10  # Scoring weight (0-100)

    def __init__(self, url, base_url, verbose=False, timeout=45):
        self.url = url
        self.base_url = base_url
        self.verbose = verbose
        self.timeout = timeout
        self.findings = []
        self.score = 0

    def _log(self, msg):
        if self.verbose:
            print(f"    [{self.NAME}] {msg}")

    def add_finding(self, description, severity="info", evidence=None):
        """
        Add a finding

        severity: info, low, medium, high, critical
        """
        self.findings.append({
            "description": description,
            "severity": severity,
            "evidence": evidence,
        })

    @abstractmethod
    async def run(self, **kwargs):
        """
        Run the module.

        Returns dict with:
        {
            "name": module name,
            "score": 0-100,
            "findings": [...],
            "data": { raw data },
        }
        """
        pass

    def _build_result(self, data=None):
        """Build standard result dict"""
        return {
            "name": self.NAME,
            "description": self.DESCRIPTION,
            "score": self.score,
            "findings": self.findings,
            "data": data or {},
        }