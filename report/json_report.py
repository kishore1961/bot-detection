"""
JSON report output
"""

import json


class JSONReport:
    """Generate JSON formatted report"""

    @classmethod
    def render(cls, results):
        """Return JSON string of results"""
        return json.dumps(results, indent=2, default=str)

    @classmethod
    def save(cls, results, filepath):
        """Save results to JSON file"""
        with open(filepath, "w") as f:
            json.dump(results, f, indent=2, default=str)