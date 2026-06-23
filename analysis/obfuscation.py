"""
JavaScript obfuscation detection
Detects patterns common in obfuscated bot management scripts
"""

import re
import math
from collections import Counter
from analysis.entropy import calculate_entropy


def detect_obfuscation(code):
    """
    Analyze JavaScript code for obfuscation indicators.
    
    Returns dict with:
    - is_obfuscated: bool
    - confidence: 0-100
    - techniques: list of detected obfuscation techniques
    """
    if not code or len(code) < 100:
        return {"is_obfuscated": False, "confidence": 0, "techniques": []}

    techniques = []
    score = 0

    # ── 1. Entropy analysis ──
    entropy = calculate_entropy(code)
    if entropy > 5.5:
        techniques.append("high_entropy")
        score += 20
    elif entropy > 5.0:
        techniques.append("elevated_entropy")
        score += 10

    # ── 2. Hex string encoding ──
    hex_matches = re.findall(r'\\x[0-9a-fA-F]{2}', code)
    if len(hex_matches) > 20:
        techniques.append("hex_string_encoding")
        score += 20

    # ── 3. Unicode escape encoding ──
    unicode_matches = re.findall(r'\\u[0-9a-fA-F]{4}', code)
    if len(unicode_matches) > 20:
        techniques.append("unicode_escape_encoding")
        score += 20

    # ── 4. eval() usage ──
    eval_count = len(re.findall(r'\beval\s*\(', code))
    if eval_count > 0:
        techniques.append("eval_usage")
        score += 25

    # ── 5. Function() constructor ──
    func_constructor = len(re.findall(r'new\s+Function\s*\(', code))
    if func_constructor > 0:
        techniques.append("function_constructor")
        score += 25

    # ── 6. String.fromCharCode patterns ──
    from_char = len(re.findall(r'fromCharCode', code))
    if from_char > 5:
        techniques.append("fromCharCode_heavy")
        score += 15

    # ── 7. Large base64 strings ──
    b64_strings = re.findall(r'["\'][A-Za-z0-9+/=]{100,}["\']', code)
    if b64_strings:
        techniques.append("large_base64_strings")
        score += 15

    # ── 8. Array of numbers (char codes) ──
    number_arrays = re.findall(r'\[\s*\d+\s*(,\s*\d+\s*){20,}\]', code)
    if number_arrays:
        techniques.append("char_code_arrays")
        score += 15

    # ── 9. Variable name analysis ──
    # Short/meaningless variable names
    var_names = re.findall(r'\b(?:var|let|const)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)', code)
    if var_names:
        short_vars = [v for v in var_names if len(v) <= 2]
        if len(short_vars) / max(len(var_names), 1) > 0.5:
            techniques.append("short_variable_names")
            score += 10

    # ── 10. Comma operator abuse (multiple expressions crammed together) ──
    # e.g., (a=1,b=2,c=3,d())
    comma_chains = re.findall(r'\((?:[^()]*,){5,}[^()]*\)', code)
    if len(comma_chains) > 3:
        techniques.append("comma_operator_abuse")
        score += 10

    # ── 11. atob() usage (base64 decoding at runtime) ──
    atob_count = len(re.findall(r'\batob\s*\(', code))
    if atob_count > 2:
        techniques.append("runtime_base64_decode")
        score += 15

    # Cap score
    score = min(score, 100)

    return {
        "is_obfuscated": score >= 30,
        "confidence": score,
        "techniques": techniques,
        "entropy": round(entropy, 2),
    }