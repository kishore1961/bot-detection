"""
Shannon entropy calculation
Used to detect encrypted/encoded data (fingerprint tokens, etc.)
"""

import math
from collections import Counter


def calculate_entropy(data):
    """
    Calculate Shannon entropy of a string.
    
    High entropy (>4.0) suggests:
    - Encrypted data
    - Base64 encoded data
    - Fingerprint hashes/tokens
    - Random/pseudorandom strings
    
    Low entropy (<3.0) suggests:
    - Normal text
    - Repeated patterns
    - Simple identifiers
    
    Returns: float (0.0 to ~8.0 for byte data)
    """
    if not data:
        return 0.0

    if isinstance(data, bytes):
        data = data.decode('utf-8', errors='ignore')

    length = len(data)
    if length == 0:
        return 0.0

    counter = Counter(data)
    entropy = 0.0

    for count in counter.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)

    return entropy


def is_high_entropy(data, threshold=4.0):
    """Check if data has high entropy (likely encoded/encrypted)"""
    return calculate_entropy(data) > threshold


def analyze_value_format(value):
    """
    Analyze the format of a cookie/token value.
    Returns likely encoding type.
    """
    if not value:
        return "empty"

    # Check for JWT format
    parts = value.split('.')
    if len(parts) == 3 and all(len(p) > 10 for p in parts):
        return "jwt_like"

    # Check for hex string
    import re
    if re.match(r'^[0-9a-fA-F]+$', value) and len(value) > 20:
        return "hex_encoded"

    # Check for base64
    if re.match(r'^[A-Za-z0-9+/]+=*$', value) and len(value) > 20:
        return "base64_like"

    # Check for URL-encoded
    if '%' in value and re.search(r'%[0-9A-Fa-f]{2}', value):
        return "url_encoded"

    # Check for JSON
    if value.startswith('{') or value.startswith('['):
        return "json_like"

    entropy = calculate_entropy(value)
    if entropy > 4.5:
        return "high_entropy_unknown"
    elif entropy > 3.5:
        return "medium_entropy"
    else:
        return "low_entropy"