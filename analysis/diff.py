"""
Response comparison/diff logic
"""


def compare_responses(response_a, response_b):
    """
    Compare two HTTP responses and return differences.
    
    Returns dict of differences found.
    """
    diffs = {
        "status_differs": False,
        "content_differs": False,
        "headers_differ": False,
        "cookies_differ": False,
        "details": [],
    }

    if not response_a or not response_b:
        return diffs

    # Status code
    status_a = response_a.get("status")
    status_b = response_b.get("status")
    if status_a != status_b:
        diffs["status_differs"] = True
        diffs["details"].append(f"Status: {status_a} vs {status_b}")

    # Content hash
    hash_a = response_a.get("body_hash")
    hash_b = response_b.get("body_hash")
    if hash_a and hash_b and hash_a != hash_b:
        diffs["content_differs"] = True
        len_a = response_a.get("body_length", 0)
        len_b = response_b.get("body_length", 0)
        diffs["details"].append(
            f"Content differs: {len_a} bytes vs {len_b} bytes"
        )

    # Cookies
    cookies_a = set(response_a.get("cookies", {}).keys())
    cookies_b = set(response_b.get("cookies", {}).keys())
    if cookies_a != cookies_b:
        diffs["cookies_differ"] = True
        diffs["details"].append(
            f"Cookies differ: {cookies_a - cookies_b} extra in A, "
            f"{cookies_b - cookies_a} extra in B"
        )

    return diffs


def calculate_similarity(response_a, response_b):
    """
    Calculate similarity score between two responses (0.0 to 1.0)
    """
    if not response_a or not response_b:
        return 0.0

    score = 0.0
    checks = 0

    # Status match
    checks += 1
    if response_a.get("status") == response_b.get("status"):
        score += 1

    # Content hash match
    checks += 1
    if response_a.get("body_hash") == response_b.get("body_hash"):
        score += 1
    else:
        # Partial credit for similar length
        len_a = response_a.get("body_length", 0)
        len_b = response_b.get("body_length", 0)
        if len_a > 0 and len_b > 0:
            ratio = min(len_a, len_b) / max(len_a, len_b)
            score += ratio * 0.5

    # Cookie count similarity
    checks += 1
    cookies_a = len(response_a.get("cookies", {}))
    cookies_b = len(response_b.get("cookies", {}))
    if cookies_a == cookies_b:
        score += 1
    elif max(cookies_a, cookies_b) > 0:
        score += min(cookies_a, cookies_b) / max(cookies_a, cookies_b)

    return score / checks if checks > 0 else 0.0