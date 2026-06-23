"""
Common utility functions
"""

import hashlib
from urllib.parse import urlparse


def get_domain(url):
    """Extract domain from URL"""
    return urlparse(url).netloc


def hash_content(content):
    """SHA256 hash of content"""
    if isinstance(content, str):
        content = content.encode()
    return hashlib.sha256(content).hexdigest()


def truncate(text, max_len=200):
    """Truncate text with ellipsis"""
    if len(text) <= max_len:
        return text
    return text[:max_len] + "..."


def is_same_origin(url1, url2):
    """Check if two URLs have the same origin"""
    p1 = urlparse(url1)
    p2 = urlparse(url2)
    return (p1.scheme == p2.scheme and p1.netloc == p2.netloc)