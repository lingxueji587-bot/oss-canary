"""Indicators of the SilverFox / ValleyRAT OSS delivery chain.

The loader builds URLs from a slot table (``f.dat``) whose four slots hold OSS
object URLs, and fetches a signed task list (``/tad``) plus a config (``/gp.dat``).
Requests to those suffixes with an ``OneDrive`` user agent are what this module
classifies.
"""

from __future__ import annotations

from typing import Optional

#: URL path suffixes used by the SilverFox OSS delivery chain.
SUFFIXES = (
    "/gp.dat",
    "/f.dat",
    "/drops.jpg",
    "/ooo.jpg",
    "/t2t.jpg",
    "/t3t.jpg",
    "/ff4.jpg",
    "/tad",
)

#: The signed task-list path; the only one that is verified before use.
TRUESIGHT_SUFFIX = "/tad"

#: User-agent fragments observed on SilverFox OSS requests.
UA_HINTS = ("OneDrive", "GetData")

#: OSS bucket hosts from the public SilverFox reporting.
KNOWN_HOSTS = (
    "2027mz.oss-cn-hangzhou.aliyuncs.com",
    "xi12gd.oss-cn-beijing.aliyuncs.com",
)


def match_suffix(path: str) -> Optional[str]:
    """Return the SilverFox suffix matching the end of *path*, or ``None``.

    The query string is ignored: the loader appends nothing, but proxies and
    access logs sometimes do.
    """
    if not path:
        return None
    clean = path.split("?", 1)[0].split("#", 1)[0].lower()
    for suffix in SUFFIXES:
        if clean.endswith(suffix.lower()):
            return suffix
    return None


def is_silverfox_ua(user_agent: str) -> bool:
    """True when *user_agent* contains a known SilverFox UA fragment."""
    if not user_agent:
        return False
    haystack = user_agent.lower()
    return any(hint.lower() in haystack for hint in UA_HINTS)


def classify_request(path: str, user_agent: str = "") -> dict:
    """Score one request against the OSS delivery-chain indicators.

    Returns a dict with ``level`` (``high``, ``medium`` or ``none``), the
    matched ``suffix`` and ``ua_hit``.
    """
    suffix = match_suffix(path)
    ua_hit = is_silverfox_ua(user_agent)

    if suffix and ua_hit:
        level = "high"
    elif suffix:
        level = "medium"
    elif ua_hit:
        level = "medium"
    else:
        level = "none"

    return {
        "level": level,
        "suffix": suffix,
        "ua_hit": ua_hit,
    }
