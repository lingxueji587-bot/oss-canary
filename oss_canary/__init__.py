"""oss-canary — SilverFox / ValleyRAT OSS dead-drop indicators, log scan and canary server."""

__version__ = "0.1.0"

from .indicators import (  # noqa: F401
    KNOWN_HOSTS,
    SUFFIXES,
    TRUESIGHT_SUFFIX,
    UA_HINTS,
    classify_request,
    is_silverfox_ua,
    match_suffix,
)
