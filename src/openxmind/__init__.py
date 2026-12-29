"""Offline advisory review planning and tracking decisions."""

from .planner import plan
from .tracking import DIGEST, decide, decode, ensure

MAX_BYTES = 1_048_576
__all__ = ["DIGEST", "decide", "plan", "assess"]


def assess(raw: bytes):
    """Read a single bounded JSON request, with either or both computations."""
    ensure(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES)
    try:
        request = decode(raw)
    except (ValueError, RecursionError):
        raise ValueError("invalid request") from None
    ensure(type(request) is dict and request and request.keys() <= {"review", "tracking"})
    result = {}
    if "review" in request:
        result["review"] = plan(request["review"])
    if "tracking" in request:
        result["tracking"] = decide(request["tracking"])
    return result
