"""Product and data-format versions.

FORMAT_VERSION is the fingerprint/session format. Format 2: sessions are cut with the
session cap, the fingerprint v2 signals and features are used, and triage has five parts.
Format 1 is everything written by 0.3.0 or older (aggregates with "v": 1, and states and
exports without a "format_version" field). Old and new fingerprints cannot be compared, so
a state or file in another format is refused or flagged when it is loaded.
"""

__version__ = "0.4.1"
FORMAT_VERSION = 2


def format_number(v) -> int:
    """A format number read from a file: an integer, else 1 (the format before it was recorded), read as the browser
    reads it (JSON.parse, then Number.isInteger), so the engines read the same files the same way: JavaScript has
    only doubles, so 2.0 is 2, an integer is rounded to the nearest double (9007199254740993 is 9007199254740992),
    and one beyond their range is Infinity there, which is no integer."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return 1
    try:
        f = float(v)
    except OverflowError:
        return 1
    return int(f) if f.is_integer() else 1


class StateFormatError(ValueError):
    """A stored state was written in another fingerprint format: rebuild it."""
