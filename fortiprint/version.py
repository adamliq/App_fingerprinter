"""Product and data-format versions.

FORMAT_VERSION is the fingerprint/session format. Format 2: sessions are cut with the
session cap, the fingerprint v2 signals and features are used, and triage has five parts.
Format 1 is everything written by 0.3.0 or older (aggregates with "v": 1, and states and
exports without a "format_version" field). Old and new fingerprints cannot be compared, so
a state or file in another format is refused or flagged when it is loaded.
"""

__version__ = "0.4.0"
FORMAT_VERSION = 2


class StateFormatError(ValueError):
    """A stored state was written in another fingerprint format: rebuild it."""
