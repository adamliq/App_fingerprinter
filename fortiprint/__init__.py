"""fortiprint - post-activation IP behaviour fingerprinting for FortiGate traffic logs.

A network-only adaptation of the PLoB (Post-Logon Behaviour) approach:
sessions -> graph -> signal-amplified fingerprint -> embedding ->
nearest-neighbour outlier / cluster hunting -> triage
(heuristic, optional LLM).
"""

from .version import FORMAT_VERSION, __version__  # noqa: F401
