"""Exceptions raised by the NetWatch backend.

Catch ``NetWatchError`` to handle every backend error in one place
(e.g. show ``st.error(str(exc))`` in the dashboard).
"""


class NetWatchError(Exception):
    """Base class for all NetWatch backend errors."""


class InvalidTargetError(NetWatchError):
    """The scan target is not a valid IP address / CIDR, or is too large."""


class TargetNotAllowedError(NetWatchError):
    """The scan target is outside every instructor-approved range."""


class NmapNotFoundError(NetWatchError):
    """The ``nmap`` executable is not installed or not on PATH."""


class ScanError(NetWatchError):
    """Nmap failed, timed out, or returned an error."""


class ParseError(NetWatchError):
    """Nmap XML output could not be parsed."""


class NotFoundError(NetWatchError):
    """A requested scan, device, or range does not exist."""
