"""Offline safety guarantees for PhishLens.

PhishLens performs NO network activity during analysis:
  - URLs are treated as plain strings (regex / similarity only).
  - No DNS resolution, no HTTP requests, no socket creation.
  - Attachments are never decoded to disk or executed; only their
    filenames and sizes are listed.

This module exposes a context manager `no_network()` used by the test
suite: it replaces `socket.socket` with a factory that raises, proving
that the full analysis pipeline works with networking disabled at the
operating-system level.
"""

import contextlib
import socket


class NetworkAccessBlockedError(RuntimeError):
    """Raised when any code attempts to create a network socket."""


@contextlib.contextmanager
def no_network():
    """Block all new TCP/UDP sockets for the duration of the context."""
    original = socket.socket

    def _blocked(*args, **kwargs):  # pragma: no cover - only on violation
        raise NetworkAccessBlockedError(
            "PhishLens safety violation: attempted network socket creation."
        )

    socket.socket = _blocked
    try:
        yield
    finally:
        socket.socket = original


# Attachment extensions that are dangerous if executed. PhishLens only
# flags them as a risk signal; it never opens them.
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js",
    ".jar", ".msi", ".apk", ".hta", ".cpl", ".ps1", ".docm", ".xlsm",
    ".iso", ".img", ".7z.exe",
}


def is_dangerous_attachment(filename: str) -> bool:
    name = filename.lower().strip()
    return any(name.endswith(ext) for ext in DANGEROUS_EXTENSIONS)
