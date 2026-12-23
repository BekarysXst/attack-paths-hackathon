"""Identity of the monotonic clock: tells whether a stored monotonic mark is still usable."""

from __future__ import annotations

import uuid
from pathlib import Path

_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_PROCESS_ID = uuid.uuid4().hex


def current_clock_id() -> str:
    """Return the boot ID, or a per-process ID when the platform does not expose one.

    On Linux CLOCK_MONOTONIC is shared by all processes of one boot (containers included), so a
    mark survives an application restart but not a host reboot. Without a boot ID the mark is
    trusted only inside the process that made it.
    """
    try:
        boot_id = _BOOT_ID_PATH.read_text(encoding="ascii").strip()
    except OSError:
        boot_id = ""
    return f"boot-{boot_id}" if boot_id else f"process-{_PROCESS_ID}"


__all__ = ["current_clock_id"]
