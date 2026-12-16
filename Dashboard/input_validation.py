"""Validation for free-text fields that end up in reports and prompts."""

from __future__ import annotations

import re
from typing import Optional

VENDOR_NAME_MAX_LENGTH = 200
# Markup characters and control characters are refused in vendor names: the
# name is rendered in PDF reports and shown across the UI (VND-09). Output is
# escaped as well; this keeps stored names plain text in the first place.
_FORBIDDEN_IN_NAME = re.compile(r"[<>\x00-\x1f\x7f]")


def vendor_name_error(name: str) -> Optional[str]:
    """Return a user-facing error for an unacceptable vendor name, else None."""
    if len(name) > VENDOR_NAME_MAX_LENGTH:
        return f"Vendor name must be at most {VENDOR_NAME_MAX_LENGTH} characters"
    if _FORBIDDEN_IN_NAME.search(name):
        return "Vendor name cannot contain < > or control characters"
    return None
