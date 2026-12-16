"""
Sign API-layer requests to the backend (VND-02).

Every backend call carries an HMAC-SHA256 signature made with the shared
``INTERNAL_SERVICE_SECRET``. The backend's ``/internal/*`` routes refuse
unsigned calls, and its ``/api/*`` routes grant a signed call the API layer's
fixed service permissions.

Keep ``sign_request`` in step with ``Dashboard/internal_auth.py``.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import time

import requests

logger = logging.getLogger(__name__)

SECRET_ENV = "INTERNAL_SERVICE_SECRET"
TIMESTAMP_HEADER = "X-Vendiant-Timestamp"
SIGNATURE_HEADER = "X-Vendiant-Signature"
_MIN_SECRET_LENGTH = 32

_warned_unset = False


def sign_request(secret: bytes, timestamp: str, method: str, target: str, body: bytes) -> str:
    message = "\n".join([
        timestamp,
        method.upper(),
        target,
        hashlib.sha256(body or b"").hexdigest(),
    ]).encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def apply_signature(prepared: requests.PreparedRequest) -> None:
    """Add signature headers to a prepared request, in place."""
    global _warned_unset
    raw = os.getenv(SECRET_ENV, "")
    if len(raw) < _MIN_SECRET_LENGTH:
        if not _warned_unset:
            logger.warning(
                "%s is unset or shorter than %d characters; backend calls are "
                "sent unsigned and will be refused.", SECRET_ENV, _MIN_SECRET_LENGTH,
            )
            _warned_unset = True
        return

    body = prepared.body or b""
    if isinstance(body, str):
        body = body.encode("utf-8")
    timestamp = str(int(time.time()))
    prepared.headers[TIMESTAMP_HEADER] = timestamp
    prepared.headers[SIGNATURE_HEADER] = sign_request(
        raw.encode("utf-8"), timestamp, prepared.method or "GET", prepared.path_url, body
    )
