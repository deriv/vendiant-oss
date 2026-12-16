"""
Signed service-to-service requests from the API layer to this backend (VND-02).

The API layer signs every backend call with a shared secret
(``INTERNAL_SERVICE_SECRET``). The ``/internal/*`` routes accept only signed
requests, and a signed request on an ``/api/*`` route is granted the fixed
``SERVICE_PERMISSIONS`` set instead of an SSO user's permissions.

Signature: hex HMAC-SHA256 over ``"{timestamp}\\n{METHOD}\\n{path?query}\\n{sha256(body)}"``
sent as ``X-Vendiant-Timestamp`` and ``X-Vendiant-Signature``. The path is the
raw request target as sent on the wire. Requests older or newer than
``MAX_CLOCK_SKEW_SECONDS`` are refused. With the secret unset nothing verifies:
the internal routes fail closed.

Keep ``sign_request`` in step with ``api_layer/utils/internal_signing.py``.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import time
from typing import FrozenSet, Optional

from fastapi import HTTPException, Request

logger = logging.getLogger(__name__)

SECRET_ENV = "INTERNAL_SERVICE_SECRET"
TIMESTAMP_HEADER = "X-Vendiant-Timestamp"
SIGNATURE_HEADER = "X-Vendiant-Signature"
MAX_CLOCK_SKEW_SECONDS = 300
_MIN_SECRET_LENGTH = 32

# What the public API layer may do on the backend. The API layer enforces each
# API key's own scopes before it calls here; this is the ceiling.
SERVICE_PERMISSIONS: FrozenSet[str] = frozenset({
    "view_vendors",
    "add_vendors",
    "delete_vendors",
    "view_subdomains",
    "view_vendor_reports",
    "run_full_scans",
})

_warned_unset = False


def _secret() -> Optional[bytes]:
    global _warned_unset
    raw = os.getenv(SECRET_ENV, "")
    if len(raw) < _MIN_SECRET_LENGTH:
        if not _warned_unset:
            logger.warning(
                "%s is unset or shorter than %d characters; signed internal "
                "requests are refused.", SECRET_ENV, _MIN_SECRET_LENGTH,
            )
            _warned_unset = True
        return None
    return raw.encode("utf-8")


def sign_request(secret: bytes, timestamp: str, method: str, target: str, body: bytes) -> str:
    message = "\n".join([
        timestamp,
        method.upper(),
        target,
        hashlib.sha256(body or b"").hexdigest(),
    ]).encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _raw_target(request: Request) -> str:
    raw_path = request.scope.get("raw_path") or request.url.path.encode("utf-8")
    target = raw_path.decode("latin-1")
    query = request.scope.get("query_string") or b""
    if query:
        target += "?" + query.decode("latin-1")
    return target


async def is_signed_service_request(request: Request) -> bool:
    """True only for a request carrying a valid, fresh API-layer signature."""
    cached = getattr(request.state, "vendiant_signed_service", None)
    if cached is not None:
        return cached

    result = False
    signature = request.headers.get(SIGNATURE_HEADER)
    timestamp = request.headers.get(TIMESTAMP_HEADER)
    secret = _secret() if signature and timestamp else None
    if secret and signature and timestamp:
        try:
            skew = abs(time.time() - int(timestamp))
        except ValueError:
            skew = MAX_CLOCK_SKEW_SECONDS + 1
        if skew <= MAX_CLOCK_SKEW_SECONDS:
            body = await request.body()
            expected = sign_request(secret, timestamp, request.method, _raw_target(request), body)
            result = hmac.compare_digest(expected, signature)
    request.state.vendiant_signed_service = result
    return result


async def require_signed_service_request(request: Request) -> None:
    """FastAPI dependency for ``/internal/*`` routes: valid signature or 401."""
    if not await is_signed_service_request(request):
        raise HTTPException(status_code=401, detail="Unauthorized")


try:
    from Dashboard.effective_permissions import mark_route_guard
except ImportError:
    from effective_permissions import mark_route_guard

mark_route_guard(require_signed_service_request, "signed-service")
