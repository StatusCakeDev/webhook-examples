"""Verify StatusCake webhook signatures (Standard Webhooks v2a).

Requires the `cryptography` package. Copy this file into your project.
"""

import base64
import binascii
import hashlib
import re
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TOLERANCE_SECONDS = 300


class InvalidWebhook(Exception):
    """Raised for every rejected webhook. Respond with a 4xx and log the
    reason; do not tell the sender which check failed."""


def _strict_base64(value: str) -> bytes:
    """Decode standard padded base64, rejecting non-canonical input."""
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64") from exc
    if base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("non-canonical base64")
    return raw


def parse_public_key(value: str) -> Ed25519PublicKey:
    """Decode a published key of the form "whpk_<base64>"."""
    if not value.startswith("whpk_"):
        raise ValueError("public key must start with whpk_")
    raw = _strict_base64(value[len("whpk_"):])
    if len(raw) != 32:
        raise ValueError("public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def verify(
    endpoint_id: str,
    webhook_id: str,
    timestamp: str,
    body: bytes,
    signature: str,
    keys: list[Ed25519PublicKey],
    now: float | None = None,
) -> None:
    """Return None if the webhook is authentic and recent, else raise
    InvalidWebhook.

    endpoint_id: the value StatusCake gave you for this endpoint. It is not sent
        with the request: use your stored copy, never a value from the request.
    webhook_id, timestamp, signature: the webhook-id, webhook-timestamp and
        webhook-signature header values.
    body: the raw request body bytes, exactly as received.
    keys: the public keys you trust.
    now: the current Unix time. Defaults to time.time().
    """
    if not (endpoint_id and webhook_id and timestamp and signature):
        raise InvalidWebhook("missing value")

    # Only plain ASCII digits. str.isdigit() would accept other scripts.
    if not re.fullmatch(r"[0-9]+", timestamp):
        raise InvalidWebhook("bad timestamp")
    current = int(now if now is not None else time.time())
    if abs(current - int(timestamp)) > TOLERANCE_SECONDS:
        raise InvalidWebhook("timestamp outside tolerance")

    # Signed content: endpoint ID, webhook ID, timestamp and body joined with
    # full stops. The signature is over its SHA-256 digest (32 raw bytes).
    content = f"{endpoint_id}.{webhook_id}.{timestamp}.".encode() + body
    digest = hashlib.sha256(content).digest()

    # The header holds one or more space-separated entries such as
    # "v2a,<base64>". Skip entries you do not understand, and accept if any v2a
    # entry verifies against any trusted key.
    for entry in signature.split(" "):
        if not entry.startswith("v2a,"):
            continue
        try:
            sig = _strict_base64(entry[len("v2a,"):])
        except ValueError:
            continue
        if len(sig) != 64:
            continue
        for key in keys:
            try:
                key.verify(sig, digest)
                return
            except InvalidSignature:
                continue

    raise InvalidWebhook("no matching signature")
