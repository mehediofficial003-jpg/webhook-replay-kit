"""Provider signature schemes.

Each provider signs the *raw* request body bytes. Re-serialising JSON
before verification changes the bytes and breaks the signature, which is
exactly the bug this tool exists to help reproduce.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import time


def _hmac_hex(secret: str, payload: bytes) -> str:
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def _hmac_b64(secret: str, payload: bytes) -> str:
    digest = hmac.new(secret.encode(), payload, hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


class Provider:
    name = "generic"
    signature_header = "X-Webhook-Replay-Signature"

    def sign(self, secret: str, body: bytes, timestamp: int | None = None) -> str:
        return "sha256=" + _hmac_hex(secret, body)

    def verify(self, secret: str, body: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign(secret, body), signature.strip())


class GitHubProvider(Provider):
    name = "github"
    signature_header = "X-Hub-Signature-256"


class ShopifyProvider(Provider):
    name = "shopify"
    signature_header = "X-Shopify-Hmac-Sha256"

    def sign(self, secret: str, body: bytes, timestamp: int | None = None) -> str:
        return _hmac_b64(secret, body)


class StripeProvider(Provider):
    name = "stripe"
    signature_header = "Stripe-Signature"

    def sign(self, secret: str, body: bytes, timestamp: int | None = None) -> str:
        ts = int(time.time()) if timestamp is None else int(timestamp)
        signed = f"{ts}.".encode() + body
        return f"t={ts},v1={_hmac_hex(secret, signed)}"

    def verify(self, secret: str, body: bytes, signature: str) -> bool:
        parts = {}
        for chunk in signature.split(","):
            if "=" in chunk:
                key, value = chunk.split("=", 1)
                parts.setdefault(key.strip(), []).append(value.strip())
        try:
            ts = int(parts["t"][0])
        except (KeyError, IndexError, ValueError):
            return False
        expected = _hmac_hex(secret, f"{ts}.".encode() + body)
        return any(hmac.compare_digest(expected, v) for v in parts.get("v1", []))


PROVIDERS: dict[str, Provider] = {
    p.name: p for p in (Provider(), GitHubProvider(), ShopifyProvider(),
    LinearProvider(), StripeProvider())
}


def get_provider(name: str) -> Provider:
    try:
        return PROVIDERS[name.lower()]
    except KeyError:
        raise ValueError(
            f"unknown provider {name!r}; choose from {', '.join(sorted(PROVIDERS))}"
        ) from None
