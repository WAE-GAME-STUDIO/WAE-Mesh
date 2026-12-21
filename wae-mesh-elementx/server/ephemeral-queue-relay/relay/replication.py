# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .security import sign_replica_request


class RelayReplicator:
    """Authenticated HMAC-signed HTTPS replicator to standby relays on independent hosts."""

    def __init__(
        self,
        replica_urls: tuple[str, ...],
        *,
        replica_secret: str = "",
        timeout_seconds: float = 3.0,
        allow_insecure_http: bool = False,
    ) -> None:
        cleaned: list[str] = []
        for raw in replica_urls:
            url = raw.strip().rstrip("/")
            if not url:
                continue
            scheme = urllib.parse.urlsplit(url).scheme.lower()
            if scheme != "https" and not (allow_insecure_http and scheme == "http"):
                raise ValueError(f"Replica URL must use https:// (got {url})")
            cleaned.append(url)
        if cleaned and len(replica_secret) < 16:
            raise ValueError("replica_secret (>=16 chars) is required when replica_urls are configured")
        self._replicas = tuple(cleaned)
        self._secret = replica_secret
        self._timeout = timeout_seconds

    @property
    def enabled(self) -> bool:
        return bool(self._replicas and self._secret)

    def replicate_post(self, path: str, body: dict[str, Any], bearer: str | None = None) -> int:
        if not self.enabled:
            return 0
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        acks = 0
        for base_url in self._replicas:
            ts = int(time.time() * 1000)
            nonce = secrets.token_hex(16)
            sig = sign_replica_request(
                self._secret, method="POST", path=path, timestamp_ms=ts, nonce=nonce, body_bytes=payload
            )
            headers = {
                "Content-Type": "application/json",
                "X-WAE-Replica": "1",
                "X-WAE-Replica-Timestamp-Ms": str(ts),
                "X-WAE-Replica-Nonce": nonce,
                "X-WAE-Replica-Signature": sig,
            }
            if bearer:
                headers["Authorization"] = f"Bearer {bearer}"
            req = urllib.request.Request(f"{base_url}{path}", data=payload, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                    if 200 <= resp.status < 300:
                        acks += 1
            except (urllib.error.URLError, TimeoutError, OSError):
                continue
        return acks

    def health(self) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for base_url in self._replicas:
            req = urllib.request.Request(f"{base_url}/v1/health", method="GET")
            try:
                with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                    healthy = resp.status == 200
            except (urllib.error.URLError, TimeoutError, OSError):
                healthy = False
            results.append({"url": base_url, "healthy": healthy})
        return results
