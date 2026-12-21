# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


class RelayReplicator:
    """Best-effort synchronous HTTP replicator to standby relays on independent hosts."""

    def __init__(self, replica_urls: tuple[str, ...], timeout_seconds: float = 3.0) -> None:
        self._replicas = tuple(u.rstrip("/") for u in replica_urls if u.strip())
        self._timeout = timeout_seconds

    @property
    def enabled(self) -> bool:
        return bool(self._replicas)

    def replicate_post(self, path: str, body: dict[str, Any], bearer: str | None = None) -> int:
        if not self._replicas:
            return 0
        payload = json.dumps(body, separators=(",", ":")).encode("utf-8")
        acks = 0
        for base_url in self._replicas:
            headers = {
                "Content-Type": "application/json",
                "X-WAE-Replica": "1",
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
