# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

from __future__ import annotations

import os
from dataclasses import dataclass, field


from .abuse_policy import AbusePolicy


@dataclass(frozen=True)
class RelayConfig:
    """Configuration for the hardened WAE Mesh ephemeral encrypted message relay."""

    host: str = "127.0.0.1"
    port: int = 8443
    db_path: str = "./waemesh_relay.sqlite3"
    default_ttl_seconds: int = 7 * 24 * 3600
    min_ttl_seconds: int = 1
    max_ttl_seconds: int = 30 * 24 * 3600
    tombstone_ttl_seconds: int = 24 * 3600
    max_pending_messages: int = 100_000
    max_pending_bytes: int = 256 * 1024 * 1024
    max_payload_bytes: int = 1024 * 1024
    default_lease_seconds: int = 60
    sweep_interval_seconds: int = 30
    admin_token: str = ""
    reviewer_token: str = ""
    moderator_token: str = ""
    enforcement_admin_token: str = ""
    owner_token: str = ""
    # Authenticated relay-to-relay replication (never trust header alone!)
    replica_urls: tuple[str, ...] = field(default_factory=tuple)
    replica_secret: str = ""
    replica_timeout_seconds: float = 3.0
    replica_max_skew_seconds: int = 60
    allow_insecure_replica_http: bool = False
    suppress_request_logs: bool = True
    # TLS & anti-abuse
    tls_cert_path: str = ""
    tls_key_path: str = ""
    ack_max_skew_seconds: int = 300
    pow_difficulty_bits: int = 12
    pow_challenge_ttl_seconds: int = 120
    rate_limit_requests_per_min: int = 600
    register_rate_limit_per_min: int = 30
    identity_check_rate_limit_per_min: int = 60
    recovery_rate_limit_per_min: int = 5
    mod_rate_limit_per_min: int = 120
    abuse_policy: AbusePolicy | None = None

    @classmethod
    def from_env(cls) -> "RelayConfig":
        replicas_raw = os.getenv("WAE_RELAY_REPLICA_URLS", "").strip()
        replicas = tuple(u.strip().rstrip("/") for u in replicas_raw.split(",") if u.strip())
        return cls(
            host=os.getenv("WAE_RELAY_HOST", cls.host),
            port=int(os.getenv("WAE_RELAY_PORT", str(cls.port))),
            db_path=os.getenv("WAE_RELAY_DB_PATH", cls.db_path),
            default_ttl_seconds=int(os.getenv("WAE_RELAY_DEFAULT_TTL_S", str(cls.default_ttl_seconds))),
            min_ttl_seconds=int(os.getenv("WAE_RELAY_MIN_TTL_S", str(cls.min_ttl_seconds))),
            max_ttl_seconds=int(os.getenv("WAE_RELAY_MAX_TTL_S", str(cls.max_ttl_seconds))),
            tombstone_ttl_seconds=int(os.getenv("WAE_RELAY_TOMBSTONE_TTL_S", str(cls.tombstone_ttl_seconds))),
            max_pending_messages=int(os.getenv("WAE_RELAY_MAX_PENDING_MESSAGES", str(cls.max_pending_messages))),
            max_pending_bytes=int(os.getenv("WAE_RELAY_MAX_PENDING_BYTES", str(cls.max_pending_bytes))),
            max_payload_bytes=int(os.getenv("WAE_RELAY_MAX_PAYLOAD_BYTES", str(cls.max_payload_bytes))),
            default_lease_seconds=int(os.getenv("WAE_RELAY_LEASE_SECONDS", str(cls.default_lease_seconds))),
            sweep_interval_seconds=int(os.getenv("WAE_RELAY_SWEEP_INTERVAL_S", str(cls.sweep_interval_seconds))),
            admin_token=os.getenv("WAE_RELAY_ADMIN_TOKEN", ""),
            reviewer_token=os.getenv("WAE_RELAY_REVIEWER_TOKEN", ""),
            moderator_token=os.getenv("WAE_RELAY_MODERATOR_TOKEN", ""),
            enforcement_admin_token=os.getenv("WAE_RELAY_ENFORCEMENT_ADMIN_TOKEN", ""),
            owner_token=os.getenv("WAE_RELAY_OWNER_TOKEN", ""),
            replica_urls=replicas,
            replica_secret=os.getenv("WAE_RELAY_REPLICA_SECRET", ""),
            replica_timeout_seconds=float(os.getenv("WAE_RELAY_REPLICA_TIMEOUT_S", "3.0")),
            replica_max_skew_seconds=int(os.getenv("WAE_RELAY_REPLICA_MAX_SKEW_S", "60")),
            allow_insecure_replica_http=os.getenv("WAE_RELAY_ALLOW_INSECURE_REPLICA_HTTP", "false").lower() == "true",
            suppress_request_logs=os.getenv("WAE_RELAY_SUPPRESS_REQUEST_LOGS", "true").lower() == "true",
            tls_cert_path=os.getenv("WAE_RELAY_TLS_CERT", ""),
            tls_key_path=os.getenv("WAE_RELAY_TLS_KEY", ""),
            ack_max_skew_seconds=int(os.getenv("WAE_RELAY_ACK_MAX_SKEW_S", str(cls.ack_max_skew_seconds))),
            pow_difficulty_bits=int(os.getenv("WAE_RELAY_POW_BITS", str(cls.pow_difficulty_bits))),
            pow_challenge_ttl_seconds=int(os.getenv("WAE_RELAY_POW_TTL_S", str(cls.pow_challenge_ttl_seconds))),
            rate_limit_requests_per_min=int(os.getenv("WAE_RELAY_RATE_LIMIT_RPM", str(cls.rate_limit_requests_per_min))),
            register_rate_limit_per_min=int(os.getenv("WAE_RELAY_REGISTER_RPM", str(cls.register_rate_limit_per_min))),
            identity_check_rate_limit_per_min=int(os.getenv("WAE_RELAY_ID_CHECK_RPM", str(cls.identity_check_rate_limit_per_min))),
            recovery_rate_limit_per_min=int(os.getenv("WAE_RELAY_RECOVERY_RPM", str(cls.recovery_rate_limit_per_min))),
            mod_rate_limit_per_min=int(os.getenv("WAE_RELAY_MOD_RPM", str(cls.mod_rate_limit_per_min))),
            abuse_policy=AbusePolicy.from_env(),
        )
