"""SQLite-backed scoped API key storage."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    prefix TEXT NOT NULL UNIQUE,
    salt TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    name TEXT NOT NULL,
    tenant TEXT NOT NULL DEFAULT 'default',
    scopes TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL,
    expires_at REAL,
    revoked_at REAL,
    last_used_at REAL
)
"""


@dataclass(frozen=True, slots=True)
class ApiKeyRecord:
    id: int
    prefix: str
    name: str
    tenant: str
    scopes: tuple[str, ...]
    created_at: float
    expires_at: float | None = None
    revoked_at: float | None = None
    last_used_at: float | None = None

    def to_dict(self):
        return {
            "id": self.id,
            "prefix": self.prefix,
            "name": self.name,
            "tenant": self.tenant,
            "scopes": list(self.scopes),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "last_used_at": self.last_used_at,
        }


@dataclass(frozen=True, slots=True)
class CreatedKey:
    record: ApiKeyRecord
    secret_key: str


def _hash_key(salt_hex, secret):
    return hashlib.sha256(bytes.fromhex(salt_hex) + secret.encode()).hexdigest()


class ApiKeyStore:
    def __init__(self, path=":memory:"):
        self.path = str(path)
        self._lock = threading.Lock()
        self._memory = None
        if self.path == ":memory:":
            self._memory = sqlite3.connect(self.path, check_same_thread=False)
            self._memory.row_factory = sqlite3.Row
        conn = self._conn()
        conn.execute(SCHEMA)
        conn.commit()
        if self._memory is None:
            conn.close()

    def _conn(self):
        if self._memory is not None:
            return self._memory
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _row_to_record(row):
        return ApiKeyRecord(
            id=row["id"],
            prefix=row["prefix"],
            name=row["name"],
            tenant=row["tenant"],
            scopes=tuple(json.loads(row["scopes"])),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            revoked_at=row["revoked_at"],
            last_used_at=row["last_used_at"],
        )

    def create(self, name, scopes=(), tenant="default", expires_at=None):
        prefix = secrets.token_hex(4)
        secret = secrets.token_urlsafe(32)
        salt = secrets.token_hex(16)
        key_hash = _hash_key(salt, secret)
        full_key = f"pk_{prefix}_{secret}"
        now = time.time()
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO api_keys("
                "prefix,salt,key_hash,name,tenant,scopes,created_at,expires_at"
                ") "
                "VALUES(?,?,?,?,?,?,?,?)",
                (prefix, salt, key_hash, name, tenant, json.dumps(list(scopes)), now, expires_at),
            )
            key_id = cur.lastrowid
        record = self.get(key_id)
        return CreatedKey(record, full_key)

    def verify(self, presented_key, required_scopes=(), now=None):
        now = time.time() if now is None else float(now)
        if not presented_key or not presented_key.startswith("pk_"):
            return None
        parts = presented_key.split("_", 2)
        if len(parts) != 3:
            return None
        _, prefix, secret = parts
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM api_keys WHERE prefix=?", (prefix,)).fetchone()
        if row is None or row["revoked_at"] is not None:
            return None
        if row["expires_at"] is not None and row["expires_at"] <= now:
            return None
        if not hmac.compare_digest(_hash_key(row["salt"], secret), row["key_hash"]):
            return None
        record = self._row_to_record(row)
        if required_scopes and not set(required_scopes).issubset(set(record.scopes)):
            return None
        with self._lock, self._conn() as conn:
            conn.execute("UPDATE api_keys SET last_used_at=? WHERE id=?", (now, record.id))
        return ApiKeyRecord(
            record.id,
            record.prefix,
            record.name,
            record.tenant,
            record.scopes,
            record.created_at,
            record.expires_at,
            record.revoked_at,
            now,
        )

    def revoke(self, key_id, now=None):
        now = time.time() if now is None else float(now)
        with self._lock, self._conn() as conn:
            cur = conn.execute(
                "UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                (now, key_id),
            )
            return cur.rowcount > 0

    def rotate(self, key_id, grace_seconds=0, now=None):
        now = time.time() if now is None else float(now)
        old = self.get(key_id)
        if old is None or old.revoked_at is not None:
            raise ValueError("cannot rotate a missing or revoked key")
        created = self.create(old.name, old.scopes, old.tenant, old.expires_at)
        if grace_seconds and grace_seconds > 0:
            expiry = now + float(grace_seconds)
            if old.expires_at is not None:
                expiry = min(expiry, old.expires_at)
            with self._lock, self._conn() as conn:
                conn.execute("UPDATE api_keys SET expires_at=? WHERE id=?", (expiry, key_id))
        else:
            self.revoke(key_id, now=now)
        return created

    def get(self, key_id):
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()
        return self._row_to_record(row) if row else None

    def list(self, tenant=None):
        query = "SELECT * FROM api_keys"
        params = []
        if tenant:
            query += " WHERE tenant=?"
            params.append(tenant)
        query += " ORDER BY id"
        with self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_record(r) for r in rows]
