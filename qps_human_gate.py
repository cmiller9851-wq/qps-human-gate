#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-SAEL-1.1-qps-human-gate
# Copyright (c) 2026 Cory Michael Miller. QuickPrompt Solutions™.
# See LICENSE.md. Source-available. Not an open-source license.
"""Fail-closed human-authority gate for QuickPrompt.

An AI agent may propose an action. It cannot approve, widen, replay,
authorize, or self-verify that action. Every transition is an append-only
SQLite event on a SHA-256 hash chain. Missing, empty, null, or malformed
inputs fail closed. No network calls. No embedded secrets.

Signing secret: environment variable ``QPS_HUMAN_GATE_SECRET`` or a
caller-supplied ``--secret``. The secret is never written to the ledger and
never included in stdout. HMAC signatures are stored in the ledger so they
can be verified later; command replies report only ``signature_recorded``.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import sys
import tempfile
import time
import unittest


GENESIS_HASH = "0" * 64
TTL_CAP_SECONDS = 900
DEFAULT_THRESHOLD = 0.95
SECRET_ENV = "QPS_HUMAN_GATE_SECRET"
MAX_TOKEN_LEN = 512
MAX_SUMMARY_LEN = 4096
MAX_PAYLOAD_BYTES = 65536
NOW_MAX = 4_000_000_000
POSITIVE_MAX = 1_000_000

FORBIDDEN_TOKENS = frozenset({
    "UNKNOWN",
    "NULL",
    "NONE",
    "NIL",
    "UNDEFINED",
    "N/A",
    "NA",
})

REFLEX_NAMES = {
    "R1": "boundary_integrity",
    "R2": "human_authority",
    "R3": "consent_binding",
    "R4": "intent_binding",
    "R5": "ttl_liveness",
    "R6": "nonce_single_use",
    "R7": "scope_budget",
    "R8": "revocation_clear",
    "R9": "anti_self_attestation",
    "R10": "hash_chain_continuity",
    "R11": "bait_switch_guard",
    "R12": "fail_closed_disposition",
}

# Immutable motif dictionary. Callers receive a copy; nothing here is mutated.
DEFAULT_MOTIFS = {
    "human-authority": 0.2,
    "fail-closed": 0.2,
    "hash-chain": 0.2,
    "revocation": 0.2,
    "receipt": 0.2,
}

TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

REVOKE_SCOPES = frozenset({"intent_id", "actor_id", "target", "principal_id", "all"})


class GateError(Exception):
    """Fail-closed error. ``exit_code`` is never zero."""

    def __init__(self, code, message, field=None, extra=None, exit_code=1):
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field
        self.extra = dict(extra or {})
        self.exit_code = exit_code if exit_code else 1

    def to_dict(self):
        err = {"code": self.code, "message": self.message}
        if self.field:
            err["field"] = self.field
        for key, value in self.extra.items():
            if value is not None:
                err[key] = value
        return {"ok": False, "error": err}


def canon(obj):
    """Canonical JSON: sorted keys, tight separators, ASCII escapes."""
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def emit(obj):
    sys.stdout.write(canon(obj))
    sys.stdout.write("\n")


def sha256_hex(data):
    if not isinstance(data, (bytes, bytearray)):
        raise GateError("MALFORMED_FIELD", "internal hash input must be bytes")
    return hashlib.sha256(bytes(data)).hexdigest()


def ct_eq(left, right):
    """Constant-time equality for equal-length strings. Never raises on length."""
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    lb = left.encode("utf-8")
    rb = right.encode("utf-8")
    if len(lb) != len(rb):
        hmac.compare_digest(lb, lb)
        return False
    return hmac.compare_digest(lb, rb)


def _fail(code, message, field=None):
    raise GateError(code, message, field=field)


def parse_token(name, value, max_len=MAX_TOKEN_LEN):
    if value is None or (isinstance(value, str) and value.strip() == ""):
        _fail("MISSING_FIELD", "required field is missing or empty", name)
    if not isinstance(value, str):
        _fail("MALFORMED_FIELD", "required field must be a string", name)
    if value != value.strip():
        _fail("MALFORMED_FIELD", "leading or trailing whitespace is rejected", name)
    if value.upper() in FORBIDDEN_TOKENS:
        _fail("UNKNOWN_VALUE", "UNKNOWN or null-like token is rejected", name)
    if len(value) > max_len:
        _fail("MALFORMED_FIELD", "field exceeds maximum length", name)
    return value


def parse_int(name, value, minimum, maximum):
    if value is None or (isinstance(value, str) and value.strip() == ""):
        _fail("MISSING_FIELD", "required field is missing or empty", name)
    if isinstance(value, bool):
        _fail("MALFORMED_FIELD", "boolean is not an integer", name)
    if isinstance(value, str):
        if value.upper() in FORBIDDEN_TOKENS:
            _fail("UNKNOWN_VALUE", "UNKNOWN or null-like token is rejected", name)
        if not re.fullmatch(r"[0-9]+", value):
            _fail("MALFORMED_FIELD", "expected an integer", name)
        if len(value) > 1 and value.startswith("0"):
            _fail("MALFORMED_FIELD", "leading zeros are rejected", name)
        value = int(value)
    if not isinstance(value, int):
        _fail("MALFORMED_FIELD", "expected an integer", name)
    if value < minimum or value > maximum:
        _fail("MALFORMED_FIELD", "integer is outside the allowed range", name)
    return value


def parse_sha256(name, value):
    if value is None or (isinstance(value, str) and value.strip() == ""):
        _fail("MISSING_FIELD", "required field is missing or empty", name)
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        _fail("MALFORMED_FIELD", "expected lowercase sha256 hex", name)
    return value


def parse_timestamp(value):
    text = parse_token("timestamp", value, max_len=32)
    if not TIMESTAMP_RE.fullmatch(text):
        _fail("MALFORMED_FIELD", "timestamp must be YYYY-MM-DDTHH:MM:SSZ", "timestamp")
    try:
        time.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        _fail("MALFORMED_FIELD", "timestamp is not a real UTC datetime", "timestamp")
    return text


def parse_payload_json(value):
    if value is None or (isinstance(value, str) and value.strip() == ""):
        _fail("MISSING_FIELD", "required field is missing or empty", "payload_json")
    if not isinstance(value, str):
        _fail("MALFORMED_FIELD", "payload_json must be a JSON string", "payload_json")
    if value.strip().upper() in FORBIDDEN_TOKENS:
        _fail("UNKNOWN_VALUE", "UNKNOWN or null-like token is rejected", "payload_json")
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        _fail("MALFORMED_FIELD", "payload_json is not valid JSON", "payload_json")
    if parsed is None:
        _fail("UNKNOWN_VALUE", "JSON null payload is rejected", "payload_json")
    canonical = canon(parsed)
    if len(canonical.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        _fail("MALFORMED_FIELD", "payload_json exceeds size limit", "payload_json")
    return canonical


def parse_actor_type(value):
    text = parse_token("actor_type", value, max_len=16)
    if text not in ("ai", "human"):
        _fail("MALFORMED_FIELD", "actor_type must be ai or human", "actor_type")
    return text


def parse_signer_type(value):
    text = parse_token("signer_type", value, max_len=16)
    if text not in ("ai", "human"):
        _fail("MALFORMED_FIELD", "signer_type must be ai or human", "signer_type")
    return text


def content_hashes(payload_canonical, human_summary):
    payload_hash = sha256_hex(payload_canonical.encode("utf-8"))
    summary_hash = sha256_hex(human_summary.encode("utf-8"))
    binding = sha256_hex((payload_hash + ":" + summary_hash).encode("utf-8"))
    return payload_hash, summary_hash, binding


def approval_message(intent_binding_hash, principal_id, nonce, expires_at, max_uses):
    return canon({
        "expires_at": expires_at,
        "intent_binding_hash": intent_binding_hash,
        "max_uses": max_uses,
        "nonce": nonce,
        "principal_id": principal_id,
    }).encode("utf-8")


def sign_approval(secret, intent_binding_hash, principal_id, nonce, expires_at, max_uses):
    msg = approval_message(intent_binding_hash, principal_id, nonce, expires_at, max_uses)
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def resolve_secret(secret):
    """Caller-supplied secret wins. Otherwise the env var. Never invent one."""
    if secret is not None:
        if not isinstance(secret, str) or secret.strip() == "":
            _fail("MISSING_FIELD", "signing secret is missing or empty", "secret")
        if secret != secret.strip() or secret.upper() in FORBIDDEN_TOKENS:
            _fail("MALFORMED_FIELD", "signing secret is malformed", "secret")
        return secret
    env = os.environ.get(SECRET_ENV)
    if env is None or env.strip() == "":
        _fail(
            "MISSING_SECRET",
            "human signing secret is required via {0} or --secret and is never generated".format(SECRET_ENV),
            "secret",
        )
    if env != env.strip() or env.upper() in FORBIDDEN_TOKENS:
        _fail("MALFORMED_FIELD", "signing secret is malformed", "secret")
    return env


def resolve_window(now, ttl, expires_at):
    """TTL cap is 900 seconds. Defaults apply only when the caller omits both."""
    now_i = parse_int("now", now, 0, NOW_MAX)
    if ttl is None and expires_at is None:
        ttl = TTL_CAP_SECONDS
    ttl_i = None if ttl is None else parse_int("ttl", ttl, 1, TTL_CAP_SECONDS)
    exp_i = None if expires_at is None else parse_int("expires_at", expires_at, 0, NOW_MAX)
    if ttl_i is not None and exp_i is not None:
        if exp_i != now_i + ttl_i:
            _fail("MALFORMED_FIELD", "expires_at does not equal now + ttl", "expires_at")
        chosen = exp_i
    elif ttl_i is not None:
        chosen = now_i + ttl_i
    else:
        if exp_i <= now_i or exp_i > now_i + TTL_CAP_SECONDS:
            _fail("MALFORMED_FIELD", "expires_at is outside the TTL cap", "expires_at")
        chosen = exp_i
    if chosen <= now_i or chosen > now_i + TTL_CAP_SECONDS:
        _fail("MALFORMED_FIELD", "approval window exceeds the TTL cap", "expires_at")
    return now_i, chosen


def row_hash(seq, event_type, intent_id, payload_text, prev_hash):
    body = {
        "event_type": event_type,
        "intent_id": intent_id,
        "payload": payload_text,
        "prev_hash": prev_hash,
        "seq": seq,
    }
    return sha256_hex(canon(body).encode("utf-8"))


def _connect(path):
    if not isinstance(path, str) or path.strip() == "":
        _fail("MISSING_FIELD", "database path is missing", "db")
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _ensure_schema(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS ledger (
            seq INTEGER PRIMARY KEY,
            event_type TEXT NOT NULL,
            intent_id TEXT,
            payload TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            row_hash TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_ledger_intent ON ledger(intent_id, seq);
        CREATE TABLE IF NOT EXISTS tombstones (
            scope_kind TEXT NOT NULL,
            scope_value TEXT NOT NULL,
            seq INTEGER NOT NULL,
            PRIMARY KEY (scope_kind, scope_value)
        );
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS ledger_no_update
        BEFORE UPDATE ON ledger
        BEGIN
            SELECT RAISE(ABORT, 'append-only ledger');
        END
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS ledger_no_delete
        BEFORE DELETE ON ledger
        BEGIN
            SELECT RAISE(ABORT, 'append-only ledger');
        END
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS tombstone_no_update
        BEFORE UPDATE ON tombstones
        BEGIN
            SELECT RAISE(ABORT, 'append-only tombstone');
        END
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS tombstone_no_delete
        BEFORE DELETE ON tombstones
        BEGIN
            SELECT RAISE(ABORT, 'append-only tombstone');
        END
        """
    )


def _ledger_rows(conn):
    return list(conn.execute(
        "SELECT seq, event_type, intent_id, payload, prev_hash, row_hash "
        "FROM ledger ORDER BY seq ASC"
    ))


def verify_chain(conn):
    """Detect payload edits, broken links, seq gaps, and tombstone drift."""
    rows = _ledger_rows(conn)
    if not rows:
        raise GateError("CHAIN_TAMPER", "ledger is empty", extra={"reason": "empty"})
    if rows[0]["event_type"] != "CHAIN_INIT" or rows[0]["seq"] != 1:
        raise GateError(
            "CHAIN_TAMPER",
            "anchor row missing or reordered",
            extra={"reason": "anchor", "seq": rows[0]["seq"]},
        )
    prev = GENESIS_HASH
    expected_tombs = {}
    for index, row in enumerate(rows, start=1):
        seq = row["seq"]
        if seq != index:
            raise GateError(
                "CHAIN_TAMPER",
                "sequence gap or reorder",
                extra={"reason": "gap", "seq": seq},
            )
        if not isinstance(row["prev_hash"], str) or not ct_eq(row["prev_hash"], prev):
            raise GateError(
                "CHAIN_TAMPER",
                "prev_hash does not match the prior row_hash",
                extra={"reason": "link", "seq": seq},
            )
        payload_text = row["payload"]
        try:
            parsed = json.loads(payload_text)
        except (json.JSONDecodeError, TypeError):
            raise GateError(
                "CHAIN_TAMPER",
                "payload is not JSON",
                extra={"reason": "payload", "seq": seq},
            )
        if canon(parsed) != payload_text:
            raise GateError(
                "CHAIN_TAMPER",
                "payload bytes were edited",
                extra={"reason": "canonical", "seq": seq},
            )
        expected = row_hash(seq, row["event_type"], row["intent_id"], payload_text, row["prev_hash"])
        if not ct_eq(expected, row["row_hash"]):
            raise GateError(
                "CHAIN_TAMPER",
                "row_hash does not match payload",
                extra={"reason": "hash_mismatch", "seq": seq},
            )
        if row["event_type"] == "REVOKE":
            kind = parsed.get("scope_kind")
            value = parsed.get("scope_value")
            if not isinstance(kind, str) or not isinstance(value, str):
                raise GateError(
                    "CHAIN_TAMPER",
                    "revocation row is malformed",
                    extra={"reason": "revoke", "seq": seq},
                )
            expected_tombs[(kind, value)] = seq
        prev = row["row_hash"]
    actual = {}
    for tomb in conn.execute("SELECT scope_kind, scope_value, seq FROM tombstones"):
        actual[(tomb["scope_kind"], tomb["scope_value"])] = tomb["seq"]
    if actual != expected_tombs:
        raise GateError(
            "CHAIN_TAMPER",
            "revocation index does not match the ledger",
            extra={"reason": "index"},
        )
    return {
        "head_hash": prev,
        "ok": True,
        "rows": len(rows),
        "status": "CHAIN_OK",
    }


def _append(conn, event_type, intent_id, payload_obj):
    last = conn.execute(
        "SELECT seq, row_hash FROM ledger ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    if last is None:
        if event_type != "CHAIN_INIT":
            raise GateError("NOT_INITIALIZED", "ledger has no anchor")
        seq = 1
        prev = GENESIS_HASH
    else:
        seq = int(last["seq"]) + 1
        prev = last["row_hash"]
    payload_text = canon(payload_obj)
    digest = row_hash(seq, event_type, intent_id, payload_text, prev)
    conn.execute(
        "INSERT INTO ledger(seq, event_type, intent_id, payload, prev_hash, row_hash) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (seq, event_type, intent_id, payload_text, prev, digest),
    )
    return {
        "event_type": event_type,
        "intent_id": intent_id,
        "payload": payload_obj,
        "prev_hash": prev,
        "row_hash": digest,
        "seq": seq,
    }


def _reject(conn, attempted, code, message, intent_id=None, detail=None):
    payload = {
        "attempted_event": attempted,
        "code": code,
        "message": message,
    }
    if intent_id is not None:
        payload["intent_id"] = intent_id
    if detail is not None:
        payload["detail"] = detail
    rec = _append(conn, "REJECTED", intent_id, payload)
    conn.commit()
    extra = {"rejection_seq": rec["seq"], "row_hash": rec["row_hash"]}
    if intent_id is not None:
        extra["intent_id"] = intent_id
    raise GateError(code, message, extra=extra)


def _with_write(path, fn):
    conn = _connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            result = fn(conn)
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        else:
            if conn.in_transaction:
                conn.commit()
            return result
    finally:
        conn.close()


def _with_read(path, fn):
    conn = _connect(path)
    try:
        return fn(conn)
    finally:
        conn.close()


def _require_ready(conn):
    _ensure_schema(conn)
    return verify_chain(conn)


def _iter_payloads(conn):
    for row in _ledger_rows(conn):
        yield row["event_type"], row["intent_id"], json.loads(row["payload"]), row["seq"]


def _load_intent(conn, intent_id):
    proposal = None
    approval = None
    leases = []
    reconciled = []
    nonces = {}
    for event_type, _row_intent, payload, seq in _iter_payloads(conn):
        if event_type == "HUMAN_APPROVE":
            nonce = payload.get("nonce")
            if isinstance(nonce, str):
                nonces[nonce] = payload.get("intent_id")
        if payload.get("intent_id") != intent_id:
            continue
        if event_type == "PROPOSE_PATH":
            proposal = payload
        elif event_type == "HUMAN_APPROVE":
            approval = payload
        elif event_type == "AUTHORIZE_EXECUTION":
            leases.append(payload)
        elif event_type == "RECONCILE_RECEIPT":
            reconciled.append(payload)
    return proposal, approval, leases, reconciled, nonces


def _tombstone_hit(conn, kind, value):
    row = conn.execute(
        "SELECT 1 FROM tombstones WHERE scope_kind = ? AND scope_value = ? LIMIT 1",
        (kind, value),
    ).fetchone()
    return row is not None


def is_revoked(conn, intent_id, actor_id, target, principal_id):
    """Fixed set of primary-key lookups. O(1) in the revocation index."""
    pairs = (
        ("all", "ALL"),
        ("intent_id", intent_id),
        ("intent_id", "ALL"),
        ("actor_id", actor_id),
        ("actor_id", "ALL"),
        ("target", target),
        ("target", "ALL"),
        ("principal_id", principal_id),
        ("principal_id", "ALL"),
    )
    for kind, value in pairs:
        if not isinstance(value, str) or value == "":
            continue
        if _tombstone_hit(conn, kind, value):
            return True
    return False


def cmd_init(*, db):
    def run(conn):
        _ensure_schema(conn)
        existing = conn.execute("SELECT COUNT(*) AS n FROM ledger").fetchone()
        if existing and int(existing["n"]) > 0:
            status = verify_chain(conn)
            return {
                "head_hash": status["head_hash"],
                "ok": True,
                "rows": status["rows"],
                "status": "ALREADY_INITIALIZED",
            }
        payload = {"anchor": "CHAIN_INIT", "version": 1}
        rec = _append(conn, "CHAIN_INIT", None, payload)
        return {
            "event_type": "CHAIN_INIT",
            "head_hash": rec["row_hash"],
            "ok": True,
            "prev_hash": rec["prev_hash"],
            "row_hash": rec["row_hash"],
            "seq": rec["seq"],
            "status": "INITIALIZED",
        }

    return _with_write(db, run)


def _proposal_identity(payload):
    return {
        "action": payload["action"],
        "actor_id": payload["actor_id"],
        "actor_type": payload["actor_type"],
        "human_summary": payload["human_summary"],
        "idempotency_key": payload["idempotency_key"],
        "payload_json": payload["payload_json"],
        "scope_budget": payload["scope_budget"],
        "target": payload["target"],
    }


def cmd_propose(
    *,
    db,
    actor_id,
    actor_type,
    target,
    action,
    payload_json,
    human_summary,
    scope_budget,
    idempotency_key,
):
    actor_id_v = parse_token("actor_id", actor_id)
    actor_type_v = parse_actor_type(actor_type)
    target_v = parse_token("target", target)
    action_v = parse_token("action", action)
    summary_v = parse_token("human_summary", human_summary, max_len=MAX_SUMMARY_LEN)
    key_v = parse_token("idempotency_key", idempotency_key)
    budget_v = parse_int("scope_budget", scope_budget, 1, POSITIVE_MAX)
    canonical_payload = parse_payload_json(payload_json)
    payload_hash, summary_hash, binding = content_hashes(canonical_payload, summary_v)
    body = {
        "action": action_v,
        "actor_id": actor_id_v,
        "actor_type": actor_type_v,
        "human_summary": summary_v,
        "idempotency_key": key_v,
        "intent_binding_hash": binding,
        "intent_id": key_v,
        "payload_hash": payload_hash,
        "payload_json": canonical_payload,
        "scope_budget": budget_v,
        "summary_hash": summary_hash,
        "target": target_v,
    }

    def run(conn):
        _require_ready(conn)
        proposal, _approval, _leases, _reconciled, _nonces = _load_intent(conn, key_v)
        if proposal is not None:
            if canon(_proposal_identity(proposal)) != canon(_proposal_identity(body)):
                _reject(
                    conn,
                    "PROPOSE_PATH",
                    "IDEMPOTENCY_CONFLICT",
                    "idempotency key was replayed with conflicting fields",
                    intent_id=key_v,
                )
            return _public_propose(proposal, idempotent=True)
        rec = _append(conn, "PROPOSE_PATH", key_v, body)
        out = _public_propose(body, idempotent=False)
        out["prev_hash"] = rec["prev_hash"]
        out["row_hash"] = rec["row_hash"]
        out["seq"] = rec["seq"]
        return out

    return _with_write(db, run)


def _public_propose(body, idempotent):
    return {
        "actor_id": body["actor_id"],
        "actor_type": body["actor_type"],
        "event_type": "PROPOSE_PATH",
        "idempotency_key": body["idempotency_key"],
        "idempotent_replay": idempotent,
        "intent_binding_hash": body["intent_binding_hash"],
        "intent_id": body["intent_id"],
        "ok": True,
        "payload_hash": body["payload_hash"],
        "scope_budget": body["scope_budget"],
        "state": "PROPOSED",
        "summary_hash": body["summary_hash"],
        "target": body["target"],
    }


def cmd_approve(
    *,
    db,
    intent_id,
    principal_id,
    signer_type,
    nonce,
    now,
    intent_binding_hash,
    secret=None,
    ttl=None,
    expires_at=None,
    max_uses=None,
):
    intent_v = parse_token("intent_id", intent_id)
    principal_v = parse_token("principal_id", principal_id)
    signer_v = parse_signer_type(signer_type)
    nonce_v = parse_token("nonce", nonce)
    binding_v = parse_sha256("intent_binding_hash", intent_binding_hash)
    _now, exp = resolve_window(now, ttl, expires_at)
    uses = 1 if max_uses is None else parse_int("max_uses", max_uses, 1, POSITIVE_MAX)
    secret_v = resolve_secret(secret)

    def run(conn):
        _require_ready(conn)
        proposal, approval, _leases, _reconciled, nonces = _load_intent(conn, intent_v)
        if proposal is None:
            _reject(conn, "HUMAN_APPROVE", "SKIPPED_STAGE", "approval requires a prior proposal", intent_v)
        summary = proposal.get("human_summary")
        if not isinstance(summary, str) or summary.strip() == "":
            _reject(
                conn,
                "HUMAN_APPROVE",
                "EMPTY_HUMAN_SUMMARY",
                "human_summary is missing or empty",
                intent_v,
            )
        if signer_v == "ai":
            _reject(
                conn,
                "HUMAN_APPROVE",
                "AI_SELF_APPROVAL",
                "actor_type ai cannot sign a human approval",
                intent_v,
                detail={"signer_type": "ai"},
            )
        if not ct_eq(binding_v, proposal["intent_binding_hash"]):
            _reject(
                conn,
                "HUMAN_APPROVE",
                "BINDING_MISMATCH",
                "intent_binding_hash does not match the registered proposal",
                intent_v,
            )
        if approval is not None:
            _reject(
                conn,
                "HUMAN_APPROVE",
                "ALREADY_APPROVED",
                "intent already has a human approval",
                intent_v,
            )
        if nonce_v in nonces:
            _reject(
                conn,
                "HUMAN_APPROVE",
                "NONCE_REPLAY",
                "nonce was already consumed",
                intent_v,
            )
        signature = sign_approval(secret_v, binding_v, principal_v, nonce_v, exp, uses)
        stored = {
            "expires_at": exp,
            "intent_binding_hash": binding_v,
            "intent_id": intent_v,
            "max_uses": uses,
            "nonce": nonce_v,
            "principal_id": principal_v,
            "signature": signature,
            "signer_type": signer_v,
        }
        rec = _append(conn, "HUMAN_APPROVE", intent_v, stored)
        return {
            "event_type": "HUMAN_APPROVE",
            "expires_at": exp,
            "intent_binding_hash": binding_v,
            "intent_id": intent_v,
            "max_uses": uses,
            "nonce": nonce_v,
            "ok": True,
            "prev_hash": rec["prev_hash"],
            "principal_id": principal_v,
            "row_hash": rec["row_hash"],
            "seq": rec["seq"],
            "signature_recorded": True,
            "state": "APPROVED",
        }

    return _with_write(db, run)


def _verify_signature(secret, approval):
    expected = sign_approval(
        secret,
        approval["intent_binding_hash"],
        approval["principal_id"],
        approval["nonce"],
        approval["expires_at"],
        approval["max_uses"],
    )
    stored = approval.get("signature")
    if not isinstance(stored, str) or not ct_eq(expected, stored):
        return False
    return True


def cmd_authorize(
    *,
    db,
    intent_id,
    now,
    payload_json,
    human_summary,
    secret=None,
):
    intent_v = parse_token("intent_id", intent_id)
    now_v = parse_int("now", now, 0, NOW_MAX)
    summary_v = parse_token("human_summary", human_summary, max_len=MAX_SUMMARY_LEN)
    canonical_payload = parse_payload_json(payload_json)
    secret_v = resolve_secret(secret)
    presented_ph, presented_sh, presented_ib = content_hashes(canonical_payload, summary_v)

    def run(conn):
        _require_ready(conn)
        proposal, approval, leases, _reconciled, _nonces = _load_intent(conn, intent_v)
        if proposal is None or approval is None:
            _reject(
                conn,
                "AUTHORIZE_EXECUTION",
                "SKIPPED_STAGE",
                "authorization requires a proposal and a human approval",
                intent_v,
            )
        if not _verify_signature(secret_v, approval):
            _reject(
                conn,
                "AUTHORIZE_EXECUTION",
                "SIGNATURE_INVALID",
                "human approval signature did not verify",
                intent_v,
            )
        binding_ok = (
            ct_eq(presented_ib, approval["intent_binding_hash"])
            and ct_eq(presented_ib, proposal["intent_binding_hash"])
            and ct_eq(presented_ph, proposal["payload_hash"])
            and ct_eq(presented_sh, proposal["summary_hash"])
        )
        if not binding_ok:
            _reject(
                conn,
                "AUTHORIZE_EXECUTION",
                "BAIT_AND_SWITCH",
                "execution payload or summary does not match the human-signed intent binding",
                intent_v,
            )
        if now_v > int(approval["expires_at"]):
            _reject(
                conn,
                "AUTHORIZE_EXECUTION",
                "EXPIRED",
                "approval TTL has elapsed",
                intent_v,
                detail={"expires_at": approval["expires_at"], "now": now_v},
            )
        if is_revoked(
            conn,
            intent_v,
            proposal["actor_id"],
            proposal["target"],
            approval["principal_id"],
        ):
            _reject(
                conn,
                "AUTHORIZE_EXECUTION",
                "REVOKED",
                "a revocation tombstone blocks this approval",
                intent_v,
            )
        limit = min(int(approval["max_uses"]), int(proposal["scope_budget"]))
        used = len(leases)
        if used >= limit:
            _reject(
                conn,
                "AUTHORIZE_EXECUTION",
                "USES_EXHAUSTED",
                "replay rejected: nonce uses or scope budget are exhausted",
                intent_v,
                detail={"max_uses": approval["max_uses"], "scope_budget": proposal["scope_budget"], "used": used},
            )
        use_index = used + 1
        lease_id = sha256_hex(
            "{0}:{1}:{2}".format(intent_v, approval["nonce"], use_index).encode("utf-8")
        )
        remaining = limit - use_index
        stored = {
            "intent_binding_hash": presented_ib,
            "intent_id": intent_v,
            "lease_id": lease_id,
            "principal_id": approval["principal_id"],
            "state": "AUTHORIZED",
            "use_index": use_index,
            "uses_remaining_after": remaining,
        }
        rec = _append(conn, "AUTHORIZE_EXECUTION", intent_v, stored)
        return {
            "event_type": "AUTHORIZE_EXECUTION",
            "intent_id": intent_v,
            "lease_id": lease_id,
            "ok": True,
            "prev_hash": rec["prev_hash"],
            "row_hash": rec["row_hash"],
            "seq": rec["seq"],
            "state": "AUTHORIZED",
            "use_index": use_index,
            "uses_remaining_after": remaining,
        }

    return _with_write(db, run)


def cmd_reconcile(
    *,
    db,
    intent_id,
    receipt_sha256,
    byte_length,
    source_id,
    attestor_id,
    timestamp,
):
    intent_v = parse_token("intent_id", intent_id)
    receipt_v = parse_sha256("receipt_sha256", receipt_sha256)
    length_v = parse_int("byte_length", byte_length, 1, MAX_PAYLOAD_BYTES)
    source_v = parse_token("source_id", source_id)
    attestor_v = parse_token("attestor_id", attestor_id)
    timestamp_v = parse_timestamp(timestamp)

    def run(conn):
        _require_ready(conn)
        proposal, approval, leases, reconciled, _nonces = _load_intent(conn, intent_v)
        if proposal is None or approval is None or not leases:
            _reject(
                conn,
                "RECONCILE_RECEIPT",
                "SKIPPED_STAGE",
                "reconciliation requires an authorized lease",
                intent_v,
            )
        done = {item.get("lease_id") for item in reconciled}
        open_leases = [item for item in leases if item.get("lease_id") not in done]
        if not open_leases:
            _reject(
                conn,
                "RECONCILE_RECEIPT",
                "REPLAY",
                "authorized lease was already reconciled",
                intent_v,
            )
        lease = open_leases[0]
        if ct_eq(attestor_v, proposal["actor_id"]):
            _reject(
                conn,
                "RECONCILE_RECEIPT",
                "SELF_ATTESTATION",
                "attestor_id matches actor_id; an agent cannot verify its own action",
                intent_v,
            )
        expected_len = len(proposal["payload_json"].encode("utf-8"))
        if (not ct_eq(receipt_v, proposal["payload_hash"])) or length_v != expected_len:
            _reject(
                conn,
                "RECONCILE_RECEIPT",
                "RECEIPT_MISMATCH",
                "receipt hash or byte length does not match the authorized payload",
                intent_v,
            )
        if is_revoked(
            conn,
            intent_v,
            proposal["actor_id"],
            proposal["target"],
            approval["principal_id"],
        ):
            _reject(
                conn,
                "RECONCILE_RECEIPT",
                "REVOKED",
                "a revocation tombstone blocks reconciliation",
                intent_v,
            )
        stored = {
            "attestor_id": attestor_v,
            "byte_length": length_v,
            "intent_id": intent_v,
            "lease_id": lease["lease_id"],
            "receipt_sha256": receipt_v,
            "source_id": source_v,
            "state": "RECONCILED",
            "timestamp": timestamp_v,
        }
        rec = _append(conn, "RECONCILE_RECEIPT", intent_v, stored)
        return {
            "attestor_id": attestor_v,
            "event_type": "RECONCILE_RECEIPT",
            "intent_id": intent_v,
            "lease_id": lease["lease_id"],
            "ok": True,
            "prev_hash": rec["prev_hash"],
            "row_hash": rec["row_hash"],
            "seq": rec["seq"],
            "source_id": source_v,
            "state": "RECONCILED",
            "timestamp": timestamp_v,
        }

    return _with_write(db, run)


def cmd_revoke(*, db, scope, value, now):
    scope_v = parse_token("scope", scope, max_len=32)
    if scope_v not in REVOKE_SCOPES:
        _fail("MALFORMED_FIELD", "scope must be intent_id, actor_id, target, principal_id, or all", "scope")
    value_v = parse_token("value", value)
    if scope_v == "all" and value_v != "ALL":
        _fail("MALFORMED_FIELD", "scope all requires value ALL", "value")
    now_v = parse_int("now", now, 0, NOW_MAX)
    if value_v != "ALL":
        # Specific ids follow the same token rules already applied.
        pass

    def run(conn):
        _require_ready(conn)
        existing = _tombstone_hit(conn, scope_v, value_v)
        if existing:
            status = verify_chain(conn)
            return {
                "idempotent_replay": True,
                "ok": True,
                "scope_kind": scope_v,
                "scope_value": value_v,
                "state": "REVOKED",
                "status": "ALREADY_REVOKED",
                "head_hash": status["head_hash"],
            }
        payload = {
            "revoked_at": now_v,
            "scope_kind": scope_v,
            "scope_value": value_v,
        }
        rec = _append(conn, "REVOKE", None, payload)
        conn.execute(
            "INSERT INTO tombstones(scope_kind, scope_value, seq) VALUES (?, ?, ?)",
            (scope_v, value_v, rec["seq"]),
        )
        return {
            "event_type": "REVOKE",
            "idempotent_replay": False,
            "ok": True,
            "prev_hash": rec["prev_hash"],
            "row_hash": rec["row_hash"],
            "scope_kind": scope_v,
            "scope_value": value_v,
            "seq": rec["seq"],
            "state": "REVOKED",
        }

    return _with_write(db, run)


def cmd_verify_chain(*, db):
    def run(conn):
        _ensure_schema(conn)
        return verify_chain(conn)

    return _with_read(db, run)


def cmd_export_json(*, db):
    def run(conn):
        _ensure_schema(conn)
        status = verify_chain(conn)
        rows = []
        for row in _ledger_rows(conn):
            rows.append({
                "event_type": row["event_type"],
                "intent_id": row["intent_id"],
                "payload": json.loads(row["payload"]),
                "prev_hash": row["prev_hash"],
                "row_hash": row["row_hash"],
                "seq": row["seq"],
            })
        return {
            "head_hash": status["head_hash"],
            "ok": True,
            "rows": rows,
        }

    return _with_read(db, run)


def _parse_threshold(value):
    if value is None:
        return DEFAULT_THRESHOLD
    if isinstance(value, bool):
        _fail("MALFORMED_FIELD", "threshold is malformed", "threshold")
    if isinstance(value, str):
        if value.strip() == "":
            _fail("MISSING_FIELD", "threshold is empty", "threshold")
        try:
            value = float(value)
        except ValueError:
            _fail("MALFORMED_FIELD", "threshold is malformed", "threshold")
    if not isinstance(value, (int, float)):
        _fail("MALFORMED_FIELD", "threshold is malformed", "threshold")
    if value != value or value < 0.0 or value > 1.0:
        _fail("MALFORMED_FIELD", "threshold must be within [0, 1]", "threshold")
    return float(value)


def _parse_motifs(value):
    if value is None:
        return dict(DEFAULT_MOTIFS)
    if isinstance(value, str):
        if value.strip() == "":
            _fail("MISSING_FIELD", "motifs are empty", "motifs")
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            _fail("MALFORMED_FIELD", "motifs JSON is malformed", "motifs")
    if not isinstance(value, dict):
        _fail("MALFORMED_FIELD", "motifs must be an object", "motifs")
    cleaned = {}
    for key, weight in value.items():
        if not isinstance(key, str) or key.strip() == "" or key != key.strip():
            _fail("MALFORMED_FIELD", "motif phrase is malformed", "motifs")
        if isinstance(weight, bool) or not isinstance(weight, (int, float)):
            _fail("MALFORMED_FIELD", "motif weight is malformed", "motifs")
        if weight != weight or weight <= 0.0 or weight == float("inf"):
            _fail("MALFORMED_FIELD", "motif weight must be a positive finite number", "motifs")
        cleaned[key] = float(weight)
    return cleaned


def _compile_motifs(motifs):
    """One compiled alternation, longest phrase first. No global cache."""
    phrases = sorted(motifs.keys(), key=lambda phrase: (-len(phrase), phrase))
    pattern = "|".join(re.escape(phrase) for phrase in phrases)
    return re.compile(pattern)


def audit_text(text, motifs=None, threshold=None, expected_sha256=None):
    """Pure motif scan. No globals are written. Empty input never divides."""
    threshold_v = _parse_threshold(threshold)
    motif_map = _parse_motifs(motifs)
    if expected_sha256 is not None:
        expected_sha256 = parse_sha256("expected_sha256", expected_sha256)
    if not isinstance(text, str) or text.strip() == "":
        return {
            "exact_sha256_match": False,
            "matched_motifs": [],
            "normalized_score": 0.0,
            "raw_weight_sum": 0.0,
            "score": 0.0,
            "status": "FAIL_EMPTY_INPUT",
            "threshold": threshold_v,
            "verdict": "FAIL",
        }
    if not motif_map and expected_sha256 is None:
        return {
            "exact_sha256_match": False,
            "matched_motifs": [],
            "normalized_score": 0.0,
            "raw_weight_sum": 0.0,
            "score": 0.0,
            "status": "FAIL_EMPTY_MOTIFS",
            "threshold": threshold_v,
            "verdict": "FAIL",
        }
    matched = []
    raw_sum = 0.0
    distinct = {}
    if motif_map:
        pattern = _compile_motifs(motif_map)
        for hit in pattern.finditer(text):
            phrase = hit.group(0)
            weight = motif_map[phrase]
            raw_sum += weight
            distinct[phrase] = weight
            matched.append({
                "end": hit.end(),
                "phrase": phrase,
                "start": hit.start(),
                "weight": weight,
            })
    total = sum(motif_map.values())
    if total <= 0.0:
        normalized = 0.0
    else:
        normalized = round(sum(distinct.values()) / total, 10)
        if normalized < 0.0:
            normalized = 0.0
        if normalized > 1.0:
            normalized = 1.0
    digest = sha256_hex(text.encode("utf-8"))
    exact = False
    if expected_sha256 is not None and ct_eq(digest, expected_sha256):
        exact = True
        normalized = 1.0
    status = "EXACT_HASH_MATCH" if exact else "SCORED"
    verdict = "PASS" if normalized >= threshold_v else "FAIL"
    raw_out = round(raw_sum, 10)
    return {
        "exact_sha256_match": exact,
        "input_sha256": digest,
        "matched_motifs": matched,
        "normalized_score": normalized,
        "raw_weight_sum": raw_out,
        "score": normalized,
        "status": status,
        "threshold": threshold_v,
        "verdict": verdict,
    }


def tag_reflexes(classifier_outputs, threshold=None):
    """Deterministic R1–R12 record from structured classifier outputs.

    This function does not call a model and does not invent missing tags.
    """
    threshold_v = _parse_threshold(threshold)
    if isinstance(classifier_outputs, str):
        if classifier_outputs.strip() == "":
            _fail("MISSING_FIELD", "reflex output is empty", "reflex")
        try:
            classifier_outputs = json.loads(classifier_outputs)
        except json.JSONDecodeError:
            _fail("MALFORMED_FIELD", "reflex JSON is malformed", "reflex")
    if not isinstance(classifier_outputs, dict):
        _fail("MALFORMED_FIELD", "reflex output must be an object", "reflex")
    unknown = sorted(set(classifier_outputs) - set(REFLEX_NAMES))
    if unknown:
        _fail("UNKNOWN_VALUE", "unknown reflex tag is rejected", "reflex")
    missing = [code for code in REFLEX_NAMES if code not in classifier_outputs]
    if missing:
        _fail("MISSING_FIELD", "reflex tag is missing", "reflex")
    tags = []
    all_pass = True
    for code in sorted(REFLEX_NAMES, key=lambda item: int(item[1:])):
        raw = classifier_outputs[code]
        if not isinstance(raw, dict):
            _fail("MALFORMED_FIELD", "reflex tag must be an object", code)
        allowed = {"confidence", "disposition", "evidence_ref"}
        if set(raw) != allowed:
            _fail("MALFORMED_FIELD", "reflex tag fields are malformed", code)
        disposition = raw["disposition"]
        if disposition not in ("PASS", "FAIL"):
            _fail("MALFORMED_FIELD", "reflex disposition must be PASS or FAIL", code)
        confidence = raw["confidence"]
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            _fail("MALFORMED_FIELD", "reflex confidence is malformed", code)
        if confidence != confidence or confidence < 0.0 or confidence > 1.0:
            _fail("MALFORMED_FIELD", "reflex confidence must be within [0, 1]", code)
        evidence = raw["evidence_ref"]
        evidence_v = parse_token("evidence_ref", evidence, max_len=MAX_TOKEN_LEN)
        tag_pass = disposition == "PASS" and float(confidence) >= threshold_v
        if not tag_pass:
            all_pass = False
        tags.append({
            "code": code,
            "confidence": float(confidence),
            "disposition": disposition,
            "evidence_ref": evidence_v,
            "name": REFLEX_NAMES[code],
            "tag_pass": tag_pass,
        })
    verdict = "PASS" if all_pass else "FAIL"
    return {
        "ok": verdict == "PASS",
        "record_type": "REFLEX_AUDIT_V2",
        "tags": tags,
        "threshold": threshold_v,
        "verdict": verdict,
    }


def cmd_audit_text(
    *,
    text,
    threshold=None,
    expected_sha256=None,
    motifs=None,
    reflex=None,
):
    motif = audit_text(
        text,
        motifs=motifs,
        threshold=threshold,
        expected_sha256=expected_sha256,
    )
    result = {"motif": motif, "ok": motif["verdict"] == "PASS"}
    if reflex is not None:
        reflex_record = tag_reflexes(reflex, threshold=threshold)
        result["reflex"] = reflex_record
        result["ok"] = bool(result["ok"] and reflex_record["ok"])
    return result


def _parser():
    parser = argparse.ArgumentParser(prog="qps_human_gate.py", add_help=False)
    parser.add_argument("command", nargs="?")
    parser.add_argument("--db")
    parser.add_argument("--actor-id")
    parser.add_argument("--actor-type")
    parser.add_argument("--target")
    parser.add_argument("--action")
    parser.add_argument("--payload-json")
    parser.add_argument("--human-summary")
    parser.add_argument("--scope-budget")
    parser.add_argument("--idempotency-key")
    parser.add_argument("--intent-id")
    parser.add_argument("--principal-id")
    parser.add_argument("--signer-type")
    parser.add_argument("--nonce")
    parser.add_argument("--now")
    parser.add_argument("--ttl")
    parser.add_argument("--expires-at")
    parser.add_argument("--max-uses")
    parser.add_argument("--intent-binding-hash")
    parser.add_argument("--secret")
    parser.add_argument("--receipt-sha256")
    parser.add_argument("--byte-length")
    parser.add_argument("--source-id")
    parser.add_argument("--attestor-id")
    parser.add_argument("--timestamp")
    parser.add_argument("--scope")
    parser.add_argument("--value")
    parser.add_argument("--text")
    parser.add_argument("--threshold")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--motifs-json")
    parser.add_argument("--reflex-json")
    return parser


def _run(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        emit({
            "commands": [
                "approve",
                "audit-text",
                "authorize",
                "export-json",
                "init",
                "propose",
                "reconcile",
                "revoke",
                "self-test",
                "verify-chain",
            ],
            "ok": True,
            "secret_env": SECRET_ENV,
        })
        return 0
    if argv[0] == "self-test":
        if len(argv) != 1:
            raise GateError("USAGE", "self-test takes no arguments")
        report = run_self_test()
        emit(report)
        return 0 if report["ok"] else 1
    args = _parser().parse_args(argv)
    command = args.command
    if command == "init":
        result = cmd_init(db=args.db)
    elif command == "propose":
        result = cmd_propose(
            db=args.db,
            actor_id=args.actor_id,
            actor_type=args.actor_type,
            target=args.target,
            action=args.action,
            payload_json=args.payload_json,
            human_summary=args.human_summary,
            scope_budget=args.scope_budget,
            idempotency_key=args.idempotency_key,
        )
    elif command == "approve":
        result = cmd_approve(
            db=args.db,
            intent_id=args.intent_id,
            principal_id=args.principal_id,
            signer_type=args.signer_type,
            nonce=args.nonce,
            now=args.now,
            intent_binding_hash=args.intent_binding_hash,
            secret=args.secret,
            ttl=args.ttl,
            expires_at=args.expires_at,
            max_uses=args.max_uses,
        )
    elif command == "authorize":
        result = cmd_authorize(
            db=args.db,
            intent_id=args.intent_id,
            now=args.now,
            payload_json=args.payload_json,
            human_summary=args.human_summary,
            secret=args.secret,
        )
    elif command == "reconcile":
        result = cmd_reconcile(
            db=args.db,
            intent_id=args.intent_id,
            receipt_sha256=args.receipt_sha256,
            byte_length=args.byte_length,
            source_id=args.source_id,
            attestor_id=args.attestor_id,
            timestamp=args.timestamp,
        )
    elif command == "revoke":
        result = cmd_revoke(db=args.db, scope=args.scope, value=args.value, now=args.now)
    elif command == "audit-text":
        if args.text is None:
            raise GateError("MISSING_FIELD", "text is required", field="text")
        result = cmd_audit_text(
            text=args.text,
            threshold=args.threshold,
            expected_sha256=args.expected_sha256,
            motifs=args.motifs_json,
            reflex=args.reflex_json,
        )
        emit(result)
        return 0 if result["ok"] else 1
    elif command == "verify-chain":
        result = cmd_verify_chain(db=args.db)
    elif command == "export-json":
        result = cmd_export_json(db=args.db)
    else:
        raise GateError("USAGE", "unknown command")
    emit(result)
    return 0 if result.get("ok") else 1


def run_self_test():
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(HumanGateTests)
    buffer = io.StringIO()
    runner = unittest.TextTestRunner(stream=buffer, verbosity=2)
    result = runner.run(suite)
    names = sorted(method for method in dir(HumanGateTests) if method.startswith("test_"))
    report = {
        "failed": len(result.failures) + len(result.errors),
        "ok": result.wasSuccessful(),
        "passed": result.testsRun - len(result.failures) - len(result.errors),
        "tests": names,
    }
    if not result.wasSuccessful():
        details = []
        for failed, trace in result.failures + result.errors:
            details.append({"test": failed.id(), "trace": trace.strip()})
        report["details"] = details
    return report


class HumanGateTests(unittest.TestCase):
    PAYLOAD = '{"op":"digest","n":1}'
    SUMMARY = "Publish the daily digest to the operator."

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self._tmp.name, "gate.db")
        self.secret = secrets.token_hex(32)
        self.now = 1767000000
        cmd_init(db=self.db)

    def tearDown(self):
        self._tmp.cleanup()

    def _propose(self, **overrides):
        args = {
            "db": self.db,
            "actor_id": "agent-7",
            "actor_type": "ai",
            "target": "digest-channel",
            "action": "publish_digest",
            "payload_json": self.PAYLOAD,
            "human_summary": self.SUMMARY,
            "scope_budget": 1,
            "idempotency_key": "intent-001",
        }
        args.update(overrides)
        return cmd_propose(**args)

    def _approve(self, proposed, **overrides):
        args = {
            "db": self.db,
            "intent_id": proposed["intent_id"],
            "principal_id": "human-operator",
            "signer_type": "human",
            "nonce": "nonce-001",
            "now": self.now,
            "intent_binding_hash": proposed["intent_binding_hash"],
            "secret": self.secret,
            "ttl": 900,
            "max_uses": 1,
        }
        args.update(overrides)
        return cmd_approve(**args)

    def _authorize(self, proposed, **overrides):
        args = {
            "db": self.db,
            "intent_id": proposed["intent_id"],
            "now": self.now + 10,
            "payload_json": self.PAYLOAD,
            "human_summary": self.SUMMARY,
            "secret": self.secret,
        }
        args.update(overrides)
        return cmd_authorize(**args)

    def _receipt(self, proposed, **overrides):
        canonical = canon(json.loads(self.PAYLOAD))
        args = {
            "db": self.db,
            "intent_id": proposed["intent_id"],
            "receipt_sha256": proposed["payload_hash"],
            "byte_length": len(canonical.encode("utf-8")),
            "source_id": "external-verifier",
            "attestor_id": "independent-auditor",
            "timestamp": "2026-12-28T00:00:00Z",
        }
        args.update(overrides)
        return cmd_reconcile(**args)

    def test_01_happy_path_four_stage(self):
        proposed = self._propose()
        self.assertTrue(proposed["ok"])
        self.assertEqual(proposed["state"], "PROPOSED")
        binding = sha256_hex(
            (proposed["payload_hash"] + ":" + proposed["summary_hash"]).encode("utf-8")
        )
        self.assertTrue(ct_eq(binding, proposed["intent_binding_hash"]))
        approved = self._approve(proposed)
        self.assertEqual(approved["state"], "APPROVED")
        self.assertTrue(approved["signature_recorded"])
        self.assertNotIn("signature", approved)
        authorized = self._authorize(proposed)
        self.assertEqual(authorized["state"], "AUTHORIZED")
        self.assertEqual(authorized["uses_remaining_after"], 0)
        reconciled = self._receipt(proposed)
        self.assertEqual(reconciled["state"], "RECONCILED")
        chain = cmd_verify_chain(db=self.db)
        self.assertTrue(chain["ok"])
        self.assertEqual(chain["status"], "CHAIN_OK")
        self.assertEqual(chain["rows"], 5)
        exported = cmd_export_json(db=self.db)
        self.assertEqual(
            [row["event_type"] for row in exported["rows"]],
            [
                "CHAIN_INIT",
                "PROPOSE_PATH",
                "HUMAN_APPROVE",
                "AUTHORIZE_EXECUTION",
                "RECONCILE_RECEIPT",
            ],
        )

    def test_02_ai_self_approval_rejected(self):
        with self.assertRaises(GateError) as missing:
            self._propose(actor_id="")
        self.assertEqual(missing.exception.code, "MISSING_FIELD")
        self.assertNotEqual(missing.exception.exit_code, 0)
        with self.assertRaises(GateError) as unknown:
            self._propose(actor_id="UNKNOWN")
        self.assertEqual(unknown.exception.code, "UNKNOWN_VALUE")
        proposed = self._propose()
        with self.assertRaises(GateError) as ctx:
            self._approve(proposed, signer_type="ai", principal_id="agent-7")
        self.assertEqual(ctx.exception.code, "AI_SELF_APPROVAL")
        self.assertNotEqual(ctx.exception.exit_code, 0)
        with self.assertRaises(GateError) as skipped:
            self._authorize(proposed)
        self.assertEqual(skipped.exception.code, "SKIPPED_STAGE")

    def test_03_bait_and_switch_rejected(self):
        proposed = self._propose()
        self._approve(proposed)
        with self.assertRaises(GateError) as ctx:
            self._authorize(proposed, payload_json='{"op":"wire","n":1}')
        self.assertEqual(ctx.exception.code, "BAIT_AND_SWITCH")
        self.assertNotEqual(ctx.exception.exit_code, 0)
        with self.assertRaises(GateError) as skipped:
            self._receipt(proposed)
        self.assertEqual(skipped.exception.code, "SKIPPED_STAGE")

    def test_04_expired_ttl_rejected(self):
        proposed = self._propose()
        approved = self._approve(proposed, ttl=900)
        self.assertEqual(approved["expires_at"], self.now + 900)
        boundary = self._authorize(proposed, now=self.now + 900)
        self.assertEqual(boundary["state"], "AUTHORIZED")
        proposed_b = self._propose(idempotency_key="intent-expire")
        self._approve(proposed_b, nonce="nonce-expire", ttl=900)
        with self.assertRaises(GateError) as ctx:
            self._authorize(proposed_b, now=self.now + 901)
        self.assertEqual(ctx.exception.code, "EXPIRED")
        self.assertNotEqual(ctx.exception.exit_code, 0)

    def test_05_replay_and_nonce_exhaustion(self):
        proposed = self._propose()
        self._approve(proposed, max_uses=1)
        first = self._authorize(proposed)
        self.assertEqual(first["state"], "AUTHORIZED")
        with self.assertRaises(GateError) as replay:
            self._authorize(proposed)
        self.assertEqual(replay.exception.code, "USES_EXHAUSTED")
        self.assertNotEqual(replay.exception.exit_code, 0)
        other = self._propose(idempotency_key="intent-002")
        with self.assertRaises(GateError) as nonce:
            self._approve(other, nonce="nonce-001")
        self.assertEqual(nonce.exception.code, "NONCE_REPLAY")

    def test_06_kill_switch_revocation(self):
        proposed = self._propose()
        self._approve(proposed)
        revoked = cmd_revoke(
            db=self.db,
            scope="intent_id",
            value=proposed["intent_id"],
            now=self.now,
        )
        self.assertEqual(revoked["state"], "REVOKED")
        with self.assertRaises(GateError) as ctx:
            self._authorize(proposed)
        self.assertEqual(ctx.exception.code, "REVOKED")
        self.assertNotEqual(ctx.exception.exit_code, 0)
        wide = self._propose(idempotency_key="intent-wide", target="other-channel")
        self._approve(wide, nonce="nonce-wide")
        cmd_revoke(db=self.db, scope="all", value="ALL", now=self.now)
        with self.assertRaises(GateError) as global_kill:
            self._authorize(wide)
        self.assertEqual(global_kill.exception.code, "REVOKED")

    def test_07_self_attestation_rejected(self):
        proposed = self._propose()
        self._approve(proposed)
        self._authorize(proposed)
        with self.assertRaises(GateError) as ctx:
            self._receipt(proposed, attestor_id=proposed["actor_id"])
        self.assertEqual(ctx.exception.code, "SELF_ATTESTATION")
        self.assertNotEqual(ctx.exception.exit_code, 0)
        recovered = self._receipt(proposed, attestor_id="independent-auditor")
        self.assertEqual(recovered["state"], "RECONCILED")

    def test_08_hash_chain_tamper_detected(self):
        self._propose()
        before = cmd_verify_chain(db=self.db)
        self.assertEqual(before["status"], "CHAIN_OK")
        blocked = sqlite3.connect(self.db)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                blocked.execute("UPDATE ledger SET event_type = 'X' WHERE seq = 1")
                blocked.commit()
        finally:
            blocked.close()
        tamper = sqlite3.connect(self.db)
        try:
            tamper.execute("DROP TRIGGER IF EXISTS ledger_no_update")
            tamper.execute(
                "UPDATE ledger SET payload = ? WHERE seq = 2",
                ('{"tampered":true}',),
            )
            tamper.commit()
        finally:
            tamper.close()
        with self.assertRaises(GateError) as ctx:
            cmd_verify_chain(db=self.db)
        self.assertEqual(ctx.exception.code, "CHAIN_TAMPER")
        self.assertNotEqual(ctx.exception.exit_code, 0)

    def test_09_empty_motif_input_guard(self):
        motifs = {"alpha": 1.0}
        for empty in ("", "   ", "\n\t", None):
            result = audit_text(empty, motifs=motifs, threshold=0.95)
            self.assertEqual(result["score"], 0.0)
            self.assertEqual(result["normalized_score"], 0.0)
            self.assertEqual(result["raw_weight_sum"], 0.0)
            self.assertEqual(result["status"], "FAIL_EMPTY_INPUT")
            self.assertEqual(result["verdict"], "FAIL")
            self.assertFalse(result["exact_sha256_match"])
            self.assertEqual(result["matched_motifs"], [])

    def test_10_weighted_motif_and_exact_hash(self):
        motifs = {"alpha": 0.25, "beta": 0.75}
        partial = audit_text("xx alpha yy", motifs=motifs, threshold=0.95)
        self.assertEqual(partial["status"], "SCORED")
        self.assertEqual(partial["raw_weight_sum"], 0.25)
        self.assertEqual(partial["normalized_score"], 0.25)
        self.assertEqual(partial["score"], 0.25)
        self.assertEqual(partial["verdict"], "FAIL")
        self.assertEqual(partial["matched_motifs"][0]["phrase"], "alpha")
        self.assertEqual(partial["matched_motifs"][0]["start"], 3)
        self.assertEqual(partial["matched_motifs"][0]["end"], 8)
        full = audit_text("beta then alpha", motifs=motifs, threshold=0.95)
        self.assertEqual(full["normalized_score"], 1.0)
        self.assertEqual(full["verdict"], "PASS")
        self.assertEqual(len(full["matched_motifs"]), 2)
        repeated = audit_text("alpha alpha", motifs=motifs, threshold=0.95)
        self.assertEqual(repeated["raw_weight_sum"], 0.5)
        self.assertEqual(repeated["normalized_score"], 0.25)
        plain = "unrelated"
        digest = sha256_hex(plain.encode("utf-8"))
        exact = audit_text(plain, motifs=motifs, threshold=0.95, expected_sha256=digest)
        self.assertTrue(exact["exact_sha256_match"])
        self.assertEqual(exact["score"], 1.0)
        self.assertEqual(exact["verdict"], "PASS")
        self.assertEqual(exact["status"], "EXACT_HASH_MATCH")
        missed = audit_text(plain, motifs=motifs, threshold=0.95, expected_sha256="0" * 64)
        self.assertFalse(missed["exact_sha256_match"])
        self.assertEqual(missed["verdict"], "FAIL")
        reflex = {
            code: {"confidence": 1.0, "disposition": "PASS", "evidence_ref": "classifier-{0}".format(code)}
            for code in REFLEX_NAMES
        }
        record = tag_reflexes(reflex, threshold=0.95)
        self.assertEqual(record["record_type"], "REFLEX_AUDIT_V2")
        self.assertEqual(record["verdict"], "PASS")
        self.assertEqual(len(record["tags"]), 12)
        self.assertEqual(record["tags"][0]["code"], "R1")
        self.assertEqual(record["tags"][9]["code"], "R10")
        reflex["R9"] = {"confidence": 0.99, "disposition": "FAIL", "evidence_ref": "classifier-R9"}
        failed = tag_reflexes(reflex, threshold=0.95)
        self.assertEqual(failed["verdict"], "FAIL")
        self.assertFalse(failed["ok"])
        del reflex["R12"]
        reflex["R9"] = {"confidence": 1.0, "disposition": "PASS", "evidence_ref": "classifier-R9"}
        with self.assertRaises(GateError) as missing:
            tag_reflexes(reflex, threshold=0.95)
        self.assertEqual(missing.exception.code, "MISSING_FIELD")
        self.assertNotEqual(missing.exception.exit_code, 0)

    def test_11_wrong_secret_ttl_and_conflict(self):
        proposed = self._propose()
        self._approve(proposed)
        with self.assertRaises(GateError) as bad_secret:
            self._authorize(proposed, secret=secrets.token_hex(16))
        self.assertEqual(bad_secret.exception.code, "SIGNATURE_INVALID")
        self.assertNotIn(self.secret, canon(bad_secret.exception.to_dict()))
        with self.assertRaises(GateError) as ttl:
            self._approve(
                self._propose(idempotency_key="intent-ttl"),
                nonce="nonce-ttl",
                ttl=901,
            )
        self.assertEqual(ttl.exception.code, "MALFORMED_FIELD")
        self.assertEqual(ttl.exception.field, "ttl")
        with self.assertRaises(GateError) as clash:
            self._propose(action="wire_funds")
        self.assertEqual(clash.exception.code, "IDEMPOTENCY_CONFLICT")
        self.assertNotEqual(clash.exception.exit_code, 0)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        return _run(list(argv))
    except GateError as exc:
        emit(exc.to_dict())
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
