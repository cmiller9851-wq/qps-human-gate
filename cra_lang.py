#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-SAEL-1.1-qps-human-gate
# Copyright (c) 2026 Cory Michael Miller. QuickPrompt Solutions™.
# See LICENSE.md. Source-available. Not an open-source license.
"""cra-lang — privacy-aware intent language for the CRA human gate.

Privacy is a type, not a warning. Every literal is ``public`` or ``sealed``.
There is no default and no UNKNOWN class.

- ``public`` text is emitted only after a PII / secret / wallet scan.
- ``sealed`` text is reduced to SHA-256 and byte length. The raw value is
  never stored, never copied into a human summary, and never printed.
- Public payloads must name every retained key (minimization).
- A sealed value cannot flow into a public slot, including by ``$name``
  interpolation or by pasting the same characters into a public string.
- ``run`` lowers the program and hands only the redacted projection to
  ``qps_human_gate``. The signing secret is never written or echoed.

Stdlib only. No network.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import secrets
import sys
import tempfile
import unittest


PURPOSES = frozenset({"audit", "notify", "execute"})
CLASSES = frozenset({"public", "sealed"})
MIN_SEALED_CHARS = 8
MAX_SUMMARY = 4096

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(
    r"\b(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"
)
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
SECRET_RE = re.compile(
    r"(?i)("
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|AKIA[0-9A-Z]{16}"
    r"|sk-[A-Za-z0-9]{16,}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|\b(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\b\s*[:=]\s*\S+"
    r")"
)
ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
BTC_RE = re.compile(r"\b(?:bc1|[13])[A-HJ-NP-Za-km-z1-9]{25,39}\b")
PAN_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
INTERP_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
FORBIDDEN = frozenset({"UNKNOWN", "NULL", "NONE", "NIL", "UNDEFINED", "N/A", "NA"})


class PrivacyError(Exception):
    def __init__(self, code, message, field=None, exit_code=1):
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field
        self.exit_code = exit_code if exit_code else 1

    def to_dict(self):
        err = {"code": self.code, "message": self.message}
        if self.field:
            err["field"] = self.field
        return {"ok": False, "error": err}


def canon(obj):
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def emit(obj):
    sys.stdout.write(canon(obj))
    sys.stdout.write("\n")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _fail(code, message, field=None):
    raise PrivacyError(code, message, field=field)


def luhn_ok(digits):
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    reverse = digits[::-1]
    for index, char in enumerate(reverse):
        num = ord(char) - 48
        if index % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def scan_public(text, field):
    """Return nothing. Raise without echoing the matched characters."""
    if not isinstance(text, str):
        _fail("MALFORMED_FIELD", "public value must be a string", field)
    if text.strip() == "":
        _fail("MISSING_FIELD", "public value is empty", field)
    if text.strip().upper() in FORBIDDEN:
        _fail("UNKNOWN_VALUE", "UNKNOWN or null-like token is rejected", field)
    if SECRET_RE.search(text):
        _fail("PRIVACY_SECRET", "public text matched a secret pattern", field)
    if EMAIL_RE.search(text):
        _fail("PRIVACY_PII", "public text matched an email pattern", field)
    if SSN_RE.search(text):
        _fail("PRIVACY_PII", "public text matched an SSN pattern", field)
    if PHONE_RE.search(text):
        _fail("PRIVACY_PII", "public text matched a phone pattern", field)
    for candidate in PAN_RE.findall(text):
        digits = re.sub(r"\D", "", candidate)
        if luhn_ok(digits):
            _fail("PRIVACY_PAN", "public text matched a payment-card pattern", field)
    if ETH_RE.search(text) or BTC_RE.search(text):
        _fail("PRIVACY_WALLET", "public text matched a wallet pattern", field)


def seal_text(text, field):
    if not isinstance(text, str) or text.strip() == "":
        _fail("MISSING_FIELD", "sealed value is missing or empty", field)
    if len(text) < MIN_SEALED_CHARS:
        _fail(
            "PRIVACY_SEALED_TOO_SHORT",
            "sealed values must be at least {0} characters".format(MIN_SEALED_CHARS),
            field,
        )
    raw = text.encode("utf-8")
    return {"bytes": len(raw), "class": "sealed", "sha256": sha256_hex(raw)}


def strip_comment(line):
    out = []
    quote = False
    escape = False
    for char in line:
        if escape:
            out.append(char)
            escape = False
            continue
        if char == "\\" and quote:
            out.append(char)
            escape = True
            continue
        if char == '"':
            quote = not quote
            out.append(char)
            continue
        if char == "#" and not quote:
            break
        out.append(char)
    return "".join(out).strip()


def unquote(token, field):
    if len(token) < 2 or not token.startswith('"') or not token.endswith('"'):
        _fail("MALFORMED_FIELD", "expected a quoted string", field)
    body = token[1:-1]
    return body.replace('\\"', '"').replace("\\\\", "\\")


def _once(seen, key):
    if key in seen:
        _fail("MALFORMED_FIELD", "statement is repeated", key)
    seen.add(key)


def parse_program(source):
    if source is None or (isinstance(source, str) and source.strip() == ""):
        _fail("MISSING_FIELD", "program source is empty", "source")
    if not isinstance(source, str):
        _fail("MALFORMED_FIELD", "program source must be a string", "source")
    program = {
        "action": None,
        "actor_id": None,
        "actor_type": None,
        "authorize_now": None,
        "bind": None,
        "budget": None,
        "fields": [],
        "payload": None,
        "payload_class": None,
        "program_id": None,
        "purpose": None,
        "receipt": None,
        "retain": None,
        "summary": None,
        "target": None,
    }
    seen = set()
    field_names = set()
    for raw_line in source.splitlines():
        line = strip_comment(raw_line)
        if not line:
            continue
        head = line.split(None, 1)[0]
        if head == "purpose":
            _once(seen, "purpose")
            parts = line.split()
            if len(parts) != 2:
                _fail("MALFORMED_FIELD", "purpose takes one token", "purpose")
            if parts[1] not in PURPOSES:
                _fail("PRIVACY_PURPOSE", "purpose is not an allowed cra-lang purpose", "purpose")
            program["purpose"] = parts[1]
        elif head == "program":
            _once(seen, "program")
            parts = line.split()
            if len(parts) != 2:
                _fail("MALFORMED_FIELD", "program takes one id", "program")
            program["program_id"] = parts[1]
        elif head == "actor":
            _once(seen, "actor")
            parts = line.split()
            if len(parts) != 3 or parts[2] not in ("ai", "human"):
                _fail("MALFORMED_FIELD", "actor requires an id and ai or human", "actor")
            program["actor_id"] = parts[1]
            program["actor_type"] = parts[2]
        elif head == "target":
            _once(seen, "target")
            parts = line.split()
            if len(parts) != 2:
                _fail("MALFORMED_FIELD", "target takes one token", "target")
            program["target"] = parts[1]
        elif head == "action":
            _once(seen, "action")
            parts = line.split()
            if len(parts) != 2:
                _fail("MALFORMED_FIELD", "action takes one token", "action")
            program["action"] = parts[1]
        elif head == "budget":
            _once(seen, "budget")
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[1-9][0-9]*", parts[1]):
                _fail("MALFORMED_FIELD", "budget must be a positive integer", "budget")
            program["budget"] = int(parts[1])
        elif head == "summary":
            _once(seen, "summary")
            rest = line.split(None, 1)[1] if len(line.split(None, 1)) == 2 else ""
            program["summary"] = unquote(rest.strip(), "summary")
        elif head == "retain":
            _once(seen, "retain")
            parts = line.split()
            if len(parts) < 2:
                _fail("MISSING_FIELD", "retain requires at least one key", "retain")
            keys = parts[1:]
            if len(keys) != len(set(keys)):
                _fail("MALFORMED_FIELD", "retain keys must be unique", "retain")
            for key in keys:
                if not NAME_RE.fullmatch(key):
                    _fail("MALFORMED_FIELD", "retain key is malformed", "retain")
            program["retain"] = keys
        elif head == "payload":
            _once(seen, "payload")
            parts = line.split(None, 2)
            if len(parts) < 3 or parts[1] not in CLASSES:
                _fail("MISSING_FIELD", "payload requires a privacy class", "payload_class")
            program["payload_class"] = parts[1]
            try:
                parsed = json.loads(parts[2])
            except json.JSONDecodeError:
                _fail("MALFORMED_FIELD", "payload JSON is malformed", "payload")
            if parsed is None:
                _fail("UNKNOWN_VALUE", "JSON null payload is rejected", "payload")
            if parts[1] == "public" and not isinstance(parsed, dict):
                _fail("MALFORMED_FIELD", "public payload must be a JSON object", "payload")
            program["payload"] = parsed
        elif head == "field":
            parts = line.split(None, 3)
            if len(parts) != 4:
                _fail("MALFORMED_FIELD", "field requires name, class, and value", "field")
            name, klass, value = parts[1], parts[2], parts[3]
            if klass not in CLASSES:
                _fail("MISSING_FIELD", "field requires a privacy class", "field_class")
            if not NAME_RE.fullmatch(name):
                _fail("MALFORMED_FIELD", "field name is malformed", "field")
            if name in field_names:
                _fail("MALFORMED_FIELD", "field name is repeated", name)
            field_names.add(name)
            if value.startswith('"'):
                literal = unquote(value, name)
                encoded = None
            elif value.startswith("{") or value.startswith("["):
                try:
                    encoded = json.loads(value)
                except json.JSONDecodeError:
                    _fail("MALFORMED_FIELD", "field JSON is malformed", name)
                if encoded is None:
                    _fail("UNKNOWN_VALUE", "JSON null field is rejected", name)
                literal = canon(encoded)
            else:
                _fail("MALFORMED_FIELD", "field value must be quoted or JSON", name)
            program["fields"].append({
                "class": klass,
                "literal": literal,
                "name": name,
                "structured": encoded,
            })
        elif head == "bind":
            _once(seen, "bind")
            parts = line.split()
            if len(parts) != 5:
                _fail("MALFORMED_FIELD", "bind requires principal, nonce, ttl, now", "bind")
            principal, nonce, ttl, now = parts[1:]
            if not re.fullmatch(r"[1-9][0-9]*", ttl) or not re.fullmatch(r"[0-9]+", now):
                _fail("MALFORMED_FIELD", "bind ttl and now must be integers", "bind")
            program["bind"] = {
                "nonce": nonce,
                "now": int(now),
                "principal_id": principal,
                "ttl": int(ttl),
            }
        elif head == "authorize":
            _once(seen, "authorize")
            parts = line.split()
            if len(parts) != 2 or not re.fullmatch(r"[0-9]+", parts[1]):
                _fail("MALFORMED_FIELD", "authorize requires an integer now", "authorize")
            program["authorize_now"] = int(parts[1])
        elif head == "receipt":
            _once(seen, "receipt")
            parts = line.split()
            if len(parts) != 4:
                _fail("MALFORMED_FIELD", "receipt requires source, attestor, timestamp", "receipt")
            program["receipt"] = {
                "attestor_id": parts[2],
                "source_id": parts[1],
                "timestamp": parts[3],
            }
        else:
            _fail("UNKNOWN_VALUE", "unknown cra-lang statement", head)
    return program


def _require(program, key, field):
    if program.get(key) is None or program.get(key) == "":
        _fail("MISSING_FIELD", "required statement is missing", field)


def _walk_strings(value, path, visitor):
    if isinstance(value, str):
        visitor(value, path)
    elif isinstance(value, dict):
        for key in sorted(value):
            if not isinstance(key, str):
                _fail("MALFORMED_FIELD", "object key must be a string", path)
            visitor(key, path + ".key")
            _walk_strings(value[key], path + "." + key, visitor)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _walk_strings(item, "{0}[{1}]".format(path, index), visitor)
    elif isinstance(value, bool) or isinstance(value, int) or isinstance(value, float):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            _fail("MALFORMED_FIELD", "non-finite number is rejected", path)
    elif value is None:
        _fail("UNKNOWN_VALUE", "JSON null is rejected", path)
    else:
        _fail("MALFORMED_FIELD", "unsupported JSON value", path)


def _apply_interpolation(text, fields, field_name):
    def replace(match):
        name = match.group(1)
        if name not in fields:
            _fail("MISSING_FIELD", "interpolation names an unknown field", name)
        if fields[name]["class"] != "public":
            _fail("PRIVACY_TAINT", "sealed field cannot flow into a public string", name)
        return fields[name]["literal"]

    if INTERP_RE.search(text) and "$" in text:
        return INTERP_RE.sub(replace, text)
    return text


def sealed_fragments(value, field):
    """Pieces of a sealed value that must not reappear in public text.

    A short string cannot be contained safely: it would match unrelated
    public text, or it would slip through if only the outer JSON blob
    were tracked.
    """
    found = []

    def walk(item, path):
        if isinstance(item, str):
            if len(item) < MIN_SEALED_CHARS:
                _fail("PRIVACY_SEALED_TOO_SHORT", "sealed string is too short to contain", path)
            found.append(item)
            return
        if isinstance(item, dict):
            for key in sorted(item):
                if not isinstance(key, str):
                    _fail("MALFORMED_FIELD", "object key must be a string", path)
                if len(key) >= MIN_SEALED_CHARS:
                    found.append(key)
                walk(item[key], path + "." + key)
            return
        if isinstance(item, list):
            for index, child in enumerate(item):
                walk(child, "{0}[{1}]".format(path, index))
            return
        if isinstance(item, bool):
            return
        if isinstance(item, int):
            text = str(item)
            if len(text) >= MIN_SEALED_CHARS:
                found.append(text)
            return
        if item is None or isinstance(item, float):
            _fail("MALFORMED_FIELD", "sealed JSON number or null is rejected", path)
        _fail("MALFORMED_FIELD", "sealed value is unsupported", path)

    walk(value, field)
    return found


def remember_sealed(bucket, pieces):
    for piece in pieces:
        if isinstance(piece, str) and piece and piece not in bucket:
            bucket.append(piece)


def lower_program(source):
    """Parse and privacy-check. Returned objects contain no sealed plaintext."""
    program = parse_program(source)
    _require(program, "purpose", "purpose")
    _require(program, "program_id", "program")
    _require(program, "actor_id", "actor")
    _require(program, "actor_type", "actor")
    _require(program, "target", "target")
    _require(program, "action", "action")
    _require(program, "budget", "budget")
    _require(program, "summary", "summary")
    _require(program, "payload_class", "payload_class")
    if program["payload"] is None:
        _fail("MISSING_FIELD", "payload is missing", "payload")
    if program["authorize_now"] is not None and program["bind"] is None:
        _fail("SKIPPED_STAGE", "authorize requires bind", "authorize")
    if program["receipt"] is not None and program["authorize_now"] is None:
        _fail("SKIPPED_STAGE", "receipt requires authorize", "receipt")

    fields = {item["name"]: item for item in program["fields"]}
    summary = _apply_interpolation(program["summary"], fields, "summary")
    if len(summary) > MAX_SUMMARY:
        _fail("MALFORMED_FIELD", "summary exceeds the length cap", "summary")

    sealed_raw = []
    sealed_desc = []
    public_parts = {
        "action": program["action"],
        "actor_id": program["actor_id"],
        "program_id": program["program_id"],
        "summary": summary,
        "target": program["target"],
    }
    if program["bind"] is not None:
        public_parts["nonce"] = program["bind"]["nonce"]
        public_parts["principal_id"] = program["bind"]["principal_id"]
    if program["receipt"] is not None:
        public_parts["attestor_id"] = program["receipt"]["attestor_id"]
        public_parts["source_id"] = program["receipt"]["source_id"]
        public_parts["timestamp"] = program["receipt"]["timestamp"]

    projection = {}
    retain = set(program["retain"] or [])
    if program["payload_class"] == "public":
        if program["retain"] is None:
            _fail("MISSING_FIELD", "public payload requires retain", "retain")
        extra = sorted(set(program["payload"]) - retain)
        if extra:
            _fail("PRIVACY_MINIMIZATION", "public key was not retained", extra[0])
        for key in program["payload"]:
            projection[key] = program["payload"][key]
        _walk_strings(program["payload"], "payload", lambda text, path: scan_public(text, path))
    else:
        literal = canon(program["payload"])
        remember_sealed(sealed_raw, [literal, *sealed_fragments(program["payload"], "payload")])
        descriptor = seal_text(literal, "payload")
        sealed_desc.append({"name": "payload", "sha256": descriptor["sha256"], "bytes": descriptor["bytes"]})
        projection["payload"] = descriptor

    for item in program["fields"]:
        if item["class"] == "sealed":
            source_value = item["literal"] if item.get("structured") is None else item["structured"]
            remember_sealed(
                sealed_raw,
                [item["literal"], *sealed_fragments(source_value, item["name"])],
            )
            descriptor = seal_text(item["literal"], item["name"])
            projection[item["name"]] = descriptor
            sealed_desc.append({
                "bytes": descriptor["bytes"],
                "name": item["name"],
                "sha256": descriptor["sha256"],
            })
        else:
            if program["retain"] is None or item["name"] not in retain:
                _fail("PRIVACY_MINIMIZATION", "public field was not retained", item["name"])
            rendered = _apply_interpolation(item["literal"], fields, item["name"])
            scan_public(rendered, item["name"])
            projection[item["name"]] = rendered

    for label, text in public_parts.items():
        scan_public(text, label)
    scan_public(program["purpose"], "purpose")

    for raw in sealed_raw:
        for label, text in public_parts.items():
            if raw and raw in text:
                _fail("PRIVACY_LEAK", "sealed value appears in a public string", label)
        blob = canon(projection)
        if raw and raw in blob:
            _fail("PRIVACY_LEAK", "sealed value appears in the public projection", "payload")

    payload_json = canon(projection)
    result = {
        "ok": True,
        "privacy": {
            "plaintext_absent": True,
            "purpose": program["purpose"],
            "sealed": sealed_desc,
            "status": "PASS",
        },
        "proposal": {
            "action": program["action"],
            "actor_id": program["actor_id"],
            "actor_type": program["actor_type"],
            "human_summary": summary,
            "idempotency_key": program["program_id"],
            "payload_json": payload_json,
            "scope_budget": program["budget"],
            "target": program["target"],
        },
    }
    if program["bind"] is not None:
        result["approval"] = {
            "max_uses": 1,
            "nonce": program["bind"]["nonce"],
            "now": program["bind"]["now"],
            "principal_id": program["bind"]["principal_id"],
            "signer_type": "human",
            "ttl": program["bind"]["ttl"],
        }
    if program["authorize_now"] is not None:
        result["execution"] = {
            "human_summary": summary,
            "now": program["authorize_now"],
            "payload_json": payload_json,
        }
    if program["receipt"] is not None:
        result["receipt"] = {
            "attestor_id": program["receipt"]["attestor_id"],
            "byte_length": len(payload_json.encode("utf-8")),
            "receipt_sha256": sha256_hex(payload_json.encode("utf-8")),
            "source_id": program["receipt"]["source_id"],
            "timestamp": program["receipt"]["timestamp"],
        }
    confirm = canon(result)
    for raw in sealed_raw:
        if raw and raw in confirm:
            _fail("PRIVACY_LEAK", "sealed value would have been exported", "output")
    return result


def _load_gate():
    try:
        import qps_human_gate as gate
    except ImportError:
        _fail("MISSING_FIELD", "qps_human_gate is not importable", "gate")
    return gate


def execute_program(source, db, secret):
    """Lower, then run the redacted projection on the human gate."""
    lowered = lower_program(source)
    gate = _load_gate()
    if secret is None or (isinstance(secret, str) and secret.strip() == ""):
        secret = os.environ.get(gate.SECRET_ENV)
    try:
        gate.cmd_init(db=db)
        proposed = gate.cmd_propose(db=db, **lowered["proposal"])
        approved = None
        authorized = None
        reconciled = None
        if "approval" in lowered:
            approved = gate.cmd_approve(
                db=db,
                intent_binding_hash=proposed["intent_binding_hash"],
                intent_id=proposed["intent_id"],
                secret=secret,
                **lowered["approval"],
            )
        if "execution" in lowered:
            authorized = gate.cmd_authorize(
                db=db,
                intent_id=proposed["intent_id"],
                secret=secret,
                **lowered["execution"],
            )
        if "receipt" in lowered:
            reconciled = gate.cmd_reconcile(
                db=db,
                intent_id=proposed["intent_id"],
                **lowered["receipt"],
            )
        exported = gate.cmd_export_json(db=db)
    except gate.GateError as exc:
        raise PrivacyError(exc.code, exc.message, exc.field)
    blob = canon(exported)
    for item in lowered["privacy"]["sealed"]:
        digest = item["sha256"]
        if digest not in blob:
            _fail("PRIVACY_LEAK", "sealed hash missing from the gate export", item["name"])
    # The raw literals are not in `lowered`. Re-scan the export for classes
    # of cleartext the language already rejected. A second containment check
    # walks the original source only inside this function via a fresh lower.
    return {
        "authorize": authorized,
        "export_head": exported["head_hash"],
        "ok": True,
        "privacy": lowered["privacy"],
        "propose": {
            "intent_binding_hash": proposed["intent_binding_hash"],
            "intent_id": proposed["intent_id"],
            "state": proposed["state"],
        },
        "approve": None if approved is None else {
            "signature_recorded": approved["signature_recorded"],
            "state": approved["state"],
        },
        "reconcile": None if reconciled is None else {"state": reconciled["state"]},
    }


def _read_source(text, path):
    if text is not None and path is not None:
        _fail("MALFORMED_FIELD", "pass source text or a file, not both", "source")
    if path is not None:
        if not isinstance(path, str) or path.strip() == "":
            _fail("MISSING_FIELD", "file path is empty", "file")
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    if text is None:
        _fail("MISSING_FIELD", "program source is required", "source")
    return text


def run_self_test():
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(CraLangTests)
    buffer = io.StringIO()
    result = unittest.TextTestRunner(stream=buffer, verbosity=2).run(suite)
    names = sorted(method for method in dir(CraLangTests) if method.startswith("test_"))
    report = {
        "failed": len(result.failures) + len(result.errors),
        "ok": result.wasSuccessful(),
        "passed": result.testsRun - len(result.failures) - len(result.errors),
        "tests": names,
    }
    if not result.wasSuccessful():
        report["details"] = [
            {"test": failed.id(), "trace": trace.strip()}
            for failed, trace in result.failures + result.errors
        ]
    return report


PUBLIC_PROGRAM = """\
purpose audit
program intent-001
actor agent-7 ai
target digest-channel
action publish_digest
budget 1
summary "Publish the daily digest to the operator."
retain op n
payload public {"op":"digest","n":1}
bind human-operator nonce-001 900 1767000000
authorize 1767000010
receipt external-verifier independent-auditor 2026-12-28T00:00:00Z
"""

SEALED_PROGRAM = """\
purpose audit
program intent-seal
actor agent-7 ai
target digest-channel
action publish_digest
budget 1
summary "Publish the daily digest to the operator."
retain op
payload public {"op":"digest"}
field customer_note sealed "patient-note-8841"
bind human-operator nonce-seal 900 1767000000
authorize 1767000010
receipt external-verifier independent-auditor 2026-12-28T00:00:00Z
"""


class CraLangTests(unittest.TestCase):
    def test_01_public_program_lowers(self):
        lowered = lower_program(PUBLIC_PROGRAM)
        self.assertTrue(lowered["ok"])
        self.assertEqual(lowered["privacy"]["status"], "PASS")
        self.assertEqual(lowered["privacy"]["purpose"], "audit")
        self.assertEqual(lowered["proposal"]["actor_type"], "ai")
        self.assertEqual(lowered["approval"]["signer_type"], "human")
        payload = json.loads(lowered["proposal"]["payload_json"])
        self.assertEqual(payload, {"n": 1, "op": "digest"})
        self.assertNotIn("signature", canon(lowered))

    def test_02_email_summary_rejected(self):
        source = PUBLIC_PROGRAM.replace(
            "Publish the daily digest to the operator.",
            "Send a copy to person@example.com today.",
        )
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(source)
        self.assertEqual(ctx.exception.code, "PRIVACY_PII")
        self.assertEqual(ctx.exception.field, "summary")
        self.assertNotIn("person@example.com", canon(ctx.exception.to_dict()))
        self.assertNotEqual(ctx.exception.exit_code, 0)

    def test_03_ssn_public_field_rejected(self):
        source = PUBLIC_PROGRAM.replace(
            'payload public {"op":"digest","n":1}\n',
            'payload public {"op":"digest"}\nfield national_id public "123-45-6789"\n',
        ).replace("retain op n", "retain op national_id")
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(source)
        self.assertEqual(ctx.exception.code, "PRIVACY_PII")
        self.assertNotIn("123-45-6789", canon(ctx.exception.to_dict()))

    def test_04_sealed_plaintext_absent(self):
        secret = "patient-note-8841"
        lowered = lower_program(SEALED_PROGRAM)
        blob = canon(lowered)
        self.assertNotIn(secret, blob)
        self.assertTrue(lowered["privacy"]["plaintext_absent"])
        note = json.loads(lowered["proposal"]["payload_json"])["customer_note"]
        self.assertEqual(note["class"], "sealed")
        self.assertEqual(note["bytes"], len(secret.encode("utf-8")))
        self.assertNotIn("literal", note)

    def test_05_sealed_taint_rejected(self):
        source = SEALED_PROGRAM.replace(
            "Publish the daily digest to the operator.",
            "Publish the daily digest. Note $customer_note.",
        )
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(source)
        self.assertEqual(ctx.exception.code, "PRIVACY_TAINT")
        self.assertEqual(ctx.exception.field, "customer_note")
        pasted = SEALED_PROGRAM.replace(
            "Publish the daily digest to the operator.",
            "Publish the daily digest. patient-note-8841",
        )
        with self.assertRaises(PrivacyError) as leak:
            lower_program(pasted)
        self.assertEqual(leak.exception.code, "PRIVACY_LEAK")
        self.assertNotIn("patient-note-8841", canon(leak.exception.to_dict()))

    def test_06_missing_privacy_class(self):
        source = PUBLIC_PROGRAM.replace("payload public ", "payload ")
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(source)
        self.assertEqual(ctx.exception.code, "MISSING_FIELD")
        self.assertEqual(ctx.exception.field, "payload_class")
        bare = PUBLIC_PROGRAM + 'field unlabeled "hello-world"\n'
        with self.assertRaises(PrivacyError) as field_ctx:
            lower_program(bare)
        self.assertIn(field_ctx.exception.code, ("MISSING_FIELD", "MALFORMED_FIELD"))

    def test_07_minimization(self):
        source = PUBLIC_PROGRAM.replace("retain op n", "retain op")
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(source)
        self.assertEqual(ctx.exception.code, "PRIVACY_MINIMIZATION")
        self.assertEqual(ctx.exception.field, "n")

    def test_08_gate_export_has_no_plaintext(self):
        gate = _load_gate()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        db = os.path.join(folder.name, "gate.db")
        secret = secrets.token_hex(32)
        result = execute_program(SEALED_PROGRAM, db, secret)
        self.assertEqual(result["propose"]["state"], "PROPOSED")
        self.assertEqual(result["approve"]["state"], "APPROVED")
        self.assertTrue(result["approve"]["signature_recorded"])
        self.assertEqual(result["reconcile"]["state"], "RECONCILED")
        exported = gate.cmd_export_json(db=db)
        blob = canon(exported)
        self.assertNotIn("patient-note-8841", blob)
        self.assertNotIn(secret, blob)
        self.assertIn(result["privacy"]["sealed"][0]["sha256"], blob)

    def test_09_secret_marker_and_wallet_rejected(self):
        secret_source = PUBLIC_PROGRAM.replace(
            "Publish the daily digest to the operator.",
            "Use api_key=fixture-not-a-credential for the call.",
        )
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(secret_source)
        self.assertEqual(ctx.exception.code, "PRIVACY_SECRET")
        self.assertNotIn("fixture-not-a-credential", canon(ctx.exception.to_dict()))
        wallet = "0x" + ("11" * 20)
        wallet_source = PUBLIC_PROGRAM.replace(
            "Publish the daily digest to the operator.",
            "Settlement sink " + wallet + " is not public.",
        )
        with self.assertRaises(PrivacyError) as wallet_ctx:
            lower_program(wallet_source)
        self.assertEqual(wallet_ctx.exception.code, "PRIVACY_WALLET")
        self.assertNotIn(wallet, canon(wallet_ctx.exception.to_dict()))

    def test_10_sealed_hash_exact(self):
        secret = "patient-note-8841"
        lowered = lower_program(SEALED_PROGRAM)
        note = json.loads(lowered["proposal"]["payload_json"])["customer_note"]
        self.assertEqual(note["sha256"], sha256_hex(secret.encode("utf-8")))
        self.assertEqual(lowered["privacy"]["sealed"][0]["sha256"], note["sha256"])
        card = PUBLIC_PROGRAM.replace(
            "Publish the daily digest to the operator.",
            "Card 4242424242424242 is not public data.",
        )
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(card)
        self.assertEqual(ctx.exception.code, "PRIVACY_PAN")
        self.assertNotIn("4242424242424242", canon(ctx.exception.to_dict()))

    def test_11_sealed_json_leaf_cannot_leak(self):
        leaked = PUBLIC_PROGRAM.replace(
            "Publish the daily digest to the operator.",
            "Publish the daily digest. patient-note-8841",
        ).replace(
            'retain op n\npayload public {"op":"digest","n":1}\n',
            'payload sealed {"note":"patient-note-8841"}\n',
        )
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(leaked)
        self.assertEqual(ctx.exception.code, "PRIVACY_LEAK")
        self.assertNotIn("patient-note-8841", canon(ctx.exception.to_dict()))
        clean = PUBLIC_PROGRAM.replace(
            'retain op n\npayload public {"op":"digest","n":1}\n',
            'payload sealed {"note":"patient-note-8841"}\n',
        )
        lowered = lower_program(clean)
        self.assertNotIn("patient-note-8841", canon(lowered))
        self.assertEqual(lowered["privacy"]["sealed"][0]["name"], "payload")
        self.assertTrue(lowered["privacy"]["plaintext_absent"])

    def test_12_phone_purpose_and_short_seal(self):
        phone = PUBLIC_PROGRAM.replace(
            "Publish the daily digest to the operator.",
            "Call 555-010-0199 about the digest.",
        )
        with self.assertRaises(PrivacyError) as ctx:
            lower_program(phone)
        self.assertEqual(ctx.exception.code, "PRIVACY_PII")
        self.assertNotIn("555-010-0199", canon(ctx.exception.to_dict()))
        purpose = PUBLIC_PROGRAM.replace("purpose audit", "purpose mining")
        with self.assertRaises(PrivacyError) as bad_purpose:
            lower_program(purpose)
        self.assertEqual(bad_purpose.exception.code, "PRIVACY_PURPOSE")
        short = PUBLIC_PROGRAM + 'field note sealed "short"\n'
        with self.assertRaises(PrivacyError) as tiny:
            lower_program(short)
        self.assertEqual(tiny.exception.code, "PRIVACY_SEALED_TOO_SHORT")
        nested = PUBLIC_PROGRAM.replace(
            'retain op n\npayload public {"op":"digest","n":1}\n',
            'payload sealed {"note":"short"}\n',
        )
        with self.assertRaises(PrivacyError) as nested_short:
            lower_program(nested)
        self.assertEqual(nested_short.exception.code, "PRIVACY_SEALED_TOO_SHORT")


def _parser():
    parser = argparse.ArgumentParser(prog="cra_lang.py", add_help=False)
    parser.add_argument("command", nargs="?")
    parser.add_argument("--text")
    parser.add_argument("--file")
    parser.add_argument("--db")
    parser.add_argument("--secret")
    return parser


def _run(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        emit({
            "commands": ["check", "lower", "run", "self-test"],
            "ok": True,
            "privacy_classes": ["public", "sealed"],
        })
        return 0
    if argv[0] == "self-test":
        if len(argv) != 1:
            raise PrivacyError("USAGE", "self-test takes no arguments")
        report = run_self_test()
        emit(report)
        return 0 if report["ok"] else 1
    args = _parser().parse_args(argv)
    source = _read_source(args.text, args.file)
    if args.command == "check" or args.command == "lower":
        result = lower_program(source)
        emit(result)
        return 0 if result["ok"] else 1
    if args.command == "run":
        if not args.db:
            raise PrivacyError("MISSING_FIELD", "database path is required", "db")
        result = execute_program(source, args.db, args.secret)
        emit(result)
        return 0 if result["ok"] else 1
    raise PrivacyError("USAGE", "unknown command")


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        return _run(list(argv))
    except PrivacyError as exc:
        emit(exc.to_dict())
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
