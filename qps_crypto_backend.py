#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-SAEL-1.1-qps-human-gate
# Copyright (c) 2026 Cory Michael Miller. QuickPrompt Solutions™.
# See LICENSE.md. Source-available. Not an open-source license.
"""Enrolled cryptographic backend for QuickPrompt verification.

Public-parameter, fail-closed, stdlib only:

- zk identity: Fiat-Shamir Schnorr proof of knowledge of the enrolled
  discrete log over RFC 3526 2048-bit MODP (Group 14, generator 2).
- zk opening: Pedersen commitment plus a Fiat-Shamir proof of knowledge
  of the opening. The message and blinding stay off the verify path.
- bulletproof: inner-product range proof. Proof size is logarithmic in the
  bit width. No trusted setup. Verification still performs a linear
  number of group operations.
- snark: Groth16 on BN254 for the fixed public circuit ``square``
  (knowledge of w with w^2 = y). Verification is a pairing check.
  The setup trapdoor is not stored. This is not a universal compiler.
- fhe: exponential ElGamal additive circuit, bound to the enrolled key.
  ``fhe_full`` is false. Ciphertext-ciphertext multiplication is rejected.

The sigma protocols and the Bulletproof are honest-verifier arguments in the
random-oracle model. The Groth16 check is a pairing argument for one fixed
circuit, not a SHA-256 preimage proof and not a circuit compiler. The
verification path refuses witnesses, plaintexts, and private scalars.
Prover secrets are read from a file and are never written to the ledger
or to stdout. No network.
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

import qps_snark


GENESIS_HASH = "0" * 64
SCHEME_ZK = "schnorr-fs-rfc3526-2048"
SCHEME_FHE = "exp-elgamal-additive-rfc3526-2048"
SCHEME_OPEN = "pedersen-pok-rfc3526-2048"
SCHEME_RANGE = "pedersen-range-rfc3526-2048"
SCHEME_BULLET = "bulletproof-range-rfc3526-2048"
SCHEME_SNARK = qps_snark.SCHEME
SCHEMES = [SCHEME_BULLET, SCHEME_FHE, SCHEME_OPEN, SCHEME_RANGE, SCHEME_SNARK, SCHEME_ZK]
DOMAIN_ZK = "QPS-ZK-SCHNORR-FS-V1"
DOMAIN_FHE = "QPS-FHE-EXP-ELGAMAL-V1"
DOMAIN_OPEN = "QPS-ZK-PEDERSEN-OPEN-V1"
DOMAIN_BIT = "QPS-ZK-PEDERSEN-BIT-V1"
DOMAIN_BULLET = "QPS-BULLETPROOF-RANGE-V1"
MAX_RANGE_BITS = 8
MAX_BULLET_BITS = 8
SOURCE_ID = "qps-crypto-backend"
MAX_TOKEN_LEN = 512
SCALAR_MAX = 2_147_483_647

# RFC 3526 section 3, 2048-bit MODP Group, id 14. Public parameter, not a secret.
P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
P = int(P_HEX, 16)
Q = (P - 1) // 2
G = 2


def _derive_h():
    """Nothing-up-my-sleeve subgroup element. Its discrete log is not stored."""
    chunks = []
    counter = 0
    while len(chunks) * 32 < 256:
        chunks.append(hashlib.sha256(b"QPS-PEDERSEN-H-V1" + counter.to_bytes(4, "big")).digest())
        counter += 1
    raw = int.from_bytes(b"".join(chunks), "big") % P
    if raw == 0:
        raw = 2
    return pow(raw, 2, P)


H = _derive_h()

FORBIDDEN_KEYS = frozenset({
    "blinding",
    "factors",
    "lambda",
    "message",
    "mu",
    "p_factor",
    "password",
    "plaintext",
    "private_key",
    "q_factor",
    "scalar_secret",
    "secret",
    "witness",
    "x",
})
FORBIDDEN_TOKENS = frozenset({
    "N/A",
    "NA",
    "NIL",
    "NONE",
    "NULL",
    "UNDEFINED",
    "UNKNOWN",
})
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_RE = re.compile(r"^[0-9a-f]+$")


class BackendError(Exception):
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
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def emit(obj):
    sys.stdout.write(canon(obj))
    sys.stdout.write("\n")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def ct_eq(left, right):
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    lb = left.encode("utf-8")
    rb = right.encode("utf-8")
    if len(lb) != len(rb):
        hmac.compare_digest(lb, lb)
        return False
    return hmac.compare_digest(lb, rb)


def _fail(code, message, field=None):
    raise BackendError(code, message, field=field)


def hex_int(number):
    return format(number, "x")


def group_params():
    return {
        "g": G,
        "group": "rfc3526-2048-modp",
        "h_hex": hex_int(H),
        "p_hex": P_HEX.lower(),
        "q_hex": hex_int(Q),
    }


def group_params_hash():
    return sha256_hex(canon(group_params()).encode("utf-8"))


def assert_group():
    if assert_group.done:
        return
    if P.bit_length() != 2048 or P != (2 * Q + 1) or pow(G, Q, P) != 1:
        _fail("PARAMS_INVALID", "RFC 3526 group failed its local self-check", "group")
    if H <= 1 or H == G or pow(H, Q, P) != 1:
        _fail("PARAMS_INVALID", "Pedersen generator is not an independent subgroup element", "group")
    assert_group.done = True


assert_group.done = False


def parse_token(name, value, max_len=MAX_TOKEN_LEN):
    if value is None or (isinstance(value, str) and value.strip() == ""):
        _fail("MISSING_FIELD", "required field is missing or empty", name)
    if not isinstance(value, str) or value != value.strip():
        _fail("MALFORMED_FIELD", "required field is malformed", name)
    if value.upper() in FORBIDDEN_TOKENS:
        _fail("UNKNOWN_VALUE", "UNKNOWN or null-like token is rejected", name)
    if len(value) > max_len:
        _fail("MALFORMED_FIELD", "field exceeds maximum length", name)
    return value


def parse_sha256(name, value):
    if value is None or (isinstance(value, str) and value.strip() == ""):
        _fail("MISSING_FIELD", "required field is missing or empty", name)
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        _fail("MALFORMED_FIELD", "expected lowercase sha256 hex", name)
    return value


def parse_hex_int(name, value, minimum, maximum):
    if value is None or (isinstance(value, str) and value.strip() == ""):
        _fail("MISSING_FIELD", "required field is missing or empty", name)
    if isinstance(value, bool) or isinstance(value, int):
        _fail("MALFORMED_FIELD", "integer field must be lowercase hex", name)
    if not isinstance(value, str) or not HEX_RE.fullmatch(value):
        _fail("MALFORMED_FIELD", "expected lowercase hex", name)
    if len(value) > 1 and value.startswith("0"):
        _fail("MALFORMED_FIELD", "leading zeros are rejected", name)
    number = int(value, 16)
    if number < minimum or number > maximum:
        _fail("MALFORMED_FIELD", "integer is outside the allowed range", name)
    return number


def reject_private_fields(obj, field):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str) or key.strip() == "" or key != key.strip():
                _fail("MALFORMED_FIELD", "object key is malformed", field)
            if key.lower() in FORBIDDEN_KEYS:
                kind = "PLAINTEXT_FORBIDDEN" if key.lower() in {"message", "plaintext"} else "WITNESS_FORBIDDEN"
                _fail(kind, "private field is not accepted on the verification path", key)
            reject_private_fields(value, key)
        return
    if isinstance(obj, list):
        for item in obj:
            reject_private_fields(item, field)
        return
    if obj is None:
        _fail("UNKNOWN_VALUE", "JSON null is rejected", field)
    if isinstance(obj, bool):
        return
    if isinstance(obj, int):
        return
    if isinstance(obj, str):
        if obj.strip().upper() in FORBIDDEN_TOKENS:
            _fail("UNKNOWN_VALUE", "UNKNOWN or null-like token is rejected", field)
        return
    _fail("MALFORMED_FIELD", "unsupported JSON value", field)


def check_hash_fields(obj, field):
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "sealed_sha256" or key.endswith("_sha256"):
                parse_sha256(key, value)
            else:
                check_hash_fields(value, key)
    elif isinstance(obj, list):
        for item in obj:
            check_hash_fields(item, field)


def parse_statement(value):
    if isinstance(value, str):
        if value.strip() == "":
            _fail("MISSING_FIELD", "statement is empty", "statement")
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            _fail("MALFORMED_FIELD", "statement JSON is malformed", "statement")
    if not isinstance(value, dict) or not value:
        _fail("MISSING_FIELD", "statement must be a non-empty object", "statement")
    reject_private_fields(value, "statement")
    check_hash_fields(value, "statement")
    return value


def public_key_from_scalar(scalar):
    if isinstance(scalar, bool) or not isinstance(scalar, int):
        _fail("MALFORMED_FIELD", "scalar is malformed", "secret")
    if not 1 <= scalar < Q:
        _fail("MALFORMED_FIELD", "scalar is outside the subgroup", "secret")
    return pow(G, scalar, P)


def parse_public_key(value):
    number = parse_hex_int("public_key", value, 2, P - 2)
    if pow(number, Q, P) != 1:
        _fail("PUBLIC_KEY_INVALID", "public key is not in the subgroup", "public_key")
    return number


def _challenge(domain, backend_id, statement, public_y, commitment):
    material = canon({
        "R": hex_int(commitment),
        "Y": hex_int(public_y),
        "backend_id": backend_id,
        "domain": domain,
        "params_hash": group_params_hash(),
        "statement_hash": sha256_hex(canon(statement).encode("utf-8")),
    })
    challenge = int(sha256_hex(material.encode("utf-8")), 16) % Q
    if challenge == 0:
        _fail("PROOF_INVALID", "Fiat-Shamir challenge collapsed", "proof")
    return challenge


def prove_schnorr(scalar, statement, backend_id):
    assert_group()
    backend_id = parse_token("backend_id", backend_id)
    statement = parse_statement(statement)
    public_y = public_key_from_scalar(scalar)
    for _ in range(8):
        nonce = secrets.randbelow(Q - 1) + 1
        commitment = pow(G, nonce, P)
        try:
            challenge = _challenge(DOMAIN_ZK, backend_id, statement, public_y, commitment)
        except BackendError:
            continue
        response = (nonce + challenge * scalar) % Q
        return {
            "R": hex_int(commitment),
            "Y": hex_int(public_y),
            "s": hex_int(response),
            "scheme": SCHEME_ZK,
        }
    _fail("PROOF_INVALID", "prover could not derive a challenge", "proof")


def verify_schnorr(public_y, statement, proof, backend_id):
    """Public verification. The discrete log is not an input."""
    assert_group()
    backend_id = parse_token("backend_id", backend_id)
    statement = parse_statement(statement)
    reject_private_fields(proof, "proof")
    if not isinstance(proof, dict):
        _fail("MALFORMED_FIELD", "proof must be an object", "proof")
    if proof.get("scheme") != SCHEME_ZK:
        _fail("SCHEME_MISMATCH", "proof scheme is not the enrolled Schnorr scheme", "scheme")
    allowed = {"R", "Y", "s", "scheme"}
    if set(proof) - allowed:
        _fail("MALFORMED_FIELD", "proof contains an unknown field", "proof")
    commitment = parse_hex_int("R", proof.get("R"), 1, P - 1)
    response = parse_hex_int("s", proof.get("s"), 0, Q - 1)
    if "Y" in proof:
        claimed = parse_public_key(proof["Y"])
        if claimed != public_y:
            _fail("KEY_MISMATCH", "proof key does not match the enrolled key", "public_key")
    if pow(commitment, Q, P) != 1:
        _fail("PROOF_INVALID", "commitment is outside the subgroup", "R")
    challenge = _challenge(DOMAIN_ZK, backend_id, statement, public_y, commitment)
    left = pow(G, response, P)
    right = (commitment * pow(public_y, challenge, P)) % P
    if left != right:
        _fail("PROOF_INVALID", "Schnorr equation failed", "proof")
    statement_hash = sha256_hex(canon(statement).encode("utf-8"))
    proof_hash = sha256_hex(canon({
        "R": hex_int(commitment),
        "s": hex_int(response),
        "scheme": SCHEME_ZK,
    }).encode("utf-8"))
    return {
        "backend_id": backend_id,
        "family": "zk",
        "fhe_full": False,
        "ok": True,
        "proof_hash": proof_hash,
        "scheme": SCHEME_ZK,
        "statement_hash": statement_hash,
        "verified": True,
        "witness_present": False,
    }


def _normalize_ciphertext(value, field):
    if not isinstance(value, dict):
        _fail("MALFORMED_FIELD", "ciphertext must be an object", field)
    reject_private_fields(value, field)
    if set(value) != {"c1", "c2"}:
        _fail("MALFORMED_FIELD", "ciphertext must contain only c1 and c2", field)
    c1 = parse_hex_int(field + ".c1", value["c1"], 2, P - 2)
    c2 = parse_hex_int(field + ".c2", value["c2"], 1, P - 1)
    if pow(c1, Q, P) != 1 or pow(c2, Q, P) != 1:
        _fail("CIPHERTEXT_INVALID", "ciphertext is outside the subgroup", field)
    return {"c1": hex_int(c1), "c2": hex_int(c2)}


def encrypt_elgamal(public_y, message, nonce=None):
    """Holder-side encryption. Not used by verify."""
    assert_group()
    if isinstance(message, bool) or not isinstance(message, int) or message < 0 or message >= Q:
        _fail("MALFORMED_FIELD", "message is outside the group", "message")
    if nonce is None:
        nonce = secrets.randbelow(Q - 1) + 1
    if isinstance(nonce, bool) or not isinstance(nonce, int) or not 1 <= nonce < Q:
        _fail("MALFORMED_FIELD", "encryption nonce is malformed", "nonce")
    c1 = pow(G, nonce, P)
    c2 = (pow(public_y, nonce, P) * pow(G, message, P)) % P
    return {"c1": hex_int(c1), "c2": hex_int(c2)}


def decrypt_elgamal(scalar, ciphertext, bound=64):
    """Holder-side decryption for small messages. Not a verification API."""
    public_y = public_key_from_scalar(scalar)
    point = _normalize_ciphertext(ciphertext, "ciphertext")
    c1 = int(point["c1"], 16)
    c2 = int(point["c2"], 16)
    shared = pow(c1, scalar, P)
    gram = (c2 * pow(shared, P - 2, P)) % P
    acc = 1
    for message in range(bound + 1):
        if acc == gram:
            return message
        acc = (acc * G) % P
    _fail("DECRYPT_FAILED", "message is outside the holder search bound", "message")


def _combine(left, right, field):
    a = _normalize_ciphertext(left, field)
    b = _normalize_ciphertext(right, field)
    c1 = (int(a["c1"], 16) * int(b["c1"], 16)) % P
    c2 = (int(a["c2"], 16) * int(b["c2"], 16)) % P
    return _normalize_ciphertext({"c1": hex_int(c1), "c2": hex_int(c2)}, field)


def _scale(point, scalar, field):
    if isinstance(scalar, bool) or not isinstance(scalar, int):
        _fail("MALFORMED_FIELD", "public scalar is malformed", field)
    if scalar < 0 or scalar > SCALAR_MAX:
        _fail("MALFORMED_FIELD", "public scalar is outside the allowed range", field)
    norm = _normalize_ciphertext(point, field)
    c1 = pow(int(norm["c1"], 16), scalar, P)
    c2 = pow(int(norm["c2"], 16), scalar, P)
    if c1 == 1:
        _fail("CIPHERTEXT_INVALID", "scaled ciphertext lost its randomness", field)
    return _normalize_ciphertext({"c1": hex_int(c1), "c2": hex_int(c2)}, field)


def normalize_circuit(circuit):
    if isinstance(circuit, str):
        if circuit.strip() == "":
            _fail("MISSING_FIELD", "circuit is empty", "circuit")
        try:
            circuit = json.loads(circuit)
        except json.JSONDecodeError:
            _fail("MALFORMED_FIELD", "circuit JSON is malformed", "circuit")
    if not isinstance(circuit, dict):
        _fail("MALFORMED_FIELD", "circuit must be an object", "circuit")
    reject_private_fields(circuit, "circuit")
    allowed = {"expect", "gates", "inputs"}
    if set(circuit) != allowed:
        _fail("MALFORMED_FIELD", "circuit fields are malformed", "circuit")
    inputs = circuit["inputs"]
    gates = circuit["gates"]
    expect = circuit["expect"]
    if not isinstance(inputs, dict) or not inputs:
        _fail("MISSING_FIELD", "circuit inputs are missing", "inputs")
    if not isinstance(gates, list) or not gates:
        _fail("MISSING_FIELD", "circuit gates are missing", "gates")
    normalized_inputs = {}
    for name in sorted(inputs):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            _fail("MALFORMED_FIELD", "wire name is malformed", "inputs")
        normalized_inputs[name] = _normalize_ciphertext(inputs[name], name)
    wires = set(normalized_inputs)
    normalized_gates = []
    for index, gate in enumerate(gates):
        if not isinstance(gate, dict):
            _fail("MALFORMED_FIELD", "gate must be an object", "gates")
        op = gate.get("op")
        out = gate.get("out")
        if not isinstance(out, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", out):
            _fail("MALFORMED_FIELD", "gate output wire is malformed", "out")
        if out in wires:
            _fail("MALFORMED_FIELD", "gate output wire is already defined", out)
        if op == "add":
            if set(gate) != {"left", "op", "out", "right"}:
                _fail("MALFORMED_FIELD", "add gate fields are malformed", "gates")
            left = gate["left"]
            right = gate["right"]
            if left not in wires or right not in wires:
                _fail("MISSING_FIELD", "add gate names an unknown wire", "gates")
            normalized_gates.append({"left": left, "op": "add", "out": out, "right": right})
        elif op == "mul_plain":
            if set(gate) != {"op", "out", "scalar", "wire"}:
                _fail("MALFORMED_FIELD", "mul_plain gate fields are malformed", "gates")
            if gate["wire"] not in wires:
                _fail("MISSING_FIELD", "mul_plain names an unknown wire", "wire")
            scalar = gate["scalar"]
            if isinstance(scalar, bool) or not isinstance(scalar, int):
                _fail("MALFORMED_FIELD", "public scalar is malformed", "scalar")
            if scalar < 0 or scalar > SCALAR_MAX:
                _fail("MALFORMED_FIELD", "public scalar is outside the allowed range", "scalar")
            normalized_gates.append({
                "op": "mul_plain",
                "out": out,
                "scalar": scalar,
                "wire": gate["wire"],
            })
        elif op == "mul_cipher":
            _fail(
                "UNSUPPORTED_GATE",
                "ciphertext-ciphertext multiplication is not enrolled",
                "op",
            )
        else:
            _fail("UNSUPPORTED_GATE", "gate is not enrolled", "op")
        wires.add(out)
    if not isinstance(expect, dict) or set(expect) != {"c1", "c2", "wire"}:
        _fail("MALFORMED_FIELD", "expect must name a wire and ciphertext", "expect")
    if expect["wire"] not in wires:
        _fail("MISSING_FIELD", "expect names an unknown wire", "expect")
    expected = _normalize_ciphertext(
        {"c1": expect["c1"], "c2": expect["c2"]},
        "expect",
    )
    return {
        "expect": {"c1": expected["c1"], "c2": expected["c2"], "wire": expect["wire"]},
        "gates": normalized_gates,
        "inputs": normalized_inputs,
    }


def eval_circuit(circuit):
    normal = normalize_circuit(circuit)
    wires = {name: value for name, value in normal["inputs"].items()}
    for gate in normal["gates"]:
        if gate["op"] == "add":
            wires[gate["out"]] = _combine(wires[gate["left"]], wires[gate["right"]], gate["out"])
        else:
            wires[gate["out"]] = _scale(wires[gate["wire"]], gate["scalar"], gate["out"])
    return wires[normal["expect"]["wire"]]


def circuit_statement(backend_id, circuit):
    normal = normalize_circuit(circuit)
    return {
        "backend_id": backend_id,
        "circuit_hash": sha256_hex(canon({
            "expect": normal["expect"],
            "gates": normal["gates"],
            "inputs": normal["inputs"],
        }).encode("utf-8")),
        "domain": DOMAIN_FHE,
        "params_hash": group_params_hash(),
        "scheme": SCHEME_FHE,
    }


def prove_fhe(scalar, backend_id, circuit):
    statement = circuit_statement(backend_id, circuit)
    proof = prove_schnorr(scalar, statement, backend_id)
    return {"proof": proof, "statement_hash": sha256_hex(canon(statement).encode("utf-8"))}


def verify_fhe(public_y, backend_id, circuit, proof):
    assert_group()
    backend_id = parse_token("backend_id", backend_id)
    normal = normalize_circuit(circuit)
    produced = eval_circuit(normal)
    if produced["c1"] != normal["expect"]["c1"] or produced["c2"] != normal["expect"]["c2"]:
        _fail("CIRCUIT_MISMATCH", "homomorphic evaluation does not match expect", "expect")
    statement = circuit_statement(backend_id, normal)
    checked = verify_schnorr(public_y, statement, proof, backend_id)
    return {
        "additive": True,
        "backend_id": backend_id,
        "ciphertext_mul": False,
        "family": "fhe",
        "fhe_full": False,
        "ok": True,
        "proof_hash": checked["proof_hash"],
        "scheme": SCHEME_FHE,
        "statement_hash": checked["statement_hash"],
        "verified": True,
        "witness_present": False,
    }


def pedersen_commit(message, blinding):
    assert_group()
    if isinstance(message, bool) or not isinstance(message, int) or not 0 <= message < Q:
        _fail("MALFORMED_FIELD", "committed integer is outside the subgroup", "message")
    if isinstance(blinding, bool) or not isinstance(blinding, int) or not 1 <= blinding < Q:
        _fail("MALFORMED_FIELD", "blinding is outside the subgroup", "blinding")
    return (pow(G, message, P) * pow(H, blinding, P)) % P


def _modinv(number, modulus):
    try:
        return pow(number, -1, modulus)
    except ValueError:
        _fail("PARAMS_INVALID", "modular inverse does not exist", "group")


def _challenge_open(backend_id, statement, commitment, announcement):
    material = canon({
        "A": hex_int(announcement),
        "C": hex_int(commitment),
        "backend_id": backend_id,
        "domain": DOMAIN_OPEN,
        "params_hash": group_params_hash(),
        "statement_hash": sha256_hex(canon(statement).encode("utf-8")),
    })
    challenge = int(sha256_hex(material.encode("utf-8")), 16) % Q
    if challenge == 0:
        _fail("PROOF_INVALID", "Fiat-Shamir challenge collapsed", "proof")
    return challenge


def prove_opening(message, blinding, statement, backend_id):
    """Prove knowledge of an opening. The returned proof does not contain it."""
    backend_id = parse_token("backend_id", backend_id)
    statement = parse_statement(statement)
    commitment = pedersen_commit(message, blinding)
    for _ in range(8):
        mask_m = secrets.randbelow(Q - 1) + 1
        mask_r = secrets.randbelow(Q - 1) + 1
        announcement = (pow(G, mask_m, P) * pow(H, mask_r, P)) % P
        try:
            challenge = _challenge_open(backend_id, statement, commitment, announcement)
        except BackendError:
            continue
        return {
            "A": hex_int(announcement),
            "C": hex_int(commitment),
            "s_m": hex_int((mask_m + challenge * message) % Q),
            "s_r": hex_int((mask_r + challenge * blinding) % Q),
            "scheme": SCHEME_OPEN,
        }
    _fail("PROOF_INVALID", "prover could not derive a challenge", "proof")


def _parse_commitment(value, field):
    number = parse_hex_int(field, value, 1, P - 1)
    if pow(number, Q, P) != 1:
        _fail("COMMITMENT_INVALID", "commitment is outside the subgroup", field)
    return number


def verify_opening(statement, commitment, proof, backend_id):
    """Public verification. The opening is not an input."""
    assert_group()
    backend_id = parse_token("backend_id", backend_id)
    statement = parse_statement(statement)
    if isinstance(commitment, str):
        commitment = _parse_commitment(commitment, "commitment")
    elif isinstance(commitment, int) and not isinstance(commitment, bool):
        if not 1 <= commitment < P or pow(commitment, Q, P) != 1:
            _fail("COMMITMENT_INVALID", "commitment is outside the subgroup", "commitment")
    else:
        _fail("MALFORMED_FIELD", "commitment is malformed", "commitment")
    reject_private_fields(proof, "proof")
    if not isinstance(proof, dict) or set(proof) != {"A", "C", "s_m", "s_r", "scheme"}:
        _fail("MALFORMED_FIELD", "opening proof fields are malformed", "proof")
    if proof.get("scheme") != SCHEME_OPEN:
        _fail("SCHEME_MISMATCH", "proof scheme is not the enrolled Pedersen opening", "scheme")
    claimed = _parse_commitment(proof["C"], "C")
    if claimed != commitment:
        _fail("COMMITMENT_MISMATCH", "proof commitment does not match the public commitment", "C")
    announcement = _parse_commitment(proof["A"], "A")
    response_m = parse_hex_int("s_m", proof["s_m"], 0, Q - 1)
    response_r = parse_hex_int("s_r", proof["s_r"], 0, Q - 1)
    challenge = _challenge_open(backend_id, statement, commitment, announcement)
    left = (pow(G, response_m, P) * pow(H, response_r, P)) % P
    right = (announcement * pow(commitment, challenge, P)) % P
    if left != right:
        _fail("PROOF_INVALID", "Pedersen opening equation failed", "proof")
    statement_hash = sha256_hex(canon(statement).encode("utf-8"))
    proof_hash = sha256_hex(canon({
        "A": hex_int(announcement),
        "C": hex_int(commitment),
        "s_m": hex_int(response_m),
        "s_r": hex_int(response_r),
        "scheme": SCHEME_OPEN,
    }).encode("utf-8"))
    return {
        "backend_id": backend_id,
        "commitment": hex_int(commitment),
        "family": "zk",
        "fhe_full": False,
        "ok": True,
        "proof_hash": proof_hash,
        "scheme": SCHEME_OPEN,
        "statement_hash": statement_hash,
        "verified": True,
        "witness_present": False,
    }


def _challenge_bit(backend_id, statement, parent, bit_commitment, index, bits, left_a, right_a):
    material = canon({
        "A0": hex_int(left_a),
        "A1": hex_int(right_a),
        "C": hex_int(parent),
        "Ci": hex_int(bit_commitment),
        "backend_id": backend_id,
        "bit_index": index,
        "bits": bits,
        "domain": DOMAIN_BIT,
        "params_hash": group_params_hash(),
        "statement_hash": sha256_hex(canon(statement).encode("utf-8")),
    })
    challenge = int(sha256_hex(material.encode("utf-8")), 16) % Q
    if challenge == 0:
        _fail("PROOF_INVALID", "Fiat-Shamir challenge collapsed", "proof")
    return challenge


def _simulate_bit(side, bit_commitment, challenge, response):
    base = bit_commitment if side == 0 else (bit_commitment * pow(G, P - 2, P)) % P
    hidden = pow(base, challenge, P)
    return (pow(H, response, P) * pow(hidden, P - 2, P)) % P


def _prove_bit(bit, blinding, bit_commitment, parent, index, bits, statement, backend_id):
    if bit not in (0, 1):
        _fail("MALFORMED_FIELD", "bit is not 0 or 1", "bit")
    for _ in range(8):
        sim_challenge = secrets.randbelow(Q - 1) + 1
        sim_response = secrets.randbelow(Q)
        sim_side = 1 - bit
        sim_a = _simulate_bit(sim_side, bit_commitment, sim_challenge, sim_response)
        mask = secrets.randbelow(Q - 1) + 1
        real_a = pow(H, mask, P)
        left_a = real_a if bit == 0 else sim_a
        right_a = sim_a if bit == 0 else real_a
        try:
            challenge = _challenge_bit(
                backend_id, statement, parent, bit_commitment, index, bits, left_a, right_a
            )
        except BackendError:
            continue
        real_challenge = (challenge - sim_challenge) % Q
        if real_challenge == 0:
            continue
        real_response = (mask + real_challenge * blinding) % Q
        if bit == 0:
            c0, c1 = real_challenge, sim_challenge
            s0, s1 = real_response, sim_response
        else:
            c0, c1 = sim_challenge, real_challenge
            s0, s1 = sim_response, real_response
        return {
            "A0": hex_int(left_a),
            "A1": hex_int(right_a),
            "c0": hex_int(c0),
            "c1": hex_int(c1),
            "s0": hex_int(s0),
            "s1": hex_int(s1),
        }
    _fail("PROOF_INVALID", "prover could not derive a bit challenge", "proof")


def _verify_bit(proof, bit_commitment, parent, index, bits, statement, backend_id):
    reject_private_fields(proof, "or_proofs")
    if not isinstance(proof, dict) or set(proof) != {"A0", "A1", "c0", "c1", "s0", "s1"}:
        _fail("MALFORMED_FIELD", "bit proof fields are malformed", "or_proofs")
    left_a = _parse_commitment(proof["A0"], "A0")
    right_a = _parse_commitment(proof["A1"], "A1")
    c0 = parse_hex_int("c0", proof["c0"], 1, Q - 1)
    c1 = parse_hex_int("c1", proof["c1"], 1, Q - 1)
    s0 = parse_hex_int("s0", proof["s0"], 0, Q - 1)
    s1 = parse_hex_int("s1", proof["s1"], 0, Q - 1)
    challenge = _challenge_bit(
        backend_id, statement, parent, bit_commitment, index, bits, left_a, right_a
    )
    if (c0 + c1) % Q != challenge:
        _fail("PROOF_INVALID", "bit challenges do not sum to the transcript", "or_proofs")
    base1 = (bit_commitment * pow(G, P - 2, P)) % P
    left0 = pow(H, s0, P)
    right0 = (left_a * pow(bit_commitment, c0, P)) % P
    left1 = pow(H, s1, P)
    right1 = (right_a * pow(base1, c1, P)) % P
    if left0 != right0 or left1 != right1:
        _fail("PROOF_INVALID", "bit proof equation failed", "or_proofs")


def prove_range(message, blinding, bits, statement, backend_id):
    """Prove message is in 0..2^bits-1. The proof does not contain the message."""
    backend_id = parse_token("backend_id", backend_id)
    statement = parse_statement(statement)
    if isinstance(bits, bool) or not isinstance(bits, int) or not 1 <= bits <= MAX_RANGE_BITS:
        _fail("MALFORMED_FIELD", "range bit length is outside 1..8", "bits")
    if isinstance(message, bool) or not isinstance(message, int) or message < 0 or message >= (1 << bits):
        _fail("MALFORMED_FIELD", "message is outside the declared range", "message")
    parent = pedersen_commit(message, blinding)
    for _attempt in range(8):
        masks = []
        weighted = 0
        for index in range(bits - 1):
            mask = secrets.randbelow(Q - 1) + 1
            masks.append(mask)
            weighted = (weighted + mask * (1 << index)) % Q
        last = ((blinding - weighted) % Q) * _modinv(1 << (bits - 1), Q) % Q
        if last == 0:
            continue
        masks.append(last)
        commitments = []
        bit_values = []
        for index in range(bits):
            bit = (message >> index) & 1
            bit_values.append(bit)
            commitments.append(pedersen_commit(bit, masks[index]))
        combined = 1
        for index, commitment in enumerate(commitments):
            combined = (combined * pow(commitment, 1 << index, P)) % P
        if combined != parent:
            continue
        or_proofs = []
        failed = False
        for index in range(bits):
            try:
                or_proofs.append(_prove_bit(
                    bit_values[index],
                    masks[index],
                    commitments[index],
                    parent,
                    index,
                    bits,
                    statement,
                    backend_id,
                ))
            except BackendError:
                failed = True
                break
        if failed:
            continue
        return {
            "C": hex_int(parent),
            "bit_commitments": [hex_int(item) for item in commitments],
            "bits": bits,
            "or_proofs": or_proofs,
            "scheme": SCHEME_RANGE,
        }
    _fail("PROOF_INVALID", "prover could not build a range proof", "proof")


def verify_range(statement, commitment, proof, backend_id):
    """Check a range proof. The committed integer is not an input."""
    assert_group()
    backend_id = parse_token("backend_id", backend_id)
    statement = parse_statement(statement)
    if isinstance(commitment, str):
        commitment = _parse_commitment(commitment, "commitment")
    elif not isinstance(commitment, int) or isinstance(commitment, bool):
        _fail("MALFORMED_FIELD", "commitment is malformed", "commitment")
    reject_private_fields(proof, "proof")
    if not isinstance(proof, dict) or set(proof) != {"C", "bit_commitments", "bits", "or_proofs", "scheme"}:
        _fail("MALFORMED_FIELD", "range proof fields are malformed", "proof")
    if proof.get("scheme") != SCHEME_RANGE:
        _fail("SCHEME_MISMATCH", "proof scheme is not the enrolled range proof", "scheme")
    bits = proof.get("bits")
    if isinstance(bits, bool) or not isinstance(bits, int) or not 1 <= bits <= MAX_RANGE_BITS:
        _fail("MALFORMED_FIELD", "range bit length is outside 1..8", "bits")
    claimed = _parse_commitment(proof["C"], "C")
    if claimed != commitment:
        _fail("COMMITMENT_MISMATCH", "proof commitment does not match the public commitment", "C")
    raw_commitments = proof["bit_commitments"]
    or_proofs = proof["or_proofs"]
    if not isinstance(raw_commitments, list) or not isinstance(or_proofs, list):
        _fail("MALFORMED_FIELD", "range proof lists are malformed", "bit_commitments")
    if len(raw_commitments) != bits or len(or_proofs) != bits:
        _fail("MALFORMED_FIELD", "range proof length does not match bits", "bits")
    bit_commitments = [_parse_commitment(item, "bit_commitments") for item in raw_commitments]
    combined = 1
    for index, item in enumerate(bit_commitments):
        combined = (combined * pow(item, 1 << index, P)) % P
    if combined != commitment:
        _fail("RANGE_MISMATCH", "bit commitments do not open to the parent commitment", "bit_commitments")
    for index in range(bits):
        _verify_bit(
            or_proofs[index],
            bit_commitments[index],
            commitment,
            index,
            bits,
            statement,
            backend_id,
        )
    statement_hash = sha256_hex(canon(statement).encode("utf-8"))
    proof_hash = sha256_hex(canon({
        "C": hex_int(commitment),
        "bit_commitments": [hex_int(item) for item in bit_commitments],
        "bits": bits,
        "or_proofs": or_proofs,
        "scheme": SCHEME_RANGE,
    }).encode("utf-8"))
    return {
        "backend_id": backend_id,
        "bits": bits,
        "commitment": hex_int(commitment),
        "family": "zk",
        "fhe_full": False,
        "ok": True,
        "proof_hash": proof_hash,
        "range": [0, (1 << bits) - 1],
        "scheme": SCHEME_RANGE,
        "statement_hash": statement_hash,
        "verified": True,
        "witness_present": False,
    }


def _nums_element(label):
    """Hash-to-subgroup element. The discrete log is not known and not stored."""
    chunks = []
    counter = 0
    while len(chunks) * 32 < 256:
        chunks.append(hashlib.sha256(label + counter.to_bytes(4, "big")).digest())
        counter += 1
    raw = int.from_bytes(b"".join(chunks), "big") % P
    if raw == 0:
        raw = 2
    element = pow(raw, 2, P)
    if element <= 1:
        _fail("PARAMS_INVALID", "generator derivation failed", "group")
    return element


BULLET_Q_POINT = _nums_element(b"QPS-BULLETPROOF-Q-V1")


def _bullet_generators(bits):
    gs = [_nums_element("QPS-BP-G-{0}".format(index).encode("ascii")) for index in range(bits)]
    hs = [_nums_element("QPS-BP-H-{0}".format(index).encode("ascii")) for index in range(bits)]
    return gs, hs


def _multi_exp(bases, scalars):
    if len(bases) != len(scalars):
        _fail("MALFORMED_FIELD", "multi-exponent lengths differ", "proof")
    acc = 1
    for base, scalar in zip(bases, scalars):
        exp = scalar % Q
        if exp == 0:
            continue
        acc = acc * pow(base, exp, P) % P
    return acc


def _inner(left, right):
    acc = 0
    for a, b in zip(left, right):
        acc = (acc + (a % Q) * (b % Q)) % Q
    return acc


def _fold_scalars(values, factor):
    half = len(values) // 2
    inverse = _modinv(factor, Q)
    return [(values[i] * factor + values[i + half] * inverse) % Q for i in range(half)]


def _fold_points(points, factor):
    half = len(points) // 2
    inverse = _modinv(factor, Q)
    return [
        (pow(points[i], factor, P) * pow(points[i + half], inverse, P)) % P
        for i in range(half)
    ]


class _Transcript(object):
    def __init__(self):
        self.state = hashlib.sha256(DOMAIN_BULLET.encode("ascii")).digest()

    def absorb(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.state = hashlib.sha256(self.state + data).digest()

    def absorb_int(self, number):
        self.absorb(int(number).to_bytes(256, "big"))

    def challenge(self):
        self.state = hashlib.sha256(self.state + b"\x01").digest()
        value = int.from_bytes(self.state, "big") % Q
        if value == 0:
            value = 1
        return value


def _bullet_transcript(backend_id, statement, bits, commitment):
    transcript = _Transcript()
    transcript.absorb(group_params_hash())
    transcript.absorb(backend_id)
    transcript.absorb(sha256_hex(canon(statement).encode("utf-8")))
    transcript.absorb_int(bits)
    transcript.absorb_int(commitment)
    return transcript


def _require_power_of_two(bits):
    if isinstance(bits, bool) or not isinstance(bits, int) or bits < 1 or bits > MAX_BULLET_BITS:
        _fail("MALFORMED_FIELD", "bulletproof bit length is outside 1..8", "bits")
    if bits & (bits - 1):
        _fail("MALFORMED_FIELD", "bulletproof bit length must be a power of two", "bits")
    return bits


def prove_bulletproof(value, blinding, bits, statement, backend_id):
    """Bulletproof that value is in 0..2^bits-1. No trusted setup. Value is not in the proof."""
    assert_group()
    backend_id = parse_token("backend_id", backend_id)
    statement = parse_statement(statement)
    bits = _require_power_of_two(bits)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= (1 << bits):
        _fail("MALFORMED_FIELD", "value is outside the declared range", "value")
    if isinstance(blinding, bool) or not isinstance(blinding, int) or not 1 <= blinding < Q:
        _fail("MALFORMED_FIELD", "blinding is outside the subgroup", "blinding")
    commitment = pedersen_commit(value, blinding)
    gs, hs = _bullet_generators(bits)
    a_l = [((value >> index) & 1) for index in range(bits)]
    a_r = [(bit - 1) % Q for bit in a_l]
    s_l = [secrets.randbelow(Q - 1) + 1 for _ in range(bits)]
    s_r = [secrets.randbelow(Q - 1) + 1 for _ in range(bits)]
    alpha = secrets.randbelow(Q - 1) + 1
    rho = secrets.randbelow(Q - 1) + 1
    big_a = _multi_exp(gs + hs + [H], a_l + a_r + [alpha])
    big_s = _multi_exp(gs + hs + [H], s_l + s_r + [rho])
    transcript = _bullet_transcript(backend_id, statement, bits, commitment)
    transcript.absorb_int(big_a)
    transcript.absorb_int(big_s)
    y = transcript.challenge()
    z = transcript.challenge()
    y_pows = []
    acc = 1
    for _ in range(bits):
        y_pows.append(acc)
        acc = acc * y % Q
    two_pows = [pow(2, index, Q) for index in range(bits)]
    z2 = pow(z, 2, Q)
    l0 = [(a_l[i] - z) % Q for i in range(bits)]
    r0 = [(y_pows[i] * ((a_r[i] + z) % Q) + z2 * two_pows[i]) % Q for i in range(bits)]
    r1 = [(y_pows[i] * s_r[i]) % Q for i in range(bits)]
    t0 = _inner(l0, r0)
    t1 = (_inner(l0, r1) + _inner(s_l, r0)) % Q
    t2 = _inner(s_l, r1)
    delta = ((z - z2) * sum(y_pows) - pow(z, 3, Q) * sum(two_pows)) % Q
    if t0 != (z2 * value + delta) % Q:
        _fail("PROOF_INVALID", "bulletproof constant term does not bind the value", "proof")
    tau1 = secrets.randbelow(Q - 1) + 1
    tau2 = secrets.randbelow(Q - 1) + 1
    t_1 = (pow(G, t1, P) * pow(H, tau1, P)) % P
    t_2 = (pow(G, t2, P) * pow(H, tau2, P)) % P
    transcript.absorb_int(t_1)
    transcript.absorb_int(t_2)
    x = transcript.challenge()
    l_vec = [(l0[i] + s_l[i] * x) % Q for i in range(bits)]
    r_vec = [(r0[i] + r1[i] * x) % Q for i in range(bits)]
    t_hat = _inner(l_vec, r_vec)
    tau = (z2 * blinding + tau1 * x + tau2 * pow(x, 2, Q)) % Q
    mu = (alpha + rho * x) % Q
    y_inv = []
    inv_acc = 1
    y_inverse = _modinv(y, Q)
    for _ in range(bits):
        y_inv.append(inv_acc)
        inv_acc = inv_acc * y_inverse % Q
    h_prime = [pow(hs[i], y_inv[i], P) for i in range(bits)]
    right_scalars = [(z * y_pows[i] + z2 * two_pows[i]) % Q for i in range(bits)]
    commit_p = _multi_exp(
        [H, big_a, big_s] + gs + h_prime,
        [(-mu) % Q, 1, x] + [(-z) % Q] * bits + right_scalars,
    )
    p_full = commit_p * pow(BULLET_Q_POINT, t_hat, P) % P
    transcript.absorb_int(t_hat)
    transcript.absorb_int(tau)
    transcript.absorb_int(mu)
    left_points = list(gs)
    right_points = list(h_prime)
    left = list(l_vec)
    right = list(r_vec)
    point = p_full
    big_l = []
    big_r = []
    while len(left) > 1:
        half = len(left) // 2
        ell = _multi_exp(
            left_points[half:] + right_points[:half] + [BULLET_Q_POINT],
            left[:half] + right[half:] + [_inner(left[:half], right[half:])],
        )
        arr = _multi_exp(
            left_points[:half] + right_points[half:] + [BULLET_Q_POINT],
            left[half:] + right[:half] + [_inner(left[half:], right[:half])],
        )
        big_l.append(ell)
        big_r.append(arr)
        transcript.absorb_int(ell)
        transcript.absorb_int(arr)
        challenge = transcript.challenge()
        inverse = _modinv(challenge, Q)
        challenge_sq = pow(challenge, 2, Q)
        inverse_sq = pow(inverse, 2, Q)
        point = _multi_exp([ell, point, arr], [challenge_sq, 1, inverse_sq])
        left = _fold_scalars(left, challenge)
        right = _fold_scalars(right, inverse)
        left_points = _fold_points(left_points, inverse)
        right_points = _fold_points(right_points, challenge)
    return {
        "A": hex_int(big_a),
        "L": [hex_int(item) for item in big_l],
        "R": [hex_int(item) for item in big_r],
        "S": hex_int(big_s),
        "T1": hex_int(t_1),
        "T2": hex_int(t_2),
        "V": hex_int(commitment),
        "a": hex_int(left[0]),
        "b": hex_int(right[0]),
        "bits": bits,
        "mu_x": hex_int(mu),
        "scheme": SCHEME_BULLET,
        "t": hex_int(t_hat),
        "tau": hex_int(tau),
    }


def _parse_point(value, field):
    number = parse_hex_int(field, value, 1, P - 1)
    if pow(number, Q, P) != 1:
        _fail("COMMITMENT_INVALID", "proof element is outside the subgroup", field)
    return number


def verify_bulletproof(statement, commitment, proof, backend_id):
    """Verify a Bulletproof. The committed integer is not an input."""
    assert_group()
    backend_id = parse_token("backend_id", backend_id)
    statement = parse_statement(statement)
    if isinstance(commitment, str):
        commitment = _parse_point(commitment, "commitment")
    elif not isinstance(commitment, int) or isinstance(commitment, bool):
        _fail("MALFORMED_FIELD", "commitment is malformed", "commitment")
    elif pow(commitment, Q, P) != 1:
        _fail("COMMITMENT_INVALID", "commitment is outside the subgroup", "commitment")
    reject_private_fields(proof, "proof")
    expected = {"A", "L", "R", "S", "T1", "T2", "V", "a", "b", "bits", "mu_x", "scheme", "t", "tau"}
    if not isinstance(proof, dict) or set(proof) != expected:
        _fail("MALFORMED_FIELD", "bulletproof fields are malformed", "proof")
    if proof.get("scheme") != SCHEME_BULLET:
        _fail("SCHEME_MISMATCH", "proof scheme is not the enrolled Bulletproof", "scheme")
    bits = _require_power_of_two(proof.get("bits"))
    claimed = _parse_point(proof["V"], "V")
    if claimed != commitment:
        _fail("COMMITMENT_MISMATCH", "proof commitment does not match the public commitment", "V")
    if not isinstance(proof["L"], list) or not isinstance(proof["R"], list):
        _fail("MALFORMED_FIELD", "inner-product transcript is malformed", "L")
    rounds = bits.bit_length() - 1
    if len(proof["L"]) != rounds or len(proof["R"]) != rounds:
        _fail("MALFORMED_FIELD", "inner-product length is not log of the range", "L")
    big_a = _parse_point(proof["A"], "A")
    big_s = _parse_point(proof["S"], "S")
    t_1 = _parse_point(proof["T1"], "T1")
    t_2 = _parse_point(proof["T2"], "T2")
    big_l = [_parse_point(item, "L") for item in proof["L"]]
    big_r = [_parse_point(item, "R") for item in proof["R"]]
    t_hat = parse_hex_int("t", proof["t"], 0, Q - 1)
    tau = parse_hex_int("tau", proof["tau"], 0, Q - 1)
    mu = parse_hex_int("mu_x", proof["mu_x"], 0, Q - 1)
    final_a = parse_hex_int("a", proof["a"], 0, Q - 1)
    final_b = parse_hex_int("b", proof["b"], 0, Q - 1)
    transcript = _bullet_transcript(backend_id, statement, bits, commitment)
    transcript.absorb_int(big_a)
    transcript.absorb_int(big_s)
    y = transcript.challenge()
    z = transcript.challenge()
    transcript.absorb_int(t_1)
    transcript.absorb_int(t_2)
    x = transcript.challenge()
    y_pows = []
    acc = 1
    for _ in range(bits):
        y_pows.append(acc)
        acc = acc * y % Q
    two_pows = [pow(2, index, Q) for index in range(bits)]
    z2 = pow(z, 2, Q)
    delta = ((z - z2) * sum(y_pows) - pow(z, 3, Q) * sum(two_pows)) % Q
    left_check = (pow(G, t_hat, P) * pow(H, tau, P)) % P
    right_check = _multi_exp(
        [commitment, G, t_1, t_2],
        [z2, delta, x, pow(x, 2, Q)],
    )
    if left_check != right_check:
        _fail("PROOF_INVALID", "bulletproof value binding failed", "t")
    gs, hs = _bullet_generators(bits)
    y_inverse = _modinv(y, Q)
    inv_acc = 1
    h_prime = []
    for index in range(bits):
        h_prime.append(pow(hs[index], inv_acc, P))
        inv_acc = inv_acc * y_inverse % Q
    right_scalars = [(z * y_pows[i] + z2 * two_pows[i]) % Q for i in range(bits)]
    commit_p = _multi_exp(
        [H, big_a, big_s] + gs + h_prime,
        [(-mu) % Q, 1, x] + [(-z) % Q] * bits + right_scalars,
    )
    point = commit_p * pow(BULLET_Q_POINT, t_hat, P) % P
    transcript.absorb_int(t_hat)
    transcript.absorb_int(tau)
    transcript.absorb_int(mu)
    left_points = gs
    right_points = h_prime
    for ell, arr in zip(big_l, big_r):
        transcript.absorb_int(ell)
        transcript.absorb_int(arr)
        challenge = transcript.challenge()
        inverse = _modinv(challenge, Q)
        point = _multi_exp([ell, point, arr], [pow(challenge, 2, Q), 1, pow(inverse, 2, Q)])
        left_points = _fold_points(left_points, inverse)
        right_points = _fold_points(right_points, challenge)
    if len(left_points) != 1:
        _fail("PROOF_INVALID", "inner-product folding did not finish", "L")
    folded = _multi_exp(
        [left_points[0], right_points[0], BULLET_Q_POINT],
        [final_a, final_b, (final_a * final_b) % Q],
    )
    if point != folded:
        _fail("PROOF_INVALID", "inner-product argument failed", "L")
    proof_hash = sha256_hex(canon({
        "A": hex_int(big_a),
        "L": [hex_int(item) for item in big_l],
        "R": [hex_int(item) for item in big_r],
        "S": hex_int(big_s),
        "T1": hex_int(t_1),
        "T2": hex_int(t_2),
        "V": hex_int(commitment),
        "a": hex_int(final_a),
        "b": hex_int(final_b),
        "bits": bits,
        "mu_x": hex_int(mu),
        "scheme": SCHEME_BULLET,
        "t": hex_int(t_hat),
        "tau": hex_int(tau),
    }).encode("utf-8"))
    return {
        "backend_id": backend_id,
        "bits": bits,
        "commitment": hex_int(commitment),
        "family": "bulletproof",
        "fhe_full": False,
        "ok": True,
        "proof_bytes": _proof_bytes(proof),
        "proof_hash": proof_hash,
        "range": [0, (1 << bits) - 1],
        "scheme": SCHEME_BULLET,
        "statement_hash": sha256_hex(canon(statement).encode("utf-8")),
        "trusted_setup": False,
        "verified": True,
        "witness_present": False,
    }


def verification_receipt(record, attestor_id, source_id=SOURCE_ID, timestamp=None):
    """Gate-compatible public receipt. The record must already be redacted."""
    if not isinstance(record, dict) or not record:
        _fail("MISSING_FIELD", "verification record is missing", "record")
    reject_private_fields(record, "record")
    if record.get("verified") is not True or record.get("witness_present") is not False:
        _fail("PROOF_INVALID", "record is not a successful public verification", "record")
    attestor = parse_token("attestor_id", attestor_id)
    source = parse_token("source_id", source_id)
    payload = canon(record)
    receipt = {
        "attestor_id": attestor,
        "byte_length": len(payload.encode("utf-8")),
        "payload_json": payload,
        "receipt_sha256": sha256_hex(payload.encode("utf-8")),
        "source_id": source,
    }
    if timestamp is not None:
        receipt["timestamp"] = parse_token("timestamp", timestamp, max_len=32)
    return receipt


def _connect(path):
    if not isinstance(path, str) or path.strip() == "":
        _fail("MISSING_FIELD", "database path is missing", "db")
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_schema(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS ledger (
            seq INTEGER PRIMARY KEY,
            event_type TEXT NOT NULL,
            backend_id TEXT,
            payload TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            row_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tombstones (
            backend_id TEXT PRIMARY KEY,
            seq INTEGER NOT NULL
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


def _rows(conn):
    return list(conn.execute(
        "SELECT seq, event_type, backend_id, payload, prev_hash, row_hash "
        "FROM ledger ORDER BY seq ASC"
    ))


def _row_hash(seq, event_type, backend_id, payload_text, prev_hash):
    body = {
        "backend_id": backend_id,
        "event_type": event_type,
        "payload": payload_text,
        "prev_hash": prev_hash,
        "seq": seq,
    }
    return sha256_hex(canon(body).encode("utf-8"))


def verify_chain(conn):
    rows = _rows(conn)
    if not rows:
        raise BackendError("CHAIN_TAMPER", "ledger is empty", extra={"reason": "empty"})
    if rows[0]["event_type"] != "CHAIN_INIT" or rows[0]["seq"] != 1:
        raise BackendError("CHAIN_TAMPER", "anchor missing or reordered", extra={"reason": "anchor"})
    prev = GENESIS_HASH
    expected = {}
    for index, row in enumerate(rows, start=1):
        if row["seq"] != index:
            raise BackendError("CHAIN_TAMPER", "sequence gap or reorder", extra={"seq": row["seq"]})
        if not ct_eq(row["prev_hash"], prev):
            raise BackendError("CHAIN_TAMPER", "prev_hash link failed", extra={"seq": row["seq"]})
        try:
            parsed = json.loads(row["payload"])
        except (TypeError, json.JSONDecodeError):
            raise BackendError("CHAIN_TAMPER", "payload is not JSON", extra={"seq": row["seq"]})
        if canon(parsed) != row["payload"]:
            raise BackendError("CHAIN_TAMPER", "payload bytes were edited", extra={"seq": row["seq"]})
        digest = _row_hash(row["seq"], row["event_type"], row["backend_id"], row["payload"], row["prev_hash"])
        if not ct_eq(digest, row["row_hash"]):
            raise BackendError("CHAIN_TAMPER", "row_hash mismatch", extra={"seq": row["seq"]})
        if row["event_type"] == "REVOKE":
            backend_id = parsed.get("backend_id")
            if not isinstance(backend_id, str):
                raise BackendError("CHAIN_TAMPER", "revocation row is malformed", extra={"seq": row["seq"]})
            expected[backend_id] = row["seq"]
        prev = row["row_hash"]
    actual = {}
    for tomb in conn.execute("SELECT backend_id, seq FROM tombstones"):
        actual[tomb["backend_id"]] = tomb["seq"]
    if actual != expected:
        raise BackendError("CHAIN_TAMPER", "revocation index does not match the ledger", extra={"reason": "index"})
    return {"head_hash": prev, "ok": True, "rows": len(rows), "status": "CHAIN_OK"}


def _append(conn, event_type, backend_id, payload_obj):
    last = conn.execute("SELECT seq, row_hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
    if last is None:
        if event_type != "CHAIN_INIT":
            raise BackendError("NOT_INITIALIZED", "ledger has no anchor")
        seq = 1
        prev = GENESIS_HASH
    else:
        seq = int(last["seq"]) + 1
        prev = last["row_hash"]
    payload_text = canon(payload_obj)
    digest = _row_hash(seq, event_type, backend_id, payload_text, prev)
    conn.execute(
        "INSERT INTO ledger(seq, event_type, backend_id, payload, prev_hash, row_hash) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (seq, event_type, backend_id, payload_text, prev, digest),
    )
    return {"prev_hash": prev, "row_hash": digest, "seq": seq}


def _reject(conn, code, message, backend_id=None):
    payload = {"code": code, "message": message}
    if backend_id is not None:
        payload["backend_id"] = backend_id
    rec = _append(conn, "REJECTED", backend_id, payload)
    conn.commit()
    extra = {"rejection_seq": rec["seq"], "row_hash": rec["row_hash"]}
    if backend_id is not None:
        extra["backend_id"] = backend_id
    raise BackendError(code, message, extra=extra)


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


def _ready(conn):
    _ensure_schema(conn)
    return verify_chain(conn)


def _enrollments(conn):
    found = {}
    for row in _rows(conn):
        if row["event_type"] != "ENROLL":
            continue
        found[row["backend_id"]] = json.loads(row["payload"])
    return found


def _revoked(conn, backend_id):
    row = conn.execute(
        "SELECT 1 FROM tombstones WHERE backend_id = ? LIMIT 1",
        (backend_id,),
    ).fetchone()
    return row is not None


def _require_enrolled(conn, backend_id):
    if _revoked(conn, backend_id):
        _reject(conn, "REVOKED", "backend enrollment is revoked", backend_id)
    record = _enrollments(conn).get(backend_id)
    if record is None:
        _reject(conn, "NOT_ENROLLED", "backend is not enrolled", backend_id)
    return record


def cmd_init(*, db):
    def run(conn):
        _ensure_schema(conn)
        count = conn.execute("SELECT COUNT(*) AS n FROM ledger").fetchone()
        if count and int(count["n"]) > 0:
            status = verify_chain(conn)
            return {
                "head_hash": status["head_hash"],
                "ok": True,
                "rows": status["rows"],
                "status": "ALREADY_INITIALIZED",
            }
        rec = _append(conn, "CHAIN_INIT", None, {"anchor": "CHAIN_INIT", "version": 1})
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


def _limits():
    return {
        "additive": True,
        "ciphertext_mul": False,
        "fhe_full": False,
        "plaintext_accepted": False,
        "witness_accepted": False,
    }


def cmd_enroll(*, db, backend_id, public_key):
    assert_group()
    backend_v = parse_token("backend_id", backend_id)
    key_int = parse_public_key(public_key)
    key_hex = hex_int(key_int)
    record = {
        "backend_id": backend_v,
        "limits": _limits(),
        "params_hash": group_params_hash(),
        "public_key": key_hex,
        "schemes": SCHEMES,
        "status": "ENROLLED",
    }

    def run(conn):
        _ready(conn)
        if _revoked(conn, backend_v):
            _reject(conn, "REVOKED", "backend enrollment is revoked", backend_v)
        existing = _enrollments(conn).get(backend_v)
        if existing is not None:
            if existing.get("public_key") != key_hex:
                _reject(conn, "ENROLLMENT_CONFLICT", "backend id is enrolled under a different key", backend_v)
            return {
                "backend_id": backend_v,
                "idempotent_replay": True,
                "ok": True,
                "params_hash": existing["params_hash"],
                "public_key": key_hex,
                "status": "ENROLLED",
            }
        rec = _append(conn, "ENROLL", backend_v, record)
        return {
            "backend_id": backend_v,
            "event_type": "ENROLL",
            "fhe_full": False,
            "idempotent_replay": False,
            "limits": record["limits"],
            "ok": True,
            "params_hash": record["params_hash"],
            "prev_hash": rec["prev_hash"],
            "public_key": key_hex,
            "row_hash": rec["row_hash"],
            "schemes": record["schemes"],
            "seq": rec["seq"],
            "status": "ENROLLED",
        }

    return _with_write(db, run)


def _log_verify(conn, family, checked):
    payload = {
        "backend_id": checked["backend_id"],
        "family": family,
        "proof_hash": checked["proof_hash"],
        "scheme": checked["scheme"],
        "statement_hash": checked["statement_hash"],
        "verified": True,
        "witness_present": False,
    }
    rec = _append(conn, "VERIFY", checked["backend_id"], payload)
    checked = dict(checked)
    checked["prev_hash"] = rec["prev_hash"]
    checked["row_hash"] = rec["row_hash"]
    checked["seq"] = rec["seq"]
    return checked


def cmd_verify_zk(*, db, backend_id, statement, proof):
    backend_v = parse_token("backend_id", backend_id)
    if isinstance(proof, str):
        if proof.strip() == "":
            _fail("MISSING_FIELD", "proof is empty", "proof")
        try:
            proof = json.loads(proof)
        except json.JSONDecodeError:
            _fail("MALFORMED_FIELD", "proof JSON is malformed", "proof")
    statement_v = parse_statement(statement)
    reject_private_fields(proof, "proof")

    def run(conn):
        _ready(conn)
        enrolled = _require_enrolled(conn, backend_v)
        try:
            checked = verify_schnorr(
                parse_public_key(enrolled["public_key"]),
                statement_v,
                proof,
                backend_v,
            )
        except BackendError as exc:
            if exc.code in {"PROOF_INVALID", "KEY_MISMATCH", "SCHEME_MISMATCH", "PUBLIC_KEY_INVALID"}:
                _reject(conn, exc.code, exc.message, backend_v)
            raise
        return _log_verify(conn, "zk", checked)

    return _with_write(db, run)


def cmd_verify_fhe(*, db, backend_id, circuit, proof):
    backend_v = parse_token("backend_id", backend_id)
    if isinstance(proof, str):
        if proof.strip() == "":
            _fail("MISSING_FIELD", "proof is empty", "proof")
        try:
            proof = json.loads(proof)
        except json.JSONDecodeError:
            _fail("MALFORMED_FIELD", "proof JSON is malformed", "proof")
    reject_private_fields(proof, "proof")
    normal = normalize_circuit(circuit)

    def run(conn):
        _ready(conn)
        enrolled = _require_enrolled(conn, backend_v)
        public_y = parse_public_key(enrolled["public_key"])
        try:
            checked = verify_fhe(public_y, backend_v, normal, proof)
        except BackendError as exc:
            if exc.code in {
                "CIRCUIT_MISMATCH",
                "PROOF_INVALID",
                "KEY_MISMATCH",
                "SCHEME_MISMATCH",
                "UNSUPPORTED_GATE",
                "CIPHERTEXT_INVALID",
            }:
                _reject(conn, exc.code, exc.message, backend_v)
            raise
        return _log_verify(conn, "fhe", checked)

    return _with_write(db, run)


def cmd_verify_open(*, db, backend_id, statement, commitment, proof):
    backend_v = parse_token("backend_id", backend_id)
    statement_v = parse_statement(statement)
    if isinstance(proof, str):
        proof = _load_json_arg(proof, "proof")
    reject_private_fields(proof, "proof")
    if isinstance(commitment, str):
        commitment = commitment.strip()

    def run(conn):
        _ready(conn)
        _require_enrolled(conn, backend_v)
        try:
            checked = verify_opening(statement_v, commitment, proof, backend_v)
        except BackendError as exc:
            if exc.code in {
                "COMMITMENT_INVALID",
                "COMMITMENT_MISMATCH",
                "PROOF_INVALID",
                "SCHEME_MISMATCH",
            }:
                _reject(conn, exc.code, exc.message, backend_v)
            raise
        return _log_verify(conn, "zk", checked)

    return _with_write(db, run)


def cmd_verify_range(*, db, backend_id, statement, commitment, proof):
    backend_v = parse_token("backend_id", backend_id)
    statement_v = parse_statement(statement)
    if isinstance(proof, str):
        proof = _load_json_arg(proof, "proof")
    reject_private_fields(proof, "proof")

    def run(conn):
        _ready(conn)
        _require_enrolled(conn, backend_v)
        try:
            checked = verify_range(statement_v, commitment, proof, backend_v)
        except BackendError as exc:
            if exc.code in {
                "COMMITMENT_INVALID",
                "COMMITMENT_MISMATCH",
                "PROOF_INVALID",
                "RANGE_MISMATCH",
                "SCHEME_MISMATCH",
            }:
                _reject(conn, exc.code, exc.message, backend_v)
            raise
        return _log_verify(conn, "zk", checked)

    return _with_write(db, run)


def cmd_verify_bulletproof(*, db, backend_id, statement, commitment, proof):
    backend_v = parse_token("backend_id", backend_id)
    statement_v = parse_statement(statement)
    if isinstance(proof, str):
        proof = _load_json_arg(proof, "proof")
    reject_private_fields(proof, "proof")

    def run(conn):
        _ready(conn)
        _require_enrolled(conn, backend_v)
        try:
            checked = verify_bulletproof(statement_v, commitment, proof, backend_v)
        except BackendError as exc:
            if exc.code in {
                "COMMITMENT_INVALID",
                "COMMITMENT_MISMATCH",
                "PROOF_INVALID",
                "SCHEME_MISMATCH",
            }:
                _reject(conn, exc.code, exc.message, backend_v)
            raise
        return _log_verify(conn, "bulletproof", checked)

    return _with_write(db, run)


def _reject_witness_keys(obj, field):
    if not isinstance(obj, dict):
        _fail("MALFORMED_FIELD", "object is malformed", field)
    for key in obj:
        if isinstance(key, str) and key.lower() in FORBIDDEN_KEYS:
            _fail("WITNESS_FORBIDDEN", "private field is not accepted on the verification path", key)


def _load_vk(value):
    if isinstance(value, str):
        value = _load_json_arg(value, "vk")
    if not isinstance(value, dict):
        _fail("MALFORMED_FIELD", "verifying key must be an object", "vk")
    _reject_witness_keys(value, "vk")
    try:
        qps_snark.dec_g1(value["alpha_g1"])
        qps_snark.dec_g2(value["beta_g2"])
        qps_snark.dec_g2(value["gamma_g2"])
        qps_snark.dec_g2(value["delta_g2"])
        if value.get("scheme") != SCHEME_SNARK or value.get("circuit") != qps_snark.CIRCUIT:
            _fail("SCHEME_MISMATCH", "verifying key is not the square circuit", "vk")
        if not isinstance(value.get("ic"), list) or len(value["ic"]) != 2:
            _fail("MALFORMED_FIELD", "verifying key inputs are malformed", "ic")
        for point in value["ic"]:
            qps_snark.dec_g1(point)
    except (KeyError, TypeError, ValueError):
        _fail("MALFORMED_FIELD", "verifying key points are malformed", "vk")
    return value


def _load_snark_proof(value):
    if isinstance(value, str):
        value = _load_json_arg(value, "proof")
    if not isinstance(value, dict) or set(value) != {"A", "B", "C", "public_y", "scheme"}:
        _fail("MALFORMED_FIELD", "snark proof fields are malformed", "proof")
    _reject_witness_keys(value, "proof")
    return value


def _snark_record(conn, backend_id):
    found = None
    for row in _rows(conn):
        if row["event_type"] == "SNARK_VK" and row["backend_id"] == backend_id:
            found = json.loads(row["payload"])
    return found


def cmd_enroll_snark(*, db, backend_id, vk):
    backend_v = parse_token("backend_id", backend_id)
    vk_v = _load_vk(vk)
    vk_hash = sha256_hex(canon(vk_v).encode("utf-8"))
    payload = {"circuit": qps_snark.CIRCUIT, "scheme": SCHEME_SNARK, "vk": vk_v, "vk_hash": vk_hash}

    def run(conn):
        _ready(conn)
        _require_enrolled(conn, backend_v)
        existing = _snark_record(conn, backend_v)
        if existing is not None:
            if existing.get("vk_hash") != vk_hash:
                _reject(conn, "ENROLLMENT_CONFLICT", "snark verifying key does not match the enrolled key", backend_v)
            return {
                "backend_id": backend_v,
                "circuit": qps_snark.CIRCUIT,
                "idempotent_replay": True,
                "ok": True,
                "scheme": SCHEME_SNARK,
                "vk_hash": vk_hash,
            }
        rec = _append(conn, "SNARK_VK", backend_v, payload)
        return {
            "backend_id": backend_v,
            "circuit": qps_snark.CIRCUIT,
            "event_type": "SNARK_VK",
            "idempotent_replay": False,
            "ok": True,
            "scheme": SCHEME_SNARK,
            "seq": rec["seq"],
            "trusted_setup_retained": False,
            "vk_hash": vk_hash,
        }

    return _with_write(db, run)


def cmd_verify_snark(*, db, backend_id, proof):
    backend_v = parse_token("backend_id", backend_id)
    proof_v = _load_snark_proof(proof)

    def run(conn):
        _ready(conn)
        _require_enrolled(conn, backend_v)
        enrolled = _snark_record(conn, backend_v)
        if enrolled is None:
            _reject(conn, "NOT_ENROLLED", "snark verifying key is not enrolled", backend_v)
        try:
            accepted = qps_snark.verify_square(enrolled["vk"], proof_v)
        except (TypeError, ValueError, KeyError):
            _reject(conn, "MALFORMED_FIELD", "snark proof points are malformed", backend_v)
        if not accepted:
            _reject(conn, "PROOF_INVALID", "Groth16 pairing check failed", backend_v)
        checked = {
            "backend_id": backend_v,
            "circuit": qps_snark.CIRCUIT,
            "family": "snark",
            "fhe_full": False,
            "ok": True,
            "proof_hash": qps_snark.proof_digest(proof_v),
            "public_y": proof_v["public_y"],
            "scheme": SCHEME_SNARK,
            "statement_hash": sha256_hex(canon({
                "circuit": qps_snark.CIRCUIT,
                "public_y": proof_v["public_y"],
                "scheme": SCHEME_SNARK,
            }).encode("utf-8")),
            "trusted_setup_retained": False,
            "verified": True,
            "witness_present": False,
        }
        return _log_verify(conn, "snark", checked)

    return _with_write(db, run)


def cmd_revoke(*, db, backend_id):
    backend_v = parse_token("backend_id", backend_id)

    def run(conn):
        _ready(conn)
        if _revoked(conn, backend_v):
            status = verify_chain(conn)
            return {
                "backend_id": backend_v,
                "head_hash": status["head_hash"],
                "idempotent_replay": True,
                "ok": True,
                "status": "REVOKED",
            }
        if backend_v not in _enrollments(conn):
            _reject(conn, "NOT_ENROLLED", "backend is not enrolled", backend_v)
        rec = _append(conn, "REVOKE", backend_v, {"backend_id": backend_v})
        conn.execute(
            "INSERT INTO tombstones(backend_id, seq) VALUES (?, ?)",
            (backend_v, rec["seq"]),
        )
        return {
            "backend_id": backend_v,
            "event_type": "REVOKE",
            "idempotent_replay": False,
            "ok": True,
            "prev_hash": rec["prev_hash"],
            "row_hash": rec["row_hash"],
            "seq": rec["seq"],
            "status": "REVOKED",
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
        for row in _rows(conn):
            rows.append({
                "backend_id": row["backend_id"],
                "event_type": row["event_type"],
                "payload": json.loads(row["payload"]),
                "prev_hash": row["prev_hash"],
                "row_hash": row["row_hash"],
                "seq": row["seq"],
            })
        return {"head_hash": status["head_hash"], "ok": True, "rows": rows}

    return _with_read(db, run)


def _read_secret_file(path):
    if path is None or not isinstance(path, str) or path.strip() == "":
        _fail("MISSING_SECRET", "prover secret file is required and is never generated for verify", "secret")
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read().strip()
    return parse_hex_int("secret", text, 1, Q - 1)


def _read_opening_file(path):
    if path is None or not isinstance(path, str) or path.strip() == "":
        _fail("MISSING_SECRET", "prover secret file is required and is never generated for verify", "secret")
    with open(path, "r", encoding="utf-8") as handle:
        parts = handle.read().split()
    if len(parts) != 2:
        _fail("MALFORMED_FIELD", "opening file must contain message and blinding hex", "secret")
    return (
        parse_hex_int("message", parts[0], 0, Q - 1),
        parse_hex_int("blinding", parts[1], 1, Q - 1),
    )


def _read_witness_file(path):
    if path is None or not isinstance(path, str) or path.strip() == "":
        _fail("MISSING_SECRET", "prover witness file is required and is never written to the ledger", "witness")
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read().strip()
    return parse_hex_int("witness", text, 0, qps_snark.CURVE_ORDER - 1)


def _load_json_arg(value, field):
    if not isinstance(value, str) or value.strip() == "":
        _fail("MISSING_FIELD", "JSON argument is missing", field)
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        _fail("MALFORMED_FIELD", "JSON argument is malformed", field)


def _proof_bytes(proof):
    return len(canon(proof).encode("utf-8"))


def _time_calls(function, rounds):
    samples = []
    last = None
    for _ in range(rounds):
        started = time.perf_counter()
        last = function()
        samples.append(time.perf_counter() - started)
    return samples, last


def _timing(name, kind, samples, proof_bytes=None, verified=None):
    total = sum(samples)
    count = len(samples)
    row = {
        "kind": kind,
        "name": name,
        "rounds": count,
        "us_max": int(round(max(samples) * 1000000)),
        "us_min": int(round(min(samples) * 1000000)),
        "us_per_op": int(round((total / count) * 1000000)),
        "us_total": int(round(total * 1000000)),
    }
    if proof_bytes is not None:
        row["proof_bytes"] = proof_bytes
    if verified is not None:
        row["verified"] = verified
    return row


def run_bench(*, rounds=3, bits=4):
    """Time the enrolled operations. A failed verification fails the run."""
    if isinstance(rounds, bool) or not isinstance(rounds, int) or not 1 <= rounds <= 30:
        _fail("MALFORMED_FIELD", "benchmark rounds must be an integer from 1 to 30", "rounds")
    if isinstance(bits, bool) or not isinstance(bits, int) or not 1 <= bits <= MAX_RANGE_BITS:
        _fail("MALFORMED_FIELD", "range bit length is outside 1..8", "bits")
    assert_group()
    range_rounds = 1 if bits >= 4 else rounds
    scalar = secrets.randbelow(Q - 1) + 1
    public_y = public_key_from_scalar(scalar)
    backend_id = "bench"
    message = (1 << bits) - 1
    blinding = secrets.randbelow(Q - 1) + 1
    statement = {"purpose": "bench"}
    rows = []

    def one_modexp():
        exponent = secrets.randbelow(Q - 1) + 1
        return pow(G, exponent, P)

    samples, _ = _time_calls(one_modexp, rounds)
    rows.append(_timing("modexp_g", "baseline", samples))

    schnorr_proofs = []

    def one_schnorr():
        proof = prove_schnorr(scalar, statement, backend_id)
        schnorr_proofs.append(proof)
        return proof

    samples, proof = _time_calls(one_schnorr, rounds)
    rows.append(_timing("schnorr_prove", "prove", samples, proof_bytes=_proof_bytes(proof)))

    def one_schnorr_verify():
        checked = verify_schnorr(public_y, statement, schnorr_proofs[-1], backend_id)
        if checked.get("verified") is not True or checked.get("witness_present") is not False:
            _fail("PROOF_INVALID", "benchmark Schnorr verification failed", "proof")
        return checked

    samples, _ = _time_calls(one_schnorr_verify, rounds)
    rows.append(_timing("schnorr_verify", "verify", samples, verified=True))

    def one_commit():
        return pedersen_commit(message, blinding)

    samples, commitment = _time_calls(one_commit, rounds)
    rows.append(_timing("pedersen_commit", "baseline", samples))

    opening_proofs = []

    def one_opening():
        proof = prove_opening(message, blinding, statement, backend_id)
        opening_proofs.append(proof)
        return proof

    samples, proof = _time_calls(one_opening, rounds)
    rows.append(_timing("pedersen_open_prove", "prove", samples, proof_bytes=_proof_bytes(proof)))

    def one_opening_verify():
        checked = verify_opening(statement, commitment, opening_proofs[-1], backend_id)
        if checked.get("verified") is not True or checked.get("witness_present") is not False:
            _fail("PROOF_INVALID", "benchmark opening verification failed", "proof")
        return checked

    samples, _ = _time_calls(one_opening_verify, rounds)
    rows.append(_timing("pedersen_open_verify", "verify", samples, verified=True))

    range_statement = {"bits": bits, "purpose": "bench-range"}
    range_proofs = []

    def one_range():
        proof = prove_range(message, blinding, bits, range_statement, backend_id)
        range_proofs.append(proof)
        return proof

    samples, proof = _time_calls(one_range, range_rounds)
    rows.append(_timing("range_prove", "prove", samples, proof_bytes=_proof_bytes(proof)))

    def one_range_verify():
        checked = verify_range(range_statement, int(proof["C"], 16), range_proofs[-1], backend_id)
        if checked.get("verified") is not True or checked.get("range") != [0, message]:
            _fail("PROOF_INVALID", "benchmark range verification failed", "proof")
        return checked

    samples, _ = _time_calls(one_range_verify, range_rounds)
    rows.append(_timing("range_verify", "verify", samples, verified=True))

    if bits & (bits - 1) == 0:
        bullet_statement = {"bits": bits, "purpose": "bench-bullet"}
        bullet_proofs = []

        def one_bullet():
            proof = prove_bulletproof(message, blinding, bits, bullet_statement, backend_id)
            bullet_proofs.append(proof)
            return proof

        samples, proof = _time_calls(one_bullet, range_rounds)
        rows.append(_timing("bulletproof_prove", "prove", samples, proof_bytes=_proof_bytes(proof)))

        def one_bullet_verify():
            checked = verify_bulletproof(
                bullet_statement,
                int(bullet_proofs[-1]["V"], 16),
                bullet_proofs[-1],
                backend_id,
            )
            if checked.get("verified") is not True or checked.get("trusted_setup") is not False:
                _fail("PROOF_INVALID", "benchmark Bulletproof verification failed", "proof")
            return checked

        samples, _ = _time_calls(one_bullet_verify, range_rounds)
        rows.append(_timing("bulletproof_verify", "verify", samples, verified=True))

    def one_encrypt():
        return encrypt_elgamal(public_y, 2)

    samples, left = _time_calls(one_encrypt, rounds)
    rows.append(_timing("elgamal_encrypt", "baseline", samples))
    right = encrypt_elgamal(public_y, 5)
    added = _combine(left, right, "sum")
    circuit = {
        "expect": {"c1": added["c1"], "c2": added["c2"], "wire": "sum"},
        "gates": [{"left": "a", "op": "add", "out": "sum", "right": "b"}],
        "inputs": {"a": left, "b": right},
    }
    fhe_proofs = []

    def one_fhe_prove():
        proved = prove_fhe(scalar, backend_id, circuit)
        fhe_proofs.append(proved)
        return proved

    samples, proved = _time_calls(one_fhe_prove, rounds)
    rows.append(_timing("fhe_circuit_prove", "prove", samples, proof_bytes=_proof_bytes(proved["proof"])))

    def one_fhe_verify():
        checked = verify_fhe(public_y, backend_id, circuit, fhe_proofs[-1]["proof"])
        if checked.get("verified") is not True or checked.get("fhe_full") is not False:
            _fail("PROOF_INVALID", "benchmark circuit verification failed", "proof")
        return checked

    samples, _ = _time_calls(one_fhe_verify, rounds)
    rows.append(_timing("fhe_circuit_verify", "verify", samples, verified=True))

    report = {
        "bits": bits,
        "fhe_full": False,
        "group": "rfc3526-2048-modp",
        "ok": True,
        "operations": rows,
        "range_rounds": range_rounds,
        "rounds": rounds,
    }
    blob = canon(report)
    if hex_int(scalar) in blob or hex_int(blinding) in blob:
        _fail("WITNESS_FORBIDDEN", "benchmark report contained a witness", "report")
    return report


def run_self_test():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CryptoBackendTests)
    buffer = io.StringIO()
    result = unittest.TextTestRunner(stream=buffer, verbosity=2).run(suite)
    names = sorted(method for method in dir(CryptoBackendTests) if method.startswith("test_"))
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


class CryptoBackendTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self._tmp.name, "crypto.db")
        self.scalar = secrets.randbelow(Q - 1) + 1
        self.public = hex_int(public_key_from_scalar(self.scalar))
        self.backend_id = "qps-crypto-1"
        self.statement = {
            "purpose": "audit",
            "sealed_sha256": sha256_hex(b"patient-note-8841"),
        }
        cmd_init(db=self.db)
        cmd_enroll(db=self.db, backend_id=self.backend_id, public_key=self.public)

    def tearDown(self):
        self._tmp.cleanup()

    def _proof(self, statement=None, scalar=None):
        return prove_schnorr(
            self.scalar if scalar is None else scalar,
            self.statement if statement is None else statement,
            self.backend_id,
        )

    def test_01_enroll_and_verify_schnorr(self):
        assert_group()
        self.assertEqual(P.bit_length(), 2048)
        proof = self._proof()
        self.assertNotIn("x", proof)
        self.assertNotIn(hex_int(self.scalar), canon(proof))
        checked = cmd_verify_zk(
            db=self.db,
            backend_id=self.backend_id,
            statement=self.statement,
            proof=proof,
        )
        self.assertTrue(checked["verified"])
        self.assertFalse(checked["witness_present"])
        self.assertEqual(checked["scheme"], SCHEME_ZK)
        self.assertFalse(checked["fhe_full"])
        exported = cmd_export_json(db=self.db)
        blob = canon(exported)
        self.assertNotIn(hex_int(self.scalar), blob)
        self.assertNotIn("patient-note-8841", blob)
        self.assertEqual(cmd_verify_chain(db=self.db)["status"], "CHAIN_OK")

    def test_02_tampered_and_foreign_proof_rejected(self):
        proof = self._proof()
        flipped = dict(proof)
        chars = list(flipped["s"])
        index = max(1, len(chars) // 2)
        chars[index] = "1" if chars[index] != "1" else "2"
        flipped["s"] = "".join(chars)
        with self.assertRaises(BackendError) as ctx:
            cmd_verify_zk(
                db=self.db,
                backend_id=self.backend_id,
                statement=self.statement,
                proof=flipped,
            )
        self.assertEqual(ctx.exception.code, "PROOF_INVALID")
        self.assertNotEqual(ctx.exception.exit_code, 0)
        other = secrets.randbelow(Q - 1) + 1
        foreign = prove_schnorr(other, self.statement, self.backend_id)
        with self.assertRaises(BackendError) as mismatch:
            cmd_verify_zk(
                db=self.db,
                backend_id=self.backend_id,
                statement=self.statement,
                proof=foreign,
            )
        self.assertIn(mismatch.exception.code, {"PROOF_INVALID", "KEY_MISMATCH"})

    def test_03_statement_mismatch_rejected(self):
        proof = self._proof()
        altered = dict(self.statement)
        altered["purpose"] = "execute"
        with self.assertRaises(BackendError) as ctx:
            cmd_verify_zk(
                db=self.db,
                backend_id=self.backend_id,
                statement=altered,
                proof=proof,
            )
        self.assertEqual(ctx.exception.code, "PROOF_INVALID")

    def test_04_witness_forbidden_not_logged(self):
        witness = "not-a-field-that-may-be-stored"
        leaked = dict(self.statement)
        leaked["witness"] = witness
        with self.assertRaises(BackendError) as ctx:
            cmd_verify_zk(
                db=self.db,
                backend_id=self.backend_id,
                statement=leaked,
                proof=self._proof(),
            )
        self.assertEqual(ctx.exception.code, "WITNESS_FORBIDDEN")
        self.assertNotIn(witness, canon(ctx.exception.to_dict()))
        exported = cmd_export_json(db=self.db)
        self.assertNotIn(witness, canon(exported))

    def test_05_unenrolled_rejected(self):
        with self.assertRaises(BackendError) as ctx:
            cmd_verify_zk(
                db=self.db,
                backend_id="missing-backend",
                statement=self.statement,
                proof=self._proof(),
            )
        self.assertEqual(ctx.exception.code, "NOT_ENROLLED")
        self.assertNotEqual(ctx.exception.exit_code, 0)

    def test_06_additive_circuit_verifies_without_plaintext(self):
        public_y = int(self.public, 16)
        left = encrypt_elgamal(public_y, 2)
        right = encrypt_elgamal(public_y, 5)
        added = _combine(left, right, "sum")
        self.assertEqual(decrypt_elgamal(self.scalar, added), 7)
        circuit = {
            "expect": {"c1": added["c1"], "c2": added["c2"], "wire": "sum"},
            "gates": [{"left": "a", "op": "add", "out": "sum", "right": "b"}],
            "inputs": {"a": left, "b": right},
        }
        proof = prove_fhe(self.scalar, self.backend_id, circuit)["proof"]
        checked = cmd_verify_fhe(
            db=self.db,
            backend_id=self.backend_id,
            circuit=circuit,
            proof=proof,
        )
        self.assertTrue(checked["verified"])
        self.assertTrue(checked["additive"])
        self.assertFalse(checked["ciphertext_mul"])
        self.assertFalse(checked["fhe_full"])
        self.assertFalse(checked["witness_present"])
        blob = canon(cmd_export_json(db=self.db))
        self.assertNotIn(hex_int(self.scalar), blob)
        self.assertIn('"plaintext_accepted":false', blob)
        self.assertNotIn('"plaintext":', blob)
        bad = dict(circuit)
        bad["expect"] = dict(circuit["expect"])
        bad["expect"]["c1"] = left["c1"]
        with self.assertRaises(BackendError) as ctx:
            cmd_verify_fhe(db=self.db, backend_id=self.backend_id, circuit=bad, proof=proof)
        self.assertIn(ctx.exception.code, {"CIRCUIT_MISMATCH", "PROOF_INVALID"})

    def test_07_ciphertext_mul_rejected(self):
        public_y = int(self.public, 16)
        left = encrypt_elgamal(public_y, 2)
        circuit = {
            "expect": {"c1": left["c1"], "c2": left["c2"], "wire": "prod"},
            "gates": [{"left": "a", "op": "mul_cipher", "out": "prod", "right": "a"}],
            "inputs": {"a": left},
        }
        with self.assertRaises(BackendError) as ctx:
            normalize_circuit(circuit)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_GATE")
        self.assertNotEqual(ctx.exception.exit_code, 0)

    def test_08_revoke_blocks_verify(self):
        proof = self._proof()
        revoked = cmd_revoke(db=self.db, backend_id=self.backend_id)
        self.assertEqual(revoked["status"], "REVOKED")
        with self.assertRaises(BackendError) as ctx:
            cmd_verify_zk(
                db=self.db,
                backend_id=self.backend_id,
                statement=self.statement,
                proof=proof,
            )
        self.assertEqual(ctx.exception.code, "REVOKED")
        with self.assertRaises(BackendError) as again:
            cmd_enroll(db=self.db, backend_id=self.backend_id, public_key=self.public)
        self.assertEqual(again.exception.code, "REVOKED")

    def test_09_chain_tamper_detected(self):
        self.assertEqual(cmd_verify_chain(db=self.db)["status"], "CHAIN_OK")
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
            tamper.execute("UPDATE ledger SET payload = ? WHERE seq = 2", ('{"tampered":true}',))
            tamper.commit()
        finally:
            tamper.close()
        with self.assertRaises(BackendError) as ctx:
            cmd_verify_chain(db=self.db)
        self.assertEqual(ctx.exception.code, "CHAIN_TAMPER")
        self.assertNotEqual(ctx.exception.exit_code, 0)

    def test_10_gate_receipt_from_enrolled_backend(self):
        import qps_human_gate as gate

        proof = self._proof()
        checked = cmd_verify_zk(
            db=self.db,
            backend_id=self.backend_id,
            statement=self.statement,
            proof=proof,
        )
        record = {
            "backend_id": checked["backend_id"],
            "family": checked["family"],
            "params_hash": group_params_hash(),
            "proof_hash": checked["proof_hash"],
            "scheme": checked["scheme"],
            "statement_hash": checked["statement_hash"],
            "verified": True,
            "witness_present": False,
        }
        attestor = "backend:" + self.backend_id
        receipt = verification_receipt(
            record,
            attestor,
            timestamp="2026-12-28T00:00:00Z",
        )
        self.assertNotEqual(attestor, "agent-7")
        self.assertNotIn(hex_int(self.scalar), receipt["payload_json"])
        gate_db = os.path.join(self._tmp.name, "gate.db")
        secret = secrets.token_hex(32)
        gate.cmd_init(db=gate_db)
        proposed = gate.cmd_propose(
            db=gate_db,
            actor_id="agent-7",
            actor_type="ai",
            target="crypto-verifier",
            action="verify_enrolled_backend",
            payload_json=receipt["payload_json"],
            human_summary="Record an enrolled cryptographic verification.",
            scope_budget=1,
            idempotency_key="zk-receipt-001",
        )
        gate.cmd_approve(
            db=gate_db,
            intent_id=proposed["intent_id"],
            principal_id="human-operator",
            signer_type="human",
            nonce="nonce-zk-001",
            now=1767000000,
            intent_binding_hash=proposed["intent_binding_hash"],
            secret=secret,
            ttl=900,
            max_uses=1,
        )
        gate.cmd_authorize(
            db=gate_db,
            intent_id=proposed["intent_id"],
            now=1767000010,
            payload_json=receipt["payload_json"],
            human_summary="Record an enrolled cryptographic verification.",
            secret=secret,
        )
        reconciled = gate.cmd_reconcile(
            db=gate_db,
            intent_id=proposed["intent_id"],
            receipt_sha256=receipt["receipt_sha256"],
            byte_length=receipt["byte_length"],
            source_id=receipt["source_id"],
            attestor_id=receipt["attestor_id"],
            timestamp=receipt["timestamp"],
        )
        self.assertEqual(reconciled["state"], "RECONCILED")
        exported = gate.cmd_export_json(db=gate_db)
        blob = canon(exported)
        self.assertNotIn(hex_int(self.scalar), blob)
        self.assertNotIn(secret, blob)
        self.assertNotIn("patient-note-8841", blob)

    def test_11_mul_plain_enrollment_and_plaintext(self):
        public_y = int(self.public, 16)
        point = encrypt_elgamal(public_y, 4)
        scaled = _scale(point, 3, "scaled")
        self.assertEqual(decrypt_elgamal(self.scalar, scaled), 12)
        circuit = {
            "expect": {"c1": scaled["c1"], "c2": scaled["c2"], "wire": "scaled"},
            "gates": [{"op": "mul_plain", "out": "scaled", "scalar": 3, "wire": "a"}],
            "inputs": {"a": point},
        }
        proof = prove_fhe(self.scalar, self.backend_id, circuit)["proof"]
        checked = cmd_verify_fhe(
            db=self.db,
            backend_id=self.backend_id,
            circuit=circuit,
            proof=proof,
        )
        self.assertTrue(checked["verified"])
        self.assertFalse(checked["ciphertext_mul"])
        replay = cmd_enroll(db=self.db, backend_id=self.backend_id, public_key=self.public)
        self.assertTrue(replay["idempotent_replay"])
        other_scalar = secrets.randbelow(Q - 1) + 1
        other_key = hex_int(public_key_from_scalar(other_scalar))
        with self.assertRaises(BackendError) as conflict:
            cmd_enroll(db=self.db, backend_id=self.backend_id, public_key=other_key)
        self.assertEqual(conflict.exception.code, "ENROLLMENT_CONFLICT")
        bad_key = None
        for candidate in range(3, 40):
            if pow(candidate, Q, P) != 1:
                bad_key = format(candidate, "x")
                break
        self.assertIsNotNone(bad_key)
        with self.assertRaises(BackendError) as invalid:
            cmd_enroll(db=self.db, backend_id="qps-crypto-bad", public_key=bad_key)
        self.assertEqual(invalid.exception.code, "PUBLIC_KEY_INVALID")
        dirty = dict(point)
        dirty["plaintext"] = "hidden-message"
        tainted = {
            "expect": circuit["expect"],
            "gates": circuit["gates"],
            "inputs": {"a": dirty},
        }
        with self.assertRaises(BackendError) as leaked:
            cmd_verify_fhe(
                db=self.db,
                backend_id=self.backend_id,
                circuit=tainted,
                proof=proof,
            )
        self.assertEqual(leaked.exception.code, "PLAINTEXT_FORBIDDEN")
        self.assertNotIn("hidden-message", canon(leaked.exception.to_dict()))
        self.assertNotIn("hidden-message", canon(cmd_export_json(db=self.db)))

    def test_12_cra_sealed_hash_binds_without_plaintext(self):
        import cra_lang

        lowered = cra_lang.lower_program(cra_lang.SEALED_PROGRAM)
        sealed = lowered["privacy"]["sealed"][0]
        statement = {"purpose": "audit", "sealed_sha256": sealed["sha256"]}
        proof = prove_schnorr(self.scalar, statement, self.backend_id)
        checked = cmd_verify_zk(
            db=self.db,
            backend_id=self.backend_id,
            statement=statement,
            proof=proof,
        )
        self.assertTrue(checked["verified"])
        self.assertEqual(
            checked["statement_hash"],
            sha256_hex(canon(statement).encode("utf-8")),
        )
        blob = canon(cmd_export_json(db=self.db))
        self.assertNotIn("patient-note-8841", blob)
        self.assertNotIn(hex_int(self.scalar), blob)

    def test_13_pedersen_opening_hides_witness(self):
        message = 42424242
        blinding = secrets.randbelow(Q - 1) + 1
        statement = {"purpose": "open"}
        proof = prove_opening(message, blinding, statement, self.backend_id)
        self.assertNotIn("message", proof)
        self.assertNotIn("blinding", proof)
        self.assertNotIn(hex_int(blinding), canon(proof))
        self.assertNotIn(hex_int(message), canon(proof))
        checked = cmd_verify_open(
            db=self.db,
            backend_id=self.backend_id,
            statement=statement,
            commitment=proof["C"],
            proof=proof,
        )
        self.assertTrue(checked["verified"])
        self.assertFalse(checked["witness_present"])
        self.assertEqual(checked["scheme"], SCHEME_OPEN)
        leaked = dict(proof)
        leaked["blinding"] = hex_int(blinding)
        with self.assertRaises(BackendError) as hidden:
            cmd_verify_open(
                db=self.db,
                backend_id=self.backend_id,
                statement=statement,
                commitment=proof["C"],
                proof=leaked,
            )
        self.assertEqual(hidden.exception.code, "WITNESS_FORBIDDEN")
        self.assertNotIn(hex_int(blinding), canon(hidden.exception.to_dict()))
        other = pedersen_commit(message + 1, blinding)
        with self.assertRaises(BackendError) as mismatch:
            cmd_verify_open(
                db=self.db,
                backend_id=self.backend_id,
                statement=statement,
                commitment=hex_int(other),
                proof=proof,
            )
        self.assertEqual(mismatch.exception.code, "COMMITMENT_MISMATCH")
        exported = canon(cmd_export_json(db=self.db))
        self.assertNotIn(hex_int(message), exported)
        self.assertNotIn(hex_int(blinding), exported)

    def test_14_range_proof_hides_the_integer(self):
        statement = {"purpose": "range"}
        blinding = secrets.randbelow(Q - 1) + 1
        for message in (0, 15):
            proof = prove_range(message, blinding, 4, statement, self.backend_id)
            self.assertEqual(proof["bits"], 4)
            self.assertNotIn(hex_int(blinding), canon(proof))
            checked = cmd_verify_range(
                db=self.db,
                backend_id=self.backend_id,
                statement=statement,
                commitment=proof["C"],
                proof=proof,
            )
            self.assertTrue(checked["verified"])
            self.assertEqual(checked["range"], [0, 15])
            self.assertFalse(checked["witness_present"])
        with self.assertRaises(BackendError) as overflow:
            prove_range(16, blinding, 4, statement, self.backend_id)
        self.assertEqual(overflow.exception.code, "MALFORMED_FIELD")
        proof = prove_range(15, blinding, 4, statement, self.backend_id)
        tampered = json.loads(canon(proof))
        chars = list(tampered["or_proofs"][0]["s0"])
        index = max(1, len(chars) // 2)
        chars[index] = "1" if chars[index] != "1" else "2"
        tampered["or_proofs"][0]["s0"] = "".join(chars)
        with self.assertRaises(BackendError) as bad:
            cmd_verify_range(
                db=self.db,
                backend_id=self.backend_id,
                statement=statement,
                commitment=proof["C"],
                proof=tampered,
            )
        self.assertEqual(bad.exception.code, "PROOF_INVALID")
        exported = canon(cmd_export_json(db=self.db))
        self.assertNotIn(hex_int(blinding), exported)

    def test_15_bench_smoke(self):
        report = run_bench(rounds=1, bits=1)
        names = [row["name"] for row in report["operations"]]
        self.assertEqual(names, [
            "modexp_g",
            "schnorr_prove",
            "schnorr_verify",
            "pedersen_commit",
            "pedersen_open_prove",
            "pedersen_open_verify",
            "range_prove",
            "range_verify",
            "bulletproof_prove",
            "bulletproof_verify",
            "elgamal_encrypt",
            "fhe_circuit_prove",
            "fhe_circuit_verify",
        ])
        self.assertTrue(report["ok"])
        self.assertFalse(report["fhe_full"])
        self.assertEqual(report["range_rounds"], 1)
        for row in report["operations"]:
            self.assertGreaterEqual(row["us_total"], 0)
            self.assertEqual(row["rounds"], 1)
            if row["kind"] == "verify":
                self.assertTrue(row["verified"])
            if row["kind"] == "prove":
                self.assertGreater(row["proof_bytes"], 0)
        blob = canon(report)
        self.assertNotIn("blinding", blob)
        self.assertNotIn("witness", blob)

    def test_16_bulletproof_hides_the_integer(self):
        statement = {"purpose": "bullet"}
        blinding = secrets.randbelow(Q - 1) + 1
        linear = prove_range(7, blinding, 4, statement, self.backend_id)
        for value in (0, 7):
            proof = prove_bulletproof(value, blinding, 4, statement, self.backend_id)
            self.assertEqual(len(proof["L"]), 2)
            self.assertNotIn("value", proof)
            self.assertNotIn(hex_int(blinding), canon(proof))
            checked = cmd_verify_bulletproof(
                db=self.db,
                backend_id=self.backend_id,
                statement=statement,
                commitment=proof["V"],
                proof=proof,
            )
            self.assertTrue(checked["verified"])
            self.assertFalse(checked["trusted_setup"])
            self.assertFalse(checked["witness_present"])
            self.assertEqual(checked["scheme"], SCHEME_BULLET)
            self.assertLess(checked["proof_bytes"], _proof_bytes(linear))
        with self.assertRaises(BackendError) as overflow:
            prove_bulletproof(16, blinding, 4, statement, self.backend_id)
        self.assertEqual(overflow.exception.code, "MALFORMED_FIELD")
        with self.assertRaises(BackendError) as width:
            prove_bulletproof(1, blinding, 3, statement, self.backend_id)
        self.assertEqual(width.exception.code, "MALFORMED_FIELD")
        proof = prove_bulletproof(7, blinding, 4, statement, self.backend_id)
        tampered = json.loads(canon(proof))
        tampered["a"] = "1" if tampered["a"] != "1" else "2"
        with self.assertRaises(BackendError) as bad:
            cmd_verify_bulletproof(
                db=self.db,
                backend_id=self.backend_id,
                statement=statement,
                commitment=proof["V"],
                proof=tampered,
            )
        self.assertEqual(bad.exception.code, "PROOF_INVALID")
        self.assertNotIn(hex_int(blinding), canon(cmd_export_json(db=self.db)))

    def test_17_groth16_square_is_a_pairing_check(self):
        vk, pk = qps_snark.snark_setup()
        enrolled = cmd_enroll_snark(db=self.db, backend_id=self.backend_id, vk=vk)
        self.assertFalse(enrolled["trusted_setup_retained"])
        self.assertEqual(enrolled["scheme"], SCHEME_SNARK)
        witness = int("123456789abc", 16)
        proof = qps_snark.prove_square(pk, witness)
        self.assertNotIn(format(witness, "x"), canon(proof))
        checked = cmd_verify_snark(db=self.db, backend_id=self.backend_id, proof=proof)
        self.assertTrue(checked["verified"])
        self.assertEqual(checked["public_y"], format((witness * witness) % qps_snark.CURVE_ORDER, "x"))
        self.assertFalse(checked["witness_present"])
        blob = canon(cmd_export_json(db=self.db))
        self.assertNotIn(format(witness, "x"), blob)
        self.assertNotIn("tau", blob)
        bad = dict(proof)
        bad["public_y"] = "2"
        with self.assertRaises(BackendError) as ctx:
            cmd_verify_snark(db=self.db, backend_id=self.backend_id, proof=bad)
        self.assertEqual(ctx.exception.code, "PROOF_INVALID")
        again = cmd_enroll_snark(db=self.db, backend_id=self.backend_id, vk=vk)
        self.assertTrue(again["idempotent_replay"])


def _parser():
    parser = argparse.ArgumentParser(prog="qps_crypto_backend.py", add_help=False)
    parser.add_argument("command", nargs="?")
    parser.add_argument("--db")
    parser.add_argument("--backend-id")
    parser.add_argument("--public-key")
    parser.add_argument("--statement-json")
    parser.add_argument("--proof-json")
    parser.add_argument("--circuit-json")
    parser.add_argument("--secret-file")
    parser.add_argument("--commitment")
    parser.add_argument("--bits", type=int)
    parser.add_argument("--pk-file")
    parser.add_argument("--vk-json")
    return parser


def _run(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        emit({
            "commands": [
                "bench",
                "enroll-snark",
                "enroll",
                "export-json",
                "init",
                "prove-bulletproof",
                "prove-fhe",
                "prove-open",
                "prove-range",
                "prove-snark",
                "prove-zk",
                "revoke",
                "self-test",
                "verify-bulletproof",
                "verify-chain",
                "verify-fhe",
                "verify-open",
                "verify-range",
                "verify-snark",
                "verify-zk",
            ],
            "fhe_full": False,
            "ok": True,
            "schemes": SCHEMES,
        })
        return 0
    if argv[0] == "self-test":
        if len(argv) != 1:
            raise BackendError("USAGE", "self-test takes no arguments")
        report = run_self_test()
        emit(report)
        return 0 if report["ok"] else 1
    if argv[0] == "bench":
        args = _parser().parse_args(argv)
        report = run_bench(
            rounds=3 if args.rounds is None else args.rounds,
            bits=4 if args.bits is None else args.bits,
        )
        emit(report)
        return 0 if report.get("ok") else 1
    args = _parser().parse_args(argv)
    command = args.command
    if command == "init":
        result = cmd_init(db=args.db)
    elif command == "enroll":
        result = cmd_enroll(db=args.db, backend_id=args.backend_id, public_key=args.public_key)
    elif command == "prove-zk":
        scalar = _read_secret_file(args.secret_file)
        statement = parse_statement(_load_json_arg(args.statement_json, "statement"))
        proof = prove_schnorr(scalar, statement, parse_token("backend_id", args.backend_id))
        result = {
            "backend_id": args.backend_id,
            "ok": True,
            "proof": proof,
            "public_key": proof["Y"],
            "scheme": SCHEME_ZK,
        }
    elif command == "prove-fhe":
        scalar = _read_secret_file(args.secret_file)
        circuit = _load_json_arg(args.circuit_json, "circuit")
        backend_id = parse_token("backend_id", args.backend_id)
        proved = prove_fhe(scalar, backend_id, circuit)
        result = {
            "backend_id": backend_id,
            "ok": True,
            "proof": proved["proof"],
            "public_key": proved["proof"]["Y"],
            "scheme": SCHEME_FHE,
            "statement_hash": proved["statement_hash"],
        }
    elif command == "prove-open":
        message, blinding = _read_opening_file(args.secret_file)
        statement = parse_statement(_load_json_arg(args.statement_json, "statement"))
        backend_id = parse_token("backend_id", args.backend_id)
        proof = prove_opening(message, blinding, statement, backend_id)
        result = {
            "backend_id": backend_id,
            "commitment": proof["C"],
            "ok": True,
            "proof": proof,
            "scheme": SCHEME_OPEN,
        }
    elif command == "prove-range":
        message, blinding = _read_opening_file(args.secret_file)
        statement = parse_statement(_load_json_arg(args.statement_json, "statement"))
        backend_id = parse_token("backend_id", args.backend_id)
        proof = prove_range(message, blinding, args.bits, statement, backend_id)
        result = {
            "backend_id": backend_id,
            "commitment": proof["C"],
            "ok": True,
            "proof": proof,
            "scheme": SCHEME_RANGE,
        }
    elif command == "prove-bulletproof":
        message, blinding = _read_opening_file(args.secret_file)
        statement = parse_statement(_load_json_arg(args.statement_json, "statement"))
        backend_id = parse_token("backend_id", args.backend_id)
        proof = prove_bulletproof(message, blinding, args.bits, statement, backend_id)
        result = {
            "backend_id": backend_id,
            "commitment": proof["V"],
            "ok": True,
            "proof": proof,
            "scheme": SCHEME_BULLET,
            "trusted_setup": False,
        }
    elif command == "verify-bulletproof":
        result = cmd_verify_bulletproof(
            db=args.db,
            backend_id=args.backend_id,
            statement=_load_json_arg(args.statement_json, "statement"),
            commitment=args.commitment,
            proof=_load_json_arg(args.proof_json, "proof"),
        )
    elif command == "enroll-snark":
        result = cmd_enroll_snark(
            db=args.db,
            backend_id=args.backend_id,
            vk=_load_json_arg(args.vk_json, "vk"),
        )
    elif command == "prove-snark":
        witness = _read_witness_file(args.secret_file)
        if not args.pk_file:
            _fail("MISSING_FIELD", "proving key file is required", "pk")
        with open(args.pk_file, "r", encoding="utf-8") as handle:
            pk = _load_json_arg(handle.read(), "pk")
        proof = qps_snark.prove_square(pk, witness)
        result = {
            "ok": True,
            "proof": proof,
            "public_y": proof["public_y"],
            "scheme": SCHEME_SNARK,
            "trusted_setup_retained": False,
        }
    elif command == "verify-snark":
        result = cmd_verify_snark(
            db=args.db,
            backend_id=args.backend_id,
            proof=_load_json_arg(args.proof_json, "proof"),
        )
    elif command == "verify-open":
        result = cmd_verify_open(
            db=args.db,
            backend_id=args.backend_id,
            statement=_load_json_arg(args.statement_json, "statement"),
            commitment=args.commitment,
            proof=_load_json_arg(args.proof_json, "proof"),
        )
    elif command == "verify-range":
        result = cmd_verify_range(
            db=args.db,
            backend_id=args.backend_id,
            statement=_load_json_arg(args.statement_json, "statement"),
            commitment=args.commitment,
            proof=_load_json_arg(args.proof_json, "proof"),
        )
    elif command == "verify-zk":
        result = cmd_verify_zk(
            db=args.db,
            backend_id=args.backend_id,
            statement=_load_json_arg(args.statement_json, "statement"),
            proof=_load_json_arg(args.proof_json, "proof"),
        )
    elif command == "verify-fhe":
        result = cmd_verify_fhe(
            db=args.db,
            backend_id=args.backend_id,
            circuit=_load_json_arg(args.circuit_json, "circuit"),
            proof=_load_json_arg(args.proof_json, "proof"),
        )
    elif command == "revoke":
        result = cmd_revoke(db=args.db, backend_id=args.backend_id)
    elif command == "verify-chain":
        result = cmd_verify_chain(db=args.db)
    elif command == "export-json":
        result = cmd_export_json(db=args.db)
    else:
        raise BackendError("USAGE", "unknown command")
    emit(result)
    return 0 if result.get("ok") else 1


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    try:
        return _run(list(argv))
    except BackendError as exc:
        emit(exc.to_dict())
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
