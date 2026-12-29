#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-SAEL-1.1-qps-human-gate
# Copyright (c) 2026 Cory Michael Miller. QuickPrompt Solutions™.
# See LICENSE.md. Source-available. Not an open-source license.
"""Groth16 on BN254 for one public circuit: prove knowledge of w with w^2 = y.

The pairing is the BN254 ate pairing (the alt_bn128 parameters used by
Ethereum). Verification is the Groth16 product of pairings. A proof that
does not satisfy that equation is rejected.

This is not a universal circuit compiler. The only enrolled statement is
``square``. The setup trapdoor is a local variable and is not returned.
The proving key contains group elements, not the trapdoor scalars.
"""

from __future__ import annotations

import hashlib
import json
import secrets


FIELD_MODULUS = 21888242871839275222246405745257275088696311157297823662689037894645226208583
CURVE_ORDER = 21888242871839275222246405745257275088548364400416034343698204186575808495617
ATE_LOOP_COUNT = 29793968203157093288
ATE_LOOP_BITS = 63
SCHEME = "groth16-bn254-square"
CIRCUIT = "square"


def _mod(number):
    return number % FIELD_MODULUS


class FQ(object):
    __slots__ = ("n",)

    def __init__(self, value):
        self.n = int(value) % FIELD_MODULUS

    def __add__(self, other):
        return FQ(self.n + _as_fq(other).n)

    def __sub__(self, other):
        return FQ(self.n - _as_fq(other).n)

    def __mul__(self, other):
        return FQ(self.n * _as_fq(other).n)

    def __neg__(self):
        return FQ(-self.n)

    def __truediv__(self, other):
        return self * _as_fq(other).inv()

    def __pow__(self, exponent):
        return FQ(pow(self.n, int(exponent), FIELD_MODULUS))

    def __eq__(self, other):
        if other is None:
            return False
        return self.n == _as_fq(other).n

    def inv(self):
        if self.n == 0:
            raise ZeroDivisionError("FQ inverse of zero")
        return FQ(pow(self.n, FIELD_MODULUS - 2, FIELD_MODULUS))

    def __repr__(self):
        return "FQ({})".format(self.n)


def _as_fq(value):
    return value if isinstance(value, FQ) else FQ(value)


class FQ2(object):
    """a + b i, i^2 = -1."""

    __slots__ = ("c0", "c1")

    def __init__(self, c0, c1=0):
        self.c0 = _as_fq(c0)
        self.c1 = _as_fq(c1)

    def __add__(self, other):
        other = _as_fq2(other)
        return FQ2(self.c0 + other.c0, self.c1 + other.c1)

    def __sub__(self, other):
        other = _as_fq2(other)
        return FQ2(self.c0 - other.c0, self.c1 - other.c1)

    def __mul__(self, other):
        if not isinstance(other, FQ2):
            scalar = _as_fq(other)
            return FQ2(self.c0 * scalar, self.c1 * scalar)
        a, b = self.c0, self.c1
        c, d = other.c0, other.c1
        return FQ2(a * c - b * d, a * d + b * c)

    def __neg__(self):
        return FQ2(-self.c0, -self.c1)

    def __truediv__(self, other):
        return self * _as_fq2(other).inv()

    def __pow__(self, exponent):
        result = FQ2(1, 0)
        base = self
        exp = int(exponent)
        if exp < 0:
            base = base.inv()
            exp = -exp
        while exp:
            if exp & 1:
                result = result * base
            base = base * base
            exp >>= 1
        return result

    def __eq__(self, other):
        if other is None:
            return False
        other = _as_fq2(other)
        return self.c0 == other.c0 and self.c1 == other.c1

    def inv(self):
        factor = (self.c0 * self.c0 + self.c1 * self.c1).inv()
        return FQ2(self.c0 * factor, -self.c1 * factor)

    def coeffs(self):
        return (self.c0.n, self.c1.n)


def _as_fq2(value):
    if isinstance(value, FQ2):
        return value
    if isinstance(value, FQ):
        return FQ2(value, 0)
    return FQ2(value, 0)


class FQ12(object):
    """Degree-12 extension modulo x^12 - 18 x^6 + 82."""

    __slots__ = ("c",)

    def __init__(self, coeffs):
        values = [_as_fq(item) for item in coeffs]
        if len(values) < 12:
            values.extend(FQ(0) for _ in range(12 - len(values)))
        self.c = _reduce(values)

    @staticmethod
    def one():
        return FQ12([1] + [0] * 11)

    @staticmethod
    def zero():
        return FQ12([0] * 12)

    def __add__(self, other):
        other = _as_fq12(other)
        return FQ12([self.c[i] + other.c[i] for i in range(12)])

    def __sub__(self, other):
        other = _as_fq12(other)
        return FQ12([self.c[i] - other.c[i] for i in range(12)])

    def __mul__(self, other):
        if not isinstance(other, FQ12):
            scalar = _as_fq(other)
            return FQ12([item * scalar for item in self.c])
        raw = [FQ(0) for _ in range(23)]
        for i in range(12):
            if self.c[i].n == 0:
                continue
            for j in range(12):
                raw[i + j] = raw[i + j] + self.c[i] * other.c[j]
        return FQ12(raw)

    def __neg__(self):
        return FQ12([-item for item in self.c])

    def __truediv__(self, other):
        return self * _as_fq12(other).inv()

    def __pow__(self, exponent):
        result = FQ12.one()
        base = self
        exp = int(exponent)
        if exp < 0:
            base = base.inv()
            exp = -exp
        while exp:
            if exp & 1:
                result = result * base
            base = base * base
            exp >>= 1
        return result

    def __eq__(self, other):
        other = _as_fq12(other)
        return all(self.c[i] == other.c[i] for i in range(12))

    def inv(self):
        return FQ12(_poly_inv(self.c))


def _as_fq12(value):
    if isinstance(value, FQ12):
        return value
    return FQ12([_as_fq(value)] + [FQ(0)] * 11)


def _reduce(coeffs):
    values = list(coeffs)
    for degree in range(len(values) - 1, 11, -1):
        head = values[degree]
        if head.n == 0:
            continue
        # x^degree = x^{degree-12} * (18 x^6 - 82)
        values[degree - 6] = values[degree - 6] + head * 18
        values[degree - 12] = values[degree - 12] - head * 82
        values[degree] = FQ(0)
    return values[:12]


def _poly_trim(coeffs):
    last = len(coeffs) - 1
    while last > 0 and coeffs[last].n == 0:
        last -= 1
    return coeffs[: last + 1]


def _poly_divmod(numer, denom):
    numer = [FQ(item.n) for item in numer]
    denom = _poly_trim(denom)
    if len(denom) == 1 and denom[0].n == 0:
        raise ZeroDivisionError("FQ12 modulus")
    inv_lead = denom[-1].inv()
    while len(numer) >= len(denom):
        if numer[-1].n == 0:
            numer.pop()
            continue
        factor = numer[-1] * inv_lead
        shift = len(numer) - len(denom)
        for index, coeff in enumerate(denom):
            numer[shift + index] = numer[shift + index] - factor * coeff
        while numer and numer[-1].n == 0:
            numer.pop()
        if not numer:
            numer = [FQ(0)]
    return numer


def _poly_inv(value_coeffs):
    # Extended Euclid against x^12 - 18 x^6 + 82.
    modulus = [FQ(0) for _ in range(13)]
    modulus[0] = FQ(82)
    modulus[6] = FQ(-18)
    modulus[12] = FQ(1)
    r0 = modulus
    r1 = _poly_trim([FQ(item.n) for item in value_coeffs])
    s0 = [FQ(0)]
    s1 = [FQ(1)]
    while not (len(r1) == 1 and r1[0].n == 0):
        q, rem = _poly_quot_rem(r0, r1)
        r0, r1 = r1, rem if rem else [FQ(0)]
        s0, s1 = s1, _poly_sub(s0, _poly_mul(q, s1))
    if len(r0) != 1:
        raise ZeroDivisionError("FQ12 element is not invertible")
    scale = r0[0].inv()
    inverse = [coeff * scale for coeff in s0]
    return _reduce(inverse + [FQ(0)] * 12)


def _poly_mul(left, right):
    out = [FQ(0) for _ in range(len(left) + len(right) - 1)]
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            out[i + j] = out[i + j] + a * b
    return _poly_trim(out)


def _poly_sub(left, right):
    size = max(len(left), len(right))
    out = []
    for index in range(size):
        a = left[index] if index < len(left) else FQ(0)
        b = right[index] if index < len(right) else FQ(0)
        out.append(a - b)
    return _poly_trim(out)


def _poly_quot_rem(numer, denom):
    numer = [FQ(item.n) for item in numer]
    denom = _poly_trim(denom)
    inv_lead = denom[-1].inv()
    quot = [FQ(0) for _ in range(max(1, len(numer) - len(denom) + 1))]
    while len(numer) >= len(denom) and not (len(numer) == 1 and numer[0].n == 0):
        if numer[-1].n == 0:
            numer.pop()
            continue
        factor = numer[-1] * inv_lead
        shift = len(numer) - len(denom)
        if shift >= len(quot):
            quot.extend(FQ(0) for _ in range(shift - len(quot) + 1))
        quot[shift] = factor
        for index, coeff in enumerate(denom):
            numer[shift + index] = numer[shift + index] - factor * coeff
        while len(numer) > 1 and numer[-1].n == 0:
            numer.pop()
    if not numer:
        numer = [FQ(0)]
    return _poly_trim(quot), numer


def is_inf(point):
    return point is None


def is_on_curve(point, curve_b):
    if is_inf(point):
        return True
    x, y = point
    return y * y - x * x * x == curve_b


def double(point):
    if is_inf(point):
        return None
    x, y = point
    if y == y * 0:
        return None
    slope = (x * x * 3) / (y * 2)
    new_x = slope * slope - x * 2
    new_y = slope * (x - new_x) - y
    return (new_x, new_y)


def add(p1, p2):
    if is_inf(p1):
        return p2
    if is_inf(p2):
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 == y2:
        return double(p1)
    if x1 == x2:
        return None
    slope = (y2 - y1) / (x2 - x1)
    new_x = slope * slope - x1 - x2
    new_y = slope * (x1 - new_x) - y1
    return (new_x, new_y)


def neg(point):
    if is_inf(point):
        return None
    x, y = point
    return (x, -y)


def multiply(point, scalar):
    scalar = int(scalar) % CURVE_ORDER
    if scalar == 0 or is_inf(point):
        return None
    result = None
    base = point
    while scalar:
        if scalar & 1:
            result = add(result, base)
        base = double(base)
        scalar >>= 1
    return result


G1 = (FQ(1), FQ(2))
B1 = FQ(3)
G2 = (
    FQ2(
        10857046999023057135944570762232829481370756359578518086990519993285655852781,
        11559732032986387107991004021392285783925812861821192530917403151452391805634,
    ),
    FQ2(
        8495653923123431417604973247489272438418190587263600148770280649306958101930,
        4082367875863433681332203403145435568316851327593401208105741076214120093531,
    ),
)
B2 = FQ2(3, 0) / FQ2(9, 1)
B12 = FQ12([3] + [0] * 11)
W = FQ12([0, 1] + [0] * 10)


def twist(point):
    if is_inf(point):
        return None
    x, y = point
    x_coeffs = (x.c0 - x.c1 * 9, x.c1)
    y_coeffs = (y.c0 - y.c1 * 9, y.c1)
    nx = FQ12([x_coeffs[0]] + [0] * 5 + [x_coeffs[1]] + [0] * 5)
    ny = FQ12([y_coeffs[0]] + [0] * 5 + [y_coeffs[1]] + [0] * 5)
    return (nx * (W ** 2), ny * (W ** 3))


def linefunc(p1, p2, target):
    x1, y1 = p1
    x2, y2 = p2
    xt, yt = target
    if x1 != x2:
        slope = (y2 - y1) / (x2 - x1)
        return slope * (xt - x1) - (yt - y1)
    if y1 == y2:
        slope = (x1 * x1 * 3) / (y1 * 2)
        return slope * (xt - x1) - (yt - y1)
    return xt - x1


def _cast_g1(point):
    if is_inf(point):
        return None
    x, y = point
    return (FQ12([x.n] + [0] * 11), FQ12([y.n] + [0] * 11))


def miller_loop(q_point, p_point):
    if is_inf(q_point) or is_inf(p_point):
        return FQ12.one()
    acc = q_point
    value = FQ12.one()
    for bit in range(ATE_LOOP_BITS, -1, -1):
        value = value * value * linefunc(acc, acc, p_point)
        acc = double(acc)
        if ATE_LOOP_COUNT & (1 << bit):
            value = value * linefunc(acc, q_point, p_point)
            acc = add(acc, q_point)
    q1 = (q_point[0] ** FIELD_MODULUS, q_point[1] ** FIELD_MODULUS)
    nq2 = (q1[0] ** FIELD_MODULUS, -(q1[1] ** FIELD_MODULUS))
    value = value * linefunc(acc, q1, p_point)
    acc = add(acc, q1)
    value = value * linefunc(acc, nq2, p_point)
    exponent = (FIELD_MODULUS ** 12 - 1) // CURVE_ORDER
    return value ** exponent


def pairing(q_point, p_point):
    if not is_on_curve(q_point, B2) or not is_on_curve(p_point, B1):
        raise ValueError("pairing input is not on the curve")
    return miller_loop(twist(q_point), _cast_g1(p_point))


def assert_curve():
    if not is_on_curve(G1, B1):
        raise ValueError("G1 is not on BN254")
    if not is_on_curve(G2, B2):
        raise ValueError("G2 is not on the BN254 twist")
    if multiply(G1, CURVE_ORDER) is not None:
        raise ValueError("G1 order check failed")


def _hex_int(number):
    return format(int(number), "x")


def _parse_int(value):
    if not isinstance(value, str) or not value or any(ch not in "0123456789abcdef" for ch in value):
        raise ValueError("malformed hex point")
    return int(value, 16)


def enc_g1(point):
    if is_inf(point):
        return {"inf": True}
    return {"x": _hex_int(point[0].n), "y": _hex_int(point[1].n)}


def enc_g2(point):
    if is_inf(point):
        return {"inf": True}
    return {
        "x0": _hex_int(point[0].c0.n),
        "x1": _hex_int(point[0].c1.n),
        "y0": _hex_int(point[1].c0.n),
        "y1": _hex_int(point[1].c1.n),
    }


def dec_g1(blob):
    if not isinstance(blob, dict):
        raise ValueError("malformed G1 point")
    if blob.get("inf") is True:
        return None
    point = (FQ(_parse_int(blob["x"])), FQ(_parse_int(blob["y"])))
    if not is_on_curve(point, B1):
        raise ValueError("G1 point is not on the curve")
    return point


def dec_g2(blob):
    if not isinstance(blob, dict):
        raise ValueError("malformed G2 point")
    if blob.get("inf") is True:
        return None
    point = (
        FQ2(_parse_int(blob["x0"]), _parse_int(blob["x1"])),
        FQ2(_parse_int(blob["y0"]), _parse_int(blob["y1"])),
    )
    if not is_on_curve(point, B2):
        raise ValueError("G2 point is not on the curve")
    return point


def _rand_scalar():
    return secrets.randbelow(CURVE_ORDER - 1) + 1


# Wire polynomials for w * w = y are constants: one evaluation point.
# Index 0 is the constant 1, index 1 is public y, index 2 is private w.
_U = (0, 0, 1)
_V = (0, 0, 1)
_W = (0, 1, 0)


def _linear(alpha, beta, index):
    return (beta * _U[index] + alpha * _V[index] + _W[index]) % CURVE_ORDER


def snark_setup():
    """Return (verifying_key, proving_key). The trapdoor scalars are not in either."""
    assert_curve()
    alpha = _rand_scalar()
    beta = _rand_scalar()
    gamma = _rand_scalar()
    delta = _rand_scalar()
    gamma_inv = pow(gamma, -1, CURVE_ORDER)
    delta_inv = pow(delta, -1, CURVE_ORDER)
    ic = [
        multiply(G1, (_linear(alpha, beta, index) * gamma_inv) % CURVE_ORDER)
        for index in (0, 1)
    ]
    vk = {
        "alpha_g1": enc_g1(multiply(G1, alpha)),
        "beta_g2": enc_g2(multiply(G2, beta)),
        "circuit": CIRCUIT,
        "delta_g2": enc_g2(multiply(G2, delta)),
        "gamma_g2": enc_g2(multiply(G2, gamma)),
        "ic": [enc_g1(point) for point in ic],
        "scheme": SCHEME,
    }
    pk = {
        "alpha_g1": vk["alpha_g1"],
        "beta_g1": enc_g1(multiply(G1, beta)),
        "beta_g2": vk["beta_g2"],
        "delta_g1": enc_g1(multiply(G1, delta)),
        "delta_g2": vk["delta_g2"],
        "private_g1": enc_g1(multiply(G1, (_linear(alpha, beta, 2) * delta_inv) % CURVE_ORDER)),
        "scheme": SCHEME,
    }
    return vk, pk


def prove_square(pk, witness):
    """Prove knowledge of witness. Returns the public square and the proof."""
    if isinstance(witness, bool) or not isinstance(witness, int):
        raise ValueError("witness must be an integer")
    witness %= CURVE_ORDER
    public = (witness * witness) % CURVE_ORDER
    r = _rand_scalar()
    s = _rand_scalar()
    alpha_g1 = dec_g1(pk["alpha_g1"])
    beta_g1 = dec_g1(pk["beta_g1"])
    beta_g2 = dec_g2(pk["beta_g2"])
    delta_g1 = dec_g1(pk["delta_g1"])
    delta_g2 = dec_g2(pk["delta_g2"])
    private = dec_g1(pk["private_g1"])
    # u2(tau) = v2(tau) = 1, so the witness contributes witness * G.
    proof_a = add(add(alpha_g1, multiply(G1, witness)), multiply(delta_g1, r))
    proof_b1 = add(add(beta_g1, multiply(G1, witness)), multiply(delta_g1, s))
    proof_b2 = add(add(beta_g2, multiply(G2, witness)), multiply(delta_g2, s))
    proof_c = add(multiply(private, witness), multiply(proof_a, s))
    proof_c = add(proof_c, multiply(proof_b1, r))
    proof_c = add(proof_c, neg(multiply(delta_g1, (r * s) % CURVE_ORDER)))
    proof = {
        "A": enc_g1(proof_a),
        "B": enc_g2(proof_b2),
        "C": enc_g1(proof_c),
        "public_y": _hex_int(public),
        "scheme": SCHEME,
    }
    return proof


def verify_square(vk, proof):
    if not isinstance(vk, dict) or vk.get("scheme") != SCHEME or vk.get("circuit") != CIRCUIT:
        raise ValueError("verifying key is not the enrolled square circuit")
    if not isinstance(proof, dict) or proof.get("scheme") != SCHEME:
        raise ValueError("proof scheme is not groth16-bn254-square")
    public = _parse_int(proof["public_y"]) % CURVE_ORDER
    proof_a = dec_g1(proof["A"])
    proof_b = dec_g2(proof["B"])
    proof_c = dec_g1(proof["C"])
    ic = [dec_g1(point) for point in vk["ic"]]
    if len(ic) != 2:
        raise ValueError("verifying key inputs are malformed")
    vk_x = add(ic[0], multiply(ic[1], public))
    left = pairing(proof_b, proof_a)
    right = pairing(dec_g2(vk["beta_g2"]), dec_g1(vk["alpha_g1"]))
    right = right * pairing(dec_g2(vk["gamma_g2"]), vk_x)
    right = right * pairing(dec_g2(vk["delta_g2"]), proof_c)
    return left == right


def vk_hides_trapdoor(vk, *scalars):
    blob = json.dumps(vk, sort_keys=True)
    for scalar in scalars:
        if format(int(scalar), "x") in blob:
            return False
    return True


def proof_digest(proof):
    body = json.dumps(proof, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()
