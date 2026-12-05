"""Public smoke tests for 5G AKA vectors."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from aka5g import (
    MAX_SQN,
    MAX_STEP,
    auth_step,
    autn_value,
    derive_vectors,
    evaluate,
    parse_subscription,
    sqn_step,
    verify_response,
)

K = "0123456789abcdef0123456789abcdef"
OPC = "fedcba9876543210fedcba9876543210"
SN = "internet.mnc001.mcc001"
SUB = K + "|" + OPC + "|" + SN
RAND = "a" * 32
SQN = "00000000000a"
AMF = "8000"


def vectors(rand=RAND, sqn=SQN, amf=AMF, sn=SN, key=K):
    def derive(parts):
        return hmac.new(bytes.fromhex(key), "|".join(parts).encode("utf-8"),
                        hashlib.sha256).digest()

    mac = derive(("mac", rand, sqn, amf))[:16].hex()
    res = derive(("res", rand, sn))[:8].hex()
    res_star = derive(("res*", res, sn))[:8].hex()
    return mac, res, res_star


def ctx(**extra):
    mac, _, res_star = vectors()
    base = {
        "state": "challenged",
        "event": "respond",
        "rand": RAND,
        "amf": AMF,
        "sqn": SQN,
        "last_sqn": "000000000009",
        "auth": res_star,
    }
    base.update(extra)
    return base


def test_subscription_surface() -> None:
    sub = parse_subscription(SUB)
    assert (sub["k"], sub["opc"], sub["sn"]) == (K, OPC, SN)
    assert parse_subscription(K.upper() + "|" + OPC + "|" + SN)["k"] == K
    for bad in (
        K + "|" + OPC,
        SUB + "|extra",
        K[:31] + "|" + OPC + "|" + SN,
        K + "|" + OPC[:30] + "|" + SN,
        K + "|" + OPC + "|" + "ab",
        K + "|" + OPC + "|" + "Internet.mnc001.mcc001",
        K + "|" + OPC + "|" + ".mnc001.mcc001",
        K + "|" + OPC + "|" + "internet..mnc001",
        K + "|" + OPC + "|" + "internet/mnc001",
        "",
    ):
        with pytest.raises(ValueError):
            parse_subscription(bad)
    assert derive_vectors(parse_subscription(SUB), RAND, SQN, AMF)["mac"] \
        == vectors()[0]


def test_derived_vectors() -> None:
    sub = parse_subscription(SUB)
    got = derive_vectors(sub, RAND, SQN, AMF)
    mac, res, res_star = vectors()
    assert got["mac"] == mac
    assert got["res"] == res
    assert got["res_star"] == res_star
    assert len(got["mac"]) == 32 and len(got["res"]) == 16
    assert got["autn"] == SQN + AMF + mac
    changed = derive_vectors(sub, RAND, "00000000000b", AMF)
    assert changed["mac"] != mac
    assert changed["res"] == res
    with pytest.raises(ValueError):
        derive_vectors(sub, "a" * 31, SQN, AMF)
    with pytest.raises(ValueError):
        derive_vectors(sub, RAND, SQN, "800")


def test_autn_layout() -> None:
    mac, _, _ = vectors()
    token = autn_value(SQN, AMF, mac)
    assert token == SQN + AMF + mac
    assert len(token) == 48
    assert token[0:12] == SQN and token[12:16] == AMF and token[16:] == mac
    with pytest.raises(ValueError):
        autn_value(SQN[:10], AMF, mac)
    with pytest.raises(ValueError):
        autn_value(SQN, AMF, mac[:31])


def test_sequence_ladder_and_replay() -> None:
    assert sqn_step(SQN, 1) == "00000000000b"
    assert sqn_step(SQN, 0) == SQN
    assert sqn_step("ffffffffffff", 1) == "000000000000"
    assert sqn_step("00ffffffffff", 1) == "010000000000"
    assert sqn_step("000000000000", MAX_STEP) == format(MAX_STEP, "012x")
    with pytest.raises(ValueError):
        sqn_step(SQN, MAX_STEP + 1)
    with pytest.raises(ValueError):
        sqn_step(SQN, -1)
    with pytest.raises(ValueError):
        sqn_step(SQN, True)
    mac, _, res_star = vectors()
    token = autn_value(SQN, AMF, mac)
    sub = parse_subscription(SUB)
    assert verify_response(sub, RAND, "000000000009", token, res_star) is True
    assert verify_response(sub, RAND, SQN, token, res_star) is False
    assert verify_response(sub, RAND, "00000000000b", token, res_star) is False


def test_ladder_and_pipeline() -> None:
    assert auth_step("idle", "challenge") == "challenged"
    assert auth_step("challenged", "respond") == "authenticated"
    assert auth_step("challenged", "reject") == "rejected"
    assert auth_step("authenticated", "consume") == "consumed"
    assert auth_step("authenticated", "reject") == "rejected"
    for event in ("challenge", "respond", "consume", "reject"):
        with pytest.raises(ValueError):
            auth_step("consumed", event)
        with pytest.raises(ValueError):
            auth_step("rejected", event)
    with pytest.raises(ValueError):
        auth_step("idle", "respond")
    out = evaluate(SUB, ctx())
    assert out["verdict"] == "allow"
    assert out["stage"] == "settle"
    assert (out["state"], out["sqn"]) == ("authenticated", SQN)
    assert out["auth_ok"] is True
    assert out["mac"] == vectors()[0]
    assert evaluate(SUB, ctx(rand="zz"))["reason"] == "bad_rand"
    assert evaluate(SUB, ctx(last_sqn=SQN))["reason"] == "replay"
    assert evaluate(SUB, ctx(auth="0" * 16))["reason"] == "bad_response"
    assert evaluate(SUB, ctx(state="idle"))["reason"] == "event_mismatch"