"""5G AKA subscription handling for the home network.

A subscription is one pipe separated record with the long term key, the
operator code and the serving network name.  Authentication vectors are
derived with HMAC-SHA256: the message authentication code binds the random
challenge, the sequence number and the authentication management field, the
response binds the random challenge and the serving network name, and the
resynchronisation response binds the response together with that name.  The
authentication token is the sequence number, the management field and the
message authentication code laid out in that order.

``evaluate`` walks parse, rand, amf, sqn, replay, response, state, transition
and settle.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
STATES = ("idle", "challenged", "authenticated", "consumed", "rejected")
EVENTS = ("challenge", "respond", "consume", "reject")
TERMINAL = ("consumed", "rejected")
MAX_SQN = (1 << 48) - 1
MAX_STEP = 1 << 30
MIN_NAME = 3
MAX_NAME = 63
MIN_SECRET = 16
MAX_SECRET = 64
_HEX = set("0123456789abcdef")
_NAME = set("abcdefghijklmnopqrstuvwxyz0123456789.-")
_TRANSITIONS = {
    ("idle", "challenge"): "challenged",
    ("challenged", "respond"): "authenticated",
    ("challenged", "reject"): "rejected",
    ("authenticated", "consume"): "consumed",
    ("authenticated", "reject"): "rejected",
}
_NEED_STATE = {
    "challenge": ("idle",),
    "respond": ("challenged",),
    "consume": ("authenticated",),
    "reject": ("challenged", "authenticated"),
}
_ERROR = "invalid authentication record"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "sqn": None,
    "mac": None,
    "res": None,
    "res_star": None,
    "auth_ok": False,
    "state": None,
}


def _hex(value, length):
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip().lower()
    if len(text) != length or set(text) - _HEX:
        raise ValueError(_ERROR)
    return text


def _name(value):
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip()
    if not MIN_NAME <= len(text) <= MAX_NAME:
        raise ValueError(_ERROR)
    if set(text) - _NAME:
        raise ValueError(_ERROR)
    if text[0] in ".-" or text[-1] in ".-":
        raise ValueError(_ERROR)
    if any(left in ".-" and right in ".-" for left, right in zip(text, text[1:])):
        raise ValueError(_ERROR)
    return text


def parse_subscription(text):
    """Return the long term key, operator code and serving network name."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    parts = [part.strip() for part in text.split("|")]
    if len(parts) != 3 or any(not part for part in parts):
        raise ValueError(_ERROR)
    return {
        "k": _hex(parts[0], 32),
        "opc": _hex(parts[1], 32),
        "sn": _name(parts[2]),
    }


def _derive(key, parts):
    raw = "|".join(parts).encode("utf-8")
    return hmac.new(key, raw, hashlib.sha256).digest()


def derive_vectors(sub, rand, sqn, amf):
    """Return the authentication vectors for one challenge."""
    if not isinstance(sub, dict):
        raise ValueError(_ERROR)
    try:
        key = bytes.fromhex(_hex(sub["k"], 32))
        sn = _name(sub["sn"])
    except (KeyError, TypeError, ValueError):
        raise ValueError(_ERROR) from None
    challenge = _hex(rand, 32)
    sequence = _hex(sqn, 12)
    field = _hex(amf, 4)
    mac = _derive(key, ("mac", challenge, sequence, field))[:16].hex()
    res = _derive(key, ("res", challenge, sn))[:8].hex()
    res_star = _derive(key, ("res*", res, sn))[:8].hex()
    return {
        "sqn": sequence,
        "amf": field,
        "mac": mac,
        "res": res,
        "res_star": res_star,
        "autn": sequence + field + mac,
    }


def autn_value(sqn, amf, mac):
    """Return the authentication token laid out as sequence, field, code."""
    return _hex(sqn, 12) + _hex(amf, 4) + _hex(mac, 32)


def sqn_step(sqn, delta):
    """Return the next sequence number after one non negative step."""
    sequence = _hex(sqn, 12)
    if isinstance(delta, bool) or not isinstance(delta, int):
        raise ValueError(_ERROR)
    if not 0 <= delta <= MAX_STEP:
        raise ValueError(_ERROR)
    value = int(sequence, 16)
    if not 0 <= value <= MAX_SQN:
        raise ValueError(_ERROR)
    return format((value + delta) % (1 << 48), "012x")


def verify_response(sub, rand, last_sqn, autn, res_star):
    """Return True only for a fresh token with the expected response."""
    if not isinstance(sub, dict):
        raise ValueError(_ERROR)
    token = _hex(autn, 48)
    given = _hex(res_star, 16)
    last = _hex(last_sqn, 12)
    sequence = token[0:12]
    field = token[12:16]
    vectors = derive_vectors(sub, rand, sequence, field)
    if not hmac.compare_digest(token[16:], vectors["mac"]):
        return False
    if int(sequence, 16) <= int(last, 16):
        return False
    return hmac.compare_digest(given, vectors["res_star"])


def auth_step(state, event):
    """Return the successor authentication state; consumed and rejected final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic authentication verdict."""
    result = dict(_EMPTY)
    try:
        sub = parse_subscription(text)
        state = ctx["state"]
        event = ctx["event"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "rand"
    result["reason"] = "bad_rand"
    try:
        challenge = _hex(ctx["rand"], 32)
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "amf"
    result["reason"] = "bad_amf"
    try:
        field = _hex(ctx["amf"], 4)
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "sqn"
    result["reason"] = "bad_sqn"
    try:
        sequence = _hex(ctx["sqn"], 12)
        last = _hex(ctx["last_sqn"], 12)
    except (ValueError, KeyError, TypeError):
        return result
    result["sqn"] = sequence
    result["stage"] = "replay"
    result["reason"] = "replay"
    if int(sequence, 16) <= int(last, 16):
        return result
    result["stage"] = "response"
    result["reason"] = "bad_response"
    try:
        vectors = derive_vectors(sub, challenge, sequence, field)
        given = _hex(ctx["auth"], 16)
    except (ValueError, KeyError, TypeError):
        return result
    result["mac"] = vectors["mac"]
    result["res"] = vectors["res"]
    result["res_star"] = vectors["res_star"]
    if not hmac.compare_digest(given, vectors["res_star"]):
        return result
    result["auth_ok"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = auth_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "STATES",
    "EVENTS",
    "MAX_SQN",
    "MAX_STEP",
    "MIN_NAME",
    "MAX_NAME",
    "parse_subscription",
    "derive_vectors",
    "autn_value",
    "sqn_step",
    "verify_response",
    "auth_step",
    "evaluate",
]