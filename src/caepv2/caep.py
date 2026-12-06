"""CAEP transmitter.

Six ordered stages: policy, transmitter header, claims envelope, event
dispatch, decision and session action.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid caep event"
STAGES = ("policy", "transmitter", "claims", "dispatch", "decision", "action")
ALGS = ("RS256", "ES256", "PS256")
EVENTS = (
    "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
    "https://schemas.openid.net/secevent/risc/event-type/credential-change",
    "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change",
    "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change",
)
SESSION_REVOKED, CREDENTIAL_CHANGE, ASSURANCE, DEVICE = EVENTS
CHANGES = ("create", "revoke", "update")
CREDENTIALS = ("password", "pin", "x509")
STATUSES = ("compliant", "not-compliant", "unknown")
FORMATS = ("iss_sub", "email")
MAX_EVENTS = 4
MAX_AUD = 2
MAX_SESSIONS = 4
MAX_GRACE = 300
MIN_TTL = 60
MAX_TTL = 600
ORIGIN = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9]$")
IDENT = re.compile(r"^[A-Za-z0-9._-]{4,32}$")
JTI = re.compile(r"^[A-Za-z0-9_-]{9,48}$")
KID = re.compile(r"^[A-Za-z0-9._-]{2,32}$")
SUB = re.compile(r"^[A-Za-z0-9._@:-]{1,64}$")
EMAIL = re.compile(r"^[a-z0-9][a-z0-9._%+-]*@[a-z0-9.-]+\.[a-z]{2,}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, supported events and timing budgets."""
    return {
        "stages": list(STAGES),
        "algs": list(ALGS),
        "events": list(EVENTS),
        "grace": [0, MAX_GRACE],
        "ttl": [MIN_TTL, MAX_TTL],
    }


def compile_policy(document):
    """Validate the transmitter policy document."""
    if not isinstance(document, dict) or set(document) != {"transmitter"}:
        _fail()
    raw = _exact(
        document["transmitter"],
        ("issuer", "audiences", "algorithms", "events", "grace", "max_events", "ttl"),
    )
    issuer = _text(raw["issuer"], 64)
    if ORIGIN.match(issuer) is None:
        _fail()
    audiences = []
    for item in _items(raw["audiences"], 1, MAX_AUD):
        text = _text(item, 64)
        if text in audiences:
            _fail()
        audiences.append(text)
    algorithms = []
    for item in _items(raw["algorithms"], 1, len(ALGS)):
        if item not in ALGS or item in algorithms:
            _fail()
        algorithms.append(item)
    events = []
    for item in _items(raw["events"], 1, MAX_EVENTS):
        if item not in EVENTS or item in events:
            _fail()
        events.append(item)
    grace = _int(raw["grace"], 0, MAX_GRACE)
    cap = _int(raw["max_events"], 1, MAX_EVENTS)
    ttl = _int(raw["ttl"], MIN_TTL, MAX_TTL)
    return {
        "state": "parsed",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "audiences": audiences,
        "algorithms": algorithms,
        "events": events,
        "supported": list(events),
        "grace": grace,
        "max_events": cap,
        "ttl": ttl,
    }


def check_transmitter(parsed, token):
    """Validate the signature envelope of the security event token."""
    if parsed.get("state") != "parsed":
        return parsed
    _object(token, ("header", "claims"))
    head = _exact(token["header"], ("alg", "typ", "kid"))
    if head["alg"] not in parsed["algorithms"]:
        _fail()
    if head["typ"] != "secevent+jwt":
        _fail()
    kid = _text(head["kid"], 32)
    if KID.match(kid) is None:
        _fail()
    state = dict(parsed)
    state.update(
        {
            "state": "transmitted",
            "stage": "transmitter",
            "stages": list(STAGES[:2]),
            "alg": head["alg"],
            "kid": kid,
        }
    )
    return state


def check_claims(transmitted, token, now):
    """Check issuer, audience, lifetime and identifier syntax."""
    if transmitted.get("state") != "transmitted":
        return transmitted
    claims = _object(
        token["claims"],
        ("iss", "aud", "iat", "exp", "jti", "events"),
        ("sub_id", "sessions"),
    )
    if claims["iss"] != transmitted["issuer"]:
        return _skip("claims", "issuer")
    audience = claims["aud"]
    if isinstance(audience, str):
        granted = [audience]
    else:
        granted = list(_items(audience, 1, MAX_AUD))
        if not all(isinstance(item, str) for item in granted):
            _fail()
    if not all(item in transmitted["audiences"] for item in granted):
        return _skip("claims", "audience")
    iat = _int(claims["iat"], 0, 10 ** 9)
    exp = _int(claims["exp"], 0, 10 ** 9)
    if exp <= iat:
        _fail()
    if exp - iat > transmitted["ttl"]:
        return _skip("claims", "lifetime")
    stamp = _int(now, 0, 10 ** 9)
    if stamp > exp or stamp < iat - 60:
        return _skip("claims", "clock")
    jti = _text(claims["jti"], 48)
    if JTI.match(jti) is None:
        _fail()
    state = dict(transmitted)
    state.update(
        {
            "state": "received",
            "stage": "claims",
            "stages": list(STAGES[:3]),
            "iat": iat,
            "exp": exp,
            "now": stamp,
            "jti": jti,
            "declared": claims["events"],
            "sub_id": claims.get("sub_id"),
            "sessions": claims.get("sessions", []),
        }
    )
    return state


def dispatch_events(received):
    """Validate each declared event type against its payload schema."""
    if received.get("state") != "received":
        return received
    events = received["declared"]
    if not isinstance(events, dict) or not 1 <= len(events) <= received["max_events"]:
        _fail()
    delivered = []
    for uri, payload in events.items():
        if uri not in received["supported"]:
            return {
                "state": "skipped",
                "stage": "dispatch",
                "stages": list(STAGES[:3]),
                "allowed": False,
                "reason": "unsupported",
                "denied": uri,
            }
        if not isinstance(payload, dict):
            _fail()
        if uri == SESSION_REVOKED:
            body = _exact(payload, ("session_ids",))
            for sid in _items(body["session_ids"], 1, MAX_SESSIONS):
                if not isinstance(sid, str) or IDENT.match(sid) is None:
                    _fail()
        elif uri == CREDENTIAL_CHANGE:
            body = _exact(payload, ("credential_type", "change_type"))
            if body["credential_type"] not in CREDENTIALS:
                _fail()
            if body["change_type"] not in CHANGES:
                _fail()
        elif uri == ASSURANCE:
            body = _exact(payload, ("current_level", "previous_level"))
            _int(body["current_level"], 1, 4)
            _int(body["previous_level"], 1, 4)
        else:
            body = _exact(payload, ("current_status", "previous_status"))
            if body["current_status"] not in STATUSES:
                _fail()
            if body["previous_status"] not in STATUSES:
                _fail()
        delivered.append({"type": uri, "payload": body})
    state = dict(received)
    state.update(
        {
            "state": "dispatched",
            "stage": "dispatch",
            "stages": list(STAGES[:4]),
            "delivered": delivered,
        }
    )
    return state


def decide_actions(dispatched):
    """Map events to actions and decide whether the response may be delayed."""
    if dispatched.get("state") != "dispatched":
        return dispatched
    raw = dispatched["sub_id"]
    if raw is None:
        return _skip("decision", "subject")
    body = _object(raw, ("format",), ("iss", "sub", "value"))
    if body["format"] == "iss_sub":
        body = _exact(raw, ("format", "iss", "sub"))
        issuer = _text(body["iss"], 64)
        if ORIGIN.match(issuer) is None:
            _fail()
        account = _text(body["sub"], 64)
        if SUB.match(account) is None:
            _fail()
        subject = issuer + "|" + account
    else:
        if body["format"] not in FORMATS:
            _fail()
        body = _exact(raw, ("format", "value"))
        value = _text(body["value"], 64)
        if value != value.lower():
            return _skip("decision", "case")
        if EMAIL.match(value) is None:
            _fail()
        subject = value
    sessions = []
    for item in _items(dispatched["sessions"], 0, MAX_SESSIONS):
        text = _text(item, 32)
        if IDENT.match(text) is None:
            _fail()
        sessions.append(text)
    actions = []
    immediate = False
    for item in dispatched["delivered"]:
        body = item["payload"]
        if item["type"] == SESSION_REVOKED:
            immediate = True
            for sid in body["session_ids"]:
                actions.append("revoke:" + sid)
        elif item["type"] == CREDENTIAL_CHANGE:
            if body["change_type"] in ("revoke", "update"):
                immediate = True
                for sid in sessions:
                    actions.append("revoke:" + sid)
        elif item["type"] == ASSURANCE:
            if body["current_level"] < body["previous_level"]:
                actions.append("step-up:" + subject)
        else:
            status = body["current_status"]
            previous = body["previous_status"]
            if status == "not-compliant":
                if previous == "unknown":
                    actions.append("step-up:" + subject)
                else:
                    immediate = True
                    for sid in sessions:
                        actions.append("revoke:" + sid)
    state = dict(dispatched)
    state.update(
        {
            "state": "decided",
            "stage": "decision",
            "stages": list(STAGES[:5]),
            "subject": subject,
            "sessions": sessions,
            "actions": actions,
            "immediate": immediate or not actions,
        }
    )
    return state


def apply_actions(decided):
    """Collapse the action list into a stable, de-duplicated response."""
    if decided.get("state") != "decided":
        return decided
    unique = sorted(set(decided["actions"]))
    if decided["immediate"]:
        effective_at = decided["now"]
    else:
        effective_at = decided["now"] + decided["grace"]
    return {
        "state": "applied",
        "stage": "action",
        "stages": list(STAGES),
        "allowed": True,
        "actions": unique,
        "immediate": decided["immediate"],
        "effective_at": effective_at,
        "subject": decided["subject"],
        "types": [item["type"] for item in decided["delivered"]],
    }


def run_caep(document, token, now):
    """Drive policy, transmitter, claims, dispatch, decision and action."""
    try:
        parsed = compile_policy(document)
    except (ValueError, TypeError):
        return _rejected("policy", "malformed_policy")
    try:
        transmitted = check_transmitter(parsed, token)
    except (ValueError, TypeError, KeyError):
        return _rejected("transmitter", "malformed_header")
    if transmitted["state"] != "transmitted":
        return transmitted
    try:
        received = check_claims(transmitted, token, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("claims", "malformed_claims")
    if received["state"] != "received":
        return received
    try:
        dispatched = dispatch_events(received)
    except (ValueError, TypeError, KeyError):
        return _rejected("dispatch", "malformed_event")
    if dispatched["state"] != "dispatched":
        return dispatched
    try:
        decided = decide_actions(dispatched)
    except (ValueError, TypeError, KeyError):
        return _rejected("decision", "malformed_subject")
    if decided["state"] != "decided":
        return decided
    return apply_actions(decided)