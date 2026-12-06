"""Public acceptance tests for the CAEP transmitter."""

from __future__ import annotations

import pytest

from caepv2 import (
    ASSURANCE,
    CREDENTIAL_CHANGE,
    DEVICE,
    SESSION_REVOKED,
    STAGES,
    apply_actions,
    check_claims,
    check_transmitter,
    compile_policy,
    decide_actions,
    dispatch_events,
    profile,
    run_caep,
)

ISSUER = "https://tx.example"
AUD = "receiver.example"
SUB = {"format": "iss_sub", "iss": "https://idp.example", "sub": "user-42"}


def policy(**over):
    raw = {
        "issuer": ISSUER,
        "audiences": [AUD],
        "algorithms": ["RS256", "ES256"],
        "events": [SESSION_REVOKED, CREDENTIAL_CHANGE, ASSURANCE, DEVICE],
        "grace": 120,
        "max_events": 4,
        "ttl": 300,
    }
    raw.update(over)
    return {"transmitter": raw}


def token(**over):
    header = {"alg": "RS256", "typ": "secevent+jwt", "kid": "k-01"}
    claims = {
        "iss": ISSUER,
        "aud": AUD,
        "iat": 1000,
        "exp": 1200,
        "jti": "jti-abcdefgh12",
        "events": {SESSION_REVOKED: {"session_ids": ["sess-1"]}},
        "sub_id": SUB,
        "sessions": ["sess-1", "sess-2"],
    }
    for key, value in over.items():
        if key in header:
            header[key] = value
        else:
            claims[key] = value
    return {"header": header, "claims": claims}


def parsed(**over):
    return compile_policy(policy(**over))


def transmitted(**over):
    return check_transmitter(parsed(), token(**over))


def received(**over):
    return check_claims(transmitted(), token(**over), 1100)


def dispatched(**over):
    return dispatch_events(received(**over))


def decided(**over):
    return decide_actions(dispatched(**over))


def test_policy_bounds_and_vocabulary():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["grace"] == [0, 300]
    assert front["ttl"] == [60, 600]
    assert parsed()["state"] == "parsed"

    with pytest.raises(ValueError):
        parsed(max_events=5)
    with pytest.raises(ValueError):
        parsed(grace=301)
    with pytest.raises(ValueError):
        parsed(algorithms=["RS256", "RS256"])


def test_transmitter_rejects_algorithms_outside_policy():
    assert transmitted()["state"] == "transmitted"
    with pytest.raises(ValueError):
        check_transmitter(parsed(), token(alg="HS256"))
    with pytest.raises(ValueError):
        check_transmitter(parsed(), token(typ="JWT"))


def test_claims_lifetime_must_fit_the_policy_ttl():
    assert check_claims(transmitted(), token(exp=1300), 1100)["state"] == "received"
    capped = check_claims(transmitted(), token(exp=1301), 1100)
    assert capped["state"] == "skipped" and capped["reason"] == "lifetime"


def test_device_change_from_unknown_asks_for_step_up():
    change = {DEVICE: {"current_status": "not-compliant", "previous_status": "unknown"}}
    state = decided(events=change)
    assert state["state"] == "decided"
    assert state["actions"] == ["step-up:https://idp.example|user-42"]
    assert state["immediate"] is False

    response = apply_actions(state)
    assert response["effective_at"] == 1220


def test_actions_are_sorted_and_deduplicated():
    revoked = {SESSION_REVOKED: {"session_ids": ["sess-2", "sess-1"]}}
    response = apply_actions(decided(events=revoked))
    assert response["actions"] == ["revoke:sess-1", "revoke:sess-2"]
    assert response["stages"] == list(STAGES)