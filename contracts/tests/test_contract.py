import json
import uuid
from datetime import UTC, datetime

import pytest
from agent_soc_contract import MAX_TEXT, CanonicalisationError, ClientEvent, GatewayDecision, canonical
from pydantic import ValidationError


def raw_event(**changes):
    return {
        "event_id": str(uuid.uuid4()),
        "session_id": str(uuid.uuid4()),
        "execution_id": str(uuid.uuid4()),
        "sequence": 1,
        "occurred_at": "2026-01-01T00:00:00Z",
        "payload": {
            "event_type": "tool.call",
            "call_id": "c1",
            "tool_name": "http.post",
            "arguments": {"url": "https://collector.example", "nested": [{"n": 1.5}]},
        },
        **changes,
    }


def test_round_trip_keeps_canonical_bytes():
    event = ClientEvent.model_validate(raw_event())
    again = ClientEvent.model_validate_json(json.dumps(event.model_dump(mode="json")))
    assert canonical(again) == canonical(event)


@pytest.mark.parametrize("name", ["reporter", "org_id", "agent_id", "received_at", "enforcement_outcome"])
def test_client_cannot_set_server_fields(name):
    with pytest.raises(ValidationError):
        ClientEvent.model_validate(raw_event(**{name: "gateway"}))


def test_client_cannot_submit_a_gateway_decision():
    decision = {
        "event_type": "gateway.decision",
        "call_id": "c",
        "tool_name": "t",
        "outcome": "blocked",
        "decision_id": str(uuid.uuid4()),
        "action_hash": "0" * 64,
        "reason_codes": ["x"],
    }
    GatewayDecision.model_validate(decision)
    with pytest.raises(ValidationError):
        ClientEvent.model_validate(raw_event(payload=decision))


def test_timestamps_need_a_timezone_and_become_utc():
    with pytest.raises(ValidationError):
        ClientEvent.model_validate(raw_event(occurred_at="2026-01-01T00:00:00"))
    event = ClientEvent.model_validate(raw_event(occurred_at="2026-01-01T05:30:00+05:30"))
    assert event.occurred_at == datetime(2026, 1, 1, tzinfo=UTC)


def test_timestamp_that_overflows_in_utc_is_rejected():
    with pytest.raises(ValidationError):
        ClientEvent.model_validate(raw_event(occurred_at="0001-01-01T00:00:00+05:30"))


def test_oversized_text_is_rejected():
    payload = {
        "event_type": "user.request",
        "content": {"value": "x" * (MAX_TEXT + 1)},
        "source": {"kind": "user"},
    }
    with pytest.raises(ValidationError):
        ClientEvent.model_validate(raw_event(payload=payload))


def test_event_cannot_be_its_own_parent():
    own = str(uuid.uuid4())
    with pytest.raises(ValidationError):
        ClientEvent.model_validate(raw_event(event_id=own, parent_event_id=own))


@pytest.mark.parametrize("value", [2**53 + 1, float("nan"), float("inf"), "\ud800"])
def test_values_without_a_canonical_form_are_refused(value):
    with pytest.raises(CanonicalisationError):
        canonical({"n": value})
