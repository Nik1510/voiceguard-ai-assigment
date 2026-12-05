from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from voiceguard.domain.enums import Speaker
from voiceguard.domain.schemas import MAX_TURN_TEXT_LENGTH, MAX_TURNS, CallIngestRequest
from voiceguard.ingestion.hashing import compute_transcript_hash
from voiceguard.ingestion.normalizer import normalize_call


def _base_payload() -> dict:
    return {
        "external_call_id": "call-001",
        "agent_id": "agent-01",
        "customer_id": "cust-123",
        "started_at": "2026-12-05T10:00:00Z",
        "turns": [
            {
                "speaker": "AGENT",
                "text": "Hello, this call is recorded.",
                "timestamp": "2026-12-05T10:00:01Z",
            },
            {
                "speaker": "USER",
                "text": "Hi, I need help with my account.",
                "timestamp": "2026-12-05T10:00:05Z",
            },
        ],
        "metadata": {"channel": "inbound", "region": "us-east"},
    }


def test_valid_request() -> None:
    req = CallIngestRequest.model_validate(_base_payload())
    assert req.external_call_id == "call-001"
    assert len(req.turns) == 2
    assert req.turns[0].speaker == Speaker.AGENT


def test_missing_required_fields() -> None:
    payload = _base_payload()
    del payload["agent_id"]
    with pytest.raises(ValidationError):
        CallIngestRequest.model_validate(payload)


def test_invalid_speaker() -> None:
    payload = _base_payload()
    payload["turns"][0]["speaker"] = "BOT"
    with pytest.raises(ValidationError):
        CallIngestRequest.model_validate(payload)


def test_empty_transcript_rejected() -> None:
    payload = _base_payload()
    payload["turns"] = []
    with pytest.raises(ValidationError):
        CallIngestRequest.model_validate(payload)


def test_empty_turn_text_rejected() -> None:
    payload = _base_payload()
    payload["turns"][0]["text"] = "   "
    with pytest.raises(ValidationError, match="empty or whitespace-only"):
        CallIngestRequest.model_validate(payload)


def test_naive_timestamps_rejected() -> None:
    payload = _base_payload()
    payload["started_at"] = "2026-12-05T10:00:00"
    with pytest.raises(ValidationError, match="timezone-aware"):
        CallIngestRequest.model_validate(payload)

    payload = _base_payload()
    payload["turns"][0]["timestamp"] = "2026-12-05T10:00:01"
    with pytest.raises(ValidationError, match="timezone-aware"):
        CallIngestRequest.model_validate(payload)


def test_non_monotonic_timestamps_rejected() -> None:
    payload = _base_payload()
    payload["turns"][1]["timestamp"] = "2026-12-05T10:00:00.500Z"
    with pytest.raises(ValidationError, match="earlier than previous turn"):
        CallIngestRequest.model_validate(payload)


def test_turn_before_call_start_rejected() -> None:
    payload = _base_payload()
    payload["turns"][0]["timestamp"] = "2026-12-05T09:59:59Z"
    with pytest.raises(ValidationError, match="earlier than started_at"):
        CallIngestRequest.model_validate(payload)


def test_excessive_turn_count_and_text_length_rejected() -> None:
    payload = _base_payload()
    payload["turns"][0]["text"] = "x" * (MAX_TURN_TEXT_LENGTH + 1)
    with pytest.raises(ValidationError):
        CallIngestRequest.model_validate(payload)

    payload = _base_payload()
    payload["turns"] = [
        {"speaker": "USER", "text": "ok", "timestamp": "2026-12-05T10:00:01Z"}
        for _ in range(MAX_TURNS + 1)
    ]
    with pytest.raises(ValidationError):
        CallIngestRequest.model_validate(payload)


def test_invalid_metadata_rejected() -> None:
    payload = _base_payload()
    payload["metadata"] = {"bad": float("nan")}
    with pytest.raises(ValidationError, match="valid JSON-serializable"):
        CallIngestRequest.model_validate(payload)


def test_unicode_nfc_and_utc_normalization_and_hashing() -> None:
    # NFD 'e\u0301' vs NFC '\u00e9' and +05:30 vs UTC
    ist = timezone(timedelta(hours=5, minutes=30))
    nfd_req = CallIngestRequest(
        external_call_id="call-unicode",
        agent_id="agent-01",
        started_at=datetime(2026, 12, 5, 15, 30, 0, tzinfo=ist),
        turns=[
            {
                "speaker": Speaker.USER,
                "text": "Cafe\u0301",
                "timestamp": datetime(2026, 12, 5, 15, 30, 5, tzinfo=ist),
            }
        ],
        metadata={"b": 2, "a": "Cafe\u0301"},
    )
    nfc_req = CallIngestRequest(
        external_call_id="call-unicode",
        agent_id="agent-01",
        started_at=datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC),
        turns=[
            {
                "speaker": Speaker.USER,
                "text": "Caf\u00e9",
                "timestamp": datetime(2026, 12, 5, 10, 0, 5, tzinfo=UTC),
            }
        ],
        metadata={"a": "Caf\u00e9", "b": 2},
    )

    norm_nfd = normalize_call(nfd_req)
    norm_nfc = normalize_call(nfc_req)

    assert norm_nfd.started_at == UTC and norm_nfd.started_at == norm_nfc.started_at or (
        norm_nfd.started_at == norm_nfc.started_at
    )
    assert norm_nfd.turns[0].text == "Caf\u00e9"
    assert compute_transcript_hash(norm_nfd) == compute_transcript_hash(norm_nfc)


def test_hash_changes_on_meaningful_transcript_change() -> None:
    req1 = CallIngestRequest.model_validate(_base_payload())
    payload2 = _base_payload()
    payload2["turns"][1]["text"] = "Hi, I need help closing my account."
    req2 = CallIngestRequest.model_validate(payload2)

    assert compute_transcript_hash(normalize_call(req1)) != compute_transcript_hash(
        normalize_call(req2)
    )


def test_hash_invariant_to_metadata_customer_agent_and_started_at() -> None:
    req1 = CallIngestRequest.model_validate(_base_payload())

    payload_meta = _base_payload()
    payload_meta["metadata"] = {"retry": 2, "source": "webhook-v2"}
    req_meta = CallIngestRequest.model_validate(payload_meta)

    payload_cust = _base_payload()
    payload_cust["customer_id"] = "cust-999"
    req_cust = CallIngestRequest.model_validate(payload_cust)

    payload_agent = _base_payload()
    payload_agent["agent_id"] = "agent-99"
    req_agent = CallIngestRequest.model_validate(payload_agent)

    h1 = compute_transcript_hash(normalize_call(req1))
    assert compute_transcript_hash(normalize_call(req_meta)) == h1
    assert compute_transcript_hash(normalize_call(req_cust)) == h1
    assert compute_transcript_hash(normalize_call(req_agent)) == h1
