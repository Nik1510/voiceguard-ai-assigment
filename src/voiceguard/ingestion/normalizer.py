import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from voiceguard.domain.enums import Speaker
from voiceguard.domain.schemas import CallIngestRequest


def _nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def _to_utc(dt: datetime) -> datetime:
    return dt.astimezone(UTC)


def _normalize_json_value(value: Any) -> Any:
    if isinstance(value, str):
        return _nfc(value)
    if isinstance(value, dict):
        return {
            _nfc(str(k)): _normalize_json_value(v)
            for k, v in sorted(value.items(), key=lambda item: _nfc(str(item[0])))
        }
    if isinstance(value, list):
        return [_normalize_json_value(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class NormalizedTurn:
    """Deterministically normalized conversation turn."""

    turn_index: int
    speaker: Speaker
    text: str
    timestamp: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "turn_index": self.turn_index,
            "speaker": self.speaker.value,
            "text": self.text,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass(frozen=True, slots=True)
class NormalizedCall:
    """Deterministically normalized voice-agent call record."""

    external_call_id: str
    agent_id: str
    customer_id: str | None
    started_at: datetime
    turns: tuple[NormalizedTurn, ...]
    metadata: dict[str, Any]

    def turns_as_dicts(self) -> list[dict[str, Any]]:
        return [turn.to_dict() for turn in self.turns]


def normalize_call(request: CallIngestRequest) -> NormalizedCall:
    """Normalize a validated CallIngestRequest deterministically."""
    normalized_turns = tuple(
        NormalizedTurn(
            turn_index=idx,
            speaker=turn.speaker,
            text=_nfc(turn.text),
            timestamp=_to_utc(turn.timestamp),
        )
        for idx, turn in enumerate(request.turns)
    )

    return NormalizedCall(
        external_call_id=_nfc(request.external_call_id.strip()),
        agent_id=_nfc(request.agent_id.strip()),
        customer_id=_nfc(request.customer_id.strip()) if request.customer_id is not None else None,
        started_at=_to_utc(request.started_at),
        turns=normalized_turns,
        metadata=_normalize_json_value(request.metadata),
    )
