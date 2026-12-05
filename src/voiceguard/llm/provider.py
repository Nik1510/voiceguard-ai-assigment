from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field


class LLMDecision(StrEnum):
    """Allowed LLM disambiguation decisions for ambiguous findings."""

    CONFIRMED = "CONFIRMED"
    DISMISSED = "DISMISSED"
    UNCERTAIN = "UNCERTAIN"


class LLMReviewItem(BaseModel):
    """Structured LLM disambiguation result for a single finding."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1)
    decision: LLMDecision
    explanation: str = Field(min_length=1, max_length=500)
    evidence_turn_indices: list[int] = Field(min_length=1)


class LLMReviewResponse(BaseModel):
    """Validated structured response from an LLM provider."""

    model_config = ConfigDict(extra="forbid")

    reviews: list[LLMReviewItem]


class LLMProvider(Protocol):
    """Provider abstraction for optional contextual disambiguation."""

    async def review_ambiguous_findings(
        self,
        turns: list[dict[str, object]],
        ambiguous_findings: list[dict[str, object]],
    ) -> LLMReviewResponse:
        """Review eligible ambiguous findings against transcript turns."""
        ...


class NoOpLLMProvider:
    """Default offline provider that performs no external LLM calls."""

    async def review_ambiguous_findings(
        self,
        turns: list[dict[str, object]],
        ambiguous_findings: list[dict[str, object]],
    ) -> LLMReviewResponse:
        return LLMReviewResponse(reviews=[])
