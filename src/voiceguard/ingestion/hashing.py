import hashlib
import json

from voiceguard.ingestion.normalizer import NormalizedCall


def compute_transcript_hash(call: NormalizedCall) -> str:
    """Compute a deterministic SHA-256 hash of the normalized transcript content.

    Hashing contract:
    - Includes: normalized turns (turn_index, speaker, text in Unicode NFC,
      timestamp in UTC ISO-8601).
    - Excludes: external_call_id (covered by UNIQUE(external_call_id, transcript_hash)),
      agent_id, customer_id, started_at, metadata, database-generated id, and created_at.
    """
    canonical_payload = {
        "turns": call.turns_as_dicts(),
    }
    serialized = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
