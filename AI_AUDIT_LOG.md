# AI Assistance Audit Log

This log documents genuine AI-generated logic defects identified and corrected during the development of VoiceGuard AI.

## Case 1: Overly Broad Global Action-Confirmation Suppression (`RULE-ACT-001`)

- **Original Flawed Behavior:** In the initial Phase 4A implementation of `src/voiceguard/policies/engine.py`, `_match_claim_without_confirmation` concatenated all transcript turns (including `USER` turns) and suppressed any `RULE-ACT-001` finding if *any* generic confirmation phrase (e.g., `"confirmation number"`, `"reference id"`) appeared anywhere in the conversation.
- **Why It Was Incorrect / Unsafe:**
  1. A `USER` utterance containing a reference phrase could suppress an `AGENT` unconfirmed-action claim.
  2. An unrelated `AGENT` confirmation (e.g., `"payment confirmation: PAY-123"`) could suppress a completely different claim (e.g., `"your loan is approved"`).
- **How It Was Detected:** During the Phase 4A.1 adversarial policy review, inspecting `_match_claim_without_confirmation` revealed the global cross-speaker, cross-action suppression.
- **Correction Applied:**
  - Added `action_confirmations: dict[str, tuple[str, ...]]` to `RuleMatchConfig` in `src/voiceguard/policies/models.py`.
  - Configured action-specific confirmation phrases in `src/voiceguard/policies/default_pack.py`.
  - Restricted confirmation matching in `src/voiceguard/policies/engine.py` to `AGENT` turns only and scoped it to the specific claimed action.
- **Regression Test:** `test_unrelated_or_user_confirmation_does_not_clear_action_claim` in `tests/unit/test_policy_engine.py`.

## Case 2: `flush()` Outside `IntegrityError` Handler in Concurrent Audits

- **Original Flawed Behavior:** In Phase 4B, `run_call_audit` in `src/voiceguard/auditing/service.py` called `await session.flush()` before entering the `try ... except IntegrityError:` block around `await session.commit()`.
- **Why It Was Incorrect / Unsafe:** Under concurrent duplicate requests for the same `(call_id, policy_version)`, PostgreSQL raised `UniqueViolationError` (`uq_audit_runs_call_policy`) during `flush()`, crashing the request with HTTP 500 instead of rolling back and returning the winning audit run.
- **How It Was Detected:** `test_concurrent_duplicate_audits_and_policy_immutability` in `tests/integration/test_audit_api.py` failed with `IntegrityError` on `flush()`.
- **Correction Applied:** Moved `session.add(...)`, `await session.flush()`, invariant verification, and `await session.commit()` inside the `try ... except IntegrityError:` block.
- **Regression Test:** `test_concurrent_duplicate_audits_and_policy_immutability` in `tests/integration/test_audit_api.py`.
