# 01: A missed check keeps its reason

Part of the missed checks spec (`../spec.md`).

**What to build:** Each stored health check that wasn't answered keeps its reason: the check's error text, one line of at most 200 characters, in the history sample `Store::put_health` writes. Answered checks carry none. Reasons last as long as the per-check history (30 days); the hourly summaries keep counts only. Nothing shows them yet (ticket 03 does).

**Blocked by:** none

**Status:** done

- [x] An unanswered check's sample has its reason; an answered one's has none; samples from before read as before.
- [x] The hourly roll-up keeps counts, not reasons.
- [x] `docs/data.md` and `docs/workflows/health-checks.md` say what's kept, and for how long.

## Comments

- 2026-12-15: Built. `ygg-core/src/history.rs`: `Sample` gains `reason` (missed checks only, skipped when `None`), from the check's error via `one_line` (first non-blank line, at most `REASON_CHARS` = 200, cut ones end in "…"); with no error, "Unreachable" or "The check failed". `Sample` is no longer `Copy`. `Hourly` is unchanged, so roll-ups keep counts only. Tests: `a_missed_check_keeps_its_reason_and_an_answered_one_none` (core), the store's history test checks the stored reason. Docs: `docs/data.md`, `docs/workflows/health-checks.md`.
