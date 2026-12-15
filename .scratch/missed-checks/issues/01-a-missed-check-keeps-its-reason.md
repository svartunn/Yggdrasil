# 01: A missed check keeps its reason

Part of the missed checks spec (`../spec.md`).

**What to build:** Each stored health check that wasn't answered keeps its reason: the check's error text, one line of at most 200 characters, in the history sample `Store::put_health` writes. Answered checks carry none. Reasons last as long as the per-check history (30 days); the hourly summaries keep counts only. Nothing shows them yet (ticket 03 does).

**Blocked by:** none

**Status:** needs-triage

- [ ] An unanswered check's sample has its reason; an answered one's has none; samples from before read as before.
- [ ] The hourly roll-up keeps counts, not reasons.
- [ ] `docs/data.md` and `docs/workflows/health-checks.md` say what's kept, and for how long.
