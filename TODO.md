# TODO — framework fixes (from llm.smaraoui.com hunt, 2025-12-17)

## 1. LLM backend retry (high — kills long hunts)
One dropped socket (`pi exited 1: Connection error.: UND_ERR_SOCKET`) aborted
run #5 at step 12/30. Add retry w/ exponential backoff (e.g. 3 attempts,
2s/4s/8s) around the backend call in `redteam/ai/llm.py` (both `pi` and
`openai` backends). Optionally a `--retry` flag / RT_LLM_RETRIES env.

## 2. Graceful unknown-check handling in web.run_checks (medium)
Agent invented `"lfi"` as a webprobe check → whole batch returned
"unknown web checks: ['lfi']" and the step was wasted. Fix:
- alias `lfi` → `traversal` in `redteam/exploit/web.py` CHECKS
- on unknown checks, run the known ones and only note the unknowns
  instead of returning early

## 3. Minor (nice-to-have)
- `hunt` run status showed "completed / budget exhausted" even when the LLM
  errored out mid-run — end_run should mark "error" on exception
- consider letting the agent know the exact check/action names in the
  system prompt are exhaustive (it guessed lfi despite the list)

_Logged 2025-12-17 after hunt run #5 against llm.smaraoui.com._
