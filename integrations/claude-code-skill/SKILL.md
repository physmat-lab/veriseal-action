---
name: veriseal-proof-of-kill
description: Stop AI coding agents from faking green CI tests (mocks, wrapped tautologies, weakened assertions, swallowed exceptions, or Quine hash cheats). Run VeriSeal Proof-of-Kill locally before declaring any task done.
---

# VeriSeal Proof-of-Kill — Anti-Fake-Test Guardrail for Claude Code & Coding Agents

Activate this skill whenever you finish writing or modifying tests, fixing a bug, or before reporting "all tests pass".

## Mandatory Pre-Completion Gate

1. Do **not** declare success solely because `pytest` / `npm test` / `cargo test` exited 0.
2. Run VeriSeal Proof-of-Kill on your modified files (zero install via `npx`):
   ```bash
   npx --yes github:physmat-lab/veriseal-action prove \
     --target . \
     --diff HEAD \
     --cmd "<your_exact_test_cmd>" \
     --min-bps 10000 \
     --anchor false
   ```
3. If `verdict` is `FAIL_FAKE_OR_WEAK_TESTS_MUTANTS_SURVIVED`:
   - Inspect every line listed in `survived_mutants` (each line proves production logic was deliberately broken while your tests stayed green).
   - Add real behavioral assertions that exercise the mutated branch — **never** mock away the function under test and **never** hash source files (the slot-0 harmless comment canary catches Quine cheats immediately).
   - Re-run until `verdict == PASS_PROOF_OF_KILL_CERTIFIED`.
4. For release / audit PRs requiring tamper-proof proof, pass `--anchor true` to generate an offline-verifiable RFC 6962 + Bitcoin OpenTimestamps `.pok.ots` receipt (verifiable in 1 ms at `https://physmatlab.com/veriseal.html`).
