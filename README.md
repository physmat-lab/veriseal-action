# VeriSeal Proof-of-Kill (PoK) — Catch Fake AI Tests in 6 Seconds

> **One Eternal Mutation Axiom. Zero Static Whack-a-Mole Rules. Automatic PR Line Comments + Optional Bitcoin OTS Audit Receipts.**

[![MIT License](https://img.shields.io/badge/license-MIT-D8BA84.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-4ADE80.svg)](#)
[![Offline Verifier](https://img.shields.io/badge/offline%20verifier-physmatlab.com%2Fveriseal.html-111215.svg)](https://physmatlab.com/veriseal.html)

AI coding agents (Claude Code, Cursor, Codex, Devin) routinely produce "green CI" with mocked-out systems under test, wrapped tautologies, swallowed exceptions, or softened assertions (`assertIsNotNone`). Static AST/regex linters can never finish that fight — any newer model invents a deeper helper wrapper that passes lint cleanly.

**VeriSeal Proof-of-Kill replaces endless static rules with one falsification axiom**:

1. **Dual Baseline Pass**: Runs your unmodified test suite twice — blocking always-fail (`exit 1`) and flaky/random cheats.
2. **Same-Channel Harmless Comment Canary**: Slot 0 of the exact same parallel sandbox pool appends one random-nonce comment (`# veriseal_pok_canary_<nonce>` / `// veriseal_pok_canary_<nonce>`). Honest behavioral tests pass; god-tier **Quine / source-hash oracle cheats** (which hash source files to fake 100% mutation scores) crash immediately (`FAIL_CHEAT_DETECTED_CANARY_FAILED`).
3. **PR Diff-Scoped Parallel Real Fault Mutants**: Flips real logic/math/returns (`== <-> !=`, `<= <-> >`, `+ <-> -`, `* <-> /`, `true <-> false`, `|| <-> &&`, `return -> 0`) inside isolated sandboxes and posts an **idempotent PR comment** pointing to every surviving mutant line.
4. **Optional Tamper-Proof Compliance Receipt (RFC 6962 + Bitcoin OpenTimestamps)**: For finance, smart-contract, healthcare, or SOC2/EU AI Act audits, seals the source tree + mutant kill table to **3 public Bitcoin OpenTimestamps calendars** (only a 32-byte SHA-256 digest leaves your machine — zero source uploaded). Verifiable offline in ~1 ms at **[physmatlab.com/veriseal.html](https://physmatlab.com/veriseal.html)**.

---

## Try Locally in 10 Seconds (Zero Install · Zero Config)

Run directly on your own repo via `npx` (Node 20+, zero dependencies):

```bash
# Challenge only lines changed since HEAD~1 (no network, pure local)
npx --yes github:physmat-lab/veriseal-action prove \
  --target . \
  --diff HEAD~1 \
  --cmd "npm test" \
  --min-bps 10000 \
  --anchor false
```

Works with any test runner: `pytest -q`, `node --test`, `vitest run`, `forge test`, `cargo test`, `go test ./...`.

---

## 3-Line GitHub Action (Auto-Posts Surviving Mutants on Every PR)

```yaml
permissions:
  contents: read
  pull-requests: write   # enables idempotent PR line-by-line mutant comments

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - name: VeriSeal Proof-of-Kill Gate
    uses: physmat-lab/veriseal-action@v1
    with:
      test_cmd: "pytest -q"      # or "npm test", "forge test", "cargo test"
      diff_base: "origin/main"   # mutate only lines touched in this PR
      min_kill_bps: "10000"      # 10000 = 100% kill required
      pr_comment: "true"         # posts/updates exact surviving lines in PR
      bitcoin_anchor: "true"     # optional offline-verifiable .ots audit proof
```

---

## Claude Code & Cursor Anti-Fake-Test Integration

Stop coding agents from declaring "all tests pass" with fake tests before you even open a PR:

- **Claude Code Skill**: copy [`integrations/claude-code-skill/SKILL.md`](integrations/claude-code-skill/SKILL.md) to `.claude/skills/veriseal-proof-of-kill/SKILL.md`
- **Cursor Rule**: copy [`integrations/cursor-rule/veriseal-pok.mdc`](integrations/cursor-rule/veriseal-pok.mdc) to `.cursor/rules/veriseal-pok.mdc`

---

## Real-World Dogfooding & 12-Vector Red Team

| Target / Adversarial Vector | Static Linters / AI Review | VeriSeal PoK Result | Measured Evidence |
|---|---|---|---|
| **10-layer wrapped tautology / Full-Mock SUT** | 100% bypassed | **`BLOCKED` (0% kill)** | 6/7–7/7 real fault mutants stay green — zero static rules needed |
| **God-tier Quine source-hash oracle cheat** | Fools naive mutation tools (100%) | **`BLOCKED` (`CANARY_FAILED`)** | Slot-0 harmless nonce comment kills Quine cheat on the spot |
| **No-op `exit 0` / Always-fail `exit 1` / Flaky test** | No defense | **`BLOCKED` (3/3)** | Dual baseline blocks always-fail & flaky; 0% kill blocks no-op |
| **Real production SQLite payment hardening** (`sovereign_portal_hardening.mjs`) | 0 findings (green CI) | **`75% -> 100%` (5.74 s)** | Caught `!orderRow -> false` fail-open & `graceDays * 86400 -> /` blind spot; hardened to **16/16 (100%)** sealed on **BTC `#982330`** (670B `.ots`, 34 verified opcodes) |
| **Flask's `pallets/itsdangerous` crypto signer** (`src/itsdangerous/signer.py`, real OSS scan) | Official tests stay green | **Caught blind spot in `7.29 s`** | Flipping `except Exception: return False` -> `return True` at `signer.py:232` inside `verify_signature()` passed official `test_signer.py` + `test_serializer.py` (`22/24 = 91.66%`) because `signed[:-1]` stays valid base64 length |
| **Post-proof tampering** (1B source edit / 1 mutant flip / 1B `.ots` trash) | Editable CI logs | **`BLOCKED` (`EXACT_BIT`)** | RFC 6962 + strict byte-by-byte OTS opcode parser rejects even 1 trailing byte |

---

## Offline Zero-Trust Verification

```bash
# Recomputes RFC 6962 Merkle + parses .ots opcodes byte-by-byte to EOF (0 network calls)
npx --yes github:physmat-lab/veriseal-action verify --proof veriseal.pok.proof.json --dir .

# Or verify the standard OpenTimestamps binary with official Bitcoin tooling
ots info veriseal.pok.ots
```

Interactive browser verifier + live 670B `.ots` tamper playground:
**[https://physmatlab.com/veriseal.html](https://physmatlab.com/veriseal.html)**

## License

MIT © PhysMat Lab
