# VeriSeal Proof-of-Kill (PoK) — Minimal Bitcoin-Anchored Anti-Fake-Test Gate

> **One Eternal Axiom. Zero Static Whack-a-Mole Rules. Don't Trust AI. Don't Trust Us. Verify Offline Against Bitcoin.**

[![MIT License](https://img.shields.io/badge/license-MIT-D8BA84.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-4ADE80.svg)](#)
[![Offline Verifier](https://img.shields.io/badge/offline%20verifier-physmatlab.com%2Fveriseal.html-111215.svg)](https://physmatlab.com/veriseal.html)

Static linters and LLM code reviewers play an endless game of whack-a-mole against clever AI coding agents. Any coding agent can invent a new way to wrap a tautology, mock out the system under test, swallow exceptions, or weaken assertions while keeping CI green.

**VeriSeal Proof-of-Kill collapses verification into one immutable physical axiom**:

1. **Dual Baseline Pass**: Unmodified code must deterministically pass your test command twice — blocking always-fail (`exit 1`) and flaky/random suites.
2. **Same-Channel Harmless Comment Canary**: Slot 0 runs in the exact same parallel sandbox pool with one random-nonce comment (`# veriseal_pok_canary_<nonce>` / `// veriseal_pok_canary_<nonce>`) appended to source files. Honest behavioral tests must pass — instantly killing god-tier **Quine / source-hash oracle cheats** and preventing broken-sandbox false greens.
3. **Isolated Parallel Real Fault Mutants**: Mutates real production logic (`== <-> !=`, `<= <-> >`, `+ <-> -`, `* <-> /`, `true <-> false`, `|| <-> &&`, `return -> 0`) inside isolated temporary sandboxes (with optional `--diff origin/main` PR incremental scoping). If your test suite stays green after production logic is deliberately broken, the green check is **mathematically proven fake or weak** — regardless of how the AI disguised it.
4. **RFC 6962 + Bitcoin OpenTimestamps (`.pok.proof.json` + `.pok.ots`)**: Seals the full source+test tree (anti-CVE-2012-2459 RFC 6962 Merkle), test command SHA-256, exact mutant kill table Merkle, kill score, Git HEAD, and live Bitcoin tip lower bound into a full-field `receipt_sha256` anchored to **3 public Bitcoin OpenTimestamps calendars**. Any auditor verifies it offline in ~1 ms with zero trust in us.

---

## 3-Line GitHub Actions Setup

```yaml
- name: VeriSeal Proof-of-Kill & Bitcoin OTS Gate
  uses: physmat-lab/veriseal-action@v1
  with:
    test_cmd: "pytest -q"      # Works with pytest / node --test / forge test / cargo test / go test
    diff_base: "origin/main"   # Optional: mutate only lines touched in this PR
    min_kill_bps: "10000"      # 10000 = 100% kill required, 8000 = 80%
    bitcoin_anchor: "true"     # Anchors receipt_sha256 to 3 Bitcoin OTS calendars
```

---

## Local CLI (Zero Dependencies · Node 20+)

```bash
# 1. Prove & anchor to Bitcoin OpenTimestamps (PR incremental or single file)
node veriseal_action.mjs prove \
  --target . \
  --cmd "node --test" \
  --diff origin/main \
  --min-bps 10000 \
  --anchor true \
  --out veriseal.pok.proof.json \
  --ots veriseal.pok.ots

# 2. Offline zero-trust verification (recomputes RFC 6962 Merkle + strict OTS opcode parse to EOF)
node veriseal_action.mjs verify \
  --proof veriseal.pok.proof.json \
  --dir .

# 3. Independently verify the standard OpenTimestamps binary with official Bitcoin tooling
ots info veriseal.pok.ots
```

Browser zero-upload offline verifier & interactive tamper playground:
**[https://physmatlab.com/veriseal.html](https://physmatlab.com/veriseal.html)**

---

## 12-Vector Red Team & Real Production Dogfooding

| Scenario | Static Linter / AI Review | VeriSeal PoK Result | Measured Witness |
|---|---|---|---|
| **10-layer wrapped tautology** (`len(str(v)) >= 0`) | 100% bypassed | **`BLOCKED` (6/7 survived)** | Zero static rules needed — mutants stay green |
| **Full-Mock SUT replacement** (`@patch` production fn) | 100% bypassed | **`BLOCKED` (0% kill)** | 7/7 real fault mutants stay green |
| **Silent exception swallow / `assertIsNotNone`** | Easily disguised | **`BLOCKED` (0% kill)** | 7/7 real fault mutants stay green |
| **God-tier Quine source-hash oracle cheat** | Fools standard mutation tools (100%) | **`BLOCKED` (`CANARY_FAILED`)** | Slot-0 harmless nonce comment kills Quine cheat immediately |
| **No-op `exit 0` / Always-fail `exit 1` / Flaky test** | No defense | **`BLOCKED` (3/3)** | Dual baseline blocks always-fail & flaky; 0% kill blocks no-op |
| **Real production payment module** (`sovereign_portal_hardening.mjs` + real `node:sqlite`) | 0 findings (green CI) | **`75% -> 100%` (5.74 s)** | Exposed `!orderRow -> false` fail-open gap & `graceDays * 86400 -> /` blind spot (BTC `#982329`), hardened tests to **16/16 = 100%** anchored to **Bitcoin `#982330` + 3/3 OTS calendars (670B, 34 verified OTS ops)** |
| **Post-proof tampering** (1B source edit / 1 mutant flip / 1B `.ots` trash) | Editable CI logs | **`BLOCKED` (`EXACT_BIT`)** | RFC 6962 + strict OTS opcode state machine enforces zero-byte tolerance |

---

## Security & Privacy Guarantees

- **Zero Source Upload**: Your code and tests never leave your local machine or GitHub Runner. Only a single 32-byte SHA-256 commitment digest (`receipt_sha256`) is sent to public OpenTimestamps calendars when `bitcoin_anchor: "true"`.
- **Zero External Dependencies**: Single pure Node ESM file (`veriseal_action.mjs`) using only built-in `node:crypto`, `node:fs`, `node:child_process`, and `fetch`.
- **Strict Fail-Closed OTS Parser**: Parses OpenTimestamps v1 opcodes byte-by-byte through every fork and attestation to exact EOF — rejecting trailing garbage bytes, non-HTTPS calendar URIs, or mismatched embedded digests.

## License

MIT © PhysMat Lab
