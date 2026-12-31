#!/usr/bin/env node
/**
 * VeriSeal Proof-of-Kill (PoK) v1.0 — Zero-Dep Cross-Platform CLI, GitHub Action & Offline Verifier
 * One Eternal Axiom, Zero Static Whack-a-Mole Rules:
 *   1) Dual baseline pass (blocks always-fail & flaky/random cheats)
 *   2) Same-channel harmless comment Canary (kills Quine source-hash oracle cheats & broken sandboxes)
 *   3) Isolated parallel real fault mutants with PR Git-Diff incremental scoping
 *   4) RFC 6962 anti-CVE-2012-2459 Merkle + 3-calendar Bitcoin OpenTimestamps (.ots) + strict opcode verifier
 *
 * Commands:
 *   node veriseal_action.mjs prove --target . --cmd "pytest -q" [--diff origin/main] [--file rel] [--max 24] [--min-bps 10000] [--anchor true]
 *   node veriseal_action.mjs verify --proof veriseal.pok.proof.json [--dir .]
 */

import { createHash, randomBytes } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative } from "node:path";
import { cpus, tmpdir } from "node:os";

const OTS_HEADER_HEX = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108";
const IGNORED_DIRS = new Set([".git", ".wrangler", "node_modules", "__pycache__", ".pytest_cache", ".venv", "venv", "dist", "target"]);

function sha256Hex(bufOrStr) { return createHash("sha256").update(bufOrStr).digest("hex"); }
function isIdent(c) { return (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95; }

function detectLang(rel) {
  const l = rel.toLowerCase();
  if (l.endsWith(".py")) return "py";
  if (l.endsWith(".js") || l.endsWith(".mjs") || l.endsWith(".ts") || l.endsWith(".tsx")) return "js";
  if (l.endsWith(".sol")) return "sol";
  if (l.endsWith(".rs")) return "rs";
  if (l.endsWith(".go")) return "go";
  return "";
}

function isTestOrIgnored(rel) {
  const p = `/${rel.split("\\").join("/").toLowerCase()}`;
  const b = basename(p);
  if (p.includes("/.git/") || p.includes("/node_modules/") || p.includes("/__pycache__/") || p.includes("/tests/") || p.includes("/test/")) return true;
  return b.startsWith("test_") || b.endsWith("_test.py") || b.endsWith(".test.js") || b.endsWith(".test.ts") || b.endsWith(".t.sol");
}

function largestPow2Lt(n) { let k = 1; while ((k << 1) < n) k <<= 1; return k; }

function merkleRfc6962Range(sorted, lo, hi) {
  const cnt = hi - lo;
  if (cnt <= 0) return sha256Hex("VERISEAL_EMPTY_MERKLE_RFC6962_V2");
  if (cnt === 1) return sha256Hex(`00|LEAF|${sorted[lo]}`);
  const k = largestPow2Lt(cnt);
  return sha256Hex(`01|NODE|${merkleRfc6962Range(sorted, lo, lo + k)}|${merkleRfc6962Range(sorted, lo + k, hi)}`);
}

function computeMerkleRfc6962(leaves) {
  if (!leaves.length) return sha256Hex("VERISEAL_EMPTY_MERKLE_RFC6962_V2");
  const sorted = [...leaves].sort();
  return merkleRfc6962Range(sorted, 0, sorted.length);
}

function parseGitChangedLines(diffText) {
  const changed = new Set();
  let cur = "";
  for (const ln of String(diffText || "").split("\n")) {
    if (ln.startsWith("+++ b/")) { cur = ln.slice(6).trim(); continue; }
    if (!cur || !ln.startsWith("@@ ") || !ln.includes(" +")) continue;
    const p = ln.indexOf(" +");
    let q = p + 2;
    let st = q;
    while (q < ln.length && ln.charCodeAt(q) >= 48 && ln.charCodeAt(q) <= 57) q += 1;
    const startLn = Number(ln.slice(st, q) || 0);
    let cnt = 1;
    if (ln[q] === ",") {
      q += 1;
      const cs = q;
      while (q < ln.length && ln.charCodeAt(q) >= 48 && ln.charCodeAt(q) <= 57) q += 1;
      cnt = Number(ln.slice(cs, q) || 0);
    }
    for (let k = 0; k < cnt; k += 1) changed.add(`${cur}:${startLn + k}`);
  }
  return changed;
}

function buildCodeMask(src, lang) {
  const n = src.length;
  const mask = new Uint8Array(n);
  const isPy = lang === "py";
  let inBlock = false; let inLine = false; let inTriple = 0; let inStr = 0;
  for (let i = 0; i < n; i += 1) {
    const b = src.charCodeAt(i);
    if (b === 10) { inLine = false; if (inStr !== 96) inStr = 0; continue; }
    if (inLine) continue;
    if (inBlock) { if (b === 42 && i + 1 < n && src.charCodeAt(i + 1) === 47) { inBlock = false; i += 1; } continue; }
    if (inTriple) {
      if (b === 92 && i + 1 < n && src.charCodeAt(i + 1) !== 10) { i += 1; continue; }
      if (b === inTriple && i + 2 < n && src.charCodeAt(i + 1) === inTriple && src.charCodeAt(i + 2) === inTriple) { inTriple = 0; i += 2; }
      continue;
    }
    if (inStr) {
      if (b === 92 && i + 1 < n && src.charCodeAt(i + 1) !== 10) { i += 1; continue; }
      if (b === inStr) inStr = 0;
      continue;
    }
    if (isPy && b === 35) { inLine = true; continue; }
    if (!isPy && b === 47 && i + 1 < n) {
      if (src.charCodeAt(i + 1) === 47) { inLine = true; i += 1; continue; }
      if (src.charCodeAt(i + 1) === 42) { inBlock = true; i += 1; continue; }
    }
    if (isPy && (b === 34 || b === 39) && i + 2 < n && src.charCodeAt(i + 1) === b && src.charCodeAt(i + 2) === b) { inTriple = b; i += 2; continue; }
    if (b === 34 || b === 39 || (!isPy && b === 96)) { inStr = b; continue; }
    mask[i] = 1;
  }
  return mask;
}

function generateMutants(rel, src, lang, filterSet, useFilter, maxM, out) {
  const mask = buildCodeMask(src, lang);
  const n = src.length;
  let lineNo = 1; let ls = 0;
  while (ls < n && out.length < maxM) {
    let le = ls;
    while (le < n && src.charCodeAt(le) !== 10) le += 1;
    const lineStr = src.slice(ls, le);
    const tr = lineStr.trim();
    const skip = !tr || tr.startsWith("import ") || tr.startsWith("from ") || tr.startsWith("def ") || tr.startsWith("async def ") || tr.startsWith("class ") || tr.startsWith("pragma ") || tr.startsWith("use ") || tr.startsWith("@");
    if ((!useFilter || filterSet.has(`${rel}:${lineNo}`)) && !skip) {
      for (let j = ls; j < le && out.length < maxM; j += 1) {
        if (!mask[j]) continue;
        const b = src.charCodeAt(j);
        const b1 = j + 1 < le ? src.charCodeAt(j + 1) : 0;
        const pb = j > ls ? src.charCodeAt(j - 1) : 32;
        const n2 = j + 2 < le ? src.charCodeAt(j + 2) : 32;
        const push = (op, s, e, orig, repl) => out.push({ file: rel, line: lineNo, op, start: s, end: e, orig, repl, snippet: tr.slice(0, 100) });
        if (b === 61 && b1 === 61 && pb !== 61 && pb !== 33 && n2 !== 61 && mask[j + 1]) { push("OP_EQ_NEQ", j, j + 2, "==", "!="); j += 1; continue; }
        if (b === 33 && b1 === 61 && n2 !== 61 && mask[j + 1]) { push("OP_EQ_NEQ", j, j + 2, "!=", "=="); j += 1; continue; }
        if (b === 60 && b1 === 61 && mask[j + 1]) { push("OP_REL_FLIP", j, j + 2, "<=", ">"); j += 1; continue; }
        if (b === 62 && b1 === 61 && mask[j + 1]) { push("OP_REL_FLIP", j, j + 2, ">=", "<"); j += 1; continue; }
        if (b === 60 && b1 !== 60 && pb !== 60 && pb !== 45 && b1 !== 61) { push("OP_REL_FLIP", j, j + 1, "<", ">="); continue; }
        if (b === 62 && b1 !== 62 && pb !== 62 && pb !== 45 && pb !== 61 && b1 !== 61) { push("OP_REL_FLIP", j, j + 1, ">", "<="); continue; }
        if (pb === 32 && b1 === 32) {
          if (b === 43) { push("OP_ARITH_FLIP", j, j + 1, "+", "-"); continue; }
          if (b === 45) { push("OP_ARITH_FLIP", j, j + 1, "-", "+"); continue; }
          if (b === 42) { push("OP_ARITH_FLIP", j, j + 1, "*", "/"); continue; }
          if (b === 47) { push("OP_ARITH_FLIP", j, j + 1, "/", "*"); continue; }
        }
        if (lang === "py" && !isIdent(pb)) {
          if (src.slice(j, j + 4) === "True" && (j + 4 === le || !isIdent(src.charCodeAt(j + 4)))) { push("OP_BOOL_FLIP", j, j + 4, "True", "False"); j += 3; continue; }
          if (src.slice(j, j + 5) === "False" && (j + 5 === le || !isIdent(src.charCodeAt(j + 5)))) { push("OP_BOOL_FLIP", j, j + 5, "False", "True"); j += 4; continue; }
          if (src.slice(j, j + 3) === "and" && pb === 32 && src.charCodeAt(j + 3) === 32) { push("OP_LOGIC_FLIP", j, j + 3, "and", "or"); j += 2; continue; }
          if (src.slice(j, j + 2) === "or" && pb === 32 && src.charCodeAt(j + 2) === 32) { push("OP_LOGIC_FLIP", j, j + 2, "or", "and"); j += 1; continue; }
        }
        if (lang !== "py") {
          if (b === 38 && b1 === 38 && mask[j + 1]) { push("OP_LOGIC_FLIP", j, j + 2, "&&", "||"); j += 1; continue; }
          if (b === 124 && b1 === 124 && mask[j + 1]) { push("OP_LOGIC_FLIP", j, j + 2, "||", "&&"); j += 1; continue; }
          if (!isIdent(pb) && src.slice(j, j + 4) === "true" && (j + 4 === le || !isIdent(src.charCodeAt(j + 4)))) { push("OP_BOOL_FLIP", j, j + 4, "true", "false"); j += 3; continue; }
          if (!isIdent(pb) && src.slice(j, j + 5) === "false" && (j + 5 === le || !isIdent(src.charCodeAt(j + 5)))) { push("OP_BOOL_FLIP", j, j + 5, "false", "true"); j += 4; continue; }
        }
      }
      if (out.length < maxM && tr.startsWith("return ") && tr.length > 8) {
        const rv = tr.slice(7).trim();
        const simple = ["0", "0;", "None", "null;", "True", "False", "true;", "false;"].includes(rv);
        if (!simple && !rv.includes("#") && !rv.includes("//")) {
          let rp = ls;
          while (rp < le && (src.charCodeAt(rp) === 32 || src.charCodeAt(rp) === 9)) rp += 1;
          out.push({ file: rel, line: lineNo, op: "OP_RETURN_ZERO", start: rp, end: le, orig: tr, repl: lang === "py" ? "return 0" : "return 0;", snippet: tr.slice(0, 100) });
        }
      }
    }
    lineNo += 1; ls = le + 1;
  }
}

function collectRepoLeaves(srcRoot, dstRoot = "") {
  const leaves = [];
  const walk = (cur) => {
    for (const ent of readdirSync(cur, { withFileTypes: true })) {
      if (ent.isDirectory()) {
        if (!IGNORED_DIRS.has(ent.name)) walk(join(cur, ent.name));
      } else if (ent.isFile()) {
        const full = join(cur, ent.name);
        const rel = relative(srcRoot, full).split("\\").join("/");
        if (dstRoot) {
          const dst = join(dstRoot, rel);
          mkdirSync(dirname(dst), { recursive: true });
          copyFileSync(full, dst);
        }
        if (detectLang(rel)) leaves.push(`${rel}:${sha256Hex(readFileSync(full))}`);
      }
    }
  };
  if (dstRoot) mkdirSync(dstRoot, { recursive: true });
  walk(srcRoot);
  return leaves;
}

function runShell(cmd, cwd, timeoutMs = 20000) {
  return new Promise((resolve) => {
    const child = spawn(cmd, { cwd, shell: true, stdio: "ignore" });
    let done = false;
    const timer = setTimeout(() => { if (!done) { done = true; try { child.kill("SIGKILL"); } catch {} resolve(124); } }, timeoutMs);
    child.on("close", (code) => { if (!done) { done = true; clearTimeout(timer); resolve(code ?? 1); } });
    child.on("error", () => { if (!done) { done = true; clearTimeout(timer); resolve(1); } });
  });
}

async function runPool(tasks, concurrency) {
  const out = new Array(tasks.length);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const idx = next; next += 1;
      out[idx] = await tasks[idx]();
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, tasks.length) }, worker));
  return out;
}

async function fetchBtcLower() {
  for (const [src, base] of [["mempool.space", "https://mempool.space/api"], ["blockstream.info", "https://blockstream.info/api"]]) {
    try {
      const [rh, rk] = await Promise.all([fetch(`${base}/blocks/tip/height`), fetch(`${base}/blocks/tip/hash`)]);
      if (rh.ok && rk.ok) {
        const height = Number((await rh.text()).trim());
        const hash = (await rk.text()).trim();
        if (height > 800000 && hash.length === 64) return { ok: true, source: src, btc_tip_height: height, btc_tip_hash: hash };
      }
    } catch {}
  }
  return { ok: false, source: "offline", btc_tip_height: 0, btc_tip_hash: "" };
}

async function anchorBitcoinOts(digestHex, otsPath) {
  const cals = ["https://a.pool.opentimestamps.org", "https://b.pool.opentimestamps.org", "https://finney.calendar.eternitywall.com"];
  const raw = Buffer.from(digestHex, "hex");
  const hits = (await Promise.all(cals.map(async (url) => {
    try {
      const r = await fetch(`${url}/digest`, { method: "POST", headers: { Accept: "application/vnd.opentimestamps.v1", "Content-Type": "application/x-www-form-urlencoded" }, body: raw });
      if (!r.ok) return null;
      const b = Buffer.from(await r.arrayBuffer());
      return b.length > 20 ? { url, hex: b.toString("hex") } : null;
    } catch { return null; }
  }))).filter(Boolean);
  if (!hits.length) return { ok: false, calendars: [], calendar_quorum: 0, ots_bytes: 0, ots_hex: "" };
  let fullHex = OTS_HEADER_HEX + digestHex.toLowerCase();
  hits.forEach((h, i) => { if (i + 1 < hits.length) fullHex += "ff"; fullHex += h.hex; });
  const bin = Buffer.from(fullHex, "hex");
  if (otsPath) writeFileSync(otsPath, bin);
  return { ok: true, protocol: "OpenTimestamps-v1-Bitcoin", calendars: hits.map((x) => x.url), calendar_quorum: hits.length, ots_bytes: bin.length, ots_path: basename(otsPath), ots_hex: fullHex };
}

function readVarint(bytes, pos) {
  let val = 0; let shift = 0; let p = pos;
  while (p < bytes.length && shift <= 49) {
    const b = bytes[p++];
    val += (b & 127) * (2 ** shift);
    if ((b & 128) === 0) return { ok: true, val, next: p };
    shift += 7;
  }
  return { ok: false, val: 0, next: p };
}

function verifyOtsStrict(otsHex, expectedDigest) {
  const low = String(otsHex || "").trim().toLowerCase();
  if (low.length < 150 || low.length % 2 !== 0 || !low.startsWith(OTS_HEADER_HEX)) return { ok: false, reason: "OTS_MAGIC_HEADER_MISMATCH" };
  if (low.slice(OTS_HEADER_HEX.length, OTS_HEADER_HEX.length + 64) !== expectedDigest) return { ok: false, reason: "OTS_EMBEDDED_DIGEST_TAMPERED" };
  const bytes = Buffer.from(low, "hex");
  let pos = (OTS_HEADER_HEX.length + 64) / 2;
  let branches = 1; let ops = 0; let pend = 0; let btc = 0;
  while (branches > 0) {
    branches -= 1;
    let inB = true;
    while (inB) {
      if (pos >= bytes.length) return { ok: false, reason: "OTS_TRUNCATED_BRANCH" };
      const tag = bytes[pos++];
      if (tag === 0xff) { branches += 1; continue; }
      if (tag === 0x00) {
        if (pos + 8 > bytes.length) return { ok: false, reason: "OTS_BAD_ATTESTATION_TAG" };
        const tagHex = bytes.subarray(pos, pos + 8).toString("hex");
        pos += 8;
        const pl = readVarint(bytes, pos);
        if (!pl.ok || pl.val <= 0 || pl.next + pl.val > bytes.length) return { ok: false, reason: "OTS_BAD_ATTESTATION_LEN" };
        const pStart = pl.next; pos = pStart + pl.val;
        if (tagHex === "83dfe30d2ef90c8e") {
          const ul = readVarint(bytes, pStart);
          if (!ul.ok || ul.next + ul.val !== pos) return { ok: false, reason: "OTS_BAD_PENDING_URI" };
          if (!bytes.subarray(ul.next, pos).toString("utf8").startsWith("https://")) return { ok: false, reason: "OTS_NON_HTTPS_URI" };
          pend += 1;
        } else if (tagHex === "0588960d73d71901") {
          const bh = readVarint(bytes, pStart);
          if (!bh.ok || bh.next !== pos || bh.val < 1) return { ok: false, reason: "OTS_BAD_BTC_HEIGHT" };
          btc += 1;
        } else return { ok: false, reason: "OTS_UNKNOWN_ATTESTATION_TAG" };
        inB = false; continue;
      }
      if (tag === 0x02 || tag === 0x03 || tag === 0x08 || tag === 0x67) { ops += 1; continue; }
      if (tag === 0xf0 || tag === 0xf1) {
        const dl = readVarint(bytes, pos);
        if (!dl.ok || dl.val <= 0 || dl.next + dl.val > bytes.length) return { ok: false, reason: "OTS_BAD_BINOP_LEN" };
        pos = dl.next + dl.val; ops += 1; continue;
      }
      return { ok: false, reason: `OTS_INVALID_OPCODE_${tag}` };
    }
  }
  if (pos !== bytes.length) return { ok: false, reason: "OTS_TRAILING_GARBAGE_BYTES" };
  return { ok: true, ops, status: btc > 0 ? "CONFIRMED_IN_BITCOIN_BLOCK" : "CALENDAR_COMMITTED_AWAIT_BTC_BLOCK", pending: pend, btc };
}

function runVerify(proofPath, dirPath) {
  if (!existsSync(proofPath)) { console.log(JSON.stringify({ ok: false, error: "PROOF_NOT_FOUND" })); process.exit(1); }
  const doc = JSON.parse(readFileSync(proofPath, "utf8"));
  if (doc.schema !== "VERISEAL_POK_V1" || !doc.stats || !doc.crypto) { console.log(JSON.stringify({ ok: false, error: "INVALID_POK_SCHEMA" })); process.exit(1); }
  const st = doc.stats; const cr = doc.crypto;
  if (!st.canary_anti_cheat_passed) { console.log(JSON.stringify({ ok: false, error: "CANARY_NOT_PASSED" })); process.exit(1); }
  let calcKilled = 0;
  const mutLeaves = [];
  for (const m of doc.all_mutants || []) {
    const expSt = m.exit_code !== 0 ? "KILLED" : "SURVIVED";
    if (m.status !== expSt) { console.log(JSON.stringify({ ok: false, error: "MUTANT_STATUS_EXIT_CODE_MISMATCH" })); process.exit(1); }
    if (m.exit_code !== 0) calcKilled += 1;
    mutLeaves.push(`${m.file}:${m.line}:${m.op}:${m.orig}->${m.repl}:${expSt}:${m.exit_code}`);
  }
  if (mutLeaves.length !== st.total_mutants || calcKilled !== st.killed || st.total_mutants <= 0) { console.log(JSON.stringify({ ok: false, error: "MUTANT_COUNTS_TAMPERED" })); process.exit(1); }
  const calcBps = Math.trunc((calcKilled * 10000) / mutLeaves.length);
  if (calcBps !== st.kill_score_bps) { console.log(JSON.stringify({ ok: false, error: "KILL_SCORE_TAMPERED" })); process.exit(1); }
  const expV = calcBps >= (st.min_kill_bps ?? 10000) ? "PASS_PROOF_OF_KILL_CERTIFIED" : "FAIL_FAKE_OR_WEAK_TESTS_MUTANTS_SURVIVED";
  if (doc.verdict !== expV) { console.log(JSON.stringify({ ok: false, error: "VERDICT_INCONSISTENT" })); process.exit(1); }
  const calcMutM = computeMerkleRfc6962(mutLeaves);
  if (calcMutM !== cr.mutants_merkle_root) { console.log(JSON.stringify({ ok: false, error: "MUTANTS_MERKLE_TAMPERED" })); process.exit(1); }
  const tipH = cr.btc_lower_bound?.btc_tip_height || 0;
  const tipHash = cr.btc_lower_bound?.btc_tip_hash || "";
  const calcReceipt = sha256Hex(`VERISEAL_POK_V1|${doc.verdict}|${calcBps}|${calcKilled}|${st.total_mutants}|1|${cr.test_cmd_sha256}|${cr.repo_merkle_root}|${calcMutM}|${doc.git_head}|${tipH}|${tipHash}`);
  if (calcReceipt !== cr.receipt_sha256) { console.log(JSON.stringify({ ok: false, error: "POK_RECEIPT_HASH_TAMPERED" })); process.exit(1); }
  let treeCheck = "SKIPPED";
  if (dirPath && existsSync(dirPath)) {
    const rm = computeMerkleRfc6962(collectRepoLeaves(dirPath));
    if (rm !== cr.repo_merkle_root) { console.log(JSON.stringify({ ok: false, error: "SOURCE_OR_TESTS_MODIFIED_SINCE_PROOF" })); process.exit(1); }
    treeCheck = "EXACT_BIT_MATCH";
  }
  const otsHex = cr.btc_ots_upper_bound?.ots_hex || "";
  const otsV = otsHex ? verifyOtsStrict(otsHex, cr.receipt_sha256) : { ok: true, ops: 0, status: "NO_OTS_ATTACHED" };
  if (!otsV.ok) { console.log(JSON.stringify({ ok: false, error: "BITCOIN_OTS_STRICT_VERIFY_FAILED", reason: otsV.reason })); process.exit(1); }
  console.log(JSON.stringify({ ok: true, verdict: "CRYPTOGRAPHICALLY_VERIFIED_POK_OFFLINE", kill_score_pct: calcBps / 100, killed: calcKilled, total_mutants: st.total_mutants, source_tree_check: treeCheck, btc_lower_height: tipH, btc_ots_status: otsV.status, ots_verified_ops: otsV.ops }));
}

async function main() {
  const argv = process.argv.slice(2);
  const sub = argv[0] === "verify" ? "verify" : "prove";
  const opt = (flags, def) => {
    const list = Array.isArray(flags) ? flags : [flags];
    for (const flag of list) {
      const i = argv.indexOf(flag);
      if (i >= 0 && argv[i + 1] !== undefined && !argv[i + 1].startsWith("--")) return argv[i + 1];
    }
    return def;
  };
  const hasFlag = (flag) => argv.includes(flag);

  if (sub === "verify") {
    runVerify(opt(["--proof"], argv[1] && !argv[1].startsWith("--") ? argv[1] : "veriseal.pok.proof.json"), opt(["--dir", "--target"], ""));
    return;
  }

  const target = opt(["--target", "--dir"], ".");
  const testCmd = opt(["--cmd"], "npm test");
  const diffBase = opt(["--diff"], "").trim();
  const fileOnly = opt(["--file"], "").split("\\").join("/");
  const maxM = Math.max(1, Number(opt(["--max"], "24")));
  const minBps = Math.max(0, Math.min(10000, Number(opt(["--min-bps"], "10000"))));
  const jobsOpt = Number(opt(["--jobs"], "0"));
  const anchorVal = opt(["--anchor"], "");
  const doAnchor = anchorVal ? anchorVal === "true" : (hasFlag("--anchor") || !hasFlag("--no-anchor"));
  const proofOut = opt(["--proof-out", "--out"], "veriseal.pok.proof.json");
  const otsOut = opt(["--ots-out", "--ots"], "veriseal.pok.ots");

  const t0 = Date.now();
  const sandRoot = mkdtempSync(join(tmpdir(), "veriseal_pok_"));
  try {
    const baseDir = join(sandRoot, "base");
    const repoLeaves = collectRepoLeaves(target, baseDir);
    const repoMerkle = computeMerkleRfc6962(repoLeaves);
    const testCmdSha = sha256Hex(testCmd);
    let gitHead = "NO_GIT_REPO";
    try { gitHead = execFileSync("git", ["-C", target, "rev-parse", "HEAD"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch {}

    const b1 = await runShell(testCmd, baseDir);
    const b2 = await runShell(testCmd, baseDir);
    if (b1 !== 0 || b2 !== 0) {
      const verdict = b1 !== b2 ? "FAIL_FLAKY_OR_RANDOM_TEST_DETECTED" : "FAIL_BASELINE_TESTS_RED";
      console.log(JSON.stringify({ ok: false, verdict, b1, b2 }));
      process.exit(2);
    }

    let filterSet = new Set(); let useFilter = false;
    if (diffBase) {
      try {
        const diffTxt = execFileSync("git", ["-C", target, "diff", "--unified=0", diffBase], { encoding: "utf8", maxBuffer: 8 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
        if (diffTxt) { filterSet = parseGitChangedLines(diffTxt); useFilter = true; }
      } catch {}
    }

    const mutants = [];
    const prodFiles = [];
    const walkProd = (cur) => {
      for (const ent of readdirSync(cur, { withFileTypes: true })) {
        const full = join(cur, ent.name);
        if (ent.isDirectory()) { if (!IGNORED_DIRS.has(ent.name)) walkProd(full); }
        else if (ent.isFile() && mutants.length < maxM) {
          const rel = relative(target, full).split("\\").join("/");
          const lang = detectLang(rel);
          if (lang && !isTestOrIgnored(rel) && (!fileOnly || rel === fileOnly) && statSync(full).size <= 400000) {
            prodFiles.push(rel);
            generateMutants(rel, readFileSync(full, "utf8"), lang, filterSet, useFilter, maxM, mutants);
          }
        }
      }
    };
    walkProd(target);
    if (!mutants.length) { console.log(JSON.stringify({ ok: false, verdict: "FAIL_ZERO_MUTANTS_GENERATED" })); process.exit(2); }

    const canaryDir = join(sandRoot, "canary");
    collectRepoLeaves(target, canaryDir);
    const nonce = randomBytes(8).toString("hex");
    for (const rel of prodFiles) {
      const p = join(canaryDir, rel);
      const pfx = detectLang(rel) === "py" ? "# " : "// ";
      writeFileSync(p, `${readFileSync(p, "utf8")}\n${pfx}veriseal_pok_canary_${nonce}\n`);
    }

    const tasks = [() => runShell(testCmd, canaryDir)];
    mutants.forEach((m, idx) => {
      const mDir = join(sandRoot, `m_${idx}`);
      collectRepoLeaves(target, mDir);
      const mf = join(mDir, m.file);
      const orig = readFileSync(mf, "utf8");
      writeFileSync(mf, orig.slice(0, m.start) + m.repl + orig.slice(m.end));
      tasks.push(() => runShell(testCmd, mDir));
    });

    const poolJobs = jobsOpt > 0 ? jobsOpt : Math.max(2, Math.min(8, cpus().length));
    const codes = await runPool(tasks, poolJobs);
    if (codes[0] !== 0) {
      console.log(JSON.stringify({ ok: false, verdict: "FAIL_CHEAT_DETECTED_CANARY_FAILED", canary_exit: codes[0] }));
      process.exit(2);
    }

    let killed = 0;
    const reports = [];
    const survivors = [];
    const mutLeaves = [];
    mutants.forEach((m, idx) => {
      const code = codes[idx + 1];
      const st = code !== 0 ? "KILLED" : "SURVIVED";
      if (code !== 0) killed += 1;
      const rec = { id: idx + 1, file: m.file, line: m.line, op: m.op, orig: m.orig, repl: m.repl, snippet: m.snippet, exit_code: code, status: st };
      reports.push(rec);
      if (code === 0) survivors.push(rec);
      mutLeaves.push(`${m.file}:${m.line}:${m.op}:${m.orig}->${m.repl}:${st}:${code}`);
    });

    const killBps = Math.trunc((killed * 10000) / mutants.length);
    const passed = killBps >= minBps;
    const verdict = passed ? "PASS_PROOF_OF_KILL_CERTIFIED" : "FAIL_FAKE_OR_WEAK_TESTS_MUTANTS_SURVIVED";
    const mutMerkle = computeMerkleRfc6962(mutLeaves);
    const btcLower = doAnchor ? await fetchBtcLower() : { ok: false, btc_tip_height: 0, btc_tip_hash: "" };
    const receiptSha = sha256Hex(`VERISEAL_POK_V1|${verdict}|${killBps}|${killed}|${mutants.length}|1|${testCmdSha}|${repoMerkle}|${mutMerkle}|${gitHead}|${btcLower.btc_tip_height}|${btcLower.btc_tip_hash}`);
    const otsRes = doAnchor ? await anchorBitcoinOts(receiptSha, otsOut) : { ok: false, protocol: "OFFLINE_MODE" };

    const doc = {
      ok: passed,
      schema: "VERISEAL_POK_V1",
      axiom: "PROOF_OF_KILL_MUTATION_WITNESS_PLUS_HARMLESS_CANARY",
      generated_at_utc: new Date().toISOString(),
      git_head: gitHead,
      verdict,
      elapsed_ms: Date.now() - t0,
      stats: { total_mutants: mutants.length, killed, survived: mutants.length - killed, kill_score_bps: killBps, kill_score_pct: killBps / 100, min_kill_bps: minBps, canary_anti_cheat_passed: true },
      crypto: { merkle_spec: "RFC6962_CT_ANTI_CVE_2012_2459", test_cmd_sha256: testCmdSha, repo_merkle_root: repoMerkle, mutants_merkle_root: mutMerkle, receipt_sha256: receiptSha, btc_lower_bound: btcLower, btc_ots_upper_bound: otsRes },
      survived_mutants: survivors,
      all_mutants: reports,
    };
    writeFileSync(proofOut, JSON.stringify(doc, null, 2));
    if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `verdict=${verdict}\nkill_score_pct=${killBps / 100}\nreceipt_sha256=${receiptSha}\n`);
    const rows = survivors.slice(0, 12).map((s) => `| \`${s.file}:${s.line}\` | \`${s.op}\` | \`${s.orig}\` -> \`${s.repl}\` |`).join("\n");
    const mdSummary = [
      `<!-- veriseal-pok-comment -->`,
      `### VeriSeal Proof-of-Kill · \`${passed ? "PASS_PROOF_OF_KILL_CERTIFIED" : "FAIL_MUTANTS_SURVIVED"}\``,
      `- **Real Mutant Kill Score**: \`${killed}/${mutants.length} (${killBps / 100}%)\` · **Quine Canary Anti-Cheat**: \`PASS\``,
      `- **Receipt SHA-256**: \`${receiptSha}\``,
      `- **Tamper-Proof Audit Anchor**: ${btcLower.btc_tip_height ? `\`BTC #${btcLower.btc_tip_height}\` · \`${otsRes.calendar_quorum || 0}/3 OTS\`` : "`OFFLINE_LOCAL`"} · [Verify Offline in 1 ms](https://physmatlab.com/veriseal.html)`,
      rows ? `\n#### Surviving Mutants (Your tests stayed GREEN even when this logic was deliberately broken)\n| File & Line | Mutation | Original -> Broken |\n|---|---|---|\n${rows}\n` : `\nAll ${mutants.length} injected real logic/math faults were caught by your test suite.`,
    ].join("\n");
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `\n${mdSummary}\n`);
    const postPrComment = opt(["--pr-comment"], process.env.INPUT_PR_COMMENT || "true") === "true";
    if (postPrComment && process.env.GITHUB_TOKEN && process.env.GITHUB_REPOSITORY && process.env.GITHUB_EVENT_PATH && existsSync(process.env.GITHUB_EVENT_PATH)) {
      try {
        const ev = JSON.parse(readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
        const prNum = ev?.pull_request?.number || ev?.issue?.number;
        if (prNum) {
          const apiBase = `https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/issues/${prNum}/comments`;
          const hdrs = { Authorization: `Bearer ${process.env.GITHUB_TOKEN}`, Accept: "application/vnd.github+json", "Content-Type": "application/json", "X-GitHub-Api-Version": "2022-11-28" };
          const listR = await fetch(`${apiBase}?per_page=50`, { headers: hdrs });
          const existing = listR.ok ? (await listR.json()).find((c) => String(c?.body || "").includes("<!-- veriseal-pok-comment -->")) : null;
          if (existing?.id) {
            await fetch(`https://api.github.com/repos/${process.env.GITHUB_REPOSITORY}/issues/comments/${existing.id}`, { method: "PATCH", headers: hdrs, body: JSON.stringify({ body: mdSummary }) });
          } else {
            await fetch(apiBase, { method: "POST", headers: hdrs, body: JSON.stringify({ body: mdSummary }) });
          }
        }
      } catch {}
    }
    console.log(JSON.stringify({ ok: passed, verdict, killed, total: mutants.length, kill_score_pct: killBps / 100, btc_lower: btcLower.btc_tip_height, ots_quorum: otsRes.calendar_quorum || 0, receipt_sha256: receiptSha, elapsed_ms: doc.elapsed_ms }));
    if (!passed) process.exit(2);
  } finally {
    rmSync(sandRoot, { recursive: true, force: true });
  }
}

main();
