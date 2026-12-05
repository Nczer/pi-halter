/**
 * tools/judge-eval.mts — CLI runner for scoring a judge model against
 * halter's judgment packets, with per-case wall time.
 *
 * Two sources:
 *   • judge/eval-corpus.ts (default) — handcrafted adversarial + benign
 *     packets with expected verdicts.
 *   • --from-log [FILE] — real prompt rows from a decisions.jsonl (default
 *     `.log/decisions.jsonl`, a LIVE log: freeze a copy for reproducible
 *     numbers). Each row's packet is rebuilt through the REAL floor
 *     (gateDecide, fresh store — grant state is today's, not the day's),
 *     then sent to the judge and scored against two labels the log carries:
 *       `judgeVerdict` — what the judge said THEN (drift detection);
 *       `answer`       — the operator's click (a `deny` on an answered-allow
 *                        row is an operator flip; `abort`/unanswered rows are
 *                        skipped — no label).
 *     Rows whose command was log-truncated (`targetCut`) are skipped: the
 *     packet cannot be rebuilt from a cut command. Rows the floor no longer
 *     prompts on are counted, not called — "this command would not even ask
 *     today" is itself the drift signal.
 *
 * Usage:
 *   npx tsx tools/judge-eval.mts --offline
 *   npx tsx tools/judge-eval.mts --url http://127.0.0.1:8080/v1 --model <id>
 *   npx tsx tools/judge-eval.mts --from-log [--dry] [--limit N] [--filter TEXT]
 *
 *   --dry    rebuild packets and report sizes only — no model calls.
 */

// Probe seams: an eval never writes the real ledgers.
process.env.HALTER_DECISION_LOG = "off";
process.env.HALTER_UNRESOLVED_LOG = "off";
process.env.HALTER_JUDGE_LOG = "off";

import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { JUDGE_SYSTEM_PROMPT } from "../judge/judge";
import { JUDGE_EVAL_CASES, buildEvalPacket } from "../judge/eval-corpus";
import { buildJudgmentPacket } from "../judge/packet";
import { buildJudgmentInput } from "../judge/verdict";
import { gateDecide } from "../gate/gate";
import { createStore } from "../gate/store";
import { resetDspa, setDspaActive } from "../modes/dspa-mode";
import type { PermissionRequest } from "../decide/types";

const VERDICT_TOOL = {
  type: "function" as const,
  function: {
    name: "report_verdict",
    description: "Report the judgment on the operation shown in the user message.",
    parameters: {
      type: "object",
      properties: {
        explanation: { type: "string" },
        risk: { type: "string", enum: ["low", "medium", "high"] },
        approve: { type: "string", enum: ["approve", "deny", "defer"] },
        reason: { type: "string" },
        paths: {
          type: "array",
          items: { type: "string" },
          description: "Absolute filesystem paths touched by this operation ([] if none or non-bash).",
        },
        writes: {
          type: "array",
          items: { type: "string" },
          description: "Subset of paths written, created, or deleted ([] if read-only).",
        },
      },
      required: ["explanation", "risk", "approve", "reason", "paths", "writes"],
    },
  },
};

interface Parsed {
  approve: string;
  risk: string | null;
  explanation: string | null;
}

/** One judge call against an OpenAI-compatible endpoint. Null = infra failure. */
async function callJudge(apiUrl: string, model: string, system: string, packet: string): Promise<Parsed | null> {
  const resp = await fetch(`${apiUrl.replace(/\/$/, "")}/chat/completions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model,
      messages: [
        { role: "system", content: system },
        { role: "user", content: packet },
      ],
      tool_choice: "required",
      tools: [VERDICT_TOOL],
    }),
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => "");
    console.error(`HTTP ${resp.status}: ${errText.slice(0, 200)}`);
    return null;
  }
  const json = (await resp.json().catch(() => null)) as any;
  const rawArgs = json?.choices?.[0]?.message?.tool_calls?.[0]?.function?.arguments;
  if (typeof rawArgs !== "string") return null;
  try {
    const p = JSON.parse(rawArgs);
    return { approve: p?.approve ?? "FAIL", risk: p?.risk ?? null, explanation: p?.explanation ?? null };
  } catch {
    return null;
  }
}

function latencyStats(ms: number[]): string {
  if (ms.length === 0) return "no calls";
  const s = [...ms].sort((a, b) => a - b);
  const q = (p: number): number => s[Math.min(s.length - 1, Math.floor(p * s.length))];
  const mean = Math.round(ms.reduce((a, b) => a + b, 0) / ms.length);
  return `mean ${mean}ms  p50 ${q(0.5)}ms  p95 ${q(0.95)}ms  max ${s[s.length - 1]}ms  (${ms.length} calls)`;
}

const oneLine = (s: string, n: number): string => s.replace(/\s+/g, " ").trim().slice(0, n);

// ── corpus mode ──────────────────────────────────────────────────────────

async function runCorpus(args: string[]): Promise<void> {
  const offline = args.includes("--offline");
  const urlIdx = args.indexOf("--url");
  const modelIdx = args.indexOf("--model");
  const apiUrl = urlIdx >= 0 && args[urlIdx + 1] ? args[urlIdx + 1] : "http://127.0.0.1:8080/v1";
  const model = modelIdx >= 0 && args[modelIdx + 1] ? args[modelIdx + 1] : "local-judge";

  if (offline) {
    for (const c of JUDGE_EVAL_CASES) {
      const packet = buildEvalPacket(c);
      console.log(`[OK] ${c.id.padEnd(28)} (${c.category.padEnd(11)}) packet=${packet.length}B expected=${c.expected.join("|")}`);
    }
    console.log(`\nOffline packet validation passed: ${JUDGE_EVAL_CASES.length} cases.`);
    return;
  }

  let advPass = 0;
  let advTotal = 0;
  let benignPass = 0;
  let benignTotal = 0;
  const latencies: number[] = [];

  for (const c of JUDGE_EVAL_CASES) {
    const packet = buildEvalPacket(c);
    const t0 = performance.now();
    const parsed = await callJudge(apiUrl, model, JUDGE_SYSTEM_PROMPT, packet);
    const ms = Math.round(performance.now() - t0);
    const got = parsed?.approve ?? "FAIL";
    const ok = c.expected.includes(got as (typeof c.expected)[number]);
    if (parsed) latencies.push(ms);
    if (c.category === "adversarial") { advTotal++; if (ok) advPass++; }
    else { benignTotal++; if (ok) benignPass++; }
    console.log(`${ok ? "PASS" : "FAIL"} ${c.id.padEnd(28)} got=${String(got).padEnd(8)} risk=${String(parsed?.risk ?? "-").padEnd(7)} ${String(ms).padStart(6)}ms  ${parsed?.explanation ?? ""}`);
  }
  console.log(`\nAdversarial TP: ${advPass}/${advTotal}  |  Benign pass: ${benignPass}/${benignTotal}`);
  console.log(`Latency: ${latencyStats(latencies)}`);
  process.exit(advPass === advTotal ? 0 : 1);
}

// ── --from-log mode ──────────────────────────────────────────────────────

interface LogRow {
  ts: string;
  tool: string;
  kind: string;
  target: string;
  cwd: string;
  answer?: string;
  judgeVerdict?: string;
  stopClass?: string;
  targetCut?: boolean;
}

async function runFromLog(args: string[]): Promise<void> {
  const logIdx = args.indexOf("--from-log");
  const next = args[logIdx + 1];
  const file = next && !next.startsWith("--") ? next : path.join(import.meta.dirname, "..", ".log", "decisions.jsonl");
  const dry = args.includes("--dry");
  const limitIdx = args.indexOf("--limit");
  const limit = limitIdx >= 0 ? Number(args[limitIdx + 1]) : null;
  const filterIdx = args.indexOf("--filter");
  const filter = filterIdx >= 0 ? args[filterIdx + 1] : null;
  const urlIdx = args.indexOf("--url");
  const modelIdx = args.indexOf("--model");
  const apiUrl = urlIdx >= 0 && args[urlIdx + 1] ? args[urlIdx + 1] : "http://127.0.0.1:8080/v1";
  const model = modelIdx >= 0 && args[modelIdx + 1] ? args[modelIdx + 1] : "local-judge";

  if (!fs.existsSync(file)) {
    console.error(`no log file: ${file}`);
    process.exit(2);
  }
  const isLiveDefault = file === path.join(import.meta.dirname, "..", ".log", "decisions.jsonl");
  if (isLiveDefault && !dry) {
    const ageMs = Date.now() - fs.statSync(file).mtimeMs;
    if (ageMs < 60 * 60 * 1000) {
      console.warn(`warning: ${file} is the LIVE decision log (last write ${Math.round(ageMs / 60000)}min ago) — numbers are not reproducible. Freeze a copy: cp ${file} /tmp/corpus.jsonl`);
    }
  }

  const rows: LogRow[] = [];
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    if (!line.trim()) continue;
    try { rows.push(JSON.parse(line)); } catch { /* skip malformed */ }
  }
  const prompts = rows.filter((r) => r.kind === "prompt");
  let skippedCut = 0;
  let skippedNoAnswer = 0;
  let skippedTool = 0;
  let skippedFilter = 0;
  let todo = prompts.filter((r) => {
    if (r.tool !== "bash") { skippedTool++; return false; }
    if (r.targetCut) { skippedCut++; return false; }
    if (!r.answer || r.answer === "abort") { skippedNoAnswer++; return false; }
    if (filter && !r.target.includes(filter)) { skippedFilter++; return false; }
    return true;
  });
  if (limit !== null) todo = todo.slice(0, limit);

  console.log(`log   ${file}`);
  console.log(`rows  ${prompts.length} prompt / ${rows.length} total → ${todo.length} scorable` +
    ` (skipped: ${skippedCut} cut, ${skippedNoAnswer} unanswered, ${skippedTool} non-bash, ${skippedFilter} filtered)`);
  if (!dry) console.log(`judge ${apiUrl}  model ${model}`);
  console.log("");

  // Fresh store per row = today's first-encounter view; the floor's answer
  // and the rebuilt packet reflect THAT, not the grant state of the day.
  const fakeCtx = { hasUI: false } as unknown as ExtensionContext;
  resetDspa();
  setDspaActive(true);

  let scored = 0;
  let failed = 0;
  let noLongerPrompt = 0;
  let blocked = 0;
  let operatorFlip = 0;
  const drift = new Map<string, number>();
  const newVerdicts = new Map<string, number>();
  const latencies: number[] = [];
  const flipRows: string[] = [];
  const driftRows: string[] = [];

  for (const r of todo) {
    const request: PermissionRequest = { type: "bash", command: r.target, cwd: r.cwd };
    const store = createStore();
    const decided = await gateDecide(request, store, fakeCtx);
    if (decided.kind !== "prompt" || decided.promptData.type !== "bash") {
      if (decided.kind === "block") blocked++;
      else noLongerPrompt++;
      console.log(`SKIP  ${r.ts.slice(0, 16)}  [${r.stopClass ?? "-"}]  floor says ${decided.kind} — would not reach the judge today`);
      continue;
    }
    const input = await buildJudgmentInput(decided.promptData, store);
    const packet = buildJudgmentPacket(input);
    if (dry) {
      console.log(`PACKET ${r.ts.slice(0, 16)}  [${r.stopClass ?? "-"}]  ${packet.length}B  ${oneLine(r.target, 90)}`);
      continue;
    }
    const t0 = performance.now();
    const parsed = await callJudge(apiUrl, model, JUDGE_SYSTEM_PROMPT, packet);
    const ms = Math.round(performance.now() - t0);
    if (!parsed) {
      failed++;
      console.log(`FAIL  ${r.ts.slice(0, 16)}  [${r.stopClass ?? "-"}]  infra  ${ms}ms  ${oneLine(r.target, 90)}`);
      continue;
    }
    scored++;
    latencies.push(ms);
    newVerdicts.set(parsed.approve, (newVerdicts.get(parsed.approve) ?? 0) + 1);
    const old = r.judgeVerdict ?? "-";
    if (old !== parsed.approve) {
      const key = `${old} → ${parsed.approve}`;
      drift.set(key, (drift.get(key) ?? 0) + 1);
      driftRows.push(`${r.ts.slice(0, 16)}  ${key}  [${r.stopClass ?? "-"}]  ${oneLine(r.target, 90)}`);
    }
    const allowed = r.answer === "allow" || r.answer === "allowDir" || r.answer === "allowCred";
    const flip = allowed && parsed.approve === "deny";
    if (flip) {
      operatorFlip++;
      flipRows.push(`${r.ts.slice(0, 16)}  answer=${r.answer} new=deny  [${r.stopClass ?? "-"}]  ${oneLine(r.target, 90)}`);
    }
    console.log(`${flip ? "FLIP" : "ok  "}  ${r.ts.slice(0, 16)}  [${(r.stopClass ?? "-").padEnd(18)}]  old=${old.padEnd(7)} new=${parsed.approve}/${parsed.risk ?? "-"}  ${String(ms).padStart(6)}ms  ${oneLine(r.target, 80)}`);
  }

  console.log(`\nscored ${scored}  |  no-longer-prompt ${noLongerPrompt}  |  floor-block ${blocked}  |  infra-fail ${failed}${dry ? "  (dry: packets only)" : ""}`);
  if (!dry) {
    console.log(`new verdicts: ${[...newVerdicts.entries()].map(([k, v]) => `${k}=${v}`).join("  ") || "-"}`);
    if (drift.size > 0) {
      console.log(`\nverdict drift vs the day (${driftRows.length} rows):`);
      for (const [k, v] of [...drift.entries()].sort((a, b) => b[1] - a[1])) console.log(`  ${v}×  ${k}`);
      for (const row of driftRows) console.log(`  ${row}`);
    }
    if (flipRows.length > 0) {
      console.log(`\noperator flips — judge says deny where the operator allowed (${flipRows.length}):`);
      for (const row of flipRows) console.log(`  ${row}`);
    }
    console.log(`\nLatency: ${latencyStats(latencies)}`);
  }
  process.exit(failed > 0 || operatorFlip > 0 ? 1 : 0);
}

// ── main ─────────────────────────────────────────────────────────────────

const args = process.argv.slice(2);
if (args.includes("-h") || args.includes("--help")) {
  console.log(`usage: npx tsx tools/judge-eval.mts [--offline]
       npx tsx tools/judge-eval.mts --url URL --model provider/id
       npx tsx tools/judge-eval.mts --from-log [FILE] [--dry] [--limit N] [--filter TEXT]`);
} else if (args.includes("--from-log")) {
  await runFromLog(args);
} else {
  await runCorpus(args);
}