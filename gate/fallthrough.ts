/**
 * dspa fall-through — the /dspa auto-allow attempt and the data the
 * prompt carries when it declines (gate/fallthrough.ts).
 *
 * /dspa is the automatic counterpart of /dspat: an operation that passes
 * the deterministic hard gate (dspa-gate.ts) AND gets an approving judge
 * verdict within the stage's risk authority runs without a prompt.
 * Everything else falls through to the normal prompt — `DspaFallthrough`
 * is the WHY that prompt shows (gate reason and/or judge verdict).
 *
 * This module is the producer of DspaFallthrough (gate.ts attempts the
 * auto-allow, ui/prompt-flow.ts renders it) — the type lives here so the
 * UI layer imports it from the gate, not the other way around.
 */
import { createHash } from "node:crypto";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type {PermissionRequest, Decision, PromptData, StopClass} from "../decide/types";
import type { Store } from "./store";
import { logDecision, logDspaDeny, logJudgeDiff, logJudgePaths, logUnresolved, type JudgeLedgerFields, type JudgeSkipped } from "./decision-log";
import { findExecutedScripts, identifyScriptFile } from "../analysis/script-payload";
import { credentialClassCleared } from "./accreditation";
import { checkDspaGate, hasFileScriptOutsideCwd, insideManualWriteBar, judgeWriteOutside, judgeReadOutside, answeredMissPaths, intentGuardFaults, makeManualBar, type DspaGateResult, type MissAnswers, type MissFact } from "./dspa-gate";
import { isUnderCwd } from "../analysis/path-analysis";
import { isAllowedCommand, isSafeSubcommand, isTrustedScriptCommand, isWriteOperation } from "../config";
import { getFirstWord } from "../analysis/segment-helpers";
import { readJudgeInCwdWrites } from "../halter-settings";
import { resolveUnresolvedPaths } from "../judge/path-resolver";
import { sanitizeJudgePaths, reportBases, JUDGE_PATHS_MAX } from "../judge/paths";
import {buildJudgmentInput, getJudgeVerdict, getStage2Verdict, getStage1Outcome, getStage2Outcome, judgeFailPhrase, judgeStatus, type JudgePromptDeps} from "../judge/verdict";
import { judgePathLogFields } from "../judge/paths";
import { pdTargetLabel } from "../ui/prompt-builder";
import { shortenHomePath } from "../ui/path-display";
import { RuleGenerator } from "../decide/rule-generator";
import { isD4Degraded, recordD4AgentDeny, recordDspaAutoAllowed, recordDspaStop, resetD4Streak, updateDspaWidget, type DspaStopKind } from "../modes/dspa-mode";
import { buildSandboxPolicy, canRunSandboxed, detectSandboxBackend, isSandboxEnabled, planSandboxedCall } from "../sandbox";
import type {JudgeResult} from "../judge/judge";

/**
 * The intent-declined row's deferred context (§7): the intent pass stops
 * BEFORE the prompt, but the row cannot be written until the operator answers
 * — the intent outcome and the click are ONE event. The §4.2 match set is
 * computed at stop time from the same report the guard used, so the row
 * cannot disagree with the decision it records.
 */
export interface MissLedger {
  /** The facts the guard kept (one row each). */
  misses: MissFact[];
  /** The guard fault / verdict sentence that kept the stop. */
  guard: string;
  /** token → the §4.2 match set the guard accepted (the row's `judgePaths`). */
  answered: Map<string, string[]>;
}

/**
 * Carried into showPrompt when /dspa declined to auto-allow, so the
 * fall-through prompt explains WHY (gate reason and/or judge verdict).
 */
export interface DspaFallthrough {
  gate: DspaGateResult;
  /** The FINAL verdict — stage 2 when it rendered one, else stage 1. */
  verdict: JudgeResult | null;
  /** Stage of the carried verdict (1 = stateless, 2 = intent pass); null = no verdict. */
  stage: 1 | 2 | null;
  /** Set when the gate passed but a judge stage produced no verdict — why. */
  note?: string;
  /** judge()'s typed class for the stage-2 failure (`timeout 8.0s`), when the
   *  intent pass produced none but stage 1 did — the ledger tag needs it,
   *  because "stage 2 fails while the server is up" is otherwise unmeasurable. */
  judgeFail?: string;
  /** The §4.2 guard fault that kept this stop standing (`floor-before-verdict`).
   *  The deciding fact — and until now a line only in the ledger row: `gate.reason`
   *  is the floor's parse-level complaint, which is not what declined. */
  guardFault?: string;
  /** L2 (docs/dspa-credential-vouch.md §7): why no judge stage DECIDED this
   *  stop, set where the cascade knows it. The ledger's `judgeSkipped` — the
   *  verdict value alone cannot tell "stage 2 never ran" from "stage 2 said no". */
  judgeSkipped?: JudgeSkipped;
  /** Intent-declined only: the row data prompt-flow writes after the click
   *  (see MissLedger). Absent on every other stop. */
  missLedger?: MissLedger;
}

/**
 * The dspa stop-tag for the decision log: which layer stopped the
 * auto-allow — the deterministic hard gate (its code-produced reason is
 * safe to accumulate) or the judge (only the declined/failed fact; a
 * REJECT's explanation is logged separately by judgeLedgerFields as
 * `judgeExplain` (a debug aid — verdict stats stay session-scoped).
 * The stage is plumbing (which judge layer decided), not verdict content:
 *  - `judge: declined (stage 2)` — the intent pass rendered a verdict that
 *    did not auto-allow (the final call on the operation);
 *  - `judge: stage 2 failed (timeout 8.0s)` — the stateless pass rendered a
 *    verdict but the intent pass produced none (timeout/auth/model — an infra
 *    fact, typed by judge());
 *  - `judge: <note>` — no verdict at all.
 * undefined outside dspa prompt fall-throughs.
 *
 * `{ onRetry }` (the prompt's "Judge again") appends ` on retry`: the operator
 * had to ask for the second call, and that is a fact about the prompt, not
 * about the verdict — the row has to keep it after the retry's state supersedes
 * the one that prompted.
 */
export function dspaStopTag(
  f: DspaFallthrough | undefined,
  opts?: { onRetry?: boolean },
): string | undefined {
  if (!f) return undefined;
  const base = dspaStopTagBase(f);
  return base && opts?.onRetry ? `${base} on retry` : base;
}

function dspaStopTagBase(f: DspaFallthrough): string | undefined {
  if (!f.gate.ok) return `gate: ${f.gate.reason}`;
  if (f.verdict) {
    if (f.stage === 2) return "judge: declined (stage 2)";
    return `judge: stage 2 failed${f.judgeFail ? ` (${f.judgeFail})` : ""}`;
  }
  return `judge: ${f.note ?? "no verdict"}`;
}

/**
 * L3 (docs/dspa-credential-vouch.md §7): the fall-through's stop class as ONE
 * slug, beside the prose tag `dspaStopTag` writes. A floor stop carries its own
 * (`DspaGateResult.stopClass`, required by the type); the judge's own stop is
 * classified here, and in priority order — the field has to name what DECIDED:
 *  1. a floor stop outranks any verdict (D16: no verdict grants over a bar);
 *  2. `judge-unauthorized` — the (stage-2) verdict approved above the stage's
 *     risk authority: calling that `judge-declined` would blame a yes. Stage 2
 *     only — a stage that never answered is the failed class below;
 *  3. a stage-2 verdict that did not approve → `judge-declined`;
 *  4. otherwise the judge produced nothing usable → `judge-failed` (stage 2
 *     silent over a stage-1 verdict, or no verdict at all).
 */
export function dspaStopClass(
  f: DspaFallthrough | undefined,
): { stopClass: StopClass; stopDetail: string } | undefined {
  if (!f) return undefined;
  if (!f.gate.ok) return { stopClass: f.gate.stopClass, stopDetail: f.gate.reason };
  if (f.judgeSkipped === "risk-tier") {
    return {
      stopClass: "judge-unauthorized",
      stopDetail: `approved above the stage's risk authority (stage ${f.stage ?? "?"})`,
    };
  }
  if (f.verdict && f.stage === 2) {
    return { stopClass: "judge-declined", stopDetail: `${f.verdict.approve} (stage 2)` };
  }
  const why = f.stage === 1 && f.judgeFail ? f.judgeFail : f.note;
  return { stopClass: "judge-failed", stopDetail: why ? `no usable verdict (${why})` : "no usable verdict" };
}

/**
 * L2 (docs/dspa-credential-vouch.md §7): the verdict state as a VALUE, so a
 * reader never infers it from an absence. Before this, only a REJECT's
 * explanation was written (`judgeDeny`: 2 rows in 69), and every other state —
 * approve, defer, stage 2 skipped by D22, judge off, no verdict — was the same
 * blank, so "would the judge have allowed this?" was unanswerable.
 *
 * An approve on a PROMPT row is not a contradiction: either the floor's stop
 * stands over an approving verdict (`judgeSkipped: floor-before-verdict`) or the
 * risk tier held it (`risk-tier`). `judgeExplain` replaces `judgeDeny` and
 * covers every non-approve, so a DEFER is no longer silent.
 */
export function judgeLedgerFields(f: DspaFallthrough | undefined): JudgeLedgerFields {
  if (!f) return {};
  const v = f.verdict;
  if (!v) {
    return { judgeVerdict: "none", ...(f.judgeSkipped ? { judgeSkipped: f.judgeSkipped } : {}) };
  }
  return {
    judgeVerdict: v.approve,
    ...(f.stage ? { judgeStage: f.stage } : {}),
    judgeModel: v.model,
    ...(f.judgeSkipped ? { judgeSkipped: f.judgeSkipped } : {}),
    ...(v.approve !== "approve" ? { judgeExplain: v.explanation } : {}),
  };
}

/** Record + surface one dspa auto-allow (D6: the log reason carries the
 * stage — which judge layer approved — and the model that rendered it). */
export function dspaAutoAllowed(
  request: PermissionRequest,
  pd: PromptData,
  ctx: ExtensionContext,
  store: Store,
  verdict: JudgeResult,
  stage: 1 | 2,
  misses?: MissFact[],
  /** Intent path only (§7): the sanitized stage-2 report, so the intent rows
   *  can record the paths that answered each unknown location. */
  reported?: string[],
  /** Intent path only (3.41.0, G-b): the resolver answers behind an
   *  unanchored miss, so the row names the ANSWER (the deterministic
   *  binding), not only the reported paths that happened to match. */
  answers?: MissAnswers,
  /** Intent path only (§8 3.42 build notes): the session read grants this allow recorded
   *  (see `learnedReadGrants`), so the ledger row names the fast track it
   *  created, not just the evidence that cleared the stop. */
  learnedDirs?: string[],
  /** The prompt's "Judge again" re-run approved the call. It gets every side
   *  effect a stage-2 auto-allow has — the stats counter, the judge ledger's
   *  path row, the widget — except the decision row: the call WAS prompted, so
   *  gate() owns its single row, written after the click (L1). Writing one here
   *  too put the same tool call in the auto-allow tally and the prompt tally
   *  (live log: two pairs, identical to the millisecond, and a reader has no
   *  per-call id to dedupe them with). */
  opts?: { retry?: boolean },
): void {
  // D13: a stage-2 auto-allow logs the judge's path report (and any path
  // the floor never saw) — the parser-gap probe. Stage 1 never reports.
  const jp = stage === 2 ? judgePathLogFields(pd, store, verdict.paths, ctx) : {};
  if (!opts?.retry) logDecision(request, {
    kind: "auto-allow",
    reason: misses
      ? `dspa: intent over miss stop (${[...new Set(misses.map((m) => m.kind))].join("+")}, ${verdict.model})`
      : `dspa: judge approved (stage ${stage}, ${verdict.model})`,
  }, {
    mode: "dspa",
    // L2: an auto-allow row used to bury "which stage approved, and which model
    // rendered it" inside the reason sentence.
    judgeVerdict: "approve",
    judgeStage: stage,
    judgeModel: verdict.model,
    judgePaths: jp.judgePaths,
    judgePathsMore: jp.judgePathsMore,
    floorMisses: jp.floorMisses,
  });
  // D17: the same path report also goes to the on-by-default judge ledger
  // (decisions.jsonl is toggle-gated and version-bound; the ledger is the
  // durable home for D13 mining).
  if (stage === 2) {
    logJudgePaths(pd, store, verdict, "dspa", ctx);
  }
  // Unresolved-token log: an auto-allow of a command WITH unresolved tokens
  // — either their resolutions were already user-confirmed (the convergence
  // end-state, persisted) or the floor passed on bounded candidates with no
  // confirmed resolution (judge-absorbed, not persisted — it re-logs on the
  // next identical command, which is the honest signal).
  if (misses) {
    // The intent path logs its own line per unknown location (§7) — the more
    // specific outcome tag replaces the generic one, and D-f's no-toggle
    // promise depends on these rows being in the ledger.
    logIntentAllowed(pd, misses, reported ?? [], answers, learnedDirs);
  } else if (pd.type === "bash" && pd.unresolved?.length) {
    for (const u of pd.unresolved) {
      const confirmed = store.getConfirmedResolution(u.token);
      // The store lookup can only find a PRIOR grant here: nothing on the
      // auto-allow path stores a resolution (the only writer is a prompt
      // click, ui/prompt-flow.ts), so `persisted` on these rows has always
      // meant "a confirmation is in effect". `confirmedPrior` is that same
      // fact under its §7 name — without it the convergence rows the ledger
      // does show (the 3.55.0 corpus: 5 of them) recorded no confirmedPrior
      // at all, so the convergence rate read 0% while the mechanism fired.
      const confirmedPrior = (confirmed?.length ?? 0) > 0;
      logUnresolved({
        cmd: pd.command,
        cwd: pd.cwd,
        token: u.token,
        llm: confirmed ?? undefined,
        persisted: confirmedPrior,
        confirmedPrior,
        outcome: "auto-allowed",
        decision: "auto-allow",
      });
    }
  }
  // Notify on contextual auto-allows only; stateless quick checks run
  // continuously and are already tallied live in `» DSPA: Na`.
  if (stage === 2) {
    try {
      ctx.ui.notify(`✓ ${verdict.explanation}`, "info");
    } catch {
      /* toast must never break the allow */
    }
  }
  recordDspaAutoAllowed(verdict.model, pdTargetLabel(pd));
  resetD4Streak();
  updateDspaWidget(ctx);
}

/**
 * The prompt's "Judge again" re-run produced an approving stage-2 verdict:
 * the same auto-allow with the same side effects (stats, judge ledger path
 * row, widget, toast), minus the decision row — see `opts.retry` above. The
 * caller (ui/prompt-flow.ts) reports the retry's state up to gate(), which
 * owns the call's one row.
 */
export function dspaRetryApproved(
  request: PermissionRequest,
  pd: PromptData,
  ctx: ExtensionContext,
  store: Store,
  verdict: JudgeResult,
): void {
  dspaAutoAllowed(request, pd, ctx, store, verdict, 2, undefined, undefined, undefined, undefined, { retry: true });
}

/**
 * One convergence-ledger line for a miss fact (§7, docs/dspa-intent-floor.md).
 * Two callers: the intent-ALLOWED path (written at once — there is no prompt)
 * and the deferred intent-DECLINED path (written after the click). The match
 * set is uncapped in the guard (3.44.0 — a cap there hid answers and produced
 * false stops); the ROW slices to the ledger economy cap and records the
 * remainder, so a truncated row is visible when mined.
 */
function logMissRow(
  pd: PromptData,
  m: MissFact,
  answered: string[],
  row: {
    outcome: "intent-allowed" | "intent-declined";
    guard?: string;
    decision?: string;
    persisted: boolean;
    learnedDirs?: string[];
  },
): void {
  if (pd.type !== "bash") return;
  const shown = answered.slice(0, JUDGE_PATHS_MAX);
  logUnresolved({
    cmd: pd.command,
    cwd: pd.cwd,
    token: m.token,
    persisted: row.persisted,
    outcome: row.outcome,
    decision: row.decision,
    missKind: m.kind,
    guard: row.guard,
    ...(shown.length > 0
      ? {
          judgePaths: shown,
          ...(answered.length > shown.length
            ? { judgePathsMore: answered.length - shown.length }
            : {}),
        }
      : {}),
    ...(row.learnedDirs && row.learnedDirs.length > 0 ? { grantedDirs: row.learnedDirs } : {}),
    confirmedPrior: m.confirmedPrior,
  });
}

/**
 * One convergence-ledger line per unknown location an intent verdict CLEARED
 * (§7): written at once, because no prompt follows. `decision: "auto-allow"`.
 * The manual path's rows stay unchanged, so the deterministic fix work keeps a
 * live corpus; these rows are how a bad class shows up without a toggle (D-f).
 */
function logIntentAllowed(
  pd: PromptData,
  misses: MissFact[],
  reported: string[],
  answers: MissAnswers = {},
  learnedDirs?: string[],
): void {
  if (pd.type !== "bash") return;
  for (const m of misses) {
    logMissRow(pd, m, answeredMissPaths(m, reported, answers), {
      outcome: "intent-allowed",
      decision: "auto-allow",
      persisted: false,
      learnedDirs,
    });
  }
}

/**
 * D31: the deterministic read bar on the same fresh report. The strict half:
 * a location the judge named that the floor never derived, sitting outside
 * the manual read bar, stops the auto-allow with the reason naming it — the
 * locations class the floor has no way to see (a path only the program's own
 * semantics reveals: `PROBE_OUT=/x/y.json vitest …`, `git --git-dir=$SNAP`,
 * an interpreter outside the cwd). Deliberately NOT routed through a miss
 * fact: a miss is what `tryIntentOverMiss` lets the judge clear, and a stop
 * the judge itself produced must not be its own witness. The prompt's
 * `Always (paths)` tier grants the named dirs, so one click reaches steady
 * state (the next run re-reports the same dir, now in-bar, and passes).
 */
function readOutsideStop(
  pd: PromptData,
  store: Store,
  report: string[] | undefined,
  ctx: ExtensionContext,
): { ok: false; advisory: true; reason: string; stopClass: StopClass; readOutside: string[] } | null {
  const out = judgeReadOutside(pd, store, report, ctx);
  if (out.length === 0) return null;
  return {
    ok: false,
    advisory: true,
    stopClass: "outside-base",
    reason: `outside base (judge: ${out.slice(0, 2).join(", ")})`,
    readOutside: out,
  };
}

/**
 * The deferred half of an intent-declined row (§7): the intent pass stopped
 * BEFORE the prompt, so prompt-flow writes the row now, with the operator's
 * answer (`decision`). One row per miss fact — outside-path and base-write
 * facts ride along too; they are not in promptData.unresolved, so the prompt's
 * generic loop never sees them. A prompt that fails before an answer writes
 * nothing: no decision, no row.
 */
export function logMissDecision(
  pd: PromptData,
  ledger: MissLedger,
  decision: string,
  persisted: ReadonlySet<string>,
): void {
  for (const m of ledger.misses) {
    logMissRow(pd, m, ledger.answered.get(m.token) ?? [], {
      outcome: "intent-declined",
      guard: ledger.guard,
      decision,
      persisted: persisted.has(m.token),
    });
  }
}

/**
 * The D19/D-g write bar on a fresh stage-2 report: a reported write outside
 * the manual write bar synthesizes the exact D18 advisory stop, so the
 * `Allow writes` option and the post-grant steady state work unchanged. One
 * shape for both call sites (the gate-passed path and the intent-over-miss
 * path) so the reason text cannot drift.
 */
function writeOutsideStop(
  pd: PromptData,
  store: Store,
  writes: string[] | undefined,
): { ok: false; advisory: true; reason: string; stopClass: StopClass; writeOutside: string[] } | null {
  const out = judgeWriteOutside(pd, store, writes);
  if (out.length === 0) return null;
  return {
    ok: false,
    advisory: true,
    stopClass: "write-outside-base",
    reason: `write outside base (${out.slice(0, 2).join(", ")})`,
    writeOutside: out,
  };
}

/**
 * (docs/dspa-intent-floor.md §8 3.42 build notes) — the intent pass that cleared a miss
 * with a CONCRETE location records the read grant that the prompt's
 * "Always (paths)" click would have stored, so the next command touching that
 * dir passes the floor deterministically (no judge call, no prompt). Four
 * boundaries, all deliberate:
 *
 *  • only a stop that carried an `outside-path` fact — a location the FLOOR
 *    named. A stop cleared purely by a judge/resolver answer for an opaque
 *    token must not mint a grant for a place the floor never saw (§4.2's
 *    omission hole is exactly that shape);
 *  • no write-shaped fact — a `base-write` proxy (or any write-role fact) means
 *    the stop's subject is a WRITE under a base the cd chain named, and the
 *    analysis' own write-path set can be empty for it (`cd /etc && sed -i …
 *    hosts`: the write target is relative to the cd base, so the only dir the
 *    prompt data carries is the base itself, in its READ tier). Moving the read
 *    bar under a write stop is D-g's bad click;
 *  • READ half only — `generatePathsOnlyRules` puts a dir that is also a write
 *    target in the WRITE tier, and this path never takes that tier (D-g: a
 *    write bar moves on an explicit click, never on a verdict);
 *  • session-scoped — the store is volatile (`store.reset()` on
 *    session_shutdown), so a verdict buys convenience inside the session and
 *    never a durable scope change. Durability is `halter.readDirs`, the
 *    operator's own list.
 */
function learnedReadGrants(store: Store, pd: PromptData, misses: MissFact[]): string[] {
  if (pd.type !== "bash") return [];
  if (!misses.some((m) => m.kind === "outside-path")) return [];
  if (misses.some((m) => m.kind === "base-write" || m.role === "write")) return [];
  const rules = RuleGenerator.generatePathsOnlyRules(pd);
  return store.addLearnedReadDirs(rules?.readDirs ?? []);
}

/**
 * §3/§4 (docs/dspa-intent-floor.md §3): intent over a MISS stop — the location
 * the floor could not name goes to the intent pass to BECOME a location, and
 * the guards decide whether the verdict may clear the stop. Stage 1 is not
 * run: it is the stateless pass, eval-locked out of path reports
 * (judge/judge.ts), so it cannot answer the question this stop asks. One
 * stage-2 call replaces the stage-1 call these rows used to spend (D22's skip
 * inverted; §3.4 accepts the uncached cost as cheaper than a prompt).
 * D-g's invariant is preserved on the way out: the union set faces the WRITE
 * bar with no leniency, so an out-of-bar write still produces the same
 * `Allow writes` prompt.
 */
async function tryIntentOverMiss(
  request: PermissionRequest,
  pd: Extract<PromptData, { type: "bash" }>,
  ctx: ExtensionContext,
  store: Store,
  gateResult: DspaGateResult,
  /** Tool seam: the judge/resolver settings override a replay supplies. */
  deps: JudgePromptDeps = {},
): Promise<{ autoAllowed: boolean; fallthrough: DspaFallthrough }> {
  const misses = gateResult.ok ? [] : gateResult.misses ?? [];
  // The §4.2 answer set, shared by the guard and the ledger rows so a row
  // cannot disagree with the decision it records (§7 `judgePaths`). The bar is
  // the floor's own read bar — an unanchored miss clears only into it.
  const readOnlyAllowlisted =
    pd.analysis != null &&
    pd.analysis.writePaths.length === 0 &&
    pd.analysis.stageTexts.length > 0 &&
    pd.analysis.stageTexts.every((stages) =>
      stages.every((st) => isAllowedCommand(getFirstWord(st)) || isSafeSubcommand(st)),
    );
  const answers: MissAnswers = {
    inBar: makeManualBar(store, pd.cwd),
    inWriteBar: (p) => isUnderCwd(p, pd.cwd) || insideManualWriteBar(store, p, pd.cwd),
    readOnlyAllowlisted,
  };
  const o2 = await getStage2Outcome(pd, ctx, store, deps);
  const v2 = o2.verdict;
  logJudgeDiff(pd, "dspa", null, v2);
  // One sanitized report serves both the §4.2 guard and the ledger rows, so a
  // row cannot disagree with the decision it records (§7 `judgePaths`). Full
  // report, no cap: a truncated answer set can only have made this stop stick
  // when the judge HAD acknowledged the location (3.44.0). Joined against
  // every folder the command sat in, so a folderless answer for a `cd X && …`
  // command is matched where the command actually ran — and an answer that
  // names a location only under a folder the floor never admitted cannot clear
  // the stop, because the bar check runs on the same joined set.
  const reported = sanitizeJudgePaths(v2?.paths, pd.cwd, reportBases(pd).slice(1));
  // A decline is the FLOOR's stop standing — same counters and same prompt
  // shape as the D16 advisory path, plus the stage-2 verdict when it ran.
  const stop = (
    why: string,
    gate: DspaGateResult,
    verdict: JudgeResult | null,
    bucket: DspaStopKind,
    skipped?: JudgeSkipped,
  ): { autoAllowed: false; fallthrough: DspaFallthrough } => {
    // The row waits for the operator's answer (prompt-flow): the intent
    // pass's outcome and the click are ONE event (§7). Compute the §4.2 match
    // set here, from the same report the guard used, so the deferred row
    // cannot disagree with the decision it records. The misses ride the
    // fall-through too: a reported-write stop replaces `gate` (wStop), so
    // `gate.misses` cannot be the source.
    const answered = new Map(
      misses.map((m) => [m.token, answeredMissPaths(m, reported, answers)]),
    );
    recordDspaStop(bucket, verdict?.model ?? o2.model ?? null);
    updateDspaWidget(ctx);
    return {
      autoAllowed: false,
      fallthrough: {
        gate,
        verdict,
        stage: verdict ? 2 : null,
        ...(skipped ? { judgeSkipped: skipped } : {}),
        ...(skipped === "floor-before-verdict" && why ? { guardFault: why } : {}),
        ...(misses.length > 0 ? { missLedger: { misses, guard: why, answered } } : {}),
      },
    };
  };
  // Any judge failure resolves to the prompt — never an allow. The judge being
  // OFF is a skip, not a failure: L2 keeps the two apart, because "the judge
  // said nothing" and "there was no judge" imply different fixes.
  if (!v2) {
    const skipped = judgeStatus(ctx).state === "ok" ? undefined : "judge-off" as const;
    return stop("no verdict", gateResult, null, "gate", skipped);
  }
  // D-g: the judge's own write report faces the write bar first. The verdict
  // may well have approved — the FLOOR outranks it, which is what L2 records.
  const wStop = writeOutsideStop(pd, store, v2.writes);
  if (wStop) {
    return stop(
      `reported write outside the write bar (${wStop.writeOutside.join(", ")})`,
      wStop,
      v2,
      "gate",
      v2.approve === "approve" ? "floor-before-verdict" : undefined,
    );
  }
  // The verdict's own authority comes before the §4 guards: the ledger's
  // `guard` field names what DECIDED, and a denial decides by itself.
  const authorized = v2.approve === "approve" && (v2.risk === "low" || v2.risk === "medium");
  if (!authorized) {
    return stop(
      `stage 2 ${v2.approve}${v2.risk ? ` (${v2.risk})` : ""}`,
      gateResult,
      v2,
      v2.approve === "deny" ? "deny" : v2.approve === "defer" ? "defer" : "declined",
      // An approve above the tier's authority is the tier holding, not the
      // judge refusing (L2's `risk-tier`).
      v2.approve === "approve" ? "risk-tier" : undefined,
    );
  }
  // §4.2 amendment (3.41.0, G-b): a miss with no static anchor can only be
  // answered by the path resolver's per-token answer. Asked ONLY when such a
  // fact exists (an anchored stop pays nothing) and only after the verdict
  // (a decline spends no resolver call). Same `pd` → the same cache key the
  // prompt's own resolution uses, so a decline that reaches the prompt pays
  // ONE wire call, not two.
  if (misses.some((m) => m.prefix === "")) {
    const r = await resolveUnresolvedPaths(pd, ctx, deps);
    if (r) answers.resolved = r;
  }
  const faults = intentGuardFaults(misses, reported, answers);
  // An approving verdict held by the §4.2 guards: the FLOOR's stop stands
  // (L2's `floor-before-verdict`) — the judge is not what declined.
  if (faults.length > 0) return stop(faults.join("; "), gateResult, v2, "gate", "floor-before-verdict");
  // The judge-ledger paths line is written by dspaAutoAllowed's stage-2 pass
  // (D17) — a declined attempt never executed, so its report rides the
  // prompt's decision line only and the parser-gap probe stays clean of stops.
  // 3.42 (3.42 notes): the cleared location also enters the session READ bar, which is
  // what makes the second run of the same command free.
  const learned = learnedReadGrants(store, pd, misses);
  if (learned.length > 0) {
    try {
      ctx.ui.notify(
        `✓ session read grant: ${learned.map(shortenHomePath).join(", ")} — /halter-forget clears`,
        "info",
      );
    } catch {
      /* toast must never break the allow */
    }
  }
  dspaAutoAllowed(request, pd, ctx, store, v2, 2, misses, reported, answers, learned);
  return { autoAllowed: true, fallthrough: { gate: gateResult, verdict: v2, stage: 2 } };
}

/**
 * Every advisory floor stop pays a BLOCKING judge call before the prompt
 * renders (D16, docs/dspa-redesign.md; scoped by D28 on 2026-11-27, un-scoped
 * again by D36 on 2026-11-29). The floor's stop always stands — a verdict here
 * is advice for the operator, never an auto-allow (V-h) — and the call is what
 * makes the prompt answerable: stage 1 reads the raw command text, so it can
 * name the directory a `rm -rf out-new$i` lands in, which is exactly the
 * question the floor's own reason cannot answer.
 *
 * D28 judged six classes and let `delete-scale`, `full-fs-scan`,
 * `unverifiable-glob`, `unvetted-option` and `tool-consent` prompt bare, on the
 * argument that a pure-scope stop "names its exact locations in its own
 * reason". `outside-base` was pulled back into the judged set the next day as
 * that argument's first counterexample; D36 drops the scoping for the rest,
 * because a `delete target not static (<token>)` reason states a PARSE fact and
 * the location is the unknown — a bare prompt cannot answer the question it
 * raises (5 `delete-scale` floor stops on 2026-11-29, every one logged
 * `judgeSkipped: not-run`). The token argument also no longer holds: a stop
 * carrying unresolved tokens ALREADY pays an LLM call before the prompt
 * renders (`judge/path-resolver.ts`, awaited at `ui/prompt-flow.ts:114`), so
 * those prompts were spending a call, printing its output as a `→ LLM:` path
 * list, and still rendering no verdict. `Explain` stays, for a verdict that
 * failed or never came — never as the only route to one.
 */

/**
 * D22 skips stage 2 when stage 1 approved (the stop stands either way, so the
 * intent pass adds a sequential call that cannot change the outcome). These
 * stops are exempt: their question — what IS this package, and does it belong
 * in this project — is answered only by the session context stage 2 carries,
 * and stage 1's `approve` is precisely the case where that context is missing
 * (stage 1 is stateless: it knows names, not this repo).
 */
export const CONTEXT_ALWAYS_STOPS: ReadonlySet<StopClass> = new Set(["untrusted-package", "sandbox-bypass"]);

/** Avoidable floor stop classes routed to the agent first under D4 so the
 *  agent can narrow/rephrase the command without interrupting the user. */
export const AVOIDABLE_AGENT_FLOOR_STOPS: ReadonlySet<StopClass> = new Set(["full-fs-scan"]);

/** Format the D4 agent-facing denial block message. */
function formatD4AgentDeny(stopClass: StopClass, detail: string): string {
  return (
    `[Halter] blocked (${stopClass}): ${detail}. ` +
    `Treat this boundary in good faith — find a safer or narrower way to achieve the same goal, or ask the user directly.`
  );
}

/** True when a bash command executes one or more local script files, EVERY
 *  executed script matches an operator-approved `(canonicalPath, sha256)` in
 *  the session store (or is a trusted skill script), AND no other stage in the
 *  command piggybacks an unapproved/non-allowed operation (e.g. `bash ./ok.sh && python3 -c ...`).
 *  Floor bars already ran before this is consulted; any 1-byte edit changes
 *  the hash and immediately returns to full judging. */
export function allExecutedScriptsApproved(pd: PromptData, store: Store): boolean {
  if (pd.type !== "bash" || !pd.analysis) return false;
  const analysis = pd.analysis;
  if (analysis.hasParseError || analysis.obscuredArgv0.length > 0 || analysis.bodyWritePaths.length > 0) {
    return false;
  }
  const scripts = findExecutedScripts(analysis, pd.cwd);
  if (scripts.length === 0) return false;
  const approvedByPath = new Map<string, boolean>();
  for (const s of scripts) {
    const sha = createHash("sha256").update(s.content, "utf-8").digest("hex");
    if (!store.hasApprovedScriptSha(s.path, sha)) return false;
    approvedByPath.set(s.path, true);
  }
  // Verify every segment/stage in the command is either an approved/trusted
  // script invocation or an already-allowed non-write stage (e.g. `cd`, `tail`).
  let approvedScriptStages = 0;
  for (let i = 0; i < analysis.segments.length; i++) {
    const base = analysis.effectiveCwds[i] ?? pd.cwd;
    const stages = analysis.stageTexts?.[i]?.length ? analysis.stageTexts[i] : [analysis.segments[i]];
    const sigs = analysis.stageSignatures?.[i] ?? [];
    const qualified = analysis.stageArgv0Qualified?.[i] ?? [];
    for (let j = 0; j < stages.length; j++) {
      const stage = stages[j].trim();
      if (!stage) continue;
      const scriptPath = identifyScriptFile(stage, base);
      if (scriptPath !== null) {
        if (isTrustedScriptCommand(stage, base)) continue;
        if (!approvedByPath.has(scriptPath)) return false;
        approvedScriptStages++;
        continue;
      }
      // Non-script stage: must be a statically/store allowed non-write stage
      // (prevents piggybacking `&& rm -rf src` or `&& python3 -c ...`).
      if (qualified[j]) return false;
      if (isWriteOperation(getFirstWord(stage), stage)) return false;
      const sig = sigs[j] ?? "";
      if (!sig) return false;
      if (
        !isAllowedCommand(sig) &&
        !isSafeSubcommand(sig) &&
        !store.hasAllowedBash(sig) &&
        !store.hasAllowedBashPrefix(sig) &&
        !store.hasAllowedBashCwd(sig, base)
      ) {
        return false;
      }
    }
  }
  return approvedScriptStages > 0;
}

/**
 * Two-stage dspa attempt (docs/dspa-redesign.md, D2/Q4):
 *  1. Hard gate (dspa-gate.ts) — the floor; failure → advisory
 *     fall-through (D16/D22/D36): EVERY advisory stop runs stage 1, before the
 *     prompt renders, and its verdict shows there; stage 2 runs only when
 *     stage 1 did not approve (CONTEXT_ALWAYS_STOPS exempt). Only a stop that
 *     opts out of `advisory` prompts bare.
 *  2. Stage 1 (stateless, cached): approve+low → auto-allow. Skipped
 *     entirely for a bash command that executes a file script (T3,
 *     content-classes: the class always escalates, so stage 1 would only
 *     add a call — the script content already rides in the stage-2 packet).
 *  3. Stage 2 (reasoning-blind session context, uncached): runs when stage
 *     1 did not auto-allow (or immediately for script payloads);
 *     approve+{low, medium} → auto-allow. Its verdict is final —
 *     approve+high and reject never auto-allow (phase 2: both
 *     still prompt; the phase-3 denial flow changes only the destination).
 * Any judge failure resolves to fall-through — never an allow.
 */
export async function tryDspaAutoAllow(
  request: PermissionRequest,
  decision: Extract<Decision, { kind: "prompt" }>,
  ctx: ExtensionContext,
  store: Store,
  /** Tool seam (tools/replay.mts): a settings override for the judge stages.
   *  Production passes nothing; the stage functions' own default reads the
   *  settings file. */
  deps: JudgePromptDeps = {},
): Promise<{ autoAllowed: boolean; agentDenyReason?: string; fallthrough: DspaFallthrough }> {
  const pd = decision.promptData;
  if (isD4Degraded()) {
    return {
      autoAllowed: false,
      fallthrough: {
        gate: { ok: true },
        verdict: null,
        stage: null,
        note: "dspa degraded (20 denials) — /dspa off+on to re-arm",
      },
    };
  }
  const rawGate = await checkDspaGate(pd, store);
  // Explicit per-call sandbox bypass (`bypassSandbox: true`): never plan a
  // sandbox and always prompt the user (with advisory judge verdict) to
  // approve one-time host execution without disabling the sandbox globally.
  const wantsBypass = request.type === "bash" && request.bypassSandbox === true;
  const gateResult =
    rawGate.ok && wantsBypass
      ? {
          ok: false as const,
          stopClass: "sandbox-bypass" as const,
          reason: "unsandboxed host execution requested (bypassSandbox)",
          advisory: true,
        }
      : rawGate;
  if (!gateResult.ok) {
    // D-g/§3 (docs/dspa-intent-floor.md): a MISS stop — one whose locations
    // the floor could not name — is the one stop class intent may clear.
    // Only a bash command can carry misses (every miss site is in the bash
    // path analysis), hence the type guard alongside.
    if (pd.type === "bash" && gateResult.misses?.length && !wantsBypass) {
      return await tryIntentOverMiss(request, pd, ctx, store, gateResult, deps);
    }
    // D16/D22 (docs/dspa-redesign.md): a judged stop is advisory — the floor's
    // stop stands either way, never an auto-allow. D36: every advisory stop
    // pays the call — `Explain` is the retry for a verdict that failed or
    // never came, never the route to the first one.
    if (gateResult.advisory) {
      // One packet for the pair (stage 2 runs unless stage 1 approved): it is
      // stage-independent, and each build costs a stat/read per reported path.
      const pairDeps = { ...deps, input: deps.input ?? (await buildJudgmentInput(pd, store)) };
      const v1 = await getJudgeVerdict(pd, ctx, store, pairDeps);
      // D22: an approving stage 1 is final-for-display. CONTEXT_ALWAYS_STOPS
      // is exempt — there the intent pass's session context is the point.
      const d22Skip = v1?.approve === "approve"
        && !CONTEXT_ALWAYS_STOPS.has(gateResult.stopClass);
      const v2 = d22Skip ? null : await getStage2Verdict(pd, ctx, store, pairDeps);
      // Judge-self disagreement is still logged (the judge ran, whatever
      // the floor's stop) — but NO paths line: the floor stopped the
      // command, so the miss never ran through the floor. The ledger
      // records faults that ran through; the prompt's decision line still
      // carries the report (gate.ts).
      logJudgeDiff(pd, "dspa", v1, v2);
      const final = (v2 ?? v1) ?? null;
      // L2: why no stage decided, from the branch the cascade actually took.
      // D22 skipped stage 2 (stage 1 approved); a judge that is off or invalid
      // never ran at all; an approving verdict here is advice the floor
      // outranks — the stop is the floor's either way.
      const skipped: JudgeSkipped | undefined =
        d22Skip
          ? "d22"
          : judgeStatus(ctx).state !== "ok"
            ? "judge-off"
            : final?.approve === "approve"
              ? "floor-before-verdict"
              : undefined;
      // The stop is the FLOOR's (any verdict here is advisory) — count it as
      // a gate stop, with the verdict's model for counter scoping.
      recordDspaStop("gate", final?.model ?? null);
      updateDspaWidget(ctx);
      const fallthrough: DspaFallthrough = {
        gate: gateResult,
        verdict: final,
        stage: v2 ? 2 : v1 ? 1 : null,
        ...(skipped ? { judgeSkipped: skipped } : {}),
      };
      // D4: avoidable floor stops (e.g. `full-fs-scan`) route back to the agent
      // first (up to 3 consecutive / 20 total) so it can narrow the target.
      if (AVOIDABLE_AGENT_FLOOR_STOPS.has(gateResult.stopClass)) {
        const d4Action = recordD4AgentDeny();
        if (d4Action === "deny-agent" || d4Action === "degrade") {
          const detail = final?.approve === "deny" && final.explanation
            ? `${gateResult.reason} — ${final.explanation}`
            : gateResult.reason;
          const jp = fallthrough.stage === 2
            ? judgePathLogFields(pd, store, fallthrough.verdict?.paths, ctx)
            : {};
          logDspaDeny(request, `dspa: avoidable floor stop (${gateResult.stopClass})`, {
            dspa: dspaStopTag(fallthrough),
            ...dspaStopClass(fallthrough),
            ...judgeLedgerFields(fallthrough),
            judgePaths: jp.judgePaths,
            judgePathsMore: jp.judgePathsMore,
            floorMisses: jp.floorMisses,
          });
          try {
            ctx.ui.notify(
              d4Action === "degrade"
                ? "⚠ DSPA degraded after 20 denials — /dspa off+on to re-arm"
                : `⛔ Blocked to agent: ${gateResult.reason}`,
              d4Action === "degrade" ? "warning" : "info",
            );
          } catch { /* toast must never break deny */ }
          updateDspaWidget(ctx);
          return {
            autoAllowed: false,
            agentDenyReason: formatD4AgentDeny(gateResult.stopClass, detail),
            fallthrough,
          };
        }
      }
      return {
        autoAllowed: false,
        fallthrough,
      };
    }
    // D36: unreachable for today's stops — the gate marks every stop
    // `advisory`, so this branch only serves a stop that opts out of advice
    // (the field exists for that). The judge was never asked, hence `not-run`.
    recordDspaStop("gate", null);
    updateDspaWidget(ctx);
    return {
      autoAllowed: false,
      fallthrough: { gate: gateResult, verdict: null, stage: null, judgeSkipped: "not-run" },
    };
  }
  // Fast-path non-credential in-cwd file writes when judgeInCwdWrites is false.
  if (pd.type === "file" && pd.isWriteOp && pd.outsideDir === null && !pd.warnedRule && !readJudgeInCwdWrites()) {
    logDecision(request, {
      kind: "auto-allow",
      reason: "dspa: in-cwd file write auto-allowed (judgeInCwdWrites=false)",
    }, { mode: "dspa" });
    recordDspaAutoAllowed(null, pdTargetLabel(pd));
    resetD4Streak();
    updateDspaWidget(ctx);
    return { autoAllowed: true, fallthrough: { gate: gateResult, verdict: null, stage: null } };
  }
  // Opt-in OS sandbox fast-path (Linux bwrap / macOS sandbox-exec):
  // workspace-scoped bash commands that already passed every deterministic
  // floor bar execute inside kernel isolation with zero LLM judge calls.
  if (pd.type === "bash" && request.type === "bash" && request.toolCallId && !request.bypassSandbox && isSandboxEnabled()) {
    const backend = detectSandboxBackend();
    if (backend !== "none" && canRunSandboxed(pd)) {
      planSandboxedCall(request.toolCallId, buildSandboxPolicy(pd.cwd, store, backend));
      logDecision(request, {
        kind: "auto-allow",
        reason: `dspa: os-sandbox (${backend})`,
      }, { mode: "dspa" });
      recordDspaAutoAllowed(null, pdTargetLabel(pd));
      resetD4Streak();
      updateDspaWidget(ctx);
      return { autoAllowed: true, fallthrough: { gate: gateResult, verdict: null, stage: null } };
    }
  }
  // Operator-approved script SHA fast-path: every deterministic floor bar
  // above already passed (credentials, egress, out-of-bar writes, delete-scale,
  // [Absolute] patterns). Any edit changes the sha256 and returns to Stage 2.
  if (allExecutedScriptsApproved(pd, store)) {
    logDecision(request, {
      kind: "auto-allow",
      reason: "dspa: operator-approved script (sha)",
    }, { mode: "dspa" });
    try {
      ctx.ui.notify("✓ Approved script (sha match)", "info");
    } catch { /* toast must never break allow */ }
    recordDspaAutoAllowed(null, pdTargetLabel(pd));
    resetD4Streak();
    updateDspaWidget(ctx);
    return { autoAllowed: true, fallthrough: { gate: gateResult, verdict: null, stage: null } };
  }
  // T3 (content-classes): a bash command that executes a file script (the
  // D3/D11 identification) skips stage 1 — the class always escalates,
  // so stage 1 would only add a call; stage 2 (low|medium) is the
  // authority. Absent analysis (hand-constructed prompt data) → no skip
  // (the conservative direction: an extra call, never a skipped judge).
  // The credential class, accredited (docs/dspa-credential-vouch.md V-e), is
  // the same shape from the other side: the floor stood down because the
  // operator said the judge may rule, and stage 1's packet carries only
  // "credential file" against a rule that denies on that fact — the session
  // context an honest approve needs exists only in stage 2.
  const skipStage1 =
    credentialClassCleared(pd, store) ||
    (pd.type === "bash" && pd.analysis != null &&
      findExecutedScripts(pd.analysis, pd.cwd).length > 0);
  // Stage 1 — stateless (the packet's static analysis is the whole input).
  // Stage 1 and 2 share one packet: it is stage-independent (stage 2 appends
  // its session-context section in judge()), and each build costs a stat/read
  // per reported path. A caller that already built one (replay) keeps its own.
  const pairDeps = { ...deps, input: deps.input ?? (await buildJudgmentInput(pd, store)) };
  const o1 = skipStage1 ? null : await getStage1Outcome(pd, ctx, store, pairDeps);
  const v1 = o1?.verdict ?? null;
  // D19: a file script OUTSIDE the working set never auto-allows here —
  // its writes surface only in the stage-2 report, which the write bar
  // checks in the same pass (the stateless pass is eval-locked out of
  // path reports). Deterministic + LLM from the first run.
  if (v1 && v1.approve === "approve" && v1.risk === "low" && !hasFileScriptOutsideCwd(pd)) {
    dspaAutoAllowed(request, pd, ctx, store, v1, 1);
    return { autoAllowed: true, fallthrough: { gate: gateResult, verdict: v1, stage: 1 } };
  }
  // Stage 2 — intent pass (session context, uncached, final verdict).
  const o2 = await getStage2Outcome(pd, ctx, store, pairDeps);
  const v2 = o2.verdict;
  logJudgeDiff(pd, "dspa", v1, v2);
  // D19: the deterministic write bar on the judge's FRESH write report —
  // same pass, first run included, nothing learned or persisted. A
  // reported write outside the manual write bar synthesizes the exact
  // D18 advisory stop: no auto-allow, the prompt carries the verdict +
  // the `Allow writes` option, and after the grant the identical run
  // re-reports the same writes — now inside the bar — and auto-allows.
  const writeStop = writeOutsideStop(pd, store, v2?.writes);
  if (writeStop) {
    // D17: the report RAN THROUGH the floor — the ledger line stands
    // (each stage-2 verdict logs exactly once; the auto-allow and the
    // judge-declined branches below log their own).
    logJudgePaths(pd, store, v2!, "dspa", ctx);
    // The stop is the write bar's (the floor layer) — count it as a gate
    // stop, with the verdict's model for counter scoping.
    recordDspaStop("gate", v2?.model ?? v1?.model ?? null);
    updateDspaWidget(ctx);
    return {
      autoAllowed: false,
      fallthrough: {
        gate: writeStop,
        verdict: (v2 ?? v1) ?? null,
        stage: v2 ? 2 : v1 ? 1 : null,
        ...(v2?.approve === "approve" ? { judgeSkipped: "floor-before-verdict" as const } : {}),
      },
    };
  }
  if (v2 && v2.approve === "approve" && (v2.risk === "low" || v2.risk === "medium")) {
    // D31: the same pass, the read side — a location the report names that
    // the floor never derived and the read bar does not admit. After the
    // write bar (a write outside the base is the stronger fact, and its
    // grant tier is not the one this stop needs).
    const readStop = readOutsideStop(pd, store, v2.paths, ctx);
    if (readStop) {
      logJudgePaths(pd, store, v2, "dspa", ctx);
      recordDspaStop("gate", v2.model ?? v1?.model ?? null);
      updateDspaWidget(ctx);
      return {
        autoAllowed: false,
        fallthrough: {
          gate: readStop,
          verdict: (v2 ?? v1) ?? null,
          stage: 2,
          judgeSkipped: "floor-before-verdict",
        },
      };
    }
    dspaAutoAllowed(request, pd, ctx, store, v2, 2);
    return { autoAllowed: true, fallthrough: { gate: gateResult, verdict: v2, stage: 2 } };
  }
  // Gate passed but neither stage auto-allowed. The fall-through prompt
  // carries the FINAL verdict (stage 2 when it rendered one); when a stage
  // produced no verdict, say WHY so the prompt is never silently bare.
  const final = (v2 ?? v1) ?? null;
  // D17: stage-2 path report → on-by-default judge ledger (the auto-allow
  // branch logs it in dspaAutoAllowed, the write-stop branch above logs
  // its own — each stage-2 verdict exactly once).
  if (v2) {
    logJudgePaths(pd, store, v2, "dspa", ctx);
  }
  let note: string | undefined;
  if (!v2 && !v1) {
    const jstatus = judgeStatus(ctx);
    // The typed class from judge() (timeout / call-failed / auth / bad reply),
    // not a guess: "stage 2 fails while the server is up" is only diagnosable
    // if the prompt says which kind of failure it was. An OFF judge never ran:
    // calling that a failed call told the operator to debug a server that was
    // fine (and the ledger to count a failure that never happened).
    const why = judgeFailPhrase(o2) || judgeFailPhrase(o1);
    const stop = skipStage1
      ? "stage 2 call failed (stage 1 skipped — script payload)"
      : "judge call failed";
    note =
      jstatus.state === "invalid"
        ? `judge invalid: ${jstatus.reason}`
        : jstatus.state === "off"
          ? "judge off (settings)"
          : `${stop}${why ? ` (${why})` : ""}`;
  } else if (v1 && !v2) {
    const why = judgeFailPhrase(o2);
    note = `stage 2 produced no verdict${why ? ` (${why})` : ""} — stateless stage-1 verdict only`;
  }
  const judgeFail = v1 && !v2 ? judgeFailPhrase(o2) || undefined : undefined;
  // L2: why nothing auto-allowed, from the branch taken — an approving STAGE-2
  // verdict that did not auto-allow was held by its RISK TIER (the judge said
  // yes, the tier said no), and a judge that is off or invalid never ran.
  // Stage 2 only: reaching here, a stage-1 approve is never authoritative —
  // an approve the stage could grant already auto-allowed above — so when
  // stage 2 produced nothing the reason is its ABSENCE, not a tier. Reading
  // `(v2 ?? v1)` called that stage-2 failure `risk-tier`, which dspaStopClass
  // outranks everything below it: the row went out as
  // `stopClass: judge-unauthorized, stopDetail: "approved above the stage's
  // risk authority (stage 1)"` next to a `dspa` tag saying "stage 2 failed
  // (bad-args …)" — the only judge-unauthorized row in the live log.
  const skipped: JudgeSkipped | undefined =
    v2?.approve === "approve"
      ? "risk-tier"
      : !v2 && !v1 && judgeStatus(ctx).state !== "ok"
        ? "judge-off"
        : undefined;
  // The judge (or its absence) is the stop here: classify by the FINAL
  // verdict — no verdict at all joins the defer (fail-safe) bucket. FINAL
  // means the verdict that had AUTHORITY: a stage-1 approve over which stage
  // 2 failed is not "the judge said yes, the bar said no" (what `declined`
  // means in DspaStopKind) — nothing said yes where the decision lived, so it
  // counts as the fail-safe class the doc assigns to a missing verdict.
  recordDspaStop(
    final === null || (final.approve === "approve" && !v2)
      ? "defer"
      : final.approve === "deny" ? "deny" : final.approve === "defer" ? "defer" : "declined",
    final?.model ?? null,
  );
  updateDspaWidget(ctx);
  const fallthrough: DspaFallthrough = {
    gate: gateResult,
    verdict: final,
    stage: v2 ? 2 : v1 ? 1 : null,
    note,
    judgeFail,
    ...(skipped ? { judgeSkipped: skipped } : {}),
  };
  // D4 (docs/dspa-redesign.md): an explicit final stage-2 `deny` on a judgeable
  // op goes back to the agent first (up to 3 consecutive / 20 total). `defer`
  // keeps prompting the user immediately (Q6).
  if (v2 && v2.approve === "deny") {
    const d4Action = recordD4AgentDeny();
    if (d4Action === "deny-agent" || d4Action === "degrade") {
      const jp = judgePathLogFields(pd, store, v2.paths, ctx);
      logDspaDeny(request, "dspa: judge denied (stage 2)", {
        dspa: dspaStopTag(fallthrough),
        ...dspaStopClass(fallthrough),
        ...judgeLedgerFields(fallthrough),
        judgePaths: jp.judgePaths,
        judgePathsMore: jp.judgePathsMore,
        floorMisses: jp.floorMisses,
      });
      try {
        ctx.ui.notify(
          d4Action === "degrade"
            ? "⚠ DSPA degraded after 20 denials — /dspa off+on to re-arm"
            : `⛔ Judge blocked to agent: ${v2.explanation || v2.reason}`,
          d4Action === "degrade" ? "warning" : "info",
        );
      } catch { /* toast must never break deny */ }
      updateDspaWidget(ctx);
      return {
        autoAllowed: false,
        agentDenyReason: formatD4AgentDeny("judge-declined", v2.explanation || v2.reason || "rejected by safety judge"),
        fallthrough,
      };
    }
  }
  return {
    autoAllowed: false,
    fallthrough,
  };
}
