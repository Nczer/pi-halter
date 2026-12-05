/**
 * JSONL decision log — blast-radius measurement.
 *
 * Every decision that flows through the gate is appended as one JSON line,
 * so "what the gate decided, and why" can be reviewed after the fact:
 *  • after changing gate code — did anything that used to auto-allow start
 *    prompting (or vice versa)?
 *  • mining contract rows — which commands prompt repeatedly?
 *
 * Fire-and-forget: a logging failure must never affect the gate decision
 * (this runs inside the gate; a throw would become a fail-closed block).
 *
 * OFF by default. Toggle: /halter-decision-log [on|off] — persisted in the
 * halter namespace of ~/.pi/agent/settings-ext.json (the shared extension
 * settings file; pi owns settings.json and writes it under a lock). The
 * compile-time default is config/logging.ts DECISION_LOG_ENABLED.
 * Path: <extension dir>/.log/decisions.jsonl, rotated to decisions.jsonl.1
 * when it exceeds 5 MiB (older backup overwritten).
 * Transient override: HALTER_DECISION_LOG=<path> (enables at that path) or
 * HALTER_DECISION_LOG=off (forces off).
 *
 * A second file (logUnresolved) records unresolved-token outcomes:
 * <extension dir>/.log/unresolved.jsonl — the parser-convergence ledger
 * (the same token's outcome flipping prompted → gate-stop → auto-allowed).
 * ON BY DEFAULT (D17): it is small — one line per unresolved token, on
 * signal only. The /halter-decision-log toggle deliberately does not cover
 * it; it and the judge ledger (and the glob-err ledger) share one toggle:
 * /halter-ledger-log (key `ledgerLog`, state in config/logging.ts).
 *
 * A third file (logJudge) records judge diagnostics:
 * <extension dir>/.log/judge.jsonl — stage-2 TIGHTENINGS over stateless
 * stage 1 (both judge modes — a stage-2 loosening is the expected
 * direction for a stateless stage 1, not a line), judge infra failures (no-model /
 * no-auth / call-failed / no-explanation), and stage-2 path-report
 * mismatches (the D13 parser-gap signal, mirrored into decisions.jsonl
 * while that log is on). ON by default for the same reason; same shared
 * toggle.
 *
 * Both ledgers are append-only and NOT version-bound (unlike
 * decisions.jsonl, which is reviewed per gate version).
 *
 * Test hermeticity: the vitest worker setup forces ALL THREE off —
 * HALTER_DECISION_LOG=off (decision log), plus HALTER_UNRESOLVED_LOG=off
 * and HALTER_JUDGE_LOG=off (the on-by-default ledgers). Test files that need
 * one set the matching env var to a tmp path per-test.
 */
import fs from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { rememberedDirOf } from "../analysis/path-util";
import { DECISION_LOG_ENABLED, LEDGER_LOG_ENABLED, isLedgerLogEnabled } from "../config/logging";
import { SETTINGS_PATH, readSettingsFile, writeSettings } from "../halter-settings";
import { summarizePrompt } from "../ui/prompt-builder";
import type {Decision, FilePromptData, PermissionRequest, PromptData, StopClass} from "../decide/types";
import type {Store} from "./store";
import type {JudgeFailReason, JudgeResult} from "../judge/judge";
import type {JudgmentInput} from "../judge/packet";
import { judgePathLogFields } from "../judge/paths";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";

// Anchored to the extension ROOT, not this file's dir (gate/): the log
// lives at <extension dir>/.log/ regardless of where the module lives.
const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

// ── Persisted toggles (halter namespace of settings-ext.json, shared with
 // the judge settings): decisionLog (this file) / ledgerLog (the three
 // diagnostic ledgers, state lives in config/logging.ts) ──

export type LedgerToggle = "decisionLog" | "ledgerLog";

const TOGGLE_DEFAULTS: Record<LedgerToggle, boolean> = {
  decisionLog: DECISION_LOG_ENABLED,
  ledgerLog: LEDGER_LOG_ENABLED,
};

/** Read one log toggle from a settings file (missing key → compile-time default). */
export function readToggleSetting(which: LedgerToggle = "decisionLog", filePath: string = SETTINGS_PATH): boolean {
  const value = readSettingsFile(filePath)[which];
  return value !== undefined ? value !== false : TOGGLE_DEFAULTS[which];
}

/** Write one log toggle to a settings file (merges with other halter keys). */
export function writeToggleSetting(which: LedgerToggle = "decisionLog", enabled: boolean, filePath: string = SETTINGS_PATH): void {
  writeSettings({ [which]: enabled }, filePath);
}

// Module state — re-read from disk on every (re)load of the extension.
let decisionLogEnabled = readToggleSetting("decisionLog");

/** Set the toggle (in-memory + persisted). The command handler calls this. */
export function setDecisionLogEnabled(enabled: boolean, filePath: string = SETTINGS_PATH): void {
  decisionLogEnabled = enabled;
  writeToggleSetting("decisionLog", enabled, filePath);
}

export function isDecisionLogEnabled(): boolean {
  return decisionLogEnabled;
}

export const DEFAULT_LOG_FILE = path.join(root, ".log", "decisions.jsonl");
const UNRESOLVED_LOG_FILE = path.join(root, ".log", "unresolved.jsonl");
const JUDGE_LOG_FILE = path.join(root, ".log", "judge.jsonl");

/** Resolve the unresolved-token log path. No env var → the shared ledger
 * toggle (/halter-ledger-log, on by default). `HALTER_UNRESOLVED_LOG` wins
 * when set (point the log at a scratch path); `off` disables it (vitest
 * hermeticity). */
export function resolveUnresolvedLogPath(): string | null {
  const v = process.env.HALTER_UNRESOLVED_LOG;
  if (v === undefined) return isLedgerLogEnabled() ? UNRESOLVED_LOG_FILE : null;
  return v === "off" ? null : v;
}

/** Resolve the judge-ledger path. No env var → the shared ledger toggle
 * (/halter-ledger-log, on by default). `HALTER_JUDGE_LOG` wins when set
 * (scratch path); `off` disables it (vitest hermeticity). */
export function resolveJudgeLogPath(): string | null {
  const v = process.env.HALTER_JUDGE_LOG;
  if (v === undefined) return isLedgerLogEnabled() ? JUDGE_LOG_FILE : null;
  return v === "off" ? null : v;
}
export const MAX_LOG_BYTES = 5 * 1024 * 1024;
const MAX_TARGET_LEN = 1000;

/**
 * The dsp regime a decision was made under — present only where a judge
 * mode actually participated: a prompt shown while /dspa or /dspat was
 * active (the modes are exclusive), or the synthetic dspa judge
 * auto-allow line. Absent = the manual regime. The dsp bypass regime
 * never reaches the log — the gate (and thus the log) is skipped.
 */
export type DspModeTag = "dspa" | "dspat";

export interface DecisionLogEntry {
  /** ISO timestamp. */
  ts: string;
  tool: "bash" | "file" | "tool";
  /**
   * `deny` is the phase-3 dspa denial flow (D4): a judge-rejected
   * operation returned to the AGENT instead of a user prompt. It is a
   * synthetic entry (no Decision exists for it) emitted by the denial
   * flow, not by logDecision; phase 2 does not emit it. Its reason is
   * `dspa: judge denied (stage N)` — plumbing only, no model text
   * (verdict content stays session-scoped per the NOTE below).
   */
  kind: Decision["kind"] | "deny";
  /**
   * The dsp regime this decision was made under; absent = manual regime.
   * A regime marker, not verdict content (see the NOTE below).
   */
  mode?: DspModeTag;

  /**
   * The operator's click, recorded ONCE, after the answer (L1,
   * docs/dspa-credential-vouch.md §7). Before this, the row was written at
   * decision CREATION (gate.ts), so what happened after the prompt was
   * invisible: `kind: "block"` never appeared and the false-positive rate of
   * every floor class could not be measured. `allowCred` is the credential
   * accreditation click (docs/dspa-credential-vouch.md) — the one answer that
   * moves a floor rather than this operation. Absent on rows that were never
   * answered (auto-allow, block, no-UI).
   *
   * The cost of writing after the answer, accepted in the spec: a session that
   * dies mid-prompt loses the row.
   */
  answer?: PromptAnswer;

  /**
   * dspa prompt fall-through only (absent otherwise): which layer stopped
   * the auto-allow before the prompt was shown (see dspaStopTag, gate.ts).
   * The human sentence; `stopClass` is its machine-readable twin (L3).
   *  - `gate: <reason>` — the deterministic hard gate (code-produced;
   *    accumulates safely across sessions).
   *  - `judge: declined (stage 2)` — the gate passed, the intent pass's
   *    verdict did not auto-allow (a REJECT verdict's explanation rides
   *    along in `judgeExplain` — the NOTE's debug exception).
   *  - `judge: stage 2 failed` — stage 1 produced a verdict but the intent
   *    pass did not (an infra fact).
   *  - `judge: <note>` — no verdict was produced at all (judge invalid or
   *    call failed — plumbing, not verdict quality).
   */
  dspa?: string;

  /**
   * L3: which class stopped this, one slug, one field — see StopClass
   * (decide/types.ts). `stopDetail` is the same stop's free text (the gate's
   * reason, or the judge's note); `reason` keeps its human sentence for the
   * operator, which this replaces for COUNTING.
   */
  stopClass?: StopClass;
  stopDetail?: string;

  // ── L2: the verdict state as a VALUE, not an absence ──
  //
  // Before this, only `judgeDeny` was written, and on 2 rows in 69: its
  // absence conflated approve / defer / stage-2-skipped-by-D22 / judge-off /
  // no-verdict, so "how often would the judge have allowed this?" had no
  // answer. `judgeSkipped` says why no stage decided.

  /** The FINAL verdict the prompt carries, or `none` when no stage rendered
   *  one. An approve on a prompt row is not a contradiction: the floor's stop
   *  stands over an approving verdict (see judgeSkipped). */
  judgeVerdict?: "approve" | "deny" | "defer" | "none";
  /** Which stage produced `judgeVerdict` (plumbing, not verdict content). */
  judgeStage?: 1 | 2;
  /** The model that rendered it — judge quality is model-dependent. */
  judgeModel?: string;
  /** Why no stage decided — see JudgeSkipped. */
  judgeSkipped?: JudgeSkipped;
  /**
   * The LLM's own words whenever the verdict is NOT an approve (L2 replaces
   * `judgeDeny`, which covered only REJECTs and left a DEFER silent). The
   * NOTE's debug exception — raw verdict content for inspecting judge
   * behavior, never aggregated (stats stay session-scoped).
   */
  judgeExplain?: string;

  /**
   * D13: the stage-2 judge's report of the paths the operation touches
   * (sanitized absolute paths, capped) — only when the final stage-2
   * verdict reported any. A second NOTE debug exception, and a parser-gap
   * probe: paired with `floorMisses`, `log-inspect.mjs dspa --paths`
   * lists every path the judge saw that the static floor never did.
   */
  judgePaths?: string[];
  /** The report was cut by the storage cap: how many paths the row does not
   *  show. Absent means nothing was cut — a silent cut hides a real blind
   *  spot, which is why judge.jsonl has carried this since the cap landed and
   *  a reader of decisions.jsonl could only guess (`log-inspect` shows the
   *  cut rows there with no way to know what they omitted). */
  judgePathsMore?: number;
  /**
   * D13: judge-reported paths NOT covered by the floor's knowledge
   * (analysis paths, outside list, confirmed dirs, cwd) — the FLOOR's
   * blind spots, i.e. the floor's misses (the name says so: bare
   * "misses" read as misses OF the judge, the opposite direction).
   * Diagnostic only: each entry is either a real static-analysis hole or a
   * judge hallucination; both are worth mining. Only when non-empty.
   */
  floorMisses?: string[];

  /** Block reason, or a one-line summary of why a prompt was needed; null for auto-allow. */
  reason: string | null;
  /** Bash command (truncated — see `targetCut`), file path, or tool label. */
  target: string;
  /** True when `target` was cut at MAX_TARGET_LEN. Same economy marker the
   *  other two ledgers carry (`cmdCut`, 3.44.0): a replay must be able to
   *  distrust a row whose operation is incomplete, and 50 of the 810 rows in
   *  the 2026-11-06 ledger were cut in silence. */
  targetCut?: boolean;
  /**
   * File prompt only: the directory the prompt offers to grant — the
   * resolved path's containing dir (the outside-cwd primary grant and the
   * inside-cwd "Always (path)" option are both `dirname(resolved)`).
   * Absent when the parent is the root (a root file prompt offers the
   * file, not "/"). Debug aid for the path resolver: cross-check against
   * `target` (raw) + `cwd` to see where the resolver landed.
   */
  promptDir?: string;
  /** The tool call's working directory (bash + file). */
  cwd?: string;
}

/**
 * NOTE: judge verdicts (dspat/dspa) are deliberately NOT written to this
 * log. Judge quality is model-dependent — the user's session model can
 * change between sessions — so verdict + human-decision stats stay
 * session-scoped (dspat-mode.ts) and never accumulate cross-session.
 * This log measures the GATE's decisions, which are model-independent.
 * The `mode` tag (DspModeTag) marks which judge mode a prompt was shown
 * under — it is a regime marker, not verdict content. The `dspa` stop-tag
 * on dspa prompt lines likewise records only WHICH layer stopped the
 * auto-allow (the gate's code-produced reason, or the fact that the judge
 * declined/failed) — still no verdict content, with one exception:
 * `judgeExplain` carries a dspa non-approve verdict's explanation verbatim
 * (L2: REJECT or DEFER — the old `judgeDeny` left a DEFER silent) — a raw
 * debug aid for judge behavior, read by a human inspecting the log, never
 * aggregated into stats. Second exception (D13): `judgePaths` /
 * `floorMisses` carry the stage-2 judge's path report and its
 * cross-check against the floor's own knowledge — model output, but
 * sanitized, capped, and diagnostic-only: nothing in the gate reads these
 * fields back (the floor is never fed LLM output), they exist purely to be
 * mined by a human (log-inspect.mjs dspa --paths).
 */

/** Resolve the active log file. null = logging disabled. */
export function resolveLogPath(): string | null {
  const env = process.env.HALTER_DECISION_LOG;
  if (env === "off" || env === "") return null;
  if (env) return env;
  return decisionLogEnabled ? DEFAULT_LOG_FILE : null;
}

/**
 * The operator's click (L1). `allow` is the one-shot Yes; `allowDir` is any
 * "Always" flavor (a standing session grant); `allowCred` is the credential
 * accreditation (docs/dspa-credential-vouch.md — the only answer that stands a
 * floor down for a DIRECTORY rather than approving one operation); `deny` is the
 * reasoned No; `abort` is dismissing the prompt without answering (Escape) —
 * kept distinct from `deny` because "the operator refused" and "the operator
 * walked away" are different facts about a floor.
 */
export type PromptAnswer = "allow" | "allowDir" | "allowCred" | "deny" | "abort";

/**
 * Why no judge stage decided this stop (L2). One word per real branch of
 * gate/fallthrough.ts, so a `judgeVerdict` can be read without re-deriving the
 * cascade from the stop tag:
 *  - `d22` — stage 1 approved, so the intent pass was skipped (D22): the floor
 *    stop stands either way and stage 2 could not have changed the outcome;
 *  - `judge-off` — the judge is off or invalid: no stage ran;
 *  - `not-run` — this regime never consults the judge (a manual-regime prompt,
 *    or the defensive non-advisory stop);
 *  - `floor-before-verdict` — a verdict exists but had no authority here: the
 *    floor's stop stands over an approving verdict (D16 advisory stops, §4.2
 *    guard faults, the D19 reported-write bar);
 *  - `risk-tier` — the verdict approved at a risk above the stage's authority,
 *    so nothing auto-allowed (the judge agreed; the tier held).
 * Absent when a stage rendered the verdict that decided.
 */
export type JudgeSkipped =
  | "d22"
  | "judge-off"
  | "not-run"
  | "floor-before-verdict"
  | "risk-tier";

/** The L2 verdict fields (see DecisionLogEntry) — produced by
 *  gate/fallthrough.ts's judgeLedgerFields from the DspaFallthrough. */
export interface JudgeLedgerFields {
  judgeVerdict?: "approve" | "deny" | "defer" | "none";
  judgeStage?: 1 | 2;
  judgeModel?: string;
  judgeSkipped?: JudgeSkipped;
  judgeExplain?: string;
}

/**
 * Everything a log line adds beyond the request and the decision. An options
 * object, not positional: the old call took 7 positional parameters (four of
 * them adjacent `string | undefined`) and L1–L3 add five more.
 *
 * All optional and `undefined`-dropped by JSON.stringify, so a row carries only
 * the fields its own path produced.
 */
export interface DecisionLogFields extends JudgeLedgerFields {
  /** dsp regime tag (see DspModeTag); omit for the manual regime. */
  mode?: DspModeTag;
  /** dspa stop-tag (see DecisionLogEntry.dspa); omit outside dspa prompts. */
  dspa?: string;
  /** L3: the stop's class + free text (see DecisionLogEntry). */
  stopClass?: StopClass;
  stopDetail?: string;
  /** L1: the operator's click — omit on rows that were never answered. */
  answer?: PromptAnswer;
  /** D13: the stage-2 judge's path report / the floor's blind spots. */
  judgePaths?: string[];
  judgePathsMore?: number;
  floorMisses?: string[];
}

/**
 * Append one decision to the JSONL log. Never throws — logging problems are
 * silently dropped; the gate's behavior must not depend on disk state.
 *
 * Called at each TERMINAL outcome of gate() — auto-allow, block, no-UI block,
 * and a prompt AFTER the operator answered (L1). A prompt row therefore records
 * the click, and a session that dies mid-prompt writes no row.
 *
 * A manual-regime prompt with no explicit class still gets one where the prompt
 * data states it plainly (see manualStopClass); anything whose class lives only
 * in prose is L4, filed.
 */
export function logDecision(
  request: PermissionRequest,
  decision: Decision,
  fields: DecisionLogFields = {},
): void {
  try {
    const file = resolveLogPath();
    if (!file) return;

    const target = targetOf(request);
    const stop = fields.stopClass ? undefined : manualStopClass(decision);
    const entry: DecisionLogEntry = {
      ts: new Date().toISOString(),
      tool: request.type,
      kind: decision.kind,
      mode: fields.mode,
      answer: fields.answer,
      dspa: fields.dspa,
      stopClass: fields.stopClass ?? stop?.stopClass,
      stopDetail: fields.stopDetail ?? stop?.stopDetail,
      judgeVerdict: fields.judgeVerdict,
      judgeStage: fields.judgeStage,
      judgeModel: fields.judgeModel,
      judgeSkipped: fields.judgeSkipped,
      judgeExplain: fields.judgeExplain,
      judgePaths: fields.judgePaths,
      judgePathsMore: fields.judgePathsMore,
      floorMisses: fields.floorMisses,
      reason:
        decision.kind === "block"
          ? decision.reason
          : decision.kind === "prompt"
            ? summarizePrompt(decision)
            : decision.reason ?? null, // auto-allow: /dspa audit reason, else null
      target: target.slice(0, MAX_TARGET_LEN),
      promptDir:
        decision.kind === "prompt" && decision.promptData.type === "file"
          ? promptDirOf(decision.promptData)
          : undefined,
      cwd: "cwd" in request ? request.cwd : undefined,
    };
    // Log economy, with the marker: the ledger is mineable by eye and by replay,
    // and a cut command must not be replayed as if it were whole.
    if (target.length > MAX_TARGET_LEN) entry.targetCut = true;
    const line = JSON.stringify(entry) + "\n";
    appendJsonl(file, line);
  } catch {
    /* never throw */
  }
}

/**
 * D4/D6: record an agent-facing denial (`kind: "deny"`) — an explicit judge
 * `deny` or avoidable floor stop returned directly to the agent instead of
 * prompting the user. Plumbing-only `reason` (e.g. `dspa: judge denied (stage 2)`).
 */
export function logDspaDeny(
  request: PermissionRequest,
  reason: string,
  fields: DecisionLogFields = {},
): void {
  try {
    const file = resolveLogPath();
    if (!file) return;
    const target = targetOf(request);
    const entry: DecisionLogEntry = {
      ts: new Date().toISOString(),
      tool: request.type,
      kind: "deny",
      mode: "dspa",
      dspa: fields.dspa,
      stopClass: fields.stopClass,
      stopDetail: fields.stopDetail,
      judgeVerdict: fields.judgeVerdict,
      judgeStage: fields.judgeStage,
      judgeModel: fields.judgeModel,
      judgeSkipped: fields.judgeSkipped,
      judgeExplain: fields.judgeExplain,
      judgePaths: fields.judgePaths,
      judgePathsMore: fields.judgePathsMore,
      floorMisses: fields.floorMisses,
      reason,
      target: target.slice(0, MAX_TARGET_LEN),
      cwd: "cwd" in request ? request.cwd : undefined,
    };
    if (target.length > MAX_TARGET_LEN) entry.targetCut = true;
    appendJsonl(file, JSON.stringify(entry) + "\n");
  } catch {
    /* never throw */
  }
}

/**
 * Append one line to a JSONL log with size-based rotation. Shared by the
 * decision log and the unresolved-token log.
 */
function appendJsonl(file: string, line: string): void {
  let size = 0;
  try {
    size = fs.statSync(file).size;
  } catch {
    /* new file */
  }
  if (size + line.length > MAX_LOG_BYTES) {
    try {
      fs.renameSync(file, file + ".1");
    } catch {
      /* keep logging even if the backup fails */
    }
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.appendFileSync(file, line);
}

// ── Unresolved-token log ─────────────────────────────────────────────────

export interface UnresolvedLogEntry {
  /** ISO timestamp (set by logUnresolved when absent). */
  ts?: string;
  /** The bash command (truncated). */
  cmd: string;
  /** The tool call's working directory. */
  cwd?: string;
  /** The unresolved token (full — this is the debug file, not the UI). */
  token: string;
  /** Dirs the path resolver (LLM) reported for the token, if any. */
  llm?: string[];
  /** Whether a confirmed resolution was stored for the token by this run's
   *  user decision (or, for auto-allowed runs: was in effect). */
  persisted: boolean;
  /**
   * `prompted` — a permission prompt was shown (the `decision` field names
   * the user's choice); `gate-stop` — the dspa gate stopped the
   * auto-allow on an unresolved/confirmed-outside sentinel, then the
   * prompt's `decision` followed; `auto-allowed` — no prompt: the gate
   * passed because the token's resolution was already confirmed;
   * `intent-allowed` / `intent-declined` (docs/dspa-intent-floor.md §7) —
   * a miss stop whose unknown location went to the intent pass: cleared,
   * or kept by a guard / verdict (the declined row is written AFTER the
   * prompt, so it carries the operator's `decision`). These rows are the
   * mining corpus for locations the parser still cannot name.
   */
  outcome: "prompted" | "gate-stop" | "auto-allowed" | "intent-allowed" | "intent-declined";
  /** The prompt outcome ("yes" | "no" | "abort" | "always" | "alwaysPaths" | …);
   *  "auto-allow" for an auto-allowed or intent-allowed row. "no" is a refusal,
   *  "abort" a dismissed prompt — both block, but conflating them makes a
   *  refusal rate unreadable. */
  decision?: string;
  /** Intent rows only: the miss class as the floor classified it. */
  missKind?: "unresolved" | "outside-path" | "base-write" | "body-write";
  /** Intent rows only: why a decline happened (guard fault / verdict / write bar). */
  guard?: string;
  /** Intent rows only: the report paths that ANSWERED this token — exactly
   *  the §4.2 match set the guard accepted, so a row shows what the judge
   *  claimed the unknown location IS. Omitted when nothing answered it (that
   *  is a decline, and `guard` names it). */
  judgePaths?: string[];
  /** A confirmed resolution (an earlier user grant, this session) already
   *  covered this location. Written on the intent rows (§7) AND on the
   *  auto-allow-on-confirmed-resolution row (`outcome: "auto-allowed"`,
   *  3.55.1 — that row is convergence's only witness, and until it carried
   *  this field the rate read 0% while the mechanism fired). On the intent
   *  rows `persisted` is the OTHER half — a confirmation stored by THIS
   *  run's decision (true on a declined row when the click stored one); on
   *  the auto-allowed row nothing is stored, so both halves are the prior. */
  confirmedPrior?: boolean;
  /**
   * Intent-allowed rows only (docs/dspa-intent-floor.md §8 3.42 build notes): the session
   * READ dirs this allow put in the bar — the fast track this row created, so a
   * repeat of the class stops showing up as a fresh stage-2 cost. Absent when
   * nothing was grantable (an opaque-token-only stop, or write-shaped dirs).
   * Session-scoped: these dirs are gone at session_shutdown.
   */
  grantedDirs?: string[];
  /** Report paths that answered this token beyond the stored cap — the row is
   *  truncated (3.44.0: the caps used to be silent, which hid evidence). */
  judgePathsMore?: number;
  /** The `cmd` text is truncated at the ledger cap (3.44.0). A cut heredoc is
   *  the known replay hazard — its body lines become segments, which fakes an
   *  egress/outside-base stop — so a mining pass must treat these rows as
   *  suspect and recover the full command from its source before replaying. */
  cmdCut?: boolean;
}

/**
 * Ledger economy: the operation text is truncated, but it must stay
 * ATTRIBUTABLE — a line you cannot reconnect to a command cannot be mined.
 * The old 200-char cut truncated a heredoc command to its `cat > f <<EOF`
 * head, i.e. to the one part that says nothing about the floor gap in the
 * script body (2026-10-04 judge.jsonl, unrecoverable).
 */
const LEDGER_CMD_MAX = 1000;

/**
 * Record one unresolved token's fate (see UnresolvedLogEntry). The point
 * of this log: watching the convergence loop — first run prompts with an
 * LLM suggestion, the user's choice confirms, later runs auto-allow
 * (outcome flips from "prompted" to "auto-allowed" for the same token).
 * Never throws.
 */
export function logUnresolved(e: UnresolvedLogEntry): void {
  try {
    // The /halter-decision-log toggle covers decisions.jsonl only — the
    // convergence ledger must not depend on it. Its toggle is the shared
    // /halter-ledger-log (on by default); the env seam wins when set
    // (vitest hermeticity).
    const file = resolveUnresolvedLogPath();
    if (!file) return;
    const entry: UnresolvedLogEntry = {
      ts: new Date().toISOString(),
      ...e,
      cmd: e.cmd.slice(0, LEDGER_CMD_MAX),
    };
    if (e.cmd.length > LEDGER_CMD_MAX) entry.cmdCut = true;
    appendJsonl(file, JSON.stringify(entry) + "\n");
  } catch {
    /* never throw */
  }
}

// ── Judge ledger (on by default, D17) ──────────────────────────────────────

export type JudgeLogMode = "dspa" | "dspat" | "manual";

export interface JudgeLogEntry {
  /** ISO timestamp. */
  ts: string;
  /** diff — stage 2 (session context) tightened over stateless stage 1 ·
   *  infra — a stage produced no verdict ·
   *  paths — stage-2 path report vs the floor (D13). */
  kind: "diff" | "infra" | "paths" | "script";
  /** The regime that produced the signal. */
  mode: JudgeLogMode;
  /** The working dir the command ran in — the base a relative word resolves
   *  against. `logUnresolved` wrote this from the start; the judge ledger did
   *  not, so replaying judge.jsonl anchored its rows to the harness cwd and
   *  resolved relative words against the wrong base. */
  cwd?: string;
  /** The judge model (absent when the failure preceded model resolution). */
  model?: string;
  /** The operation (command / file path / tool label), truncated; `cmdCut`
   *  says when it was. */
  cmd?: string;
  cmdCut?: boolean;
  // kind: "diff" — compact stage verdicts, "approve/low" form.
  s1?: string;
  s2?: string;
  // kind: "infra" — 1|2 = a judge verdict stage; 0 = the path-resolver call
  // (a model call under the same judge settings, but NOT a verdict stage —
  // keeping its tally separate is what makes "the judge is failing" readable
  // apart from "the resolver is failing").
  stage?: 0 | 1 | 2;
  // kind: "infra" — the failure class, straight from JudgeResult.failReason
  // (2026-10-04: the old fixed enum collapsed every no-verdict line into
  // "no-explanation" and put the real class in `detail`, so the ledger could
  // not be counted by cause).
  error?: JudgeFailReason;
  // kind: "infra" — the normalized sub-reason (JudgeResult.reason, ≤400ch):
  // "timeout" / "no-tool-call: <reply diagnostic>" / "truncated: <same>" /
  // "bad-args: {…} <reply diagnostic>" / "bad-args: asked-user: {…} <same>" /
  // "call-failed: <msg>". The diagnostic (replyDiag in judge.ts) is
  // what makes a no-verdict line countable by CAUSE, not just by class —
  // `stop=…/length` is a budget, `/stop` with prose is a prompt or
  // engine-parse problem, and they must not share one tally.
  detail?: string;
  // kind: "infra" — chars of the packet that went out (packet + session
  // context). Absent when no request was made (a cache hit, or a failure
  // before the packet was built). It is what makes a `context-window` line
  // actionable — which payload to bound, not just that one overflowed — and
  // keeps a size claim in the ledger checkable instead of reconstructed.
  packetChars?: number;
  // kind: "script" (D32) — one line per stage-2 pass over a command that
  // executes script files: `reused` says the verdict came from the session's
  // script cache (no model call, no packet), `files` names each payload with
  // a content hash so a re-run shows the same sha and an EDIT shows a new sha
  // on the same path, and `bytes` totals what a fresh call would have sent.
  reused?: boolean;
  files?: { p: string; sha: string; bytes: number }[];
  bytes?: number;
  // kind: "paths" — both sides of the floor↔judge disagreement: the floor's
  // own path set (sentinels included), the report as sanitized, and the
  // mismatch split by cause — floorMisses (judge-reported paths the floor
  // never saw — "floorMisses": the floor's misses, not the judge's) and
  // contextMisses (misses the judge only saw in the Session context section
  // — a stage-2 echo, not a floor gap). Written only when the command PASSED
  // the floor (auto-allow or judge-declined prompt) — fault attribution is
  // the miner's call; the line carries both sides for it.
  // 3.43.0: the same disagreement split by ROLE at locations the floor DOES
  // know, out of cwd only — roleFloorMisses (the judge reports a write the
  // floor's write-role set does not cover: a parser role-table gap) and
  // roleJudgeMisses (a floor write operand the judge never claims as a write:
  // the verdict reasoned about a write as if it were a read). Disjoint from
  // the location fields — one finding per path.
  floorPaths?: string[];
  judgePaths?: string[];
  /** Stored-side caps (3.44.0): how many report / floor paths the row left
   *  out. Present only when the row is truncated — a silent cut previously
   *  lost a real floor miss from the corpus. */
  judgePathsMore?: number;
  floorPathsMore?: number;
  floorMisses?: string[];
  contextMisses?: string[];
  roleFloorMisses?: string[];
  roleJudgeMisses?: string[];
  /** The report entries that named no folder, kept verbatim when the command
   *  had more than one candidate base — the joins in `judgePaths` are ours,
   *  not the judge's (see judge/paths.sanitizeJudgePaths). */
  relativeReports?: string[];
}

/** The operation a log line is about (logJudge truncates to LEDGER_CMD_MAX). */
function judgeCmdOf(pd: PromptData): string {
  return pd.type === "bash" ? pd.command : pd.type === "file" ? pd.filePath : `${pd.tool}/${pd.label}`;
}

/**
 * Append one line to the judge ledger (see JudgeLogEntry; on by default,
 * /halter-ledger-log). Only on signal: diffs and mismatches, never the
 * agreeing/covered majority. Never throws.
 */
export function logJudge(e: Omit<JudgeLogEntry, "ts">): void {
  try {
    const file = resolveJudgeLogPath();
    if (!file) return;
    // Log economy: the ledger is mineable by eye — truncate the operation.
    const line = { ts: new Date().toISOString(), ...e };
    if (line.cmd) {
      const cut = line.cmd.length > LEDGER_CMD_MAX;
      line.cmd = line.cmd.slice(0, LEDGER_CMD_MAX);
      if (cut) line.cmdCut = true;
    }
    appendJsonl(file, JSON.stringify(line) + "\n");
  } catch {
    /* never throw */
  }
}

/** Strictness order — approve < defer < deny, low < medium < high. Stage 1
 *  is stateless (no session context), so it is EXPECTED to be the more
 *  conservative stage: a stage-2 LOOSENING (s1 stricter) is the design
 *  working, not a disagreement. Only a stage-2 TIGHTENING — context
 *  revealing risk the stateless view missed (the D4 blind spot) — is signal. */
const ACTION_RANK: Record<JudgeResult["approve"], number> = { approve: 0, defer: 1, deny: 2 };
const RISK_RANK: Record<string, number> = { low: 0, medium: 1, high: 2 };
const verdictStrictness = (v: JudgeResult): number =>
  ACTION_RANK[v.approve] * 10 + (RISK_RANK[v.risk ?? ""] ?? 0);

/**
 * Stage-2 TIGHTENING signal: both stages rendered verdicts and stage 2
 * (with session context) came out STRICTER than stateless stage 1 — the
 * judge-quality signal the agreement counters cannot see. No-op when either
 * stage produced no verdict, the two agree, or stage 2 is looser (the
 * expected direction for a stateless stage 1). Called from /dspa (both
 * stages) and /dspat (both stages, always — D17).
 */
export function logJudgeDiff(
  pd: PromptData,
  mode: JudgeLogMode,
  v1: JudgeResult | null,
  v2: JudgeResult | null,
): void {
  if (!v1 || !v2) return;
  if (verdictStrictness(v2) <= verdictStrictness(v1)) return;
  logJudge({
    kind: "diff",
    mode,
    cwd: "cwd" in pd ? pd.cwd : undefined,
    model: v2.model,
    cmd: judgeCmdOf(pd),
    s1: `${v1.approve}/${v1.risk}`,
    s2: `${v2.approve}/${v2.risk}`,
  });
}

/**
 * D32: the stage-2 script pass, one line per pass (fresh call or reuse) — the
 * reuse win has to be readable from the ledger, not inferred from the absence
 * of rows. Written where the decision is made (runJudgeStage), so a cache hit
 * and a model call are visible as the same kind of event with one flag apart.
 * Never throws (logJudge swallows).
 */
export function logJudgeScript(
  pd: PromptData,
  mode: JudgeLogMode,
  input: JudgmentInput,
  model: string,
  reused: boolean,
): void {
  const scripts = "scripts" in input ? input.scripts ?? [] : [];
  if (scripts.length === 0) return;
  logJudge({
    kind: "script",
    mode,
    stage: 2,
    cwd: "cwd" in pd ? pd.cwd : undefined,
    cmd: judgeCmdOf(pd),
    model,
    reused,
    bytes: scripts.reduce((n, s) => n + s.content.length, 0),
    files: scripts.map((s) => ({
      p: s.path,
      sha: createHash("sha256").update(s.content, "utf-8").digest("hex").slice(0, 12),
      bytes: s.content.length,
    })),
  });
}

/**
 * D13: a stage-2 verdict whose path model disagrees with the floor's — the
 * floor↔judge disagreement line, mirrored to the on-by-default ledger so it
 * survives the decision log being off. Both sides sit
 * on the line (floorPaths + judgePaths) and the mismatch is split by cause
 * (floorMisses = floor blind spot, contextMisses = stage-2 context echo) and
 * by role (roleFloorMisses / roleJudgeMisses = the two sides disagreeing about
 * whether a known out-of-cwd location is WRITTEN), so the miner can attribute
 * it. A no-op when the report is absent or fully covered by the floor; a
 * context-only bleed, or a role-only disagreement, still writes a line — the
 * bleed and role-gap rates are what make the fixes measurable. A verdict that
 * reported NO paths at all stays a no-op: with no report there is nothing to
 * attribute a gap to (that is the no-verdict/no-report case, not a
 * disagreement).
 */
export function logJudgePaths(
  pd: PromptData,
  store: Store,
  verdict: JudgeResult,
  mode: JudgeLogMode,
  ctx?: ExtensionContext,
): void {
  if (pd.type !== "bash") return;
  const f = judgePathLogFields(pd, store, verdict.paths, ctx, verdict.writes);
  if (
    !f.floorMisses?.length &&
    !f.contextMisses?.length &&
    !f.roleFloorMisses?.length &&
    !f.roleJudgeMisses?.length
  ) {
    return;
  }
  logJudge({
    kind: "paths",
    mode,
    cwd: pd.cwd,
    model: verdict.model,
    cmd: judgeCmdOf(pd),
    floorPaths: f.floorPaths,
    judgePaths: f.judgePaths,
    judgePathsMore: f.judgePathsMore,
    floorPathsMore: f.floorPathsMore,
    floorMisses: f.floorMisses,
    contextMisses: f.contextMisses,
    roleFloorMisses: f.roleFloorMisses,
    roleJudgeMisses: f.roleJudgeMisses,
    relativeReports: f.relativeReports,
  });
}

/**
 * A judge stage failed to produce a verdict — runJudgeStage calls this at
 * each failure site. The judge being OFF (settings) is a choice, not an
 * infra failure: it is never logged.
 */
export function logJudgeInfra(
  pd: PromptData,
  mode: JudgeLogMode,
  stage: 1 | 2,
  error: NonNullable<JudgeLogEntry["error"]>,
  model?: string,
  detail?: string,
  packetChars?: number,
): void {
  logJudge({
    kind: "infra",
    mode,
    cwd: "cwd" in pd ? pd.cwd : undefined,
    stage,
    error,
    cmd: judgeCmdOf(pd),
    model,
    detail,
    packetChars,
  });
}

/**
 * The path-resolver call produced no resolutions because the call itself
 * failed (auth, a dead model, a malformed reply, a throw). Same visibility
 * rule as the verdict stages — no failure path stays silent (D17); until
 * 3.40.2 the resolver returned null on every one of these with no ledger
 * line, so an operator staring at judge.jsonl saw only the verdict-stage
 * half of a provider problem that was hitting both calls.
 *
 * NOT failures, never logged: the judge/resolver being off, a prompt with no
 * unresolved tokens, a cache hit, and a model that answered correctly but
 * knew nothing (map.size === 0) — the last is a real answer, not a fault.
 */
export function logResolverInfra(
  pd: PromptData,
  mode: JudgeLogMode,
  error: NonNullable<JudgeLogEntry["error"]>,
  model?: string,
  detail?: string,
): void {
  logJudge({
    kind: "infra",
    mode,
    cwd: "cwd" in pd ? pd.cwd : undefined,
    stage: 0,
    error,
    cmd: judgeCmdOf(pd),
    model,
    detail,
  });
}

// The two stop classes a MANUAL prompt states in its own structured data, with
// no prose to parse: a consent prompt is the session-consent bar, a dangerous
// command is the danger bar. Everything else a manual prompt stops on is named
// only in `reason` — decomposing that sentence is L4 (filed), so this stays a
// two-case labeler rather than a regex over the operator's text.
function manualStopClass(
  decision: Decision,
): { stopClass: StopClass; stopDetail: string } | undefined {
  if (decision.kind !== "prompt") return undefined;
  const pd = decision.promptData;
  if (pd.type === "tool" && pd.gate === "consent") {
    return { stopClass: "tool-consent", stopDetail: "session consent" };
  }
  if (pd.type === "bash" && pd.riskDangerous) {
    return { stopClass: "dangerous", stopDetail: pd.riskReasons.slice(0, 2).join("; ") };
  }
  return undefined;
}

// The one-line prompt summary lives in prompt-builder (summarizePrompt);
// targetOf stays here — it covers the REQUEST shape, including blocks.
function targetOf(request: PermissionRequest): string {
  if (request.type === "bash") return request.command;
  if (request.type === "tool") return `${request.tool}/${request.label}`;
  return request.filePath;
}

// The directory a file prompt offers to grant (see promptDir): the
// outside-cwd primary grant and the inside-cwd "Always (path)" option are
// both the resolved path's containing dir. The root is never offered — a
// root file prompt grants the file, not "/".
function promptDirOf(pd: FilePromptData): string | undefined {
  const dir = rememberedDirOf(pd.resolved);
  return dir === "" ? undefined : dir; // a root file names no approvable dir
}
