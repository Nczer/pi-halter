/**
 * Judge wiring — the LLM judge's verdict inside the permission prompts.
 *
 * Display-only (manual/dspat): when a prompt (bash / file) is about to
 * be shown, a one-shot model call (judge.ts) explains what the operation will
 * actually do, and the verdict block is appended to the prompt body. The
 * verdict never reaches the agent's context, never pre-fills the rejection
 * reason, and never alters the gate's decision — under /dspa the same verdict
 * additionally sits behind the hard gate (dspa-gate.ts) as the auto-allow
 * authority. ANY failure here (settings off, model unresolved, auth failed,
 * timeout, bad reply) resolves to "no verdict" and the prompt looks exactly
 * as it did before.
 *
 * Script payloads: when the command executes an untrusted local script,
 * analysis/script-payload.ts identifies it and its content is handed to the
 * judge fenced as untrusted data (trusted skill scripts are excluded — the
 * user already vouches for that directory).
 */
import { stream } from "@earendil-works/pi-ai/compat";
import { truncateToWidth } from "@earendil-works/pi-tui";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type {BashPromptData, PromptData} from "../decide/types";
import type { Store } from "../gate/store";
import { analyzeCommand } from "../analysis/command-analysis";
import { findExecutedScripts } from "../analysis/script-payload";
import { findMovedContent } from "../analysis/moved-content";
import { isGlobUnverified, globUnverifiedToken } from "../analysis/credentials";
import { expandTilde } from "../analysis/path-util";
import { resolvePathReal } from "../analysis/path-analysis";
import {judge, JUDGE_STAGE2_SYSTEM_PROMPT, readJudgeSettings, resolveJudgeModel, resolveJudgeAuth, judgeAttributionHeaders, judgeRequestModel, judgeSessionId, JudgeStreamFn, JudgeResult, JudgeSettings, JudgeFailReason} from "./judge";
import type {JudgmentBashInput, JudgmentInput, JudgmentScript} from "./packet";
import { buildSessionContext } from "./session-context";
import { isDspaActive, beginDspaJudging } from "../modes/dspa-mode";
import { isDspatActive, setDspatJudging } from "../modes/dspat-mode";
import { logJudgeInfra, logJudgeScript } from "../gate/decision-log";
import { scriptVerdictGet, scriptVerdictKey, scriptVerdictSet } from "./script-verdicts";

// ── Stage-2 timeout headroom ──

/**
 * The judge timeout (judge.timeoutMs) is a FIRST-TOKEN deadline: the call
 * is aborted if the model produces no output (any stream event past the
 * `start` handshake) within that window; the whole response is separately
 * capped (JUDGE_RESPONSE_CAP_MS). Stage 2's packet is structurally larger
 * (full operation content + session context), so its PREFILL — the wait
 * before the first token — is the part most likely to exceed the base
 * window on a slow model (local llama-cpp); an unmet stage-2 deadline
 * leaves the stage-1 verdict with a "stage 2 unavailable" note and the
 * prompt falls through. Stage 2 therefore gets this factor × the base
 * first-token deadline; stage 1 keeps the base (it must stay snappy — it
 * runs on every prompt under /dspat too).
 */
const STAGE2_TIMEOUT_FACTOR = 3;

// ── Judgment input from any prompt ──

/**
 * Build the judgment input for a prompt, per type. Bash uses the analysis
 * carried on the prompt (single analysis per decision — re-run only for
 * hand-constructed prompt data) so the packet shows exactly what the gate
 * decided on; file maps straight from the prompt data (writes/edits carry
 * the new content, fenced as untrusted).
 */
export async function buildJudgmentInput(
  pd: PromptData,
  store: Store,
): Promise<JudgmentInput> {
  if (pd.type === "bash") {
    // The packet must show the analysis the decision was made from (single
    // analysis per decision); re-analyze only for hand-constructed prompt data.
    const analysis =
      pd.analysis ??
      (await analyzeCommand(pd.command, pd.cwd, {
        isInsideAllowedDir: (p) => store.isInsideAllowedDir(p, "read"),
        getConfirmedResolution: (t) => store.getConfirmedResolution(t),
      }));
    // Every script the command executes, in segment order (D32): a `&&` chain
    // runs them all, and the judge has to see them all to clear the command.
    const scripts = findExecutedScripts(analysis, pd.cwd);
    // D26: the bytes a copy moves are the operation's payload. Read once here
    // so BOTH judge passes see the same packet (the stage-2 retry reuses this
    // input), and read outside the packet builder so that file stays pure.
    const moved = findMovedContent(analysis, pd.cwd);
    // D21: the base the command actually operates under (after a re-basing
    // cd) — radius context only. Grant state is never in the packet: the
    // floor enforces scope, and the verdict weighs affected dirs only when
    // they are unreasonable/unsafe, never grant state.
    // Realpath, not lexical: the effective cwds the parser mints come out
    // realpath'd, so a symlinked cwd differs from every one of them and paints
    // a `(after cd)` line for a command that never moved.
    const normBase = resolvePathReal(expandTilde(pd.cwd), "/");
    let effectiveBase: string | null = null;
    for (const b of analysis.effectiveCwds) {
      if (b !== null && b !== normBase) effectiveBase = b;
    }
    const input: JudgmentBashInput = {
      command: pd.command,
      cwd: pd.cwd,
      segments: analysis.segments,
      riskReasons: analysis.risk.reasons,
      severity: analysis.risk.severity,
      hasUnsafePattern: analysis.safety.hasUnsafePattern,
      hasParseError: analysis.hasParseError,
      // An unverifiable glob is a verification failure, not a credential
      // match — say so so the judge doesn't weight it as a pattern hit.
      credentialRule: isGlobUnverified(pd.credentialRule)
        ? `unverifiable glob (${globUnverifiedToken(pd.credentialRule)})`
        : pd.credentialRule,
      paths: analysis.paths,
      outsidePaths: analysis.prompt.outsidePaths ?? [],
      scripts,
      moved,
      effectiveBase,
    };
    return input;
  }
  if (pd.type === "tool") {
    return {
      kind: "tool",
      tool: pd.tool,
      label: pd.label,
      gate: pd.gate,
      note: pd.note,
      script: pd.script,
      path: pd.resolved,
      outsideDir: pd.outsideDir,
      argsPreview: pd.argsPreview,
    };
  }
  return {
    type: "file",
    action: pd.action,
    resolved: pd.resolved,
    cwd: pd.cwd,
    outsideDir: pd.outsideDir,
    isWriteOp: pd.isWriteOp,
    exists: pd.exists,
    warnedRule: pd.warnedRule,
    symlinkHint: pd.symlinkHint,
    content: pd.content,
    contentHeading: pd.contentHeading,
  };
}

// ── Entry point ──

/**
 * Judge status for this context — drives both behavior (offer Explain,
 * run the judge) and the visible state (widgets, prompt lines). The judge
 * must never fail SILENTLY: an invalid state is surfaced, an "off" state
 * (user disabled it in settings) is intentional and stays silent.
 *
 * - "off": settings.enabled is false → no UI, no calls.
 * - "ok": a model is resolvable (configured provider/model, or the session
 *   model) → modelLabel names it so the user can check what is judging.
 * - "invalid": enabled but no model resolvable (e.g. the session model
 *   became unresolvable after a switch) → reason is displayed wherever a
 *   judge output would have appeared.
 *
 * Never throws. `settings` is a test seam (production reads
 * ~/.pi/agent/settings-ext.json). ctx.model is a live getter, so calling this
 * per render tracks session model switches.
 */
export interface JudgeStatus {
  state: "off" | "ok" | "invalid";
  /** Model that would be used, e.g. "llama-cpp/Qwen3.8-27B (session)". */
  modelLabel: string | null;
  /** Why the judge cannot run (state === "invalid"). */
  reason: string | null;
}

export function judgeStatus(
  ctx: ExtensionContext,
  settings?: JudgeSettings,
): JudgeStatus {
  try {
    const s = settings ?? readJudgeSettings();
    if (!s.enabled) return { state: "off", modelLabel: null, reason: null };
    const configured = s.provider !== null && s.model !== null;
    const model = resolveJudgeModel(s, ctx.modelRegistry, ctx.model);
    if (!model) {
      return {
        state: "invalid",
        modelLabel: null,
        reason: configured
          ? `configured model not found (${s.provider}/${s.model})`
          : "session model not resolvable",
      };
    }
    return {
      state: "ok",
      modelLabel: `${model.provider}/${model.id} (${configured ? "configured" : "session"})`,
      reason: null,
    };
  } catch {
    return { state: "invalid", modelLabel: null, reason: "judge settings error" };
  }
}

/**
 * Test seam: `complete` (the model call) and settings are injectable.
 * Production uses the real `complete` from @earendil-works/pi-ai and
 * ~/.pi/agent/settings-ext.json.
 */
export interface JudgePromptDeps {
  stream?: JudgeStreamFn;
  settings?: JudgeSettings;
  /** Pre-built packet, shared by the two stages of one prompt. The packet is
   *  stage-independent (stage 2 appends its "## Session context" section in
   *  judge(), not here) and building it costs a stat/read per reported path,
   *  so a stage pair without this builds it twice for the same operation. */
  input?: JudgmentInput;
  /** D32: bypass the session script cache and ask the model again. Only the
   *  "Judge again" retry sets it — there, the operator is explicitly asking
   *  for a new sample, and a cached answer would be a silent no-op. */
  forceFresh?: boolean;
}

/**
 * One judge stage for a prompt (bash / file). Shows a status widget while the
 * model call is in flight. A verdict that failed to produce an explanation
 * (defer) is treated as "no verdict": `verdict` is null and the outcome says
 * WHY (`failReason`, judge()'s typed class) — the prompt line and the ledger
 * both need it, and a user who cannot see the ledger cannot measure the
 * failures (2026-10-14: "stage 2 fails when the server is up" was unanswerable
 * because the class stopped at the ledger).
 *
 * Stage 1 (stateless): today's packet + prompt, LRU-cached on the operation.
 * Stage 2 (dspa intent pass): same operation, plus the reasoning-blind
 * "## Session context" section, under the intent-rules prompt, UNcached
 * (its context includes the just-blocked operation → a hit is impossible).
 */
async function runJudgeStage(
  pd: PromptData,
  ctx: ExtensionContext,
  store: Store,
  deps: JudgePromptDeps,
  stage: 1 | 2,
): Promise<JudgeStageOutcome> {
  // The in-flight judging stage is tracked on the active mode module
  // (setDspaJudging/setDspatJudging) and painted inline on the status line
  // ("— judging stage 2…"). Only manual mode (on-demand Explain) keeps a
  // standalone widget. Captured at call start so a mid-call mode toggle cannot route
  // cleanup to the wrong widget.
  const dspaMode = isDspaActive();
  const dspatMode = !dspaMode && isDspatActive();
  // Regime tag for the on-by-default judge ledger (infra lines).
  const logMode: "dspa" | "dspat" | "manual" = dspaMode ? "dspa" : dspatMode ? "dspat" : "manual";
  let widgetShown = false;
  let releaseDspaJudging: (() => void) | null = null;
  try {
    const settings = deps.settings ?? readJudgeSettings();
    if (!settings.enabled) return { verdict: null }; // off = the user's choice, stays silent

    const model = resolveJudgeModel(settings, ctx.modelRegistry, ctx.model);
    if (!model) {
      logJudgeInfra(pd, logMode, stage, "model-unresolved");
      return { verdict: null, failReason: "model-unresolved" };
    }
    const auth = await resolveJudgeAuth(model, ctx.modelRegistry);
    if (!auth) {
      logJudgeInfra(pd, logMode, stage, "auth-failed", `${model.provider}/${model.id}`);
      return { verdict: null, failReason: "auth-failed", model: `${model.provider}/${model.id}` };
    }

    const input = deps.input ?? (await buildJudgmentInput(pd, store));

    // D32: a script-bearing command always escalates to stage 2, and stage 2
    // is uncached — so the same script text used to go out (and be re-verdicted)
    // on every run: the live ledger (2026-11-28, 1731 bash rows) holds 144 script
    // runs over 52 paths — off scratch, 80 runs of which 62 are re-sends; one test
    // file 8× at 81 KB, a build tool 41× at 66 KB. Ask the session's script cache
    // before spending a call. ONLY the model call is reused — the D19 write bar,
    // the D31 read feed, the ledger lines and the counters all still run on this
    // pass, on the stored verdict.
    const modelStr = `${model.provider}/${model.id}`;
    const scriptKey =
      stage === 2 && dspaMode && !deps.forceFresh &&
      ("scripts" in input ? input.scripts?.length ?? 0 : 0) > 0
        ? scriptVerdictKey(input, modelStr, settings.thinking)
        : null;
    const scriptHit = scriptKey ? scriptVerdictGet(scriptKey) : undefined;
    if (scriptHit) {
      logJudgeScript(pd, logMode, input, modelStr, true);
      return { verdict: scriptHit };
    }

    try {
      if (dspaMode) releaseDspaJudging = beginDspaJudging(stage as 1 | 2, ctx);
      else if (dspatMode) setDspatJudging(stage, ctx);
      else {
        ctx.ui.setWidget("judge", (_tui, theme) => ({
          render: (width: number) => [
            truncateToWidth(theme.fg("muted", stage === 2 ? "⏳ Judging +ctx…" : "⏳ Judging…"), width),
          ],
          invalidate: () => {},
        }), { placement: "belowEditor" });
        widgetShown = true;
      }
    } catch {
      /* the explanation still works without a widget */
    }

    let result: JudgeResult;
    try {
      // One routing key and one model for the whole call: OpenCode needs the
      // attribution headers carrying the session id (pi's stream wrapper adds
      // them; a direct pi-ai call does not), and the auth's endpoint override
      // goes on the model.
      const sessionId = judgeSessionId(ctx);
      const requestModel = judgeRequestModel(model, auth);
      const attribution = judgeAttributionHeaders(requestModel, sessionId);
      result = await judge(input, {
        // The endpoint override the auth resolution carries goes on the model
        // (pi assembles its requests the same way); `env` is provider-scoped
        // request config. Both were dropped before 3.40.2, so a custom-provider
        // judge call could hit the catalog endpoint instead of the configured one.
        model: requestModel,
        stream: deps.stream ?? stream,
        apiKey: auth.apiKey,
        headers: attribution ? { ...attribution, ...auth.headers } : auth.headers,
        env: auth.env,
        sessionId,
        timeoutMs: stage === 2 ? Math.round(settings.timeoutMs * STAGE2_TIMEOUT_FACTOR) : settings.timeoutMs,
        thinking: settings.thinking,
        systemPrompt: stage === 2 ? JUDGE_STAGE2_SYSTEM_PROMPT : undefined,
        extraPacket:
          stage === 2
            ? buildSessionContext(ctx, store) +
              (pd.type === "bash"
                ? "\n\nFor this bash intent review, populate `paths` with every absolute filesystem path the operation touches ([] if none) and `writes` with the written/created/deleted subset ([] if read-only)."
                : "")
            : undefined,
        uncached: stage === 2,
      });
    } catch {
      // judge() normalizes model-side failures (timeout, response cap,
      // transport, bad reply) into a no-explanation defer — this branch
      // only sees UNEXPECTED internal throws (session-context build, a
      // judge bug). Logged so no failure path is ever silent (D17).
      logJudgeInfra(pd, logMode, stage, "call-failed", `${model.provider}/${model.id}`);
      return { verdict: null, failReason: "call-failed", model: `${model.provider}/${model.id}` };
    }
    if (!result.explanation) {
      // No usable explanation — covers timeout, a text-only reply, a refusal
      // and malformed or thrown calls (all normalized here by judge()).
      // Treated as no verdict; the failure rate is itself signal (D17).
      // The ledger labels the line with judge()'s own typed class
      // (result.failReason) and keeps the message in `detail` — the 2026-10-04
      // ledger instead of seven rows all reading "no-explanation".
      logJudgeInfra(pd, logMode, stage, result.failReason ?? "call-failed", `${model.provider}/${model.id}`, result.reason.slice(0, 400), result.packetChars);
      return {
        verdict: null,
        failReason: result.failReason ?? "call-failed",
        failDetail: result.reason,
        model: result.model,
        latencyMs: result.latencyMs,
      };
    }
    if (scriptKey) scriptVerdictSet(scriptKey, result);
    // The script line is a stage-2 event (that is the pass the cache serves);
    // stage 1 carries the same packet but has no reuse question to answer.
    if (stage === 2) logJudgeScript(pd, logMode, input, modelStr, false);
    return { verdict: result };
  } catch {
    return { verdict: null, failReason: "call-failed" };
  } finally {
    try {
      if (releaseDspaJudging) releaseDspaJudging();
      else if (dspatMode) setDspatJudging(null, ctx);
      else if (widgetShown) ctx.ui.setWidget("judge", undefined);
    } catch {
      /* widget cleanup must never mask the result */
    }
  }
}

/**
 * A stage's result: the verdict, or — when there is none — what stopped it.
 * `failReason` is set only when a call was attempted and produced nothing,
 * so an absent one means "the judge was not run" (off) rather than a failure.
 */
export interface JudgeStageOutcome {
  verdict: JudgeResult | null;
  failReason?: JudgeFailReason;
  /** judge()'s own one-line description of the failure. */
  failDetail?: string;
  /** The model attempted (provider/id), when a call was attempted. */
  model?: string;
  latencyMs?: number;
}

/** The failure identity for a prompt line or the decision line: `timeout 8.0s`.
 *  Empty when the stage produced a verdict or was deliberately not run. */
export function judgeFailPhrase(o: JudgeStageOutcome | null | undefined): string {
  if (!o || o.verdict || !o.failReason) return "";
  const parts: string[] = [o.failReason];
  if (o.latencyMs) parts.push(`${(o.latencyMs / 1000).toFixed(1)}s`);
  return parts.join(" ");
}

/**
 * Stage 1 — the stateless verdict (all modes: dspat display, dspa auto-
 * allow, on-demand Explain). See runJudgeStage.
 */
export async function getJudgeVerdict(
  pd: PromptData,
  ctx: ExtensionContext,
  store: Store,
  deps: JudgePromptDeps = {},
): Promise<JudgeResult | null> {
  return (await runJudgeStage(pd, ctx, store, deps, 1)).verdict;
}

/** Stage 1 with its failure identity, for the sites that report why a stage
 *  produced nothing. */
export function getStage1Outcome(
  pd: PromptData,
  ctx: ExtensionContext,
  store: Store,
  deps: JudgePromptDeps = {},
): Promise<JudgeStageOutcome> {
  return runJudgeStage(pd, ctx, store, deps, 1);
}

/**
 * Stage 2 — the dspa intent pass. Runs only when stage 1 did not auto-
 * allow; adds the reasoning-blind session context (Q3) and the intent
 * rules to the judgment. Verdict policy (Q4): approve+{low, medium}
 * auto-allows; approve+high and reject never do (gate.ts applies it).
 */
export async function getStage2Verdict(
  pd: PromptData,
  ctx: ExtensionContext,
  store: Store,
  deps: JudgePromptDeps = {},
): Promise<JudgeResult | null> {
  return (await runJudgeStage(pd, ctx, store, deps, 2)).verdict;
}

/** Stage 2 with its failure identity (the dspa fall-through note, "Judge again"). */
export function getStage2Outcome(
  pd: PromptData,
  ctx: ExtensionContext,
  store: Store,
  deps: JudgePromptDeps = {},
): Promise<JudgeStageOutcome> {
  return runJudgeStage(pd, ctx, store, deps, 2);
}

/**
 * The judge-verdict block for prompt bodies — one shape for every
 * presentation site (/dspat auto-advice, /dspa fall-through, on-demand
 * "💭 Explain"):
 *
 *      <explanation>
 *    → suggests: APPROVE (low, stage 2)
 *
 * No "💭 Judge:" label — the suggests line is self-explanatory, and the
 * explanation reads as a plain statement (it's the model's account of what
 * the operation does). The stage rides in the parenthetical — the widget
 * that used to show the in-flight stage is gone (footer migration), and
 * the stage matters to the call: stage 2 has session context, stage 1
 * is stateless.
 *
 * The verdict's arrow line uses its own word — a defer renders DEFER,
 * not REJECT: "the model could not verify" is a different signal from
 * "the model saw something bad", and the operator reading the line (and
 * the dspat stats review) needs the distinction. Auto-allow authority is
 * per stage (Q4): stage 1 approve+low, stage 2 approve+{low, medium}.
 *
 * `note` appends to the arrow line (the /dspa fall-through's reason the
 * approving verdict did not auto-allow).
 */
export function judgeVerdictBlock(
  verdict: JudgeResult,
  stage: 1 | 2,
  note?: string,
): string {
  const suggestion =
    verdict.approve === "approve" ? "APPROVE"
    : verdict.approve === "defer" ? "DEFER"
    : "REJECT";
  const icon =
    verdict.approve === "approve" ? "✓"
    : verdict.approve === "defer" ? "⚠"
    : "✗";
  const parts: string[] = [];
  if (verdict.risk) parts.push(verdict.risk);
  if (stage === 2) parts.push("+ctx");
  // D32: `cached` says the verdict was not freshly produced — stage 1's LRU
  // hit or the session's script verdict (D32). The operator decides on the
  // same line either way, but must be able to tell a re-read from a judgment.
  if (verdict.cached) parts.push("cached");
  const head = parts.join(", ");
  const meta = `${head}${note ? (head ? ` · ${note}` : note) : ""}`;
  return `${icon} ${suggestion}${meta ? ` (${meta})` : ""}: ${verdict.explanation}`;
}
