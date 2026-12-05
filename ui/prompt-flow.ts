import { createHash } from "node:crypto";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { findExecutedScripts } from "../analysis/script-payload";
import type {Decision, PermissionRequest} from "../decide/types";
import type { Store, AllowRules } from "../gate/store";
import { buildPrompt, pdTargetLabel } from "./prompt-builder";
import { twoTierAlwaysPrompt } from "./prompts";
import { updateStatus } from "./widget";
import { RuleGenerator } from "../decide/rule-generator";
import {getJudgeVerdict, buildJudgmentInput, getStage1Outcome, getStage2Outcome, judgeFailPhrase, judgeStatus, judgeVerdictBlock} from "../judge/verdict";
import { dspaRetryApproved, dspaStopClass, dspaStopTag, judgeLedgerFields } from "../gate/fallthrough";
import { resolveUnresolvedPaths, type ResolutionMap } from "../judge/path-resolver";
import { isDspatActive, recordDspatOutcome, updateDspatWidget } from "../modes/dspat-mode";
import type {JudgeResult} from "../judge/judge";
import { judgeWriteOutside, judgeReadOutside, makeManualBar } from "../gate/dspa-gate";
import { isPositionalRef } from "../analysis/path-util";
import { shortenHomeInText } from "./path-display";
import type { DspaFallthrough } from "../gate/fallthrough";
import { logMissDecision } from "../gate/fallthrough";
import { logJudgeDiff, logJudgePaths, logUnresolved, type DecisionLogFields, type PromptAnswer } from "../gate/decision-log";
import { judgePathLogFields } from "../judge/paths";

/**
 * The floor reason doubles as a ledger sentence: it carries source tags
 * (`[Tool]`, `[Pattern]`, …) and the `dangerous:` bucket word that mean
 * nothing to the operator, and the body's risk lines already state the
 * same facts without them. The title keeps the reason's substance.
 */
function titleReason(reason: string): string {
  return shortenHomeInText(
    reason
      .replace(/^dangerous:\s*/, "")
      .replace(/\[[A-Za-z/]+\]\s*/g, "")
      .trim(),
  );
}

/**
 * A title that already names a token makes the body's bare `· unresolved: $n`
 * row a second copy of one fact. Rows that carry more — a resolution, an
 * unknown cwd — stay: they add a location, not the token.
 */
function dropTokenInTitle(body: string, title: string): string {
  if (!body) return body;
  return body
    .split("\n")
    .filter((l) => {
      const bare = /^· unresolved: (\S+)$/.exec(l);
      if (bare && title.includes(bare[1])) return false;
      // Single-dir outside line already named in the DSPA title (e.g.
      // `DSPA · touches paths outside base (/opt/app/config.ini)`
      // + `· outside cwd: /opt/app`) is pure repetition.
      const dirLine = /^· (?:outside cwd|writes outside cwd): (\S+)$/.exec(l);
      if (dirLine && title.includes(dirLine[1])) return false;
      return true;
    })
    .join("\n");
}

/**
 * The judge's own word for why a /dspa prompt exists although the floor
 * passed — it becomes the title (`DSPA · <reason>`), because the title is the
 * one line that stays visible when the body scrolls. An operation CATEGORY
 * title ("Bash", "Write", "Bash + Path") says nothing here: the floor had no
 * objection, so the judge is what triggered the prompt. Only `genericTitle`
 * prompts get the replacement (BuiltPrompt.genericTitle) — a title that
 * already carries a fact (`⚠️ Write outside cwd`, `⚠️ blender`,
 * `Allow blender read this session?`) says more than a category ever did.
 *
 * Null → no overwrite: a judge that produced nothing leaves the floor's
 * `· judge invalid: …` note as the only evidence, and a `DSPA · no verdict`
 * title would read like a stop that never happened.
 */
function judgeDeclineReason(dspa: DspaFallthrough): string | null {
  const v = dspa.verdict;
  if (!v) return null;
  if (v.approve === "approve") {
    // Q4: the only reason an approving verdict did not auto-allow is the
    // stage's risk authority (stage 1 needs low, stage 2 low or medium).
    return dspa.stage === 2 ? "risk > medium" : "risk > low";
  }
  return `judge ${v.approve}${v.risk ? ` (${v.risk})` : ""}`;
}

/** Result of showing a permission prompt to the user. */
interface PromptFlowResult {
  /** User confirmed (yes or always). */
  allowed: boolean;
  /** Optional rejection reason from user. */
  reason?: string;
  /** L1 (docs/dspa-credential-vouch.md §7): WHICH click this was, for the
   *  decision log — gate() writes the row after the answer, with this value. */
  answer?: PromptAnswer;
  /** The "Judge again" retry re-ran the intent pass, so the verdict gate()
   *  computed before the prompt showed is no longer the one that decided. These
   *  fields ride up to replace the judge half of its row (one row per call,
   *  written at the TERMINAL outcome). */
  judgeRefresh?: DecisionLogFields;
}

/**
 * Show a permission prompt and apply store mutations on "always" confirmation.
 *
 * Owns the entire UI interaction loop: builds the prompt from the decision,
 * displays it, mutates the store on "always", and updates the widget.
 *
 * The handler only needs to handle the rejection case.
 */
export async function showPrompt(
  decision: Decision,
  ctx: ExtensionContext,
  store: Store,
  dspa?: DspaFallthrough,
  /** Only for the "Judge again" retry's auto-allow log line; omitted → no retry option. */
  request?: PermissionRequest,
): Promise<PromptFlowResult> {
  if (decision.kind !== "prompt") {
    return { allowed: true };
  }

  const pd = decision.promptData;

  // Judge status is computed once per prompt and drives the judge, the path
  // resolver, and the visible state: an invalid judge (e.g. session model
  // became unresolvable after a switch) is surfaced in the prompt body
  // instead of silently vanishing. "off" (disabled in settings) stays
  // silent — that is the user's choice.
  const jstatus = judgeStatus(ctx);

  // Path resolver: for bash prompts with statically unresolved tokens, the
  // judge model (second use of the judge — same settings) reports where the
  // tokens land at runtime. Display-only until the user accepts a grant —
  // then it is persisted as a confirmed resolution and the next identical
  // run is deterministic (gate + store, no LLM). Judge off → no LLM lines,
  // the prompt looks exactly as before.
  let resolutions: ResolutionMap | null = null;
  const skipResolverForStop =
    dspa && !dspa.gate.ok && dspa.gate.stopClass !== "outside-base" && dspa.gate.stopClass !== "write-outside-base";
  if (pd.type === "bash" && (pd.unresolved?.length ?? 0) > 0 && jstatus.state === "ok" && !skipResolverForStop) {
    resolutions = await resolveUnresolvedPaths(pd, ctx);
  }

  // A dspa gate stop caused by a CONFIRMED resolution falling outside the
  // bar: the gate already knows the token's dirs (deterministic — no LLM
  // call) and the prompt offers a grant for exactly them. Merge into the
  // resolution view so the body labels the dirs `confirmed` and the paths
  // option grants them.
  const confirmedTokens = new Set<string>();
  if (pd.type === "bash" && dspa && !dspa.gate.ok && dspa.gate.confirmedOutside?.length) {
    const merged = new Map(resolutions ?? []);
    for (const { token, dirs } of dspa.gate.confirmedOutside) {
      const prev = merged.get(token);
      merged.set(token, prev ? [...new Set([...prev, ...dirs])] : dirs);
      confirmedTokens.add(token);
    }
    resolutions = merged;
  }

  // Coverage predicate: the builder asks at the tier its prompt needs (a write
  // prompt asks "write", so a read-only grant never covers it — 3.40.1).
  const isCovered = (dir: string, kind: "read" | "write") => store.isInsideAllowedDir(dir, kind);
  // D18: the floor stopped a base write lacking a write grant — the prompt
  // offers a session write grant for EXACTLY those dirs (deterministic; no
  // LLM call). Root/sentinels are never grantable (same rule as
  // pathGrantDirs) — a root-only stop gets no option, only the title.
  const writeGrantDirs =
    pd.type === "bash" && dspa && !dspa.gate.ok
      ? (dspa.gate.writeOutside ?? []).filter((d) => d !== "/" && !d.startsWith("<"))
      : undefined;
  // D31: the read-side twin — a location the stage-2 judge named that the
  // floor never derived, outside the manual read bar. These join the prompt
  // data's READ tier (`Always (paths)` grants them), unlike the write dirs
  // above; the stop names them so the grant is one click, and the next
  // identical run re-reports the same dir now in-bar and passes.
  const readGrantDirs =
    pd.type === "bash" && dspa && !dspa.gate.ok
      ? (dspa.gate.readOutside ?? []).filter((d) => d !== "/" && !d.startsWith("<"))
      : undefined;
  /** The credential floor stopped this run and named the one directory it can
   *  be accredited for (gate/accreditation.ts). Needs no filtering here: the
   *  gate never names the root (nothing but the root in common → no offer) and
   *  never a `<marker>` or a path whose name is the credential. */
  const accreditDir = dspa && !dspa.gate.ok ? dspa.gate.accreditDir : undefined;
  const trustHosts = dspa && !dspa.gate.ok ? dspa.gate.trustHosts : undefined;
  const approveScripts =
    pd.type === "bash" && pd.analysis && dspa && dspa.gate.ok
      ? findExecutedScripts(pd.analysis, pd.cwd).map((s) => ({
          path: s.path,
          sha: createHash("sha256").update(s.content, "utf-8").digest("hex"),
        }))
      : undefined;
  // A WRITE-shaped stop makes the paths tier a WRITE tier. `Always (paths)`
  // mints what the prompt data's write tier says, so a stop whose subject is a
  // write (the D18 base write, or the D-h write the stage-2 judge reported)
  // has to move those dirs into it — otherwise the click records a READ grant
  // for a dir the command writes, the write bar stays where it was, and the
  // identical command prompts again every run (D-g is not violated: the bar
  // still moves only on an explicit click, and the label says Write).
  const grantDecision: Decision =
    pd.type === "bash" && (writeGrantDirs?.length || readGrantDirs?.length)
      ? {
          ...decision,
          promptData: {
            ...pd,
            ...(writeGrantDirs?.length
              ? {
                  outsideWriteDirs: [...new Set([...(pd.outsideWriteDirs ?? []), ...writeGrantDirs])],
                  // The bar moved because of a location only the report saw,
                  // so the analysis' own flag cannot be true: the tier (and
                  // its `Allow writes` option) would otherwise never render,
                  // and the stop would have no way out but Yes/No every run.
                  needsWriteApproval: true,
                }
              : {}),
            ...(readGrantDirs?.length
              ? {
                  outsideDirs: [...new Set([...(pd.outsideDirs ?? []), ...readGrantDirs])],
                  needsPathApproval: true,
                }
              : {}),
          },
        }
      : decision;
  // The renderer's "is this dir actually a problem?" test: the floor's own
  // read bar (~/.pi, config-allowed dirs, session grants, under cwd).
  const readBar = grantDecision.promptData.type === "bash"
    ? makeManualBar(store, grantDecision.promptData.cwd)
    : undefined;
  let prompt = buildPrompt(grantDecision, resolutions ?? undefined, confirmedTokens, isCovered, writeGrantDirs, readBar, !!dspa?.verdict);
  // Carry the dir, not the wording: the option's label and its tier-2 live in
  // prompts.ts with every other tier-1 option.
  if (accreditDir) prompt = { ...prompt, accreditDir };
  if (trustHosts?.length) prompt = { ...prompt, trustHosts };
  if (approveScripts?.length) prompt = { ...prompt, approveScripts };
  // T4 (content-classes): the consent trust prompt names the model — the
  // trust decision ("the model could be trusted and is not incompetent")
  // is made at the prompt. The session model identity also feeds the T5
  // grant recording below.
  const modelId = ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : null;
  if (pd.type === "tool" && pd.gate === "consent" && modelId) {
    prompt = { ...prompt, body: prompt.body + `\nModel: ${modelId}` };
  }
  // The body before any dspa/dspat verdict lines — the "Judge again" retry
  // re-renders from this base so re-retries never stack stale verdicts.
  const baseBody = prompt.body;

  // /dspa fall-through: explain why the operation was not auto-allowed —
  // the gate reason (the title — it is THE reason, and the title is what
  // is visible when the body scrolls), and/or the judge verdict that
  // declined to approve (leads the body).
  if (dspa) {
    if (!dspa.gate.ok) {
      // The title carries the fact that DECIDED. When a §4.2 guard fault kept
      // the stop standing over an approving verdict, that fault is the reason
      // — `gate.reason` is the floor's parse-level complaint, which is not what
      // declined. Naming the verdict keeps the paradox visible in the one line
      // that survives the scroll: approved, and still standing.
      const decided = dspa.guardFault
        ? `${dspa.verdict?.approve === "approve" ? "judge approved · " : ""}${dspa.guardFault}`
        : dspa.gate.reason;
      const title = `DSPA · ${titleReason(decided)}`;
      prompt = { ...prompt, title, body: dropTokenInTitle(prompt.body, title) };
      if (dspa.verdict) {
        // D10: untrusted-package stop — the judge ran anyway; its verdict is
        // advisory input for the Trust/Yes/No decision, not an auto-allow.
        const rest = prompt.body;
        prompt = {
          ...prompt,
          body:
            judgeVerdictBlock(dspa.verdict, dspa.stage!, "advisory") +
            (rest ? `\n${rest}` : ""),
        };
      }
      if (dspa.note) {
        prompt = {
          ...prompt,
          body: (prompt.body ? prompt.body + "\n" : "") + `· ${dspa.note}`,
        };
      }
    } else if (dspa.verdict) {
      // An approving verdict that did not auto-allow did so only because the
      // risk tier was above the stage's authority — say so on the suggests
      // line (Q4: stage 1 needs low; stage 2, whose intent context exists
      // to de-risk, needs low or medium).
      const note = dspa.verdict.approve === "approve"
        ? dspa.stage === 2
          ? "risk > medium"
          : "risk > low"
        : undefined;
      const block = judgeVerdictBlock(dspa.verdict, dspa.stage!, note);
      const decline = prompt.genericTitle ? judgeDeclineReason(dspa) : null;
      prompt = {
        ...prompt,
        ...(decline ? { title: `DSPA · ${decline}` } : {}),
        // The verdict block is a different speaker from the operation's signal
        // bullets — the blank line says so.
        body: prompt.body ? `${prompt.body}\n${block}` : block,
      };
      if (dspa.note) {
        prompt = { ...prompt, body: prompt.body + `\n· ${dspa.note}` };
      }
    } else if (dspa.note) {
      prompt = {
        ...prompt,
        body: (prompt.body ? prompt.body + "\n" : "") + `· ${dspa.note}`,
      };
    }
  }

  // /dspat (advisory): the judge runs automatically on every prompt type
  // (bash / file / tool) and the prompt shows the full verdict (explanation
  // + suggestion). D17: BOTH stages run — the same cascade order as /dspa,
  // but stage 2 is NEVER skipped (not even on stage-1 approve+low): the
  // cross-check of stage-1 lows is the data /dspa's auto-allow path cannot
  // produce. The final verdict is stage 2's, or stage 1's when stage 2
  // produced none; stage disagreement and stage-2 path mismatches are
  // mirrored to the on-by-default judge ledger. The human always takes the
  // call; the verdict + decision feed the session stats (model-scoped,
  // never persisted). The `!dspa?.verdict` guard is defensive — the modes
  // are exclusive (index.ts), so a dspa fall-through never coexists with
  // dspat.
  let dspatVerdict: JudgeResult | null = null;
  if (isDspatActive() && !dspa?.verdict) {
    if (jstatus.state === "invalid") {
      prompt = {
        ...prompt,
        body: prompt.body + `\n⚠️ Judge invalid: ${jstatus.reason}`,
      };
    } else {
      // One packet for the stage pair: the packet is stage-independent (stage 2
      // appends its own section in judge()), and each build costs a stat/read
      // per reported path.
      const pairDeps = { input: await buildJudgmentInput(pd, store) };
      const o1 = await getStage1Outcome(pd, ctx, store, pairDeps);
      const o2 = await getStage2Outcome(pd, ctx, store, pairDeps);
      const v1 = o1.verdict, v2 = o2.verdict;
      logJudgeDiff(pd, "dspat", v1, v2);
      // ctx is what separates the two miss kinds: without it the session
      // context the judge actually saw is `undefined` in judge/paths.ts, so
      // every context echo — a path the parser missed but Session context
      // carried — files as a `floorMiss` (a parser blind spot we don't have).
      // Measured on the live judge ledger: 82 floorMiss entries vs 29
      // contextMiss entries, so roughly a quarter of the misses here would be
      // misattributed.
      if (v2) logJudgePaths(pd, store, v2, "dspat", ctx);
      const verdict = v2 ?? v1;
      if (verdict) {
        dspatVerdict = verdict;
        prompt = {
          ...prompt,
          body: prompt.body
            ? `${prompt.body}\n${judgeVerdictBlock(verdict, v2 ? 2 : 1)}`
            : judgeVerdictBlock(verdict, v2 ? 2 : 1),
        };
      } else {
        // Both stages failed (auth, timeout, bad reply) — surface it, with
        // judge()'s typed class, instead of silently showing a bare prompt.
        const why = judgeFailPhrase(o2) || judgeFailPhrase(o1);
        prompt = {
          ...prompt,
          body: prompt.body + `\n⚠️ Judge: no verdict — both stages failed${why ? ` (${why})` : ""}`,
        };
      }
    }
  } else if (jstatus.state === "invalid" && (!dspa || dspa.gate.ok)) {
    // Default mode: explains why the 💭 Explain option is missing.
    prompt = {
      ...prompt,
      body: prompt.body + `\n⚠️ Judge invalid: ${jstatus.reason}`,
    };
  }

  // On-demand "💭 Explain" (default mode; hidden under /dspat, where the
  // verdict or its failure state is already shown). Offered only when the
  // judge can actually run. It renders the same full verdict block dspat
  // shows (on-demand dspat) — and, unlike dspat, the verdict is NOT
  // recorded in the agreement stats: the human picks when to consult, so
  // the decisions are a self-selected subset, not the shadow regime.
  const judge =
    !isDspatActive() && jstatus.state === "ok" && !dspa?.verdict
      ? {
          explain: async () => {
            const verdict = await getJudgeVerdict(pd, ctx, store);
            return verdict ? judgeVerdictBlock(verdict, 1) : null;
          },
        }
      : undefined;

  /**
   * "Judge again" (dspa fall-through, floor passed, the judge call failed):
   * the final verdict is stage 1's or absent — the model was unreachable or
   * a call produced no verdict within its deadline. Re-run the intent pass —
   * a fresh call (the model may have been busy loading): `forceFresh` also
   * steps over the D32 session script cache, since the operator asked for a
   * new sample and a re-read of the old verdict would be a silent no-op.
   * An approving verdict auto-allows (the same side effects as the original
   * attempt — the log line is a plain stage-2 approval); anything else
   * re-shows the prompt with the new verdict (or a failure note).
   * Legitimate stage-2 verdicts (DEFER, REJECT, approve above authority)
   * are judgments, not infra failures — never re-judged (Yes/No are the
   * user's tools). No retry when the judge is off (a choice, not a transient
   * failure), where the floor stopped the auto-allow (the floor is
   * deterministic — re-running the judge cannot change it), or without the
   * request (the auto-allow log line needs it).
   */
  /** The retry's terminal judge state, in the shape gate() spreads over the
   *  pre-prompt fields. Undefined until a retry actually runs. */
  let retryFields: DecisionLogFields | undefined;
  const retryJudge =
    dspa &&
    dspa.gate.ok &&
    dspa.stage !== 2 &&
    judgeStatus(ctx).state !== "off" &&
    request
      ? {
          retry: async () => {
            // Immediate feedback while the re-run is in flight (the widget
            // line shows the stage too, but the prompt has the focus).
            try { ctx.ui.notify("⚖️ Re-judging +ctx…"); } catch { /* no UI */ }
            const o2 = await getStage2Outcome(pd, ctx, store, { forceFresh: true });
            const v2 = o2.verdict;
            // D17: the retry's stage-2 verdict vs the carried stage-1
            // verdict is a stage pair too — log its disagreement.
            if (dspa.stage === 1 && dspa.verdict) logJudgeDiff(pd, "dspa", dspa.verdict, v2);
            // D19: no judge verdict may auto-allow a write outside the manual write bar.
            const writeOutside = judgeWriteOutside(pd, store, v2?.writes);
            // D31: nor on a location the report names that the read bar does
            // not admit. Known limit, recorded in D31: the retry re-renders
            // this prompt's BODY, so its option list is the one built before
            // the retry — the newly named dirs cannot be granted in place.
            // The next identical run shows them properly (it stops in the
            // gate pass, where the merge above applies).
            const readOutside = judgeReadOutside(pd, store, v2?.paths, ctx);
            const allows =
              v2 &&
              v2.approve === "approve" &&
              (v2.risk === "low" || v2.risk === "medium") &&
              writeOutside.length === 0 &&
              readOutside.length === 0;
            // dspaRetryApproved writes the judge-ledger path report itself —
            // logging it here too would write the same verdict to it twice.
            if (v2 && !allows) logJudgePaths(pd, store, v2, "dspa", ctx);
            // L1: this call gets ONE decision row, and gate() writes it after
            // the click — so the retry's state rides up in `retryFields` rather
            // than being lost to the fields gate() computed before the prompt
            // showed (they described the verdict that PROMPTED, not the one that
            // decided). The stop keeps naming why the prompt existed; the
            // ` on retry` tag and the verdict fields say what ended it.
            const paths = v2 ? judgePathLogFields(pd, store, v2.paths, ctx) : {};
            const jp: DecisionLogFields = {
              judgePaths: paths.judgePaths,
              judgePathsMore: paths.judgePathsMore,
              floorMisses: paths.floorMisses,
            };
            if (allows) {
              dspaRetryApproved(request, pd, ctx, store, v2);
              retryFields = {
                dspa: `judge: stage 2 approved on retry (${v2.model})`,
                judgeVerdict: "approve",
                judgeStage: 2,
                judgeModel: v2.model,
                ...jp,
              };
              return { autoAllowed: true, body: null };
            }
            const retryWriteDirs = writeOutside.filter((d) => d !== "/" && !d.startsWith("<"));
            if (v2) {
              const rf: DspaFallthrough = writeOutside.length > 0
                ? {
                    gate: {
                      ok: false,
                      advisory: true,
                      stopClass: "write-outside-base",
                      reason: `write outside base (${writeOutside.slice(0, 2).join(", ")})`,
                      writeOutside,
                    },
                    verdict: v2,
                    stage: 2,
                    ...(v2.approve === "approve" ? { judgeSkipped: "floor-before-verdict" as const } : {}),
                  }
                : readOutside.length > 0
                  ? {
                      gate: {
                        ok: false,
                        advisory: true,
                        stopClass: "outside-base",
                        reason: `outside base (judge: ${readOutside.slice(0, 2).join(", ")})`,
                        readOutside,
                      },
                      verdict: v2,
                      stage: 2,
                      judgeSkipped: "floor-before-verdict" as const,
                    }
                  : {
                    gate: dspa.gate,
                    verdict: v2,
                    stage: 2,
                    ...(v2.approve === "approve" ? { judgeSkipped: "risk-tier" as const } : {}),
                  };
              retryFields = {
                dspa: dspaStopTag(rf, { onRetry: true }),
                ...dspaStopClass(rf),
                ...judgeLedgerFields(rf),
                ...jp,
              };
            } else {
              const why = judgeFailPhrase(o2);
              const rf: DspaFallthrough = {
                gate: dspa.gate,
                verdict: null,
                stage: null,
                note: `stage 2 produced no verdict on retry${why ? ` (${why})` : ""}`,
                judgeFail: why || undefined,
              };
              retryFields = { dspa: dspaStopTag(rf), ...dspaStopClass(rf), ...judgeLedgerFields(rf) };
            }
            const verdictNote = !v2
              ? undefined
              : writeOutside.length > 0
                ? `write outside base (${writeOutside.slice(0, 2).join(", ")})`
                : readOutside.length > 0
                  ? `outside base (judge: ${readOutside.slice(0, 2).join(", ")})`
                  : v2.approve === "approve"
                    ? "risk > medium"
                    : undefined;
            const block = v2
              ? judgeVerdictBlock(v2, 2, verdictNote)
              : `· call again — stage 2 produced no verdict (${judgeFailPhrase(o2) || "no verdict returned"})`;
            // The retry re-renders the floor body under the same title, so the
            // title/named-token dedup applies here too.
            const retryBase = dropTokenInTitle(baseBody, prompt.title);
            return {
              autoAllowed: false,
              body: retryBase ? `${retryBase}\n${block}` : block,
              ...(retryWriteDirs.length > 0 ? { writeGrantDirs: retryWriteDirs } : {}),
            };
          },
        }
      : undefined;

  /**
   * Persist resolutions as user-confirmed (store.confirmResolution) so the
   * same command + tokens pass the dspa gate deterministically next run.
   * `all` — the user accepted an option that granted exactly these dirs
   * (Always / Always (paths)): persist every resolution. Otherwise (a
   * one-shot Yes, or a non-paths Always) — only tokens whose dirs are ALL
   * inside the manual bar: Yes vouches for this exact run, and in-bar dirs
   * never needed a grant, so confirming them is semantics-neutral and
   * makes the next run judgeable instead of a floor stop.
   */
  const persistedTokens = new Set<string>();
  const bar = pd.type === "bash" ? makeManualBar(store, pd.cwd) : null;
  const persistResolutions = (all: boolean) => {
    if (!resolutions) return;
    for (const [token, dirs] of resolutions) {
      // Positional parameters can never be confirmed for the token's own
      // value (see path-util.isPositionalRef) — skipped here so the ledger
      // never records a persistence the store refused.
      if (isPositionalRef(token)) continue;
      if (all || (bar ? dirs.every(d => bar(d)) : false)) {
        store.confirmResolution(token, dirs);
        persistedTokens.add(token);
      }
    }
  };

  // The credential option returns a plain "always" (it IS an always-style
  // grant), so the accreditation click is otherwise indistinguishable from
  // "Always (path)" — and L1 counts them apart.
  let accreditClicked = false;
  const result = await twoTierAlwaysPrompt(prompt, store, ctx, () => {
    const rules = RuleGenerator.generatePrimaryRules(grantDecision.promptData);
    store.addAllowed(rules);
    // T5 (content-classes): a kind grant is a trust decision about THIS
    // model — record the granting identity so a model switch invalidates
    // it (decideTool checks freshness). Whole-tool grants are untouched
    // (parked).
    if (modelId) for (const g of rules.toolGrants ?? []) store.recordToolGrantModel(g, modelId);
    // The primary option's tier-2 text lists the resolver dirs too — grant
    // what the confirmation showed.
    if (prompt.resolverDirs?.length) store.addAllowed({ readDirs: prompt.resolverDirs });
    persistResolutions(true);
    updateStatus(ctx);
  }, () => {
    // Always (paths): the concrete outside-cwd dirs plus the resolver dirs
    // — exactly the union the option label named (pathGrantDirs). G3: the
    // generator splits that union into the read tier and the WRITE tier — a
    // dirs-only grant for a write prompt must store writeDirs, or the same
    // command prompts again next time.
    const gen = RuleGenerator.generatePathsOnlyRules(grantDecision.promptData);
    const read = [...new Set([...(gen?.readDirs ?? []), ...(prompt.resolverDirs ?? [])])];
    const rules: AllowRules = {};
    if (read.length > 0) rules.readDirs = read;
    if (gen?.writeDirs?.length) rules.writeDirs = gen.writeDirs;
    if (Object.keys(rules).length > 0) {
      store.addAllowed(rules);
      updateStatus(ctx);
    }
    persistResolutions(true);
  }, () => {
    const rules = RuleGenerator.generateFileOnlyRules(decision.promptData);
    if (rules) {
      store.addAllowed(rules);
      updateStatus(ctx);
    }
  }, (dir?: string) => {
    const rules = RuleGenerator.generateBroaderRules(decision.promptData, dir);
    if (rules) {
      store.addAllowed(rules);
      updateStatus(ctx);
    }
  }, judge, () => {
    // D10: package trust is the grant for fetchable run forms — offered on
    // EVERY bash prompt that carries one (all modes), not just the /dspa
    // untrusted-package stop. The store check is session-global.
    for (const pkg of prompt.trustPackages ?? []) store.trustPackage(pkg);
    updateStatus(ctx);
  }, retryJudge, (dirs?: string[]) => {
    // D18/D19: the floor stopped a write lacking a write grant — grant it
    // (write implies read) for the session; the next identical run passes
    // the floor and the judge decides.
    const toGrant = dirs?.length ? dirs : writeGrantDirs;
    if (toGrant?.length) {
      store.addAllowed({ writeDirs: toGrant });
      updateStatus(ctx);
    }
  }, () => {
    // The credential floor: vouch for this directory's credential material for
    // the rest of the session, and record the read grant the accreditation
    // presumes (V-d) — one click, both grants. Without the read grant the next
    // command under the dir stops on `outside base` instead, which would make
    // the accreditation look broken. The judge still rules per run (G6), and a
    // credential named by NAME stays blocked whatever the store says.
    if (accreditDir) {
      store.accreditDir(accreditDir);
      store.addAllowed({ readDirs: [accreditDir] });
      updateStatus(ctx);
      accreditClicked = true;
    }
  }, () => {
    for (const h of trustHosts ?? []) store.trustHost(h);
    updateStatus(ctx);
  }, () => {
    for (const s of approveScripts ?? []) store.approveScriptSha(s.path, s.sha);
    updateStatus(ctx);
  });

  // L1 (docs/dspa-credential-vouch.md §7): the click, for the decision log.
  // Every "Always" flavor is one fact — the operator moved a standing grant —
  // so they share `allowDir`; the credential accreditation is the one click
  // that stands a FLOOR down for a directory, so it is recorded apart.
  const answer: PromptAnswer = accreditClicked
    ? "allowCred"
    : result === "yes"
      ? "allow"
      : result === "always" || result === "alwaysPaths" || result === "alwaysFile"
        ? "allowDir"
        : result === "abort"
          ? "abort"
          : "deny";

  // /dspat: record the verdict paired with the human's decision —
  // session-scoped stats only (judge quality is model-dependent).
  if (dspatVerdict) {
    const approved =
      result === "yes" || result === "always" || result === "alwaysPaths" || result === "alwaysFile";
    recordDspatOutcome(dspatVerdict.model, dspatVerdict.approve === "approve", approved, pdTargetLabel(pd));
    updateDspatWidget(ctx);
  }

  // One-shot Yes (or an Always that came through a non-paths option —
  // broader/trust; the paths options already persisted in their
  // callbacks): confirm only all-in-bar resolutions.
  if (result === "yes" || result === "always") persistResolutions(false);

  const rejected = result === "no" || result === "abort" || (typeof result === "object" && result.kind === "no");

  const chosen = typeof result === "string" ? result : "no";

  /** Unresolved-token log (decision-log.logUnresolved): what the resolver
   * suggested, what the user decided, whether it was confirmed. Runs on
   * every outcome (the persistedTokens set is final by then — the grants
   * happened in the callbacks, the in-bar confirms above).
   *
   * A MISS stop's tokens are written by logMissDecision below (`intent-declined`,
   * the more specific tag) AFTER the click: the intent pass's outcome and the
   * operator's answer are one event, so the row is deferred rather than
   * duplicated. Before 3.52.1 the intent row was written at stop time, and the
   * generic `gate-stop` row — the only one carrying the click — was skipped as
   * a duplicate (2026-11-09 ledger: rows 44→45, 74→75), leaving an allowed
   * command logged as declined. The skip here is keyed on the miss ledger the
   * fall-through carries; a token the intent pass never logged still gets its
   * generic row. */
  if (pd.type === "bash" && pd.unresolved?.length) {
    const gateStop = dspa && !dspa.gate.ok;
    const intentLogged = new Set((dspa?.missLedger?.misses ?? []).map((m) => m.token));
    for (const u of pd.unresolved) {
      if (intentLogged.has(u.token)) continue;
      logUnresolved({
        cmd: pd.command,
        cwd: pd.cwd,
        token: u.token,
        llm: resolutions?.get(u.token),
        persisted: persistedTokens.has(u.token),
        outcome: gateStop ? "gate-stop" : "prompted",
        decision: chosen,
      });
    }
  }
  // The deferred half of an intent-declined row: one line per miss fact, with
  // the click. Outside the loop above — outside-path / base-write facts never
  // appear in promptData.unresolved.
  if (pd.type === "bash" && dspa?.missLedger) {
    logMissDecision(pd, dspa.missLedger, chosen, persistedTokens);
  }

  if (rejected) {
    return { allowed: false, answer, ...(typeof result === "object" ? { reason: result.reason } : {}) };
  }
  return { allowed: true, answer, ...(retryFields ? { judgeRefresh: retryFields } : {}) };
}
