/**
 * script-verdicts.ts — one session, one verdict per script payload (D32).
 *
 * The problem it fixes (measured 2026-11-29 on the live judge ledger): a bash
 * command that executes a file script always escalates to stage 2, and stage 2
 * is uncached, so the SAME script text is sent to the model again on every
 * run. Measured on the live decision ledger (2026-11-28, 1731 bash rows): 140
 * of them execute an untrusted local script — 144 script runs over 52 distinct
 * paths; off the session's scratch, 18 scripts and 80 runs, i.e. 62 re-sends
 * and 3.9 MB of script text that re-litigated a verdict the session had
 * already made. The distribution is a few files: a build tool 41× at 66 KB, one
 * test file 8 times at 81 KB, a 122 KB app.js 3 times.
 *
 * The reuse rule: stage 2 of a script-bearing command first asks this cache.
 * The key is the model plus the WHOLE judgment input — command, cwd, segments,
 * risk reasons, affected paths, and the scripts' content — so anything that
 * could change the verdict busts it: an edit to the script, a different
 * command line or argument, a different cwd, a different model. What is NOT in
 * the key is the "## Session context" section (stage 2's only extra input),
 * which is the accepted trade: a script approved early in a task auto-allows
 * later in a different one, where the operator's own bars below still apply.
 *
 * What reuse does NOT skip: the D19 write bar, the D31 read feed, the
 * file-script-outside-cwd check, the ledger lines, the counters and the
 * widget. Only the model call is reused — the enforcement re-runs on every
 * pass, on the verdict the first pass produced.
 *
 * Every outcome is reusable, not just approve: a DENY re-shows the same
 * prompt (with the same verdict line) at no cost, and a DEFER likewise. The
 * operator stays the decider either way.
 *
 * Scope guards, all in the caller (runJudgeStage): stage 2 only, dspa only
 * (manual Explain and /dspat ask for a fresh reading by design), and never on
 * the "Judge again" retry, which exists to draw a new sample.
 *
 * Deliberately a SEPARATE cache from judge.ts's LRU: the two stages share one
 * judgment input, and judge.ts's key does not include the stage or the system
 * prompt — putting stage-2 verdicts in that Map would let stage 2 pick up
 * stage 1's verdict for the same operation.
 */

import type { JudgmentInput } from "./packet";
import { judgmentCacheKey } from "./judge";
import type { JudgeResult } from "./judge";

/** Script verdicts held. Small on purpose: a session's distinct script
 *  payloads are few (measured: 41 runs over ~15 distinct files), and the
 *  entries are the expensive kind (they carry a full report). */
const MAX = 24;

const cache = new Map<string, JudgeResult>();

/** Key for a stage-2 script pass: the model, the thinking level and the whole
 *  evidence set — the same bytes as the verdict cache, by construction. */
export function scriptVerdictKey(input: JudgmentInput, modelId: string, thinking: string): string {
  return judgmentCacheKey(input, modelId, thinking);
}

/** The stored verdict, marked `cached` so the UI and the ledger say so. */
export function scriptVerdictGet(key: string): JudgeResult | undefined {
  const hit = cache.get(key);
  if (!hit) return undefined;
  // Refresh LRU position.
  cache.delete(key);
  cache.set(key, hit);
  return {
    ...hit,
    ...(hit.paths ? { paths: [...hit.paths] } : {}),
    ...(hit.writes ? { writes: [...hit.writes] } : {}),
    cached: true,
  };
}

/** Store a verdict. Only a complete one: a no-explanation defer is a failure
 *  (or the judge being off), and the next run must get a real call. */
export function scriptVerdictSet(key: string, result: JudgeResult): void {
  if (!result.explanation || result.failReason) return;
  if (cache.has(key)) {
    cache.delete(key);
  } else if (cache.size >= MAX) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, result);
}

/** Forget every stored verdict (session shutdown, tests). */
export function resetScriptVerdictCache(): void {
  cache.clear();
}
