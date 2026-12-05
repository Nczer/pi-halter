/**
 * script-payload.ts — the local script a command executes.
 *
 * "Which file does this operation run, and what does it contain" is a
 * property of the command itself (analysis), not of the judge. Three
 * consumers share the identification: the judge packet fences the content
 * as untrusted data (judge/verdict.ts), the D3/D11 conversions
 * (gate/conversions.ts) convert a manual auto-allow into a judgeable prompt
 * on its presence, and the D13 paths ledger counts the executed path in
 * the floor's knowledge (executedScriptPaths — the floor saw the script
 * when it identified+trusted it; 2026-09-30 judge.jsonl floorMiss).
 * One identification, one behavior for all.
 */
import fs from "node:fs";
import path from "node:path";
import type {CommandAnalysis} from "./command-analysis";
import { expandTilde } from "./path-util";
import { tokenizeSegment } from "./tokenizer";
import { isTrustedScriptCommand, findScriptOperand } from "../config";

/** The identified script: resolved absolute path + full content. */
export interface ExecutedScript {
  /** Resolved absolute path. */
  path: string;
  /** Full script text (read in full — no head cuts, D11). */
  content: string;
}

/**
 * The raw identification — the script file ONE segment executes (if any):
 * resolved absolute path. Null for forms without a resolvable file
 * (`bash -c`, computed paths) and non-script tokens. Wrappers are walked
 * past (`npx tsx job.mts`, `uv run --with <dep> python job.py`) by the one
 * shared operand scan (config/script-operand.ts) — the same scan trust
 * uses, so the two can never disagree about which form names which file.
 * Trusted scripts are NOT excluded here (see scriptFilePathInSegment /
 * executedScriptPaths — each consumer decides what trust means for it).
 */
export function identifyScriptFile(seg: string, base: string): string | null {
  const tokens = tokenizeSegment(seg);
  if (tokens.length < 1) return null;
  const op = findScriptOperand(tokens);
  if (!op?.script) return null;
  return path.resolve(base, expandTilde(op.script.token));
}

/**
 * The script file ONE segment executes (if any): resolved absolute path.
 * The per-segment half of findExecutedScripts, shared with the D19
 * intent-pass escalation (hasFileScriptOutsideCwd in gate/dspa-gate.ts
 * decides without reading the content). Null for forms without a
 * resolvable file (`bash -c`, computed paths), trusted scripts, and
 * non-script tokens.
 */
export function scriptFilePathInSegment(
  seg: string,
  base: string,
): string | null {
  const p = identifyScriptFile(seg, base);
  return p !== null && !isTrustedScriptCommand(seg, base) ? p : null;
}

/**
 * The scripts the analysis's segments execute (deduped, textual — no
 * existence check): every identified path INCLUDING trusted skill scripts.
 * Trust is a prompt-level exemption (the script is allowed to run
 * unreviewed), not knowledge absence — the floor DID see the path when it
 * identified and trusted the script, and the D13 ledger must say so
 * (2026-09-30 judge.jsonl: the judge reported the trusted script's path
 * and the floor logged floorMisses for it). Kept out of analysis.paths
 * deliberately: the outside-cwd prompt bar is store-based, and trusted
 * scripts are exactly the paths the manual bar allows — adding them to
 * analysis.paths would prompt on every trusted skill invocation.
 */
export function executedScriptPaths(
  analysis: CommandAnalysis,
  cwd: string,
): string[] {
  const out: string[] = [];
  for (let i = 0; i < analysis.segments.length; i++) {
    const base = analysis.effectiveCwds[i] ?? cwd;
    const stages = analysis.stageTexts?.[i]?.length ? analysis.stageTexts[i] : [analysis.segments[i]];
    for (const raw of stages) {
      const seg = raw.trim();
      if (!seg) continue;
      const p = identifyScriptFile(seg, base);
      if (p !== null && !out.includes(p)) out.push(p);
    }
  }
  return out;
}

/**
 * The local scripts a command executes, with their content: EVERY segment
 * (and every pipeline stage within a segment) that names an untrusted script
 * file, deduped by path in segment order. Empty for interpreter forms without
 * a resolvable file (`bash -c`, `python3 -`, `python3 -m x`, computed paths),
 * trusted skill scripts, and missing or non-regular files.
 *
 * It returns a list because a command can execute several scripts and the
 * judge has to see all of them: `python3 a.py && python3 b.py` analyses BOTH
 * paths (executedScriptPaths) while the first-match reader handed back only
 * a.py — b.py ran unjudged, and the floor cannot cover for it: it does not
 * mine a file script's body for paths (a body writing /etc/passwd analyses
 * `writePaths: []`, measured 2026-11-29).
 */
export function findExecutedScripts(
  analysis: CommandAnalysis,
  cwd: string,
): ExecutedScript[] {
  const out: ExecutedScript[] = [];
  for (let i = 0; i < analysis.segments.length; i++) {
    const base = analysis.effectiveCwds[i] ?? cwd;
    const stages = analysis.stageTexts?.[i]?.length ? analysis.stageTexts[i] : [analysis.segments[i]];
    for (const raw of stages) {
      const seg = raw.trim();
      if (!seg) continue;
      const p = scriptFilePathInSegment(seg, base);
      if (!p || out.some((s) => s.path === p)) continue;
      const s = readScriptFile(p);
      if (s) out.push(s);
    }
  }
  return out;
}

function readScriptFile(resolved: string): ExecutedScript | null {
  try {
    const stat = fs.statSync(resolved);
    if (!stat.isFile()) return null;
    // Full read (D11): the payload is write content — trimmed payloads made
    // the judge defer on safe long scripts.
    const content = fs.readFileSync(resolved, "utf-8");
    return { path: resolved, content };
  } catch {
    return null;
  }
}
