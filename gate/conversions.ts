/**
 * dspa conversions — the two D3/D11 auto-allow → prompt probes (docs/
 * dspa-redesign.md). A manual auto-allow means the LOCATION/command form
 * is trusted; under /dspa the CONTENT of reviewable operations is still
 * judged (two stages, same policy as a prompt). The conversion re-shapes
 * the auto-allow into the manual-shaped prompt so the shared dspa block
 * in gate() handles gate → judge → auto-allow / prompt-with-verdict
 * uniformly.
 *
 * Session grants convert too (D3): the grant trusts the LOCATION, the
 * content is still judged. Every manual write auto-allow (project .pi
 * paths, session-granted dirs/files, static config paths) becomes a judged
 * prompt; in-cwd writes need no probe — they prompt in manual already and
 * take the normal dspa prompt → judge path.
 *
 * Payload-less commands, reads, and non-dspa modes are never converted.
 * Judge off/invalid → no conversion (the manual auto-allow stands — dspa
 * never adds a prompt on its own; a runtime judge failure still falls
 * toward the prompt, D6).
 */
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type {Decision, PermissionRequest} from "../decide/types";
import { analyzeCommand } from "../analysis/command-analysis";
import { synthesizeManualBashPrompt } from "../decide/bash-rules";
import { findExecutedScripts } from "../analysis/script-payload";
import { judgeStatus } from "../judge/verdict";
import { isDspaActive } from "../modes/dspa-mode";
import { isUnderCwd } from "../analysis/path-analysis";
import { readJudgeInCwdWrites } from "../halter-settings";
import { gateDecide } from "./gate";
import type { Store } from "./store";

/**
 * Run both dspa content-judgment probes over a manual auto-allow:
 *
 *  1. D3 file-write probe: a WRITE that manual mode would auto-allow is
 *     re-decided with judgeWriteAutoAllows — every manual write auto-allow
 *     converts to a prompt, session grants included (the grant trusts the
 *     location, the content is judged, D3; reads are never judged).
 *  2. D11 bash conversion: an auto-allow that runs a reviewable script
 *     payload (granted interpreter execution) is judged — the grant
 *     trusts the command form, the content is still reviewed. The
 *     deterministic floor is moot on a manual auto-allow: it already
 *     passed every danger check (canBeAutoAllowed, credential paths,
 *     network, D10 trust).
 *
 * Returns the (possibly converted) decision.
 */
/**
 * True when the D3 file-write probe would run — i.e. a manual (or
 * session-granted) WRITE auto-allow is about to be re-decided into a judged
 * prompt. A handler that has to prepare judge input for that prompt asks here:
 * the condition is the probe's, and re-deriving it elsewhere is how the
 * converted prompt ends up reviewing a context-free fragment instead of the
 * after-edit view the prompt path already builds (a write into a granted dir
 * is an auto-allow, so the view-building next to the prompt case never ran).
 */
export function dspaWriteProbeActive(ctx: ExtensionContext): boolean {
  return isDspaActive() && ctx.hasUI && judgeStatus(ctx).state === "ok";
}

export async function applyDspaConversions(
  request: PermissionRequest,
  decision: Decision,
  store: Store,
  ctx: ExtensionContext,
): Promise<Decision> {
  if (decision.kind !== "auto-allow") return decision;
  // Explicit per-call sandbox bypass in /dspa: always surface a human prompt
  // (never silently auto-allow on the host), even for commands that manual
  // mode would auto-allow or when the judge is off.
  if (request.type === "bash" && request.bypassSandbox && isDspaActive() && ctx.hasUI) {
    const analysis = decision.analysis ?? (await analyzeCommand(request.command, request.cwd));
    const synthetic = synthesizeManualBashPrompt(request, store, analysis);
    if (synthetic?.kind === "prompt") return synthetic;
  }
  if (!dspaWriteProbeActive(ctx)) {
    return decision;
  }
  // D3: file-write probe (skipped for in-cwd writes when judgeInCwdWrites is false).
  if (request.type === "file" && request.toolName !== "read") {
    const skipInCwd = !readJudgeInCwdWrites() && request.resolvedPath && isUnderCwd(request.resolvedPath, request.cwd);
    if (!skipInCwd) {
      const probed = await gateDecide(request, store, ctx, { judgeWriteAutoAllows: true });
      if (probed.kind === "prompt") return probed;
    }
  }
  // D11: bash script-payload conversion.
  if (request.type === "bash") {
    const analysis = decision.analysis;
    if (analysis && findExecutedScripts(analysis, request.cwd).length > 0) {
      const synthetic = synthesizeManualBashPrompt(request, store, analysis);
      if (synthetic?.kind === "prompt") return synthetic;
    }
  }
  return decision;
}
