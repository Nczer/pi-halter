import path from "node:path";
import type { ExtensionContext, Theme } from "@earendil-works/pi-coding-agent";
import { truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";
import {
  combineCommonPaths,
  filterSubPaths,
  shortenHomePath,
} from "./path-display";
import { store } from "../gate/store";
import { isDspActive } from "../modes/dsp-mode";
import { isDspaActive, isD4Degraded, getDspaStats, getDspaJudgingStage } from "../modes/dspa-mode";
import { isDspatActive, getDspatStats, getDspatJudgingStage } from "../modes/dspat-mode";
import {judgeStatus} from "../judge/verdict";

// Path display helpers (sub-path dedup, ~-shortening, sibling combining,
// dir-list summaries) live in ui/path-display.ts — shared with the bash prompt.


/** Group command signature variants for compact display (e.g. "git(-am, -m)" or "ls(-a)"). */
export function groupCommandVariants(items: string[]): string[] {
  const groups = new Map<string, Set<string>>();
  for (const sig of items) {
    const [cmd, ...flags] = sig.split(/\s+/);
    const group = groups.get(cmd) ?? new Set();
    group.add(flags.join(" "));
    groups.set(cmd, group);
  }
  const result: string[] = [];
  for (const [cmd, flags] of groups) {
    const nonEmpty = [...flags].filter(f => f).sort();
    const hasNoFlags = flags.has("");
    if (nonEmpty.length === 0) {
      result.push(cmd);
    } else if (hasNoFlags) {
      // bare cmd subsumes all variants
      result.push(`${cmd}(*)`);
    } else if (nonEmpty.length === 1) {
      result.push(`${cmd}(${nonEmpty[0]})`);
    } else {
      result.push(`${cmd}(${nonEmpty.join(", ")})`);
    }
  }
  return result;
}

// ── Status rendering ──

/**
 * One session-rules line: `· R/W: … · R: … · R intent: … · R cred: … · Bash: … ·
 * Pkg: … · Cwd: … · Tools: …` — every grant category on ONE row (same style as the
 * other bottom-bar lines), in safety-priority order (the write boundary first,
 * learned read grants after the clicked ones).
 * Each category caps its items (paths 3, commands 5, cwd 2, tools 3) with a
 * `…+N` tail; when the line outgrows the width, whole low-priority segments
 * drop behind one `…+N` marker (N = hidden categories). The widget is thus
 * bounded: one rules line no matter how many grants exist.
 */
export function renderRulesLine(
  width: number,
  theme: Pick<Theme, "fg">,
  segments: { label: string; text: string }[],
): string | null {
  if (segments.length === 0) return null;
  const n = segments.length;
  const styled = segments.map(
    (seg) => theme.fg("muted", `${seg.label}: `) + theme.fg("dim", seg.text),
  );
  // Drop whole lowest-priority segments until the FULL line (leading `· `,
  // separators and the `…+N` marker included) fits the width.
  for (let keep = n; keep >= 1; keep--) {
    const hidden = n - keep;
    const line =
      theme.fg("muted", "· ") +
      styled.slice(0, keep).join(" · ") +
      (hidden > 0 ? theme.fg("dim", ` · …+${hidden}`) : "");
    if (visibleWidth(line) <= width) return line;
  }
  // Even one segment overflows — return it anyway; the caller's final
  // truncateToWidth applies.
  return theme.fg("muted", "· ") + styled[0] + (n > 1 ? theme.fg("dim", ` · …+${n - 1}`) : "");
}

/** Plain item list capped at `cap` with a `…+N` tail. */
function capList(items: string[], cap: number): string {
  const shown = items.slice(0, cap);
  const tail = items.length > cap ? ` …+${items.length - cap}` : "";
  return shown.join(" ") + tail;
}

/** Path list for the rules line: sorted (stable display order), capped, then
 *  sibling-combined for width; overflow rides a `…+N` tail. */
function displayPaths(paths: string[], cap: number): string {
  const sorted = [...paths].sort();
  const shown = sorted.slice(0, cap);
  const tail = sorted.length > cap ? ` …+${sorted.length - cap}` : "";
  return combineCommonPaths(shown) + tail;
}

/**
 * The single bounded halter status string, set via ctx.ui.setStatus(
 * "halter", …). With the footer extension (separate ext) it gets its own
 * line above the meta line; without it (pi's default footer) it renders on
 * pi's extension-status line, key-sorted with the others. The budget is
 * FIXED — setStatus has no width parameter — so the string trims itself:
 *
 *   ⚠ DSP                                       (DSP active — alone, rules hidden)
 *   » DSPA: 79a 3g 2r                           (DSPA: session-health counts,
 *   » DSPA (Other-9B): 3a                        non-zero only, in stop-source
 *   » DSPA                                       order: a auto-allowed, g floor stop,
 *   » DSPA: 3a — judging stage 2…                r judge reject, c declined, d defer;
 *   » DSPA (judge off)                           judge disabled: the mode can only prompt
 *   ◎ DSPAT: 3/4 agreed                          bare name pre-first-op, like ◎ DSPAT.
 *   · R/W: … · R: … · R intent: … · R cred: …    The model tag shows only when the
 *   · Pkg: … · Cwd: … · Tools: …                 judge model differs from the session
 *                                                 model. The in-flight judging stage
 *                                                 rides the mode line inline (the
 *                                                 widget's indicator, restored). The
 *                                                 rule segments ride the remaining
 *                                                 budget, dropping whole low-priority
 *                                                 segments behind …+N.)
 *
 * Dropped vs. the former widget (live in the prompts/toasts, not the
 * overview line): "last: <target>", the DSPAT description and last
 * disagreement.
 */
/**
 * Generous on purpose: halter owns its own footer line, and BOTH footers
 * (this ext's and pi's default) truncate it to the real terminal width.
 * The budget only decides which rule segments drop behind …+N — it is the
 * width a status is assumed to be read in.
 */
const STATUS_BUDGET = 120; // visible chars, terminal-independent

// Legacy-widget cleanup ran once per module instance: setWidget(undefined)
// rebuilds pi's widget containers AND requests a render, so it must not run
// on every status update. /reload re-imports the module → fresh flag → the
// old build's widgets are cleared again exactly when they could be stale.
let legacyWidgetsCleared = false;

export function updateStatus(ctx: ExtensionContext): void {
  if (!ctx.hasUI) return;
  const theme = ctx.ui.theme;
  const bashItems = [...store.listAllowedBash()];
  const readPathItems = filterSubPaths([...store.listAllowedReadPaths()]);
  const writePathItems = filterSubPaths([...store.listAllowedWritePaths()]);
  // (§8 3.42 build notes): intent-learned read dirs get their OWN segment — the operator
  // must be able to tell a grant they clicked from one a verdict recorded, and
  // /halter-forget clears only the latter.
  const learnedDirItems = filterSubPaths([...store.listLearnedReadDirs()]);
  const readDirItems = filterSubPaths(
    [...store.listAllowedReadDirs()].filter((d) => !store.isLearnedReadDir(d)),
  );
  // Credential accreditations (docs/dspa-credential-vouch.md): their own
  // segment, NOT merged into "R" and NOT hidden behind it. A dir usually sits
  // in both — the accreditation click carries a read grant (V-d) — and the two
  // lines mean different things: "I may read here" vs "credential-named
  // material here is mine". The operator must see the second one, because it is
  // the only segment that says a floor is open.
  const accreditedDirItems = filterSubPaths([...store.listAccreditedDirs()]);
  const writeDirItems = filterSubPaths([...store.listAllowedWriteDirs()]);
  const pkgItems = [...store.listTrustedPackages()];
  const hostItems = [...store.listTrustedHosts()];
  const scriptItems = [...store.listApprovedScriptShas().keys()].map((p) => path.basename(p));
  const toolGrantItems = [...store.listToolGrants()];
  const cwdItems = store
    .listAllowedBashCwds()
    .map(({ sig, cwd }) => `${sig} @ ${cwd}`);

  // Merge dirs + paths; since write implies read, R/W paths don't also appear in R
  const allReadPaths = filterSubPaths([...readDirItems, ...readPathItems]);
  const allWritePaths = filterSubPaths([...writeDirItems, ...writePathItems]);
  const readOnlyPaths = allReadPaths.filter(p => !allWritePaths.some(wp => p === wp || p.startsWith(wp + "/")));
  const learnedReadPaths = learnedDirItems.filter(
    p => !allWritePaths.some(wp => p === wp || p.startsWith(wp + "/")),
  );

  const hasSessionRules =
    bashItems.length > 0 ||
    readOnlyPaths.length > 0 ||
    learnedReadPaths.length > 0 ||
    accreditedDirItems.length > 0 ||
    allWritePaths.length > 0 ||
    cwdItems.length > 0 ||
    pkgItems.length > 0 ||
    hostItems.length > 0 ||
    scriptItems.length > 0 ||
    toolGrantItems.length > 0;

  // Legacy widget ids (pre-status migration, incl. the pre-merge per-mode
  // ids): clear them once per module instance so a same-process /reload from
  // an old build cannot leave stale widgets where the status line now lives
  // (see the legacyWidgetsCleared flag above for why this is gated).
  if (!legacyWidgetsCleared) {
    legacyWidgetsCleared = true;
    ctx.ui.setWidget("halter", undefined);
    ctx.ui.setWidget("dsp-warning", undefined);
    ctx.ui.setWidget("dspa", undefined);
    ctx.ui.setWidget("dspat", undefined);
  }

  if (isDspActive()) {
    // DSP bypasses the whole gate — the session rules are noise, so the
    // warning stands alone.
    ctx.ui.setStatus("halter", theme.fg("error", theme.bold("⚠ DSP")));
    return;
  }

  // Judge-mode main: hidden only while the judge is invalid (the prompt
  // body carries the "⚠️ Judge invalid" line there). judgeStatus is a live
  // read (settings + session model), so a model switch is picked up on the
  // next status update. The modes are mutually exclusive (index.ts), so
  // if/else — one line can carry one main.
  const judgeState = judgeStatus(ctx).state;
  const judgeOk = judgeState !== "invalid";
  let main = "";
  if (isDspaActive() && judgeOk) {
    const s = getDspaStats();
    // `»` is a text-default glyph (monochrome in every terminal) — the mode
    // follows the DSP style: no color emoji, all-caps name. The judge model
    // tag only when it is NOT the session model (the stats line already
    // names that one): `» DSPA:` bare, or `» DSPA (Other-9B):`.
    const sessionRef = ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : null;
    // One parenthetical, both tags: the judge model when it is NOT the session
    // model, and `judge off` while /dspa is on with the judge disabled — with
    // no verdict to weigh, the mode can only prompt, and a bare `» DSPA` reads
    // as if it could auto-allow.
    const tags: string[] = [];
    if (isD4Degraded()) tags.push("degraded");
    if (judgeState === "off") tags.push("judge off");
    if (s.model !== null && s.model !== sessionRef) tags.push(s.model.split("/").pop() ?? s.model);
    const tagTail = tags.length > 0 ? ` (${tags.join(" · ")})` : "";
    // Session health as compact counts (only non-zero), in stop-source
    // order: a = auto-allowed, g = floor stop, r = judge REJECT,
    // c = approve-but-above-authority (declined), d = DEFER/no verdict.
    const counts: string[] = [];
    if (s.autoAllowed > 0) counts.push(`${s.autoAllowed}a`);
    if (s.gate > 0) counts.push(`${s.gate}g`);
    if (s.deny > 0) counts.push(`${s.deny}r`);
    if (s.declined > 0) counts.push(`${s.declined}c`);
    if (s.defer > 0) counts.push(`${s.defer}d`);
    // Bare name pre-first-op (like "◎ DSPAT") — what DSPA is lives in /dspa;
    // the counts appear as they happen.
    const body = counts.length > 0 ? `: ${counts.join(" ")}` : "";
    // The in-flight judging stage, inline on the mode line — the widget's
    // indicator, restored on the status line (setDspaJudging refreshes the
    // status at every transition).
    const judgingStage = getDspaJudgingStage();
    const judgingTail =
      judgingStage === 2 ? " — judging +ctx…"
      : judgingStage === 1 ? " — judging…"
      : "";
    main = theme.fg("accent", theme.bold(`» DSPA${tagTail}${body}${judgingTail}`));
  } else if (isDspatActive() && judgeOk) {
    const s = getDspatStats();
    // Agreement counter only — updateStatus re-runs after every recorded
    // outcome, so live. The judging tail works the same as the DSPA line.
    const judgingStage = getDspatJudgingStage();
    const judgingTail =
      judgingStage === 2 ? " — judging +ctx…"
      : judgingStage === 1 ? " — judging…"
      : "";
    main = theme.fg(
      "accent",
      theme.bold((s.total > 0 ? `◎ DSPAT: ${s.agreed}/${s.total} agreed` : "◎ DSPAT") + judgingTail),
    );
  }

  if (hasSessionRules) {
    // One segment per grant category, safety-priority order (the write
    // boundary first, cosmetic tool grants last). Paths are ~-shortened
    // and sibling-combined for display; command sigs keep their grouping.
    const segments: { label: string; text: string }[] = [];
    if (allWritePaths.length > 0) {
      segments.push({ label: "R/W", text: displayPaths(allWritePaths.map(shortenHomePath), 3) });
    }
    if (readOnlyPaths.length > 0) {
      segments.push({ label: "R", text: displayPaths(readOnlyPaths.map(shortenHomePath), 3) });
    }
    if (learnedReadPaths.length > 0) {
      // "R intent" = read dirs the dspa intent pass recorded for this session
      // (docs/dspa-intent-floor.md §8 3.42 build notes); /halter-forget drops them.
      segments.push({ label: "R intent", text: displayPaths(learnedReadPaths.map(shortenHomePath), 3) });
    }
    if (accreditedDirItems.length > 0) {
      // "R cred" = dirs the operator accredited for credential-named material
      // this session (docs/dspa-credential-vouch.md); /halter-forget drops them.
      segments.push({ label: "R cred", text: displayPaths(accreditedDirItems.map(shortenHomePath), 3) });
    }
    if (bashItems.length > 0) {
      segments.push({ label: "Bash", text: capList(groupCommandVariants(bashItems), 5) });
    }
    if (pkgItems.length > 0) {
      // D10: trusted packages (fetchable run forms — npx/uvx/dlx …)
      segments.push({ label: "Pkg", text: capList(pkgItems, 5) });
    }
    if (hostItems.length > 0) {
      // Trusted egress hosts (session)
      segments.push({ label: "Host", text: capList(hostItems, 4) });
    }
    if (scriptItems.length > 0) {
      // Operator-approved script hashes (session, until edited)
      segments.push({ label: "Script", text: capList(scriptItems, 3) });
    }
    if (cwdItems.length > 0) {
      // Cwd-bound bash grants (relative-path tools): shown with the cwd
      // they bind to, since the same sig is a different grant elsewhere.
      segments.push({ label: "Cwd", text: capList(cwdItems.map(shortenHomePath), 2) });
    }
    if (toolGrantItems.length > 0) {
      // Tool-plugin grants: `blender` (whole tool) or `blender:kind:read`.
      segments.push({ label: "Tools", text: capList(toolGrantItems, 3) });
    }

    const remaining = STATUS_BUDGET - visibleWidth(main) - (main !== "" ? 1 : 0);
    if (remaining >= 8) {
      const ruleLine = renderRulesLine(remaining, theme, segments);
      if (ruleLine) {
        // renderRulesLine fits `remaining` except in the single-segment
        // overflow case — cap that here so the whole status stays bounded.
        const fitted =
          visibleWidth(ruleLine) <= remaining ? ruleLine : truncateToWidth(ruleLine, remaining, "…");
        main += (main !== "" ? " " : "") + fitted;
      }
    }
  }

  if (main === "") {
    ctx.ui.setStatus("halter", undefined);
  } else {
    ctx.ui.setStatus("halter", main);
  }
}
