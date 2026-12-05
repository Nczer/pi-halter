import path from "node:path";
import type {PromptDecision, PromptData, BashPromptData, FilePromptData, ToolPromptData} from "../decide/types";

import { formatBashCommand, isTmuxCommand } from "./tmux-render";
import { dirGrantLabel, dirListBody, shortenHomePath } from "./path-display";
import { executedScriptPaths } from "../analysis/script-payload";
import { isUnresolvedMarker, shortenToken } from "../analysis/path-util";
import { isGlobUnverified, globUnverifiedToken } from "../analysis/credentials";
import type { ResolutionMap } from "../judge/path-resolver";

// ── Output types (match twoTierAlwaysPrompt's expected inputs) ──

export interface BuiltPrompt {
  title: string;
  /** The title is an operation CATEGORY (Bash / Write / Path / Bash + Path /
   *  Credential, optionally `⚠️`-prefixed; or a file prompt's bare action word)
   *  rather than a question or a location fact — the only kind a /dspa decline
   *  may replace. Titles that already carry a fact (`⚠️ Write outside cwd`,
   *  `Allow blender read this session?`, `⚠️ blender`) keep it. */
  genericTitle?: boolean;
  body: string;
  tier2Everything: { title: string; body: string };
  tier2Paths?: { title: string; body: string };
  tier2File?: { title: string; body: string };
  tier2Broader?: { title: string; body: string };
  includePathsOption: boolean;
  includeFileOption: boolean;
  includeBroaderOption: boolean;
  includeAlwaysOption: boolean;
  /** Labels for "Always" choices (e.g. "npm test *", "/path/*") */
  alwaysLabel: string;
  alwaysPathsLabel?: string;
  alwaysFileLabel?: string;
  /** Broader parent-directory alternatives for file prompts (1–3 levels up);
   *  pre-filtered — entries already covered by a standing session grant are
   *  dropped (re-granting a subset of a grant is noise, not a choice). */
  broaderPaths?: { label: string; dir: string }[];
  /** File prompt parent-hierarchy layout: outside-cwd (primary = the
   *  outside-dir grant) vs inside-cwd (primary = the file grant). */
  fileHierarchy?: "inside" | "outside";
  /** File prompt: the primary/path Always option's scope is already covered
   *  by a standing session grant — suppressed. */
  pathOptionCovered?: boolean;
  /** File prompt: the file option's scope is already covered — suppressed. */
  fileOptionCovered?: boolean;
  /** Whether the operation is a write (vs read) — used for accurate prompt text. */
  isWriteOp?: boolean;
  /** D10: bare package names of fetchable run forms in the command — tier-1
   *  offers a "Trust" option (session grant) when set. */
  trustPackages?: string[];
  /** D18: re-based bases the command writes that lack a write grant (from
   *  the dspa gate's writeOutside) — tier-1 offers a session WRITE grant
   *  for exactly these (sanitized: no root, no sentinels). Bash dspa
   *  fall-through only; empty elsewhere. */
  writeGrantDirs?: string[];
  /** A credential-class stop the operator can accredit: the one directory the
   *  gate will vouch for, read-only, for the rest of the session (from the
   *  dspa gate's `accreditDir`) — tier-1 offers the accreditation for exactly
   *  this dir. Absent when the stop has nothing dir-shaped to accredit (§4.2:
   *  an unspecifiable glob, a finding that cannot be named, a credential whose
   *  NAME is the secret). Set by the prompt flow, not the builders. */
  accreditDir?: string;
  /** Host-scoped egress trust: concrete non-loopback hostnames from a
   *  `network-egress` floor stop — tier-1 offers `Trust host: <hosts>`. */
  trustHosts?: string[];
  /** Operator-approvable script files (path + sha256) on a judge-declined
   *  bash prompt whose floor already passed — tier-1 offers
   *  `Approve script (until edited)`. */
  approveScripts?: Array<{ path: string; sha: string }>;
  /** Directories the "Always (paths)" option would grant — the concrete
   *  outside-cwd dirs plus any LLM-resolved token dirs (bash prompts only;
   *  empty elsewhere). The prompt flow grants EXACTLY these on that option. */
  pathGrantDirs: string[];
  /** The LLM-resolved token dirs included in pathGrantDirs (absent when the
   *  resolver ran nothing or found nothing) — persisted as confirmed
   *  resolutions when the user accepts a paths grant. */
  resolverDirs?: string[];
  /** T4 (content-classes): session-scoped consent prompt — single tier.
   *  The first prompt per kind per session IS the trust decision:
   *  `label` ("Allow <kind> this session") grants the kind, "No" blocks.
   *  No one-shot Yes, no tier-2. tier2Everything is unused when set. */
  sessionConsent?: { label: string };
}

/**
 * Short target label for PromptData — one shape, used by the /dspa and
 * /dspat widgets, their audit lines, and the /dspat disagreement stats.
 * (The decision log has its own request-shaped targetOf, which also covers
 * blocks; this is the prompt-shaped one.)
 */
export function pdTargetLabel(pd: PromptData): string {
  if (pd.type === "bash") return pd.command;
  if (pd.type === "file") return `${pd.action} ${pd.resolved}`;
  return `${pd.tool}/${pd.label}`;
}

/**
 * One-line "why did this prompt" summary (the useful half of PromptData).
 * Used by the decision log (decision-log.ts).
 */
/** Compact display form of a bash signature: collapses huge `K=V` env prefixes
 *  (`RUN=... COMBOS="A1|...|C2" OUT=... bash` → `RUN=… bash`) while keeping the
 *  program name intact. Display-only — grants still match the full signature. */
export function shortenSig(sig: string, max = 56): string {
  if (sig.length <= max) return sig;
  const parts = sig.split(/\s+/);
  let i = 0;
  while (i < parts.length - 1 && /^[A-Za-z_][A-Za-z0-9_]*=/.test(parts[i])) i++;
  if (i > 0) {
    const tail = parts.slice(i).join(" ");
    const envNames = parts.slice(0, i).map((p) => p.split("=")[0] + "=…").join(" ");
    const compact = `${envNames} ${tail}`;
    if (compact.length <= max) return compact;
    return `${tail.slice(0, Math.max(12, max - 8))} (+env)`;
  }
  return sig.slice(0, max - 1) + "…";
}

export function summarizePrompt(decision: PromptDecision): string {
  const p = decision.promptData;
  if (p.type === "tool") {
    return `tool ${p.gate}${p.consentKind ? ` (${p.consentKind})` : ""}`;
  }
  if (p.type === "bash") {
    const parts: string[] = [];
    if (p.credentialRule) parts.push(`credential ${p.credentialRule}`);
    if (p.riskSeverity) parts.push(`risk:${p.riskSeverity} ${p.riskReasons.join("; ")}`);
    if (p.hasUnsafePattern) parts.push("unsafe pattern");
    // (unlisted): command approval is required but no segment carries a
    // namable signature (e.g. a relative-path binary whose basename is
    // allowlisted — the prompt still fires on the unallowlisted first word).
    // Relative-path tools are named via their cwd-bound grant identity.
    if (p.needsCommandApproval) {
      const named = p.signatures.length > 0
        ? p.signatures.slice(0, 3).map((sig) => shortenSig(sig)).join(",")
        : (p.relativeToolIds?.length ? `${p.relativeToolIds.slice(0, 3).map(r => r.sig).join(",")} (unlisted)` : "(unlisted)");
      parts.push(`cmd ${named}`);
    }
    // G3 parity with buildBashPrompt: a write-role dir is its own trigger and
    // its own grant tier, so it is named as a write — a command allowlisted
    // for a write outside the base prompts on needsWriteApproval alone, and
    // `outsideDirs` (read role) is empty there, which used to degrade the
    // reason to `cmd …` or `unclassified` with the location gone.
    const writeDirs = (p.outsideWriteDirs ?? []).filter(d => d !== "/" && !d.startsWith("<"));
    if (p.needsPathApproval || p.needsWriteApproval) {
      // A dir granted write implies read, so it is named once, under writes.
      const readDirs = p.outsideDirs.filter(d => !writeDirs.includes(d));
      const dirs = readDirs.slice(0, 3).join(",");
      const writes = writeDirs.slice(0, 3).join(",");
      const unres = (p.unresolved ?? []).slice(0, 3).map(u => shortenToken(u.token)).join(",");
      const loc = [dirs && `outside ${dirs}`, writes && `write outside ${writes}`]
        .filter(Boolean).join("; ");
      if (loc && unres) parts.push(`${loc}; unresolved ${unres}`);
      else if (loc) parts.push(loc);
      else if (unres) parts.push(`unresolved ${unres}`);
    }
    return parts.join("; ") || "unclassified";
  }
  // p is a file prompt (bash/tool returned above)
  let s = p.isWriteOp ? "file write" : "file read";
  // outsideDir is the target's own parent (the grant-offer unit) — name
  // it as the location, not as the thing the file is outside of.
  if (p.outsideDir) s += ` outside cwd (${p.outsideDir})`;
  if (p.warnedRule) s += ` warn ${p.warnedRule}`;
  return s;
}

/**
 * Format a PromptDecision's structured data into title/body strings
 * for the two-tier prompt flow. All prompt wording lives here.
 */
/**
 * `resolutions` — token → runtime dirs from the path resolver (LLM) and/or
 * the gate's confirmed resolutions; `confirmedTokens` marks which of them
 * are user-confirmed (deterministic) rather than LLM-suggested — the body
 * labels them differently.
 */
export function buildPrompt(
  decision: PromptDecision,
  resolutions?: ResolutionMap,
  confirmedTokens?: Set<string>,
  /** A dir is "covered" when a standing session grant covers it at the tier
   *  this prompt needs — file prompts suppress covered Always options. */
  isCovered?: (dir: string, kind: "read" | "write") => boolean,
  /** D18: bases the dspa gate stopped for a write without grant (bash only). */
  writeGrantDirs?: string[],
  /** The manual read bar (`makeManualBar`): a dir inside it is a place halter
   *  may always read, so it is never rendered as the problem. Bash only. */
  inReadBar?: (p: string) => boolean,
  /** The judge's prose rides this prompt (/dspa with a verdict — D30): the
   *  shape-only risk lines drop out, it says the same in a sentence. Bash only. */
  underVerdict?: boolean,
): BuiltPrompt {
  const { promptData } = decision;

  switch (promptData.type) {
    case "bash":
      return buildBashPrompt(promptData, resolutions, confirmedTokens, writeGrantDirs, inReadBar, underVerdict);
    case "file":
      return buildFilePrompt(promptData, isCovered);
    case "tool":
      return buildToolPrompt(promptData);
  }
}

// ── Bash prompt ──

/**
 * Truncate a long multiline command to keep the prompt compact.
 * Shows first HEAD_LINES lines, ellipsis, last TAIL_LINES lines.
 * Full command is visible in chat history above the prompt.
 */
/**
 * Render risk reasons. Grouping is only for order and merging: [Pattern]
 * leads (the class reason — why this command prompts at all), then the
 * other source tags in first-seen order, untagged last; single-line
 * reasons of one group MERGE into one line ("recursive delete (-r/-R),
 * forced delete (-f)"), multi-line reasons keep their own block. The tags
 * themselves are NOT rendered — every reason names its own command/flag,
 * so the prefix is noise in the prompt (the tags stay in the stored
 * reasons, where the log and the rejection message use them).
 */
/**
 * D30: the risk lines that stay when the judge's prose is on the prompt. The
 * prose says in a sentence what the command does to what — `pipe operator`,
 * `output redirection`, `python (script execution)`, the archive and heredoc
 * forms restate it as tags, and a 6-line body of them buried the one fact the
 * prose cannot carry: how much gets removed, and where. So the KEEP list is
 * blast radius (deletion, whole-disk scan) and location (a repo, a root) — the
 * vocabulary is the analysis layer's own reason strings, pinned by test.
 *
 * `forced delete (-f)` is deliberately NOT kept (operator call, 2026-11-28).
 * It is not a no-op — `-f` removes 0444 files (git pack objects) that plain
 * `rm` declines, and silences a missing path — but it does not change what the
 * command is about, which is what this line is for.
 *
 * Everything else about the command stays available: the full reason set rides
 * the decision log, the tier-2 "always" warning, and `Explain` on a bare stop.
 */
const KEEP_UNDER_VERDICT = [
  "rm (any file deletion)",
  "recursive delete (-r/-R)",
  "rmdir/unlink/mv/cp (file modification)",
  "full filesystem scan", // prefix — the text names the root it scans
  "git location outside the working set", // prefix — names the repo
];

/** The reasons worth a line under the prose, in the caller's order, with
 *  redundant parenthetical descriptions stripped since the verdict already
 *  explains the command in prose. */
function visibleUnderVerdict(reasons: string[]): string[] {
  return reasons
    .filter((r) => {
      const text = r.replace(/^\[[A-Za-z/]+\]\s*/, "");
      return KEEP_UNDER_VERDICT.some((k) => text === k || text.startsWith(k));
    })
    .map((r) => r.replace(/ \((?:any file deletion|file modification)\)$/, ""));
}

function riskReasonLines(reasons: string[]): string[] {
  // The same signal reaches the prompt from more than one pass (two redirect
  // targets each report `shell output redirection (can overwrite files)`, once
  // per stage), and the analysis tags them differently, so group-level joining
  // cannot merge them: dedup on the raw string and on the rendered text.
  const uniq = [...new Set(reasons)];
  const groups: { tag: string; items: string[] }[] = [];
  const groupOf = (tag: string) => {
    let g = groups.find((x) => x.tag === tag);
    if (!g) { g = { tag, items: [] }; groups.push(g); }
    return g;
  };
  for (const r of uniq) {
    const m = /^\[([A-Za-z/]+)\]\s?/.exec(r);
    groupOf(m ? m[1] : "").items.push(r);
  }
  const ordered = [
    ...groups.filter((g) => g.tag === "Pattern"),
    ...groups.filter((g) => g.tag !== "Pattern" && g.tag !== ""),
    ...groups.filter((g) => g.tag === ""),
  ];
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const g of ordered) {
    const single = g.items.filter((r) => !r.includes("\n"));
    if (single.length) {
      const text = single.map((r) => r.replace(/^\[[A-Za-z/]+\]\s*/, "")).join(", ");
      if (seen.has(text)) continue;
      seen.add(text);
      lines.push(`· ${text}\n`);
    }
    for (const r of g.items.filter((x) => x.includes("\n"))) {
      const ls = r.split("\n");
      lines.push(`· ${ls[0].replace(/^\[[A-Za-z/]+\]\s*/, "")}\n` + ls.slice(1).map((l) => `  ${l}\n`).join(""));
    }
  }
  return lines;
}

function truncateLongCommand(command: string): string {
  const HEAD_LINES = 8;
  const TAIL_LINES = 4;
  const MAX_LINES = 20;

  const lines = command.split("\n");
  if (lines.length <= MAX_LINES) return command;

  const skipped = lines.length - HEAD_LINES - TAIL_LINES;
  return [
    ...lines.slice(0, HEAD_LINES),
    `  ... (+${skipped} more lines)`,
    ...lines.slice(-TAIL_LINES),
  ].join("\n");
}

function buildBashPrompt(
  data: BashPromptData,
  resolutions?: ResolutionMap,
  confirmedTokens?: Set<string>,
  /** D18: bases the dspa gate stopped for a write without grant. */
  writeGrantDirs?: string[],
  /** The manual read bar — see `buildPrompt`. */
  inReadBar?: (p: string) => boolean,
  /** The judge's prose rides this prompt — see `buildPrompt` (D30). */
  underVerdict?: boolean,
): BuiltPrompt {
  const { command, cwd, outsideDirs, segments, signatures,
          riskDangerous, riskSeverity, riskReasons, hasUnsafePattern,
          needsCommandApproval, needsPathApproval, nonAllowedSegmentIndices,
          credentialRule, relativeToolIds } = data;
  const unresolved = data.unresolved ?? [];
  // G3: the write-role dirs (analysis/write-roles). They are shown and granted
  // as WRITES — the read tier for the same dir is what let the write through.
  const writeDirs = (data.outsideWriteDirs ?? []).filter((d) => d !== "/" && !d.startsWith("<"));
  const needsWriteApproval = data.needsWriteApproval ?? false;
  const needsAnyPathApproval = needsPathApproval || needsWriteApproval;
  // A dir that is a write target is granted write (which implies read), so it
  // is named once, under writes — not repeated as a plain read dir.
  const readDirList = outsideDirs.filter((d) => !writeDirs.includes(d));
  // LLM/confirmed token dirs join the concrete outside dirs as grantable —
  // the "Always (paths)" option offers exactly this union (see
  // pathGrantDirs). Sanitized the same way: no root, no sentinels.
  const resolverDirs = [...new Set([...(resolutions?.values() ?? [])].flat())]
    .filter((d) => d !== "/" && !d.startsWith("<"))
    .sort();
  const nonAllowedSet = new Set(nonAllowedSegmentIndices);

  const hasBoth = needsCommandApproval && needsAnyPathApproval;
  const uniqueSigs = [...new Set(signatures)];
  // The root is never an Always grant (one click must not hand out the whole
  // disk): filter it from every dir tier. A root-only path prompt (find /)
  // then offers no dir tier at all instead of a dead "Read /*" button.
  // Marker dirs (<unresolved-…>) are never grantable either — a grant for a
  // sentinel can never match, and one for a token's static prefix would be
  // escapable (an unbound value could contain `..`).
  const grantableDirs = [...new Set([...readDirList, ...writeDirs])].filter((d) => d !== "/" && !d.startsWith("<"));
  const pathGrantDirs = [...new Set([...grantableDirs, ...resolverDirs])].sort();
  // Relative-path tool identities (../node_modules/.bin/tsc …) with the base
  // they resolve against. Deduped against uniqueSigs — a relative tool whose
  // basename is NOT allowlisted appears in both lists. Granted base-bound
  // (exact sig + this effective working dir only).
  const relToolIds = (relativeToolIds ?? []).filter(r => !uniqueSigs.includes(r.sig));

  // Compute prompt options from data
  const includePathsOption = hasBoth && pathGrantDirs.length > 0;
  // Fetchable run forms (npx tsc, uvx …) are granted by per-package trust,
  // not signature rules: their sigs drop out of the command tier, and the
  // prompt offers "Trust: <pkg> (session)" instead (deduped by package).
  const fetchableForms = data.fetchableForms ?? [];
  const fetchableSigSet = new Set(fetchableForms.map(f => f.sig));
  // Run forms no grant can cover: out of the command tier (the Always must not
  // promise a rule that will never match) and named in the body instead.
  const ungrantableRunForms = data.ungrantableRunForms ?? [];
  const ungrantableSigSet = new Set(ungrantableRunForms);
  const commandSigs = uniqueSigs.filter(s => !fetchableSigSet.has(s) && !ungrantableSigSet.has(s));
  const trustPackages = [...new Set(fetchableForms.map(f => f.pkg))].sort();
  const includeAlwaysOption = !hasUnsafePattern && !credentialRule && (commandSigs.length > 0 || pathGrantDirs.length > 0 || relToolIds.length > 0);
  const cmdBullets = [
    ...commandSigs.map(s => `  \u2022 ${s} *`),
    ...relToolIds.map(r => `  \u2022 ${r.sig} (this cwd)`),
  ].join("\n");

  // Title — reflect what triggered the prompt
  const titlePrefix = needsCommandApproval && needsAnyPathApproval
    ? "Bash + Path"
    : needsCommandApproval
    ? "Bash"
    : needsWriteApproval
    ? "Write"
    : needsPathApproval
    ? "Path"
    : credentialRule
    ? "Credential"
    : "Bash";
  const title = riskSeverity === "high"
    ? `\u26a0\ufe0f ${titlePrefix}`
    : titlePrefix;

  // Body — dense layout (the prompt dialog blocks the screen; every line
  // must earn its place). No re-listing of the command itself: the pending
  // tool call above the prompt carries it, and each prompt sits directly
  // under its own call, so the pairing is unambiguous. One `·` per signal —
  // the icon marks a line as a signal, it does not grade it (severity is in
  // the title, and the judge's own line carries the risk): outside dirs,
  // unresolved tokens (resolution inline), risk reasons, and the credential
  // note. `⚠️` stays on the two lines that are genuinely unresolved: a glob
  // that could not be verified, a credential pattern.
  let body = "";

  if (needsAnyPathApproval) {
    // A token the judge resolved into dirs that are ALL inside the read bar
    // already says where the command looked. That makes a bare marker
    // collapse in the READ list (`outside cwd: <unresolved-cwd>` — the dirname
    // every path under an unresolvable cd collapses to) a second row for that
    // same fact, so it drops. Markers with a path tail, and every marker on
    // the write side, still print: an unnamed WRITE location is a fact on its
    // own even when the reads are accounted for.
    const inBarDirs = (dirs: string[] | undefined): boolean =>
      !!inReadBar && !!dirs && dirs.length > 0 && dirs.every((d) => inReadBar(d));
    const readsAccountedFor = unresolved.some((u) => inBarDirs(resolutions?.get(u.token)));
    const shownReadDirs = readsAccountedFor
      ? readDirList.filter((d) => !(isUnresolvedMarker(d) && !d.includes("/")))
      : readDirList;
    if (shownReadDirs.length > 0) {
      body += `· outside cwd: ${dirListBody(shownReadDirs)}\n`;
    }
    // A dir the D18/D-h write stop already names is printed once: the
    // `Allow writes:` choice carries it, with its grant state on the record.
    const d18Named = new Set(writeGrantDirs ?? []);
    const writeLineDirs = writeDirs.filter((d) => !d18Named.has(d));
    if (writeLineDirs.length > 0) {
      body += `· writes outside cwd: ${dirListBody(writeLineDirs)}\n`;
    }
    // Symlink hops: a written token that resolves into an outside dir that
    // appears nowhere in the command text — render the chain so the dir
    // traces back to its token (mirrors the file prompt's symlinkHint).
    const hops = data.symlinkHops ?? [];
    for (const h of hops.slice(0, 3)) body += `· symlink: ${h.written} → ${shortenHomePath(h.resolved)}\n`;
    if (hops.length > 3) body += `· +${hops.length - 3} more symlinks\n`;
    for (const u of unresolved) {
      let line = `· unresolved: ${shortenToken(u.token)}`;
      if (u.reason === "base") line += ` (unknown cwd)`;
      const dirs = resolutions?.get(u.token);
      if (dirs && dirs.length > 0) {
        const source = confirmedTokens?.has(u.token) ? "confirmed" : "LLM";
        const shown = dirs.slice(0, 3).map(shortenHomePath).join(", ");
        line += ` → ${source}: ${shown}${dirs.length > 3 ? ` (+${dirs.length - 3})` : ""}`;
      }
      body += line + "\n";
    }
  }
  if (riskDangerous) {
    for (const line of riskReasonLines(underVerdict ? visibleUnderVerdict(riskReasons) : riskReasons)) body += line;
  }
  // Why a command keeps coming back: a value it needs (a selected package, a
  // dependency, an install source) is not a name yet, so no Always can cover
  // it (the sig itself shows `--with <unresolved>`).
  const UNGRANTABLE_MAX = 3;
  for (const sig of ungrantableRunForms.slice(0, UNGRANTABLE_MAX)) {
    body += `· ungrantable: ${sig} (runtime value)\n`;
  }
  if (ungrantableRunForms.length > UNGRANTABLE_MAX) {
    body += `· +${ungrantableRunForms.length - UNGRANTABLE_MAX} more ungrantable\n`;
  }

  // Segment breakdown — only tmux chains get one: their nesting is unreadable
  // raw. A plain chain's flagged segments are not re-listed; the pending call
  // above the prompt already shows them.
  if (segments.length > 1 && segments.some(isTmuxCommand)) {
    body += `${formatBashCommand(command, nonAllowedSet, segments)}\n`;
  }
  // Show executed local script(s) concisely so the operator immediately sees
  // which file the command runs (and that the judge reviewed).
  const execScripts = data.analysis ? executedScriptPaths(data.analysis, cwd) : [];
  if (execScripts.length > 0) {
    const shown = execScripts.slice(0, 2).map(shortenHomePath).join(", ");
    body += `· script: ${shown}${execScripts.length > 2 ? ` (+${execScripts.length - 2})` : ""}\n`;
  }
  if (credentialRule) {
    if (isGlobUnverified(credentialRule)) {
      body += `⚠️ unverified glob: ${globUnverifiedToken(credentialRule)}\n`;
    } else {
      body += `⚠️ credential: ${credentialRule}\n`;
    }
  }
  body = body.trimEnd();

  // Tier 2 — "always (everything)" confirmation (dense, same as the body)
  const dangerWarning = riskDangerous
    ? "\n" + riskReasonLines(riskReasons).join("")
    : "";
  const pathBullets = pathGrantDirs.map(d => `  \u2022 ${shortenHomePath(d)}/*${writeDirs.includes(d) ? " (write)" : ""}`).join("\n");
  const tier2Everything = hasBoth
    ? {
        title: `Confirm Always Allow`,
        body: `Auto-allow this session:\n${cmdBullets}${pathGrantDirs.length ? `\n${pathBullets}` : ""}${dangerWarning}`,
      }
    : needsAnyPathApproval
    ? {
        title: `Confirm Always Allow`,
        body: `Auto-allow ${writeDirs.length > 0 ? "read + write" : "read"} this session:\n${pathBullets}`,
      }
    : {
        title: `Confirm Always Allow`,
        body: `Auto-allow this session:\n${cmdBullets}${dangerWarning}`,
      };

  // Tier 2 — "always (paths only)" confirmation
  const tier2Paths = hasBoth && pathGrantDirs.length > 0
    ? {
        title: `Confirm Always (paths only)`,
        body: `Auto-allow ${writeDirs.length > 0 ? "read + write" : "read"} this session (command still prompts):\n${pathBullets}`,
      }
    : undefined;

  // Dir tiers read as one summary, not a wall of `dir/*` entries: a dir that
  // is already covered by a listed parent is dropped, and a set hanging under
  // one location is named once ("6 dirs under X/ +2 more"). Display-only —
  // pathGrantDirs still carries every dir, and tier-2 lists them all.
  const alwaysLabel = (needsCommandApproval && (commandSigs.length > 0 || relToolIds.length > 0))
    ? [...commandSigs.map(s => shortenSig(s) + " *"), ...relToolIds.map(r => shortenSig(r.sig) + " (this cwd)")].join(", ")
    : (needsAnyPathApproval ? dirGrantLabel(pathGrantDirs, writeDirs) : "");
  const alwaysPathsLabel = hasBoth && pathGrantDirs.length > 0
    ? dirGrantLabel(pathGrantDirs, writeDirs)
    : undefined;

  return { title, genericTitle: true, body, tier2Everything, tier2Paths, includePathsOption, includeFileOption: false, includeBroaderOption: false, includeAlwaysOption, alwaysLabel, alwaysPathsLabel, pathGrantDirs, trustPackages: trustPackages.length > 0 ? trustPackages : undefined, resolverDirs: resolverDirs.length > 0 ? resolverDirs : undefined, writeGrantDirs: writeGrantDirs && writeGrantDirs.length > 0 ? writeGrantDirs : undefined };
}

// ── File prompt ──

function buildFilePrompt(
  data: FilePromptData,
  isCovered?: (dir: string, kind: "read" | "write") => boolean,
): BuiltPrompt {
  const { action, filePath, resolved, cwd, outsideDir, isWriteOp, warnedRule, symlinkHint, exists } = data;
  const insideCwd = outsideDir === null;
  // Coverage is asked at the tier THIS prompt needs: a WRITE prompt is not
  // covered by a standing READ grant on the same dir — that grant is exactly
  // why the prompt still fires (decide/file-policy.ts checks the write tier).
  // Asking the read tier suppressed the dir/file tiers and left only the
  // umbrella, one level up (3.40.1).
  const covered = (d: string) => (isCovered ? isCovered(d, isWriteOp ? "write" : "read") : false);
  const symlinkLine = symlinkHint ? `\n· symlink: ${symlinkHint}` : "";
  const warnLine = warnedRule ? `\n⚠️ credential: ${warnedRule}` : "";
  const existsNote = exists && action === "Write"
    ? `\n· overwrites existing file`
    : "";
  const displayPath = shortenHomePath(filePath);
  const displayResolved = shortenHomePath(resolved);

  if (insideCwd) {
    const scopeNote = isWriteOp
      ? `Auto-allow ${action.toLowerCase()} (and read) on this file this session:`
      : `Auto-allow read on this file this session:`;
    const dirScope = isWriteOp
      ? `Auto-allow ${action.toLowerCase()} (and read) this session:`
      : `Auto-allow read this session:`;
    const fileName = resolved.split("/").pop() || resolved;
    const parentDir = path.dirname(resolved);
    // Compute broader parent directories: immediate parent then up to 3 levels
    // above. The root is never an option (a file directly under / would
    // otherwise offer "Always (broader): /").
    const broaderPaths: { label: string; dir: string }[] = [];
    // Immediate parent is the file's containing directory
    if (parentDir !== "/") {
      broaderPaths.push({
        label: `${action} ${shortenHomePath(parentDir)}/*`,
        dir: parentDir,
      });
    }
    // Additional levels above the parent
    let cur = parentDir;
    for (let i = 0; i < 3; i++) {
      const parent = path.dirname(cur);
      if (parent === cur) break; // hit root
      if (parent === "/") break; // never offer a grant of the root
      cur = parent;
      broaderPaths.push({
        label: `${action} ${shortenHomePath(cur)}/*`,
        dir: cur,
      });
    }
    // Coverage: an Always option whose scope a standing session grant already
    // covers is suppressed (re-granting a subset of a grant is noise, not a
    // choice). broaderPaths is pre-filtered so the layout's [0]/umbrella math
    // follows the surviving list.
    const kept = broaderPaths.filter((b) => !covered(b.dir));
    return {
      title: action,
      genericTitle: true,
      // Bare path: the title names the action and the parenthetical flags
      // carry the warnings. `Path:` + a second line said the same thing.
      body: `${displayPath}${warnLine}${symlinkLine}${existsNote}`,
      tier2Everything: {
        title: `Confirm Always Allow`,
        body: `${scopeNote}\n  ${displayResolved}`,
      },
      tier2Broader: kept.length > 0 ? {
        title: `Confirm Always Allow`,
        body: `${dirScope}\n  ${shortenHomePath(kept[0].dir)}/*`,
      } : undefined,
      includePathsOption: false,
      includeFileOption: false,
      includeBroaderOption: kept.length > 0,
      includeAlwaysOption: true,
      alwaysLabel: `${action} ${fileName}`,
      fileHierarchy: "inside",
      fileOptionCovered: covered(parentDir),
      broaderPaths: kept.length > 0 ? kept : undefined,
      pathGrantDirs: [],
    };
  }

  const scope = isWriteOp
    ? `Auto-allow ${action.toLowerCase()} (and read) this session:`
    : `Auto-allow read this session:`;
  // A file directly under / has no grantable directory (the root is never
  // granted): the primary label is the file, matching the sanitized rule.
  const tier2Label = outsideDir === "/"
    ? `${isWriteOp ? action : "Read"} ${resolved.split("/").pop() || resolved}`
    : `${isWriteOp ? action : "Read"} ${shortenHomePath(outsideDir)}/*`;
  const fileName = resolved.split("/").pop() || resolved;
  const fileScope = isWriteOp
    ? `Auto-allow ${action.toLowerCase()} (and read) on this file this session:`
    : `Auto-allow read on this file this session:`;

  // Broader paths: parents of outsideDir (1–3 levels above). The root is
  // never an option — an /etc file prompt used to offer "Always (broader): /
  //" (write the whole disk with one click).
  const broaderPaths: { label: string; dir: string }[] = [];
  let cur = outsideDir;
  for (let i = 0; i < 3; i++) {
    const parent = path.dirname(cur);
    if (parent === cur) break; // hit root
    if (parent === "/") break; // never offer a grant of the root
    cur = parent;
    broaderPaths.push({
      label: `${action} ${shortenHomePath(cur)}/*`,
      dir: cur,
    });
  }

  const outsideDirGlob = outsideDir === "/" ? displayResolved : `${shortenHomePath(outsideDir)}/*`;

  // Coverage — same rule as the inside branch: a standing session grant that
  // already covers a scope suppresses the Always option for it. The umbrella
  // keeps offering genuinely new (uncovered) parent scopes.
  const kept = broaderPaths.filter((b) => !covered(b.dir));

  return {
    title: `\u26a0\ufe0f ${action} outside cwd`,
    // The title already says "outside cwd"; repeating it on the path line (and
    // the `Path:` label above it) was the same fact three times in a dialog
    // that blocks the screen. The path alone is the missing part.
    body: `${displayPath}${warnLine}${symlinkLine}${existsNote}`,
    tier2Everything: {
      title: `Confirm Always Allow`,
      body: `${scope}\n  ${outsideDirGlob}`,
    },
    tier2File: {
      title: `Confirm Always Allow`,
      body: `${fileScope}\n  ${displayResolved}`,
    },
    includePathsOption: false,
    includeFileOption: true,
    includeBroaderOption: kept.length > 0,
    includeAlwaysOption: true,
    alwaysLabel: tier2Label,
    alwaysFileLabel: `${action} ${fileName}`,
    fileHierarchy: "outside",
    pathOptionCovered: covered(outsideDir),
    fileOptionCovered: covered(path.dirname(resolved)),
    broaderPaths: kept.length > 0 ? kept : undefined,
    pathGrantDirs: [],
  };
}

// ── Tool prompt (plugin-gated tool calls) ────────────────────────────

/**
 * Prompt for a gated tool call (ToolPromptData). Grant scope per gate:
 *  - consent → T4 session-scoped trust prompt (single tier): "Allow
 *    <kind> this session" IS the kind grant, "No" blocks. The prompt flow
 *    appends the model line (the trust decision is about the model);
 *  - egress  → standard layout: one-shot Yes + "Always" for the kind
 *    (the no-prompts/no-judge override, T1), tier-2 confirms;
 *  - exec / file → the WHOLE tool (`<tool>:*`) — the tier-2 confirmation
 *    names the code-execution risk explicitly.
 */
function buildToolPrompt(data: ToolPromptData): BuiltPrompt {
  const { tool, label, gate, note } = data;

  if (gate === "consent") {
    let body = `${label} (${data.consentKind})`;
    // The plugin's WHY (which notebook, which unknown) rides under the label
    // and above the payload: the consent stop is the one prompt whose reason
    // is not visible in the arguments, and the judge packet already shows it
    // (`context:`) — withholding it from the operator made an exempt-tree
    // write look arbitrary (joplin `edit`, 2026-11-18).
    if (note) body += `\n\u2139\ufe0f ${note}`;
    const args = data.argsPreview ? capPreview(stripBraces(data.argsPreview)) : "";
    if (args) body += `\nArguments:\n${indentBlock(args)}`;
    return {
      title: `Allow ${tool} ${data.consentKind} this session?`,
      body,
      // Unused — the session-consent prompt is single tier (T4).
      tier2Everything: { title: `Confirm Always Allow`, body: "" },
      includePathsOption: false,
      includeFileOption: false,
      includeBroaderOption: false,
      includeAlwaysOption: false,
      alwaysLabel: `${tool} (${data.consentKind})`,
      pathGrantDirs: [],
      sessionConsent: { label: `Allow ${data.consentKind} this session` },
    };
  }

  if (gate === "egress") {
    let body = label;
    const args = data.argsPreview ? capPreview(stripBraces(data.argsPreview)) : "";
    if (args) body += `\nArguments:\n${indentBlock(args)}`;
    body += `\n⚠️ ${note ?? "Data egress — the arguments leave the machine."}`;
    return {
      title: `⚠️ ${tool} (egress)`,
      body,
      tier2Everything: {
        title: `Confirm Always Allow`,
        body: `"Always" will auto-allow ${data.consentKind} actions of ${tool} for the ENTIRE SESSION — no prompts, no judge.\n\nOther ${tool} actions still prompt.`,
      },
      includePathsOption: false,
      includeFileOption: false,
      includeBroaderOption: false,
      includeAlwaysOption: true,
      alwaysLabel: `${tool} (${data.consentKind})`,
      pathGrantDirs: [],
    };
  }

  // exec / file — Always grants the whole tool.
  let body = label;
  if (gate === "exec") {
    if (data.script) body += `\nScript:\n${indentBlock(truncateLongCommand(data.script))}`;
    const args = data.argsPreview ? capPreview(stripBraces(data.argsPreview)) : "";
    if (args) body += `\nArguments:\n${indentBlock(args)}`;
    body += `\n\u26a0\ufe0f ${note ?? "Executes code in an external tool."}`;
  } else {
    const target = data.resolved ?? "(unresolved)";
    // Suffix on the path line — the dir is the path prefix (no separate
    // line; see buildFilePrompt's note).
    const outside = data.outsideDir ? ` \u26a0\ufe0f outside cwd` : "";
    const existsNote = data.exists
      ? `\n\u2139\ufe0f file exists — the tool will overwrite it`
      : "";
    body += `\n${target}${outside}${existsNote}`;
    if (note) body += `\n\u26a0\ufe0f ${note}`;
  }

  return {
    title: `\u26a0\ufe0f ${tool}`,
    body,
    tier2Everything: {
      title: `Confirm Always Allow`,
      body: `"Always" will auto-allow ALL actions of ${tool} this session — including code execution.`,
    },
    includePathsOption: false,
    includeFileOption: false,
    includeBroaderOption: false,
    includeAlwaysOption: true,
    alwaysLabel: `${tool}:*`,
    pathGrantDirs: [],
  };
}

/**
 * Indent each non-empty line of a nested payload block (Arguments / Script)
 * by 2 spaces. The block is the dialog's only multi-line content that is not
 * an operator-facing sentence; flush-left, its continuation rows read as
 * further bullets of the prompt (wrapToWidth has no hanging indent). Empty
 * lines stay empty — no trailing whitespace on a blank row.
 */
function indentBlock(text: string): string {
  return text
    .split("\n")
    .map((l) => (l ? `  ${l}` : l))
    .join("\n");
}

/** Strip outer JSON braces from an args preview (cleaner inline look). */
function stripBraces(preview: string): string {
  const inner = preview.replace(/^\{\n/, "").replace(/\n\}$/, "").trimEnd();
  return inner && inner !== "{}" ? inner : "";
}

/** A preview line's ceiling, and the whole preview's (chars, codepoints).
 *  A plugin caps its OWN payload shape; the dialog's size is the renderer's
 *  problem — a joplin `edit` diff of 15 paragraph-lines is 2.6k chars the
 *  operator scrolls through to decide one write (measured 2026-11-18). */
const PREVIEW_LINE_CHARS = 90;
const PREVIEW_CHARS = 800;

/**
 * Cap a tool call's args preview for a prompt: clip every line, then keep the
 * HEAD and the TAIL of the preview (a diff's new content is often at the end,
 * its subject at the top, so a middle cut costs the least). Unicode-safe.
 * The PROMPT only — the judge packet (judge/packet.ts) sends the plugin's
 * `argsPreview` untrimmed, so the two-stage review still sees every byte.
 */
function capPreview(preview: string): string {
  const lines = preview.split("\n").map((l) => {
    const cps = [...l];
    return cps.length > PREVIEW_LINE_CHARS ? cps.slice(0, PREVIEW_LINE_CHARS - 1).join("") + "\u2026" : l;
  });
  const full = lines.join("\n");
  if (full.length <= PREVIEW_CHARS) return full;

  const headBudget = Math.floor(PREVIEW_CHARS * 0.7);
  const tailBudget = PREVIEW_CHARS - headBudget;
  // A clipped line is at most PREVIEW_LINE_CHARS, so both loops always take
  // at least one line — no degenerate all-tail or all-head case.
  const head: string[] = [];
  let used = 0;
  for (const l of lines) {
    if (used + l.length + 1 > headBudget) break;
    head.push(l);
    used += l.length + 1;
  }
  const tail: string[] = [];
  let tailUsed = 0;
  for (let i = lines.length - 1; i >= head.length; i--) {
    if (tailUsed + lines[i].length + 1 > tailBudget) break;
    tail.unshift(lines[i]);
    tailUsed += lines[i].length + 1;
  }
  const dropped = lines.length - head.length - tail.length;
  const elided = full.length - used - tailUsed;
  return [...head, `\u2026 (+${dropped} lines, ${elided} chars elided)`, ...tail].join("\n");
}

