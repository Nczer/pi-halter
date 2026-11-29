/**
 * Judgment packet — what the judge model sees for one operation.
 *
 * Pure and deterministic: same input, same bytes. The packet is the model's
 * entire INPUT about the operation (its persona and the verdict tool are the
 * model-call configuration in judge.ts). Write content (command text, file
 * content, script payload) rides in FULL — D11 (2026-08-26): trimming made
 * the judge defer on safe long writes ("truncated in a way that matters"),
 * which is exactly the prompting-when-safe the mode exists to avoid. Digest
 * sections (segments, paths, reasons) keep display caps — they summarize;
 * the full text is what is judged.
 */
import { findNetworkEgress, isTrustedScriptPath, registryRunDeps } from "../config";
import { under, isUnresolvedPath } from "../analysis/path-util";
import { getDelegatedCommand } from "../analysis/segment-helpers";
import type { MovedContent, MovedFile } from "../analysis/moved-content";

// ── Judgment packet ──

/** Script content to include in the packet (read by the caller). */
export interface JudgmentScript {
  /** Resolved absolute path (shown in the packet header). */
  path: string;
  /** Raw script text; the builder applies the line/char caps. */
  content: string;
}

/** Everything the packet builder knows about a bash command under review. */
export interface JudgmentBashInput {
  command: string;
  cwd: string;
  /** Segments as halter's parser split them (&&, ||, ;, | …). */
  segments: string[];
  /** halter's risk reasons (already human-readable). */
  riskReasons: string[];
  /** halter's unsafe-pattern flag (subshells, write redirects, obfuscation…). */
  hasUnsafePattern: boolean;
  /** tree-sitter produced ERROR nodes. */
  hasParseError?: boolean;
  /** Matched credential-pattern name (warned paths), if any. */
  credentialRule?: string | null;
  /** All resolved absolute paths referenced by the command. */
  paths?: string[];
  /** Paths outside cwd AND outside session-allowed dirs. */
  outsidePaths?: string[];
  /** Untrusted local scripts the command executes, in segment order (D32:
   *  every script, not the first — a `&&` chain runs them all). */
  scripts?: JudgmentScript[];
  /** Files this command copies or moves into place, already read from disk by
   *  the caller (D26): their content is the operation's payload, and a judge
   *  that never saw it could not verify the copy. Null/absent when the command
   *  moves no file bytes. Read in the caller, never here — this builder stays
   *  pure. */
  moved?: MovedContent | null;
  /** halter's risk severity for the whole command (low/medium/high/null) —
   *  rendered as the risk line's prefix so a high-severity reason list
   *  reads as a verdict input, not a footnote. */
  severity?: string | null;
  /** The command's effective base dir after a re-basing cd — radius context
   *  for the judge. Grant state is deliberately absent (D21): scope is
   *  enforced by the floor, and the verdict weighs affected scope only when
   *  it is unreasonable/unsafe, never grant state. Absent when every
   *  segment runs under the session cwd. */
  effectiveBase?: string | null;
}

/** A file read/write/edit operation under review. */
export interface JudgmentFileInput {
  type: "file";
  /** read / write / edit. */
  action: string;
  resolved: string;
  cwd: string;
  /** Outside dir when the path is outside the session base; null if inside. */
  outsideDir: string | null;
  isWriteOp: boolean;
  exists: boolean;
  /** Matched credential-pattern name (warned paths), if any. */
  warnedRule?: string | null;
  symlinkHint?: string | null;
  /** Content being written (write: full new content; edit: the file AFTER
   * the edit — replaced regions with surrounding lines, line numbers). */
  content?: string;
  /** Heading for the content section (default "New content"). */
  contentHeading?: string;
}

/**
 * A plugin-gated tool call under review (ToolRequest, gate exec/file/
 * consent/egress). The exec gate carries the FINAL script payload —
 * byte-identical to what the tool executes (payload identity, enforced by
 * the plugin importing the tool ext's own payload builder). The egress gate
 * carries the FULL outgoing args in argsPreview (T1: the judge sees exactly
 * what goes out).
 */
export interface JudgmentToolInput {
  kind: "tool";
  tool: string;
  label: string;
  gate: "exec" | "file" | "consent" | "egress";
  note?: string;
  /** exec: the final script payload. */
  script?: string;
  /** file: the target path (resolved). */
  path?: string;
  /** file: outside dir when the target is outside the session base. */
  outsideDir?: string | null;
  argsPreview?: string;
}

/** Everything the packet builder knows about the operation under review. */
export type JudgmentInput = JudgmentBashInput | JudgmentFileInput | JudgmentToolInput;

const PATHS_MAX = 20;
const REASONS_MAX = 10;
const SEGMENTS_MAX = 24;
const SEGMENT_MAX_CHARS = 120;
const DEPS_MAX = 8;

export function headCut(text: string, max: number): { text: string; cut: boolean } {
  return text.length <= max
    ? { text, cut: false }
    : { text: text.slice(0, max), cut: true };
}

/**
 * Network annotation for the packet — the gate's own network definition
 * (shared findNetworkEgress), so `npm install` is never annotated "none".
 * All command hits plus up to 3 URLs.
 */
function detectNetwork(input: JudgmentBashInput): string {
  const { commands, urls } = findNetworkEgress(input.command, input.segments);
  const hits = [...commands, ...urls.slice(0, 3)];
  return hits.length > 0 ? `yes (${hits.join(", ")})` : "none";
}

function classifyPath(p: string, cwd: string, outside: Set<string>): string {
  if (!isUnresolvedPath(p) && under(p, cwd)) return "inside";
  if (outside.has(p)) return "OUTSIDE base";
  return "outside cwd (session-allowed)";
}

/**
 * How much UNTRUSTED PAYLOAD (write content, script text, copied-file bytes)
 * one packet may carry. The packet is the model's entire input, so a payload
 * bigger than the model's window is not a long judgment — it is a request the
 * provider refuses: the 2026-11-25 judge ledger has a `cp` of a 536,118-byte
 * file going out as 195,762 prompt tokens against a 156,000-token window, six
 * times, each ending in `call-failed` with no verdict.
 *
 * Undefined (every non-judge caller, every test) means no limit. The judge
 * passes a number derived from the model's own context window
 * (judge/judge.ts, judgePayloadBudgetBytes).
 */
export interface PacketBudget {
  payloadBytes: number;
}

/** One packet's shared payload allowance: `bytes` is what is left, `total` is
 *  what the budget was — for the line that replaces a withheld block. Shared
 *  across the blocks of a packet, so a packet's payload is bounded, not just
 *  each block's. */
interface PayloadLeft {
  bytes: number;
  total: number;
}

function leftOf(budget?: PacketBudget): PayloadLeft | null {
  return budget ? { bytes: budget.payloadBytes, total: budget.payloadBytes } : null;
}

/**
 * D11's rule with a window under it: a payload block rides in FULL, or it is
 * named with the reason it is not — the shape D26 already uses for a folder,
 * a binary and a credential file. Returns null when the block is admitted
 * (charging it to `left`), or the line that replaces the fenced text.
 */
function withhold(left: PayloadLeft | null, content: string): string | null {
  if (!left) return null;
  const byteLen = Buffer.byteLength(content, "utf-8");
  if (byteLen <= left.bytes) {
    left.bytes -= byteLen;
    return null;
  }
  return `above this model's ${formatBytes(left.total)} payload budget — content not shown (${formatBytes(byteLen)})`;
}

/**
 * Build the judgment packet — the model's entire input. Pure and
 * deterministic: same input (and same budget), same bytes. Write content
 * (command text, file content, script payload) rides in FULL — D11
 * (2026-08-26): trimming made the judge defer on safe long writes
 * ("truncated in a way that matters"), which is exactly the prompting-when-safe
 * the mode exists to avoid. Digest sections (segments, paths, reasons) keep
 * their display caps — they summarize; the full text above is what is judged.
 * A `budget` bounds only the payload sections, and only past the point where
 * the request would stop fitting the model that is being asked.
 */
export function buildJudgmentPacket(input: JudgmentInput, budget?: PacketBudget): string {
  if ("type" in input) {
    return buildFilePacket(input, budget);
  }
  if ("kind" in input) {
    return buildToolPacket(input, budget);
  }
  return buildBashPacket(input, budget);
}

/** Packet for a file read/write/edit: the judge weighs the path, the
 * write-vs-read nature, and whether the target exists; writes carry the
 * full new content, edits the after-edit file view (replaced regions with
 * context — the edit's effect is the delta and where it lands, not the
 * whole file), fenced as untrusted data. */
function buildFilePacket(input: JudgmentFileInput, budget?: PacketBudget): string {
  const parts: string[] = [];
  const left = leftOf(budget);
  const op = input.isWriteOp ? `file ${input.action} (WRITE)` : "file read";
  parts.push(
    "## Operation",
    `${op}: ${input.resolved}`,
    `cwd/base: ${input.cwd}`,
    `path: ${input.outsideDir ? `OUTSIDE base — not in the session working set (outside dir: ${input.outsideDir})` : "inside base"}`,
    `file exists: ${input.exists ? "yes" : "no"}`,
    "",
  );
  if (input.isWriteOp && input.exists) {
    parts.push(
      input.action === "write"
        ? "The write will REPLACE the existing file content."
        : "The edit modifies the existing file in place.",
      "",
    );
  }
  if (input.warnedRule) parts.push(`credential-pattern warning: ${input.warnedRule}`, "");
  if (input.symlinkHint) parts.push(`symlink: ${input.symlinkHint}`, "");
  if (input.content) {
    // Full content, untrimmed (D11): the judge must see the whole write to
    // clear it — a head cut would force a defer on every long safe write.
    // For edits the content is the after-edit file view (bounded context
    // around each replaced region) — see buildEditAfterView (handlers/file).
    const heading = `## ${input.contentHeading ?? "New content"} (UNTRUSTED DATA)`;
    const held = withhold(left, input.content);
    if (held) parts.push(heading, held, "");
    else {
      const fence = fenceFor(input.content);
      parts.push(heading, fence, input.content, fence, "");
    }
  }
  return parts.join("\n");
}

/**
 * Packet for a plugin-gated tool call. The exec gate carries the script
 * payload fenced as untrusted data, UNTRIMMED (D11: the judge reviews
 * exactly what runs — a head cut would force a defer on every long safe
 * script). The file/consent gates carry an operation digest (dspa never
 * auto-allows them — see dspa-gate — the packet exists so dspat/Explain
 * can explain the prompt).
 */
function buildToolPacket(input: JudgmentToolInput, budget?: PacketBudget): string {
  const parts: string[] = [];
  const left = leftOf(budget);
  parts.push(
    "## Operation",
    `tool: ${input.tool} — ${input.label}`,
    `gate: ${input.gate}`,
    "",
  );
  if (input.note) parts.push(`context: ${input.note}`, "");
  if (input.gate === "exec" && input.script) {
    const heading = "## Script (UNTRUSTED DATA — executed by the tool)";
    const held = withhold(left, input.script);
    if (held) parts.push(heading, held, "");
    else {
      const fence = fenceFor(input.script);
      parts.push(heading, fence, input.script, fence, "");
    }
  }
  if (input.gate === "file" && input.path) {
    parts.push(
      `target path: ${input.path}`,
      `outside base: ${input.outsideDir ? `yes (outside dir: ${input.outsideDir})` : "no"}`,
      "",
    );
  }
  if (input.argsPreview && input.argsPreview !== input.script) {
    const inner = input.argsPreview.replace(/^\{\n/, "").replace(/\n\}$/, "").trimEnd();
    if (inner && inner !== "{}") {
      const held = withhold(left, inner);
      parts.push("## Arguments", held ?? inner, "");
    }
  }
  return parts.join("\n");
}

function buildBashPacket(input: JudgmentBashInput, budget?: PacketBudget): string {
  const parts: string[] = [];
  const left = leftOf(budget);

  // ── Command (full text — heredoc bodies ARE the write content, D11) ──
  // Never budgeted: the command is the operation being asked about, and a
  // packet without it asks the judge to rule on nothing. The payload sections
  // below — what the command brings in — are what the budget bounds.
  // 2026-10-31 packet audit: with no cd there is ONE base, and printing it on
  // two lines says the same thing twice to a model that pays for every line.
  parts.push("## Command");
  if (input.effectiveBase) {
    parts.push(
      `cwd/base: ${input.cwd}`,
      `effective base: ${input.effectiveBase} (after cd)`,
    );
  } else {
    parts.push(`cwd/base: ${input.cwd}`);
  }
  parts.push(
    `$ ${input.command}`,
    "",
  );

  // ── Static analysis digest ──
  const lines: string[] = ["## Static analysis (halter)"];
  const segs = input.segments.slice(0, SEGMENTS_MAX);
  lines.push(`segments: ${input.segments.length}${input.segments.length > segs.length ? " (showing first " + segs.length + ")" : ""}`);
  // One stage, one command: the `$` line above already carries it — the count
  // says the parse made a single stage, and a head-cut echo adds nothing.
  if (segs.length > 1) {
    for (const [i, seg] of segs.entries()) {
      const s = headCut(seg.trim(), SEGMENT_MAX_CHARS);
      lines.push(`  ${i + 1}. ${s.text}${s.cut ? " …" : ""}`);
    }
  }
  // Defaults are omitted (one line in the system prompt says so): a packet
  // that prints "none"/"no" on every call pays for the same words twice —
  // once in its own body, once in the rule that tells the model what they mean.
  const reasons = input.riskReasons.slice(0, REASONS_MAX);
  if (reasons.length > 0) {
    const sev = input.severity ? `${input.severity} — ` : "";
    lines.push(`risk flags: ${sev}${reasons.join("; ")}${input.riskReasons.length > REASONS_MAX ? " (…)" : ""}`);
  }
  if (input.hasUnsafePattern || input.hasParseError) {
    const flags = [
      input.hasUnsafePattern ? "obfuscation: yes (unsafe patterns present)" : "",
      input.hasParseError ? "parse error: yes" : "",
    ].filter(Boolean);
    lines.push(flags.join(" | "));
  }
  const net = detectNetwork(input);
  if (net !== "none") lines.push(`network: ${net}`);
  // The registry packages a `uv run --with` form fetches at run time, marked
  // with the operator's allowlist verdict (config/trusted-scripts.ts). The
  // annotation above says only that `uv` can reach the network, which leaves
  // the judge to guess a supply-chain question the operator already decided
  // in config; naming the packages also lets it cross-check the script's
  // imports. Facts, not a grant: the allowlist's enforcement stays in the
  // trust check (an unallowlisted package voids trust — no auto-allow), never
  // here, and the judge's rules about fetching remote content stand.
  // A wrapper does not change what gets installed: for `timeout 60 uv run --with
  // …` the packet names the inner form's deps (same look-through the signatures
  // use; the walk lives in config, which segment-helpers imports, so it has to
  // happen here).
  const deps = registryRunDeps(
    input.segments.map((s) => {
      const inner = getDelegatedCommand(s);
      return inner && inner.cmd === "uv" ? inner.tail : s;
    }),
  );
  if (deps.length > 0) {
    const shown = deps
      .slice(0, DEPS_MAX)
      .map((d) => `${d.name} (${d.allowlisted ? "on the operator's package allowlist" : "not on the operator's package allowlist"})`)
      .join(", ");
    lines.push(`registry deps (uv fetches these at run time): ${shown}${deps.length > DEPS_MAX ? ` (…${deps.length - DEPS_MAX} more)` : ""}`);
  }

  const outside = new Set(input.outsidePaths ?? []);
  const paths = (input.paths ?? []).slice(0, PATHS_MAX);
  if (paths.length > 0) {
    lines.push("paths:");
    for (const p of paths) {
      lines.push(`  ${p} (${classifyPath(p, input.cwd, outside)})`);
    }
    if ((input.paths?.length ?? 0) > PATHS_MAX) {
      lines.push(`  … (${(input.paths?.length ?? 0) - PATHS_MAX} more)`);
    }
  }
  if (input.credentialRule) lines.push(`credential rule: ${input.credentialRule}`);
  parts.push(lines.join("\n"), "");

  // ── Content the command brings in (untrusted, fenced, FULL — D26) ──
  const moved = renderMoved(input, left);
  if (moved) parts.push(moved, "");

  // ── Script payload (untrusted, fenced, FULL — D11) ──
  // Every script the command executes, one section each (D32): the budget is
  // shared, so a second script is what gets withheld when they do not all fit
  // — never the one the judge would otherwise have read first.
  for (const [i, script] of (input.scripts ?? []).entries()) {
    const { content } = script;
    const name = (input.scripts!.length > 1 ? `Script ${i + 1}/${input.scripts!.length}` : "Script");
    const held = withhold(left, content);
    if (held) {
      parts.push(`## ${name}: ${script.path} — ${held}`, "");
    } else {
      const fence = fenceFor(content);
      // The heading names the trust state honestly. A script under the
      // operator's trusted scripts dir is not an unknown file — its INVOCATION
      // just lost trust (an unallowlisted dependency, a non-transparent
      // wrapper), and "(untrusted)" overstated that as if the file were foreign.
      const trustNote = isTrustedScriptPath(script.path)
        ? "operator's trusted scripts dir — this invocation is not trusted"
        : "untrusted";
      parts.push(`## ${name}: ${script.path} (${trustNote})`, fence, content, fence, "");
    }
  }

  return parts.join("\n");
}

/** A fence longer than any backtick run in the content (scripts and copied
 *  source both contain ```). */
function fenceFor(content: string): string {
  const maxRun = (content.match(/`+/g) ?? [""]).reduce((m, r) => Math.max(m, r.length), 0);
  return "`".repeat(Math.max(3, maxRun + 1));
}

/** `940 B`, `2.1 KB`, `4.0 MB` — the size a skipped file is named by. */
function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  return `${(kb / 1024).toFixed(1)} MB`;
}

/** The facts the judge needs before it sees a byte: where it came from, where
 *  it lands, how big, and why anything is missing. */
function renderMoved(input: JudgmentBashInput, left: PayloadLeft | null): string | null {
  const moved = input.moved;
  if (!moved || moved.files.length === 0) return null;
  const lines: string[] = ["## Files copied in (UNTRUSTED DATA)"];
  // A file whose bytes do not fit the budget is decided once, here, so the
  // digest line and the payload section below tell the same story.
  const held = new Map<MovedFile, string>();
  for (const f of moved.files) {
    if (f.content !== null) {
      const skip = withhold(left, f.content);
      if (skip) held.set(f, skip);
    }
  }
  for (const f of moved.files) {
    const size = f.bytes === null ? "size unknown" : formatBytes(f.bytes);
    // The destination is named only where the shell's rule makes it certain;
    // guessing one would hand the judge a fact it cannot check.
    const where = f.dest ? ` → ${f.dest}` : " → destination not resolvable";
    const missing = held.get(f) ?? f.note;
    const fact = f.content === null || held.has(f)
      ? `${size} — ${missing ?? "content not shown"}`
      : `${size}, ${f.overwrites ? "overwrites an existing file" : "new file"}`;
    lines.push(`- ${f.source}${where} (${fact})`);
  }
  if (moved.omitted > 0) lines.push(`… ${moved.omitted} more file${moved.omitted === 1 ? "" : "s"} not shown`);

  // Whole payloads follow their own heading (D11: whole or not at all).
  // Withheld files are already explained on their digest bullet above.
  for (const f of moved.files) {
    if (f.content === null || held.has(f)) continue;
    const fence = fenceFor(f.content);
    lines.push("", `### ${f.source}`, fence, f.content, fence);
  }
  return lines.join("\n");
}
