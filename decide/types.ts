/**
 * Core decision types — the shared vocabulary of halter's decision layer.
 *
 * Request types (what a gated call is), decision types (what the gate
 * resolved it to), and prompt data (what the prompt shows and what
 * "Always" would grant). Pure types: no runtime code.
 */
import type { CommandAnalysis } from "../analysis/command-analysis";
import type { PathHop } from "../analysis/bash-parser";

export type { Store, AllowRules } from "../gate/store";

/**
 * L3 (docs/dspa-credential-vouch.md §7): which floor stopped this, in ONE
 * machine-readable word. Every stop already spelled itself in prose — in the
 * gate's `reason` and again in the ledger's `dspa` tag — so counting a class
 * meant a hand-written regex per field. The slug is the class; the prose stays
 * in `reason` / `stopDetail` (decomposing those sentences further is L4, filed).
 *
 * Gate stops name the bar (`credential-pattern` … `tool-consent`); judge stops
 * name what the judge did (`judge-declined`, `judge-failed`,
 * `judge-unauthorized` — the verdict approved but sat above the stage's risk
 * authority, so it could not auto-allow). A gate slug is set at the stop site
 * (`DspaGateResult.stopClass`, required by the type); a judge slug comes from
 * the fall-through (`gate/fallthrough.ts`, dspaStopClass).
 */
export type StopClass =
  | "credential-pattern"
  | "unverifiable-glob"
  | "outside-base"
  | "write-outside-base"
  | "network-egress"
  | "full-fs-scan"
  | "untrusted-package"
  | "unvetted-option"
  | "delete-scale"
  | "absolute-bar"
  | "dangerous"
  | "tool-consent"
  | "sandbox-bypass"
  | "judge-declined"
  | "judge-failed"
  | "judge-unauthorized";

// ── Request types (discriminated union) ──

export interface BashRequest {
  type: "bash";
  command: string;
  cwd: string;
  /** Tool call id from pi's `tool_call` event — used to hand off OS-sandbox
   *  execution plans to the wrapped `bash` tool without mutating `command`. */
  toolCallId?: string;
  /** True when the agent explicitly requested unsandboxed host execution for
   *  this single call (e.g. retrying after a sandbox restriction error).
   *  Skips the OS sandbox fast-path and always prompts the user. */
  bypassSandbox?: boolean;
}

export interface FileRequest {
  type: "file";
  toolName: "read" | "write" | "edit";
  filePath: string;
  cwd: string;
  /** Pre-resolved path to avoid redundant fs.realpathSync calls. */
  resolvedPath?: string;
  /**
   * Content being written (write: full new content; edit: newText blocks
   * joined with "\u2026"). Absent for read. Carried for the judge only —
   * never shown in the human prompt.
   */
  content?: string;
  /** Heading for the judge packet's content section (an edit carries the
   *  after-edit file view, not raw new content). Set on the REQUEST, not just
   *  on a prompt decision: the D3 write probe re-decides this same request
   *  (gate/conversions), and a view left on the first decision never reaches
   *  the prompt that probe produces. */
  contentHeading?: string;
}

export type PermissionRequest = BashRequest | FileRequest | ToolRequest;

/**
 * A call to a gated tool ext (one that ships a <ext>/halter plugin).
 * The plugin (plugins/types.ts) classifies the call; the core routes the
 * `gate` kind: exec → script pipeline (judge/dspa), file → path prompt,
 * consent → per-kind session consent.
 */
export interface ToolRequest {
  type: "tool";
  /** Tool ext name — equals the plugin name and the ext directory name. */
  tool: string;
  /** Short operation label (usually the action name). */
  label: string;
  gate: "exec" | "file" | "consent" | "egress";
  cwd: string;
  /** exec: the FINAL script payload — byte-identical to what will run. */
  script?: string;
  /** file: the target path. */
  path?: string;
  /** consent/egress: the kind — grant scope `<tool>:kind:<k>` (e.g. "web"). */
  consentKind?: string;
  /** Human-readable argument preview for the prompt. */
  argsPreview?: string;
  /** Context line, e.g. "Runs Python inside a running Blender instance". */
  note?: string;
}

// ── Decision types (discriminated union) ──

/** Command was auto-allowed — proceed without prompting. */
interface AutoAllowDecision {
  kind: "auto-allow";
  /** Set when /dspa auto-allowed (audit trail: which model approved). */
  reason?: string;
  /** D11: the analysis a bash auto-allow was made from — the dspa content
   *  review (granted script executions) reuses it instead of re-parsing. */
  analysis?: CommandAnalysis;
}

/** Command must be blocked — no prompt shown. */
interface BlockDecision {
  kind: "block";
  reason: string;
}

/** Command requires user confirmation. */
export interface PromptDecision {
  kind: "prompt";
  /** Structured data for the PromptBuilder to format into title/body. */
  promptData: PromptData;
}

export type Decision = AutoAllowDecision | BlockDecision | PromptDecision;

// ── Prompt data (discriminated union, mirrors request types) ──

export interface BashPromptData {
  type: "bash";
  command: string;
  cwd: string;
  outsideDirs: string[];
  segments: string[];
  signatures: string[];
  /**
   * Signatures of relative-path tool segments with the EFFECTIVE base they
   * resolve against (the working dir the path pipeline checks them under).
   * The regular promptSignatures filter drops these when their basename is
   * allowlisted, so the rule generator and the prompt use this list to
   * offer/store base-bound grants. Segments under an unresolvable base are
   * omitted (their grants fail closed — the prompt already demands path
   * approval for them).
   */
  relativeToolIds: Array<{ sig: string; base: string }>;
  /** Indices of segments whose signature is NOT in the static allowlist. */
  nonAllowedSegmentIndices: number[];
  riskDangerous: boolean;
  riskSeverity: "high" | "medium" | null;
  riskReasons: string[];
  /** Patterns that block auto-allow (subshells, write redirects, obfuscation) — excludes display-only risks like pipes. */
  hasUnsafePattern: boolean;
  /** Matched credential pattern, if any (e.g. ".env", ".aws"). Prevents auto-allow. */
  credentialRule: string | null;
  needsCommandApproval: boolean;
  needsPathApproval: boolean;
  /**
   * Write-role operands (analysis/write-roles) outside cwd ∪ the config write
   * dirs ∪ the session's WRITE grants (G3), as directories, for display and
   * for the Always tier. A READ grant never covers one of these. Set by every
   * real decision (PromptFallbackRule); absent on hand-constructed PromptData.
   */
  outsideWriteDirs?: string[];
  /** The prompt is (partly) forced by such a write target. */
  needsWriteApproval?: boolean;
  /**
   * Opaque references the analysis could not statically bind (the prompt
   * lists them; they force path approval via their markers but are never
   * part of an Always grant). Absent on hand-constructed PromptData.
   */
  unresolved?: Array<{ token: string; reason: "var" | "base" }>;
  /**
   * Symlink hops behind the outside dirs: literal tokens whose realpath
   * differs from the written form. The prompt renders `written → resolved`
   * lines under the outside-cwd line, so a dir that appears nowhere in the
   * command text traces back to its token (e.g. ~/.local/bin/Joplin →
   * /mnt/…/Joplin-….appimage). Absent on hand-constructed PromptData.
   */
  symlinkHops?: PathHop[];
  /**
   * Fetchable run-form segments (npx tsc, uvx tsc, bunx …) whose packages are
   * NOT yet session-trusted, with the segment signature and bare package name
   * — ONE entry per untrusted package (`npx -p a -p b cmd` yields two, both
   * have to be trusted for the form to auto-allow). Package trust is the grant
   * for these forms: their signatures are excluded from the command tier and
   * its rules, and the prompt offers "Trust: <pkg> (session)" (deduped by
   * package across run forms). A form whose selected package is not a name yet
   * (`npx -p "$PKG"`) has no entry — see ungrantableRunForms. Absent on
   * hand-constructed PromptData.
   */
  fetchableForms?: Array<{ sig: string; pkg: string }>;
  /**
   * Signatures of run-form segments NO command-tier grant can cover — a value
   * the shell decides at run time (`--with "$PKG"`, `--project "$D"`,
   * `npx -p "$PKG"`, an unquoted glob) or a path value whose working directory
   * is not statically known. Such sigs are excluded from the command tier and
   * its rules (a grant keyed on `$PKG` is a grant keyed on whatever `PKG`
   * becomes), and the prompt says so instead of offering an Always that does
   * nothing. Absent on hand-constructed PromptData.
   */
  ungrantableRunForms?: string[];
  /**
   * The single analysis this decision was made from. Downstream consumers
   * (the /dspa hard gate, the judge packet) use it instead of re-parsing,
   * so they see exactly the analysis the decision was based on — one
   * tree-sitter parse per tool call, no divergence from store mutations
   * between passes. Absent only for hand-constructed PromptData (tests,
   * future synthetic sources); consumers fall back to re-analyzing.
   */
  analysis?: CommandAnalysis;
}

export interface FilePromptData {
  type: "file";
  action: string;
  filePath: string;
  resolved: string;
  cwd: string;
  outsideDir: string | null; // null if inside cwd
  isWriteOp: boolean;
  warnedRule: string | null; // credential warning (prompt, not block)
  symlinkHint: string | null; // e.g. "/home/user/data → /mnt/storage"
  /** Whether the target file already exists on disk. */
  exists: boolean;
  /** Content being written (write/edit) — judge input only, not shown in the human prompt. */
  content?: string;
  /** Heading for the packet's content section (edits carry the after-edit
   * file view, not raw new content). */
  contentHeading?: string;
}

/**
 * Prompt data for a gated tool call (ToolRequest, resolved). `file`-gated
 * calls carry the resolved path facts (the prompt warns on outside-cwd).
 */
export interface ToolPromptData {
  type: "tool";
  tool: string;
  label: string;
  gate: "exec" | "file" | "consent" | "egress";
  script?: string;
  argsPreview?: string;
  consentKind?: string;
  note?: string;
  // file gate only:
  resolved?: string;
  outsideDir?: string | null;
  exists?: boolean;
}

export type PromptData = BashPromptData | FilePromptData | ToolPromptData;

// ── Decision options ──

/**
 * Pure decision function. Given a permission request and the current store
 * state, returns a decision: auto-allow, block, or prompt.
 *
 * UI-agnostic — always returns "prompt" when human judgment is needed,
 * regardless of whether a UI is available. The handler adapts.
 */
export interface DecideOptions {
  /**
   * D3/D11 (docs/dspa-redesign.md, dspa mode only): a file WRITE that manual
   * mode would auto-allow (session-granted dir or file, config-allowed,
   * project-pi) returns the prompt decision instead — the location is
   * trusted, the content is judged in full. Off (default): manual/dspat
   * behavior — auto-allow.
   */
  judgeWriteAutoAllows?: boolean;
  /**
   * T5 (docs/dspa-content-classes.md): the session model identity
   * ("provider/id") for the kind-grant freshness check — a consent/egress
   * kind grant is only valid under the model that granted it (a model
   * switch re-prompts). Null = no model identity (the check stays open).
   */
  modelId?: string | null;
}
