import path from "node:path";
import os from "node:os";
import { expandTilde, OPAQUE_VAR_DIR, UNKNOWN_CWD_MARKER } from "./path-util";
import { resolvePathReal } from "./path-analysis";
import { isCwdLocalSubstitution } from "./cwd-local";
import { homeReassigned } from "./cwd-tracking";
import type { BashSegment, OpaqueRef } from "./bash-parser";

/**
 * Opaque-reference resolution — the dataflow layer the `<unresolved-var>`
 * marker used to hide behind.
 *
 * The parser emits an OpaqueRef for every expansion in path position it
 * cannot resolve on its own. This module binds what the command's own text
 * proves, against the effective-cwd threading (cwd-tracking):
 *
 *  - visible local assignments (`f=x; cat $f`, scoped: a depth-0 segment sees
 *    the assignments before it; a ( ) subshell inherits only those made
 *    before the subshell started — `(f=x; cat $f)` leaks nothing out and
 *    the outer `cat $f` stays unbound);
 *  - `${NAME:-default}` defaults (the command's stated fallback);
 *  - cwd-local values (whole-value `$(find …)` substitutions, see cwd-local)
 *    and cwd-local loop in-lists (bare names / globs / `$(find …)` words)
 *    bound to the segment's EFFECTIVE base — the base must be proven known
 *    (unknown → sentinel, never a guess);
 *  - pinned prefixes: `prefix/$var` where the in-list is bounded (no `..`,
 *    no expansion) — every expansion lands under the prefix dir.
 *
 * A reference that resolves inside the session base (cwd + allowed roots +
 * granted dirs) is DROPPED — the runtime location is proven, no approval
 * needed. A reference that resolves outside lands as a CONCRETE path (the
 * prompt names the real dir, and one Always-for-dir makes later runs pass).
 * Everything else stays a SENTINEL (the marker forces approval; the prompt
 * shows the token and, when the token pins a static prefix, that prefix).
 *
 * Invariants (why the inside-drop is safe): a literal value is taken only
 * from a variable assigned exactly ONCE (no reassignment ambiguity); a
 * cwdLocal value's base is the exact runtime cwd (trackEffectiveCwd is
 * proven, not guessed); a bounded in-list word cannot contain `..` or an
 * expansion (the value is exactly one in-list word). Any doubt → sentinel.
 */

/** A shell assignment the resolver may use. */
export interface ShellAssignment {
  name: string;
  /** Raw value, surrounding quotes intact (the resolver strips one pair). */
  value: string;
  /** Number of segments emitted at the assignment's document position; a
   *  reference in segment r sees it iff `at` is within r's visibility bound. */
  at: number;
}

/** A reference the analysis could not statically bind. */
export interface UnresolvedRef {
  /** The token as written ($f, ${d:-x}, /prefix/$f, …). */
  token: string;
  /** "var": the value is not statically knowable; "base": the cwd-local
   *  value's base cwd is unknown. */
  reason: "var" | "base";
  /** Marker path pushed into the command's path set (forces approval). */
  marker: string;
}

export interface OpaqueResolution {
  /** Concrete paths that resolved OUTSIDE (real, resolved). */
  paths: string[];
  /** References that stayed unbound (their markers join the path set). */
  unresolved: UnresolvedRef[];
}

/** What a value expression stands for. `globCollapsed` marks a literal that
 *  was a glob value bounded to its directory prefix — the prefix contains the
 *  matches, it is not the matched location itself (a cd target may not use it:
 *  see strictLiteral). */
type SubResult =
  | { kind: "literal"; value: string; globCollapsed?: true }
  | { kind: "cwdLocal" }
  | null;

/** Static $HOME for this command, or null when the command reassigns HOME in
 *  a position the resolver cannot see (env prefix, `unset HOME`). A HOME the
 *  resolver DOES see (a standalone assignment) wins over it — see resolveRef. */
export type HomeStatic = string | null;

/** Strictly unbounded value characters: a leftover $ expansion, a backtick
 *  substitution, or brace expansion (several names, one value). */
const UNRESOLVED_RE = /[$`{}]/;

/** Glob characters. A glob never matches `/`, so a value with a glob tail
 *  is bounded to its directory prefix — the prefix is the location. */
const GLOB_TAIL_RE = /[*?[[]/;

/** The directory a glob value cannot escape: the value up to the last `/`
 *  before the first glob char (`/a/*.js` → `/a`; `*` → `""` = the cwd). */
function globBaseDir(v: string): string {
  const g = v.search(GLOB_TAIL_RE);
  const cut = v.slice(0, g);
  const i = cut.lastIndexOf("/");
  return i === -1 ? cut : cut.slice(0, i);
}

/** Shell parameters whose expansion provably contains no `/`: an exit status,
 *  a process id, an argument count, a timer, a random number. Used in path
 *  position they name a file relative to the effective base — the same model
 *  an assigned number already gets (`n=5; cat "$n"`). Deliberately NOT in
 *  this set: `$@`/`$*`/`$1`… (they carry the command's own arguments, which
 *  may be paths), `$OPTARG` (an option's argument may be a filename), `$PWD`
 *  /`$CDPATH`/anything the environment can hold a path in, and `$-` (option
 *  letters, shell-version-dependent). */
const NON_PATH_PARAM_SINGLE = new Set(["?", "!", "$", "#"]);
const NON_PATH_PARAM_NAME = /^(SECONDS|LINENO|RANDOM|pipestatus)$/;

/** Parse a `${NAME}` / `${NAME:-default}` expression (balanced braces).
 *  Other ${…} forms (arithmetic, ${#x}, …) → null. */
function parseVarExpr(v: string, start: number): { name: string; def: string | null; end: number } | null {
  if (v.slice(start, start + 2) !== "${") return null;
  let i = start + 2;
  const nameStart = i;
  while (i < v.length && /[A-Za-z0-9_]/.test(v[i])) i++;
  if (i === nameStart) return null;
  const name = v.slice(nameStart, i);
  if (v[i] === "}") return { name, def: null, end: i + 1 };
  if (v.slice(i, i + 2) === ":-") {
    let depth = 1;
    let j = i + 2;
    let defEnd = -1;
    while (j < v.length) {
      if (v[j] === "{") depth++;
      else if (v[j] === "}") {
        depth--;
        if (depth === 0) {
          defEnd = j;
          break;
        }
      }
      j++;
    }
    if (defEnd < 0) return null;
    return { name, def: v.slice(i + 2, defEnd), end: defEnd + 1 };
  }
  return null;
}

/** The value a reference stands for: the local assignment when unambiguous
 *  (exactly one), else the `:-` default (the command's stated fallback). */
function resolveRef(
  name: string,
  def: string | null,
  assignments: Map<string, string[]>,
  depth: number,
  homeStatic: HomeStatic,
): SubResult {
  const values = assignments.get(name);
  if (values && values.length === 1) return resolveValue(values[0], depth + 1, assignments, homeStatic);
  if (def !== null) return resolveValue(def, depth + 1, assignments, homeStatic);
  // Bare `$HOME` / `${HOME}` with no local assignment: the same closed set the
  // parser resolves in PATH position (HOME_TOKEN_RE / expandHomeToken) and the
  // cd threading expands — so `f=$HOME/x; cat $f` binds exactly like `f=~/x`
  // (which already did). Not `${HOME:-x}`: the closed set is the bare name, and
  // a twice-assigned HOME is ambiguous, so no static fallback either.
  if (name === "HOME" && def === null && !assignments.has("HOME") && homeStatic !== null) {
    return { kind: "literal", value: homeStatic };
  }
  // 3.41 G-c: an unassigned special parameter expands to a number, never a
  // path — its value is a name under the base. An assignment to the same name
  // is a real value and must win, including an AMBIGUOUS one (`RANDOM=/etc/x;
  // RANDOM=/etc/y`), which is why this requires the name to be unassigned.
  if (def === null && !assignments.has(name) && NON_PATH_PARAM_NAME.test(name)) {
    return { kind: "cwdLocal" };
  }
  return null; // env var with no local assignment and no default
}

/** Resolve a value expression: strip one outer quote pair (single quotes are
 *  literal — a `$` inside is a filename character, not an expansion), then
 *  substitute every $-reference. A whole-value cwd-local substitution
 *  models itself (its values are names relative to the base). */
function resolveValue(raw: string, depth: number, assignments: Map<string, string[]>, homeStatic: HomeStatic): SubResult {
  if (depth > 4) return null;
  let val = raw;
  const sq = val.length >= 2 && val.startsWith("'") && val.endsWith("'");
  const dq = val.length >= 2 && val.startsWith('"') && val.endsWith('"');
  if (sq || dq) val = val.slice(1, -1);
  if (sq) {
    if (UNRESOLVED_RE.test(val)) return null;
    if (GLOB_TAIL_RE.test(val)) {
      return { kind: "literal", value: expandTilde(globBaseDir(val)), globCollapsed: true };
    }
    return { kind: "literal", value: expandTilde(val) };
  }
  if (val === "") return null;
  if (val.startsWith("$(") && /^\$\((.*)\)$/s.test(val)) {
    if (isCwdLocalSubstitution(val.slice(2, -1))) return { kind: "cwdLocal" };
    return null; // other substitutions — runtime value
  }
  const sub = substitute(val, assignments, depth, homeStatic);
  if (sub === null) return null;
  if (sub.kind === "cwdLocal") return sub; // whole-string substitution (substitute guarantees it)
  if (UNRESOLVED_RE.test(sub.value)) return null;
  // `cat $F/*.js` with F bound: the glob tail stays inside F's directory —
  // the directory IS the location (the 2026-08-31 log case: the `*` in the
  // token's own tail used to void the whole binding).
  if (GLOB_TAIL_RE.test(sub.value)) {
    return { kind: "literal", value: expandTilde(globBaseDir(sub.value)), globCollapsed: true };
  }
  // The flag also travels through a substitution that swallowed the glob
  // (`S='/etc/*'; T=$S`), or a caller that distinguishes the two (strictLiteral)
  // would see a bare literal where a candidate set stands.
  const value = expandTilde(sub.value);
  return sub.globCollapsed ? { kind: "literal", value, globCollapsed: true } : { kind: "literal", value };
}

/** Substitute every `$NAME` / `${NAME…}` reference in `v`; null if any
 *  cannot be bounded. A cwdLocal value may only stand for the ENTIRE string
 *  (a glued literal would change where the names land). */
function substitute(v: string, assignments: Map<string, string[]>, depth: number, homeStatic: HomeStatic): SubResult {
  if (depth > 4) return null;
  let out = "";
  // A value that was itself a glob bounded to its directory: the flag has to
  // survive the substitution, or `S='/etc/*'; cd $S` reads as a plain literal.
  let collapsed = false;
  let i = 0;
  while (i < v.length) {
    if (v[i] !== "$") {
      out += v[i];
      i++;
      continue;
    }
    if (v[i + 1] === "{") {
      const expr = parseVarExpr(v, i);
      if (!expr) return null;
      const r = resolveRef(expr.name, expr.def, assignments, depth, homeStatic);
      if (r === null) return null;
      if (r.kind === "cwdLocal") {
        if (out !== "" || expr.end !== v.length) return null;
        return r;
      }
      if (r.globCollapsed) collapsed = true;
      out += r.value;
      i = expr.end;
      continue;
    }
    const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(v.slice(i + 1));
    if (!m) {
      // 3.41 G-c: `$?`, `$!`, `$$`, `$#` — the single-character special
      // parameters. Their expansion is a number, never a path, so as the
      // WHOLE value they name a location under the base; glued into a longer
      // text the location is unknowable and the sentinel stands (fail closed).
      // Every other form ($@, $*, $1, a trailing $) carries the command's own
      // arguments and stays unresolvable.
      if (
        NON_PATH_PARAM_SINGLE.has(v[i + 1]) &&
        out === "" &&
        i + 2 === v.length
      ) {
        return { kind: "cwdLocal" };
      }
      return null;
    }
    const r = resolveRef(m[0], null, assignments, depth, homeStatic);
    if (r === null) return null;
    if (r.kind === "cwdLocal") {
      if (out !== "" || i + 1 + m[0].length !== v.length) return null;
      return r;
    }
    if (r.globCollapsed) collapsed = true;
    out += r.value;
    i += 1 + m[0].length;
  }
  return collapsed ? { kind: "literal", value: out, globCollapsed: true } : { kind: "literal", value: out };
}

/**
 * Local assignments visible to the reference in segment `refIdx`: a depth-0
 * segment sees those before it in document order (at <= refIdx); a segment
 * inside a ( ) subshell inherits only those made before the subshell's first
 * segment (the fork point) — assignments inside the subshell are local to
 * the child and never visible (from inside or out).
 */
export function visibleAssignments(
  segments: BashSegment[],
  refIdx: number,
  assignments: ShellAssignment[],
): Map<string, string[]> {
  const depth = segments[refIdx]?.subshellDepth ?? 0;
  let bound = refIdx;
  if (depth > 0) {
    let i = refIdx;
    while (i > 0 && (segments[i - 1].subshellDepth ?? 0) > 0) i--;
    bound = i;
  }
  const m = new Map<string, string[]>();
  for (const a of assignments) {
    if (a.at > bound) continue;
    const prev = m.get(a.name) ?? [];
    prev.push(a.value);
    m.set(a.name, prev);
  }
  return m;
}

/**
 * The one literal a value expression stands for, without the glob bound:
 * strictLiteral is for locations where a glob is NOT a location — a `cd` whose
 * target expands to several matches fails (`cd: too many arguments`) and leaves
 * the cwd alone, so its directory prefix is not where the shell ended up. Also
 * refuses a command substitution in the expression itself (resolveValue already
 * refuses one as a whole value).
 */
export function strictLiteral(
  raw: string,
  visible: Map<string, string[]>,
  homeStatic: HomeStatic,
): string | null {
  if (/[*?[\]]/.test(raw) || raw.includes("$(") || raw.includes("`")) return null;
  const sub = resolveValue(raw, 0, visible, homeStatic);
  if (sub === null || sub.kind !== "literal" || sub.globCollapsed) return null;
  if (/[*?[\]]/.test(sub.value)) return null;
  return sub.value;
}

type OneRef =
  | { kind: "inside" }
  | { kind: "outside"; paths: string[] }
  | { kind: "sentinel"; reason: "var" | "base" };

/** Resolve against one candidate segment index. */
function resolveAt(
  ref: OpaqueRef,
  idx: number,
  segments: BashSegment[],
  effectiveCwds: (string | null)[],
  assignments: ShellAssignment[],
  sessionCwd: string,
  isInside: (p: string) => boolean,
  homeStatic: HomeStatic,
): OneRef {
  const base = effectiveCwds[idx] ?? null;
  // Literal-path in-list: the value is exactly one of the words — name every
  // concrete word (all inside → inside; any outside → the union of those).
  if (ref.kind === "loopList") {
    const outside: string[] = [];
    for (const w of ref.words ?? []) {
      const q = w.match(/^(['"])(.*)\1$/);
      const t = expandTilde(q ? q[2] : w);
      if (!path.isAbsolute(t) && base === null) return { kind: "sentinel", reason: "base" };
      const p = resolvePathReal(t, base ?? sessionCwd);
      if (!isInside(p)) outside.push(p);
    }
    return outside.length
      ? { kind: "outside", paths: [...new Set(outside)] }
      : { kind: "inside" };
  }
  let sub: SubResult;
  if (ref.kind === "cwdLocal") {
    sub = { kind: "cwdLocal" }; // in-list words (bare / globs / $(find …)) are base-relative by construction
  } else {
    sub = resolveValue(ref.raw, 0, visibleAssignments(segments, idx, assignments), homeStatic);
  }
  if (sub === null) return { kind: "sentinel", reason: "var" };
  let resolved: string;
  if (sub.kind === "cwdLocal") {
    if (base === null) return { kind: "sentinel", reason: "base" };
    resolved = resolvePathReal(".", base);
  } else {
    if (!path.isAbsolute(sub.value) && base === null) return { kind: "sentinel", reason: "base" };
    resolved = resolvePathReal(sub.value, base ?? sessionCwd);
  }
  return isInside(resolved) ? { kind: "inside" } : { kind: "outside", paths: [resolved] };
}

/**
 * Resolve one opaque reference. When the owning segment is unidentifiable
 * (segIdx -1), resolve against every containing segment and take the worst
 * case (sentinel > concrete outside > inside) — sound in every order.
 */
function resolveOneRef(
  ref: OpaqueRef,
  segments: BashSegment[],
  effectiveCwds: (string | null)[],
  assignments: ShellAssignment[],
  sessionCwd: string,
  isInside: (p: string) => boolean,
  homeStatic: HomeStatic,
): OneRef {
  // Base-independent: the in-list is statically pinned to a known root —
  // every expansion lands under prefixDir, whatever the cwd.
  if (ref.kind === "pinned" && ref.prefixDir) {
    return isInside(ref.prefixDir) ? { kind: "inside" } : { kind: "outside", paths: [ref.prefixDir] };
  }
  const idxs = ref.segIdx >= 0 ? [ref.segIdx] : (ref.candidates ?? []);
  if (idxs.length === 0) {
    return { kind: "sentinel", reason: ref.kind === "cwdLocal" ? "base" : "var" };
  }
  const out: string[] = [];
  for (const i of idxs) {
    const r = resolveAt(ref, i, segments, effectiveCwds, assignments, sessionCwd, isInside, homeStatic);
    if (r.kind === "sentinel") return r;
    if (r.kind === "outside") out.push(...r.paths);
  }
  return out.length ? { kind: "outside", paths: [...new Set(out)] } : { kind: "inside" };
}

/**
 * Resolve every opaque reference of a parsed command. Concrete outside
 * locations join `paths`; inside ones are dropped; unbound ones come back
 * as `unresolved` (callers push their markers into the path set so the
 * outside-cwd bar still forces approval).
 */
export function resolveOpaqueRefs(
  refs: OpaqueRef[],
  segments: BashSegment[],
  effectiveCwds: (string | null)[],
  assignments: ShellAssignment[],
  sessionCwd: string,
  isInside: (p: string) => boolean,
  unsets: string[],
): OpaqueResolution {
  const paths = new Set<string>();
  const unresolved: UnresolvedRef[] = [];
  // Static $HOME, disabled when the command reassigns HOME where the resolver
  // cannot see it (env prefix / `unset`). Token-scan only: a standalone
  // `HOME=/x` segment IS in `assignments`, and that value is the true one.
  // `unsets` is separate because an `unset` command is no segment at all.
  const homeStatic: HomeStatic = (homeReassigned(segments) || unsets.includes("HOME"))
    ? null : os.homedir();
  // Per TOKEN, not per occurrence: a token written N times is one unit for
  // every consumer (prompt lines, the gate's sentinel pass, the unresolved
  // ledger — per-occurrence entries were N identical rows, the ledger's
  // mysterious growth on long multi-line scripts).
  const seenTokens = new Set<string>();
  for (const ref of refs) {
    const r = resolveOneRef(ref, segments, effectiveCwds, assignments, sessionCwd, isInside, homeStatic);
    if (r.kind === "outside") for (const p of r.paths) paths.add(p);
    else if (r.kind === "sentinel") {
      if (seenTokens.has(ref.raw)) continue;
      seenTokens.add(ref.raw);
      unresolved.push({
        token: ref.raw,
        reason: r.reason,
        marker: r.reason === "base"
          ? UNKNOWN_CWD_MARKER
          : path.join(OPAQUE_VAR_DIR, ref.raw),
      });
    }
  }
  return { paths: [...paths], unresolved };
}
