/**
 * WHICH of the paths a code body names are WRITES (docs/dspa-redesign.md D-mint).
 *
 * The body-path extractor (`bodyPaths` in analysis/bash-parser.ts) threads every
 * path-shaped literal out of a script body, and the write decision used to be
 * made for the WHOLE body: `codeBodiesWrite` answers "does this program write
 * anywhere?", and every literal the body named was then pushed onto the write
 * bar. A script that writes one scratch file and merely MENTIONS `~/.pi/agent`
 * was therefore stopped as a write to `~/.pi/agent`, and the prompt offered a
 * `Write` grant for a directory the command never touched (measured 2026-11-28:
 * a `python3 - <<PY` that ported a tree into /tmp).
 *
 * This module answers the question per OCCURRENCE, and the rule is deliberately
 * lopsided: a path leaves the write bar only when the body positively READS it.
 *   READ   a call that cannot create, truncate, move or delete (BODY_READ_CALLS),
 *          `open(p)` with no write mode, or the SOURCE argument of a copy.
 *   FLOW   pure path algebra (join / expanduser / abspath / …): it touches
 *          nothing, so the verdict moves to where the value lands — the variable
 *          the result is assigned to, or the next enclosing call.
 *   WRITE  everything else, including an unknown callee and a bare mention:
 *          fail closed, a false prompt is cheaper than a missed write.
 *
 * A variable carries its path's role: `dst = join(HOME, ".bashrc")` handed to
 * `open(dst, "w")` is a write of HOME, and `EXT = "<dir>"` used only by
 * `open(EXT + "/README.md")` is not. The chain is followed through simple
 * assignments and through calls, and STOPS at a value this analysis cannot
 * model — a function return, a collection element, a subscript target. The
 * operator chose that boundary over a dataflow engine on 2026-11-28, so the
 * known hole is a writer fed by a helper's return value:
 *
 *     def out(): return os.path.join(TMP, "x")
 *     open(out(), "w")            # TMP is seen only as a read: not minted
 */
import { BODY_COPY_CALLS, BODY_FLOW_CALLS, BODY_READ_CALLS } from "../config";

/** `read` removes the location from the body's write evidence; `other` keeps it. */
export type BodyLiteralRole = "read" | "other";

export interface BodyRoles {
  /** The role of a path literal that starts at offset `idx` in this body. */
  roleAt(idx: number): BodyLiteralRole;
}

interface Call {
  /** dotted callee text trimmed to its leaf (`os.path.exists` → `exists`); "" when the callee is not an identifier */
  leaf: string;
  /** index of the callee's `(` */
  open: number;
  /** index of the first character of the callee */
  head: number;
  /** 1-based argument position `idx` sits in */
  arg: number;
}

/** A statement-level `NAME = …` / `x.y = …` / `x[i] = …`; null target = untracked. */
interface Assign {
  target: string | null;
  targetStart: number;
  rhsStart: number;
  rhsEnd: number;
}

const IDENT = /[A-Za-z_$0-9]/;
const IDENT_START = /[A-Za-z_$]/;
const SIMPLE_NAME = /^[A-Za-z_$][\w$]*$/;
const DOTTED = /^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*(\[[^\]]*\])?$/;
/** `open`/`fopen` mode argument: `("w")`, `("rb+")`, `(mode="a")`. */
const OPEN_MODE_ARG = /^(?:mode\s*=\s*)?(['"])([rwaebxtn+]{1,4})\1$/;
/** `open` arguments that are not a mode and cannot smuggle one. */
const OPEN_TEXTUAL_KWARG = /^(buffering|encoding|errors|newline)\s*=|^-?\d+$/;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * The innermost call the offset sits in, and which argument it is.
 * Only parentheses are counted: a subscript (`args[0]`) is transparent, because
 * `open(args[0], "w")` writes the place `args` carries. A `(` whose callee is
 * not an identifier (`f(x)(p)`) still counts as a call with an unknown leaf, so
 * it fails closed rather than looking like no call at all.
 */
function callAt(text: string, idx: number, limit = 600): Call | undefined {
  let depth = 0;
  for (let i = idx - 1; i >= 0 && idx - i <= limit; i--) {
    const c = text[i]!;
    if (c === ")") depth++;
    else if (c === "(") {
      if (depth === 0) {
        let head = i;
        while (head > 0 && (IDENT.test(text[head - 1]!) || text[head - 1] === ".")) head--;
        const callee = text.slice(head, i);
        return {
          leaf: SIMPLE_NAME.test(callee) ? callee : (DOTTED.test(callee) ? callee.split(".").pop()! : ""),
          open: i,
          head,
          arg: argIndexOf(text, i, idx),
        };
      }
      depth--;
    }
  }
  return undefined;
}

/** 1-based position of the top-level argument containing `idx`. */
function argIndexOf(text: string, open: number, idx: number): number {
  let depth = 0;
  let arg = 1;
  let quote = "";
  for (let i = open + 1; i < idx; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
      continue;
    }
    if (c === "'" || c === '"' || c === "`") quote = c;
    else if (c === "(") depth++;
    else if (c === ")") {
      if (depth === 0) break;
      depth--;
    } else if (c === "," && depth === 0) arg++;
  }
  return arg;
}

/** The text of the call's arguments, split at top-level commas. */
function callArgs(text: string, open: number): string[] {
  const args: string[] = [];
  let depth = 0;
  let quote = "";
  let start = open + 1;
  for (let i = start; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
      continue;
    }
    if (c === "'" || c === '"' || c === "`") quote = c;
    else if (c === "(") depth++;
    else if (c === ")") {
      if (depth === 0) {
        args.push(text.slice(start, i).trim());
        return args;
      }
      depth--;
    } else if (c === "," && depth === 0) {
      args.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  return []; // unbalanced: not readable, the caller fails closed
}

/**
 * Does `open(p, …)` open for reading only? A bare `open(p)` is a read (the
 * default mode is `r`); an explicit mode is read only if it names no write; a
 * mode we cannot read (a variable, `os.O_WRONLY`) is a write.
 */
function openIsRead(text: string, open: number): boolean {
  const args = callArgs(text, open);
  if (args.length === 0) return false;
  if (/\bO_(WRONLY|RDWR|APPEND)\b/.test(text.slice(open))) return false;
  for (const a of args.slice(1)) {
    const mode = OPEN_MODE_ARG.exec(a);
    if (mode) {
      if (/[wax+]/.test(mode[2]!)) return false;
      continue;
    }
    if (OPEN_TEXTUAL_KWARG.test(a)) continue;
    return false;
  }
  return true;
}

/**
 * Statement-level assignments. The scan asks whether the `=` opens an
 * assignment STATEMENT (preceded by start-of-text, a newline, `;`, `{` or `:`)
 * so keyword arguments (`run(cmd, check = True)`) are not mistaken for one; the
 * right-hand side runs to the end of the statement (newline or `;` at depth 0,
 * comment stripped).
 */
function scanAssigns(text: string): Assign[] {
  const out: Assign[] = [];
  let quote = "";
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = "";
      continue;
    }
    if (c === "'" || c === '"' || c === "`") quote = c;
    else if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") depth--;
    else if (c === "#") {
      const nl = text.indexOf("\n", i);
      i = nl < 0 ? text.length : nl;
      continue;
    } else if (c !== "=" || depth > 0) continue;
    if (text[i + 1] === "=" || text[i - 1] === "=" || text[i - 1] === "!" || text[i - 1] === "<" || text[i - 1] === ">" || text[i + 1] === ">") continue;
    if (i > 0 && "+-*/%&|^".includes(text[i - 1]!)) continue; // augmented assignment: the target is read AND written
    // Walk back over the target.
    let j = i - 1;
    while (j >= 0 && (text[j] === " " || text[j] === "\t")) j--;
    let k = j;
    while (k >= 0 && (IDENT.test(text[k]!) || text[k] === "." || text[k] === "]")) {
      if (text[k] === "]") {
        let open = k;
        while (open >= 0 && text[open] !== "[") open--;
        if (open < 0) break;
        k = open;
      } else k--;
    }
    const lhs = text.slice(k + 1, j + 1).trim();
    if (!lhs) continue;
    let p = k;
    while (p >= 0 && (text[p] === " " || text[p] === "\t")) p--;
    const before = p < 0 ? "" : text[p];
    if (before && !";:{\n".includes(before)) continue; // an argument, not a statement
    // Read the right-hand side to its end.
    let end = i + 1;
    let q2 = "";
    let d2 = 0;
    while (end < text.length) {
      const e = text[end]!;
      if (q2) {
        if (e === "\\") end++;
        else if (e === q2) q2 = "";
      } else if (e === "'" || e === '"' || e === "`") q2 = e;
      else if (e === "(" || e === "[" || e === "{") d2++;
      else if (e === ")" || e === "]" || e === "}") d2--;
      else if ((e === ";" || (e === "\n" && d2 === 0) || e === "#") && d2 === 0) break;
      end++;
    }
    while (end > i + 1 && (text[end - 1] === " " || text[end - 1] === "\t")) end--;
    const target: string | null | undefined = SIMPLE_NAME.test(lhs) ? lhs : DOTTED.test(lhs) ? null : undefined;
    if (target === undefined) continue; // not a name-shaped target at all
    out.push({ target, targetStart: k + 1, rhsStart: i + 1, rhsEnd: end });
  }
  return out;
}

/**
 * Role of every path literal in one code body. Built once per body; every
 * answer is memoised on the variable it came from, not on the offset, so a body
 * with one constant used forty times costs one walk.
 */
export function analyzeBodyRoles(text: string): BodyRoles {
  const assigns = scanAssigns(text);
  const varMemo = new Map<string, BodyLiteralRole>();
  const usesCache = new Map<string, number[]>();

  /** Offsets that READ `name` — its own assignment targets excluded, `x.name` excluded. */
  const usesOf = (name: string): number[] => {
    const cached = usesCache.get(name);
    if (cached) return cached;
    const out: number[] = [];
    const re = new RegExp(`(^|[^\\w$.])${escapeRe(name)}(?![\\w$])`, "g");
    let m: RegExpExecArray | null;
    while ((m = re.exec(text))) {
      const at = m.index + m[1].length;
      if (assigns.some((a) => a.target === name && a.targetStart === at)) continue;
      out.push(at);
    }
    usesCache.set(name, out);
    return out;
  };

  /** The innermost assignment whose right-hand side covers `pos`. */
  const assignCovering = (pos: number): Assign | undefined => {
    let best: Assign | undefined;
    for (const a of assigns) if (a.rhsStart <= pos && pos < a.rhsEnd && (!best || a.rhsStart > best.rhsStart)) best = a;
    return best;
  };

  const positionRole = (idx: number, visiting: Set<string>, flowed: boolean): BodyLiteralRole => {
    const ctx = callAt(text, idx);
    if (!ctx) {
      // Not inside any call: the value is either assigned somewhere we can
      // follow, or it escapes into something this analysis does not model.
      const a = assignCovering(idx);
      if (a?.target) return varRole(a.target, visiting);
      if (a) return "other"; // assigned to an attribute or element: not tracked
      return flowed ? "read" : "other";
    }
    const leaf = ctx.leaf;
    if (leaf === "open") return openIsRead(text, ctx.open) ? "read" : "other";
    if (BODY_COPY_CALLS.has(leaf)) return ctx.arg === 1 ? "read" : "other";
    if (BODY_READ_CALLS.has(leaf)) return "read";
    if (BODY_FLOW_CALLS.has(leaf)) {
      const a = assignCovering(ctx.open);
      if (a?.target) return varRole(a.target, visiting);
      if (a) return "other";
      return positionRole(ctx.head - 1, visiting, true); // transparent: step outside the call
    }
    return "other"; // a callee that could write: fail closed
  };

  const varRole = (name: string, visiting: Set<string>): BodyLiteralRole => {
    const seen = varMemo.get(name);
    if (seen) return seen;
    if (visiting.has(name)) return "other"; // a cycle we cannot resolve: fail closed
    visiting.add(name);
    let verdict: BodyLiteralRole = "other";
    const uses = usesOf(name);
    if (uses.length) {
      let readProof = false;
      verdict = "read";
      for (const u of uses) {
        const r = positionRole(u, visiting, false);
        if (r === "other") {
          verdict = "other";
          break;
        }
        if (r === "read") readProof = true;
      }
      // "Used, but never seen reaching a reader" proves nothing — the value may
      // be sitting in a collection the analysis stopped following.
      if (!readProof) verdict = "other";
    }
    visiting.delete(name);
    varMemo.set(name, verdict);
    return verdict;
  };

  return { roleAt: (idx: number) => positionRole(idx, new Set<string>(), false) };
}
