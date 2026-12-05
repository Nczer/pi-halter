import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { expandTilde, expandHomeToken, UNKNOWN_CWD_MARKER } from "./path-util";
import { resolvePathReal, resolvePathLexical } from "./path-analysis";
import { pathWord, mintWord, type PathWord } from "./path-word";
import { tokenizeSegment, tokenizeSegmentQuoted, type QuotedToken } from "./tokenizer";
import { pathAwareCommands, SCRIPT_INTERPRETERS, SHELL_INTERPRETERS, codeBodiesWrite, gitOperandRoles } from "../config";
import { writeOperandIndices } from "./write-roles";
import { hasRuntimeExpansionText, nonFileArgIndices, type BashSegment } from "./bash-parser";
import { resolveDelegatedTokens } from "./wrapper-unwrap";
import { visibleAssignments, strictLiteral, type HomeStatic, type ShellAssignment } from "./var-resolution";

// ── cwd tracking across `cd` ───────────────────────────────────────────────
//
// Top-level segments in a single bash invocation run sequentially in the same
// shell, so a `cd <dir>` changes the effective working directory for every
// later segment. Without threading, relative paths in later segments are
// analyzed against the session cwd, which
//   (a) defeats the trusted-script bypass for the standard
//       `cd <skill-dir> && uv run --with <deps> python scripts/x.py`
//       invocation (script resolves outside the skills dir → uv flagged), and
//   (b) can hide outside-cwd access: `cd /tmp && cat ./secret` resolves
//       ./secret against the session cwd, never flagged as outside.
//
// The effective base is stateful: known(dir) or UNKNOWN (null).
// Every uncertainty resolves conservatively — the two directions of error are
// not symmetric (over-suppression is unrecoverable, over-surfacing is a prompt):
//   • a cd whose target cannot be determined exactly ($VAR, glob, cd -) makes
//     the base UNKNOWN — a later relative path could resolve ANYWHERE, so it
//     is flagged for approval rather than resolved against a guessed directory.
//   • `||` makes the base UNKNOWN iff the current (;) statement could have
//     changed it: the branch segment's runtime cwd is then branch-dependent
//     (a left cd may or may not have run). A statement without cds — or with
//     only provably-failed cds — keeps its tracked base: `ls a || ls b` really
//     does run in the session cwd, and freezing it would over-flag bare names
//     that resolve inside cwd.
//   • a backgrounded cd runs in a subshell and does not persist — no change.
//   • a literal cd to a nonexistent dir cannot succeed — no change (under &&
//     nothing after it runs; under ; the cwd is untouched).
//   • an absolute literal cd RECOVERS an unknown base (runtime cwd becomes
//     exactly that dir, independent of history); a relative literal cd on an
//     unknown base stays unknown.
// Failing to thread preserves today's behavior (prompt), never false trust.

/** Per-segment effective base: the known directory, or null when unknown. */
export type CwdBase = string | null;

type CdResolution =
  | { kind: "thread"; dir: string } // literal target that exists → base becomes dir
  /** Target not exactly determinable → base unknown. `candidates` is set when
   *  the base is not knowable as ONE dir but IS knowable as a finite SET (a
   *  loop `cd $d` over an in-list of real dirs): path minting still has no
   *  single base to resolve against, but the /dspa floor's marker bound can
   *  test that set instead of declaring the base unbounded (cdBaseBounds). */
  | { kind: "unknown"; candidates?: string[] }
  | { kind: "unchanged" }; // not a cd, or the cd cannot succeed at runtime

/** Strip backslash escapes from a shell word (\X → X) so escaped literal
 *  targets (`cd /tmp/ha\lt`) resolve to the same directory bash cd's into. */
function stripEscapes(text: string): string {
  let result = "";
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\\" && i + 1 < text.length) {
      result += text[i + 1];
      i++;
    } else {
      result += text[i];
    }
  }
  return result;
}

/** True for `cd $(…)` / ``cd `…` `` — a cd whose TARGET comes from a command
 *  substitution. The segment contains a subshell, but the cd itself runs in the
 *  CURRENT shell (the substitution is just its argument), so the cd persists and
 *  the new cwd is real but unknowable. Read separately by resolveCdTarget's
 *  subshell shortcut, which would otherwise report the stale (wrongly concrete)
 *  base for every later segment. */
function hasSubstitutedCdTarget(text: string): boolean {
  const tokens = tokenizeSegment(text);
  let ti = 0;
  while (ti < tokens.length && ENV_ASSIGN_RE.test(tokens[ti])) ti++;
  if (tokens[ti]?.toLowerCase() !== "cd") return false;
  return tokens.slice(ti + 1).some((t) => /\$\(|`/.test(t));
}

/**
 * The assignment dataflow needed to bind a `$VAR` cd target: the command's
 * segments, the index of the cd segment inside them, the assignments the
 * parser recorded, and the command's own text.
 *
 * `commandText` is required because the writers that make an assignment
 * untrustworthy do not live in segments: `S+=/x` is a statement the parser
 * records nowhere, and a `for S in …` header binds the name while only the
 * loop BODY becomes segments. The scan reads the whole command instead.
 */
export interface CdStatics {
  segments: BashSegment[];
  idx: number;
  assignments?: ShellAssignment[];
  commandText: string;
}

/**
 * True when the command can put a different value into `name` than the one
 * the assignment dataflow recorded: `unset` / `read` / `readarray` / `mapfile`
 * write or wipe it, a bare `local` / `declare` / `typeset` re-declares it
 * (empty at the top level), a `for` / `select` header binds it, `printf -v`
 * writes it, `(( NAME=… ))` / `NAME++` / `NAME+=` change it in forms the
 * parser does not record, and `eval` may assign anything.
 *
 * Same writer list as the loop-cd binding's guard (bash-parser
 * loopVarReassigned) minus the plain `NAME=`, which IS recorded. Positions,
 * quoting and order are not analysed: a writer ANYWHERE in the command voids
 * the binding for that name. Over-approximation is the cheap direction — it
 * costs one prompt, where a stale value silently re-bases every later path
 * onto a directory the shell already left.
 */
function dynamicallyWritten(name: string, commandText: string): boolean {
  const esc = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(
    `(?:^|[;&|\\n(\\s])${esc}\\+=` + // augmented assignment
    `|\\b${esc}(?:\\+\\+|--)` + // arithmetic increment
    `|\\(\\(\\s*${esc}\\s*[=!+*/%&|^]` + // (( NAME=… ))
    `|\\b(?:for|select)\\s+${esc}\\s+in\\b` + // loop header binds the name
    `|\\b(?:unset|read|readarray|mapfile)\\b[^;|\\n]*\\b${esc}\\b` + // input into the name
    `|\\b(?:local|declare|typeset)\\b[^;|\\n]*\\b${esc}\\b(?![=\\w])` + // bare re-declaration
    `|\\s-{1,2}[A-Za-z]*v\\s+${esc}\\b` + // printf -v NAME
    `|\\beval\\b`, // its payload assigns anything
  ).test(commandText);
}

/** Every name an expression references, transitively through the values it
 *  binds to (`cd $A` with `A=$B` reaches both). Values are followed only as far
 *  as the resolver itself would, because `visible` is its value source. */
function referencedNames(raw: string, visible: Map<string, string[]>, cap = 32): Set<string> {
  const found = new Set<string>();
  const queue = [raw];
  while (queue.length > 0) {
    for (const m of queue.shift()!.matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]*)/g)) {
      const name = m[1];
      if (found.has(name)) continue;
      found.add(name);
      if (found.size > cap) return found;
      for (const v of visible.get(name) ?? []) queue.push(v);
    }
  }
  return found;
}

/** The literal a `$VAR`-style cd target stands for, from the assignments
 *  visible to this segment (`S=/abs; cd $S` → `/abs`). Null unless the recorded
 *  value is one the shell cannot change before the cd runs. The guards:
 *  • dynamicallyWritten — a writer the records do not model (unset / read /
 *    mapfile, a for/select header, printf -v, a bare local/declare, `+=`,
 *    `(( NAME= ))`, `++`, `eval`);
 *  • an array assignment (`$S` is then its FIRST element, not the text);
 *  • several possible values for one name, a glob, or a command substitution —
 *    strictLiteral refuses those itself. Since 4.5.0 the records cover every
 *    statement-position write at any nesting depth, and visibleAssignments
 *    applies the scope chain and the last-write-wins rule, so a subshell-local
 *    or branch-arm write reaches here as a second candidate and the cd keeps no
 *    binding. (The text-count regex this replaces could only guess that the
 *    records were complete; an env-prefix `V=x cd $V` was the shape it refused
 *    for no reason.) */
function cdLiteralTarget(target: string, statics: CdStatics, homeFixed: boolean): string | null {
  const { segments, idx, assignments, commandText } = statics;
  if (!assignments || assignments.length === 0) return null;
  const visible = visibleAssignments(segments, idx, assignments);
  for (const name of referencedNames(target, visible)) {
    if (dynamicallyWritten(name, commandText)) return null;
    // `S=(a b)` is recorded with the parenthesized text; `$S` expands to the
    // first element, so the recorded text is not the value.
    if ((visible.get(name) ?? []).some((v) => v.trimStart().startsWith("("))) return null;
  }
  // The closed-set $HOME inside a VALUE follows the same rule as the target
  // text: off when the command reassigns HOME (homeReassigned covers the
  // assignments and env prefixes; an `unset HOME` is caught by the scan above).
  const homeStatic: HomeStatic = homeFixed ? null : os.homedir();
  return strictLiteral(target, visible, homeStatic);
}

/**
 * Resolve the target directory of a `cd` segment relative to the current base.
 * `cwd === null` means the base is already unknown (relative targets stay
 * unknown; absolute literals recover).
 */
export function resolveCdTarget(
  seg: BashSegment,
  cwd: CwdBase,
  homeFixed = false,
  statics?: CdStatics,
): CdResolution {
  // Pipeline stages and subshells run in a subshell — their cd does not
  // persist into subsequent segments. A substitution in the TARGET is not that
  // case (see hasSubstitutedCdTarget): the cd does persist, and the target loop
  // below reports it as unknown instead of leaving the previous base in place.
  if (seg.hasSubshell && !hasSubstitutedCdTarget(seg.text)) return { kind: "unchanged" };
  if (seg.ops.includes("|") || seg.ops.includes("|&")) return { kind: "unchanged" };

  const tokens = tokenizeSegment(seg.text);
  // Skip leading env-assignment prefixes (VAR=x cd /tmp — the assignment is
  // not the command).
  let ti = 0;
  while (ti < tokens.length && ENV_ASSIGN_RE.test(tokens[ti])) ti++;
  if (tokens[ti]?.toLowerCase() !== "cd") return { kind: "unchanged" };

  // cd accepts only -L, -P and -- plus ONE target. Multiple targets or an
  // unexpected flag make bash error (`cd: too many arguments`) — cd fails,
  // so the cwd does not change.
  let target: string | null = null;
  let targetCount = 0;
  const args = tokens.slice(ti + 1);
  for (let ai = 0; ai < args.length; ai++) {
    const t = args[ai];
    // Redirections are NOT cd arguments — `cd sub 2>/dev/null` runs the cd and
    // only silences its stderr. Counting a redirect as a second target read as
    // `cd: too many arguments` (unchanged), so the base stayed at the pre-cd
    // directory and a later `../../x` resolved above $HOME (2026-10-24 ledger:
    // `cd …; cd third_party/llama.cpp 2>/dev/null; grep x ../../CMakeLists.txt`
    // → `/home/CMakeLists.txt`). An unglued operator takes the NEXT token as
    // its target (same idiom as the operand scan below).
    const mOut = t.match(OUT_REDIRECT_RE);
    if (mOut) {
      if (mOut[2] === "") ai++; // `> file`, `2> file`: the target is a separate token
      continue;
    }
    if (IN_REDIRECT_RE.test(t)) {
      if (BARE_REDIRECT_RE.test(t)) ai++; // `< file`: the target is a separate token
      continue;
    }
    // `<<` / `<<-` / `<<<`: the operator carries DATA (a delimiter or a word),
    // never a location, so it is not a cd target either.
    if (/^<<-?<?/.test(t)) {
      if (t === "<<" || t === "<<-" || t === "<<<") ai++; // `<<< in`: the word is a separate token
      continue;
    }
    if (t === "--" || t === "-L" || t === "-P") continue;
    // `cd -` → OLDPWD: `-` is a target here, not a flag (checked below).
    if (t !== "-" && t.startsWith("-")) return { kind: "unchanged" };
    // $(…)` / backtick in a target — the tokenizer may split the substitution
    // into several tokens, which would read as "too many arguments" (unchanged)
    // when the runtime cd actually succeeds. Command substitution → unknown.
    if (/\$\(|`/.test(t)) return { kind: "unknown" };
    target = stripEscapes(t);
    targetCount++;
  }
  if (targetCount > 1) return { kind: "unchanged" };

  // Bare `cd` → $HOME (resolvable regardless of the current base).
  if (target === null) return { kind: "thread", dir: os.homedir() };
  // `cd -` → OLDPWD — not trackable.
  if (target === "-") return { kind: "unknown" };
  // Loop-bound variable (`cd $d` with `d` bound by an enclosing for loop):
  // thread a known local base when the in-list resolves to exactly ONE real
  // directory — the runtime base is then that directory exactly. Zero
  // candidates → the cd always fails at runtime (unchanged). Multiple distinct
  // directories → keep the conservative unknown: a set-valued base would need
  // per-value path checks, which the current path pipeline doesn't do.
  if (seg.loopCdInList) {
    const cands = resolveLoopCdCandidates(seg.loopCdInList, cwd, homeFixed);
    if (cands === null) return { kind: "unknown" };
    if (cands.length === 0) return { kind: "unchanged" };
    if (cands.length === 1) return { kind: "thread", dir: cands[0] };
    // Multiple distinct dirs: a set-valued base would still need per-value path
    // checks, which the path pipeline doesn't do, so the base stays unknown.
    // But the set is statically known and finite — reported as `candidates` so
    // the floor can bound a marker with it rather than fail open on "anywhere".
    return { kind: "unknown", candidates: cands };
  }
  // Closed-set $HOME / ${HOME} expand statically whatever the base is (the
  // same closed set the parser applies to path tokens, see path-util). Off
  // when the command reassigns HOME — the expansion is then a guess.
  let homeTarget = homeFixed ? target : expandHomeToken(target);
  // Globs, $VAR / $(…) / backtick expansions can't be resolved at gate time —
  // except a name THIS command assigned a definite value to (`S=/abs; cd $S`),
  // which the assignment dataflow binds (cdLiteralTarget). A bound target goes
  // through everything an absolute literal did: stat + realpath, so a directory
  // that does not exist still reports the runtime cd failure as `unchanged`.
  if (/[?[\]$`*]/.test(homeTarget)) {
    const lit = statics ? cdLiteralTarget(homeTarget, statics, homeFixed) : null;
    if (lit === null) return { kind: "unknown" };
    homeTarget = lit;
  }

  const expanded = expandTilde(homeTarget);
  // Relative literal on an unknown base: runtime dir is <unknown>/<rel>.
  if (!path.isAbsolute(expanded) && cwd === null) return { kind: "unknown" };

  const resolved = path.resolve(cwd ?? "/", expanded);
  try {
    if (!fs.statSync(resolved).isDirectory()) return { kind: "unchanged" };
    // Canonicalize symlinks so `cd ./link && cat ./passwd` (where ./link -> /etc)
    // tracks `/etc` rather than `<cwd>/link` (which would pass `under(p, cwd)`).
    return { kind: "thread", dir: fs.realpathSync(resolved) };
  } catch {
    // cd fails at runtime: under && nothing after it runs; under ; the next
    // command keeps the OLD cwd — exactly what "unchanged" preserves.
    return { kind: "unchanged" };
  }
}

/**
 * The set of directories a marker segment's UNKNOWN base could be at runtime
 * (the /dspa floor's D7 bound — dspa-gate.ts).
 *
 * Soundness: a marker exists because trackEffectiveCwd lost the base. The
 * base is only ever (a) the session cwd, (b) the target of a LITERAL cd that
 * existed when the gate stat'd it, or (c) nowhere knowable — an UNRESOLVABLE
 * cd (variable, glob, `cd -`, …) makes it (c) and it stays (c): no later cd
 * can re-narrow it (even a literal one — the unresolvable side may still be
 * the runtime base if the later cd fails). So:
 *  - any unresolvable persistent cd → `unbounded: true` (the base could be
 *    ANYWHERE — the caller must fail closed, not guess);
 *  - otherwise the base ∈ {session cwd} ∪ {each literal cd's target}: a cd
 *    that could fail at runtime (TOCTOU) leaves its pre-cd base possible,
 *    so candidates only ever grow. Proved-failed cds (target missing) and
 *    subshell/pipeline/backgrounded cds change nothing.
 *
 * The exception to "unresolvable → anywhere": a loop cd whose in-list resolves
 * to several real dirs (`for d in ask exa gallop; do cd "$d"`). Its runtime
 * base ∈ that set (plus the pre-cd base, should every cd fail), so the set
 * joins the candidates instead of unbounding: the in-list is what makes it
 * knowable, and resolveLoopCdCandidates already fails closed on anything that
 * is not (runtime expansion, unexpandable glob, relative under an unknown base,
 * over-cap matches). One such cd also ends the single-base threading below —
 * the base is now the SET, so a later RELATIVE literal cd (`cd sub`, relative to
 * WHICH candidate?) falls into the ordinary unknown → unbounded branch, and
 * only an absolute literal cd (or a `$VAR` cd bound to one — see CdStatics)
 * recovers a definite base.
 *
 * Only persistent top-level cds participate: a ( ) subshell's cd dies with
 * the child, a pipeline stage's cd runs in a subshell, a backgrounded cd is
 * `cd … &` (subshell). resolveCdTarget already classifies those as
 * "unchanged"; the depth/background filter keeps the scan honest for them.
 */
export function cdBaseBounds(
  segments: BashSegment[],
  sessionCwd: string,
  assignments?: ShellAssignment[],
  commandText?: string,
): { unbounded: boolean; candidates: string[] } {
  const candidates: string[] = [sessionCwd];
  let base: CwdBase = sessionCwd;
  let unbounded = false;
  const homeFixed = homeReassigned(segments, assignments);
  // Without the command text the writers scan has nothing to read, so a
  // `$VAR` target cannot be trusted — no statics means no binding.
  const binds = assignments && assignments.length > 0 && commandText ? { assignments, commandText } : null;
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx]!;
    if ((seg.subshellDepth ?? 0) !== 0 || seg.backgrounded) continue;
    if (unbounded) continue;
    const r = resolveCdTarget(seg, base, homeFixed, binds ? { segments, idx, ...binds } : undefined);
    if (r.kind === "unknown") {
      if (r.candidates && r.candidates.length > 0) {
        for (const c of r.candidates) if (!candidates.includes(c)) candidates.push(c);
        base = null; // set-valued from here — see the soundness note above
      } else unbounded = true;
    } else if (r.kind === "thread") {
      base = r.dir;
      if (!candidates.includes(r.dir)) candidates.push(r.dir);
    }
  }
  return { unbounded, candidates };
}

/**
 * Effective cwd for each segment (before that segment's own cd takes effect).
 * null = unknown base (a non-literal cd or a `||` branch made the runtime
 * directory statically unresolvable).
 *
 * Scoping: `( )` subshells run in a child process — a cd inside sets only the
 * subshell's local base and must NEVER persist into the outer scope (runtime:
 * `(cd /x && ls); pwd` still prints the outer cwd). Bases are kept in a
 * per-depth stack indexed by BashSegment.subshellDepth: entering a subshell
 * pushes a copy of the enclosing base (fork inherits cwd), leaving pops back.
 * Top-level behavior is unchanged.
 *
 * Transitions (per segment, at its depth):
 *   • precedingOp `||`     → unknown BEFORE recording — the branch segment's
 *     own runtime cwd is unresolvable (the left side may or may not have run,
 *     and a left cd may or may not have succeeded). EXCEPT a bare `exit`
 *     branch (isShellExit): the shell dies there, so a segment after it proves
 *     the branch was not taken and the left side succeeded — the pre-branch
 *     base is restored for everything after (the branch segment itself still
 *     resolves against the unknown base)
 *   • backgrounded segment → no change (subshell cd doesn't persist)
 *   • resolvable cd        → thread (absolute literal recovers an unknown base)
 *   • non-literal cd       → unknown (sticky until an absolute literal cd)
 *   • conditional-branch cd (if/elif/else then, case item) → thread over a
 *     KNOWN pre-cd base, but the set of DISTINCT branch-cd targets since the
 *     last definite cd is tracked per depth: two or more make the base
 *     unknown — each branch may or may not have run, so "last one wins" would
 *     under-flag the other branch's runtime cwd. One distinct target keeps
 *     its base (conservative: the runtime cwd is that target or the in-bar
 *     pre-cd base). A branch cd NEVER recovers an unknown base — the branch
 *     may not have run, so the runtime cwd is {target, unknown}.
 */
export function trackEffectiveCwd(
  segments: BashSegment[],
  baseCwd: string,
  assignments?: ShellAssignment[],
  commandText?: string,
): CwdBase[] {
  const result: CwdBase[] = [];
  const bases: CwdBase[] = [resolvePathReal(expandTilde(baseCwd), "/")];
  // Base at the start of the current (;) statement, per depth — the || freeze anchor.
  const stmtStarts: CwdBase[] = [bases[0]];
  // Distinct conditional-branch cd targets since the last definite cd, per depth.
  const branchCds: Set<string>[] = [new Set()];
  // Saved parent state while inside a backgrounded subshell list (`cd X && Y &`).
  // A backgrounded list runs in its own subshell: `cd X` applies to later
  // segments inside THAT backgrounded list (e.g. `cd /dir && ./build.sh &`),
  // and the parent base is restored once the backgrounded list ends.
  let bgSaved: { depth: number; base: CwdBase; stmtStart: CwdBase; branchCd: Set<string> } | null = null;
  const homeFixed = homeReassigned(segments, assignments);
  // Same rule as cdBaseBounds: no command text → the writers scan cannot run →
  // a `$VAR` cd target stays unknown.
  const binds = assignments && assignments.length > 0 && commandText ? { assignments, commandText } : null;
  let depth = 0;
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx]!;
    const d = seg.subshellDepth ?? 0;
    // Subshells open/close in document (DFS) order and a segment only exists
    // if every enclosing node produced it, so depth changes are well-formed.
    while (depth < d) { bases.push(bases[depth]); stmtStarts.push(bases[depth]); branchCds.push(new Set()); depth++; }
    while (depth > d) { bases.pop(); stmtStarts.pop(); branchCds.pop(); depth--; }
    if (bgSaved !== null && bgSaved.depth > depth) {
      bgSaved = null;
    }
    if (
      bgSaved !== null &&
      bgSaved.depth === depth &&
      (!seg.backgrounded || seg.precedingOp === "&" || seg.precedingOp === ";")
    ) {
      bases[depth] = bgSaved.base;
      stmtStarts[depth] = bgSaved.stmtStart;
      branchCds[depth] = bgSaved.branchCd;
      bgSaved = null;
    }
    if (seg.precedingOp === ";" || seg.precedingOp === "&") stmtStarts[depth] = bases[depth];
    // The branch segment's runtime cwd is wherever the statement left it —
    // branch-dependent (unknown) only if a cd earlier in the statement could
    // have changed the base. No cd / provably-failed cd → the tracked base
    // holds (the statement's runtime cwd is exactly the tracked one).
    const preBase = bases[depth];
    const terminated =
      !seg.backgrounded && seg.precedingOp === "||" && preBase !== stmtStarts[depth] && isShellExit(seg);
    if (seg.precedingOp === "||" && preBase !== stmtStarts[depth]) bases[depth] = null;
    result.push(bases[depth]);
    if (seg.backgrounded && bgSaved === null) {
      bgSaved = {
        depth,
        base: bases[depth],
        stmtStart: stmtStarts[depth],
        branchCd: new Set(branchCds[depth]),
      };
    }
    const r = resolveCdTarget(seg, bases[depth], homeFixed, binds ? { segments, idx, ...binds } : undefined);
    if (r.kind === "thread") {
      // A branch-dependent cd may not have run: it threads only over a base
      // that was already known, and never recovers an unknown one (the
      // branch's target would be just one of several runtime cwds).
      if (!seg.conditionalBranch || bases[depth] !== null) {
        bases[depth] = r.dir;
        if (seg.conditionalBranch) {
          // Branch-dependent cd: a second distinct target means the post-
          // compound runtime cwd is unresolvable (either branch may have run).
          branchCds[depth].add(r.dir);
          if (branchCds[depth].size >= 2) bases[depth] = null;
        } else {
          branchCds[depth].clear(); // definite cd: the runtime cwd is now exactly r.dir
        }
      }
    } else if (r.kind === "unknown") bases[depth] = null;
    if (terminated) bases[depth] = preBase;
  }
  return result;
}

/**
 * A segment that is exactly a shell `exit` (`exit`, `exit 1`, `exit $?`) and
 * nothing else — no pipe, redirect, substitution, quoting or compound, so it
 * terminates the shell where it runs and carries no operands of its own.
 *
 * `return` is deliberately NOT included even though it also ends a sourced
 * script: in the form halter gates — `bash -c "…"` / `bash script.sh`, a fresh
 * non-sourced shell — `return` at top level is an error, and bash CONTINUES
 * with the original cwd (measured: `bash -c 'cd /nope || return; echo REACHED
 * $PWD'` prints `REACHED /tmp`, status 0). Recovering the cd base after a
 * `return` branch would be unsound there, and whether the script is sourced is
 * not knowable statically.
 */
function isShellExit(seg: BashSegment): boolean {
  return /^exit(\s+[-\w$?]+)?$/.test(seg.text.trim());
}

/**
 * Resolve a for-loop in-list to the set of REAL directories a `cd $var` can
 * land in (realpath — symlinked in-list entries resolve to their target).
 * Returns null (fail closed) when a token makes the set statically
 * unknowable: runtime expansion ($, backtick), expansion inside double
 * quotes, a relative token under an unknown base, an unexpandable glob, or
 * a glob with too many matches. A token whose values are missing or not
 * directories is dropped — the cd fails at runtime for those values.
 */
function resolveLoopCdCandidates(inList: string[], base: CwdBase, homeFixed = false): string[] | null {
  const dirs = new Set<string>();
  for (const raw of inList) {
    let t = raw;
    const q = t.match(/^(['"])(.*)\1$/);
    if (q) {
      if (q[1] === '"' && /[$`]/.test(q[2])) return null; // expansion inside double quotes
      t = q[2];
    }
    if (!homeFixed) t = expandHomeToken(t); // closed-set $HOME (see resolveCdTarget)
    if (/[`$]/.test(t)) return null; // runtime expansion — target not knowable
    if (t.startsWith("~")) t = expandTilde(t);
    let resolved: string;
    if (path.isAbsolute(t)) {
      resolved = t;
    } else {
      if (base === null) return null; // relative token under unknown base
      resolved = path.resolve(base, t);
    }
    if (resolved.search(/[*?[\[]/) !== -1) {
      const pattern = resolved.endsWith("/") ? resolved.slice(0, -1) : resolved;
      let matches: string[];
      try {
        matches = fs.globSync(pattern);
      } catch {
        return null; // bad pattern — fail closed
      }
      if (matches.length > 4096) return null; // too many to verify — fail closed
      for (const m of matches) {
        try {
          const r = fs.realpathSync(m);
          if (fs.statSync(r).isDirectory()) dirs.add(r);
        } catch { /* missing / not a dir — the cd fails for that value */ }
      }
    } else {
      try {
        const r = fs.realpathSync(resolved);
        if (fs.statSync(r).isDirectory()) dirs.add(r);
      } catch { /* missing / not a dir — the cd fails for that value */ }
    }
  }
  return [...dirs];
}

/** Leading env-assignment prefix (VAR=x / _VAR=x) — not the command itself. */
const ENV_ASSIGN_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;

/**
 * A command that reassigns (or unsets) HOME makes the closed-set $HOME
 * expansion a guess: the runtime value is no longer os.homedir(). `HOME=/tmp
 * cd $HOME` lands in /tmp, so threading it to the home dir names the wrong
 * base — and under-flags when the home dir IS the session cwd. Token-based so
 * the assignment has to sit in bash's assignment position: an env prefix
 * before the command word (`HOME=/tmp cd …`) or a `export`/`declare`/`local`/
 * `typeset`/`readonly`/`unset`/`read` command. `echo HOME=/tmp` is an
 * argument, not an assignment, and `MY_HOME=`/`HOME_DIR=` are not HOME. A
 * false positive only reverts to the pre-fix behaviour (no expansion, so the
 * marker prompt). `export HOME=`/`declare HOME=` never become a segment (the
 * parser collects them into `assignments`), so that list is checked too; an
 * `unset` is neither (its node type is `unset_command`, not a STATEMENT_ITEM)
 * — the dataflow layer sees it through `parseCommand().unsets` instead.
 * Residuals: a HOME set by a sourced file or the outer shell is invisible to
 * the gate — bash's own `cd` fallback there is the passwd home, i.e. the same
 * value the closed set assumes.
 */
const HOME_NAME_RE = /(?:^|[^A-Za-z0-9_.])HOME(?:$|[^A-Za-z0-9_.])/;
const HOME_BUILTIN_RE = /^(?:export|declare|local|typeset|readonly|unset|read)$/;

/** True when the command reassigns HOME (closed-set $HOME disabled). */
export function homeReassigned(
  segments: BashSegment[],
  assignments?: ShellAssignment[],
): boolean {
  for (const seg of segments) {
    const tokens = tokenizeSegment(seg.text);
    let i = 0;
    while (i < tokens.length && ENV_ASSIGN_RE.test(tokens[i])) {
      if (tokens[i].startsWith("HOME=")) return true; // env prefix: HOME=/tmp cd …
      i++;
    }
    if (tokens[i] && HOME_BUILTIN_RE.test(tokens[i])
      && tokens.slice(i + 1).some((t) => HOME_NAME_RE.test(t))) {
      return true;
    }
  }
  return assignments?.some((a) => a.name === "HOME") ?? false;
}

/** Path-aware commands that operate on the cwd when given no file args. */
const CWD_DEFAULT_COMMANDS = new Set(["ls", "find", "du", "rg", "fd"]);

// Redirect operators. Output: [N]>, [N]>>, [N]&>, [N]>&(. Input: [N]< — but
// not the heredoc forms (<< / <<<), which carry DATA, not a file target.
// The target may be glued to the operator (2>/dev/null) or a separate token.
// Shared with dspa-gate's quote-aware self-write scan (checkRmTargets).
export const OUT_REDIRECT_RE = /^(\d*(?:&?>>?|>&))(.*)$/;
export const IN_REDIRECT_RE = /^(\d*<)(?!<)(.*)$/;
export const BARE_REDIRECT_RE = /^(?:\d*(?:&?>>?|>&)|\d*<)$/;

/** A `..` that is its OWN path segment — `..`, `../x`, `src/../x` — the only
 *  shape that makes a word's location depend on a parent directory. The clause
 *  this replaces accepted `..` ANYWHERE before a `/`, which made a git revspec
 *  (`origin/main..HEAD`) and a slash-bearing quoted label
 *  (`=== ahead/behind (local..origin/main) ===`) look dot-relative: after a cd
 *  they were re-based into locations the command never touches
 *  (`$HOME/Strata/origin/main..HEAD`) and the revspec even surfaced a
 *  fake `$HOME/Strata/origin` outside-dir (three 2026-10-24 ledger rows). */
const DOT_SEGMENT_RE = /(^|\/)\.\.(\/|$)/;

/**
 * A word whose location the EFFECTIVE cwd decides, because it is a relative
 * path: `./x`, `../x`, any `..`-bearing relative (`DOT_SEGMENT_RE`) — and the
 * folder-bearing RELATIVE form with no leading dot (`bin/ls`,
 * `.venv/bin/python`, `rel/x.sh`).
 *
 * The dotless form matters at ONE position, and only there: a program word.
 * `classifyArgv0` calls any `/`-bearing program word "qualified" and the
 * parser mints its location as a path (G4) — resolved against the SESSION
 * cwd. Without this clause that minted location was never re-resolved, so
 * `cd X && rel/x.sh` was modeled as `<session-cwd>/rel/x.sh`: inside the
 * base, no outside-dir, and no path grant even possible, while bash execs
 * `X/rel/x.sh`. The ledger tell was the interpreter shape — a floor path
 * under the session cwd that exists nowhere, beside a judge report of the
 * venv interpreter's real target (2026-11-08 judge.jsonl, 4 rows).
 *
 * It is deliberately NOT accepted at an operand position: the parser mints no
 * path for a bare-relative operand (`isPathCandidate` wants `/`, `~/`, `./` or
 * `..`), so threading one would INVENT a location — which is exactly how a
 * git revspec (`origin/main..HEAD`) and a slash-bearing quoted label surfaced
 * as fake outside-dirs (three 2026-10-24 ledger rows). Making the floor see
 * those operands at all is a separate, larger question, recorded as a known
 * gap (docs/dspa-redesign.md).
 *
 * Runtime-expansion forms are excluded: the parser mints them as opaque refs,
 * and a string-join on `$VAR/x` names no place.
 */
export function isCwdRelativeWord(text: string): boolean {
  if (text.startsWith("/") || text.startsWith("~") || hasRuntimeExpansionText(text)) return false;
  return text.includes("/") || DOT_SEGMENT_RE.test(text);
}

/** Token names a location resolvable (or already marker-flagged) by the path set.
 * Exported for the parser's own subcommand-shaped operand rules (git), so a
 * minted location and the base flag cannot disagree about who covers it. */
export function isResolvableTarget(t: string, hasExpansion = true): boolean {
  if (
    t.startsWith("/") || t.startsWith("~") ||
    t.startsWith("./") || t.startsWith("../") || DOT_SEGMENT_RE.test(t)
  ) {
    return true;
  }
  if (!hasExpansion) return false;
  return hasRuntimeExpansionText(t);
}

/**
 * Subshell / pipeline / group-list segments: an INNER cd sets a local base
 * for the rest of the segment. The top-level state machine ignores inner cds
 * (a subshell cwd does not persist), so the access check looks inside:
 * (cd /var && ls) lists /var. The local base starts at the outer base and is
 * updated by each inner cd (literal → thread; nonexistent literal → no
 * change; non-literal → unknown). Any path-aware command inside the segment
 * then operates under that local base. Residual: unspaced operator joins
 * (`(cd /var&&ls)`) defeat the token scan — the parser sees them, this
 * scan does not.
 */
function subshellBaseAccess(tokens: string[], base: CwdBase, homeFixed = false): string | null {
  let localBase: CwdBase = base;
  let hasAccess = false;
  let i = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (ENV_ASSIGN_RE.test(t)) { i++; continue; }
    const cmd = path.basename(t).toLowerCase();
    if (cmd === "cd" || cmd === "pushd" || cmd === "popd") {
      i++;
      let target: string | null = null;
      let invalid = false;
      while (i < tokens.length) {
        const nt = tokens[i];
        if (nt === "--" || nt === "-L" || nt === "-P") { i++; continue; }
        if (nt !== "-" && nt.startsWith("-")) { invalid = true; break; }
        if ([";", "&&", "||", "|", "|&", "&", "(", ")"].includes(nt)) break;
        target = stripEscapes(nt);
        i++;
        break;
      }
      if (invalid) localBase = null;
      else if (target === null) localBase = os.homedir(); // bare cd → $HOME
      else {
        // Closed-set $HOME / ${HOME} — same rule as resolveCdTarget.
        const homeTarget = homeFixed ? target : expandHomeToken(target);
        if (homeTarget === "-" || /\$\(|`/.test(homeTarget) || /[?*\[\]$]/.test(homeTarget)) localBase = null;
        else {
          const expanded = expandTilde(homeTarget);
          if (path.isAbsolute(expanded)) {
            try {
              if (fs.statSync(expanded).isDirectory()) localBase = fs.realpathSync(expanded);
              // nonexistent: the inner cd fails — localBase unchanged
            } catch { /* unchanged */ }
          } else if (localBase !== null) {
            const next = path.resolve(localBase, expanded);
            try {
              if (fs.statSync(next).isDirectory()) localBase = fs.realpathSync(next);
              // nonexistent: the inner cd fails — localBase unchanged
            } catch { /* unchanged */ }
          } else {
            localBase = null;
          }
        }
      }
      continue;
    }
    if (pathAwareCommands.has(cmd)) hasAccess = true;
    i++;
  }
  if (!hasAccess) return null;
  return localBase === null ? UNKNOWN_CWD_MARKER : localBase;
}

/**
 * The filesystem target a segment falls back to when it names no resolvable
 * path of its own: the directory it runs under.
 *
 * parseCommand does not collect `cd` targets (a cd performs no file access),
 * so the outside-cwd bar for "what happens under a threaded base" lives here.
 * A path-aware segment whose stage tokens name no resolvable target
 * (`/x`, `~/x`, closed-set $HOME, `./x`, `../x`, or an expansion — the last
 * already marker-flagged by the parser) operates on the base itself:
 * `cd /var/tmp && ls`, `cd $D && find .`, `cd /var/tmp && cat main.txt`.
 * Bare names under an outside base are exactly the access the
 * directory-granularity approval covers, so they do not suppress the flag.
 * No-arg commands only flag when they default to the cwd (ls, find) —
 * stream readers (cat, wc, head, …) read stdin and touch no directory.
 * Likewise a redirect to a bare name (`cd /var/tmp && echo x > out.txt`)
 * writes the base even when the command is not path-aware — bare redirect
 * targets are not path candidates, so the path set never sees them.
 * Subshell/pipeline/group segments are scanned for an inner cd (see
 * subshellBaseAccess). Returns the base (or the unknown-cwd marker), or null
 * when the segment has a resolvable/opaque target of its own (already in the
 * path set) or performs no directory access (e.g. `echo`, `pwd`, `wc -l`).
 * D20 (2026-09-13): a PATH-LIKE bare arg (contains `/`) forces the base flag
 * even when the segment also names resolvable targets — under a tracked base
 * it can live nowhere else (`cd X && python3 scripts/x.py --source /data`).
 * The pre-D20 early return on the FIRST resolvable target made `sawBareArg`
 * dead in any mixed segment: one absolute path anywhere dropped the base
 * flag (the 2026-09-13 D13 ledger line — the judge reported the cd base the
 * floor's path set never saw). Bare no-slash args keep the old rule (only
 * flag when NO resolvable target exists — `needle` in `rg needle /data` is a
 * search term, not a file); a slash-bearing non-path (a `jq '.a/b'` filter,
 * a grep pattern) false-flags — accepted: the prompt only fires when the
 * base is outside the manual bar, and the user typed the cd.
 */
/**
 * The program a stage runs, past env-assignment prefixes and any
 * prefix/wrapper chain (G6's fixpoint unwrapper). Keying on the head word
 * instead reads the WRAPPER as the program: `cd /etc && nice ls` looks like a
 * segment running `nice`, which is neither path-aware nor a cwd-defaulting
 * command nor a write verb nor an interpreter — so the stage looked inert and
 * the base it operated on was never flagged. `index` is where that program's
 * argv starts, so the caller skips exactly the prefixes and the program.
 */
/** Which program a stage runs, past any wrapper (`timeout 60 cp …` is `cp`),
 *  and where its operands start. Exported for the copy-payload reader
 *  (analysis/moved-content), which must ask the SAME question about the same
 *  stage — a second walk is how a wrapper stops being transparent. */
export function stageCommand(words: string[]): { cmd: string; index: number; capped: boolean } {
  let k = 0;
  while (k < words.length && ENV_ASSIGN_RE.test(words[k])) k++;
  const head = k < words.length ? path.basename(words[k]).toLowerCase() : "";
  const wrapped = resolveDelegatedTokens(words.slice(k));
  if (wrapped?.capped) return { cmd: head, index: k, capped: true };
  // `command -v ls` runs no command: keep the head word, as before.
  if (!wrapped || wrapped.lookup) return { cmd: head, index: k, capped: false };
  return { cmd: wrapped.cmd, index: k + wrapped.index, capped: false };
}

/** Does this git stage work ON the directory it runs in, with nothing else
 *  naming the target? `cd repo && git apply p` rewrites that working tree,
 *  `cd repo && git init` builds its `.git` there; `git -C /repo apply p` and
 *  `git init DIR` name the place outright, so the mint covers those and the
 *  base stays out of it. Both layers ask the same question — `baseAccessPath`
 *  (the segment touches its base, read bar) and `baseWriteAccess` (writes it).
 *  git is absent from the path-aware and write-verb tables for a good reason
 *  (its operands are revisions and refs), so this is its own door. */
function gitWritesItsBase(args: string[]): boolean {
  const roles = gitOperandRoles(args);
  if (!roles || !roles.writesRepo || roles.repoIdx >= 0) return false;
  // A write operand that names a place outright carries the write itself.
  // A BARE word is the shell's cwd's child and the parser never mints it, so
  // the base carries it — D20's rule, shared with every other write verb.
  return roles.writes.every((i) => !isResolvableTarget((args[i] ?? "").replace(/^["']|["']$/g, ""), false));
}

export function baseAccessPath(seg: BashSegment, base: CwdBase, homeFixed = false): string | null {
  const quotedTokens = tokenizeSegmentQuoted(seg.text);
  const tokens = quotedTokens.map((t) => t.text);
  let ti = 0;
  while (ti < tokens.length && ENV_ASSIGN_RE.test(tokens[ti])) ti++;
  const first = tokens[ti] ? path.basename(tokens[ti]).toLowerCase() : "";

  const stages = splitQuotedStages(quotedTokens.slice(ti));
  if (seg.hasSubshell || stages.some((st) => st[0] && (st[0].text === "(" || st[0].text === "{"))) {
    return subshellBaseAccess(tokens, base, homeFixed);
  }

  // EVERY pipeline stage resolves its operands under the base: a pipeline
  // shares one effective cwd, so a later stage's bare operand lands in the
  // re-based directory (`cd /etc && true | cat passwd` reads /etc/passwd —
  // the 2026-10-17 round-6 reproducers). Only stage 0 reads the terminal's
  // stdin; stage 2+ read the pipe, which does not make their explicit file
  // operands stdin. (`;`/`&&`/`||` already split into separate segments.)
  //
  // The saw* flags stay SEGMENT-wide on purpose: a bare no-slash operand in a
  // later stage is a pattern/search term when any stage of the pipe names a
  // resolvable target (`cat /etc/passwd | grep root`), so suppressing it on
  // the stage's own tokens alone would re-introduce the D20-era FPs.
  let sawBareArg = false;
  let sawPathLikeBare = false; // D20: contains `/` — resolves under the base
  let sawResolvable = false;
  let sawPathAware = false;
  let sawCwdDefault = false;
  let gitWritesBase = false;
  let bareRedirectTarget = false;

  for (const stage of stages) {
    let k = 0;
    while (k < stage.length && ENV_ASSIGN_RE.test(stage[k].text)) k++;
    const head = stage[k];
    if (!head) continue;
    const st = stageCommand(stage.map((t) => t.text));
    // A chain too deep to name a program says nothing about what it touches —
    // assume it touches the base (fail closed).
    if (st.capped) return base === null ? UNKNOWN_CWD_MARKER : base;
    const cmd = st.cmd;
    const rest = stage.slice(st.index + 1);
    const pathAware = cmd !== "" && pathAwareCommands.has(cmd);
    if (pathAware) sawPathAware = true;
    if (CWD_DEFAULT_COMMANDS.has(cmd)) sawCwdDefault = true;
    // git is in neither table: its verb is the SUBCOMMAND, so the generic
    // rules cannot see that `init` / `apply` / `am` work ON the directory. Only
    // when nothing else names the target: with a `-C DIR` flag (or a `git init
    // DIR` operand) that location is minted, and the base is not involved.
    if (cmd === "git" && gitWritesItsBase(rest.map((t) => t.text))) gitWritesBase = true;

    // Redirect to a bare name reads/writes the base (see above).
    for (let i = 0; i < rest.length; i++) {
      const tok = rest[i].text;
      let targetTok: QuotedToken | null = null;
      const m = tok.match(OUT_REDIRECT_RE) ?? tok.match(IN_REDIRECT_RE);
      if (m) {
        // `2>&1` parses as target "&1" — an fd reference, not a file. The
        // startsWith("&") check below skips it (log FP: counted as a bare
        // redirect target, adding a spurious base access / `.` outside-dir).
        targetTok = m[2] !== ""
          ? { ...rest[i], text: m[2] }
          : (rest[i + 1] ?? null);
      } else if (BARE_REDIRECT_RE.test(tok)) {
        targetTok = rest[i + 1] ?? null;
      }
      if (targetTok === null || targetTok.text.startsWith("&")) continue; // fd duplication (2>&1, > &1)
      if (!isResolvableTarget(targetTok.text, targetTok.hasExpansion ?? true)) bareRedirectTarget = true;
    }

    if (!pathAware) continue;

    // Separate command arguments from redirects so pattern/script argument
    // positions (grep/rg patterns, sed scripts, awk programs/data, shuf
    // ranges, inline code) are skipped with the exact same index logic
    // parseCommand uses.
    const cmdArgs: QuotedToken[] = [];
    const inRedirectTargets: QuotedToken[] = [];
    for (let i = 0; i < rest.length; i++) {
      const qt = rest[i];
      const token = qt.text;
      const mOut = token.match(OUT_REDIRECT_RE);
      if (mOut) {
        if (mOut[2] === "") i++; // unglued (`> file`): skip the target token too
        continue;
      }
      const mIn = token.match(IN_REDIRECT_RE);
      if (mIn) {
        const target = mIn[2] !== "" ? { ...qt, text: mIn[2] } : (rest[++i] ?? null);
        if (target && !target.text.startsWith("&")) inRedirectTargets.push(target);
        continue;
      }
      cmdArgs.push(qt);
    }
    const skipArgs = nonFileArgIndices(cmd, cmdArgs.map((a) => a.text));

    const evalFileToken = (qt: QuotedToken, isFlaggedArg: boolean): void => {
      let t = qt.text;
      if (isFlaggedArg && t.startsWith("-")) {
        const eq = t.indexOf("=");
        if (eq === -1 || eq >= t.length - 1) return; // bare flag / empty value
        t = t.slice(eq + 1);
      }
      // D20: no early return — a LATER bare arg still resolves under the
      // base, and a bare arg BEFORE it must not be dismissed by it.
      if (isResolvableTarget(t, qt.hasExpansion ?? true)) { sawResolvable = true; return; }
      sawBareArg = true;
      if (t.includes("/")) sawPathLikeBare = true;
    };
    for (let i = 0; i < cmdArgs.length; i++) {
      if (skipArgs.has(i)) continue;
      evalFileToken(cmdArgs[i], true);
    }
    for (const rt of inRedirectTargets) evalFileToken(rt, false);
  }

  // A tree-writing git subcommand with no location of its own operates on the
  // base the shell put it in: `cd /etc && git apply p.patch` rewrites /etc's
  // working tree, `cd /etc && git init` builds /etc/.git. Nothing else covers
  // it — git's bare words are never minted (its arguments are refs), and the
  // floor's `baseWriteAccess` proxy cannot: a command the manual layer
  // auto-allows never reaches the floor. Both shapes auto-allowed while
  // `cd /etc && touch f` prompted (measured 2026-12-28); the read-only
  // subcommands (`status`, `log`, `diff`) never join and stay as they were.
  if (gitWritesBase) return base === null ? UNKNOWN_CWD_MARKER : base;

  if (!sawPathAware && !bareRedirectTarget) return null;
  // No path-aware stage but a bare redirect target (`echo x > f`): the file
  // lands in the base, which is all this segment says (D7 sentinel stop when
  // the base itself is unresolvable).
  if (!sawPathAware) return base === null ? UNKNOWN_CWD_MARKER : base;

  // D20: a path-like bare arg resolves under the base even when the segment
  // also names resolvable targets (see the D20 note above).
  if (sawPathLikeBare) return base === null ? UNKNOWN_CWD_MARKER : base;
  // Old rule, preserved exactly: bare no-slash args flag only when the
  // segment names no resolvable target of its own.
  if (sawBareArg && !sawResolvable) return base === null ? UNKNOWN_CWD_MARKER : base;
  // No file args: only cwd-defaulting commands access the directory.
  return !sawResolvable && sawCwdDefault ? (base === null ? UNKNOWN_CWD_MARKER : base) : null;
}

/**
 * True when a segment WRITES its base (the cwd it runs under) instead of a
 * resolvable target of its own — the write-mode twin of baseAccessPath.
 * baseAccessPath models "operates on the base" as an undifferentiated touch
 * and is checked against the READ bar; a write on a base that is read-
 * allowed but not write-granted would sail through (2026-09-12 dspa
 * incident: a heredoc python rewrote a source file under a read-allowed,
 * non-write-granted extension dir; Q1 says scope grants are the user's
 * call, never the judge's). Three deterministic classes:
 *  - a bare output-redirect target (`echo x > f`, `cmd >> f`, `cmd 2> f`)
 *    — the file lands in the base, in ANY stage of the pipe (`cat x | wc -l
 *    > f`). Resolvable targets and fd references (2>&1, >&1) don't count;
 *    input redirects (`<`) read the base.
 *  - opaque inline-code execution: an interpreter (script or shell) fed by
 *    a heredoc or a -c/-e payload. The floor does not interpret script
 *    bodies (D1), so the code may write anywhere under the base. A path-
 *    qualified script FILE is not inline code — its content rides fenced
 *    in the judge packet (findExecutedScripts), which stays the backstop.
 *  - a write-verb stage (D21) with a base-resolving target: the file
 *    lands under the base and the path set sees only the base (D20's
 *    base flag). A pipeline shares the effective cwd, so any stage
 *    counts (`cat x | tee f`). Resolvable targets enter the path set
 *    themselves (read bar / D19 handle them). git has no VERB here — it is
 *    subcommand-dependent (status/log don't write) — but `apply`/`am`/`init`
 *    join through their own subcommand test, since what they rewrite (or, for
 *    `init`, create) is the base. Its READ-bar twin in `baseAccessPath` is the
 *    half that makes the question reachable: a segment no layer flags never
 *    reaches a prompt, so this proxy alone could not cover `cd /etc && git init`.
 * Subshells are not modeled here (baseAccessPath's subshell scan already
 * flags their base for the read bar).
 */

export function baseWriteAccess(seg: BashSegment): boolean {
  // Quote-aware tokenization & stage splitting (matching baseAccessPath) so
  // quoted pipes like `grep "a|b" > out` are not split into bogus stages.
  const quotedTokens = tokenizeSegmentQuoted(seg.text);
  let ti = 0;
  while (ti < quotedTokens.length && ENV_ASSIGN_RE.test(quotedTokens[ti].text)) ti++;
  const first = quotedTokens[ti] ? path.basename(quotedTokens[ti].text).toLowerCase() : "";
  if (first.startsWith("(") || first.startsWith("{")) return false;

  // Every stage of the pipe resolves operands under the base (same reasoning
  // as baseAccessPath): `cat x | wc -l > out` writes the base, not only the
  // head stage's redirect.
  const stages = splitQuotedStages(quotedTokens.slice(ti));

  // (1) Bare output-redirect target: the file lands in the base.
  for (const stage of stages) {
    for (let i = 0; i < stage.length; i++) {
      const qt = stage[i];
      const tok = qt.text;
      const mOut = tok.match(OUT_REDIRECT_RE);
      if (mOut) {
        const targetTok = mOut[2] !== "" ? { ...qt, text: mOut[2] } : (stage[i + 1] ?? null);
        if (targetTok === null || targetTok.text.startsWith("&") || /^\d+$/.test(targetTok.text)) continue; // fd duplication
        if (!isResolvableTarget(targetTok.text, targetTok.hasExpansion ?? true)) return true;
        continue;
      }
      if (BARE_REDIRECT_RE.test(tok) && tok.includes(">")) {
        // Bare `<` is an input redirect (a read); only the `>` forms write.
        const targetTok = stage[i + 1] ?? null;
        if (
          targetTok !== null
          && !targetTok.text.startsWith("&")
          && !/^\d+$/.test(targetTok.text)
          && !isResolvableTarget(targetTok.text, targetTok.hasExpansion ?? true)
        ) {
          return true;
        }
      }
    }
  }

  // (3) Write-verb stage with a base-resolving target (D21 / G3): reuse the
  // single source of truth (`writeOperandIndices` in analysis/write-roles.ts)
  // so verbs like rm/truncate/gzip/xz/perl -i/sort -o stay in sync with the
  // write bar and read-only operands (e.g. `cp bare_src /tmp/dst`) do not
  // false-flag the base as written.
  for (const st0 of stages) {
    const stageTexts = st0.map((t) => t.text);
    const st = stageCommand(stageTexts);
    if (st.capped) return true; // no program identity: assume it writes the base
    const cmd = st.cmd;
    const stageArgs = stageTexts.slice(st.index + 1);
      // git is absent from the verb table because its verb is the SUBCOMMAND
    // (`status` reads, `apply` rewrites the working tree).
    if (cmd === "git" && gitWritesItsBase(stageArgs)) return true;
    const skipVerbArgs = nonFileArgIndices(cmd, stageArgs);
    const writeIdx = writeOperandIndices(cmd, stageArgs, skipVerbArgs);
    for (const ai of writeIdx) {
      let t = stageArgs[ai];
      if (t === undefined) continue;
      if (t.startsWith("-")) {
        const eq = t.indexOf("=");
        if (eq === -1 || eq >= t.length - 1) continue;
        t = t.slice(eq + 1);
      }
      if (/^\d+$/.test(t)) continue;
      if (!isResolvableTarget(t, st0[st.index + 1 + ai]?.hasExpansion ?? true)) return true;
    }
  }

  // (2) Inline code under the base — but the BODY decides, not the shape of
  // the call. An interpreter whose code the parser could read and which
  // contains no write primitive reads the base, it does not write it.
  for (const stage0 of stages) {
    const stageTexts = stage0.map((t) => t.text);
    const st = stageCommand(stageTexts);
    if (st.capped) return true; // no program identity: assume it writes the base
    const cmd = st.cmd;
    const shell = SHELL_INTERPRETERS.has(cmd);
    if (!SCRIPT_INTERPRETERS.has(cmd) && !shell) continue;
    const rest = stageTexts.slice(st.index + 1);
    const hasHeredoc = seg.ops.includes("<<") || rest.some((t) => t.startsWith("<<"));
    const hasInlineFlag = rest.includes("-c") || rest.includes("-e");
    if (!hasHeredoc && !hasInlineFlag) continue;
    if (codeBodiesWrite(seg.codeBodies ?? [], shell)) return true;
  }
  return false;
}

/** Quote-aware pipeline-stage split over tokenized segment text. */
function splitQuotedStages(tokens: QuotedToken[]): QuotedToken[][] {
  const stages: QuotedToken[][] = [];
  let cur: QuotedToken[] = [];
  for (const qt of tokens) {
    if (!qt.quoted && (qt.text === "|" || qt.text === "|&")) {
      stages.push(cur);
      cur = [];
    } else {
      cur.push(qt);
    }
  }
  stages.push(cur);
  return stages;
}

/**
 * Tokens whose filesystem location depends on the effective cwd:
 * `./x`, `../x` (and ..-bearing relatives), the folder-bearing relative
 * program word (`bin/ls` — see isCwdRelativeWord for why only a program word),
 * and the statically resolvable `$PWD` / `${PWD}` forms (closed set — `$PWD`
 * means "wherever the cd chain left us"; any other expansion is a computed
 * path and stays opaque).
 * `rel` is the cwd-relative remainder (empty string = the directory itself).
 */
interface CwdDependentToken {
  readonly isPwd: boolean;
  readonly rel: string;
  /** The word carries a runtime expansion (`$`, backtick) — the parser refuses
   *  to open its braces for such a word, and the re-based mint must not open
   *  them either or the two records stop matching (see relativeWord). */
  readonly dynamic: boolean;
  /** Part of the word is quoted, so its braces spell part of its name
   *  (`cat './{a,b}/x'`) — same reason, same sync obligation. */
  readonly quoted: boolean;
  /** The token sits at a WRITE-operand position of its command (G3) — the
   *  post-cd re-resolution of a `cd ~/.pi/agent && mkdir ./x` has to carry the
   *  role, or the write bar never sees the re-based location. */
  readonly isWrite: boolean;
  /** The token is the PROGRAM word, not an operand. A program word is located
   *  at the path the shell was told (D34, see resolvePathLexical): the
   *  re-base must not follow its symlink either, or `cd X && ./link/tool`
   *  re-appears at a folder the operator never named. */
  readonly isArgv0?: boolean;
}

/** A word whose location depends on the effective cwd because it is relative
 *  with a dot (`./x`, `../x`, any `..`-bearing RELATIVE PATH — see
 *  DOT_SEGMENT_RE for why a bare `..` occurrence does not qualify). */
function isDotRelativeWord(text: string): boolean {
  return text.startsWith("./") || DOT_SEGMENT_RE.test(text);
}

function cwdDependentTokens(seg: BashSegment): CwdDependentToken[] {
  const out: CwdDependentToken[] = [];
  const quotedTokens = tokenizeSegmentQuoted(seg.text);
  // Split into pipeline stages so pattern/script positions per stage are skipped.
  const stages = splitQuotedStages(quotedTokens);

  for (const stage of stages) {
    let ti = 0;
    while (ti < stage.length && ENV_ASSIGN_RE.test(stage[ti].text)) ti++;
    // argv0 re-bases too: parseCommand models a relative program word as a path
    // (an executed file), so a post-cd `./evil.sh` must move with its operands.
    // Skipping argv0 left `cd /tmp && ./evil.sh` modeled as <session-cwd>/evil.sh
    // — inside the base, auto-allowed, while bash runs /tmp/evil.sh.
    const argv0 = stage[ti];
    if (argv0) {
      if ((argv0.hasExpansion ?? true) && /^\$\{?PWD\}?\//.test(argv0.text)) {
        out.push({ isPwd: true, rel: argv0.text.slice(argv0.text.indexOf("/") + 1), isWrite: false, dynamic: argv0.hasExpansion ?? true, quoted: argv0.quoted, isArgv0: true });
      } else if (isCwdRelativeWord(argv0.text)) {
        out.push({ isPwd: false, rel: argv0.text, isWrite: false, dynamic: argv0.hasExpansion ?? true, quoted: argv0.quoted, isArgv0: true });
      }
    }
    const cmd = argv0 ? path.basename(argv0.text).toLowerCase() : "";
    const rest = stage.slice(ti + 1);
    const skip = cmd && pathAwareCommands.has(cmd)
      ? nonFileArgIndices(cmd, rest.map((r) => r.text))
      : new Set<number>();
    const writeIdx = cmd && pathAwareCommands.has(cmd)
      ? writeOperandIndices(cmd, rest.map((r) => r.text), skip)
      : new Set<number>();
    for (let i = 0; i < rest.length; i++) {
      if (skip.has(i)) continue;
      const qt = rest[i];
      let t = qt.text;
      if (t.startsWith("-")) {
        const eq = t.indexOf("=");
        if (eq === -1 || eq >= t.length - 1) continue; // bare flag or empty value
        t = t.slice(eq + 1);
      }
      // Only cwd-dependent tokens need re-resolving: ./x, ../x, $PWD/x.
      // Absolute and ~/ paths resolve identically under any cwd.
      if ((qt.hasExpansion ?? true) && (t === "$PWD" || t === "${PWD}")) {
        out.push({ isPwd: true, rel: "", isWrite: writeIdx.has(i), dynamic: true, quoted: qt.quoted });
        continue;
      }
      if ((qt.hasExpansion ?? true) && (t.startsWith("$PWD/") || t.startsWith("${PWD}/"))) {
        out.push({ isPwd: true, rel: t.slice(t.indexOf("/") + 1), isWrite: writeIdx.has(i), dynamic: true, quoted: qt.quoted });
        continue;
      }
      if (isDotRelativeWord(t)) {
        out.push({ isPwd: false, rel: t, isWrite: writeIdx.has(i), dynamic: qt.hasExpansion ?? true, quoted: qt.quoted });
      }
    }
  }
  return out;
}

/**
 * The record for one cwd-dependent token, resolved under `base`. Minted through
 * the SAME brace-opening the parser applies to the same word
 * (`mintWord` in analysis/path-word): a dot token carrying an openable group
 * (`./{a,b}/x`) reaches the path set as one location PER BRANCH, so the stale
 * resolution that gets dropped and the re-based one that gets added must open
 * the group too — minting it whole made both wrong at once: the pre-cd pair
 * survived as a phantom outside-dir (nothing matched it to drop) while the
 * re-base added one unopened string no run can produce
 * (measured: `cd /tmp && ls ./{a,b}/x` → `/…Projects/a/x`, `/…Projects/b/x`,
 * `/tmp/{a,b}/x`). A word the parser refuses to open (dynamic, or quoted)
 * stays single-location here as well — that is what keeps the two in step.
 *
 * String join, NOT path.join for the marker: join normalizes `..` so the marker
 * escapes (`<unresolved-cwd>/../x` → `../x`) and a bare relative token lands in
 * the outside set — displayed as its dirname (`.`, `node_modules/.bin`).
 * Keeping the marker prefix intact makes the prompt read `outside <unresolved-cwd>`.
 */
function relativeWord(token: CwdDependentToken, base: CwdBase): PathWord {
  const resolve = (word: string): string =>
    base === null
      ? (word ? `${UNKNOWN_CWD_MARKER}/${word.replace(/^\.\//, "")}` : UNKNOWN_CWD_MARKER)
      : token.isArgv0 ? resolvePathLexical(word, base) : resolvePathReal(word, base);
  return mintWord(token.rel, resolve, { quotedBraces: token.quoted, dynamic: token.dynamic });
}

/**
 * Re-resolve a segment's cwd-dependent path tokens against its effective base.
 * parseCommand resolves relative tokens against the session cwd, so in
 * post-`cd` segments they land in the wrong place and outside-cwd approval
 * never sees the real runtime location. With `base === null` (unknown base)
 * the tokens resolve to a marker path that is outside every allowed dir —
 * forcing path approval, which is the only safe outcome when the runtime
 * location is unresolvable.
 *
 * `skipDotPaths` — when the base equals the session cwd, parseCommand already
 *  resolved ./../ tokens against it; collect only the $PWD tokens it never saw.
 *
 * One record per TOKEN, text as typed: these are words the parser resolved
 * against the wrong base, so the record is where the re-based location and the
 * spelling the operator typed stay together (a token naming several places
 * through a brace group is still ONE record, with one location per place).
 *
 * `writeLocations` is the subset those tokens hold in a WRITE role (the same
 * `writeOperandIndices` answer the write bar uses, see cwdDependentTokens) —
 * the caller needs both sets, and tokenizing the segment twice is how the two
 * once disagreed.
 */
export function reResolveCwdDependentParts(
  seg: BashSegment,
  base: CwdBase,
  opts?: { skipDotPaths?: boolean },
): { words: PathWord[]; writeLocations: string[] } {
  const words: PathWord[] = [];
  const writeLocations: string[] = [];
  for (const token of cwdDependentTokens(seg)) {
    if (opts?.skipDotPaths && !token.isPwd) continue;
    const word = relativeWord(token, base);
    words.push(word);
    if (token.isWrite) writeLocations.push(...word.locations);
  }
  return { words, writeLocations };
}

/** The session-cwd resolutions parseCommand emits for a segment's cwd-dependent
 * relative tokens (./../ relatives and the relative program word — the $PWD
 * forms never reach the parser's path set). For dot tokens expandTilde/expandHomeToken are identity, so this is
 * exactly the parser's own `resolvePathReal(expandTilde(arg), cwd)` per token.
 *
 * analyzeCommand removes these when the segment's effective base differs from
 * the session cwd: the pre-cd resolution names a location the command never
 * touches at runtime (the cd either ran or it did not — under a LITERAL cd
 * that existed when the gate stat'd it, it ran). Kept, it is a phantom
 * outside-dir (the prompt claims the pre-cd location) and a dead grant (an
 * always-for-dir approval for a path the command cannot reach). The base
 * resolution (or the unknown-cwd marker) replaces it.
 *
 * One string per PLACE, brace-opened by the same `mintWord` recipe the parser
 * used (see relativeWord) — the removal matches on the location string, so a
 * group opened here but not there (or the reverse) silently keeps the phantom.
 */
export function staleCwdResolutions(seg: BashSegment, sessionCwd: string): string[] {
  const out: string[] = [];
  for (const token of cwdDependentTokens(seg)) {
    if (token.isPwd) continue;
    const word = relativeWord(token, sessionCwd);
    out.push(...word.locations);
  }
  return out;
}
