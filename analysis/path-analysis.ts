import path from "node:path";
import os from "node:os";
import fs from "node:fs";
import { allowedReadPaths, allowedWritePaths, warnPaths, PROC_SECRET_RE, isTrustedScriptPath } from "../config";
import { under, isUnresolvedPath, expandTilde } from "./path-util";

// ── Relative path detection ──

/** Pre-compiled regex for relative path detection (./foo, ../foo). */
const RELATIVE_PATH_RE = /^\.\/|^\.\.\//;
/** Pre-compiled regex for .env.* pattern detection. Exported for the credential
 * ceiling, which refuses env files whatever they end with (V-c). */
export const ENV_FILE_RE = /^\.env\.[^/]*$/i;

/**
 * Check if the first token is a relative path (./foo, ../foo).
 * Absolute paths (/bin/cat, /usr/bin/find) are allowed through.
 */
export function isFirstTokenRelativePath(segment: string): boolean {
  const token = segment.trim().split(/\s+/)[0];
  return RELATIVE_PATH_RE.test(token);
}

/**
 * Check if a segment string contains any relative path token (./foo, ../foo).
 * Covers both the first token and arguments.
 */
export function hasRelativePath(segment: string): boolean {
  const tokens = segment.trim().split(/\s+/);
  for (const token of tokens) {
    if (RELATIVE_PATH_RE.test(token)) return true;
  }
  return false;
}

// ── Path resolution ──

/**
 * Memo for resolvePathReal, keyed by the fully resolved (absolute,
 * normalized) path. The real-path of an existing prefix is stable for the
 * process's lifetime — same staleness class as getHomePiDir/HOME_REAL —
 * and every analysis pass re-resolves the same project paths, so without
 * this the credential scan, symlink checks, and policy probes each pay
 * their own realpathSync walk-up. Bounded: a full map clears rather than
 * growing unbounded in long sessions (evicting everything keeps the cache
 * O(1) with no LRU bookkeeping; the survivors are re-resolved lazily).
 */
const realPathMemo = new Map<string, { real: string; ts: number }>();
const REAL_PATH_MEMO_MAX = 8192;
const REAL_PATH_MEMO_TTL_MS = 250;

function getMemoizedRealPath(key: string, now: number): string | undefined {
  const entry = realPathMemo.get(key);
  if (!entry) return undefined;
  if (now - entry.ts > REAL_PATH_MEMO_TTL_MS) {
    realPathMemo.delete(key);
    return undefined;
  }
  return entry.real;
}

function memoizeRealPath(key: string, real: string, now = Date.now()): void {
  if (realPathMemo.size >= REAL_PATH_MEMO_MAX) realPathMemo.clear();
  realPathMemo.set(key, { real, ts: now });
}

/**
 * The path AS THE SHELL WAS TOLD IT: absolute, `.`/`..` folded, no symlink
 * followed. The tilde is the caller's job (expandTilde), because half the
 * callers have already expanded it.
 *
 * The counterpart of resolvePathReal asks a different question, and the two
 * must not be confused. resolvePathReal answers "where does this file really
 * live", which is what a DATA operand means: `cat link` reads the target, so
 * the target is the location that faces the read bar. A PROGRAM word means
 * something else — the shell execs the NAME at this path, and one `ln -s`
 * changes what runs behind it. Naming a program at its hop target handed the
 * operator a grant for a folder they never typed (and never approved a name
 * in): `~/.local/bin/tsc` → a read grant on `~/.local/lib/node_modules/…`
 * (D34, docs/dspa-redesign.md). The identity rule already
 * names a qualified program by its path as written (segment-helpers
 * `buildSignature`, G4); the read bar now agrees with it.
 *
 * Textual `..` folding is exactly as good as the shell's: a `..` under a
 * symlinked directory resolves differently on disk, and this function makes no
 * claim about that. It never LOOSENS a bar — a location it names is never
 * admitted by a rule that would reject its real form (see isUnderCwd, which
 * accepts either side of a symlinked cwd).
 */
export function resolvePathLexical(inputPath: string, cwd: string): string {
  return path.resolve(cwd, inputPath);
}

/**
 * realpath, for a path the caller has ALREADY resolved to absolute form.
 * `resolvePathReal` is this with a `path.resolve` in front; a caller that
 * resolved lexically on purpose (a program word, see resolvePathLexical) still
 * needs the real-disk form to SHOW where the name points — the prompt's
 * `symlink:` line — without letting it become the location the bar tests.
 */
export function realpathOfResolved(resolved: string): string {
  const now = Date.now();
  const memoized = getMemoizedRealPath(resolved, now);
  if (memoized !== undefined) return memoized;

  try {
    const real = fs.realpathSync(resolved);
    memoizeRealPath(resolved, real);
    return real;
  } catch {
    // Path doesn't exist — walk up from its parent (skipping a redundant
    // realpathSync(resolved)) to find the deepest existing ancestor, checking
    // realPathMemo along the way. Only existing ancestors are memoized; the
    // non-existent leaf is never memoized so a leaf created as a symlink later
    // in the session is still noticed (TOCTOU, 3.50.0).
    let p = path.dirname(resolved);
    let suffix = path.basename(resolved);
    while (true) {
      const cachedParent = getMemoizedRealPath(p, now);
      if (cachedParent !== undefined) {
        return suffix ? path.join(cachedParent, suffix) : cachedParent;
      }
      try {
        const real = fs.realpathSync(p);
        memoizeRealPath(p, real);
        return suffix ? path.join(real, suffix) : real;
      } catch {
        const parent = path.dirname(p);
        if (parent === p) return resolved; // no existing parent — as-is
        suffix = path.join(path.basename(p), suffix);
        p = parent;
      }
    }
  }
}

export function resolvePathReal(inputPath: string, cwd: string): string {
  return realpathOfResolved(path.resolve(cwd, inputPath));
}

// ── Path containment checks ──
// The answer itself is `under` (analysis/path-util.ts) — one test, real-disk
// form on both sides. These wrappers only name the bar being asked about.

export function isAllowedReadPath(resolved: string): boolean {
  return allowedReadPaths.some(d => under(resolved, d));
}

export function isAllowedWritePath(resolved: string): boolean {
  return allowedWritePaths.some(d => under(resolved, d));
}

/**
 * Is this location inside the session cwd? The cwd is canonicalized first
 * (`realCwd`): a cwd that is itself a symlink (`~/work/proj` → `/data/proj`)
 * holds the command's files at their real spelling, and testing only the
 * lexical one stopped on every read inside it. `under` takes real-disk form on
 * both sides, so each spelling is tested only when it is in that form.
 *
 * The lexical spelling is kept so this change only ever WIDENS the bar: a
 * location that reaches here un-canonicalized still gets the answer the bar
 * gave before, rather than a stop nobody can explain.
 */
export function isUnderCwd(p: string, cwd: string, realCwd?: string): boolean {
  const real = realCwd ?? resolvePathReal(expandTilde(cwd), "/");
  if (under(p, real)) return true;
  if (real !== cwd && !isUnresolvedPath(cwd) && path.normalize(cwd) === cwd) {
    return under(p, cwd);
  }
  return false;
}

export function getOutsideCwdPaths(
  paths: string[],
  cwd: string,
  isInsideAllowedDir?: (p: string) => boolean,
): string[] {
  const realCwd = resolvePathReal(expandTilde(cwd), "/");
  return paths.filter(p => {
    // A word that names no location is OUTSIDE by definition — dropping it here
    // is how an unbound path used to slip the bar (the sentinel sits outside
    // every real dir on purpose).
    if (isUnresolvedPath(p)) return true;
    if (isUnderCwd(p, cwd, realCwd)) return false;
    if (isInsideAllowedDir?.(p)) return false;
    if (isAllowedReadPath(p)) return false;
    if (isAllowedWritePath(p)) return false;
    if (isTrustedScriptPath(p)) return false;
    return true;
  });
}

/**
 * The WRITE bar (G3). A write target may sit only in the working directory,
 * the config write dirs (temp dirs), or a location the user granted a WRITE
 * for this session — and nothing else. The read exemptions are deliberately
 * absent: `allowedReadPaths` (~/.pi — the agent's own skills and extensions)
 * and trusted script paths say something about READING, so reusing the read
 * predicate let `mkdir ~/.pi/agent/pwned-dir` auto-allow while the same verb
 * into any other home directory prompted.
 */
export function getOutsideWritePaths(
  paths: string[],
  cwd: string,
  isInsideAllowedWriteDir?: (p: string) => boolean,
): string[] {
  const realCwd = resolvePathReal(expandTilde(cwd), "/");
  return paths.filter(p => {
    if (isUnresolvedPath(p)) return true; // an unnameable location is in no write bar
    if (isUnderCwd(p, cwd, realCwd)) return false;
    if (isInsideAllowedWriteDir?.(p)) return false;
    if (isAllowedWritePath(p)) return false;
    return true;
  });
}

// ── Policy checks ──

/** Cached realpath of `~/.pi` — constant for the session. The input is absolute, so
 *  `path.resolve` ignores its base; resolving against homedir is equivalent to the previous
 *  `resolvePathReal(path.join(os.homedir(), ".pi"), cwd)` but cwd-independent. */
let cachedHomePiDir: string | null = null;
function getHomePiDir(): string {
  if (cachedHomePiDir !== null) return cachedHomePiDir;
  cachedHomePiDir = resolvePathReal(path.join(os.homedir(), ".pi"), os.homedir());
  return cachedHomePiDir;
}

/**
 * Check if a pre-resolved path is inside the project's `.pi` dir (but not `~/.pi`).
 * Accepts the already-resolved real path to avoid redundant `realpathSync` calls on the hot path.
 */
export function isProjectPiPathResolved(resolved: string, cwd: string): boolean {
  const piDir = resolvePathReal(".pi", cwd);
  return under(resolved, piDir) && !under(resolved, getHomePiDir());
}

/** Check a pre-resolved path against denied/warned patterns. Returns matched pattern or null.
 * Case-insensitive so APFS/macOS variants (.ENV, .SSH/ID_RSA, Key.PEM) cannot slip past. */
function checkPatternsResolved(filePath: string, resolved: string, patterns: string[]): string | null {
  const resolvedLower = resolved.toLowerCase();
  const baseA = path.basename(filePath).toLowerCase();
  const baseB = path.basename(resolved).toLowerCase();
  const names = baseA === baseB ? [baseA] : [baseA, baseB];

  for (const pattern of patterns) {
    const patLower = pattern.toLowerCase();
    if (resolvedLower.includes(`/${patLower}/`) || resolvedLower.endsWith(`/${patLower}`)) {
      return pattern;
    }
      // Glob patterns (e.g. "*.pem") — suffix match on the basename.
    const isGlobExt = patLower.startsWith("*.");
    const ext = isGlobExt ? patLower.slice(1) : "";
    for (const nameToCheck of names) {
      if (nameToCheck === patLower) return pattern;
      if (isGlobExt && nameToCheck.endsWith(ext)) return pattern;
    }
  }
  return null;
}

export function isPathWarnedResolved(filePath: string, resolved: string): { warned: boolean; matchedRule: string | null } {
  const procMatch = PROC_SECRET_RE.exec(resolved) ?? PROC_SECRET_RE.exec(filePath);
  if (procMatch) return { warned: true, matchedRule: `/proc/*/${procMatch[1].toLowerCase()}` };

  const matched = checkPatternsResolved(filePath, resolved, warnPaths);
  if (matched) return { warned: true, matchedRule: matched };

  // .env.* pattern (e.g. .env.production, .env.development)
  const names = [path.basename(filePath), path.basename(resolved)];
  for (const nameToCheck of names) {
    if (ENV_FILE_RE.test(nameToCheck)) {
      return { warned: true, matchedRule: ".env.*" };
    }
  }
  return { warned: false, matchedRule: null };
}
