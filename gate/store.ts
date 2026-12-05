import path from "node:path";
import { PROMPT_WARNING_THRESHOLD, ABORT_REMEMBER_MS } from "../config";
import { isPositionalRef, under, isUnresolvedPath } from "../analysis/path-util";
import { resolvePathReal } from "../analysis/path-analysis";

/** Canonicalize concrete absolute paths (e.g. macOS /etc → /private/etc) so
 *  grants match realpath-resolved analysis paths. */
function canonStorePath(p: string): string {
  return p.startsWith("/") && !isUnresolvedPath(p) ? resolvePathReal(p, "/") : p;
}

/**
 * A grant made only of inline env assignments (`FOO=1`, `A=1 B=2`): it names
 * no program, so it can never prefix-cover one (see hasAllowedBashPrefix).
 */
const ASSIGNMENT_ONLY_RE = /^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s*)+$/;

/** Operator-trusted packages from settings-ext.json (`halter.trustedPackages`),
 *  registered at activation — survive session reset, same contract as readDirs.
 *  REPLACE, never merge: activation is the only caller and passes the complete
 *  list, so the settings file stays the sole source of this set. */
const configTrustedPackages = new Set<string>();

export function registerConfigTrustedPackages(pkgs: unknown): void {
  configTrustedPackages.clear();
  if (!Array.isArray(pkgs)) return;
  for (const p of pkgs) {
    if (typeof p === "string" && p.trim().length > 0) configTrustedPackages.add(p.trim());
  }
}

/** Normalize a hostname for trust lookup/storage (lowercase, strip userinfo/port/brackets).
 *  Returns null on empty, wildcard, or shell-computed strings. */
export function normalizeTrustedHost(raw: string): string | null {
  if (typeof raw !== "string") return null;
  let h = raw.trim().toLowerCase();
  if (!h || /[\s/$`*?{}]/.test(h)) return null;
  const at = h.lastIndexOf("@");
  if (at >= 0) h = h.slice(at + 1);
  if (h.startsWith("[")) {
    const close = h.indexOf("]");
    if (close < 0) return null;
    const rest = h.slice(close + 1);
    if (rest !== "" && !/^:\d+$/.test(rest)) return null;
    h = h.slice(1, close);
  } else {
    const colon = h.indexOf(":");
    if (colon >= 0) h = h.slice(0, colon);
  }
  if (!h || /[\[\]]/.test(h) || h === "." || h.startsWith(".") || h.endsWith(".")) return null;
  return h;
}

const configTrustedHosts = new Set<string>();

export function registerConfigTrustedHosts(hosts: unknown): void {
  configTrustedHosts.clear();
  if (!Array.isArray(hosts)) return;
  for (const raw of hosts) {
    const h = normalizeTrustedHost(String(raw ?? ""));
    if (h) configTrustedHosts.add(h);
  }
}

export function listConfigTrustedHosts(): Set<string> {
  return new Set(configTrustedHosts);
}

// ── Allow rules ──

/** Structured rules for what to auto-allow on "always" confirmation. */
export interface AllowRules {
  bashSigs?: string[];
  /**
   * Exact bash signatures bound to the cwd they were granted from. Only a
   * signature granted in cwd X applies in cwd X — relative-path tools
   * (../node_modules/.bin/tsc) may never inherit unbound grants.
   */
  bashSigCwds?: Array<{ sig: string; cwd: string }>;
  readDirs?: string[];
  writeDirs?: string[];
  readPaths?: string[];
  writePaths?: string[];
  /**
   * Tool-plugin grants (plugins). Entries are grant strings, not names:
   * `"blender"` = whole tool (covers every action, incl. exec);
   * `"blender:kind:read"` = one consent kind of the tool.
   */
  toolGrants?: string[];
}

// ── Store (volatile, in-memory) ──

/**
 * Store: auto-allow sets, abort tracking, prompt counter.
 * Resets on session restart. No persistence.
 */
export interface Store {
  hasAllowedBash(signature: string): boolean;
  hasAllowedBashPrefix(signature: string): boolean;
  /** Exact signature granted FROM this cwd (cwd-bound, see AllowRules.bashSigCwds). */
  hasAllowedBashCwd(signature: string, cwd: string): boolean;
  hasAllowedReadPath(path: string): boolean;
  hasAllowedWritePath(path: string): boolean;
  /** Tool-plugin grant check (see AllowRules.toolGrants). */
  hasToolGrant(grant: string): boolean;
  /** T5: the model identity ("provider/id") that granted a tool kind
   * grant; null = unknown (pre-T5 / legacy grant — stays valid). */
  getToolGrantModel(grant: string): string | null;
  /** T5: record the granting model identity for a tool kind grant. */
  recordToolGrantModel(grant: string, modelId: string): void;
  /** D10: bare package name trusted for fetchable run forms (npx tsc, uvx …). */
  hasTrustedPackage(pkg: string): boolean;
  /** D10: trust a bare package name for the session (prompt's "Trust" option). */
  trustPackage(pkg: string): void;
  /** Host-scoped egress trust: lets non-fetch egress to this concrete hostname
   *  stand down from the floor to the judge (still never clears [Absolute] bars). */
  hasTrustedHost(host: string): boolean;
  /** Trust a concrete egress hostname for the rest of the session. */
  trustHost(host: string): void;
  /** Operator-approved script content for the session, keyed by canonical path
   *  and sha256 hex digest. Any edit to the file changes its hash and invalidates
   *  the approval automatically; floor bars still apply on every run. */
  approveScriptSha(resolvedPath: string, sha256: string): void;
  hasApprovedScriptSha(resolvedPath: string, sha256: string): boolean;
  listApprovedScriptShas(): Map<string, string>;
  /**
   * (docs/dspa-intent-floor.md §8 3.42 build notes): read dirs LEARNED by the dspa intent
   * pass. Same effect as the prompt's "Always (paths)" click — the dir enters
   * the session read bar, so the next command touching it needs no judge call —
   * but it is tracked separately because it was never clicked: the widget tags
   * it and `/halter-forget` clears it without touching the operator's own
   * grants. Read half only (D-g). Returns the dirs that were NEW this call.
   */
  addLearnedReadDirs(dirs: string[]): string[];
  /** True when this exact dir was recorded by the intent pass (not clicked). */
  isLearnedReadDir(dir: string): boolean;
  /**
   * Credential accreditation (docs/dspa-credential-vouch.md V-a/V-b): the
   * operator answered a credential floor stop with "the credential material
   * under this dir is mine to work on". Session-scoped, never persisted, and
   * never implied by a read grant (G3): the credential floor consults ONLY
   * this set — `~/.pi` is a readDirs entry, so deriving it from the read bar
   * would open the secrets sitting under it.
   *
   * The click performs two acts (V-d): this call, plus a read grant through
   * addAllowed — the corpus commands name the dir itself, so a class-only
   * exemption would stop on `outside base` one decision later. This method
   * records only the accreditation; it refuses "/" (that would be the whole
   * class switch V-a rejects) and any unresolved token (G4, fail closed).
   * Returns true when the dir was newly recorded.
   */
  accreditDir(dir: string): boolean;
  /**
   * Is this resolved path under an accredited dir? Subtree semantics, like a
   * read grant. Reads ONLY the accreditation set (G3), and refuses a word
   * that names no location (fail closed — no accreditation, floor stands).
   */
  isInsideAccreditedDir(resolved: string): boolean;
  /**
   * Drop the session-only dir grants the operator never wrote into settings:
   * the intent-learned read dirs AND every credential accreditation
   * (docs/dspa-credential-vouch.md V-b — a grant made at a prompt must be
   * revocable in the same breath). `halter.readDirs` and every "Always" click
   * are untouched.
   */
  forgetSessionDirGrants(): { readDirs: string[]; accreditedDirs: string[] };
  /** Check if a resolved path is inside a session-auto-allowed dir (no Set copy). */
  isInsideAllowedDir(resolved: string, kind: "read" | "write"): boolean;
  /**
   * User-confirmed resolution of an unresolved token (the LLM suggested the
   * token's runtime dirs in a prompt and the user accepted): token → absolute
   * dirs. The dspa gate consults this DETERMINISTICALLY (never an LLM call):
   * all dirs inside the manual bar → the sentinel is judgeable; any dir
   * outside → a concrete outside stop for exactly those dirs. Null =
   * unconfirmed — the sentinel stops as before.
   */
  getConfirmedResolution(token: string): string[] | null;
  /** Persist a user-confirmed token → dirs resolution for the session. */
  confirmResolution(token: string, dirs: string[]): void;
    addAllowed(rules: AllowRules): void;
  recordAbort(command: string): void;
  getLastAbort(command: string): number | null;
  incrementPromptCount(): { over: boolean; count: number };
  listAllowedBash(): Set<string>;
  /** Cwd-bound bash grants (widget renders these — the only bash entries
   *  with no unbound twin in the store; see rule-generator). */
  listAllowedBashCwds(): Array<{ sig: string; cwd: string }>;
  listAllowedReadDirs(): Set<string>;
  listAllowedWriteDirs(): Set<string>;
  listAllowedReadPaths(): Set<string>;
  listAllowedWritePaths(): Set<string>;
  listToolGrants(): Set<string>;
  /** D10: trusted package names (widget renders these alongside bash grants). */
  listTrustedPackages(): Set<string>;
  /** Session-trusted egress hostnames. */
  listTrustedHosts(): Set<string>;
  /** Intent-learned read dirs (see addLearnedReadDirs). */
  listLearnedReadDirs(): Set<string>;
  /** Accredited dirs (see accreditDir) — the widget renders these. */
  listAccreditedDirs(): Set<string>;

  /** Get current time (uses injected clock for testability). */
  now(): number;

  /** Clear all session state. */
  reset(): void;
}

/** The settings-listed names, for the judge's grants block. Deliberately NOT on
 *  the Store's `list*` API: the widget's package segment and `/halter-forget`
 *  show what *this session* can forget, and a settings entry outlives forget by
 *  design. `hasTrustedPackage` is where the two sets meet — the gate's copy. */
export function listConfigTrustedPackages(): Set<string> {
  return new Set(configTrustedPackages);
}

/**
 * Create a Store backed by fresh collections.
 * Used for both the runtime singleton and test fakes — one implementation, zero duplication.
 */
export function createStore(nowFn = Date.now): Store {
  const bashSigs = new Set<string>();
  // sig -> set of cwds it was granted from (exact match, cwd-bound)
  const bashSigCwds = new Map<string, Set<string>>();
  const readDirs = new Set<string>();
  const writeDirs = new Set<string>();
  const readPaths = new Set<string>();
  const writePaths = new Set<string>();
  const toolGrants = new Set<string>();
  const toolGrantModels = new Map<string, string>();
  const trustedPackages = new Set<string>();
  const trustedHosts = new Set<string>();
  const approvedScriptShas = new Map<string, string>();
  const learnedReadDirs = new Set<string>();
  const accreditedDirs = new Set<string>();
  const confirmedResolutions = new Map<string, string[]>();
  const aborted = new Map<string, number>();
  let pcount = 0;

  // Normalize so trivial whitespace variations ("rm  -rf foo" vs "rm -rf foo")
  // can't evade the retry-loop block.
  const normalizeCmd = (cmd: string) => cmd.trim().replace(/\s+/g, " ");

  const pruneAborted = () => {
    if (aborted.size > 100) {
      const cutoff = nowFn() - ABORT_REMEMBER_MS;
      for (const [k, v] of aborted) {
        if (v < cutoff) aborted.delete(k);
      }
    }
  };

  return {
    now() { return nowFn(); },
    hasAllowedBash(s) { return bashSigs.has(s); },
    hasAllowedBashCwd(s, cwd) {
      const set = bashSigCwds.get(s);
      if (!set) return false;
      return set.has(cwd) || set.has(canonStorePath(cwd));
    },
    hasAllowedBashPrefix(s) {
      for (const allowed of bashSigs) {
        if (!s.startsWith(allowed + " ")) continue;
        // An assignment-only grant (`FOO=1`) names no program: the whole
        // point of the inline-assignment identity is that the program is
        // part of it, so such a grant must never prefix-cover a command
        // behind that assignment (`FOO=1 rm -rf`). 3.50.0.
        if (ASSIGNMENT_ONLY_RE.test(allowed)) continue;
        return true;
      }
      return false;
    },
    hasAllowedReadPath(p) {
      if (readPaths.has(p)) return true;
      const cp = canonStorePath(p);
      if (cp !== p && readPaths.has(cp)) return true;
      for (const r of readPaths) if (canonStorePath(r) === cp) return true;
      return false;
    },
    hasAllowedWritePath(p) {
      if (writePaths.has(p)) return true;
      const cp = canonStorePath(p);
      if (cp !== p && writePaths.has(cp)) return true;
      for (const w of writePaths) if (canonStorePath(w) === cp) return true;
      return false;
    },
    hasToolGrant(g) { return toolGrants.has(g); },
    getToolGrantModel(g) { return toolGrantModels.get(g) ?? null; },
    recordToolGrantModel(g, modelId) { toolGrantModels.set(g, modelId); },
    hasTrustedPackage(pkg) { return trustedPackages.has(pkg) || configTrustedPackages.has(pkg); },
    trustPackage(pkg) { trustedPackages.add(pkg); },
    hasTrustedHost(host) {
      const h = normalizeTrustedHost(host);
      return h !== null && (trustedHosts.has(h) || configTrustedHosts.has(h));
    },
    trustHost(host) {
      const h = normalizeTrustedHost(host);
      if (h) trustedHosts.add(h);
    },
    approveScriptSha(resolvedPath, sha256) {
      if (!resolvedPath || !sha256 || isUnresolvedPath(resolvedPath)) return;
      approvedScriptShas.set(canonStorePath(resolvedPath), sha256);
    },
    hasApprovedScriptSha(resolvedPath, sha256) {
      if (!resolvedPath || !sha256 || isUnresolvedPath(resolvedPath)) return false;
      const key = canonStorePath(resolvedPath);
      return approvedScriptShas.get(key) === sha256;
    },
    listApprovedScriptShas() { return new Map(approvedScriptShas); },
    addLearnedReadDirs(dirs) {
      const fresh: string[] = [];
      for (const d of dirs) {
        if (!d || d === "/" || d.startsWith("<") || canonStorePath(d) === "/") continue;
        if (readDirs.has(d)) continue; // already granted (clicked) — not ours
        readDirs.add(d);
        learnedReadDirs.add(d);
        fresh.push(d);
      }
      return fresh;
    },
    isLearnedReadDir(d) { return learnedReadDirs.has(d); },
    accreditDir(dir) {
      // No concrete dir, no accreditation (G4) — and never the whole disk.
      if (!dir || dir === "/" || dir.startsWith("<") || canonStorePath(dir) === "/") return false;
      if (accreditedDirs.has(dir)) return false;
      accreditedDirs.add(dir);
      return true;
    },
    isInsideAccreditedDir(resolved) {
      if (isUnresolvedPath(resolved)) return false;
      if (accreditedDirs.has(resolved)) return true;
      const realResolved = canonStorePath(resolved);
      for (const d of accreditedDirs) {
        if (under(resolved, d) || under(realResolved, canonStorePath(d))) return true;
      }
      return false;
    },
    forgetSessionDirGrants() {
      const readDirsRemoved = [...learnedReadDirs];
      for (const d of readDirsRemoved) readDirs.delete(d);
      learnedReadDirs.clear();
      const accredited = [...accreditedDirs];
      accreditedDirs.clear();
      return { readDirs: readDirsRemoved, accreditedDirs: accredited };
    },
    getConfirmedResolution(token) { return confirmedResolutions.get(token) ?? null; },
    confirmResolution(token, dirs) {
      // Positional parameters are call-site local: the map is keyed by the
      // token as written, so a confirmed "$2" would vouch for one script's
      // argument and re-apply it to every other command using that token (a
      // false resolution — under-flagging). Refuse the record; the token
      // keeps its sentinel and keeps prompting.
      if (isPositionalRef(token)) return;
      const valid = dirs
        .map((d) => (d && !d.startsWith("<") ? path.normalize(d) : ""))
        .filter((d) => d !== "" && d !== "/" && canonStorePath(d) !== "/");
      const deduped = [...new Set(valid)];
      if (deduped.length > 0) confirmedResolutions.set(token, deduped);
    },
    isInsideAllowedDir(resolved, kind) {
      // A word that names no location is in no bar (fail closed: the caller
      // stops, and `under` refuses to guess).
      if (isUnresolvedPath(resolved)) return false;
      // Write dirs imply read, so "read" checks both sets.
      const sets = kind === "read" ? [readDirs, writeDirs] : [writeDirs];
      const realResolved = canonStorePath(resolved);
      for (const set of sets) {
        if (set.has(resolved)) return true;
        for (const d of set) {
          if (under(resolved, d) || under(realResolved, canonStorePath(d))) return true;
        }
      }
      return false;
    },

    addAllowed(rules) {
      rules.bashSigs?.forEach(s => bashSigs.add(s));
      rules.bashSigCwds?.forEach(({ sig, cwd }) => {
        const ccwd = canonStorePath(cwd);
        const set = bashSigCwds.get(sig);
        if (set) set.add(ccwd); else bashSigCwds.set(sig, new Set([ccwd]));
      });
      // A clicked grant is operator-owned: if it covers a dir the intent pass
      // had learned, /halter-forget must no longer be able to drop it.
      // Both tiers guard themselves the same way (`addLearnedReadDirs`,
      // `accreditDir` do too): an empty string, a `<unresolved-…>` sentinel or
      // `/` would put the whole filesystem behind a bar via
      // isInsideAllowedDir. `/` is not hypothetical: the credential-accreditation
      // click pairs `accreditDir(dir)` with `addAllowed({readDirs:[dir]})`, and
      // only the former refuses `/` — a root-level `/.env` stop clicked once
      // would otherwise have disabled the READ bar for the session. Every
      // intended caller filters root already (RuleGenerator.withoutRoot,
      // prompt-builder's resolverDirs); the store refuses it so no future caller
      // has to remember.
      rules.readDirs?.forEach(raw => {
        if (!raw || raw.startsWith("<")) return;
        const d = path.normalize(raw);
        if (d === "/" || canonStorePath(d) === "/") return;
        readDirs.add(d);
        learnedReadDirs.delete(d);
        learnedReadDirs.delete(canonStorePath(d));
      });
      // A granted WRITE directory: the same guard, for the same reason (a root
      // write grant arrives the same way when an outside-dir resolution degrades).
      rules.writeDirs?.forEach(raw => {
        if (!raw || raw.startsWith("<")) return;
        const d = path.normalize(raw);
        if (d === "/" || canonStorePath(d) === "/") return;
        writeDirs.add(d);
        learnedReadDirs.delete(d);
        learnedReadDirs.delete(canonStorePath(d));
      });
      rules.readPaths?.forEach(p => readPaths.add(p));
      rules.writePaths?.forEach(p => writePaths.add(p));
      rules.toolGrants?.forEach(g => toolGrants.add(g));
    },

    recordAbort(cmd) {
      aborted.set(normalizeCmd(cmd), nowFn());
      pruneAborted();
    },
    getLastAbort(cmd) {
      pruneAborted();
      return aborted.get(normalizeCmd(cmd)) ?? null;
    },

    listAllowedBash() { return new Set(bashSigs); },
    listAllowedBashCwds() {
      const out: Array<{ sig: string; cwd: string }> = [];
      for (const [sig, cwds] of bashSigCwds) for (const cwd of cwds) out.push({ sig, cwd });
      return out;
    },
    listAllowedReadDirs() { return new Set(readDirs); },
    listAllowedWriteDirs() { return new Set(writeDirs); },
    listAllowedReadPaths() { return new Set(readPaths); },
    listAllowedWritePaths() { return new Set(writePaths); },
    listToolGrants() { return new Set(toolGrants); },
    listTrustedPackages() { return new Set(trustedPackages); },
    listTrustedHosts() { return new Set(trustedHosts); },
    listLearnedReadDirs() { return new Set(learnedReadDirs); },
    listAccreditedDirs() { return new Set(accreditedDirs); },

    incrementPromptCount() {
      pcount++;
      return { over: pcount > PROMPT_WARNING_THRESHOLD, count: pcount };
    },

    reset() {
      bashSigs.clear();
      bashSigCwds.clear();
      readDirs.clear();
      writeDirs.clear();
      readPaths.clear();
      writePaths.clear();
      toolGrants.clear();
      toolGrantModels.clear();
      trustedPackages.clear();
      trustedHosts.clear();
      approvedScriptShas.clear();
      learnedReadDirs.clear();
      accreditedDirs.clear();
      confirmedResolutions.clear();
      aborted.clear();
      pcount = 0;
    },
  };
}

// ── Runtime singleton ──

/** The default store instance, used by handlers at runtime. */
export const store: Store = createStore();
