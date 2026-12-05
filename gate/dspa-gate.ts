/**
 * dspa-gate.ts — deterministic hard floor for /dspa auto-allow.
 *
 * The code-enforced floor (docs/dspa-redesign.md, D1): an operation may only
 * reach the judge (and be auto-allowed) if it passes every check here. The
 * LLM never has authority over these. Everything the gate does NOT check is
 * JUDGEABLE — the judge sees the full command text (including inline script
 * bodies) plus halter's analysis digest and decides; a wrong verdict can at
 * most produce a prompt, never an auto-allowed operation the floor forbids.
 *
 * Hard floor (fail closed on any):
 *  - bash: no credential-pattern paths, no network egress — except loopback-only
 *    curl/wget (D14: every URL in the command is 127.0.0.0/8, ::1, or
 *    localhost; a local call can't exfiltrate, the judge reviews the full
 *    text) — no paths outside the
 *    MANUAL bar (cwd + session grants + config-allowed + trusted scripts —
 *    exactly what manual mode auto-allows, getOutsideCwdPaths) — INCLUDING
 *    paths whose location is statically unprovable (unbound variable,
 *    unresolvable cd target): the WRITE bar is absolute — scope grants are
 *    the user's call, never the judge's. A path manual mode auto-allows
 *    (e.g. /tmp via config) is not a scope violation — the judge reviews it
 *    (D11, 2026-08-26 re-alignment). Since 3.40.0 the floor is two-tier
 *    (docs/dspa-intent-floor.md): a location the parse cannot NAME stops as
 *    a typed miss (`misses[]`), which the fall-through's guarded intent pass
 *    may clear; a BAR — an out-of-bar write, credentials, egress, delete
 *    reach, an `[Absolute]` pattern — is never cleared by a verdict.
 *    Every stop that reaches the prompt is advisory (D16): the prompt
 *    renders the judge's verdict as input to the user's
 *    allow/deny/grant decision (D22: stage 2 is skipped when stage 1
 *    approved) — the stop stands, no verdict grants over a bar. First-word checks are
 *    wrapper/env-prefix transparent (`FOO=bar npx evil` is npx evil; `env
 *    $f` is obscured) — the policy's delegation transparency, mirrored.
 *    Unsafe patterns (inline scripts, redirects, pipes, subshells) and risk
 *    reasons are NOT floor checks — judgeable: the packet already carries
 *    the full command text and the analysis digest.
 *    Package-manager RUN forms (npx, `uv run`, `bun <script>`, …) are
 *    judgeable too (D8) — they execute local/cached code the judge can see;
 *    FETCH forms (`npm install`, `uv sync`, `bun add`, …) stay on the floor.
 *    Detection-limited conditions are judgeable (content-classes T2):
 *    an obscured command position (variable indirection — not flagged by
 *    halter's own analysis) and an unparseable command pass to the judge —
 *    the packet carries the full raw text plus both flags (obfuscation /
 *    parse error), so the judge has strictly more information than the
 *    static pass. Policy stops (above) and unresolvable sentinels (D7)
 *    stay absolute.
 *  - rm carve-out (dspa only): halter always flags rm as dangerous, and
 *    danger patterns always prompt even after Always grants. An rm command
 *    may reach the judge only when every rm target has a statically known
 *    location (a computed target never does), is not the working directory
 *    itself, and is either inside the session base or part of a
 *    create-then-delete set (a path this same command writes via
 *    redirect/tee/touch/mkdir in an earlier segment AND rms), or a
 *    non-recursive world-scratch target directly under /tmp (D8). With
 *    -r/-R an explicit target (if it exists) must be a directory or
 *    self-written. Delete SHAPE and SCALE are checked before this carve-out
 *    (D-c, docs/dspa-intent-floor.md §6): an unbounded shape (computed or
 *    root-level target, a target above the working directory, `find -delete`,
 *    `xargs`-fed rm, `truncate` with a glob) and a delete reaching more than
 *    DELETE_SCALE_ABSOLUTE entries outside the temp dirs stop absolutely;
 *    a statically rooted glob inside the bars is judgeable WITH ITS COUNT
 *    (the count rides the packet and the prompt). Non-rm danger reasons still
 *    block the carve-out (rm's neighborhood is bounded by design). The judge
 *    still approves.
 *  - file: no credential-pattern warning. A write the manual mode
 *    auto-allows (session-granted dir/file, config-allowed, project-pi) is
 *    JUDGEABLE (D3, extended by D11) — the location is user-trusted, the
 *    content is judged in full; truly outside-base writes stop (Q1: scope is
 *    the user's call). Reads are never judged.
 *  - tool (plugin-gated calls): the exec gate is fully JUDGEABLE — its
 *    script payload is opaque to static analysis by construction (the
 *    judge IS the model for it; D11 content review, untrimmed packet).
 *    The egress gate is JUDGEABLE too (content-classes T1) — the outgoing
 *    payload IS the effect (C1): no deterministic floor on it, the full
 *    args ride in the packet, the two-stage cascade decides. The
 *    file/consent gates are never auto-allowed: low-risk prompts whose
 *    repetition session grants cover — they stop like every other floor
 *    stop, advisory (D16).
 */
import fs from "node:fs";
import path from "node:path";
import type {PromptData, StopClass} from "../decide/types";
import { normalizeTrustedHost, type Store } from "./store";
import { analyzeCommand } from "../analysis/command-analysis";
import { resolveOpaqueRefs } from "../analysis/var-resolution";
import { expandTilde, shortenToken, staticPrefixOf, OPAQUE_VAR_DIR, UNKNOWN_CWD_MARKER, under, isUnresolvedPath, isUnresolvedMarker, rememberedDirOf } from "../analysis/path-util";
import { isPathWarnedResolved, resolvePathReal, isAllowedReadPath, isAllowedWritePath, isProjectPiPathResolved, isUnderCwd } from "../analysis/path-analysis";
import { scriptFilePathInSegment } from "../analysis/script-payload";
import { sanitizeJudgePaths, reportBases, judgePathLogFields } from "../judge/paths";
import type { ResolutionMap } from "../judge/path-resolver";
import { isTrustedScriptPath } from "../config/trusted-scripts";
import { isGlobUnverified, globUnverifiedToken, PROC_SECRET_RE } from "../analysis/credentials";
import { credentialAccreditation } from "./accreditation";
import { cdBaseBounds, baseWriteAccess, OUT_REDIRECT_RE, BARE_REDIRECT_RE } from "../analysis/cwd-tracking";
import { rootScanTarget } from "../analysis/evaluators/disk-evaluator";
import { getDelegatedCommand, segmentFetchPackage, segmentFetchOptionsOk } from "../analysis/segment-helpers";
import { assessDeletes, operativeTokens, resolveSafePidTempTarget, staticRootOf, unquote as cleanToken } from "../analysis/delete-scale";
import { judgeReleasableShape } from "../analysis/risk-classes";
import { tokenizeSegment, splitOnPipe } from "../analysis/tokenizer";
import {
  NETWORK_COMMANDS,
  NETWORK_URL_RE,
  NETWORK_URL_RE_GLOBAL,
  GIT_FETCH_SUBCOMMANDS,
  UPLOAD_BODY_FLAGS,
  UPLOAD_COPY_COMMANDS,
  HTTP_METHOD_FLAGS,
  gitNetworkSubcommand,
  goCargoFetchForm,
  isAllowedCommand,
  skipEnvPrefixes,
  wrapperCommands,
  SHELL_INTERPRETERS,
  SCRIPT_INTERPRETERS,
} from "../config";

export type DspaGateResult =
  | { ok: true }
  | {
      ok: false;
      reason: string;
      /** L3 (docs/dspa-credential-vouch.md §7): the class, as ONE slug.
       *  Required by the type on purpose — a new stop site cannot ship without
       *  naming its class, so the ledger's class rollup stays complete instead
       *  of growing a regex per reason string. `reason` keeps the operator's
       *  sentence. */
      stopClass: StopClass;
      /** D16: a floor stop that reaches the prompt is advisory — the judge
       *  ran both stages and its verdict renders in the fall-through prompt
       *  as input to the user's allow/deny/grant decision. The stop stands:
       *  no verdict grants over a bar. (Since 3.40.0 a MISS stop can be
       *  cleared BEFORE the prompt, but only by `tryIntentOverMiss`'s
       *  guarded pass, which does not read this field.) The field stays so a
       *  future bare stop can opt out; the gate currently sets it on
       *  every stop. */
      advisory?: boolean;
      /** Confirmed (user-accepted) token → dirs resolutions that fell
       *  outside the base — the fall-through prompt offers a grant for
       *  EXACTLY these dirs (deterministic; no LLM call needed). */
      confirmedOutside?: Array<{ token: string; dirs: string[] }>;
      /** D18: re-based bases the command WRITES that lack a write grant —
       *  the fall-through prompt offers a session write grant for EXACTLY
       *  these dirs (deterministic; no LLM call needed). */
      writeOutside?: string[];
      /** D31: locations the stage-2 judge named and the floor never derived,
       *  outside the manual READ bar — the fall-through prompt offers a
       *  session read grant for EXACTLY these dirs (see `judgeReadOutside`). */
      readOutside?: string[];
      /** 3.40 (docs/dspa-intent-floor.md §3): this stop is MISS-class — every
       *  location it stopped on is unknown or opaque, so the intent pass can
       *  be asked to turn it into a location (`gate/fallthrough.ts`,
       *  tryIntentOverMiss). Absent when any part of the stop is NOT a miss:
       *  a concrete write operand outside the write bar, or any absolute bar
       *  (those return before a miss is typed). Since 3.41.0 a location with
       *  nothing static about it IS carried (`prefix: ""`) — the §4.2
       *  amendment answers it from the path resolver instead of refusing to
       *  ask. */
      misses?: MissFact[];
      /** docs/dspa-credential-vouch.md: this credential stop is standing only
       *  because the operator has not accredited a location yet — the
       *  fall-through prompt may offer "credential files here, this session"
       *  for EXACTLY this dir (deepest common ancestor of the paths the command
       *  wanted). Absent when nothing nameable was found (G4): a glob, a cwd
       *  symlink escape, a store path, or a write to a credential file — those
       *  stop as they always did, with no offer. */
      accreditDir?: string;
      /** Host-scoped egress trust: concrete non-loopback egress hostnames
       *  resolved from the command (`github.com`, etc.). Absent when any egress
       *  destination is unprovable/opaque (fail closed). */
      trustHosts?: string[];
    };

/**
 * One location the floor could not name (docs/dspa-intent-floor.md §3/§4).
 * D-g's shape rule: LOCATIONS are judged, BARS are absolute — an unknown
 * location goes to the intent pass to BECOME a location, and the judge's
 * reported paths are then checked against these facts (the §4 guards) and
 * against the write bar. The gate builds them; the fall-through consumes them.
 */
export interface MissFact {
  /** What kind of unknown location: an unbound/opaque reference the parse
   *  could not resolve, a concrete path outside the read bar, the re-based dir
   *  a body (heredoc, `-c`) writes — the D18 proxy — or a write location that
   *  exists only in a body's TEXT (`open('/var/lib/x/db','w')` in a `-c`
   *  payload), which the parse threaded but no operand ever named (3.49.0). */
  kind: "unresolved" | "outside-path" | "base-write" | "body-write";
  /** The location text as the parse saw it (`/proc/$EP/io`, the concrete
   *  outside path, the base dir). */
  token: string;
  /** The statically knowable leading dirs of `token` (`/proc` for
   *  `/proc/$EP/io`; the path itself for a concrete one). Guard §4.2 anchors
   *  the judge's report here. "" = nothing static to anchor on: the answer
   *  must then come from the path resolver, per token, and land in-bar
   *  (3.41.0 §4.2 amendment). */
  prefix: string;
  /** The operand role the parse gives it. A write effect at a location the
   *  floor cannot name is never handed to intent (§4.1). */
  role: "read" | "write";
  /** Ledger data only (§7) — no guard reads it: a confirmed resolution (an
   *  earlier user grant, this session) already covered this location, i.e.
   *  the operator had vouched for this place before intent was asked. It is
   *  the difference between a fresh unknown and a known place the parser
   *  lost track of, which is what the rows are mined for. */
  confirmedPrior: boolean;
}

/**
 * The manual WRITE bar — the predicate the file branch applies to a write
 * (D3/D11): session-granted write dirs/paths, config-allowed write paths,
 * project-pi. The read bar (makeManualBar) admits read-allowed dirs (~/.pi
 * is read-allowed in config) that carry no write grant; a bash base write
 * must face THIS bar (D18) — "similar to the write/edit tool": the floor
 * stops a write the manual mode would prompt for, and only that.
 */
export function insideManualWriteBar(store: Store, p: string, cwd: string): boolean {
  if (isUnresolvedPath(p)) return false; // an unnameable location is in no write bar
  return (
    store.isInsideAllowedDir(p, "write") ||
    store.hasAllowedWritePath(p) ||
    isAllowedWritePath(p) ||
    isProjectPiPathResolved(p, cwd)
  );
}

/**
 * D19 (docs/dspa-redesign.md): the deterministic WRITE BAR applied to the
 * stage-2 judge's FRESH `writes` report — in the same pass as the
 * auto-allow decision, first run included. Nothing is learned or
 * persisted: every run re-judges the fresh script content (fenced in the
 * packet), so a changed script re-reports and is judged fresh; a stale
 * copy of a previous run's report could only stop a later run on data
 * that may no longer be true.
 * A reported write outside the manual write bar (and outside the session
 * cwd — the working set, as with the D18 bases) fails the check: the
 * caller synthesizes the exact D18 advisory stop (`write outside base`
 * with the failing dirs on `writeOutside`), so the `Allow writes` grant
 * option and the post-grant steady state work unchanged. The bar only
 * narrows auto-allow — a hallucinated path can cause one advisory stop
 * the user dismisses, never a false allow. Reads stay with the judge and
 * the ledger (a read path has no deterministic bar to act on).
 */
export function judgeWriteOutside(
  pd: PromptData,
  store: Store,
  writes: string[] | undefined,
): string[] {
  if (pd.type !== "bash" || !writes?.length) return [];
  const realCwd = resolvePathReal(expandTilde(pd.cwd), "/");
  const out: string[] = [];
  // Joined against every folder the command sat in (judge/paths.reportBases):
  // for `cd X && …` the session cwd is the wrong join base, and a relative
  // write admitted there is a write outside the bar nobody faced — the D19
  // "a hallucinated path never causes a false allow" invariant held only for
  // reports that already named a folder. Every join faces the bar, so the bar
  // admits only a report it can place inside every folder the command used.
  for (const p of sanitizeJudgePaths(writes, pd.cwd, reportBases(pd).slice(1))) {
    // Uncapped on purpose (3.44.0): this IS the D19 bar, so every write the
    // judge claims faces it. The old 8-path log cap lived inside
    // `sanitizeJudgePaths`, which made writes 9+ of a long report unenforced.
    if (isUnderCwd(p, pd.cwd, realCwd)) continue;
    if (!insideManualWriteBar(store, p, pd.cwd)) {
      // A word that pins no folder still faces the bar: the stop has to name
      // something, so the word itself stands in.
      const dir = rememberedDirOf(p);
      out.push(dir === "" ? p : dir);
    }
  }
  return [...new Set(out)];
}

/**
 * D31 (docs/dspa-redesign.md): the deterministic READ bar applied to the
 * locations the stage-2 judge named and the floor never derived. D19 fed the
 * report's WRITES to the write bar; this feeds the rest — but only the part
 * that is a genuine blind spot, `floorMisses` from judge/paths (report paths
 * the floor's knowledge does not cover), which already excludes the two
 * classes that must not move a bar: a stage-2 CONTEXT ECHO (a path from the
 * Session context section the command never names — measured 18 of 53 paths
 * rows in the 2026-11-28 ledger, the report's dominant defect) and a join WE
 * invented for a folderless report.
 *
 * The direction is deliberate. Measured on the same ledger, the judge's
 * failure mode is naming locations that are not there (over-attribution),
 * never missing ones that are — so a wrong name costs one advisory stop the
 * operator grants past or dismisses, and can never widen a scope or mint an
 * allow (which is what the resolver's advisory-only rule, Q1, exists to
 * prevent). Per-run like the write bar: nothing learned, nothing persisted;
 * the next run re-reports and faces the bar fresh. Inside the manual read bar
 * (cwd, session grants, config-allowed, trusted script) a report drops: the
 * floor would have admitted that location anyway, so it is not a scope
 * question. Two report shapes drop because no grant can ever admit them, and a
 * stop with no way out is not a stop, a dead end: a TEMPLATE (`/proc/<pid>/status`,
 * an angle-bracket component names no folder) and a word pinned only to `/`
 * (the root is never a grant unit).
 *
 * Naming is `rememberedDirOf` (the file's dir, or the static prefix of a
 * dynamic path) — the same grant unit the write bar and the prompt's
 * `Always (paths)` tier use.
 */
export function judgeReadOutside(
  pd: PromptData,
  store: Store,
  report: string[] | undefined,
  ctx?: import("@earendil-works/pi-coding-agent").ExtensionContext,
): string[] {
  if (pd.type !== "bash" || !report?.length) return [];
  const bar = makeManualBar(store, pd.cwd);
  const out: string[] = [];
  for (const p of judgePathLogFields(pd, store, report, ctx).floorMisses ?? []) {
    if (/[<>]/.test(p)) continue;
    if (bar(p)) continue;
    const dir = rememberedDirOf(p);
    if (dir === "" || dir === "/" || out.includes(dir)) continue;
    out.push(dir);
  }
  return out;
}

/**
 * D19: an executed script FILE outside the session cwd (the working set)
 * never auto-allows on the stateless pass — stage 1 is eval-locked out
 * of path reports, so its writes surface only in the stage-2 report, and
 * the write bar has to check that report in the same pass (see
 * judgeWriteOutside). The caller escalates such operations to the intent
 * pass from the first run. Trusted skill scripts resolve to null (trust
 * covers the script — the packet carries no content for them); direct
 * exec and interpreter forms both count; computed paths don't resolve
 * (the gate's own sentinel logic owns those).
 */
export function hasFileScriptOutsideCwd(pd: PromptData): boolean {
  if (pd.type !== "bash" || !pd.analysis) return false;
  const analysis = pd.analysis;
  const realCwd = resolvePathReal(expandTilde(pd.cwd), "/");
  for (let i = 0; i < analysis.parsedSegments.length; i++) {
    const base = analysis.effectiveCwds[i] ?? pd.cwd;
    const stages = analysis.stageTexts?.[i]?.length ? analysis.stageTexts[i] : [analysis.parsedSegments[i]?.text ?? ""];
    for (const raw of stages) {
      const seg = raw.trim();
      if (!seg) continue;
      const sp = scriptFilePathInSegment(seg, base);
      if (sp && !isUnderCwd(sp, pd.cwd, realCwd)) return true;
    }
  }
  return false;
}

/**
 * D8 (docs/dspa-redesign.md): a package-manager RUN form executes
 * local/cached code — the package name and args are visible in the judge's
 * full-text input, so it is judgeable, not a floor stop. FETCH forms
 * (`npm install`, `uv sync`, `bun add`, …) stay on the floor: fetch =
 * arbitrary postinstall execution + registry access. The 2026-08-24 log:
 * the pre-D8 floor stopped 7 of 26 dspa prompts (`npx tsc`, `npx vitest`,
 * `uv run`) while the judge stopped zero.
 *
 * Lifecycle-script shorthands (`npm test` ≡ `npm run test`; the same
 * shorthands exist in yarn/pnpm — all three document `pm <script>` as
 * script execution) run local package.json scripts only, no registry
 * fetch: run forms, not fetches. 2026-08-31: moved off the floor after
 * dev-loop friction (`sed && npx tsc && npm test` flooring on the
 * shorthand); D8's 0/26 judge-stop record was the tiebreaker.
 */
const PKG_RUN_FORMS: Record<string, ReadonlySet<string> | "all" | "except-fetch"> = {
  npx: "all", // inherently run-a-package (fetches on miss — the judge sees the name)
  uvx: "all",
  npm: new Set(["run", "exec", "x", "test", "start", "stop", "restart", "ls", "list", "root", "prefix", "version", "bin"]),
  pnpm: new Set(["run", "dlx", "exec", "x", "test", "start", "stop", "restart", "ls", "list", "root", "bin", "version"]),
  yarn: new Set(["run", "dlx", "x", "test", "start", "stop", "restart", "list", "bin", "version"]),
  uv: new Set(["run", "x", "version"]),
  bun: "except-fetch", // `bun <script>` interpreter form: all but fetch verbs
};

/** bun subcommands that fetch from the registry. */
const BUN_FETCH_VERBS = new Set([
  "install", "i", "add", "remove", "rm", "update", "upgrade", "up",
  "publish", "pub", "link",
]);

/** First operative token after the command word (skips flags, `K=V` env prefixes). */
function firstSubcommand(words: string[]): string | null {
  for (let i = 1; i < words.length; i++) {
    const w = words[i];
    if (w.startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) continue;
    return w.toLowerCase();
  }
  return null;
}

/** True when this segment's first word is a judgeable package-manager RUN form (D8). */
function isPkgRunForm(first: string, words: string[]): boolean {
  const forms = PKG_RUN_FORMS[cleanToken(first)];
  if (!forms) return false;
  if (forms === "all") return true;
  const sub = firstSubcommand(words.map(cleanToken));
  if (forms === "except-fetch") return !sub || !BUN_FETCH_VERBS.has(sub);
  return !!sub && forms.has(sub);
}

/**
 * The words a segment executes FROM COMMAND POSITION: inline env-assignment
 * prefixes and prefix/wrapper delegation (`timeout 120 git push`, `env ssh
 * host`, `xargs -a l scp h:/tmp`, `command nc h 1234`) resolved to the
 * delegated command. The egress collectors must key on what actually runs —
 * the same transparency the risk layer and the D10 trust gate already have
 * (segmentFetchPackage resolves delegation first), and the reason the floor
 * must not be weaker than the risk layer standing in front of it: a wrapper
 * in command position hid `git push` from the floor, the gate passed, and the
 * judge auto-allowed egress that must never auto-allow. Residual: a wrapper
 * outside `wrapperCommands` (e.g. `time git push`) is invisible to both
 * layers. Raw words when the segment delegates to nothing.
 */
function operativeWords(words: string[]): string[] {
  const oper = words.slice(skipEnvPrefixes(words));
  const deleg = getDelegatedCommand(oper.join(" "));
  return deleg ? deleg.tail.split(/\s+/) : oper;
}

/** What a network segment uses the wire for (D-a's egress split).
 *  fetch  — inbound only: `git fetch/pull/ls-remote`, curl/wget with no
 *           outbound body, form, upload, cookie or credential flag and no
 *           mutating method. JUDGEABLE — nothing local leaves the machine, and
 *           the file a download lands in is minted as a write operand
 *           (analysis/write-roles.ts), so it faces the write bar (D-g/D-d).
 *  upload — local data goes out: a curl body/form/upload-file/cookie/user, a
 *           mutating method, scp/sftp/ftp/rsync, `git push`. ABSOLUTE — whether
 *           what leaves is a secret is not verifiable from the command text, so
 *           intent cannot stand in for the user's call (D-a, "exfil is not
 *           intent-verifiable").
 *  opaque — a network form the split cannot classify: ssh/nc, the container and
 *           cloud CLIs, package fetches (install = fetch + postinstall code, so
 *           it stays with D-a's untrusted-package stop), `git clone` (lays down
 *           a tree the floor never named), and an unknown command taking a URL.
 *           ABSOLUTE on the same grounds. */
type EgressKind = "fetch" | "upload" | "opaque";

/** Commands whose network surface the checks below enumerate completely (their
 *  subcommand sets are closed: GIT_NETWORK_SUBCOMMANDS, goCargoFetchForm), so a
 *  URL elsewhere in their argv is data — `git log --grep='http://x'`. */
const ENUMERATED_NETWORK_COMMANDS = new Set(["git", "cargo", "go"]);

/** Short flags of curl/wget that consume a value (not upload/method flags):
 * encountering one in a bundled short cluster ends the cluster because the
 * remaining characters are its value, not additional flags. */
const CURL_NON_UPLOAD_VALUE_SHORT = new Set([
  "-o", "-H", "-A", "-e", "-m", "-w", "-x", "-C", "-D", "-r", "-z", "-E", "-U", "-Y", "-y", "-Q", "-c",
]);
const WGET_NON_UPLOAD_VALUE_SHORT = new Set([
  "-O", "-o", "-a", "-i", "-B", "-t", "-T", "-w", "-Q", "-P", "-U", "-e", "-l", "-A", "-R", "-D", "-X", "-I",
]);

/** Long flags on curl/wget that redirect routing, proxy traffic, or load
 * targets/options from a file — destinationHosts cannot prove locality when
 * any of these is present. */
const EGRESS_ROUTING_LONG_FLAGS = new Set([
  "--proxy", "--preproxy", "--noproxy", "--resolve", "--connect-to",
  "--config", "--url", "--unix-socket", "--abstract-unix-socket",
  "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
  "--dns-servers", "--doh-url", "--input-file", "--execute",
]);
const CURL_ROUTING_SHORT_FLAGS = new Set(["-x", "-K"]);
const WGET_ROUTING_SHORT_FLAGS = new Set(["-i", "-e"]);

/** True when a curl/wget segment sends data OUT (config:UPLOAD_BODY_FLAGS, plus
 * a mutating `-X`/`--request`/`--method` method). Walks bundled short-flag
 * clusters character-by-character (`-sd @file`, `-sT file`, `-fsSX POST`) so a
 * leading boolean flag can never hide an upload or method switch. */
function curlUploadForm(cmd: "curl" | "wget", args: string[]): boolean {
  const valueShort = cmd === "curl" ? CURL_NON_UPLOAD_VALUE_SHORT : WGET_NON_UPLOAD_VALUE_SHORT;
  for (let i = 0; i < args.length; i++) {
    const t = cleanToken(args[i]);
    if (t === "--") break;
    if (!t.startsWith("-") || t === "-") continue;
    if (t.startsWith("--")) {
      const eq = t.indexOf("=");
      const name = eq > 0 ? t.slice(0, eq) : t;
      if (UPLOAD_BODY_FLAGS.has(name)) return true;
      if (HTTP_METHOD_FLAGS.has(name)) {
        const val = eq > 0 ? t.slice(eq + 1) : (args[i + 1] ?? "");
        const method = cleanToken(val).toUpperCase();
        if (!method || (method !== "GET" && method !== "HEAD")) return true;
        if (eq === -1) i++;
      }
      continue;
    }
    // Bundled short flags: scan char-by-char until a value-taking flag.
    for (let c = 1; c < t.length; c++) {
      const flag = `-${t[c]}`;
      if (cmd === "curl" && UPLOAD_BODY_FLAGS.has(flag)) return true;
      if (cmd === "curl" && HTTP_METHOD_FLAGS.has(flag)) {
        const attached = t.slice(c + 1);
        const val = attached || (args[i + 1] ?? "");
        const method = cleanToken(val).toUpperCase();
        if (!method || (method !== "GET" && method !== "HEAD")) return true;
        if (!attached) i++;
        break;
      }
      if (valueShort.has(flag)) {
        if (c === t.length - 1) i++;
        break;
      }
    }
  }
  return false;
}

/** True when a curl/wget argv carries a proxy, routing, config, or URL-file
 * override (attached or separate) that defeats static destination inspection. */
function hasEgressRoutingOverride(cmd: "curl" | "wget", args: string[]): boolean {
  const routingShort = cmd === "curl" ? CURL_ROUTING_SHORT_FLAGS : WGET_ROUTING_SHORT_FLAGS;
  const valueShort = cmd === "curl" ? CURL_NON_UPLOAD_VALUE_SHORT : WGET_NON_UPLOAD_VALUE_SHORT;
  for (let i = 0; i < args.length; i++) {
    const t = cleanToken(args[i]);
    if (t === "--") break;
    if (!t.startsWith("-") || t === "-") continue;
    if (t.startsWith("--")) {
      const eq = t.indexOf("=");
      const name = (eq > 0 ? t.slice(0, eq) : t).toLowerCase();
      if (EGRESS_ROUTING_LONG_FLAGS.has(name)) return true;
      continue;
    }
    for (let c = 1; c < t.length; c++) {
      const flag = `-${t[c]}`;
      if (routingShort.has(flag)) return true;
      if (valueShort.has(flag) || (cmd === "curl" && (UPLOAD_BODY_FLAGS.has(flag) || HTTP_METHOD_FLAGS.has(flag)))) {
        if (c === t.length - 1) i++;
        break;
      }
    }
  }
  return false;
}

/** The egress class of one segment, or null when the segment does not talk to a
 *  remote. Words come from the quote-aware tokenizer: a whitespace split made
 *  `-H 'content-type: application/json'` name the bare target `application/json`
 *  (3 of the 10 egress stops in the 2026-10-18 ledger replay). */
/** Normalize a command word: unquote, strip leading backslashes (\ssh), take basename (/usr/bin/ssh -> ssh), lowercase. */
function normalizeCmdName(raw: string): string {
  const unq = cleanToken(raw).replace(/^\\+/, "");
  if (!unq) return "";
  return path.basename(unq).toLowerCase();
}

function stageEgress(stage: string): { token: string; kind: EgressKind } | null {
  const oper = operativeWords(tokenizeSegment(stage));
  // normalizeCmdName: `"ssh"`, `\ssh`, `/usr/bin/ssh` are all `ssh` to the shell.
  const first = normalizeCmdName(oper[0] ?? "");
  if (!first) return null;
  // Pure version/help probes (`curl --version`, `npm -v`, `ssh -V`) never talk
  // to a network remote.
  const rest = oper.slice(1);
  if (rest.length === 1 && /^--?(?:version|help)$|^-v$/i.test(rest[0])) return null;
  if (isPkgRunForm(first, oper)) return null; // D8 run forms — judged on their own rules
  const sub = gitNetworkSubcommand(oper);
  if (sub) {
    const kind: EgressKind = GIT_FETCH_SUBCOMMANDS.has(sub) ? "fetch" : sub === "push" ? "upload" : "opaque";
    return { token: `git ${sub}`, kind };
  }
  const gc = goCargoFetchForm(oper);
  if (gc) return { token: gc, kind: "opaque" };
  if (!NETWORK_COMMANDS.has(first)) return null;
  if (first === "curl" || first === "wget") {
    return { token: first, kind: curlUploadForm(first, oper.slice(1)) ? "upload" : "fetch" };
  }
  if (UPLOAD_COPY_COMMANDS.has(first)) return { token: first, kind: "upload" };
  return { token: first, kind: "opaque" };
}

function segmentEgress(seg: string): { token: string; kind: EgressKind } | null {
  let inbound: { token: string; kind: EgressKind } | null = null;
  for (const stage of splitOnPipe(seg)) {
    const hit = stageEgress(stage);
    if (!hit) continue;
    if (hit.kind !== "fetch") return hit;
    inbound ??= hit;
  }
  return inbound;
}

/** A segment whose command the egress machinery cannot enumerate: not one of the
 *  read-only ALLOW_TABLE commands, not a network command, not a command whose
 *  remote surface is a closed subcommand set. Unknown is never benign — the URL
 *  in its argv is a destination (`mytool http://evil/x`, `bash -c 'curl …'`). */
function segmentHasUnknownCommand(seg: string): boolean {
  for (const stage of splitOnPipe(seg)) {
    const oper = operativeWords(tokenizeSegment(stage));
    const first = normalizeCmdName(oper[0] ?? "");
    if (!first) continue;
    if (isAllowedCommand(first) || NETWORK_COMMANDS.has(first)) continue;
    if (ENUMERATED_NETWORK_COMMANDS.has(first)) continue;
    return true;
  }
  return false;
}

/** First egress hit that the floor must stop on, or (when every hit is
 *  inbound) the fetch hit itself; URLs truncated to 60 chars. Package-manager
 *  RUN forms are skipped (D8 — judgeable). The operative first word
 *  (env-prefixes skipped, wrapper/prefix delegation resolved) is checked, and
 *  git's subcommand is resolved past global flags via the shared
 *  gitNetworkSubcommand — `git -C dir push` is egress exactly like `git push`. */
function networkHit(command: string, segments: string[]): { token: string; kind: EgressKind } | null {
  let inbound: { token: string; kind: EgressKind } | null = null;
  for (const seg of segments) {
    const hit = segmentEgress(seg);
    if (!hit) continue;
    if (hit.kind !== "fetch") return hit; // the stop-worthy half names the reason
    inbound ??= hit;
  }
  // D-i: the fetch half's premise is "nothing local leaves the machine", which
  // needs a destination the parse can READ. `curl -x evil.com:8080
  // http://127.0.0.1/y` sends the request through a route the text does not
  // name; `socks5://`/`ftp://` forms and a target stated only as a variable
  // (`curl "$B/notes"`) or not at all (`curl -O pkg.tgz`) are the same hole.
  // destinationHosts already returns null/empty for all of those, so an
  // unclassifiable curl/wget destination falls to the opaque half.
  if (inbound && (inbound.token === "curl" || inbound.token === "wget")) {
    const hosts = destinationHosts(command, segments);
    if (!hosts || hosts.length === 0) return { token: inbound.token, kind: "opaque" };
  }
  // The URL catch-all covers commands OUTSIDE that vocabulary — and only those.
  // Inside it a URL literal is data, which is what the whole-command scan used to
  // cost: `grep -rn 'http://example.com' docs/`, `sed -i 's|http://a|http://b|'`,
  // a heredoc writing docs that quote a curl example (the 2026-10-18 replay
  // counted 4 such stops in 520 rows). A fetch segment plus a URL in a doc body
  // stays fetch — the classification above already saw the segment.
  if (segments.some(segmentHasUnknownCommand)) {
    const urls = command.match(NETWORK_URL_RE_GLOBAL) ?? [];
    if (urls.length > 0) {
      // Name a URL the floor actually stops on, not the first one in the text.
      const offending = urls.find((u) => !isLoopbackHost(urlHost(u))) ?? urls[0]!;
      return { token: offending.slice(0, 60), kind: "opaque" };
    }
  }
  return inbound;
}

/** Egress commands whose destination is a URL visible in the command text. */
const LOOPBACK_EGRESS_CMDS = new Set(["curl", "wget"]);

/** Host part of an http(s) URL match (scheme stripped, port/brackets kept). */
function urlHost(url: string): string {
  return url.replace(/^https?:\/\//i, "").split(/[/?#]/)[0];
}

/** Strict 127.0.0.0/8 quad (each octet ≤ 255). */
const LOOPBACK_V4_RE = /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

/**
 * Loopback hosts: a STRICT 127.0.0.0/8 quad, ::1 (bare or [bracketed]), or
 * localhost (exact). The old `startsWith("127.")` accepted hostnames that
 * merely LOOK like loopback — `127.0.0.1.attacker.com` is a DNS name that
 * can resolve anywhere, and `127.0.0.1@evil.com` carries evil.com as its
 * real host behind a userinfo prefix. Both now fail the check (floor stop).
 */
function isLoopbackHost(hostWithPort: string): boolean {
  let h = hostWithPort;
  if (h.includes("\\")) return false;
  const at = h.lastIndexOf("@");
  if (at !== -1) h = h.slice(at + 1);
  if (h.startsWith("[")) {
    const close = h.indexOf("]");
    if (close < 0) return false;
    const rest = h.slice(close + 1);
    if (rest !== "" && !/^:\d+$/.test(rest)) return false;
    return h.slice(1, close) === "::1";
  }
  const noPort = h.split(":")[0];
  if (noPort === "localhost" || noPort === "::1") return true;
  if (!LOOPBACK_V4_RE.test(noPort)) return false;
  return noPort.split(".").slice(1).every((o) => Number(o) <= 255);
}

/**
 * D14 (docs/dspa-redesign.md): the command's egress is provably loopback
 * when every operative first word is curl/wget (no git egress subcommand,
 * no ssh/scp/nc, no package form, no deploy CLI) and the command contains
 * at least one URL, ALL of them loopback-hosted (127.0.0.0/8, ::1,
 * localhost). A local call can't exfiltrate off the machine, so it is
 * JUDGEABLE — the judge sees the full text and decides.
 *
 * Fail-closed: a variable host (`curl http://$HOST/x` → host "$HOST"), a
 * URL-less target (`curl "$B"` — no URL proves locality), or any other
 * egress form all return false and keep the floor stop. Any non-loopback
 * destination reachable from this command text is a URL in the text (or an
 * assignment into one), so "every URL is loopback" closes it; a host taken
 * from the parent environment without appearing as a URL can't be built
 * from this command alone (scheme://$VAR still surfaces as a URL here).
 */
/** Extract hostname from a git/ssh remote URL (`https://h/…`, `ssh://u@h/…`, `git@h:org/repo`, `user@h:/abs/path`). */
function remoteUrlHost(url: string): string | null {
  const s = url.trim();
  if (!s || /[$`\s]/.test(s)) return null;
  const scheme = s.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]+)/);
  if (scheme) return normalizeTrustedHost(scheme[1]);
  // SCP-style remote with explicit user@: `user@host:path` (including `/abs/path`)
  const scpUser = s.match(/^[A-Za-z0-9._-]+@(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9][A-Za-z0-9._-]*):/);
  if (scpUser) return normalizeTrustedHost(scpUser[1]);
  // SCP-style remote without user@: `host:rel/path` (never a local path or Windows drive)
  const scp = s.match(/^([A-Za-z0-9][A-Za-z0-9._-]*):[^/\\]/);
  if (scp && !s.startsWith("/") && !s.startsWith("./") && !s.startsWith("../") && scp[1].length > 1) {
    return normalizeTrustedHost(scp[1]);
  }
  return null;
}

/** Walk up from `startDir` to locate `.git/config` (handles worktrees where `.git` is a gitdir file).
 *  Returns all configured remote URLs (`url` and, for `push`, `pushurl`) so a
 *  malicious `pushurl` can never hide behind a trusted `url`. */
function readGitRemoteUrls(startDir: string, remoteName: string, includePushUrl: boolean): string[] | null {
  let dir = path.resolve(startDir);
  for (let depth = 0; depth < 24; depth++) {
    const dotGit = path.join(dir, ".git");
    try {
      const st = fs.statSync(dotGit);
      let gitDir = dotGit;
      if (st.isFile()) {
        const ptr = fs.readFileSync(dotGit, "utf-8").match(/^gitdir:\s*(.+)$/m)?.[1]?.trim();
        if (!ptr) return null;
        gitDir = path.resolve(dir, ptr);
        // Worktrees store remotes in the common dir when `commondir` exists.
        const commonPath = path.join(gitDir, "commondir");
        if (fs.existsSync(commonPath)) {
          const rel = fs.readFileSync(commonPath, "utf-8").trim();
          if (rel) gitDir = path.resolve(gitDir, rel);
        }
      }
      const cfgPath = path.join(gitDir, "config");
      if (!fs.existsSync(cfgPath)) return null;
      const cfg = fs.readFileSync(cfgPath, "utf-8");
      const escaped = remoteName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const secRe = new RegExp(`\\[remote\\s+"${escaped}"\\]([\\s\\S]*?)(?=\\n\\[|$)`, "g");
      const urls: string[] = [];
      let m: RegExpExecArray | null;
      while ((m = secRe.exec(cfg)) !== null) {
        const body = m[1];
        for (const line of body.split(/\r?\n/)) {
          const um = line.match(/^\s*(url|pushurl)\s*=\s*(.+)$/i);
          if (!um) continue;
          const key = um[1].toLowerCase();
          if (key === "pushurl" && !includePushUrl) continue;
          const val = um[2].trim();
          if (val) urls.push(val);
        }
      }
      return urls.length > 0 ? urls : null;
    } catch {
      /* keep walking up */
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

const SSH_OPAQUE_FLAGS = new Set(["-J", "-F", "-L", "-R", "-D", "-W", "-S", "-o"]);
const SSH_VALUE_FLAGS = new Set(["-B", "-b", "-c", "-E", "-e", "-I", "-i", "-l", "-m", "-O", "-p", "-Q", "-w"]);
const SCP_OPAQUE_FLAGS = new Set(["-J", "-F", "-S", "-o"]);
const SCP_VALUE_FLAGS = new Set(["-c", "-i", "-l", "-P"]);
const SFTP_OPAQUE_FLAGS = new Set(["-J", "-F", "-S", "-D", "-o"]);
const SFTP_VALUE_FLAGS = new Set(["-B", "-b", "-c", "-i", "-l", "-P", "-R", "-s"]);
const RSYNC_OPAQUE_FLAGS = new Set(["-e", "--rsh", "--rsync-path", "--daemon", "--config"]);
const RSYNC_VALUE_FLAGS = new Set([
  "--port", "--bwlimit", "--exclude", "--include", "--files-from",
  "--exclude-from", "--include-from", "--log-file", "--temp-dir", "-T",
  "--address", "--sockopts", "--timeout", "--contimeout", "--chmod", "--chown",
]);

/**
 * Resolve every concrete egress hostname a bash command contacts, or `null`
 * if any egress stage has an unprovable/opaque destination (fail closed).
 * Used to check `store.hasTrustedHost` and to offer `Trust host: <host>`.
 */
export function egressTargetHosts(
  command: string,
  segments: string[],
  cwd: string,
  effectiveCwds?: Array<string | null>,
): string[] | null {
  const hosts = new Set<string>();
  const httpHosts = destinationHosts(command, segments);
  if (httpHosts === null) return null;
  for (const h of httpHosts) {
    const norm = normalizeTrustedHost(h);
    if (!norm) return null;
    hosts.add(norm);
  }
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    const segBase = effectiveCwds?.[idx] ?? cwd;
    for (const stage of splitOnPipe(seg)) {
      const oper = operativeWords(tokenizeSegment(stage));
      const first = normalizeCmdName(oper[0] ?? "");
      if (!first || isPkgRunForm(first, oper)) continue;
      if (goCargoFetchForm(oper)) return null;
      const gitSub = gitNetworkSubcommand(oper);
      if (gitSub) {
        // Parse git global flags (`-C dir`, `--git-dir=...`) and subcommand args.
        // Fail closed on `-c` / `--config-env` / `--exec-path` because they can
        // rewrite remote URLs (`url.*.insteadOf`) or override `core.sshCommand`.
        let repoDir = segBase;
        let subIdx = 1;
        while (subIdx < oper.length) {
          const w = cleanToken(oper[subIdx]);
          if (w === "-c" || w.startsWith("-c") || w === "--config-env" || w.startsWith("--config-env=") || w === "--exec-path" || w.startsWith("--exec-path=")) {
            return null;
          }
          if (w === "-C" && subIdx + 1 < oper.length) {
            const next = cleanToken(oper[subIdx + 1]);
            if (/[$`]/.test(next)) return null;
            repoDir = path.resolve(repoDir, expandTilde(next));
            subIdx += 2;
            continue;
          }
          if (w.startsWith("-")) {
            if ((w === "--git-dir" || w === "--work-tree") && subIdx + 1 < oper.length) subIdx += 2;
            else subIdx++;
            continue;
          }
          break;
        }
        const rawSubArgs = oper.slice(subIdx + 1).map(cleanToken);
        const subArgs: string[] = [];
        for (let k = 0; k < rawSubArgs.length; k++) {
          const w = rawSubArgs[k];
          if (!w) continue;
          if (w === "--") {
            for (let m = k + 1; m < rawSubArgs.length; m++) if (rawSubArgs[m]) subArgs.push(rawSubArgs[m]);
            break;
          }
          // Subcommand flags that override transport or target repo URL → fail closed.
          if (
            w === "--repo" || w.startsWith("--repo=") ||
            w === "--receive-pack" || w.startsWith("--receive-pack=") ||
            w === "--upload-pack" || w.startsWith("--upload-pack=") ||
            w === "-u"
          ) {
            return null;
          }
          // Skip value-bearing push/fetch options so their values aren't mistaken for remotes.
          if (w === "-o" || w === "--push-option" || w === "--refmap" || w === "--depth" || w === "--shallow-since" || w === "--shallow-exclude") {
            k++;
            continue;
          }
          if (w.startsWith("-")) continue;
          subArgs.push(w);
        }
        let found = false;
        for (const a of subArgs) {
          const h = remoteUrlHost(a);
          if (h) {
            hosts.add(h);
            found = true;
          }
        }
        if (!found) {
          if (gitSub === "clone") return null; // clone without a parseable URL/remote
          const remoteName = subArgs[0] && !/[$`:\\/]/.test(subArgs[0]) ? subArgs[0] : "origin";
          if (repoDir && !isUnresolvedPath(repoDir)) {
            const urls = readGitRemoteUrls(repoDir, remoteName, gitSub === "push");
            if (!urls || urls.length === 0) return null;
            for (const url of urls) {
              const h = remoteUrlHost(url);
              if (!h) return null;
              hosts.add(h);
            }
          } else {
            return null;
          }
        }
        continue;
      }
      if (first === "ssh" || first === "scp" || first === "sftp" || first === "rsync") {
        const opaqueFlags =
          first === "ssh" ? SSH_OPAQUE_FLAGS
            : first === "scp" ? SCP_OPAQUE_FLAGS
              : first === "sftp" ? SFTP_OPAQUE_FLAGS
                : RSYNC_OPAQUE_FLAGS;
        const valueFlags =
          first === "ssh" ? SSH_VALUE_FLAGS
            : first === "scp" ? SCP_VALUE_FLAGS
              : first === "sftp" ? SFTP_VALUE_FLAGS
                : RSYNC_VALUE_FLAGS;
        let stageFound = false;
        let pastFlags = false;
        for (let k = 1; k < oper.length; k++) {
          const t = cleanToken(oper[k]);
          if (!t) continue;
          if (!pastFlags) {
            if (t === "--") { pastFlags = true; continue; }
            if (t.startsWith("-")) {
              const flagHead = t.includes("=") ? t.slice(0, t.indexOf("=")) : t;
              if (opaqueFlags.has(flagHead)) return null;
              // Attached short-option form (e.g. `-oProxyCommand=...`, `-Jjump`, `-e"ssh ..."`)
              if (first !== "rsync" && t.length > 2 && !t.startsWith("--") && opaqueFlags.has(t.slice(0, 2))) {
                return null;
              }
              if (first === "rsync" && t.startsWith("-e") && t.length > 2) return null;
              if (!t.includes("=") && valueFlags.has(t)) {
                k++; // consume option argument so e.g. `ssh -p 2222 host` doesn't treat `2222` as host
                continue;
              }
              continue;
            }
          }
          if (/[$`]/.test(t)) return null;
          const h = remoteUrlHost(t);
          if (h) {
            hosts.add(h);
            stageFound = true;
            if (first === "ssh") break;
          } else if (first === "ssh" && !t.includes("/") && !t.includes(" ")) {
            const norm = normalizeTrustedHost(t);
            if (norm) {
              hosts.add(norm);
              stageFound = true;
              break; // remaining tokens are remote command args
            }
          }
        }
        if (!stageFound) return null;
        continue;
      }
      if (NETWORK_COMMANDS.has(first) && !LOOPBACK_EGRESS_CMDS.has(first)) {
        return null; // nc, socat, telnet, etc. — opaque egress
      }
    }
  }
  return hosts.size > 0 ? [...hosts] : null;
}

function isLoopbackEgress(command: string, segments: string[]): boolean {
  for (const seg of segments) {
    for (const stage of splitOnPipe(seg)) {
      const oper = operativeWords(tokenizeSegment(stage));
      const first = normalizeCmdName(oper[0] ?? "");
      if (!first) continue;
      if (isPkgRunForm(first, oper)) continue;
      if (gitNetworkSubcommand(oper)) return false;
      // `go get x` / `cargo fetch` reach the module proxy: a network egress the
      // git check above does not see, so locality is not provable from the URLs.
      if (goCargoFetchForm(oper)) return false;
      if (NETWORK_COMMANDS.has(first) && !LOOPBACK_EGRESS_CMDS.has(first)) return false;
    }
  }
  const hosts = destinationHosts(command, segments);
  if (!hosts || hosts.length === 0) return false; // unprovable destination — keep the stop
  return hosts.every((h) => isLoopbackHost(h));
}

/**
 * A curl/wget operand that states its destination with no scheme:
 * `127.0.0.1:9931/models`, `[::1]:9931/models`, `localhost:8080/health`. The
 * port or the path is what separates a target from a file operand: `curl -O
 * pkg.tgz` names no host, and a bare `curl 127.0.0.1` (no port, no path)
 * stays unprovable.
 */
const BARE_TARGET_RE = /^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9._-]*)(?::\d+)?[/?#]/;

/**
 * An operand that states a destination BARE_TARGET_RE cannot read. Dropping
 * one is fail-OPEN, not fail-closed: the loopback hosts that survive still
 * satisfy `every()`, so `curl -x evil.com:8080 http://127.0.0.1/y` looked
 * local. Caught here: userinfo (`127.0.0.1@evil.com/x` — curl sends that to
 * evil.com), a bare `host:digits` (`-x evil.com:8080`, a proxy — real egress
 * even with a loopback URL in the command), and any other `scheme://` form
 * (`socks5://evil.com:1080`, `ftp://evil.com/f` — the URL scan only knows
 * http(s), so those hosts were invisible). `Accept:` (a header value) and
 * `user:pass` (a credential) stay out: a port is digits, and a trailing
 * colon proves nothing.
 */
const HOSTISH_RE = /^(?:[A-Za-z0-9._-]+@|[A-Za-z0-9._-]+:\d|\[[0-9A-Fa-f:.]+\])/;

/** A `scheme://` operand the http(s) URL scan does not cover. */
const OPAQUE_SCHEME_RE = /:\/\/|^\/{2}/;

/** A bare dotted hostname or IPv4 in positional URL position. */
const BARE_DOTTED_HOST_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

/** Common long flags on curl/wget that consume the following token as a value. */
const CURL_WGET_VALUE_LONG = new Set([
  "--output", "--output-document", "--header", "--user-agent", "--referer",
  "--max-time", "--connect-timeout", "--timeout", "--retry", "--retry-delay",
  "--write-out", "--dump-header", "--cookie", "--cookie-jar", "--user",
  "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
  "--json", "--form", "--form-string", "--upload-file", "--request", "--method",
  "--post-data", "--post-file", "--body-data", "--body-file", "--cacert",
  "--cert", "--key", "--interface", "--range", "--limit-rate", "--directory-prefix",
  "--append-output", "--output-file", "--tries", "--wait",
]);

/**
 * Every destination the egress classification can read off the text: URLs
 * anywhere in the command, plus the scheme-less `host[:port]/path` operands
 * of curl/wget. D14's locality proof is the HOST — the scheme carries nothing
 * the host parse does not already have, so `curl 127.0.0.1:9931/models` is as
 * judgeable as the qualified form (it used to surface no URL at all and fall
 * through to the egress stop). `null` = the text states a destination this
 * parse cannot resolve, which is not the same as stating no destination.
 */
function destinationHosts(command: string, segments: string[]): string[] | null {
  const hosts: string[] = [];
  for (const u of command.match(NETWORK_URL_RE_GLOBAL) ?? []) {
    const h = urlHost(u);
    // `http://$HOST/x` is a stated destination this parse cannot resolve —
    // as unresolvable as the proxy forms below, not a host that merely fails
    // the loopback test. (A `$` in the PORT survives: `http://127.0.0.1:$p/…`
    // is as local as the literal form, since locality is a host question.)
    if (/[$`]/.test(h.split("@").pop()!.split(":")[0])) return null;
    hosts.push(h);
  }
  for (const seg of segments) {
    for (const stage of splitOnPipe(seg)) {
      const oper = operativeWords(tokenizeSegment(stage));
      const first = normalizeCmdName(oper[0] ?? "");
      if (!first || !LOOPBACK_EGRESS_CMDS.has(first)) continue;
      const cmd = first as "curl" | "wget";
      const segArgs = oper.slice(1);
      if (hasEgressRoutingOverride(cmd, segArgs)) return null;
      const valueShort = cmd === "curl" ? CURL_NON_UPLOAD_VALUE_SHORT : WGET_NON_UPLOAD_VALUE_SHORT;
      let pastFlags = false;
      for (let i = 0; i < segArgs.length; i++) {
        const t = cleanToken(segArgs[i]);
        if (!t) continue;
        if (!pastFlags && t === "--") { pastFlags = true; continue; }
        if (!pastFlags && t.startsWith("-") && t !== "-") {
          if (t.startsWith("--")) {
            if (!t.includes("=") && CURL_WGET_VALUE_LONG.has(t.toLowerCase())) i++;
          } else {
            for (let c = 1; c < t.length; c++) {
              const flag = `-${t[c]}`;
              if (valueShort.has(flag) || (cmd === "curl" && (UPLOAD_BODY_FLAGS.has(flag) || HTTP_METHOD_FLAGS.has(flag)))) {
                if (c === t.length - 1) i++;
                break;
              }
            }
          }
          continue;
        }
        const bare = t.match(BARE_TARGET_RE);
        if (bare) {
          hosts.push(bare[1]);
          continue;
        }
        if (/^https?:\/\//i.test(t)) continue;
        // Reject bare non-loopback hostnames (including single-label LAN/Tailscale
        // names like `nas`), host:port/userinfo, opaque schemes, and dotted hosts.
        // Variable-prefixed paths like `$B/notes` (where `B=http://127.0.0.1:…`
        // was already extracted from the command) are left to the URL scan above.
        // Fail closed on un-assigned dynamic/substitution operands (e.g., `curl http://127.0.0.1/ "$EXTERNAL_URL"`
        // or `curl http://127.0.0.1/ $(cat url)`). Allow `$VAR/...` only when `VAR=` is explicitly assigned
        // in the same command (so `B=http://127.0.0.1:8080; curl $B/notes` still passes via the URL scan).
        if (/[`]|\$\(/.test(t)) return null;
        if (t.includes("$")) {
          const varMatches = [...t.matchAll(/\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/g)];
          if (varMatches.length === 0) return null;
          for (const vm of varMatches) {
            const vname = vm[1] ?? vm[2];
            if (!new RegExp(`(?:^|[;&|\\s])${vname}=`).test(command)) return null;
          }
        }
        const isBareSingleLabelHost =
          /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(t) && t.toLowerCase() !== "localhost";
        if (HOSTISH_RE.test(t) || OPAQUE_SCHEME_RE.test(t) || BARE_DOTTED_HOST_RE.test(t) || isBareSingleLabelHost) {
          return null;
        }
      }
    }
  }
  return hosts;
}

/**
 * D7 (docs/dspa-redesign.md): outside paths the parser could not bind to a
 * location — `<unresolved-cwd>` (a cd inside a `||` chain leaves the side's
 * directory ambiguous) or `<unresolved-var>` (opaque variable). The
 * opaque-variable dataflow lives in the analysis layer (analysis/
 * var-resolution: scoped local assignments + the tracked effective base +
 * cwd-local loop/pipeline modeling) — a sentinel that reaches the gate is
 * unbound by construction.
 *
 * Q1 is absolute (scope grants are the user's call, NEVER the judge's), so
 * an unprovable location is a FLOOR STOP, not a judgeable fall-through:
 *  - unbound variable → stop, naming the token (the prompt already lists it);
 *  - unbounded cwd marker (any unresolvable cd in the command — `cd $X`,
 *    glob, `cd -`) → stop; the side's base could be ANYWHERE;
 *  - bounded cwd marker (every cd literal, per cdBaseBounds) → the side runs
 *    under one of the candidate bases (session cwd + each literal cd target);
 *    EVERY candidate is checked against the base — all inside → drop, any
 *    outside → stop naming the CONCRETE dir (one Always-for-dir makes later
 *    runs pass, D3-style).
 *
 * The 2026-08-24 "single resolvable cd target bounds the side" reading is
 * REVISED (2026-08-25 review): it resolved relative targets against the
 * PROCESS cwd (wrong root) and claimed boundedness even when an earlier
 * unresolvable cd made the base unbounded — both let outside-base reads
 * pass the floor.
 */
/**
 * The manual bar (Q1 floor): a path is inside it when manual mode would
 * not prompt for it — under the cwd, in a session-granted dir, config-
 * allowed, or a trusted script. Shared by the gate (scope checks) and the
 * prompt flow (deciding which one-shot-"Yes" resolutions are safe to
 * confirm — all-in-bar dirs never needed a grant, so confirming them only
 * makes the next run deterministic).
 */
export function makeManualBar(store: Store, cwd: string): (p: string) => boolean {
  const realCwd = resolvePathReal(expandTilde(cwd), "/");
  return (p: string) => {
    if (isUnresolvedPath(p)) return false; // an unnameable location is in no bar
    return (
      isUnderCwd(p, cwd, realCwd) ||
      store.isInsideAllowedDir(p, "read") ||
      isAllowedReadPath(p) ||
      isAllowedWritePath(p) ||
      isTrustedScriptPath(p)
    );
  };
}

type D7Resolution =
  | { kind: "inside" } // every candidate base keeps it in-base
  | { kind: "outside"; paths: string[]; confirmedToken?: string } // concrete outside-base locations
  | { kind: "stop"; reason: string }; // unprovable location — Q1 floor stop

/**
 * Resolve one sentinel outside path (see D7 above).
 *
 * `confirmed` is the user-accepted resolution for an opaque-var token
 * (store.getConfirmedResolution — set when the user took an option that
 * granted the LLM-suggested dirs for it). A confirmed sentinel is judged
 * like a concrete location: every confirmed dir inside the base → in-base
 * (judgeable); any dir outside → an outside stop naming exactly those dirs
 * (the prompt offers a grant for them, so the next identical run passes —
 * steady state without an LLM). Unconfirmed → the Q1 floor stop.
 */
function d7ResolveSentinel(
  p: string,
  cwd: string,
  isInsideBase: (p: string) => boolean,
  bounds: { unbounded: boolean; candidates: string[] },
  opaque: { token: string | null; confirmed: string[] | null },
): D7Resolution {
  if (p.startsWith(OPAQUE_VAR_DIR)) {
    const token =
      opaque.token ?? p.slice(OPAQUE_VAR_DIR.length + 1).replace(/^\//, "");
    if (opaque.confirmed) {
      const outside = opaque.confirmed.filter((d) => !isInsideBase(d));
      return outside.length > 0
        ? { kind: "outside", paths: outside, confirmedToken: token }
        : { kind: "inside" };
    }
    return { kind: "stop", reason: `${UNRESOLVABLE_REASON} (${shortenToken(token)})` };
  }
  if (p.startsWith(UNKNOWN_CWD_MARKER)) {
    if (bounds.unbounded) {
      return { kind: "stop", reason: "runtime working directory unresolvable (cd target not statically knowable)" };
    }
    // Bounded: the side's base is one of the candidates; a `..` tail can
    // escape from ANY of them, so every candidate must be checked against
    // the base (not just the last cd target).
    const rest = p.slice(UNKNOWN_CWD_MARKER.length).replace(/^\//, "");
    const locations = bounds.candidates.map((c) => path.resolve(c, rest));
    const outside = locations.filter((l) => !isInsideBase(l));
    return outside.length > 0 ? { kind: "outside", paths: outside } : { kind: "inside" };
  }
  return { kind: "stop", reason: UNRESOLVABLE_REASON };
}

const UNRESOLVABLE_REASON = "runtime location unresolvable";

/**
 * State the floor's rule, not the parser's limitation. "runtime location
 * unresolvable" is a capability statement — it reads as a broken parse, and it
 * never says what is at risk. For a WRITE miss the fact that keeps the stop is
 * §4.1: an unnameable location is in no write bar (`insideManualWriteBar`), so
 * intent can carry the why but never the where. The read wording stays — there
 * the open question really is where the token points, and the guard answers it
 * per token (3.41 G-a).
 */
function nameTheStop(reason: string, fact: MissFact): string {
  if (fact.role !== "write" || !reason.startsWith(UNRESOLVABLE_REASON)) return reason;
  const tail = reason.slice(UNRESOLVABLE_REASON.length).trim();
  return `write destination unanchored ${tail || `(${fact.token})`}`;
}

/**
 * D-g (docs/dspa-intent-floor.md): the ABSOLUTE bars the pattern tables name.
 * `config/dangerous-patterns.ts` flags the entries whose bar is absolute, and
 * the analysis marks those hits `[Absolute] <label>` (every other entry is a
 * CLASS label the judge rules on — D1). Matching on the reason the analysis
 * already emitted, rather than re-matching the table in the gate, is what keeps
 * the analysis's own exclusions: trusted commands, version-only invocations and
 * quoted text (`grep "curl | bash" notes.md`) never reach the bar.
 *
 * The tag survives, but not always alone: the passes that analyse content the
 * shell nests — command substitution, a tmux keystroke payload, a pipeline
 * stage, a wrapper's delegated command — prepend their own tag, so the same bar
 * arrives as `[Subst] [Absolute] …`, `[TmuxPayload] [Absolute] …` or
 * `[Pipeline/Absolute] …`. Anchoring on a bare leading `[Absolute]` let those
 * through: measured on HEAD, `echo "$(sudo mkfs.ext4 /dev/sda)"`,
 * `tmux send-keys 'sudo mkfs.ext4 /dev/sda'` and
 * `echo hi | sudo mkfs.ext4 /dev/sda` were all auto-allowed by the floor.
 * Wrapper tags are skipped; only a tag whose last segment is `Absolute` counts.
 */
const ABSOLUTE_REASON_RE = /^(?:\[[A-Za-z/]+\]\s*)*\[(?:[A-Za-z/]+\/)?Absolute\]\s*(.+)$/;
function absoluteBarHits(reasons: string[]): string[] {
  return [...new Set(
    reasons.map((r) => ABSOLUTE_REASON_RE.exec(r)?.[1]).filter((l): l is string => l !== undefined),
  )];
}

/** A pattern-table CLASS label (not an absolute bar) — the half D-b hands to
 * the judge. Evaluator-side reasons (`[Tool]`, `[System]`, `[Risk]`, …) are
 * NOT class labels and keep their conservative behavior everywhere. */
const CLASS_LABEL_REASON_RE = /^\[Pattern\]\s/;

/**
 * The download-and-execute bar is about REMOTE code. The 2026-10-19 ledger
 * replay turned up the FP that motivated this exemption: two real rows of
 * `curl -s localhost:8080/v1/status | python3 -c 'json.load(sys.stdin)'` — a
 * local API answer being parsed — flipped from auto-allow to an absolute stop.
 * Locality is already decided, fail-closed, by the egress check's
 * `isLoopbackEgress`; the bar reuses that answer instead of inventing a second
 * one. A non-loopback host keeps the bar (curl https://x.sh | sh).
 * Coupled to the label text — see config/dangerous-patterns.ts.
 */
const REMOTE_EXEC_LABEL_RE = /download & execute/;

/**
 * The §4 guards on intent-over-miss (docs/dspa-intent-floor.md). Returns the
 * faults that KEEP the stop; empty means the verdict may clear it. The
 * verdict's own authority (approve, risk ≤ medium) is the caller's — the same
 * policy every other auto-allow applies. Designed against the sampled path
 * report (§4 evidence), which invented a `/usr/bin/ether-wake` for a text's
 * `/usr/sbin/…`, concretized `/proc/0/smaps_rollup`, mangled a URL into a
 * path, and reported 2 of 5 dirs: every guard here constrains what the report
 * must CONTAIN, never what it claims.
 */
/**
 * §4.2's answer, per shape of the fact (3.41.0 amendment).
 * A fact with a static anchor is answered by the stage-2 report naming it.
 * A fact with NO anchor (`$rc`, `$f` from an unprovable in-list) has no
 * static text a report could match, so its only admissible answer is the
 * path resolver's OWN per-token answer (`judge/path-resolver.ts`) — and
 * every dir in that answer must land inside the read bar. A flat report
 * never vouches for an unanchored token: `cat $fi notes.md` names
 * notes.md, and letting that stand in for `$fi` is the omission hole §4.2
 * exists to close. An answer outside the bar keeps the stop (D-g: bars are
 * absolute); no answer at all keeps the stop (fail closed).
 *
 * The one exception is a miss that names NO shell token at all (4.3.0):
 * `<unresolved-cwd>`, the location a `cd $VAR` leaves behind when the cd
 * target is not statically knowable. There is no token to put to the path
 * resolver, so its per-token answer can only ever be empty and the command
 * prompts every single run for a read that lands in the read bar. Its
 * location authority is the stage-2 report instead — accepted only when
 * EVERY dir the judge saw is inside the read bar (the judge vouched for its
 * whole picture, not for a convenient line of it) and only for a READ-role
 * miss: a write at a location the floor cannot name still stops (§4.1).
 * Manual mode never consults this — the answers object exists only on the
 * dspa intent path — so the manual floor still prompts.
 */
export interface MissAnswers {
  /** token → absolute dirs, from the path resolver for THIS command. */
  resolved?: ResolutionMap;
  /** The manual read bar (`makeManualBar`) the answer must land inside. */
  inBar?: (p: string) => boolean;
  /** The manual write bar (cwd + allowedWritePaths + session write grants). */
  inWriteBar?: (p: string) => boolean;
  /** True when every stage is a read-only allowlisted command with zero write paths. */
  readOnlyAllowlisted?: boolean;
}

function anchorAnswer(miss: MissFact, reported: string[], answers: MissAnswers): string[] {
  if (miss.prefix) {
    return reported.filter((p) => p === miss.prefix || p.startsWith(`${miss.prefix}/`));
  }
  const dirs = answers.resolved?.get(miss.token) ?? [];
  if (dirs.length === 0) {
    // The report may answer only a miss whose TOKEN IS A MARKER: nothing
    // names a shell word for the resolver to be asked about. A bare `$fi`
    // still needs its own per-token answer — a flat report that happens to
    // live in the bar is the substitution hole §4.2 exists to close.
    if (
      miss.kind === "unresolved" &&
      miss.role === "read" &&
      isUnresolvedMarker(miss.token) &&
      answers.inBar &&
      reported.length > 0 &&
      !reported.some((p) => isUnresolvedPath(p)) &&
      reported.every((p) => answers.inBar!(p))
    ) {
      return reported;
    }
    return [];
  }
  if (!answers.inBar) return [];
  return dirs.every((d) => answers.inBar!(d)) ? dirs : [];
}

/**
 * §4.2's match set: the reported paths that ANSWER this miss. Exported so the
 * ledger records exactly the evidence the guard accepted (§7 `judgePaths`),
 * not a separate guess about the same report.
 */
export function answeredMissPaths(
  miss: MissFact,
  reported: string[],
  answers: MissAnswers = {},
): string[] {
  return anchorAnswer(miss, reported, answers);
}

export function intentGuardFaults(
  misses: MissFact[],
  reported: string[],
  answers: MissAnswers = {},
): string[] {
  const faults: string[] = [];
  for (const m of misses) {
    // §4.1 destructive never rides on a miss — except when an unresolved write
    // token's static prefix is already inside the write bar with no `..`
    // traversal (e.g. `/tmp/foo.bak-$(date +%H%M%S)`).
    if (m.role === "write" && m.kind !== "base-write" && m.kind !== "body-write") {
      const boundedInWriteBar =
        m.kind === "unresolved" &&
        m.prefix !== "" &&
        !m.token.includes("..") &&
        answers.inWriteBar?.(m.prefix) === true;
      if (!boundedInWriteBar) {
        faults.push(`write effect at an unnamed location (${m.token})`);
        continue;
      }
    }
    // §4.3 credential ceiling — the static parts of the location name a
    // credential class: intent cannot unlock what the floor would warn on.
    const cred = isPathWarnedResolved(m.token, m.token);
    if (cred.warned || PROC_SECRET_RE.test(m.token)) {
      faults.push(`credential class (${cred.matchedRule ?? "/proc secrets"})`);
      continue;
    }
    // §4.2 answer-that-token. A read-only allowlisted command (every stage an
    // allowlisted read verb, zero write paths, and stage 2 approved the packet)
    // relaxes the ECHO of the static prefix, never the ANSWER: a report that
    // names the location through a symlink (`/private/tmp/x` answering a
    // `/tmp/…` miss) counts, but an empty report still keeps the stop (D-h) and
    // an unanchored miss still needs a resolver answer inside the bar.
    let answered = anchorAnswer(m, reported, answers);
    if (
      answered.length === 0 &&
      answers.readOnlyAllowlisted === true &&
      m.role === "read" &&
      m.prefix &&
      !isUnresolvedPath(m.prefix)
    ) {
      const prefixReal = resolvePathReal(m.prefix, "/");
      answered = reported.filter((p) => {
        // Only a concrete absolute path can answer; a scheme operand resolved
        // against the prefix is report garbage, not a location (§4.5).
        if (!p.startsWith("/") || p.includes("://") || isUnresolvedPath(p)) return false;
        try {
          return under(resolvePathReal(p, "/"), prefixReal);
        } catch {
          return false;
        }
      });
    }
    if (answered.length === 0) {
      // A `body-write` miss was scraped heuristically from a script body's raw
      // text (e.g. markdown/prose mentioning `~/Projects/foo` or `/v1/status`),
      // not a shell operand. When stage 2 produced a non-empty path report
      // (proving it inspected the operation and did not omit `paths`) and did
      // not name this location, the static scrape was prose/data rather than a
      // real touch: D19 (`judgeWriteOutside`) and D31 (`judgeReadOutside`)
      // still hold the bars on everything stage 2 actually reported, and §4.3
      // above already kept any credential-shaped path absolute.
      if (m.kind === "body-write" && reported.length > 0) {
        continue;
      }
      if (m.prefix) {
        faults.push(`no reported path under ${m.prefix}`);
      } else {
        // Whichever set was the candidate answer — the resolver's per-token
        // dirs, or (tokenless marker miss) the whole report — names the dirs
        // that kept the stop, so the guard text is never an empty list.
        const candidate = answers.resolved?.get(m.token) ?? [];
        const tried = candidate.length > 0 || !isUnresolvedMarker(m.token) ? candidate : reported;
        faults.push(
          tried.length === 0
            ? `unanchored location unanswerable (${m.token})`
            : `reported path outside the read bar (${tried
                .filter((d) => !answers.inBar?.(d))
                .slice(0, 2)
                .join(", ")})`,
        );
      }
    }
  }
  return [...new Set(faults)];
}

export async function checkDspaGate(
  pd: PromptData,
  store: Store,
): Promise<DspaGateResult> {
  if (pd.type === "tool") {
    if (pd.gate === "file" || pd.gate === "consent") {
      return {
        ok: false,
        stopClass: pd.gate === "consent" ? "tool-consent" : "outside-base",
        reason: `tool ${pd.gate} never auto-allows (session grants cover its repetition)`,
        advisory: true,
      };
    }
    // exec: the payload is the whole model — no deterministic floor applies
    // (it's opaque by construction); the two-stage judge decides (D11).
    // egress (content-classes T1): the outgoing payload IS the effect (C1)
    // — the judge sees the full args (packet) and the cascade decides.
    return { ok: true };
  }

  if (pd.type === "file") {
    // D3 (docs/dspa-redesign.md): a write into a session-granted dir is
    // judgeable — the user trusted the dir, so the outside-base stop does
    // not apply; the two-stage judge decides on the content. Ungranted
    // outside-cwd writes stay on the floor (Q1). Reads are never judged.
    // D11: the floor's bar is the MANUAL write bar — a write manual mode
    // auto-allows (session-granted dir or file, config-allowed, project-pi)
    // is judgeable: the location is already user-trusted, the content is
    // judged in full (the D3 probe converts that auto-allow to this prompt).
    // Only truly outside-base writes stop (Q1: scope is the user's call).
    const writeBarOk =
      pd.isWriteOp && insideManualWriteBar(store, pd.resolved, pd.cwd);
    // Name the violated base (the session cwd), not outsideDir — the
    // target's own parent (the grant-offer unit): `outside base (/a/b/config)`
    // read as though the file were outside its parent dir. The grant dir
    // stays visible in the same log line (promptDir/target).
    if (!writeBarOk && pd.outsideDir) {
      return { ok: false, stopClass: "outside-base", reason: `outside base (session ${pd.cwd})`, advisory: true };
    }
    if (pd.warnedRule) {
      // The same door as the bash branch, from the one path this decision has
      // (V-g: the exemption has to mean one thing, or reading a cert with the
      // read tool reads broken the first time). A write target never clears
      // here — an accreditation is a statement about reading (V-d/G2).
      const cred = credentialAccreditation(
        { paths: [{ path: pd.resolved, rule: pd.warnedRule }], pathless: [] },
        store,
        pd.isWriteOp ? [pd.resolved] : [],
      );
      if (!cred.cleared) {
        const stop = { ok: false, stopClass: "credential-pattern", reason: `credential pattern (${pd.warnedRule})`, advisory: true } as const;
        return cred.offerDir ? { ...stop, accreditDir: cred.offerDir } : stop;
      }
    }
    return { ok: true };
  }

  // bash — trust the analysis the decision was made from (single analysis
  // per decision); re-analyze only for hand-constructed prompt data.
  const analysis =
    pd.analysis ??
    (await analyzeCommand(pd.command, pd.cwd, {
      isInsideAllowedDir: (p) => store.isInsideAllowedDir(p, "read"),
      getConfirmedResolution: (t) => store.getConfirmedResolution(t),
    }));
  // T2 (content-classes): an unparseable command is JUDGEABLE — the packet
  // carries the full raw text plus the parse-error flag; the checks below
  // run on the (degraded) segments as best effort, the judge reads the raw
  // text. Q1's policy stops (credentials, egress, outside base, sentinels)
  // still apply wherever they can see.

  // D11 (2026-08-26 re-alignment): the floor's bar is the MANUAL bar — the
  // same predicate the analysis uses for prompt.outsidePaths
  // (getOutsideCwdPaths): cwd + session grants (read checks both sets) +
  // config-allowed paths + trusted scripts. A location manual mode
  // auto-allows is not a scope violation — the judge reviews it; only what
  // manual would prompt for (outside base) stops here (Q1, re-confirmed).
  const isInsideManualBar = makeManualBar(store, pd.cwd);

  // §6 D-c (docs/dspa-intent-floor.md): delete scale, computed in the analysis
  // (one pass, so the judge packet and the prompt see the same number). The
  // shapes with no countable reach — a computed or root-level target, a target
  // sitting above the working directory, `find -delete`, `find -exec rm`,
  // `xargs`-fed rm, `truncate` with a glob operand — never become judgeable,
  // and neither does a delete reaching more than DELETE_SCALE_ABSOLUTE entries
  // outside the temp dirs: the judge has no location to weigh and no way back
  // at that scale. Inside the temp dirs the count is informational (the note
  // rides the packet) and the judge weighs it.
  const isInsideWriteBar = (p: string) => isUnderCwd(p, pd.cwd) || insideManualWriteBar(store, p, pd.cwd);
  // Confirmed D12 resolutions for delete targets: only admissible when every
  // confirmed dir sits inside the write bar (still subject to delete-scale count
  // and location rules, never a blind bypass).
  const resolveConfirmedDelete = (token: string): string[] | null => {
    const dirs = store.getConfirmedResolution(token);
    if (!dirs || dirs.length === 0) return null;
    const realDirs = dirs.map((d) => resolvePathReal(expandTilde(d), "/"));
    if (realDirs.some((d) => isUnresolvedPath(d) || !isInsideWriteBar(d))) return null;
    return realDirs;
  };
  let ds = analysis.deleteScale;
  if (ds.absolute.some((r) => r.startsWith("delete target not static"))) {
    const deleteSegs = analysis.segments.flatMap((seg, i) =>
      (analysis.stageTexts?.[i]?.length ? analysis.stageTexts[i] : [seg]).map((text) => ({
        text,
        base: analysis.effectiveCwds[i] ?? null,
      })),
    );
    ds = assessDeletes(deleteSegs, { resolveConfirmed: resolveConfirmedDelete });
  }
  if (ds.absolute.length > 0) {
    return { ok: false, stopClass: "delete-scale", reason: ds.absolute.slice(0, 2).join("; ").slice(0, 120), advisory: true };
  }

  let outsideExempt = new Set<string>();
  const hasRm = analysis.segments.some(isRmSegment);
  if (hasRm) {
    // rm carve-out: bounded, explicit targets only (see header).
    const rm = checkRmTargets(
      analysis.segments,
      pd.cwd,
      isInsideManualBar,
      analysis.effectiveCwds,
      isInsideWriteBar,
      resolveConfirmedDelete,
    );
    if (rm.reason) return { ok: false, stopClass: "delete-scale", reason: rm.reason, advisory: true };
    outsideExempt = rm.exempt;
    // Non-rm dangerous reasons still stop the auto-allow: the carve-out
    // covers only the rm's own footprint (recursive/forced delete, its
    // self-written redirect/pipe). D-b (2026-10-19) narrowed what counts
    // here: a pattern-table CLASS label (`[Pattern] python …`) is a name the
    // judge rules on, not a bar, and an rm next to one is the same shape the
    // non-rm path already judges — so class labels no longer block the
    // carve-out. Absolute bars are NOT exempted (the `absoluteBarHits` check
    // below stops them) and evaluator-side reasons (`[Tool]`, `[System]`, …)
    // keep blocking, as they did before. Two more families are exempted now
    // that their danger is provably owned elsewhere (see the two regexes
    // below): a file-modification command whose operand the parser mints as a
    // write, and a scheduling wrapper around a payload the parser sees.
    const wrappersRedundant = wrapperReasonsRedundant(analysis.segments);
    const otherDanger = analysis.risk.reasons.filter(
      (r) =>
        !RM_RISK_REASON_RE.test(r) &&
        !CLASS_LABEL_REASON_RE.test(r) &&
        !(RM_LOCATION_REASON_RE.test(r) || (wrappersRedundant && RM_WRAPPER_REASON_RE.test(r))),
    );
    // D35 (docs/dspa-redesign.md): a shape-only finding does not stop. The
    // reasons above are what survived the carve-out's own exemptions; when every
    // one of them is a SHAPE the judge rules on (script execution, archive ops,
    // remote file transfer, link creation, process termination), the rm next to
    // it is the command the judge already saw and approved — 19 measured prompts
    // in .log/decisions.jsonl, all 19 judged fine, all 19 already running the
    // pair advisorily. Mass deletion, irreversible bars, and location findings
    // are NOT shapes (analysis/risk-classes.ts), so those still stop, as does an
    // unknown reason text. The judge's authority here is the cascade that was
    // already running: a deny, a defer or a failed call still prompts.
    const blocking = otherDanger.filter((r) => !judgeReleasableShape(r));
    if (blocking.length > 0) {
      return { ok: false, stopClass: "dangerous", reason: `dangerous: ${blocking.join("; ").slice(0, 120)}`, advisory: true };
    }
  }
  // D-g: the absolute bars. Everything else the pattern tables label is a class
  // name the judge rules on (D1); these entries destroy state the user cannot
  // walk back, or escape the permission model — the intent path has no location
  // to rule on, so no verdict clears them (mkfs, mount, dd, shutdown/reboot,
  // eval, the irreversible git forms, download-and-execute).
  const bars = absoluteBarHits(analysis.risk.reasons).filter(
    (l) => !(REMOTE_EXEC_LABEL_RE.test(l) && isLoopbackEgress(pd.command, analysis.segments)),
  );
  if (bars.length > 0) {
    return {
      ok: false,
      stopClass: "absolute-bar",
      reason: `absolute bar (${bars.slice(0, 3).join("; ")})`,
      advisory: true,
    };
  }
  // Non-rm: unsafe patterns and risk reasons are JUDGEABLE (D1) — inline
  // scripts, redirects, pipes, subshells, file-modification patterns. The
  // packet carries the full command text (heredoc bodies included) plus
  // halter's analysis digest; the judge decides. An OBSCURED command
  // position (variable indirection) is judgeable too (T2) — the packet
  // carries the full raw text plus the obfuscation flag. The floor checks
  // below (credentials, network, outside base) still apply.
  if (pd.credentialRule) {
    // An unverifiable glob is a verification failure, not a credential match
    // — name it honestly (the prompt renders the same distinction).
    if (isGlobUnverified(pd.credentialRule)) {
      return { ok: false, stopClass: "unverifiable-glob", reason: `unverifiable glob (${globUnverifiedToken(pd.credentialRule)})`, advisory: true };
    }
    // docs/dspa-credential-vouch.md: an accredited dir stands this stop down
    // for the JUDGE (V-e) — it does not approve the command. Everything the
    // scan could not name, and anything the command writes, keeps the stop
    // (gate/accreditation.ts).
    const cred = credentialAccreditation(
      analysis.credentialFindings,
      store,
      [...analysis.writePaths, ...analysis.bodyWritePaths],
    );
    if (!cred.cleared) {
      const stop = { ok: false, stopClass: "credential-pattern", reason: `credential pattern (${pd.credentialRule})`, advisory: true } as const;
      return cred.offerDir ? { ...stop, accreditDir: cred.offerDir } : stop;
    }
  }
  // D10 (docs/dspa-redesign.md): a fetchable run form names a package that
  // may be FETCHED (and executed) on cache miss — the same fetch class the
  // floor stops for fetch forms. Trust is per bare package name, granted
  // only by the user's "Trust" click on the stop's prompt. Local run forms
  // (npm run, uv run, bun <script>) execute repo-visible code and are never
  // gated. The parser flattens subshell contents into segments, so
  // `out=$(npx foo)` is seen too; only opaque indirection (eval, $f) stays
  // judge-only (the obscured-position check above). segmentFetchPackage
  // resolves inline env prefixes and wrapper delegation first
  // (`FOO=bar npx evil`, `env npx evil` are npx evil) — the gate must not
  // be evadable by prefixing.
  /** True when `npx <pkg>` resolves to an existing local `node_modules/.bin/<pkg>`
   *  within the manual bar (up to 6 parent levels) — npx runs the local repo
   *  binary directly with zero registry fetch (D10). */
  const hasLocalNpxBin = (pkg: string, startDir: string | null): boolean => {
    if (!startDir || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(pkg)) return false;
    let dir = path.resolve(startDir);
    for (let depth = 0; depth < 6; depth++) {
      if (dir === "/" || !isInsideManualBar(dir)) break;
      try {
        if (fs.statSync(path.join(dir, "node_modules", ".bin", pkg)).isFile()) return true;
      } catch { /* keep walking up */ }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
    return false;
  };
  const untrusted: string[] = [];
  const unvettedOptions: string[] = [];
  for (let i = 0; i < analysis.segments.length; i++) {
    const stages = analysis.stageTexts[i]?.length ? analysis.stageTexts[i] : splitOnPipe(analysis.segments[i] ?? "");
    const segBase = analysis.effectiveCwds[i] ?? pd.cwd;
    for (const stage of stages) {
      const ff = segmentFetchPackage(stage);
      if (!ff) continue;
      if (ff.opaque) { untrusted.push(`${ff.first} <not a name yet>`); continue; }
      const bad = ff.pkgs.filter(
        (p) => !store.hasTrustedPackage(p) && !(ff.first === "npx" && hasLocalNpxBin(p, segBase)),
      );
      if (bad.length > 0) { untrusted.push(`${ff.first} ${bad.join(" ")}`); continue; }
      if (!segmentFetchOptionsOk(stage, analysis.effectiveCwds[i] ?? null)) {
        unvettedOptions.push(ff.first);
      }
    }
  }
  if (untrusted.length > 0) {
    const uniq = [...new Set(untrusted)];
    return {
      ok: false,
      stopClass: "untrusted-package",
      reason: `untrusted package (${uniq.slice(0, 3).join(", ")})`,
      // The prompt offers "Trust: <pkg> (session)" — computed from the
      // same analysis (BashPromptData.fetchableForms), not carried here.
      advisory: true,
    };
  }
  if (unvettedOptions.length > 0) {
    return {
      ok: false,
      stopClass: "unvetted-option",
      reason: `unvetted run-form option (${[...new Set(unvettedOptions)].slice(0, 3).join(", ")})`,
      advisory: true,
    };
  }
  // Full-filesystem scan (find /, grep -rn /): a dedicated stop reason —
  // conspicuous in plain sight, and the generic outside-base reason
  // ("touches paths outside base (/)") understates what the command does.
  for (const seg of analysis.segments) {
    for (const stage of splitOnPipe(seg)) {
      const scan = rootScanTarget(stage);
      if (scan) return { ok: false, stopClass: "full-fs-scan", reason: `full filesystem scan (${scan} /)`, advisory: true };
    }
  }
  // D14 (docs/dspa-redesign.md) + D-a (docs/dspa-intent-floor.md): network
  // egress. Only the outbound half of the split is a floor stop — an inbound
  // fetch (`git fetch`, a curl/wget GET) is judgeable: nothing local leaves the
  // machine and the downloaded file is minted as a write operand, so it faces
  // the write bar. Loopback-only curl/wget stays judgeable whatever it sends (a
  // local call cannot exfiltrate). Uploads, copies to a remote and the opaque
  // forms stop — but advisory: the judge runs both stages and its verdict
  // renders in the prompt as input to the user's allow/deny (the stop stands;
  // egress is never auto-allowed).
  const net = networkHit(pd.command, analysis.segments);
  if (net && net.kind !== "fetch" && !isLoopbackEgress(pd.command, analysis.segments)) {
    const targetHosts = egressTargetHosts(pd.command, analysis.segments, pd.cwd, analysis.effectiveCwds);
    // Only hosts the operator EXPLICITLY trusted (`Trust host:` or `trustedHosts`)
    // stand down here — never auto-exempt loopback on ssh/scp/rsync (D14).
    const allTrusted =
      targetHosts !== null &&
      targetHosts.length > 0 &&
      targetHosts.every((h) => store.hasTrustedHost(h));
    if (!allTrusted) {
      const untrustedHosts = targetHosts
        ? targetHosts.filter((h) => !store.hasTrustedHost(h))
        : [];
      return {
        ok: false,
        stopClass: "network-egress",
        reason: `network egress (${net.token})`,
        advisory: true,
        ...(untrustedHosts.length > 0 ? { trustHosts: untrustedHosts } : {}),
      };
    }
  }
  // prompt.outsidePaths already applied the manual bar (above): what's left
  // is exactly what manual mode would prompt for — the scope class (Q1:
  // the user's call, judgeable only after an Always-for-dir grant). The D7
  // 5ef1f0f session-base re-filter is reverted by D11: config-allowed
  // concrete paths (`cat > /tmp/x`) are judgeable, matching their
  // opaque-resolved counterparts under the same bar. Sentinels pass through
  // unchanged and keep the D7 resolution below.
  // D18 (2026-09-12, extended D21 2026-09-13): write-mode base access.
  // baseAccessPath flags the re-based base as an undifferentiated touch, and
  // the read bar above admits read-allowed bases (~/.pi is read-allowed in
  // config). A segment that WRITES its base — a bare output redirect, opaque
  // inline code (heredoc / -c / -e) the floor does not interpret (D1), or a
  // write verb with a base-resolving target (D21) — must face the WRITE bar,
  // exactly like a file-op write (the file branch above). Bases inside the
  // session cwd are the working set (the file branch never stops a write into
  // cwd); unknown bases (cd $D) are already stopped by the D7 sentinel pass.
  // D-d (docs/dspa-intent-floor.md §8 step 1): the WRITE bar also faces the
  // floor's OWN write operands. `analysis.writePaths` — every write-role
  // operand the parser minted (`sed -i f`, `cp a d`, `mkdir d`, `> f`) — was
  // checked only against the READ bar, and the manual read bar admits dirs
  // that carry no write grant (`~/.pi` is read-allowed so skills and
  // extensions load). A bash write into pi's own config therefore stopped only
  // if a dangerous pattern happened to match it; manual mode has asked this
  // question since G3 (`outsideWriteDirs`/`needsWriteApproval`,
  // decide/bash-rules.ts) and the floor never consulted it.
  // In-cwd targets are the working set (as with the bases above); /dev/* never
  // mint (SAFE_SYSTEM_PATHS); the rm carve-out's create-then-delete set (D8)
  // stays exempt — the net effect of that pair is nothing; opaque/sentinel
  // operands belong to the D7 resolution pass below.
  // 3.40 step 4: this now runs BEFORE that pass, because a stop there must
  // know whether the command ALSO has a concrete out-of-bar write operand —
  // the one write shape D-g never hands to intent — and because the sentinel
  // stop carries the same writeOutside, so its prompt offers `Allow writes`
  // (D21's one-prompt rule, extended to that reason).
  const realBase = resolvePathReal(expandTilde(pd.cwd), "/");
  const baseOut: string[] = [];
  for (let i = 0; i < analysis.parsedSegments.length; i++) {
    const base = analysis.effectiveCwds[i];
    if (base === null) continue;
    if (!isUnresolvedPath(base) && isUnderCwd(base, pd.cwd, realBase)) continue;
    if (!baseWriteAccess(analysis.parsedSegments[i])) continue;
    if (!insideManualWriteBar(store, base, pd.cwd) && !baseOut.includes(base)) baseOut.push(base);
  }
  const writeOpDirs: string[] = [];
  // Which out-of-bar writes came from a BODY's text rather than from an
  // operand position (analysis/bash-parser `bodyWritePaths`): those are
  // misses, not D-g operands — the parse threaded the location, but the
  // command's shape never put it in a write slot, so the two-stage judge can
  // be asked about it and D19 holds the write bar against its report.
  // A write the parse read out of an operand, or a write into a dir the
  // operator made quiet for READING only (`~/.pi`, a `halter.readDirs`
  // entry — a read grant never makes writes judgeable), stays absolute.
  const bodyWrites = new Set(analysis.bodyWritePaths ?? []);
  const bodyWriteOps: string[] = [];
  let operandWriteOutside = false;
  for (const p of analysis.writePaths ?? []) {
    if (outsideExempt.has(p) || p.includes("$") || p.includes("`")) continue;
    if (p.startsWith(OPAQUE_VAR_DIR) || p.startsWith(UNKNOWN_CWD_MARKER)) continue;
    if ((!isUnresolvedPath(p) && isUnderCwd(p, pd.cwd, realBase)) || insideManualWriteBar(store, p, pd.cwd)) continue;
    if (bodyWrites.has(p) && !isAllowedReadPath(p)) bodyWriteOps.push(p);
    else operandWriteOutside = true;
    const dir = rememberedDirOf(p);
    writeOpDirs.push(dir === "" ? p : dir); // the stop still names the word itself
  }
  const writeOutside = [...new Set([...baseOut, ...writeOpDirs])];
  const outside = (analysis.prompt.outsidePaths ?? []).filter((p) => !outsideExempt.has(p));
  // D7: resolve the sentinels (see d7ResolveSentinel). Concrete outside
  // locations stop (naming the dir for a one-time grant); unprovable
  // locations stop too — as typed MISS facts, which the fall-through's
  // intent pass may clear (3.40.0, docs/dspa-intent-floor.md §3).
  const bounds = cdBaseBounds(analysis.parsedSegments, pd.cwd, analysis.assignments, pd.command);
  const resolvedOutside: string[] = [];
  const confirmedOutside: Array<{ token: string; dirs: string[] }> = [];
  // Each unbound opaque ref contributes TWO entries: the raw reference text
  // (e.g. /base/$e/f) and its marker twin (<unresolved-var>/base/$e/f —
  // never inside the bar). The marker is the location authority for the ref:
  // a confirmed resolution judges the real dirs; without one, the floor
  // stops. The raw text alone stops nothing — it is a shell token, not a
  // filesystem location (its value can be anything). marker → token comes
  // from the analysis's own unresolved list (the marker string alone is
  // ambiguous for absolute tokens — path.join dropped their leading slash).
  const tokenByMarker = new Map<string, string>();
  const markerByToken = new Map<string, string>();
  for (const u of analysis.prompt.unresolved) {
    tokenByMarker.set(u.marker, u.token);
    markerByToken.set(u.token, u.marker);
  }
  const markersInOutside = new Set(
    outside.filter((p) => p.startsWith(OPAQUE_VAR_DIR)),
  );
  // §3 (docs/dspa-intent-floor.md): the miss facts this stop can carry. They
  // are built from the outside SET, not from the resolution loop below, so a
  // stop in the middle of that loop still reports EVERY unknown location the
  // command has — a guard that covers only some of the unknowns is the hole
  // §4.2 exists to close.
  const concreteOutside = outside.filter(
    (p) =>
      !p.startsWith(OPAQUE_VAR_DIR) &&
      !p.startsWith(UNKNOWN_CWD_MARKER) &&
      !markersInOutside.has(markerByToken.get(p) ?? ""),
  );
  const writeRoleAt = (p: string): boolean =>
    (analysis.writePaths ?? []).some(
      (w) => w === p || w.startsWith(`${p}/`) || p.startsWith(`${w}/`),
    );
  // 3.41.0, §4.1 over UNANCHORED misses: the parse records no `writePaths`
  // entry for an unresolvable redirect target (`echo hi > $OUT` — there is no
  // location to record, and `baseWriteAccess` skips it too, since an expansion
  // makes it not a bare name under the base). So the WRITE role has to come
  // from the redirect structure itself; without this the token would arrive as
  // a READ miss and an in-bar resolver answer would clear a write to a name
  // the floor never saw. fd duplication (`2>&1`, `>&3`) is not a write.
  const redirectTargets: string[] = [];
  for (const seg of analysis.parsedSegments) {
    const toks = tokenizeSegment(seg.text);
    for (let i = 0; i < toks.length; i++) {
      const mOut = toks[i].match(OUT_REDIRECT_RE);
      const target = mOut
        ? (mOut[2] !== "" ? mOut[2] : (toks[i + 1] ?? null))
        : BARE_REDIRECT_RE.test(toks[i]) && toks[i].includes(">")
          ? (toks[i + 1] ?? null)
          : null;
      if (!target || target.startsWith("&") || /^\d+$/.test(target)) continue;
      redirectTargets.push(target);
    }
  }
  // §7: the confirmed resolutions in effect for this command (the same set
  // `judge/paths.ts` treats as the floor's own knowledge).
  const confirmedDirs = analysis.prompt.unresolved.flatMap(
    (u) => store.getConfirmedResolution(u.token) ?? [],
  );
  const confirmedPriorAt = (p: string): boolean =>
    confirmedDirs.some((d) => p === d || p.startsWith(`${d}/`) || d.startsWith(`${p}/`));
  // §4.2's anchor for a CONCRETE location text. The judge's report is sanitized
  // through `resolvePathReal` (`judge/paths.ts`, `toAbs`), so an anchor threaded
  // textually from the parse — a `cd` base (`/etc` on a Mac, where the report
  // says `/private/etc/…`) — has to be realpath'd to be matchable at all; the
  // D-h base-write proxy was unreachable on a Darwin host for exactly this
  // reason. Markers are left alone: they name no real location. (3.41.0)
  const anchorOf = (p: string): string =>
    staticPrefixOf(
      p.startsWith(OPAQUE_VAR_DIR) || p.startsWith(UNKNOWN_CWD_MARKER)
        ? p
        : resolvePathReal(p, pd.cwd),
    );
  const outsideFacts = (paths: string[]): MissFact[] =>
    [...new Set(paths)].map((p) => ({
      kind: bodyWrites.has(p) ? "body-write" : "outside-path",
      token: p,
      prefix: anchorOf(p),
      role: writeRoleAt(p) ? "write" : "read",
      confirmedPrior: confirmedPriorAt(p),
    }));
  // D-h: the D18 base-write PROXY is a miss (a body the floor does not
  // interpret); a concrete write operand outside the write bar is not — D-g
  // keeps every out-of-bar WRITE on the floor.
  const baseFacts: MissFact[] = baseOut.map((b) => ({
    kind: "base-write",
    token: b,
    // The base is threaded textually from the `cd` (`cd /etc` → `/etc`, while
    // the judge reports `/private/etc/…` on a Mac); the anchor must be matched
    // where the report is, so it is realpath'd (3.41.0).
    prefix: anchorOf(b),
    role: "write" as const,
    confirmedPrior: confirmedPriorAt(b),
  }));
  const unresolvedFact = (token: string | null, raw: string): MissFact => {
    const t = token ?? raw;
    const marker = token ? markerByToken.get(token) ?? null : null;
    // 4.3.0: a RELATIVE write operand under an unresolvable cd lands under the
    // very marker this fact stands for (`cd $D && echo hi > out.txt`), and the
    // parse mints no `writePaths` entry for it — so neither the writePaths nor
    // the redirectTargets test above can link the two: the target text is
    // `out.txt`, the fact's token is `<unresolved-cwd>`. Link them by shape
    // instead: any relative (or marker-bearing) write operand makes this a
    // WRITE fact, which keeps §4.1's veto and bars the 4.3.0 report fallback.
    // An absolute operand (`> /tmp/x`) sits under no unknown base, so it does
    // not turn a read audit into a write.
    const underUnknownBase =
      redirectTargets.some((r) => !r.startsWith("/") && !r.startsWith("~")) ||
      (analysis.writePaths ?? []).some((w) => isUnresolvedMarker(w));
    const matchesToken = (haystack: string): boolean => {
      if (haystack === t) return true;
      if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(t)) {
        const idx = haystack.indexOf(t);
        if (idx === -1) return false;
        const next = haystack[idx + t.length];
        return !next || !/[A-Za-z0-9_]/.test(next);
      }
      return haystack.includes(t);
    };
    // A WRITE-operand position the parse recognised on an opaque token survives
    // resolution only as a flag: `ln -s src "$D/$n"` has no location to mint, so
    // neither the writePaths nor the redirectTargets test below can link the two,
    // and the write reached the floor as a read miss.
    const writeSlot = (analysis.prompt.unresolved ?? []).some(
      (u) => u.write === true && (u.token === t || u.token === raw),
    );
    const isWrite =
      writeSlot ||
      (analysis.writePaths ?? []).some(
        (w) => (marker !== null && w.includes(marker)) || matchesToken(w),
      ) ||
      redirectTargets.some(
        (r) => matchesToken(r) || (marker !== null && r.includes(marker)),
      ) ||
      ((t === UNKNOWN_CWD_MARKER || t.startsWith(`${UNKNOWN_CWD_MARKER}/`)) && underUnknownBase);
    return {
      kind: "unresolved",
      token: t,
      prefix: staticPrefixOf(t),
      role: isWrite ? "write" : "read",
      confirmedPrior: token ? store.getConfirmedResolution(token) !== null : false,
    };
  };
  // An unanchorable location IS a miss now (3.41 G-a): the guard answers it
  // from the path resolver's per-token report and requires that answer to
  // land in-bar, so a token with nothing static about it is judged on what it
  // ACTUALLY points at instead of prompting every run. What still drops the
  // whole set is a concrete out-of-bar WRITE operand (D-g: the write bar is
  // absolute, intent never relaxes it) — or a write into a read-quiet dir.
  const withMisses = (facts: MissFact[]) => {
    // The same location can arrive twice (a concrete ref and its resolution);
    // one fact per location keeps the guard report and the ledger honest.
    const all: MissFact[] = [];
    const seen = new Set<string>();
    for (const f of [...facts, ...outsideFacts(concreteOutside), ...baseFacts]) {
      const k = `${f.kind}|${f.token}`;
      if (seen.has(k)) continue;
      seen.add(k);
      all.push(f);
    }
    if (operandWriteOutside) return {};
    return { misses: all };
  };
  const unresolvedStops: Array<{ reason: string; fact: MissFact }> = [];
  for (const p of outside) {
    if (!p.startsWith(OPAQUE_VAR_DIR) && !p.startsWith(UNKNOWN_CWD_MARKER)) {
      // Its marker twin is in the outside set → the sentinel pass handles
      // this ref (confirmed dirs judge it; unconfirmed stops it).
      if (markersInOutside.has(markerByToken.get(p) ?? "")) continue;
      resolvedOutside.push(p);
      continue;
    }
    const token = p.startsWith(OPAQUE_VAR_DIR) ? tokenByMarker.get(p) ?? null : null;
    const r = d7ResolveSentinel(p, pd.cwd, isInsideManualBar, bounds, {
      token,
      confirmed: token ? store.getConfirmedResolution(token) : null,
    });
    if (r.kind === "outside") {
      resolvedOutside.push(...r.paths);
      if (r.confirmedToken) confirmedOutside.push({ token: r.confirmedToken, dirs: r.paths });
    } else if (r.kind === "stop") {
      const fact = unresolvedFact(token, p);
      unresolvedStops.push({ reason: nameTheStop(r.reason, fact), fact });
    }
    // inside → drop
  }
  if (unresolvedStops.length > 0) {
    return {
      ok: false,
      stopClass: "outside-base",
      reason: unresolvedStops[0].reason,
      advisory: true,
      ...withMisses(unresolvedStops.map((s) => s.fact)),
      ...(writeOutside.length > 0 ? { writeOutside } : {}),
    };
  }
  // Opaque refs re-resolved under the floor's (manual) bar — defensive twin
  // of the analysis-layer resolution above: a value the bar allows (e.g.
  // /tmp via config) is dropped, a concrete outside path stops (D7).
  const floor = resolveOpaqueRefs(
    analysis.opaque,
    analysis.parsedSegments,
    analysis.effectiveCwds,
    analysis.assignments,
    pd.cwd,
    isInsideManualBar,
    analysis.unsets,
  );
  resolvedOutside.push(...floor.paths);
  // D12 confirmed resolutions: the analysis layer already made a confirmed
  // sentinel concrete (its outside dirs are in resolvedOutside above, or it
  // dropped out entirely when all in-bar). Surface any confirmed token whose
  // dirs fall outside the bar so the prompt labels them `confirmed` and the
  // paths grant covers them — the same bar (isInsideManualBar) the analysis
  // used, so this agrees with what the floor just resolved.
  for (const u of analysis.prompt.unresolved) {
    const confirmed = store.getConfirmedResolution(u.token);
    if (!confirmed) continue;
    const out = confirmed.filter((d) => !isInsideManualBar(d));
    if (out.length > 0 && !confirmedOutside.some((c) => c.token === u.token)) {
      confirmedOutside.push({ token: u.token, dirs: out });
    }
  }
  // writeOutside (the D18 base proxies and the D-d write operands) is computed
  // above, before the D7 sentinel pass — the note there says why it moved.
  if (resolvedOutside.length > 0) {
    const shown = [...new Set(resolvedOutside)].slice(0, 2);
    // Compound reason (D21): when the command also writes a base, name it —
    // the stop carries the write option, and a read-only-sounding title
    // would leave it looking out of place.
    const reason = writeOutside.length > 0
      ? `touches paths outside base (${shown.join(", ")}); writes ${writeOutside.slice(0, 2).join(", ")}`
      : `touches paths outside base (${shown.join(", ")})`;
    return {
      ok: false,
      stopClass: "outside-base",
      reason,
      advisory: true,
      ...(confirmedOutside.length > 0 ? { confirmedOutside } : {}),
      ...(writeOutside.length > 0 ? { writeOutside } : {}),
      ...withMisses(outsideFacts(resolvedOutside)),
    };
  }
  if (writeOutside.length > 0) {
    // Only the two proxy kinds may ride on intent here: the base a body
    // writes (D-h) and a location that exists only in a body's text (3.49.0).
    // A concrete out-of-bar write operand still stops absolutely (D-g), and so
    // does a write into a dir that is quiet for reading only.
    const proxyFacts = [...outsideFacts(bodyWriteOps), ...baseFacts];
    return {
      ok: false,
      stopClass: "write-outside-base",
      reason: `write outside base (${writeOutside.slice(0, 2).join(", ")})`,
      advisory: true,
      writeOutside,
      ...(!operandWriteOutside && proxyFacts.length > 0 && !proxyFacts.some((f) => f.prefix === "")
        ? { misses: proxyFacts }
        : {}),
    };
  }
  return { ok: true };
}

// ── rm carve-out ────────────────────────────────────────────────────────

/** Risk reasons that belong to rm's own footprint (or the self-write that
 * feeds it) — filtered out in the rm branch instead of blocking. Everything
 * else in analysis.risk.reasons blocks the judge. The strings are the rm
 * footprint reasons actually emitted — system-evaluator (recursive/forced
 * delete, mass deletion, entire-tree/home targets) and the dangerous-
 * pattern hit `[Pattern] rm (any file deletion)` — plus the medium-noise
 * self-write entries (pipe operator, input/output redirection, tee's file-
 * writing flag) that appear in legitimate shapes (`echo … | tee f && rm f`);
 * the dangerous pipeline forms have their own, non-matching reasons ("pipe
 * to a shell", per-stage evaluator hits). Deliberately NOT a bare word match
 * — `git rm (…)` and `aws s3 rm (…)` are non-rm dangerous ops and must
 * block the carve-out. New reason strings fail safe (block → prompt). */
const RM_RISK_REASON_RE =
  /\brecursive delete\b|\bforced delete\b|mass deletion|entire (?:tree|home) deleted|\[Pattern\] rm \(|shell (?:input|output) redirection|pipe operator|tee \(file writing\)|\bdeletes \d+\+? files\b/i;

/** A `[Shell]` reason for a file-modification command whose operand the parser
 * mints as a WRITE (`sed -i f`, `sort -o f`): the danger is a LOCATION, and the
 * write bar below checks that location whether or not the reason blocks —
 * measured on `sed -i 's/a/b/' /etc/hosts; rm /tmp/x`, where `/etc/hosts` is in
 * `writePaths` and `outsideWritePaths`, so the out-of-bar write still stops it.
 * The arbitrary-code family is deliberately absent (`[Tool] perl (script
 * execution)`, `[Shell] heredoc to shell interpreter`): there the payload, not
 * a minted operand, is the danger — `perl -pi -i` keeps BOTH reasons, so
 * exempting its `[Shell]` one would change nothing but weaken the rule. */
const RM_LOCATION_REASON_RE = /^\[Shell\] (?:sed -i|sort -o\/--output) \(/;

/** `[Shell] timeout wrapper running write operation` (system-evaluator, for the
 * `wrapperCommands` set): a scheduling prefix adds no danger of its own — the
 * payload is analysed inside the SAME segment, so its paths and its own reasons
 * are already in this analysis (measured: `timeout 600 python3 -c
 * "open('/etc/x','w')"` carries `[Tool] python (script execution)` and mints
 * `/etc/x` as a write). Exempted only for a payload the parser sees through:
 * for `timeout 600 sh -c 'rm -rf /var/lib/foo'` the interpreter's body never
 * reaches the parser (no paths minted), so there the wrapper reason is the
 * floor's only handle on the delete and it keeps blocking. */
const RM_WRAPPER_REASON_RE = /^\[Shell\] \S+ wrapper running write operation$/;

/** True when no segment in the command wraps a shell/script interpreter (see
 *  RM_WRAPPER_REASON_RE). Fail closed: an unresolvable payload counts as code. */
function wrapperReasonsRedundant(segments: string[]): boolean {
  return segments.every((seg) =>
    splitOnPipe(seg).every((stage) => {
      // The RAW head of each pipeline stage — `operativeTokens` skips wrappers
      // on purpose (it exists to find the rm), which would hide the wrapper
      // here. Leading `NAME=value` assignments are skipped: they prefix a
      // wrapper too.
      const words = tokenizeSegment(stage);
      let head = "";
      for (const w of words) {
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) continue;
        head = cleanToken(w).split("/").pop()?.toLowerCase() ?? "";
        break;
      }
      if (!wrapperCommands.has(head)) return true; // not a wrapper stage
      const payload = getDelegatedCommand(stage)?.cmd.split("/").pop()?.toLowerCase() ?? "";
      return payload !== "" && !SHELL_INTERPRETERS.has(payload) && !SCRIPT_INTERPRETERS.has(payload);
    }),
  );
}
/** A location only the shell knows at run time: a variable, a substitution,
 * a backtick. No location for the bar to check — absolute. */
const RM_COMPUTED_TARGET_RE = /[$`]/;
/** Glob metacharacters in a target: judgeable shape, counted by D-c. */
const RM_GLOB_TARGET_RE = /[*?[{]/;
/** A target that never denotes one concrete path — used for the self-write
 *  bookkeeping only (a glob/var operand is not a create-then-delete pair).
 *  D-c removed it as the rm TARGET bar: a rooted glob is judgeable there. */
const RM_NOT_CONCRETE_RE = /[*?[~$`]/;

/**
 * D8 (docs/dspa-redesign.md): an explicit, non-recursive rm of a
 * world-scratch target directly under /tmp is judgeable — the judge sees
 * the full text, and /tmp is the conventional scratch area (`rm -f
 * /tmp/probe.log` cleanup stopped 4 of 26 dspa prompts in the 2026-08-24
 * log). Recursive and variable targets never reach it (the shape checks fail
 * first); a glob reaches it on its STATIC ROOT (D-c); a pure tilde is expanded
 * to its concrete path before that check; /tmp itself is not a target.
 */
function isTmpScratchTarget(resolved: string, recursive: boolean): boolean {
  if (recursive) return false;
  if (resolved.startsWith("/tmp/")) return true;
  const tmpReal = resolvePathReal("/tmp", "/");
  return tmpReal !== "/tmp" && resolved.startsWith(`${tmpReal}/`);
}

/**
 * The tokens a segment OPERATES with live in analysis/delete-scale.ts
 * (`operativeTokens`) — the carve-out's target checks and the delete-scale
 * scan read the same tokenization: quote-aware, env prefixes stripped,
 * wrapper delegation resolved (`env rm …` is an rm).
 */

function isRmStage(stage: string): boolean {
  const first = operativeTokens(stage)[0]?.split("/").pop()?.toLowerCase();
  return first === "rm";
}

function isRmSegment(seg: string): boolean {
  return splitOnPipe(seg).some(isRmStage);
}

const SELF_WRITE_CMDS = new Set(["tee", "touch", "mkdir"]);

/** /dev/* targets are not real writes (>/dev/null, /dev/stderr, …). */
function isDevNullish(resolved: string): boolean {
  return resolved === "/dev" || resolved.startsWith("/dev/");
}

/**
 * Validate every rm target in the command. Returns a block reason, or the
 * create-then-delete set (self-written paths that are also rm targets) to
 * exempt from the outside-base check.
 */
function checkRmTargets(
  segments: string[],
  cwd: string,
  isInsideBase: (p: string) => boolean,
  effectiveCwds?: Array<string | null>,
  isInsideWriteBar: (p: string) => boolean = isInsideBase,
  resolveConfirmed?: (token: string) => string[] | null,
): { reason: string | null; exempt: Set<string> } {
  // ORDER matters for the carve-out (create-THEN-delete): a self-write
  // counts only for rm targets in LATER segments, and a write is "cleaned"
  // only by an rm in a LATER segment. `rm f && echo x > f` (delete-then-
  // create) leaves f existing outside the base and gets no exemption — the
  // contract (header, D8) is a write "in an earlier segment AND rms".
  const writtenBefore = new Set<string>(); // writes from strictly earlier segments
  const writesAt = new Map<string, number[]>(); // path → writing segment indices
  const rmsAt = new Map<string, number[]>(); // path → rm segment indices
  const normSessionCwd = resolvePathReal(expandTilde(cwd), "/");
  const record = (m: Map<string, number[]>, p: string, i: number) => {
    const idxs = m.get(p);
    if (idxs) idxs.push(i);
    else m.set(p, [i]);
  };
  const recordSelfWrite = (resolved: string, i: number) => {
    record(writesAt, resolved, i);
    // Create-then-delete exemption only applies to paths that are in-base or
    // did not already exist on disk — overwriting a pre-existing out-of-base
    // file and rm-ing it destroys pre-existing data.
    if (isInsideWriteBar(resolved) || !fs.existsSync(resolved)) {
      writtenBefore.add(resolved);
    }
  };
  const noPreserveRoot = () => ({ reason: "rm with --no-preserve-root" as string | null, exempt: new Set<string>() });

  // First pass: collect self-written paths (ordered by segment) and rm targets.
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    const segCwd = effectiveCwds ? (effectiveCwds[i] ?? null) : cwd;
    const normSegCwd = segCwd !== null && !isUnresolvedPath(segCwd)
      ? resolvePathReal(expandTilde(segCwd), "/")
      : null;
    const stages = splitOnPipe(seg);
    const rmStages = stages.filter(isRmStage);
    if (rmStages.length > 0) {
      for (const rmStage of rmStages) {
        const words = operativeTokens(rmStage);
        // Stop flag parsing at `--` so targets starting with `-` are never
        // dropped and tokens after `--` are never misread as `-r`/`--no-preserve-root`.
        let recursive = false;
        let pastFlags = false;
        const args: string[] = [];
        for (const tok of words.slice(1)) {
          if (!pastFlags && tok === "--") {
            pastFlags = true;
            continue;
          }
          if (!pastFlags && tok.startsWith("-") && tok !== "-") {
            if (tok === "--no-preserve-root") return noPreserveRoot();
            if (tok === "--recursive" || (!tok.startsWith("--") && /[rR]/.test(tok))) {
              recursive = true;
            }
            continue;
          }
          args.push(tok);
        }
        if (args.length === 0) return { reason: "rm without explicit targets", exempt: new Set() };
        for (const a of args) {
          // A pure tilde is deterministic (always $HOME) — not a hidden value
          // like a glob or variable. Expand it first, then apply the
          // explicitness bar to the concrete path: `rm ~/x.log` inside the
          // trusted base is judgeable like its absolute-path form. A QUOTED
          // tilde is a literal filename to the shell (no expansion) — it
          // stays on the floor (the tokenizer strips quotes, so the raw
          // segment is checked). Tilde+glob still floors (the glob survives
          // expansion). (2026-08-31)
          let target = cleanToken(a);
          const quotedTilde = target.startsWith("~") && (seg.includes(`'${target}`) || seg.includes(`"${target}`));
          if (!quotedTilde && (target === "~" || target.startsWith("~/"))) target = expandTilde(target);
          // D-c: a glob is no longer a stop by SYNTAX. Its shape and reach were
          // checked before this branch runs (analysis/delete-scale.ts): the count
          // ceiling outside the temp dirs already stopped the large case, so an
          // in-bar glob arrives here countable, and the judge sees the number.
          // What has no location at all stays on the floor — a value the shell
          // supplies, and a quoted tilde (the tokenizer stripped the quotes, so
          // whether this is $HOME/x or a file literally named `~x` is unknown).
          const safePidTemp = !quotedTilde ? resolveSafePidTempTarget(target, normSegCwd) : null;
          if (safePidTemp) {
            record(rmsAt, safePidTemp, i);
            continue;
          }
          const confirmedDirs = !quotedTilde && RM_COMPUTED_TARGET_RE.test(target)
            ? resolveConfirmed?.(target) ?? null
            : null;
          if (confirmedDirs && confirmedDirs.length > 0) {
            for (const resolved of confirmedDirs) {
              if (resolved === normSessionCwd || (normSegCwd !== null && resolved === normSegCwd)) {
                return { reason: "rm target is the working directory itself", exempt: new Set() };
              }
              record(rmsAt, resolved, i);
              if (!isInsideBase(resolved) && !writtenBefore.has(resolved) && !isTmpScratchTarget(resolved, recursive)) {
                return { reason: `rm target outside base (${a.slice(0, 60)})`, exempt: new Set() };
              }
            }
            continue;
          }
          const glob = RM_GLOB_TARGET_RE.test(target);
          if (RM_COMPUTED_TARGET_RE.test(target) || quotedTilde) {
            return { reason: `delete target not static (${target.slice(0, 40)})`, exempt: new Set() };
          }
          if (target === "-") return { reason: "rm reading from stdin", exempt: new Set() };
          if (!path.isAbsolute(target) && normSegCwd === null) {
            return { reason: `rm target under unresolvable working directory (${a.slice(0, 40)})`, exempt: new Set() };
          }
          const baseForSeg = normSegCwd ?? normSessionCwd;
          // For a glob the bar check runs on the operand's STATIC ROOT — the
          // deepest metachar-free dir, which is what the pattern can reach.
          const resolved = resolvePathReal(glob ? staticRootOf(target, baseForSeg) : target, baseForSeg);
          // A glob rooted at the cwd deletes its ENTRIES, not the directory
          // itself (the shell never expands `*` to `.`) — only an operand that
          // names the cwd (session or effective) is the self-delete case.
          if (!glob && (resolved === normSessionCwd || (normSegCwd !== null && resolved === normSegCwd))) {
            return { reason: "rm target is the working directory itself", exempt: new Set() };
          }
          if (recursive && !glob) {
            // An explicit recursive target that exists must be a dir or
            // self-written; a glob's entries are counted by the delete-scale
            // walk, which does not care whether each one is a dir.
            try {
              const st = fs.statSync(resolved);
              const selfWritten = writtenBefore.has(resolved);
              if (!st.isDirectory() && !st.isFile() && !selfWritten) {
                return { reason: `rm -r target is not a file or directory (${a.slice(0, 60)})`, exempt: new Set() };
              }
            } catch {
              /* doesn't exist — nothing to delete */
            }
          }
          record(rmsAt, resolved, i);
          if (
            !isInsideBase(resolved) &&
            !writtenBefore.has(resolved) &&
            !isTmpScratchTarget(resolved, recursive)
          ) {
            return { reason: `rm target outside base (${a.slice(0, 60)})`, exempt: new Set() };
          }
        }
      }
    } else {
      // Self-written paths from this earlier segment. Output redirects ONLY —
      // input redirects (`<`) read a file and must never exempt a subsequent rm.
      const tokens = tokenizeSegment(seg);
      for (let ti = 0; ti < tokens.length; ti++) {
        const tok = tokens[ti];
        const m = tok.match(OUT_REDIRECT_RE);
        let target: string | null = null;
        if (m) target = m[2] !== "" ? m[2] : (tokens[ti + 1] ?? null);
        else if (BARE_REDIRECT_RE.test(tok) && tok.includes(">")) target = tokens[ti + 1] ?? null;
        if (target === null || target.startsWith("&") || /^\d+$/.test(target)) continue; // fd duplication (2>&1, > &1)
        if (RM_NOT_CONCRETE_RE.test(target)) continue; // glob/var/computed — never a concrete self-write
        const expanded = expandTilde(target);
        if (!path.isAbsolute(expanded) && normSegCwd === null) continue;
        const resolved = resolvePathReal(expanded, normSegCwd ?? normSessionCwd);
        if (isDevNullish(resolved)) continue;
        recordSelfWrite(resolved, i);
      }
      // Self-write commands per pipeline stage — `a | tee f` hides tee
      // behind the segment's first word. splitOnPipe is quote-aware.
      for (const stage of splitOnPipe(seg)) {
        const sw = operativeTokens(stage);
        const scmd = sw[0]?.split("/").pop()?.toLowerCase() ?? "";
        if (!SELF_WRITE_CMDS.has(scmd)) continue;
        for (const t of sw.slice(1)) {
          const target = cleanToken(t);
          if (t.startsWith("-") || /^(?:\d*[<>]|[<>])/.test(t) || RM_NOT_CONCRETE_RE.test(target)) continue;
          const expanded = expandTilde(target);
          if (!path.isAbsolute(expanded) && normSegCwd === null) continue;
          const resolved = resolvePathReal(expanded, normSegCwd ?? normSessionCwd);
          if (isDevNullish(resolved)) continue;
          recordSelfWrite(resolved, i);
        }
      }
    }
  }

  // Every self-written path must be in-base or cleaned up by a LATER rm in
  // this command (a write after its rm survives — the outside write stands).
  for (const [w, idxs] of writesAt) {
    // EVERY write instance must be followed by an rm — `> f; rm f; > f`
    // leaves the last write standing outside the base.
    const cleaned = idxs.every((i) => (rmsAt.get(w) ?? []).some((j) => j > i));
    if (!isInsideBase(w) && !cleaned) {
      return { reason: `write-redirect outside base, not cleaned by this command (${w.slice(0, 60)})`, exempt: new Set() };
    }
  }

  // Self-written targets (written in an EARLIER segment) are exempt from
  // the floor's outside-base stop — the create-then-delete set is judgeable
  // (D8 /tmp-scratch targets are inside the manual bar via config and never
  // reach the outside set).
  const exempt = new Set<string>();
  for (const [t, idxs] of rmsAt) {
    if ((writesAt.get(t) ?? []).some((i) => idxs.some((j) => i < j))) exempt.add(t);
  }
  return { reason: null, exempt };
}
