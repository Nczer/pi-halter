# Halter (pi extension)

A halter for pi tool calls. Intercepts `bash` and `read`/`write`/`edit` calls, auto-allowing safe operations and prompting the user for anything risky. Tool extensions can additionally opt in through a small **gate plugin** (`<ext>/halter/`) — halter then gates their calls with the same prompts, grants, judge, and dspa machinery.

## Features

- **Bash commands** — auto-allows simple read-only commands (`ls`, `grep`, `find`, etc.); prompts for dangerous operations (`rm`, `sudo`, `curl | bash`, etc.); prompts for credential paths (`.ssh`, `.gnupg`, `.env`, `.aws`, …) with a very-high-risk warning — even via `cat`/`grep`. The program is read past its spelling (`"rm"`, `\rm`, `FOO=1 rm` all run rm): quoting or escaping a command name never hides it from the danger tables, and an inline env assignment is prompt-first with its own exact grant (`FOO=1 ls`) — never a wildcard
- **File access** — auto-allows reads inside cwd, trusted paths, and nonexistent paths (a read can only ENOENT — nothing can leak); prompts for paths outside cwd and credential names (`.env`, `.ssh`, etc.)
- **Opaque path resolution** — tokens static analysis cannot bind (`$VAR`, `$(…)`, globs over unknown bases) are listed as unresolved in the prompt; with the judge enabled it suggests concrete dirs, and a user-confirmed suggestion becomes a binding deterministic resolution (the token stops prompting)
- **Tool plugins** — any tool ext that ships `<ext>/halter/index.ts` is gated: the plugin classifies calls as `exec` (script payload → judge/dspa), `file` (target path → outside-cwd warning), or `consent` (per-kind session consent); discovery calls pass ungated; a broken plugin blocks its tool fail-closed
- **Scripted-call budget** — a codemode script's calls go through the same gate as the model's own; what gating cannot bound is volume, so one script may attempt at most 64 calls of the gated surface (`bash`, `read`/`write`/`edit`, plugin-gated tools) before its next one is blocked ahead of the judge, with the reason naming the ceiling and what to do instead
- **Auto-allow** — "Always" option grants session-scoped permission; status widget shows active allowances
- **Read bar** — the scope a READ must sit inside: session cwd ∪ config-allowed paths ∪ `halter.readDirs` (settings-ext.json) ∪ this session's grants. A read inside it auto-allows in manual and needs **no judge call** under `/dspa`. An intent-allowed location enters the bar for the rest of the session (widget segment `R intent`, toast, `/halter-forget` drops exactly those learned grants); `credential` names and writes keep stopping inside a granted dir, and the bar is read-only — a durable WRITE grant is always an explicit click
- **Retry-loop prevention** — recently-aborted commands are auto-blocked for 60 seconds
- **Prompt frequency warning** — after 20 prompts, warns the user to use "Always" to reduce noise
- **No-UI fallback** — auto-blocks when no UI is available
- **DSP mode** — `/dsp` command toggles "Dangerously Skip Permissions" to bypass all checks (with a persistent warning line pinned on top of the status widget)
- **Judge modes** — `/dspa` auto-allows operations that pass a deterministic hard floor *and* a two-stage LLM-judge verdict (stateless pass, then an intent pass with reasoning-blind session context). Since 3.40.0 the floor is two-tier: a **bar** (an irreversible `[Absolute]` pattern, egress past loopback, a credential path, delete reach outside the temp zone, any write outside the write bar) never clears on a verdict; a stop that only means *the location is unknown* is a typed miss and the intent pass may clear it when the judge's path report answers that exact location — or, since 3.41.0, when the location has nothing static about it and the path resolver binds that token to directories that are all inside the read bar (the decision log names such a clear `dspa: intent over miss stop (…, <model>)`) (visible toast); when a judge call fails (model unreachable, or no verdict within the deadline), a repeatable "Judge again" re-runs the intent pass (since 4.10.0 it forces a fresh reading, stepping over the script cache below); since 4.10.0 the intent pass makes **one verdict per script payload per session** — a repeat run of the same command, cwd, model and script content costs no model call, the verdict line reads `(low, s2 cached)`, and every bar (write bar, read feed, counters, ledger) still runs on the reused verdict; `/dspat` runs both judge stages on every prompt (bash/file/tool) and shows the final verdict (stage 2, else stage 1), recording agreement stats; both fail toward the prompt. The modes are one machine — **manual / dspa / dspat / dsp**: enabling one leaves the others off (switching resets the left judge mode's session stats). `/dspa` is the only session-persistent mode — its toggle is stored in `settings-ext.json` (`halter.mode`) and restores on session start and `/reload`; `/dsp` (full bypass) and `/dspat` are session-scoped by design
- **Judge settings** — `/judge` (bare = show; `on|off`, `model <provider/id|session>`, `thinking <level>`, `timeout <ms>`) — persisted in the `halter` namespace of `~/.pi/agent/settings-ext.json`. The verdict is the model's only channel, so every judge call (both stages, and the path resolver) requires the tool call: `judgeToolChoice()` spells the demand in the adapter's own word — `required` on the OpenAI-shaped wires and Mistral, `any` on Anthropic, Google and Bedrock — and leaves an api the map doesn't name at `auto`, where a value the wire has never heard of is worse than none
- **Decision log** — `/halter-decision-log` records every gate decision to a JSONL file (off by default; see *Configuration → Decision log*); three small diagnostic ledgers (`.log/unresolved.jsonl`, `.log/judge.jsonl`, `.log/glob-err.jsonl`) are on by default, toggled together by `/halter-ledger-log`

## How It Works

Every intercepted tool call flows through five stages:

```
Handler → Gate → Decision Engine → Prompt Flow → Rule Generator
```

1. **Handler** — validates the event, builds a request, passes it to `gate()`
2. **Gate** — shared flow: decides, applies the dspa regime (auto-allow→prompt conversions, hard floor, two-stage judge), writes the decision log line, then routes auto-allow / block / prompt
3. **Decision Engine** — async policy dispatcher (bash rule pipeline, file checks) returning `auto-allow`, `block`, or `prompt` with `PromptData`
4. **Prompt Flow** — two-tier confirmation UI; on "Always", the Rule Generator derives the session grant
5. **Rule Generator** — grant derivation, on-demand (only when the user picks "Always")

The full behavior contract — pass/prompt/block semantics, the cd model, the
four regimes, the hard floor, the judge, grants, trusted code — is specified in
[docs/architecture.md](docs/architecture.md). The executable contract is
`test/cases-data.ts`; decision rationale for the judge regimes is in
`docs/dspa-redesign.md`.

### The five principles (manual regime)

1. **Write → prompt** (carve-out: "safe creation" — `mkdir`/`touch`/`mktemp` — auto-allows)
2. **Read inside cwd → auto-allow**
3. **Code execution → prompt** (unless trusted script)
4. **Outside cwd → prompt (first time), remembered → auto-allow**
5. **Unsafe patterns → always prompt** — no session grant can override them

**The cd model (one rule to remember)**: `cd` performs no file access, so its
target is never itself a path. What matters is where later segments run
(relative paths re-resolve against the effective base) and what they do with no
resolvable target (that names the base). Standalone `cd /outside`
auto-allows; `cd $HOME/.ssh && ls` still prompts (the credential scan is
raw-text, independent of the path set).

### Tool plugins

A tool ext opts into halter by shipping a `halter/` subfolder that default-exports a plugin (`plugins/types.ts`):

```ts
// <ext>/halter/index.ts — e.g. for a tool that can execute code
import { actions } from "../registry.ts";
export default {
  name: "blender", // the tool name this plugin gates (the loader keys slots on it)
  buildRequest: (event, ctx) => {                   // ctx = session context (read-only)
    const a = actions.get(String(event.input?.action));
    if (!a || a.discovery) return null;             // discovery → ungated pass
    if (a.risk === "exec")  return { kind: "exec", label: a.name, script: a.finalize(event.input).code };
    if (a.risk === "write") return { kind: "file", label: a.name, path: event.input.path as string };
    return { kind: "consent", label: a.name, consentKind: "read" };
  },
};
```

`buildRequest` may return a **Promise** (3.55.0) — the gate awaits it, so a
classifier can ask its own tool for a fact it cannot cache instead of answering
from a warm one. Ask only when the answer changes the classification, return
FACTS (never a decision), and resolve a failed lookup to the unknown: an
unreachable server must not buy an exemption (`plugins/types.ts`).

The loader scans the extensions root at halter load and keys slots by the
GATED TOOL's name — or by `match`, a glob covering a whole namespace (an MCP
server's verbs, a multi-verb ext) so one plugin gates them all:

```ts
export default {
  name: "blender-mcp", // identity: what a plugin error names
  match: "mcp__blender__*", // dispatch key: every verb of one MCP server
  buildRequest: (event) => /* split on the verb: event.toolName.split("__").pop() */ null,
};
```

An exact key beats a pattern; among patterns the first in sorted order matches.
`*` is the only wildcard, and the pattern must carry a literal prefix — a
wildcard-only `match` gates every tool, so the loader rejects it. Grants keep
keying on the CONCRETE tool name, so an "Always" on one verb never covers
another. The plugin only CLASSIFIES — prompts, grants, judge, dspa,
decision log, and widget all live in the core. Grant scopes, payload identity,
dspa applicability, and the fail-closed rules:
[docs/architecture.md → Tool plugin contract](docs/architecture.md#tool-plugin-contract).

### Two-tier confirmation

"Always" takes a second confirmation before the session grant is made. The
filesystem root is never an Always grant: a root-only path prompt offers no dir
tier, mixed prompts drop `/`, and a file prompt's dir umbrella stops before root.

When a path tier spans many directories the prompt and the "Always" label name
one location instead of listing every dir: a directory already covered by a
listed parent is dropped (`a/aa a/ab a` → `a`), and a set hanging under one
parent reads `Read 4 dirs under ~/Projects/halter/ +1 more`. Display only — the
minted rules stay the exact dir list, and the confirmation tier names every
directory.

### Regimes

`manual` / `dspa` / `dspat` / `dsp` are one machine — enabling one leaves the
others off (leaving a judge mode resets its session stats; enabling `/dsp`
always confirms). Semantics of each regime, including the hard floor, the
two-stage judge, and the content-bearing auto-allow conversions:
[docs/architecture.md → The four regimes](docs/architecture.md#the-four-regimes).

## Architecture

[docs/architecture.md](docs/architecture.md) — module map (one line per module),
the end-to-end request flow, and every seam: the gate, the store, the decision
engine, the evaluators, the prompt builder, the judge family, the dspa floor,
settings, and the decision log.

## Configuration

Config is split across focused modules in `config/`:

| File | What it controls |
|------|-----------------|
| `config/index.ts` | Thresholds: `ABORT_REMEMBER_MS` (60s), `PROMPT_WARNING_THRESHOLD` (20). Re-exports from other config modules. |
| `config/bash-patterns.ts` | `unconditionallySafeCommands`, `pathAwareCommands`, `isAllowedCommand()`, `isSafeSubcommand()`, `isWriteOperation()`, `wrapperCommands`, `SHELL_INTERPRETERS`, `PACKAGE_MANAGERS`, `dangerousFindFlags`, `dangerousSedFlags`, `dangerousPerlFlags` |
| `config/path-rules.ts` | `warnPaths` (credential names — prompt tier), `allowedReadPaths`, `allowedWritePaths`, `registerAllowedReadDirs()` (appends the settings key `halter.readDirs` to the read bar at activation — dirs only, `~` expanded, `/` and relative entries refused) |
| `config/dangerous-patterns.ts` | `dangerousCommandPatterns`, `dangerousContextPatterns` (regex patterns) |
| `config/trusted-scripts.ts` | `TRUSTED_PACKAGES` allowlist for `uv run --with`, `isTrustedScriptPath()`, `isTrustedScriptCommand()`, `registryRunDeps()` (the `--with` packages the judge packet names, marked with the allowlist verdict), `uvRunFlags()`/`resolveDepSource()`/`uvFetchFormOk()` (the same scan as grant identity — a run-form signature names its deps and its non-benign options; uv's option classes decide what the umbrella survives) |
| `config/script-operand.ts` | `findScriptOperand()` — the one file-operand scan (interpreters, direct exec, `uv run`/`deno run`, `npx`/`uvx` package runners, test runners whose positional args are the files they run (`vitest run test/x.test.ts`, `pytest tests/x.py`), pass-through wrappers) shared by identification and trust |

### Read-bar grants (`halter.readDirs`)

Hand-written scope grants: `"readDirs": ["~/Strata", "<nas>/Pi"]` in the `halter` namespace of `~/.pi/agent/settings-ext.json`. Entries are directories (`~` expands; `/`, relative entries and existing regular files are refused), and the list is read once at activation — an edit lands next session or on `/reload`. Inside a granted dir a read auto-allows in manual and takes no judge call under `/dspa`; credential names and writes keep stopping there. The key grants READ only: writing needs the prompt's Always option, which is where a human decided it. `/halter-forget` drops the read grants the `/dspa` intent pass recorded this session (widget `R intent`) and never touches this list — making one of them durable is your own edit here.

### Auto-mode cost knobs (`halter.judgeInCwdWrites`, `halter.trustedPackages`)

Both live in the `halter` namespace of `~/.pi/agent/settings-ext.json` and buy speed by deciding a risk class before the model is asked:

- `"judgeInCwdWrites": false` (default) — a non-credential write or edit whose target resolves under the session cwd clears the floor and auto-allows. The judge's own defaults put an in-cwd write in the routine risk class, so its verdict was settled before the call; the packet states that default rather than paying for it. Set `true` to content-judge in-cwd edits — the knob to reach for when the working model is unfamiliar or untrusted. A write outside cwd keeps both judge stages either way, and a credential-named target is settled by the floor before either setting is consulted.
- `"trustedPackages": ["typescript", "ruff"]` — package names you have vetted for the fetchable run forms (`npx`, `npm exec`, `uvx`, `pnpm dlx`, …). Each is trusted for the whole session, so `npx tsc` clears the fetch-form check with no judge call at all. Trusting by clicking the prompt's row is the same grant for one session, and both sources are named to the intent pass (`trusted packages: …`) when a command prompts for some other reason — stage 2 then weighs exactly the trust the gate applied. Same contract as `readDirs`: read once at activation, so an edit lands next session or on `/reload`.

### Decision log

**Off by default.** When enabled, every decision the gate makes is appended to a JSONL log — one line per tool call, `auto-allow`, `prompt` (with a one-line why), and `block` (with the reason), plus the command/path and cwd. (`deny` is a reserved kind for the planned judge-denial flow — an op the judge rejects returned to the agent instead of a prompt; not emitted yet.) It exists to measure blast radius: after changing gate code, diff what now prompts vs. what used to auto-allow; or mine repeatedly-prompting commands into contract rows. The log records what the *gate* decided — user approvals/rejections of prompts are not logged. Lines made under a judge mode carry a `mode` tag — `dspa` (a prompt that fell through the judge auto-allow, or the judge auto-allow itself) or `dspat` (a prompt shown with the verdict) — so judge-mode decisions can be debugged separately from the manual regime; untagged lines are manual. (A regime marker, not verdict content: verdicts stay session-scoped, and the dsp bypass regime never reaches the log — the gate is skipped.)

- Enable: `/halter-decision-log [on|off]` (bare = toggle) — persisted in the `halter` namespace of `~/.pi/agent/settings-ext.json` (the shared extension settings file; pi owns `settings.json`). Compile-time default: `DECISION_LOG_ENABLED` in `config/logging.ts` (false)
- Transient override: `HALTER_DECISION_LOG=<path>` (enables at that path); `HALTER_DECISION_LOG=off` forces off
- Path: `<extension dir>/.log/decisions.jsonl` (gitignored); rotates to `decisions.jsonl.1` at 5 MiB — a few KB per day, SSD wear negligible (writes coalesce into 16 KiB pages)
- Three small ledgers are **on by default** (toggled together — `/halter-ledger-log [on|off]`, same arg handling as `/halter-decision-log`; D17 split; same 5 MiB rotation each): `.log/unresolved.jsonl` records the fate of each path token static analysis couldn't bind (`outcome: prompted | gate-stop | auto-allowed | intent-allowed | intent-declined` — a declined intent row is written after the prompt, so it carries the operator's decision — the LLM resolver's suggested dirs, whether it became a confirmed resolution — convergence is the token flipping `prompted` → `auto-allowed`, D12 — positional parameters (`$1`, `$@`) never converge: the store refuses to key a grant on a call-site-local token); `.log/judge.jsonl` records judge signal only: stage-1/stage-2 verdict disagreements (`diff`), stage failures (`infra`: `error` is judge()'s own typed class — `model-unresolved` / `auth-failed` / `timeout` / `no-tool-call` / `bad-args` / `call-failed`, message in `detail`; judge OFF stays silent), and D13 stage-2 path mismatches (`paths`: `floorMisses` — paths the floor never saw, and `contextMisses` — paths the judge echoed from the Session context section; plus the same disagreement by ROLE out of cwd only — `roleFloorMisses` — the judge reports a write the floor's write-role set does not cover, and `roleJudgeMisses` — an out-of-cwd floor write operand the verdict never claims as a write; a row that hit a stored cap says so — `cmdCut`, `judgePathsMore`, `floorPathsMore`, and a cut `cmd` is suspect for replay since a heredoc body turns into segments; since 3.53.0 also `relativeReports` — the report words that arrived with no folder (`build/out.o`), written only when the command visited more than one folder, because that is when the folder is a guess: each candidate then appears in `judgePaths` as a join, and a join is never counted as a miss); since 4.10.0 also `script` — one line per stage-2 pass over a command that executes script files, `reused: true` when the verdict came from the session's script cache (no model call, no packet), `bytes` the payload total a fresh call would have sent, and `files[]` = `p` + a 12-hex content `sha` + `bytes`, so a re-run shows the same sha and an edit shows a new sha on the same path; `.log/glob-err.jsonl` records glob-verify failures only — a healthy run writes nothing (a failed glob re-check: the pattern, the error, the cwd). Test-only env seams win over the toggles: `HALTER_UNRESOLVED_LOG=off`, `HALTER_JUDGE_LOG=off`, `HALTER_GLOBERR_LOG=off`
- The log reflects the gate code that was *running* when each line was written. After a `/reload` of changed gate code (or a crash/reload loop), delete `.log/decisions.jsonl` before aggregating — decisions made by the old code would pollute top-N prompt reasons and auto-allow diffs
- Logging is fire-and-forget: disk problems never affect a decision (and a throw here would surface as a fail-closed block)

**Debugging judge modes from the log** — the `mode` tag splits each regime out of the manual noise. `tools/log-inspect.mjs` (zero-dep, node ≥ 18) does the recurring extractions without jq: `node tools/log-inspect.mjs summary` (counts, top prompt reasons, all blocks, anomaly counts), `audit` (test-fixture pollution, mixed-kind same target, phantom root paths, outside-base labels that name the target's own dir, config-allowed writes the dspa floor never saw, repeated prompts, duplicate lines), `list --grep X --kind K --mode M --tool T`, `dspa` (judge-regime entries with stop tags), `dspa --paths` (D13 stage-2 path-report mismatches — the parser-gap mining view), `judge` (the on-by-default judge ledger — diff/infra/paths lines with error and miss rollups), `stats` (per-target counts + span), `show N` (full JSON). `--all` includes the rotated `.1`.

The raw jq one-liners, for ad-hoc shapes:

```
# what /dspa auto-allowed (the approving model is in .reason)
jq -r 'select(.mode=="dspa" and .kind=="auto-allow") | .target' .log/decisions.jsonl
# what /dspa let fall through to a prompt — top risk summaries
jq -r 'select(.mode=="dspa" and .kind=="prompt") | .reason' .log/decisions.jsonl | sort | uniq -c | sort -rn | head
# /dspat shadow prompts (verdict shown, human decided)
jq -r 'select(.mode=="dspat" and .kind=="prompt") | .target' .log/decisions.jsonl
# manual-regime prompts (no judge mode active)
jq -r 'select(.kind=="prompt" and .mode==null) | .reason' .log/decisions.jsonl | sort | uniq -c | sort -rn | head
```
The dspa prompt line additionally carries a `dspa` stop-tag — which layer stopped the auto-allow: `gate: <reason>` (the deterministic floor; code-produced), `judge: declined (stage 2)` (the intent pass rendered a final verdict that did not auto-allow), `judge: stage 2 failed (<class> <secs>)` (only the stateless verdict rendered; the class is `judge()`'s own — `timeout`, `auth-failed`, `no-tool-call`, `bad-args`, `call-failed`), `judge: <note>` (no verdict at all; the note carries the same class). The class is carried out of the judge call (`JudgeStageOutcome`), so an infra failure is identifiable in the ledger without re-running anything. And the dspa auto-allow line's `reason` carries the approving stage + model (`dspa: judge approved (stage 2, <model>)`), or `dspa: intent over miss stop (<kinds>, <model>)` when a miss stop was cleared instead (one `unresolved.jsonl` row per token, `outcome: intent-allowed` / `intent-declined`, carrying the miss kind, the failing guard, the judge's reported paths (or, for a location with nothing static about it, the path resolver's answer the guard accepted) and `confirmedPrior`; a declined row also carries the operator's `decision`, written after the prompt). A line whose final verdict is stage 2 additionally carries `judgePaths` / `judgePathMisses` (D13) — the judge's sanitized path report and the paths the floor never saw: model output, but diagnostic only — nothing in the gate reads it back; it exists to be mined (`dspa --paths`). Still no verdict *content* — verdicts stay session-scoped.

### Iterating policy from the log (debug/fix cycle)

The log is the *input* to a log-driven fix loop, not just a measurement: the suite proves correctness, the log aims the next test.

1. **Enable** — `/halter-decision-log on`, then use pi normally for a while (growth is a few KB/day).
2. **Aggregate** — top prompt reasons, and the full auto-allow set:
   ```
   jq -r 'select(.kind=="prompt") | .reason' .log/decisions.jsonl | sort | uniq -c | sort -rn | head
   jq -r 'select(.kind=="auto-allow") | .target' .log/decisions.jsonl | sort -u
   jq -r 'select(.mode != null) | [.mode, .kind, .reason // "judge/auto-allow"] | @tsv' .log/decisions.jsonl | sort | uniq -c
   ```
3. **Triage** — prompt lines split into by-design (outside-cwd paths, first-encounter commands, genuinely risky operators), false positives (analysis misreading safe syntax), and noise (risk reasons, not gates). For bypass hunting read the *auto-allow* set instead: entries with operators, quotes, wrappers, or globs that auto-allowed are the ones worth a second look — that is the direction that matters.
4. **Reproduce** — `npx tsx tools/probe.mts '<cmd>'` shows the first-encounter decision with its why; drop to `analyzeCommand` / `parseCommand` to see extracted paths and markers. For a session's own calls use `npx tsx tools/replay.mts` (see *Session replay* below).
5. **Fix** — every fix is a code change *plus* a contract row: `test/cases-data.ts` for pass/prompt/block decisions, `test/cwd-threading.test.ts` for cd/var/path threading. The row encodes the observed command with its expected decision, so the same input can never silently regress.
6. **Prove** — `npx vitest run` (full suite; it includes `test/typecheck.test.ts`, which runs the same strict tsc over source *and* tests that `npm run typecheck` runs standalone, so the type gate cannot be skipped), then confirm the flip with the probe: a fixed false positive now `ALLOW`s, a plugged bypass now `PROMPT`s or `BLOCK`s — and the new contract row keeps it there.
7. **Reload** — `/reload` in pi (or restart). Never exercise changed extension code in a running pi session before reloading. Once new gate code is loaded, delete `.log/decisions.jsonl` so the next cycle only measures the new behavior.

## Testing

- **Decision engine** — async, no UI dependency. Inject `Store` for testability
- **Prompt builder** — pure function. Verify prompt content for each decision type
- **Command analysis** — async pure function. Verify risk scoring, AST path extraction, safety verdicts
- **Segment analysis** — verify evaluator integration, pipeline checks, safety boolean derivation
- **Evaluators** — exercised end-to-end: every `decide()` runs all six risk evaluators per segment via segment-analysis; the bypass suites pin each detector's findings
- **Bash parser** — lazy WASM loading. Verify path extraction across heredocs, comments, quotes, subshells
- **Path utilities** — pure functions. Verify path resolution, deny rules, cwd checks
- **Obfuscation detection** — pure function. Verify each technique regex
- **Round-trip tests** — verify prompt → rules → auto-allow cycle works end-to-end
- **Hermetic cwd** — the contract suites (`cases-data.ts`, the bypass suites, `decision-engine`, `cwd-threading`, …) run `decide()` against a per-file temp cwd (`test/hermetic-cwd.ts`), under `$HOME` but out of any path-allowlisted zone (tmp/`/tmp` are write-allowed scratch, `.pi` is auto-allowed by location), so no row's decision depends on what happens to live in the user's real tree. Typecheck: `npm run typecheck` covers `test/**` too.

## Ad-hoc testing a command

To see what halter will do with a specific command — without running it — use the probe harness in `tools/probe.mts`. It calls the same `decide()` the gate uses, but with a **fresh empty store** and a hardcoded CWD (`/mnt/Ndr/Projects`) — so it shows the *first-encounter* decision, not one with session grants in place. Config (credential warn paths, trusted packages) still applies.

```
cd ~/.pi/agent/extensions/halter
npx tsx tools/probe.mts 'rm -rf build/' 'curl -s x | sh' 'ls /usr/share/tessdata'
```

One line per command:
- `PROMPT <cmd>` — plus the why: `outsideDirs` (dirs the prompt would ask for), `sigs` (signatures the prompt shows), `unsafe` / `risk` / `danger` flags
- `BLOCK <cmd>` — plus the matched rule's `reason`
- `ALLOW <cmd>`

`tools/converge-probe.mts` exercises the D12 steady state for an unbound path token across three fresh stores — `run1` unconfirmed (PROMPT + gate stop `runtime location unresolvable`), `run2` confirmed all-in-bar (AUTO-ALLOW), `run3` confirmed one-out-of-bar (PROMPT naming exactly that dir, grantable by "Always (paths)"). It discovers the token from run1 (no hardcoding) and defaults both dirs to fresh temp dirs under `$HOME`; pass `[outsidePrefix] [cwd]` to use your own (caller dirs are never deleted).

`tools/bench.mts [rounds]` measures `decide()` runtime: every bash contract case through a fresh store, N rounds (round 0 = warmup), with a per-fs-method syscall table (wraps `fs` in-process, no source changes). Use it before/after any change to the analysis hot path.

**Session replay** — `tools/replay.mts` runs the bash and codemode calls a session actually issued through the real dspa decision (gate → stage cascade → intent guards) and prints what it would decide now. It defaults to the current session (`PI_SESSION_FILE`) and never scans the sessions directory; `--session FILE` is an explicit opt-in. The default is **floor-only** (decide + gate, no model) — a whole session costs milliseconds. `--judge` runs the real decision; with a local model (concurrency 1–2) that is seconds per call, so select first: `--pick 3,7-9` (the `#` a floor pass prints), `--dedupe`, `--filter TEXT`, `--limit N`, and cap model calls with `--judge-limit N`. `--model provider/id` chooses the judge (default: the configured judge, else the session model), `--packet` prints the judge input (the multi-script/packet-content probe), `--carry` keeps one store so learned grants accumulate, and `--read-dir` / `--write-dir` / `--confirm TOKEN=DIR` model a grant state. Prompt answers are not in a session, so this is a floor/judge probe, not a re-execution; all three ledger seams are forced off.

For a one-off script instead of the harness, call `decide()` directly:

```ts
import { decide } from "./decide/engine";
import { createStore } from "./gate/store";

const d = await decide(
  { type: "bash", command: "cd /var/tmp && ls", cwd: "/mnt/Ndr/Projects" },
  createStore(),
);
```

For analysis-level debugging (paths, markers, safety verdicts) use `analyzeCommand(cmd, cwd)` from `analysis/command-analysis` instead. `test/cwd-threading.test.ts` is the contract file for cd/var behavior; `test/cases.test.ts` is the curated pass/prompt/block suite.

## Trusted code

- **Skills dir** — scripts resolving into `~/.pi/agent/skills/` auto-allow: the directory is treated as user-curated. Three invocation forms qualify (interpreter + script, shell interpreter + script, direct exec); `-c`/`--command` is never trusted; trust covers the invocation only, never shell operators around it (unsafe pipe stages, write redirects, command substitution still prompt).
- **`uv run --with`** — trusts the invocation only when every `--with` package is in `TRUSTED_PACKAGES` (edit `config/trusted-scripts.ts`; lowercase, no extras) and the script is in a trusted dir. `--with-requirements`/`--with-editable` sources must be trusted too (they bypass the package allowlist). Matching is exact after extras-stripping, so a quoted pin (`--with 'pandas>=2.0'`) is a different name and voids trust (unquoted, `>` is a shell redirect, not part of the name). The same scan feeds the judge packet (`registryRunDeps()`): when a `uv run --with` command does prompt, the packet names the packages and whether each is allowlisted, instead of leaving `network: yes (uv)` for the judge to guess about.
- **A `uv run` grant names its dependencies (3.31.0)** — the bash signature of a dependency form is `uv run --with pandas --with-requirements /abs/req.txt`, so an Always minted for a bare `uv run` covers only bare `uv run`, and `--with pandas` never covers `--with pdfplumber`. A local source resolves against the cwd the shell would have at that point in the chain; a source that cannot be named (`<unresolved>`, an opaque quoted value) makes the form ungrantable — the prompt says `· ungrantable: <sig> (runtime value)`, and Always is refused, rather than granting a signature that under-names the fetch. Wrappers are looked through (`timeout`/`env`/`xargs`/`command`). Pre-3.31.0 `uv run` grants stop matching (one re-prompt, fail closed).
- **A runner's options are part of what the grant vouches for (3.39.0)** — a package-run form is trusted by the packages it FETCHES, and `fetchFormScan` names every one of them: a package-select flag's value is the fetch and the word after it runs from inside that package (`npx -p typescript tsc` fetches `typescript` alone; `npx --package=evil-pkg tsc` fetches evil-pkg, so Trust for `tsc` covers nothing). Select flags are per family — uv's `-p` is `--python`, not `--package`. uv's four run forms (`uvx`, `uv x`, `uv tool run`, `uv run`) share one option model: `UV_VALUE_FLAGS` (the arity table, from uv's own `--help`) is used by the fetch scan, the script-operand scan and uv's walk, so a flag's value is never read as the payload; a curated benign set cannot change what runs; the dep flags face package trust; anything unknown is assumed to take a value and is not benign (`uv run --some-unknown-flag <skills script>` prompts). Option values that decide what runs join the signature (`uvx --python /tmp/evil/python`), and a value the shell has not named yet (`-p "$PKG"`) makes the form ungrantable instead of coarse.

Edge cases and the exact matching semantics: [docs/architecture.md](docs/architecture.md#trusted-scripts-and-packages).

## Dependencies

- `tree-sitter-bash` + `web-tree-sitter` — full bash AST parsing for segmentation, path extraction, operator detection, and subshell detection (handles heredocs, comments, quotes, subshells, and redirects correctly)
- No external dependencies for forwarding — uses only `node:fs` and `node:path` for file-based IPC
