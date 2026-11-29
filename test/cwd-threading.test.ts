import { describe, expect, it, beforeAll, afterAll } from "vitest";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import {
  trackEffectiveCwd,
  cdBaseBounds,
  reResolveCwdDependentParts,
  baseWriteAccess,
  baseAccessPath,
  homeReassigned,
  isCwdRelativeWord,
} from "../analysis/cwd-tracking";
import { OPAQUE_VAR_DIR, UNKNOWN_CWD_MARKER } from "../analysis/path-util";
import { getOutsideCwdPaths } from "../analysis/path-analysis";
import { dirsOfLocations, pathWord } from "../analysis/path-word";
import { analyzeCommand } from "../analysis/command-analysis";
import {decide} from "../decide/engine";
import type {BashPromptData} from "../decide/types";
import { createStore } from "../gate/store";
import type { BashSegment } from "../analysis/bash-parser";
import { createContractCwd, removeContractCwd } from "./hermetic-cwd";
import { canon } from "./canon";

/** The LOCATIONS a re-resolve yields: these tests are about places. The record
 *  itself (text, kind, completeness — analysis/path-word) is pinned in
 *  test/path-word.test.ts, and which of those locations are WRITES is pinned by
 *  the writeLocations field in test/command-analysis.test.ts. */
const rr = (...a: Parameters<typeof reResolveCwdDependentParts>) =>
  reResolveCwdDependentParts(...a).words.flatMap((w) => w.locations);

const HOME = os.homedir();
const DOC_EXTRACT = path.join(HOME, ".pi", "agent", "skills", "doc-extract");
const SKILL_SCRIPT = path.join(DOC_EXTRACT, "scripts", "extract.py");
const BASE = "/mnt/projects";
let CWD: string;

beforeAll(() => {
  CWD = createContractCwd();
});
afterAll(() => removeContractCwd(CWD));

function seg(text: string, ops: string[] = [], hasSubshell = false): BashSegment {
  return { text, ops, hasSubshell };
}

describe("sleep allowlist", () => {
  const d = (cmd: string) => decide({ type: "bash", command: cmd, cwd: CWD }, createStore());

  it("sleep is allowlisted (no fs/net/exec) — including as a backgrounded chain head", async () => {
    expect((await d("sleep 1")).kind).toBe("auto-allow");
    expect((await d("sleep 1 & cd /tmp && ls")).kind).toBe("auto-allow");
  }, 15000);

  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "the original regression: sleep 1 & cd <skill> && python3 scripts/extract.py auto-allows",
    async () => {
      const cmd = `sleep 1 & cd ${DOC_EXTRACT} && python3 scripts/extract.py`;
      expect((await d(cmd)).kind).toBe("auto-allow");
    },
    15000,
  );
});

describe("`&` after a ; separator does not misbackground the first cd (53269a5 regression)", () => {
  const d = (cmd: string) => decide({ type: "bash", command: cmd, cwd: CWD }, createStore());

  it("the foreground cd threads; the backgrounded cd is skipped", async () => {
    // Runtime: `cd /var/tmp` persists (foreground); `cd /tmp` runs in a
    // subshell; `ls x` lists /var/tmp → outside prompt.
    // Pre-fix: the `&` reach-back crossed the `;` boundary, backgrounding
    // `cd /var/tmp` — ls resolved under the session cwd and auto-allowed.
    const dec = await d("cd /var/tmp; cd /tmp & ls x");
    expect(dec.kind).toBe("prompt");
    if (dec.kind !== "prompt") return;
    expect((dec.promptData as BashPromptData).outsideDirs).toContain(canon("/var/tmp"));
  }, 15000);
});

describe("trackEffectiveCwd", () => {
  it("threads absolute cd to subsequent segments", () => {
    expect(trackEffectiveCwd([seg("cd /tmp"), seg("ls")], BASE)).toEqual([BASE, canon("/tmp")]);
  });

  it("threads sequential cds, relative ones against the current effective cwd", () => {
    expect(trackEffectiveCwd([seg("cd /tmp"), seg("cd /var"), seg("ls")], BASE)).toEqual([BASE, canon("/tmp"), canon("/var")]);
    expect(trackEffectiveCwd([seg("cd ~"), seg("cd .pi"), seg("ls")], BASE)).toEqual([BASE, HOME, path.join(HOME, ".pi")]);
  });

  it("bare cd goes home", () => {
    expect(trackEffectiveCwd([seg("cd"), seg("ls")], BASE)).toEqual([BASE, HOME]);
  });

  it("handles -L / -P / -- flags and quoted paths", () => {
    expect(trackEffectiveCwd([seg("cd -P /tmp"), seg("ls")], BASE)).toEqual([BASE, canon("/tmp")]);
    expect(trackEffectiveCwd([seg("cd -- /tmp"), seg("ls")], BASE)).toEqual([BASE, canon("/tmp")]);
    expect(trackEffectiveCwd([seg('cd "/tmp"'), seg("ls")], BASE)).toEqual([BASE, canon("/tmp")]);
  });

  it("escaped spaces stay a residual (tokenizer splits the word) — base unchanged (fail closed)", () => {
    // bash would cd into "/var/tmp/halt space probe", but the tokenizer splits
    // the word at the escaped space → 3 target tokens in our view → no threading.
    expect(trackEffectiveCwd([seg("cd /var/tmp/halt\\ space probe"), seg("ls")], BASE)).toEqual([BASE, BASE]);
  });

  it("makes the base UNKNOWN for non-literal cds (cd -, globs, expansions) — sticky until recovery", () => {
    expect(trackEffectiveCwd([seg("cd -"), seg("ls")], BASE)).toEqual([BASE, null]);
    expect(trackEffectiveCwd([seg("cd /tmp/d*"), seg("ls")], BASE)).toEqual([BASE, null]);
    expect(trackEffectiveCwd([seg("cd $X"), seg("ls")], BASE)).toEqual([BASE, null]);
    expect(trackEffectiveCwd([seg("cd $(echo /tmp)"), seg("ls")], BASE)).toEqual([BASE, null]);
    // sticky across non-cd segments
    expect(trackEffectiveCwd([seg("cd $X"), seg("echo hi"), seg("ls")], BASE)).toEqual([BASE, null, null]);
  });

  it("absolute literal cd recovers an unknown base; relative literal does not", () => {
    expect(
      trackEffectiveCwd([seg("cd $X"), { ...seg("cd /var"), precedingOp: "&&" }, seg("ls")], BASE),
    ).toEqual([BASE, null, canon("/var")]);
    expect(
      trackEffectiveCwd([seg("cd $X"), { ...seg("cd sub"), precedingOp: "&&" }, seg("ls")], BASE),
    ).toEqual([BASE, null, null]);
  });

  it("does not change the base for cds that cannot succeed at runtime", () => {
    // bash errors: `cd: too many arguments` / unexpected flag → cd fails
    expect(trackEffectiveCwd([seg("cd /nonexistent-xyz /tmp"), seg("ls")], BASE)).toEqual([BASE, BASE]);
    expect(trackEffectiveCwd([seg("cd --weird /tmp"), seg("ls")], BASE)).toEqual([BASE, BASE]);
    // nonexistent literal: cd fails → under ; the cwd is untouched, under && the rest never runs
    expect(trackEffectiveCwd([seg("cd /nonexistent-dir-xyz"), seg("ls")], BASE)).toEqual([BASE, BASE]);
  });

  it("threads a cd whose redirections are not arguments (2026-10-24 ledger row)", () => {
    // `cd sub 2>/dev/null` runs the cd — a redirection is not a second target,
    // so the base must move. Counting it read as `cd: too many arguments`
    // (unchanged) and a later `../../x` resolved above $HOME.
    for (const redir of ["2>/dev/null", "2> /dev/null", ">/dev/null", "> /dev/null 2>&1", "&>/dev/null", "2>&1", "<<<in", "<<< in"]) {
      expect(trackEffectiveCwd([seg("cd ~"), seg(`cd .pi ${redir}`), seg("ls")], BASE), redir)
        .toEqual([BASE, HOME, path.join(HOME, ".pi")]);
    }
    // A real second TARGET still makes the cd fail (bash: too many arguments).
    expect(trackEffectiveCwd([seg("cd ~"), seg("cd .pi agent"), seg("ls")], BASE))
      .toEqual([BASE, HOME, HOME]);
  });

  it("does not thread cd in pipeline stages or subshells (subshell cwd doesn't persist)", () => {
    expect(trackEffectiveCwd([seg("cd /tmp | wc -l", ["|"]), seg("ls")], BASE)).toEqual([BASE, BASE]);
    expect(trackEffectiveCwd([seg("cd /tmp |& tee x", ["|&"]), seg("ls")], BASE)).toEqual([BASE, BASE]);
    expect(trackEffectiveCwd([seg("cd /tmp", [], true), seg("ls")], BASE)).toEqual([BASE, BASE]);
  });

  it("ignores non-cd first words (cd inside arguments)", () => {
    expect(trackEffectiveCwd([seg("echo cd /tmp"), seg("ls")], BASE)).toEqual([BASE, BASE]);
  });

  it("the branch segment after || gets an UNKNOWN base (branch-dependent cwd)", () => {
    // (cd /tmp && echo hi) || (cd /var && ls): ls only runs in the branch where
    // cd /var ran — its base is unresolvable until that cd is resolved.
    expect(
      trackEffectiveCwd(
        [seg("cd /tmp"), { ...seg("echo hi"), precedingOp: "&&" }, { ...seg("cd /var"), precedingOp: "||" }, { ...seg("ls"), precedingOp: "&&" }],
        BASE,
      ),
    ).toEqual([BASE, canon("/tmp"), null, canon("/var")]);
    // the branch segment's own absolute literal cd recovers immediately
    expect(
      trackEffectiveCwd(
        [seg("cd /tmp"), { ...seg("cd /var"), precedingOp: "||" }, { ...seg("cd /tmp"), precedingOp: "&&" }, seg("ls")],
        BASE,
      ),
    ).toEqual([BASE, null, canon("/var"), canon("/tmp")]);
  });

  it("a bare `|| exit` branch: the branch itself stays unknown, later segments keep the base", () => {
    // `exit` kills the shell, so a segment after it can only be reached when
    // the left side succeeded. The branch segment itself runs only on the
    // failure path, where the cwd is wherever the statement left it.
    expect(
      trackEffectiveCwd([seg("cd /tmp"), { ...seg("exit 1"), precedingOp: "||" }, { ...seg("cat f"), precedingOp: ";" }], BASE),
    ).toEqual([BASE, null, canon("/tmp")]);
    // A pipeline stage `exit` leaves its own subshell, not the shell → frozen.
    expect(
      trackEffectiveCwd([seg("cd /tmp"), { ...seg("exit 1 | cat", ["|"]), precedingOp: "||" }, { ...seg("cat f"), precedingOp: ";" }], BASE),
    ).toEqual([BASE, null, null]);
    // Backgrounded branch: the outer shell continues untouched whatever happens.
    expect(
      trackEffectiveCwd([seg("cd /tmp"), { ...seg("exit 1"), precedingOp: "||", backgrounded: true }, { ...seg("cat f"), precedingOp: ";" }], BASE),
    ).toEqual([BASE, null, null]);
  });

  it("backgrounded segments do not change the base (subshell cwd doesn't persist)", () => {
    expect(
      trackEffectiveCwd([{ ...seg("cd /tmp"), backgrounded: true }, { ...seg("ls"), precedingOp: "&" }], BASE),
    ).toEqual([BASE, BASE]);
  });

  it("a cd FOLLOWING & (main shell) still threads", () => {
    expect(
      trackEffectiveCwd(
        [{ ...seg("sleep 1"), backgrounded: true }, { ...seg("cd /var"), precedingOp: "&" }, seg("ls")],
        BASE,
      ),
    ).toEqual([BASE, BASE, canon("/var")]);
  });
});

describe("closed-set $HOME in cd targets (the <unresolved-cwd> regression)", () => {
  // `cd $HOME && grep -rn foo .` used to bail on any `$` in a cd target: the
  // base went unknown, so the later `.` resolved to <unresolved-cwd> — an
  // ungrantable prompt for a command whose location was perfectly knowable.
  // The parser already expands $HOME as a closed set for path tokens; cd
  // targets must use the same bar.
  it("threads $HOME, ${HOME}/… and quoted $HOME like a literal cd", () => {
    expect(trackEffectiveCwd([seg("cd $HOME"), seg("ls")], BASE)).toEqual([BASE, HOME]);
    expect(trackEffectiveCwd([seg("cd ${HOME}/.pi"), seg("ls")], BASE)).toEqual([BASE, path.join(HOME, ".pi")]);
    expect(
      trackEffectiveCwd([seg('cd "$HOME/.pi"'), seg("cd agent"), seg("ls")], BASE),
    ).toEqual([BASE, path.join(HOME, ".pi"), path.join(HOME, ".pi", "agent")]);
  });

  it("HOME-lookalike variables are not $HOME (stay unknown, as before)", () => {
    expect(trackEffectiveCwd([seg("cd $HOMEDIR"), seg("ls")], BASE)).toEqual([BASE, null]);
    expect(trackEffectiveCwd([seg("cd $HOME_DIR"), seg("ls")], BASE)).toEqual([BASE, null]);
  });

  it("homeReassigned: only a real HOME assignment disables the closed set", () => {
    expect(homeReassigned([seg("cd $HOME")])).toBe(false);
    expect(homeReassigned([seg("HOME=/tmp cd $HOME")])).toBe(true);
    expect(homeReassigned([seg("export HOME=/tmp")])).toBe(true);
    expect(homeReassigned([seg("declare -x HOME=/tmp")])).toBe(true);
    expect(homeReassigned([seg("readonly HOME=/tmp")])).toBe(true);
    expect(homeReassigned([seg("unset HOME")])).toBe(true);
    // lookalikes and a HOME-looking word in an argument must not disable it
    expect(homeReassigned([seg("MY_HOME=/tmp cd $MY_HOME")])).toBe(false);
    expect(homeReassigned([seg("HOME_DIR=/tmp echo x")])).toBe(false);
    expect(homeReassigned([seg("echo HOME=/tmp")])).toBe(false);
    // `export HOME=` never reaches a segment (the parser collects it as an
    // assignment), so the assignment list is checked too
    expect(homeReassigned([seg("cd $HOME")], [{ name: "HOME", value: "/tmp", at: 0 }])).toBe(true);
    expect(homeReassigned([seg("cd $HOME")], [{ name: "D", value: "/tmp", at: 0 }])).toBe(false);
  });

  it("a HOME reassignment keeps the base unknown (fail closed)", () => {
    expect(
      trackEffectiveCwd([seg("HOME=/tmp cd $HOME"), seg("ls")], BASE),
    ).toEqual([BASE, null]);
    expect(
      trackEffectiveCwd([seg("cd $HOME"), seg("ls")], BASE, [{ name: "HOME", value: "/tmp", at: 0 }]),
    ).toEqual([BASE, null]);
  });

  const dirs = async (cmd: string) => {
    const dec = await decide({ type: "bash", command: cmd, cwd: CWD }, createStore());
    return dec.kind === "prompt" ? ((dec.promptData as BashPromptData).outsideDirs ?? []) : [];
  };

  it("cd $HOME && ls prompts naming the home dir, not the marker", async () => {
    const od = await dirs("cd $HOME && ls");
    expect(od).toContain(HOME);
    expect(od).not.toContain(UNKNOWN_CWD_MARKER);
  }, 15000);

  it("cd $HOME/.pi/… && grep -rn foo . loses the marker (the reported command)", async () => {
    const a = await analyzeCommand("cd $HOME/.pi/agent/extensions/llama-link && grep -rn foo . | head -5", CWD);
    expect(a.paths).not.toContain(UNKNOWN_CWD_MARKER);
    // same analysis as the literal form of the same command
    const lit = await analyzeCommand(`cd ${HOME}/.pi/agent/extensions/llama-link && grep -rn foo . | head -5`, CWD);
    expect(lit.paths).not.toContain(UNKNOWN_CWD_MARKER);
    expect(a.paths.sort()).toEqual(lit.paths.sort());
  }, 15000);

  it("a subshell cd $HOME names the home dir (read bar)", async () => {
    const a = await analyzeCommand("(cd $HOME && ls)", CWD);
    expect(a.paths).toContain(HOME);
    expect(a.paths).not.toContain(UNKNOWN_CWD_MARKER);
  }, 15000);

  it("a `cd $(…)` moves the base to a directory analysis cannot know", async () => {
    // The substitution is cd's ARGUMENT, not a subshell group: the cd runs in the
    // current shell and persists, so reporting the previous base for later
    // segments named a directory the command is not in.
    expect(trackEffectiveCwd([seg("cd $(dirname x)"), seg("ls")], BASE)).toEqual([BASE, null]);
    const a = await analyzeCommand("cd $(dirname x) && ls f.txt", CWD);
    expect(a.effectiveCwds[1]).toBeNull();
    expect(a.paths).toContain(UNKNOWN_CWD_MARKER);
    // A subshell GROUP is the other case: that cd never escapes, base unchanged.
    expect(trackEffectiveCwd([seg("(cd $(dirname x))", [], true), seg("ls")], BASE)).toEqual([BASE, BASE]);
  }, 15000);

  it("a HOME-reassigning command still lands on the marker (guard holds)", async () => {
    // Only the forms whose value the dataflow cannot see: an env prefix is
    // scoped to one command (never recorded), $HOMEDIR is not an assignment.
    // A HOME the command DOES assign is a known value — pinned below.
    for (const cmd of [
      "HOME=/tmp cd $HOME && ls",
      "cd $HOMEDIR && ls",
    ]) {
      const od = await dirs(cmd);
      expect(od, cmd).toContain(UNKNOWN_CWD_MARKER);
      expect(od, cmd).not.toContain(HOME);
    }
  }, 15000);

  it("a HOME the command assigns is the value the cd takes (never the real home)", async () => {
    for (const cmd of [
      "export HOME=/tmp; cd $HOME && ls",
      "declare -x HOME=/tmp; cd $HOME && ls",
      "HOME=/tmp; cd $HOME && ls",
    ]) {
      const a = await analyzeCommand(cmd, CWD);
      expect(a.paths, cmd).toContain(canon("/tmp"));
      expect(a.paths, cmd).not.toContain(HOME);
      expect(a.paths, cmd).not.toContain(UNKNOWN_CWD_MARKER);
    }
  }, 15000);

  it("a non-existent $HOME target leaves the base unchanged (the cd fails, as bash)", async () => {
    expect(
      trackEffectiveCwd([seg("cd $HOME/.nonexistent-xyz-abc"), seg("ls")], BASE),
    ).toEqual([BASE, BASE]);
    const d = await decide({ type: "bash", command: "cd $HOME/.nonexistent-xyz-abc && ls", cwd: CWD }, createStore());
    expect(d.kind).toBe("auto-allow");
  }, 15000);
});

describe("parser operator metadata (precedingOp / backgrounded)", () => {
  it("attaches precedingOp in document order", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p = await parseCommand("echo a && echo b || echo c; echo d", BASE);
    expect(p.segments.map(s => s.precedingOp)).toEqual([undefined, "&&", "||", ";"]);
  }, 15000);

  it("marks backgrounded segments and the & separator", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p = await parseCommand("sleep 1 & echo b", BASE);
    expect(p.segments.map(s => s.precedingOp)).toEqual([undefined, "&"]);
    expect(p.segments[0].backgrounded).toBe(true);
    expect(p.segments[1].backgrounded).toBeFalsy();
  }, 15000);

  it("marks every segment of a backgrounded list", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p = await parseCommand("cd /tmp && cd /var & echo b", BASE);
    expect(p.segments.slice(0, 2).every(s => s.backgrounded)).toBe(true);
    expect(p.segments[2].backgrounded).toBeFalsy();
    expect(p.segments.map(s => s.precedingOp)).toEqual([undefined, "&&", "&"]);
  }, 15000);

  it("cd after & is NOT backgrounded (only the & 's own sibling is)", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p = await parseCommand("sleep 1 & cd /tmp && echo b", BASE);
    expect(p.segments.map(s => s.backgrounded)).toEqual([true, undefined, undefined]);
  }, 15000);
});

describe("reResolveCwdDependentParts", () => {
  it("re-resolves ./ and ../ tokens against the effective cwd", () => {
    expect(rr(seg("cat ./secret.txt"), "/tmp")).toEqual([canon("/tmp/secret.txt")]);
    expect(rr(seg("cat ../x.txt"), "/tmp/a")).toEqual([canon("/tmp/x.txt")]);
  });

  it("treats only a `..` path SEGMENT as relative — not a revspec or a quoted label", () => {
    // The old clause accepted `..` anywhere before a `/`, so a git revspec or a
    // slash-bearing label became a dot-relative token and was re-based under a
    // post-cd base into a path the command never touches (three 2026-10-24 rows:
    // `$HOME/Strata/origin/main..HEAD`, `…/=== … (local..origin/main) ===`).
    expect(rr(seg("git rev-list --count origin/main..HEAD"), "/home/u/repo")).toEqual([]);
    expect(rr(seg('echo "=== ahead/behind (local..origin/main) ==="'), "/home/u/repo")).toEqual([]);
    expect(rr(seg("git log main..release -- src/x.c"), "/home/u/repo")).toEqual([]);
    // A `..` that IS a segment still re-bases under the effective cwd (the parse
    // normalizes the token, so `src/../x.txt` lands in the base itself).
    expect(rr(seg("cat src/../x.txt"), "/tmp/a/b")).toEqual([canon("/tmp/a/b/x.txt")]);
    expect(rr(seg("ls .."), "/tmp/a/b")).toEqual([canon("/tmp/a")]); // bare `..` too
  });

  it("re-resolves flag-embedded relative values", () => {
    expect(rr(seg("sort -o ./out.txt in.txt"), "/tmp/a")).toEqual([canon("/tmp/a/out.txt")]);
    expect(rr(seg("grep -r x --include=./y ."), "/tmp/a")).toEqual([canon("/tmp/a/y")]);
  });

  it("re-resolves $PWD / ${PWD} tokens against the effective cwd", () => {
    expect(rr(seg("cat $PWD/secret.txt"), "/tmp")).toEqual([canon("/tmp/secret.txt")]);
    expect(rr(seg("cat ${PWD}/secret.txt"), "/tmp")).toEqual([canon("/tmp/secret.txt")]);
    expect(rr(seg("ls $PWD"), "/tmp/a")).toEqual([canon("/tmp/a")]);
    expect(rr(seg("sort -o $PWD/out.txt in.txt"), "/tmp/a")).toEqual([canon("/tmp/a/out.txt")]);
  });

  it("resolves unknown-base tokens to the marker (forces path approval)", () => {
    expect(rr(seg("cat ./secret.txt"), null)).toEqual([`${UNKNOWN_CWD_MARKER}/secret.txt`]);
    expect(rr(seg("cat $PWD/secret.txt"), null)).toEqual([`${UNKNOWN_CWD_MARKER}/secret.txt`]);
    expect(rr(seg("ls $PWD"), null)).toEqual([UNKNOWN_CWD_MARKER]);
  });

  it("skipDotPaths collects only $PWD tokens (./.. already resolved by the parser)", () => {
    expect(rr(seg("cat ./x $PWD/y"), "/tmp", { skipDotPaths: true })).toEqual([canon("/tmp/y")]);
    expect(rr(seg("cat ./x ../y"), "/tmp", { skipDotPaths: true })).toEqual([]);
  });

  it("ignores absolute, ~, bare non-path tokens, and other variables", () => {
    expect(rr(seg("cat /abs.txt ~/x.txt foo.txt $D/x"), "/tmp/a")).toEqual([]);
  });
});

describe("$HOME expansion (parseCommand)", () => {
  it("resolves $HOME/… and ${HOME}/… against the home dir, base-independent", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p = await parseCommand("cat $HOME/probe.txt ${HOME}/other/probe2.txt", CWD);
    expect(p.paths).toContain(path.join(HOME, "probe.txt"));
    expect(p.paths).toContain(path.join(HOME, "other", "probe2.txt"));
  }, 15000);

  it("does not treat $HOME-lookalike variables as $HOME (they stay opaque)", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p = await parseCommand("cat $HOMEDIR/x $HOME_DIR/x", CWD);
    expect(p.paths).toEqual([]);
    expect(p.opaque.map(r => r.raw)).toEqual(["$HOMEDIR/x", "$HOME_DIR/x"]);
    expect(p.opaque.every(r => r.kind === "opaque")).toBe(true);
  }, 15000);
});

describe("cd threading integration (analyzeCommand)", () => {
  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "auto-allows cd <skill-dir> && uv run --with pandas,openpyxl,xlrd python3 scripts/… (reported false positive)",
    async () => {
      const cmd = `cd ${DOC_EXTRACT} && uv run --with pandas,openpyxl,xlrd python3 scripts/extract.py --source /tmp/pnap --dry-run 2>&1 | tail -40`;
      const a = await analyzeCommand(cmd, CWD);
      expect(a.safety.hasUnsafePattern).toBe(false);
      expect(a.safety.isSimple).toBe(true);
      expect(a.safety.canBeAutoAllowed).toBe(true);
      expect(a.risk.severity).toBeNull();
    },
    15000,
  );

  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "cd to a non-trusted dir does NOT grant trust to a relative script",
    async () => {
      // /tmp must exist for the cd to thread; scripts/evil.py is not in the skills dir
      const cmd = "cd /tmp && uv run --with pandas,openpyxl python3 scripts/evil.py --dry-run";
      const a = await analyzeCommand(cmd, CWD);
      expect(a.safety.hasUnsafePattern).toBe(true);
      expect(a.safety.canBeAutoAllowed).toBe(false);
    },
    15000,
  );

  it("re-resolves relative paths after cd against the runtime cwd", async () => {
    const a = await analyzeCommand("cd /tmp && cat ./secret.txt", CWD);
    expect(a.paths).toContain(canon("/tmp/secret.txt"));
  }, 15000);

  it("keeps session-cwd resolution when no cd is present", async () => {
    const a = await analyzeCommand("cat ./secret.txt", CWD);
    expect(a.paths).toContain(path.join(CWD, "secret.txt"));
  }, 15000);

  it("resolves $PWD against the session cwd even without a cd", async () => {
    const a = await analyzeCommand("cat $PWD/secret.txt", CWD);
    expect(a.paths).toContain(path.join(CWD, "secret.txt"));
  }, 15000);

  it("does not treat a pipeline-stage cd as persisting (relative stays session-cwd)", async () => {
    const a = await analyzeCommand("cat ./secret.txt | head", CWD);
    expect(a.paths).toContain(path.join(CWD, "secret.txt"));
  }, 15000);

  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "cd A || cd <skill> && python3 scripts/… — the right branch only runs UNDER the skill dir (recovery, runtime-exact)",
    async () => {
      // `cd A || (cd skill && python3 …)`: python3 only runs if the right-side cd
      // succeeded, so the runtime cwd is exactly the (trusted) skill dir when it
      // runs. The unknown base at || is recovered by the absolute literal cd.
      const cmd = `cd ${HOME} || cd ${DOC_EXTRACT} && python3 scripts/evil.py`;
      const a = await analyzeCommand(cmd, CWD);
      expect(a.safety.canBeAutoAllowed).toBe(true);
    },
    15000,
  );

  it(
    "BYPASS (freeze hole): cd /nonexistent || cd /var/tmp && cat ./secret.txt prompts",
    async () => {
      // A literal left cd to a nonexistent dir FAILS at runtime, so the right branch
      // DOES run — freezing at the left dir (or the session cwd) would be a bypass.
      // The unknown base flags the relative token instead.
      const d = await decide({ type: "bash", command: "cd /nonexistent-dir-xyz || cd /var/tmp && cat ./secret.txt", cwd: CWD }, createStore());
      expect(d.kind).toBe("prompt");
    },
    15000,
  );

  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "backgrounded cd does not persist (sleep 1 & cd /nope && python3 …) still prompts",
    async () => {
      const cmd = "sleep 1 & cd /nonexistent-dir-xyz && python3 scripts/evil.py";
      const a = await analyzeCommand(cmd, CWD);
      expect(a.safety.hasUnsafePattern).toBe(true);
      expect(a.safety.canBeAutoAllowed).toBe(false);
    },
    15000,
  );

  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "cd after & runs in the MAIN shell — it threads (runtime really is under the skill dir)",
    async () => {
      const cmd = `sleep 1 & cd ${DOC_EXTRACT} && python3 scripts/extract.py`;
      const a = await analyzeCommand(cmd, CWD);
      expect(a.safety.hasUnsafePattern).toBe(false);
      expect(a.safety.canBeAutoAllowed).toBe(true);
    },
    15000,
  );

  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "relative after || is analyzed under an unknown base (no false trust, prompt)",
    async () => {
      const cmd = `cd ${DOC_EXTRACT} && grep foo /nonexistent-file || python3 scripts/extract.py`;
      const a = await analyzeCommand(cmd, CWD);
      expect(a.safety.hasUnsafePattern).toBe(true);
      expect(a.safety.canBeAutoAllowed).toBe(false);
    },
    15000,
  );
});

describe("a $VAR cd target the same command assigns", () => {
  let T: string;
  let SUB: string;

  beforeAll(() => {
    T = path.join(CWD, "bound-target");
    fs.mkdirSync(T, { recursive: true });
    SUB = path.join(T, "sub");
    fs.mkdirSync(SUB);
  });

  /** The effective cwd of the command's LAST segment (it always follows the
   *  cd under test, so it shows what that cd did to the base). */
  async function afterCd(cmd: string): Promise<string | null> {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p = await parseCommand(cmd, CWD);
    const cwds = trackEffectiveCwd(p.segments, CWD, p.assignments, cmd);
    const last = cwds[cwds.length - 1] ?? null;
    return last === null ? null : canon(last);
  }

  it("binds the assignment: $V, \"$V\", ${V}, a composed and a relative target", async () => {
    expect(await afterCd(`V=${T}; cd $V; cat f`)).toBe(canon(T));
    expect(await afterCd(`V="${T}"; cd "$V"; cat f`)).toBe(canon(T));
    expect(await afterCd(`V=${T}; cd \${V}; cat f`)).toBe(canon(T));
    expect(await afterCd(`V=${T}; cd $V/sub; cat f`)).toBe(canon(SUB));
    // The D24 corpus shapes: a quoted value with a glued tail, and a chain.
    expect(await afterCd(`C="${T}"; cd "$C/sub"; cat f`)).toBe(canon(SUB));
    expect(await afterCd(`C=${T}; cd "$C" && cat f`)).toBe(canon(T));
    expect(await afterCd(`V=${T}; cd $V/..; cat f`)).toBe(canon(CWD));
    expect(await afterCd(`V=${T}/; cd $V; cat f`)).toBe(canon(T));
    expect(await afterCd(`export V=${T}; cd $V; cat f`)).toBe(canon(T));
    // A relative value threads against the base the cd starts from, exactly as
    // a relative literal cd does.
    expect(await afterCd(`cd ${T}; V=sub; cd $V; cat f`)).toBe(canon(SUB));
    // $HOME inside the VALUE follows the closed set.
    expect(await afterCd(`V=$HOME; cd $V; cat f`)).toBe(canon(HOME));
    // A ( ) subshell inherits the assignment made before the fork.
    expect(await afterCd(`V=${T}; ( cd $V; cat f )`)).toBe(canon(T));
    // A conditional-branch cd threads over a base that was already known.
    expect(await afterCd(`V=${T}; if true; then cd $V; fi; cat f`)).toBe(canon(T));
    // Transitive value chain: the target names A, whose value names B.
    expect(await afterCd(`B=${T}; A=$B; cd $A; cat f`)).toBe(canon(T));
    // A write AFTER the cd cannot have changed it — both forms are recorded.
    expect(await afterCd(`V=${T}; cd $V; V=${SUB}; cat f`)).toBe(canon(T));
    // The LAST unconditional write is the value; an earlier one is dead (4.5.0).
    expect(await afterCd(`V=${T}; V=${SUB}; cd $V; cat f`)).toBe(canon(SUB));
    // A child scope shadows its ancestors — and the write is recorded where the
    // cd runs, so the subshell's own binding is what threads.
    expect(await afterCd(`V=${T}; ( V=${SUB}; cd $V; cat f )`)).toBe(canon(SUB));
    // SIBLING subshells share a depth but not a scope: the write inside the
    // first never reaches the second, which still sees the outer value.
    expect(await afterCd(`V=${T}; ( V=${SUB} ); ( cd $V; cat f )`)).toBe(canon(T));
  });

  it("keeps the cd's own failure semantics after the substitution", async () => {
    // bash fails the cd → the base is the pre-cd directory, not the target.
    expect(await afterCd(`V=${T}/nope-xyz-9; cd $V; cat f`)).toBe(canon(CWD));
    const link = path.join(CWD, "bound-link");
    fs.rmSync(link, { force: true });
    fs.symlinkSync(T, link);
    expect(await afterCd(`V=${link}; cd $V; cat f`)).toBe(canon(T));
  });

  it("stays unknown whenever anything can change the value before the cd runs", async () => {
    for (const cmd of [
      `V=${T}; unset V; cd $V; cat f`,
      `V=${T}; read V; cd $V; cat f`,
      `V=${T}; for V in a b; do echo $V; done; cd $V; cat f`, // the loop header binds V
      `V=${T}; while read V; do echo $V; done; cd $V; cat f`,
      `V=${T}; V+=/sub; cd $V; cat f`, // augmented: no form records it
      `V=${T}; (( V = 1 )); cd $V; cat f`,
      `V=${T}; declare V; cd $V; cat f`, // a bare re-declaration empties it
      `V=(a b); cd $V; cat f`, // $V is the first ELEMENT, not the text
      `V=${T}; eval 'V=/etc'; cd $V; cat f`,
      `V=${T}; printf -v V %s /etc; cd $V; cat f`,
      `cd $V; V=${T}; cat f`, // the cd precedes the assignment
      `V=${T}; cd $V\${OTHER}; cat f`, // composed with a reference that is not bound
      `V=${T}; if true; then V=${SUB}; fi; cd $V; cat f`, // the branch arm may not have run: two candidates
      `V=${T}; for i in 1; do V=${SUB}; done; cd $V; cat f`, // assigned in a loop body
      `B=${T}; A=$B; ( B=${SUB}; cd $A; cat f )`, // the VALUE CHAIN is rewritten inside the subshell
    ]) {
      expect(await afterCd(cmd), cmd).toBeNull();
    }
  });

  it("a terminating `|| exit` branch keeps the base for the segments after it", async () => {
    // Reaching anything after `cd X || exit 1` proves the cd ran and succeeded
    // (failure path: the shell is gone), so the base is X exactly.
    expect(await afterCd(`cd ${T} || exit 1; cat f`)).toBe(canon(T));
    expect(await afterCd(`V=${T}; cd "$V" || exit 1; cat f`)).toBe(canon(T)); // the 4.5.0 fold + this rule
    expect(await afterCd(`cd ${T} || exit; cat f`)).toBe(canon(T));
    expect(await afterCd(`cd ${T} || exit $?; cat f`)).toBe(canon(T));
    expect(await afterCd(`cd ${T} || exit 1; rm -rf sub`)).toBe(canon(T));
    // Anything else on the branch — the base is branch-dependent again.
    for (const cmd of [
      `cd ${T} || exit 1 | cat; cat f`, // a pipeline stage exits a SUBSHELL, the shell continues
      `cd ${T} || exit 1 > /dev/null; cat f`, // not a bare verb: stay conservative
      `cd ${T} || exit "$(id)"; cat f`,
      `cd ${T} || return 1; cat f`, // bash errors and CONTINUES in the gated form — see isShellExit
      `cd ${T} || echo nope; cat f`,
    ]) {
      expect(await afterCd(cmd), cmd).toBeNull();
    }
  });

  it("a glob or a command substitution stays unknown — a candidate set is not a location", async () => {
    for (const cmd of [
      `V=${T}/*; cd $V; cat f`, // the value is a glob: cd may take several args and FAIL
      `V='${T}/*'; cd $V; cat f`,
      `V=${T}; cd $V/*; cat f`,
      `V=$(pwd); cd $V; cat f`,
      `cd $V; cat f`, // no assignment at all
      `cd $V/*; cat f`,
    ]) {
      expect(await afterCd(cmd), cmd).toBeNull();
    }
  });

  it("cdBaseBounds: a bound cd contributes its directory instead of unbounding", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const cmd = `V=${T}; cd $V; cat f`;
    const p = await parseCommand(cmd, CWD);
    const b = cdBaseBounds(p.segments, CWD, p.assignments, cmd);
    expect(b.unbounded).toBe(false);
    expect(b.candidates).toContain(canon(T));
    // Without the command text the writers scan has nothing to read → no binding.
    expect(cdBaseBounds(p.segments, CWD, p.assignments).unbounded).toBe(true);
    // An unbound target keeps the old answer.
    const free = await parseCommand("cd $V; cat f", CWD);
    const fb = cdBaseBounds(free.segments, CWD, free.assignments, "cd $V; cat f");
    expect(fb.unbounded).toBe(true);
    expect(fb.candidates).toHaveLength(1);
  });

  it("later paths resolve concretely under the bound base (the user-visible effect)", async () => {
    const a = await analyzeCommand(`V=${T}; cd $V; cat ./notes.md`, CWD);
    expect(a.paths).toContain(canon(path.join(T, "notes.md")));
    expect(a.paths).not.toContain(UNKNOWN_CWD_MARKER);
    expect(a.paths.some((p) => p.includes(OPAQUE_VAR_DIR))).toBe(false);
  }, 15000);
});

describe("unknown-base integration (P1)", () => {
  it(
    "BYPASS: D=/var/tmp && cd $D && cat ./secret.txt prompts (relative after untrackable cd)",
    async () => {
      const d = await decide({ type: "bash", command: "D=/var/tmp && cd $D && cat ./secret.txt", cwd: CWD }, createStore());
      expect(d.kind).toBe("prompt");
    },
    15000,
  );

  it("marks relative tokens under an unknown cwd with the unresolved marker", async () => {
    const a = await analyzeCommand("cd $D && cat ./secret.txt $PWD/other.txt", CWD);
    expect(a.paths).toContain(`${UNKNOWN_CWD_MARKER}/secret.txt`);
    expect(a.paths).toContain(`${UNKNOWN_CWD_MARKER}/other.txt`);
  }, 15000);

  it("a cd whose variable the command assigns is NOT an unknown base", async () => {
    // The same command gives $D its value, so the runtime directory is known:
    // the relative token names the real file instead of a marker.
    const a = await analyzeCommand("D=/var/tmp && cd $D && cat ./secret.txt", CWD);
    expect(a.paths).toContain(canon("/var/tmp/secret.txt"));
    expect(a.paths).not.toContain(`${UNKNOWN_CWD_MARKER}/secret.txt`);
  }, 15000);

  it("absolute paths are still checked (and trusted) under an unknown base", async () => {
    const a = await analyzeCommand("cd $D && cat /var/tmp/halt-probe-abs.txt", CWD);
    expect(a.paths).toContain(canon("/var/tmp/halt-probe-abs.txt"));
    const d = await decide({ type: "bash", command: "cd $D && cat /var/tmp/halt-probe-abs.txt", cwd: CWD }, createStore());
    expect(d.kind).toBe("prompt");
  }, 15000);

  it.runIf(fs.existsSync(SKILL_SCRIPT))(
    "absolute trusted script under an unknown base still auto-allows (recovery via absolute path)",
    async () => {
      const d = await decide({ type: "bash", command: `cd $D && python3 ${SKILL_SCRIPT}`, cwd: CWD }, createStore());
      expect(d.kind).toBe("auto-allow");
    },
    15000,
  );

  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "relative script under an unknown base is NOT trusted (prompts)",
    async () => {
      const d = await decide({ type: "bash", command: `cd $D && python3 scripts/extract.py`, cwd: CWD }, createStore());
      expect(d.kind).toBe("prompt");
    },
    15000,
  );

  it("cd $D && cat main.ts (bare name under unknown base) flags the base — the read lands where the cd chain left us", async () => {
    const a = await analyzeCommand("cd $D && cat main.ts", CWD);
    expect(a.paths).toContain(UNKNOWN_CWD_MARKER);
    const d = await decide({ type: "bash", command: "cd $D && cat main.ts", cwd: CWD }, createStore());
    expect(d.kind).toBe("prompt");
  }, 15000);
});

describe("base-access flagging (cd is navigation, not access)", () => {
  const d = (cmd: string) => decide({ type: "bash", command: cmd, cwd: CWD }, createStore());

  it("cd targets are no longer paths — bare cds to outside/nonexistent dirs auto-allow (state discarded on exit)", async () => {
    expect((await d("cd /var/tmp")).kind).toBe("auto-allow");
    expect((await d("cd /nonexistent-dir-xyz")).kind).toBe("auto-allow");
    expect((await d("cd /nonexistent-dir-xyz && cat ./secret.txt")).kind).toBe("auto-allow");
  }, 15000);

  it("path-aware segments with no resolvable target flag the outside base", async () => {
    expect((await d("cd /var/tmp && ls")).kind).toBe("prompt");
    expect((await d("cd /var/tmp && find .")).kind).toBe("prompt");
    expect((await d("cd /var/tmp && cat main.txt")).kind).toBe("prompt");
  }, 15000);

  it("unknown-base base access prompts (marker)", async () => {
    expect((await d("D=/var/tmp && cd $D && ls")).kind).toBe("prompt");
    expect((await d("D=/var/tmp && cd $D && find .")).kind).toBe("prompt");
  }, 15000);

  it("allowed bases and cwd-base segments stay auto-allow", async () => {
    expect((await d("cd /tmp && ls")).kind).toBe("auto-allow");
    expect((await d("cd /tmp && find .")).kind).toBe("auto-allow");
    expect((await d("ls")).kind).toBe("auto-allow");
  }, 15000);

  it("no-arg stream readers and non path-aware commands under an outside base touch no directory", async () => {
    expect((await d("cd /var/tmp && echo hi")).kind).toBe("auto-allow");
    expect((await d("cd /var/tmp && wc -l")).kind).toBe("auto-allow");
    expect((await d("cd /var/tmp && pwd")).kind).toBe("auto-allow");
  }, 15000);

  it("bare-name redirects under an outside base flag the base (writes it)", async () => {
    expect((await d("cd /var/tmp && echo hi > out.txt")).kind).toBe("prompt");
  }, 15000);

  it("redirects do not suppress the base flag (2>/dev/null, > file, 2>&1 — the D13 judgePaths===floorMisses hole)", async () => {
    // A resolvable redirect target used to read as the segment's own target
    // and silently drop the base flag: cd X && <path-aware> … 2>/dev/null
    // flagged no path at all.
    expect((await d("cd /var/tmp && ls 2>/dev/null")).kind).toBe("prompt");
    expect((await d("cd /var/tmp && find . 2>/dev/null")).kind).toBe("prompt");
    expect((await d("cd /var/tmp && ls footer/ 2>/dev/null | head")).kind).toBe("prompt");
    expect((await d("cd /var/tmp && ls > /tmp/halter-probe-out.txt")).kind).toBe("prompt");
    expect((await d("cd /var/tmp && cat main.txt 2>&1")).kind).toBe("prompt");
    expect((await d("cd /var/tmp && cat main.txt > /tmp/halter-probe-out.txt")).kind).toBe("prompt");
    expect((await d("D=/var/tmp && cd $D && ls 2>/dev/null")).kind).toBe("prompt");
  }, 15000);

  it("resolvable FILE arguments are unaffected (redirects are not arguments — no over-flag)", async () => {
    // /tmp is an allowed read dir: the file argument is explicit, so the base
    // must NOT be flagged — the redirect handling must not change this.
    expect((await d("cd /var/tmp && cat /tmp/halter-probe.txt 2>/dev/null")).kind).toBe("auto-allow");
  }, 15000);

  it("bare input-redirect targets still flag the base (they ARE file arguments)", async () => {
    expect((await d("cd /var/tmp && cat < main.txt")).kind).toBe("prompt");
  }, 15000);

  it("du (cwd-defaulting) flags the base; df (system view) does not", async () => {
    expect((await d("cd /var/tmp && du -sh")).kind).toBe("prompt");
    expect((await d("cd /var/tmp && df")).kind).toBe("auto-allow");
    expect((await d("cd /var/tmp && df /var/tmp")).kind).toBe("prompt");
  }, 15000);

  it("resolvable targets keep their own verdict (no base flag)", async () => {
    const d1 = await d("cd /var/tmp && cat /etc/hostname");
    expect(d1.kind).toBe("prompt");
  }, 15000);

  it("D20: a path-like bare arg under the tracked base flags the base even with a resolvable target in the same segment", async () => {
    // The 2026-09-13 ledger shape: `cd X && python3 scripts/extract.py
    // --source /data` — the pre-D20 early return on the FIRST resolvable
    // target dropped the base flag in any mixed segment; the bare relative
    // arg resolves under X, nowhere else.
    expect((await d("cd /var/tmp && python3 scripts/extract.py --source /tmp/halter-probe.txt")).kind).toBe("prompt");
    // Order must not matter: resolvable target first, bare arg after.
    expect((await d("cd /var/tmp && cat /etc/hostname sub/main.txt")).kind).toBe("prompt");
  }, 15000);

  it("D20: the base joins the path set for the logged shape (the D13 fault closed)", async () => {
    const a = await analyzeCommand(
      "cd /var/tmp && uv run --with pandas,openpyxl python3 scripts/extract.py --source /tmp/halter-probe.txt 2>&1 | tail -30",
      CWD,
    );
    expect(a.paths).toContain(canon("/var/tmp"));
  }, 15000);

  it.runIf(fs.existsSync(DOC_EXTRACT))(
    "D20: the doc-extract shape — the tracked skill base is in the path set (the judge's report is now covered)",
    async () => {
      // Same shape as the 2026-09-13 ledger line (cd <skill> && uv run …
      // python3 scripts/extract.py --source /abs); the safe 3-package form
      // of the existing fixture — the base join must not disturb safety.
      const cmd = `cd ${DOC_EXTRACT} && uv run --with pandas,openpyxl,xlrd python3 scripts/extract.py --source /tmp/pnap --dry-run 2>&1 | tail -40`;
      const a = await analyzeCommand(cmd, CWD);
      expect(a.paths).toContain(DOC_EXTRACT);
      expect(a.safety.canBeAutoAllowed).toBe(true);
    },
    15000,
  );

  it("D20: bare no-slash args keep the old rule — a resolvable target suppresses the flag (order-insensitive)", async () => {
    // `needle` is a search term, not a file: the base must NOT be flagged,
    // in either argument order (pre-D20 semantics preserved).
    const a1 = await analyzeCommand("cd /var/tmp && rg needle /tmp/halter-probe.txt", CWD);
    expect(a1.paths).not.toContain(canon("/var/tmp"));
    const a2 = await analyzeCommand("cd /var/tmp && cat /etc/hostname main.txt", CWD);
    expect(a2.paths).not.toContain(canon("/var/tmp"));
    const a3 = await analyzeCommand("cd /var/tmp && cat main.txt /etc/hostname", CWD);
    expect(a3.paths).not.toContain(canon("/var/tmp"));
  }, 15000);

  it("D20: accepted false-positive class — a slash-bearing non-path flags the base (documented cost)", async () => {
    // A jq path expression contains `/` but is not a file. The base is
    // flagged (over-prompt) — fires only when the base is outside the manual
    // bar, and the user typed the cd, so the named dir is not a surprise.
    const a = await analyzeCommand("cd /var/tmp && jq .a/b /tmp/halter-probe.json", CWD);
    expect(a.paths).toContain(canon("/var/tmp"));
  }, 15000);

  it("every pipeline stage resolves its operands under the tracked base (3.38.0 stage model)", async () => {
    // A pipeline shares one effective cwd, so a later stage's bare operand
    // lands in the re-based dir — stage 0's shape says nothing about it.
    // The round-6 reproducers (`cd /etc && true | cat passwd` and kin) were
    // auto-allowing because only stage 0 was scanned.
    for (const cmd of [
      "cd /var/tmp && true | cat main.txt",
      "cd /var/tmp && echo x | grep needle main.txt",
      "cd /var/tmp && true | head -n 5 main.txt",
      "cd /var/tmp && true | wc -l < main.txt",
      "cd /var/tmp && true | ls",
      "cd /var/tmp && true | jq .a/b",
    ]) {
      const a = await analyzeCommand(cmd, CWD);
      expect(a.paths, cmd).toContain(canon("/var/tmp"));
    }
  }, 15000);

  it("a resolvable target in one stage still suppresses a bare pattern in another", async () => {
    // D20's suppression is segment-wide on purpose: `needle` in a later
    // stage is a search term while the pipe names a real target.
    for (const cmd of [
      "cd /var/tmp && cat /etc/hostname | grep needle",
      "cd /var/tmp && rg needle /tmp/halter-probe.txt | wc -l",
    ]) {
      const a = await analyzeCommand(cmd, CWD);
      expect(a.paths, cmd).not.toContain("/var/tmp");
    }
  }, 15000);

  it("cd into a credential dir still prompts (raw-text scan is path-set independent)", async () => {
    expect((await d("cd $HOME/.ssh && ls")).kind).toBe("prompt");
    expect((await d("cd $HOME/.ssh")).kind).toBe("prompt");
  }, 15000);

  it("inner cd in a subshell lists the inner dir (previously flagged only via the cd target path)", async () => {
    expect((await d("(cd /var/tmp && ls)")).kind).toBe("prompt");
    expect((await d("(cd $D && ls)")).kind).toBe("prompt");
    expect((await d("(cd /tmp && ls)")).kind).toBe("auto-allow");
    expect((await d("(cd /nonexistent-dir-xyz && ls)")).kind).toBe("auto-allow");
  }, 15000);

  it("|| without a cd on the left keeps the tracked base (no over-flag of in-cwd bare names)", async () => {
    expect((await d("ls a || ls b 2>/dev/null")).kind).toBe("auto-allow");
    expect((await d("ls && cat a || echo ok && wc -l")).kind).toBe("auto-allow");
    expect((await d("cd /nonexistent-dir-xyz || cd /var/tmp && cat ./secret.txt")).kind).toBe("prompt");
  }, 15000);

});

describe("stale session-cwd resolutions drop out of post-cd segments (phantom pre-cwd outside-dir)", () => {
  const d = (cmd: string) => decide({ type: "bash", command: cmd, cwd: CWD }, createStore());
  const pathsOf = async (cmd: string): Promise<string[]> => {
    const dec = await d(cmd);
    expect(dec.kind).toBe("prompt");
    if (dec.kind !== "prompt") return [];
    return ((dec.promptData as BashPromptData).analysis?.paths) ?? [];
  };

  it("cd <dir> && cat ../x: the pre-cwd resolution is gone, only the base one remains", async () => {
    const paths = await pathsOf("cd /var/tmp && cat ../x.txt");
    expect(paths).toContain(canon("/var/x.txt"));
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("`..` / `../..` tokens after a cd no longer name the pre-cwd dirs (the user-reported shape)", async () => {
    const paths = await pathsOf(
      "cd /var/tmp && ls ../ ; cat ../../x.txt 2>/dev/null || cat ../x.txt 2>/dev/null",
    );
    expect(paths).toContain(canon("/var"));
    expect(paths).toContain(canon("/var/x.txt"));
    // stale: CWD/.. (the `../`) and $HOME/x.txt (the `../x.txt`) must be gone
    expect(paths).not.toContain(os.homedir());
    expect(paths).not.toContain(path.join(os.homedir(), "x.txt"));
  }, 15000);

  it("unknown base: the marker replaces the stale resolution", async () => {
    const paths = await pathsOf("cd $X && cat ../x.txt");
    expect(paths).toContain(`${UNKNOWN_CWD_MARKER}/../x.txt`);
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("a base===cwd twin keeps its session-cwd resolution (stale for one segment, legitimate for the other)", async () => {
    const paths = await pathsOf(`cd /var/tmp && cat ../x.txt; cd ${CWD} && cat ../x.txt`);
    expect(paths).toContain(path.resolve(CWD, "../x.txt")); // seg4's runtime location
    expect(paths).toContain(canon("/var/x.txt")); // seg2's runtime location
  }, 15000);

  it("redirect dot targets are stale-resolutions too (`cat < ../x`)", async () => {
    const paths = await pathsOf("cd /var/tmp && cat < ../x.txt");
    expect(paths).toContain(canon("/var/x.txt"));
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("pipe: `ls ../ | head` re-bases the first stage like the unglued form", async () => {
    const paths = await pathsOf("cd /var/tmp && ls ../ | head");
    expect(paths).toContain(canon("/var"));
    expect(paths).not.toContain(os.homedir());
  }, 15000);

  it("|| after a cd in the statement: branch cwd is unknown → marker, stale gone", async () => {
    const paths = await pathsOf("cd /var/tmp && false || cat ../x.txt");
    expect(paths).toContain(`${UNKNOWN_CWD_MARKER}/../x.txt`);
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("|| without a cd on the left keeps the threaded base (no over-freeze)", async () => {
    const paths = await pathsOf("cd /var/tmp && true; ls a || cat ../x.txt");
    expect(paths).toContain(canon("/var/x.txt"));
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("failed cd (&&): the base never moved — the session-cwd resolution is legitimate and stays", async () => {
    const paths = await pathsOf("cd /nonexistent-xyz && cat ../x.txt");
    expect(paths).toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("failed cd (;): the next segment runs in the session cwd too", async () => {
    const paths = await pathsOf("cd /nonexistent-xyz; cat ../x.txt");
    expect(paths).toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("no path above the root: `cd / && cat ../x` clamps at /", async () => {
    const paths = await pathsOf("cd / && cat ../x.txt");
    expect(paths).toContain("/x.txt");
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("chained cds thread through every hop", async () => {
    const paths = await pathsOf("cd /var && cd tmp && cat ../x.txt");
    expect(paths).toContain(canon("/var/x.txt"));
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("relative cd success: `..` lands back in the cwd — auto-allow, no phantom", async () => {
    fs.mkdirSync(path.join(CWD, "sub"));
    try {
      // Pre-fix this prompted on the $HOME/x.txt phantom; the real location
      // (cwd/x.txt) is in-cwd, so the fixed decision is auto-allow.
      expect((await d("cd sub && cat ../x.txt")).kind).toBe("auto-allow");
    } finally {
      fs.rmSync(path.join(CWD, "sub"), { recursive: true, force: true });
    }
  }, 15000);

  it("multipipe: the first stage re-bases (`cat ../a | head | tail`)", async () => {
    const paths = await pathsOf("cd /var/tmp && cat ../a.txt | head | tail");
    expect(paths).toContain(canon("/var/a.txt"));
    expect(paths).not.toContain(path.resolve(CWD, "../a.txt"));
  }, 15000);

  it("multipipe: a MIDDLE stage with a dot token re-bases too (all stages share the shell cwd)", async () => {
    const paths = await pathsOf("cd /var/tmp && cat a.txt | cat ../b.txt | tail");
    expect(paths).toContain(canon("/var/b.txt"));
    expect(paths).not.toContain(path.resolve(CWD, "../b.txt"));
  }, 15000);

  it("$PWD tokens re-base on the effective base ($PWD form never reached the parser)", async () => {
    const paths = await pathsOf("cd /var/tmp && cat $PWD/../x.txt");
    expect(paths).toContain(canon("/var/x.txt"));
  }, 15000);

  it("subshell: the inner cd re-bases the dot token; the stale session-cwd resolution drops", async () => {
    const paths = await pathsOf("(cd /var/tmp && cat ../x.txt)");
    expect(paths).toContain(canon("/var/x.txt"));
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);

  it("subshell + twin: the OUTER segment's session-cwd resolution stays (keep-guard across depths)", async () => {
    const paths = await pathsOf("cat ../x.txt; (cd /var/tmp && cat ../x.txt)");
    expect(paths).toContain(path.resolve(CWD, "../x.txt")); // seg1's runtime location
    expect(paths).toContain(canon("/var/x.txt")); // subshell's runtime location
  }, 15000);

  it("|| inside a subshell after the inner cd: local branch cwd is unknown → marker", async () => {
    const paths = await pathsOf("(cd /var/tmp && false || cat ../x.txt)");
    expect(paths).toContain(`${UNKNOWN_CWD_MARKER}/../x.txt`);
    expect(paths).not.toContain(path.resolve(CWD, "../x.txt"));
  }, 15000);
});

describe("relative PROGRAM words re-base with the cd (argv0 is an executed path)", () => {
  // parseCommand models a `./x` / `../x` command word as a path (the file it
  // executes). cwdDependentTokens used to scan operands only, so a post-cd
  // program stayed pinned to the session cwd: the prompt displayed a location
  // the command never touches, the "Always (paths)" grant pointed at a dir that
  // does not exist (a dead grant, so the prompt could not be won), and the
  // judge was shown the phantom path as evidence.
  const pathsOf = async (cmd: string): Promise<string[]> => {
    const dec = await decide({ type: "bash", command: cmd, cwd: CWD }, createStore());
    expect(dec.kind).toBe("prompt");
    if (dec.kind !== "prompt") return [];
    return ((dec.promptData as BashPromptData).analysis?.paths) ?? [];
  };

  it("cd <dir> && ../bin/tool names the runtime program, not <cwd>/../bin/tool", async () => {
    const paths = await pathsOf("cd /var/tmp && ../bin/tool --noEmit 2>&1 | head -20");
    expect(paths).toContain(canon("/var/bin/tool"));
    expect(paths).not.toContain(path.resolve(CWD, "../bin/tool"));
  }, 15000);

  it("cd <dir> && ./tool names the program under the cd target, not under the session cwd", async () => {
    const paths = await pathsOf("cd /var/tmp && ./tool");
    expect(paths).toContain(canon("/var/tmp/tool"));
    expect(paths).not.toContain(path.join(CWD, "tool"));
  }, 15000);

  it("a later pipeline stage's relative program re-bases too", async () => {
    const paths = await pathsOf("cd /var/tmp && ls | ../bin/grep x");
    expect(paths).toContain(canon("/var/bin/grep"));
    expect(paths).not.toContain(path.resolve(CWD, "../bin/grep"));
  }, 15000);

  it("without a cd the program stays under the session cwd (no threading to apply)", async () => {
    const a = await analyzeCommand("../bin/tool", CWD);
    expect(a.paths).toContain(path.resolve(CWD, "../bin/tool"));
  }, 15000);

  it("a QUALIFIED relative program re-bases too — every word the floor mints, not just ./ (round 7 D2)", async () => {
    // The G4 argv0 rule mints a qualified program word as a path (`bin/ls` is a
    // PATH operand, docs/dspa-redesign §6 item 4), so re-basing only the
    // `./`/`../` forms left those pinned to the session cwd: the 2026-11-13
    // round-7 ledger shows the prompt naming `<session cwd>/.venv/bin/python`
    // for a command that ran under a `cd` target — a location the command never
    // touches, shown as evidence and pointed at by a dead `Always (paths)` grant.
    fs.mkdirSync(path.join(CWD, "sub"), { recursive: true });
    for (const prog of ["bin/ls", ".venv/bin/python"]) {
      const paths = await pathsOf(`cd ${path.join(CWD, "sub")} && ${prog} -la`);
      expect(paths, prog).toContain(path.join(CWD, "sub", prog));
      expect(paths, prog).not.toContain(path.join(CWD, prog));
    }
  }, 15000);

  it("a symlinked relative program re-bases at its OWN path, not its target (D34)", async () => {
    // The re-base must keep the no-hop rule: following the link here would put
    // the payload folder in the prompt and in the `Always` grant, while the
    // name the operator ran stays under the `cd` target.
    const outside = fs.mkdtempSync(path.join(os.homedir(), ".halter-argv0-cd-"));
    try {
      fs.mkdirSync(path.join(outside, "bin"), { recursive: true });
      fs.writeFileSync(path.join(outside, "bin", "tool"), "#!/bin/sh\nexit 0\n");
      fs.mkdirSync(path.join(CWD, "sub"), { recursive: true });
      fs.symlinkSync(path.join(outside, "bin"), path.join(CWD, "sub", "bin"));
      const paths = await pathsOf(`cd ${path.join(CWD, "sub")} && bin/tool -la`);
      expect(paths).toContain(path.join(CWD, "sub", "bin", "tool"));
      expect(paths).not.toContain(path.join(outside, "bin", "tool"));
    } finally {
      fs.rmSync(path.join(CWD, "sub", "bin"), { force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  }, 15000);

  it("a bare program word stays unlocated (no separator: nothing to re-base)", async () => {
    // `ls` names no folder at all — the cwd-relative test is what separates it
    // from `bin/ls`, and the base-access rule owns the bare case. (Analyzed
    // directly: an in-cwd `cd` plus `ls` is a working-set command, so there is
    // no prompt to take the analysis from.)
    const a = await analyzeCommand(`cd ${path.join(CWD, "sub")} && ls -la`, CWD);
    expect(a.paths).not.toContain(path.join(CWD, "ls"));
    expect(a.paths).not.toContain(path.join(CWD, "sub", "ls"));
  }, 15000);
});

describe("isCwdRelativeWord: the words whose folder is the shell's cwd", () => {
  it("a relative word with a separator is cwd-dependent", () => {
    for (const w of ["bin/ls", ".venv/bin/python", "rel/x.sh", "./x", "../x/y", "a/../b"]) {
      expect(isCwdRelativeWord(w), w).toBe(true);
    }
  });

  it("an absolute, ~, bare-name or runtime-expansion word is not", () => {
    for (const w of ["/usr/bin/ls", "~/bin/x", "ls", "$B/x", "${B}/x", "-C", ""]) {
      expect(isCwdRelativeWord(w), w).toBe(false);
    }
  });
});

describe("$HOME expansion integration (P2)", () => {
  it("cat $HOME/<outside> prompts (resolves to the real home path)", async () => {
    const a = await analyzeCommand("cat $HOME/.halt-secret-probe.txt", CWD);
    expect(a.paths).toContain(path.join(HOME, ".halt-secret-probe.txt"));
    const d = await decide({ type: "bash", command: "cat $HOME/.halt-secret-probe.txt", cwd: CWD }, createStore());
    expect(d.kind).toBe("prompt");
  }, 15000);

  it("ls $HOME/.pi auto-allows (~/.pi is an allowed read dir — no over-flag)", async () => {
    const d = await decide({ type: "bash", command: "ls $HOME/.pi", cwd: CWD }, createStore());
    expect(d.kind).toBe("auto-allow");
  }, 15000);
});

describe("opaque variable expansions in path position", () => {
  it("cat $X prompts (computed path — marker outside every allowed dir)", async () => {
    const a = await analyzeCommand("cat $X", CWD);
    expect(a.paths).toContain(`${OPAQUE_VAR_DIR}/$X`);
    const d = await decide({ type: "bash", command: "cat $X", cwd: CWD }, createStore());
    expect(d.kind).toBe("prompt");
  }, 15000);

  it("X=/etc/shadow && cat $X prompts (same-command variable bypass)", async () => {
    const d = await decide({ type: "bash", command: "X=/etc/shadow && cat $X", cwd: CWD }, createStore());
    expect(d.kind).toBe("prompt");
  }, 15000);

  it("sort -o $X and redirect > $X prompt (write destinations)", async () => {
    const a1 = await analyzeCommand("sort -o $X in.txt", CWD);
    expect(a1.paths).toContain(`${OPAQUE_VAR_DIR}/$X`);
    const a2 = await analyzeCommand("echo hi > $X", CWD);
    expect(a2.paths).toContain(`${OPAQUE_VAR_DIR}/$X`);
    const d2 = await decide({ type: "bash", command: "echo hi > $X", cwd: CWD }, createStore());
    expect(d2.kind).toBe("prompt");
  }, 15000);

  it("flag-embedded opaque values prompt (-f=$X)", async () => {
    const d = await decide({ type: "bash", command: "head -f=$X in.txt", cwd: CWD }, createStore());
    const a = await analyzeCommand("head -f=$X in.txt", CWD);
    expect(a.paths.some(p => p.startsWith(OPAQUE_VAR_DIR))).toBe(true);
    expect(d.kind).toBe("prompt");
  }, 15000);

  it("$HOME stays closed-set (no marker, resolved normally)", async () => {
    const a = await analyzeCommand("cat $HOME/x.txt ${HOME}/y.txt", CWD);
    expect(a.paths.some(p => p.startsWith(OPAQUE_VAR_DIR))).toBe(false);
    expect(a.paths).toContain(path.join(HOME, "x.txt"));
    expect(a.paths).toContain(path.join(HOME, "y.txt"));
  }, 15000);
});

// ── Subshell cd scoping + loop cd $d threading (log-review findings) ──────
//
// A `( )` subshell runs in a child process: a cd inside it sets only the
// subshell's local base and must never persist into the outer scope. Inner
// segments are flat top-level segments (the parser recurses into the
// subshell), so the fix is a per-depth base stack keyed by
// BashSegment.subshellDepth. `cd $d` with d bound by a for loop threads the
// exact local base when the in-list resolves to ONE real directory.

describe("subshell cd scoping (inner cds never leak the outer base)", () => {
  let tmp: string;
  beforeAll(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "halter-subshell-"));
    fs.mkdirSync(path.join(tmp, "one"));
    fs.mkdirSync(path.join(tmp, "two"));
    fs.writeFileSync(path.join(tmp, "top.txt"), "x");
  });
  afterAll(() => {
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  const d = (cmd: string) => decide({ type: "bash", command: cmd, cwd: tmp }, createStore());

  it("unit: depth stack scopes bases per subshell", () => {
    const sub = (text: string, depth = 1, precedingOp?: string): BashSegment =>
      ({ text, ops: [], hasSubshell: false, subshellDepth: depth, precedingOp });
    // `(cd /var && ls); pwd` — the inner cd must not change the outer base
    expect(trackEffectiveCwd([sub("cd /var"), sub("ls", 1, "&&"), sub("pwd", 0, ";")], BASE))
      .toEqual([BASE, canon("/var"), BASE]);
    // nested: `( (cd /var && true); true ); ls` — two levels, both restore
    expect(trackEffectiveCwd([sub("cd /var", 2), sub("true", 2, "&&"), sub("true", 1), sub("ls", 0, ";")], BASE))
      .toEqual([BASE, canon("/var"), BASE, BASE]);
    // an inner cd $VAR freezes only the inner depth
    // an inner (subshell) cd $VAR freezes only the inner depth
    expect(trackEffectiveCwd([sub("cd $D", 1), sub("ls", 1, "&&"), sub("pwd", 0, ";")], BASE)).toEqual([BASE, null, BASE]);
  });

  it("literal cd in a subshell does not leak into the outer base", async () => {
    expect((await d("(cd one && true); cat top.txt")).kind).toBe("auto-allow");
  }, 15000);

  it("loop subshell cd $d (variable) does not poison the outer base", async () => {
    expect((await d("for d in one; do (cd $d && true); done; cat top.txt")).kind).toBe("auto-allow");
  }, 15000);

  it("nested subshells: outer base intact after both", async () => {
    expect((await d("( (cd one && true); true ); cat top.txt")).kind).toBe("auto-allow");
  }, 15000);

  it("inner cd to an outside dir is still flagged via the local base", async () => {
    const r = await d("(cd /etc && ls)");
    expect(r.kind).toBe("prompt");
    if (r.kind === "prompt") expect((r.promptData as BashPromptData).outsideDirs).toContain(canon("/etc"));
  }, 15000);
});

describe("loop cd $d base threading (single-candidate only, fail-closed otherwise)", () => {
  let tmp: string;
  beforeAll(() => {
    tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "halter-loopcd-")));
    fs.mkdirSync(path.join(tmp, "one"));
    fs.mkdirSync(path.join(tmp, "two"));
    fs.writeFileSync(path.join(tmp, "top.txt"), "x");
  });
  afterAll(() => {
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  const d = (cmd: string) => decide({ type: "bash", command: cmd, cwd: tmp }, createStore());

  it("single-candidate in-list threads the exact local base (inner read auto-allow)", async () => {
    expect((await d("for d in one; do (cd $d && cat top.txt); done")).kind).toBe("auto-allow");
    expect((await d("for d in one one; do (cd $d && cat top.txt); done")).kind).toBe("auto-allow"); // dupes dedupe to one
  }, 15000);

  it("mixed existing/missing in-list: missing values drop, single survivor threads", async () => {
    expect((await d("for d in one no-such-dir-xyz; do (cd $d && cat top.txt); done")).kind).toBe("auto-allow");
  }, 15000);

  it("multi-candidate in-list stays fail-closed (unknown local base)", async () => {
    expect((await d("for d in one two; do (cd $d && cat top.txt); done")).kind).toBe("prompt");
  }, 15000);

  it("all-missing in-list: cd always fails → inner runs under the outer base", async () => {
    expect((await d("for d in no-such-a no-such-b; do (cd $d && cat top.txt); done")).kind).toBe("auto-allow");
  }, 15000);

  it("non-literal in-list (expansion) stays fail-closed", async () => {
    expect((await d("for d in $(echo one); do (cd $d && cat top.txt); done")).kind).toBe("prompt");
  }, 15000);

  it("single outside in-list dir: known local base → outside prompt (not unknown)", async () => {
    const r = await d("for d in /etc; do (cd $d && ls); done");
    expect(r.kind).toBe("prompt");
    if (r.kind === "prompt") expect((r.promptData as BashPromptData).outsideDirs).toContain(canon("/etc"));
  }, 15000);

  it("cd $d outside a loop (no binding) is unchanged: unknown base", async () => {
    const r = await d("cd $one && cat top.txt");
    expect(r.kind).toBe("prompt");
  }, 15000);
});

describe("compound-body chain boundaries (over-freeze fix: for/if/case bodies)", () => {
  let tmp: string;
  beforeAll(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "halter-compbody-"));
    fs.mkdirSync(path.join(tmp, "one"));
    fs.writeFileSync(path.join(tmp, "top.txt"), "x");
  });
  afterAll(() => {
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  const d = (cmd: string) => decide({ type: "bash", command: cmd, cwd: tmp }, createStore());

  it("parser: the body || after a segmentless test keeps the chain-start op (the unresolved.jsonl case)", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p = await parseCommand('cd /var/tmp && for d in x; do [ -d "$d" ] || continue; echo "$d"; done', tmp);
    expect(p.segments.map(s => s.precedingOp)).toEqual([undefined, ";", ";"]);
  }, 15000);

  it("parser: && -chained if body — the condition starts a fresh chain (op ';' not '&&')", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    // segments: cd, true (condition), echo a, echo b
    const p = await parseCommand('cd /var/tmp && if true; then echo a || echo b; fi', tmp);
    expect(p.segments.map(s => s.precedingOp)).toEqual([undefined, ";", ";", "||"]);
  }, 15000);

  it("the log case: cd && for + [ -d ] || keep the threaded base (no spurious unresolved-cwd)", async () => {
    // The exact log command (parser-level) + an allowlisted-segment variant
    // (decide-level: `continue` itself needs a learned signature — a separate
    // layer, not the threading).
    const a = await analyzeCommand('cd one && for d in x; do [ -d "$d" ] || continue; cat top.txt; done', tmp);
    expect(a.paths).not.toContain(UNKNOWN_CWD_MARKER);
    expect(a.paths).toContain(canon(path.join(tmp, "one"))); // base access under the threaded base
    expect(a.prompt.unresolved).toEqual([]);
    expect((await d('cd one && for d in x; do [ -d "$d" ] || echo skip; cat top.txt; done')).kind).toBe("auto-allow");
  }, 15000);

  it("&& -chained if body with || in the then-branch keeps the threaded base", async () => {
    expect((await d('cd one && if true; then ls || cat top.txt; fi')).kind).toBe("auto-allow");
  }, 15000);

  it("newline for-body (no ; operator nodes at all) with || keeps the base", async () => {
    expect((await d("cd one\nfor d in x; do ls || cat top.txt; done")).kind).toBe("auto-allow");
  }, 15000);

  it("case-item body: ) starts the chain — || inside the item keeps the base", async () => {
    expect((await d('cd one && case x in a) ls || cat top.txt;; esac')).kind).toBe("auto-allow");
  }, 15000);

  it("a REAL branch dependency inside a body still freezes (cd might fail → unknown base)", async () => {
    // cd /var/tmp can fail at runtime → cat runs under the outer base; it can
    // succeed → cat never runs. Branch-dependent: the marker must survive.
    const a = await analyzeCommand('cd one; for d in x; do (cd /var/tmp || cat top.txt); done', tmp);
    expect(a.paths).toContain(UNKNOWN_CWD_MARKER);
    expect((await d('cd one; for d in x; do (cd /var/tmp || cat top.txt); done')).kind).toBe("prompt");
  }, 15000);

  it("parser: conditional branch bodies carry conditionalBranch (conditions and loop bodies do not)", async () => {
    const { parseCommand } = await import("../analysis/bash-parser");
    const p1 = await parseCommand('case x in a) cd /var/tmp;; b) cd /tmp;; esac', tmp);
    expect(p1.segments.map(s => s.conditionalBranch)).toEqual([true, true]);
    const p2 = await parseCommand('if true; then cd /var/tmp; else cd /tmp; fi', tmp);
    expect(p2.segments.map(s => s.conditionalBranch)).toEqual([undefined, true, true]); // condition untagged
    const p3 = await parseCommand('if a; then cd /var/tmp; elif b; then cd /tmp; fi', tmp);
    expect(p3.segments.map(s => s.conditionalBranch)).toEqual([undefined, true, undefined, true]); // elif body tagged
    const p4 = await parseCommand('for i in 1; do cd /tmp; done', tmp);
    expect(p4.segments.map(s => s.conditionalBranch)).toEqual([undefined]); // loop bodies are not branches
  }, 15000);

  it("two distinct branch cds freeze the post-compound base (case divergence)", async () => {
    // The runtime cwd after the case is /var/tmp OR /tmp (item dispatch) —
    // last-wins threading (/tmp) would under-flag the /var/tmp branch.
    const a = await analyzeCommand('case x in a) cd /var/tmp;; b) cd /tmp;; esac; ls', tmp);
    expect(a.paths).toContain(UNKNOWN_CWD_MARKER);
    expect((await d('case x in a) cd /var/tmp;; b) cd /tmp;; esac; ls')).kind).toBe("prompt");
  }, 15000);

  it("if/else with a cd in each branch freezes the same way", async () => {
    expect((await d('if true; then cd /var/tmp; else cd /tmp; fi; ls')).kind).toBe("prompt");
  }, 15000);

  it("a single-branch cd keeps its base (the common if-[ -d ]-then-cd pattern)", async () => {
    expect((await d('if [ -d one ]; then cd one; fi; cat top.txt')).kind).toBe("auto-allow");
  }, 15000);

  it("the same target in both branches keeps the base", async () => {
    expect((await d('if true; then cd /tmp; else cd /tmp; fi; ls')).kind).toBe("auto-allow");
  }, 15000);

  it("a definite cd after the compound clears the branch uncertainty", async () => {
    expect((await d('if true; then cd /var/tmp; fi; cd /tmp; ls')).kind).toBe("auto-allow");
  }, 15000);

  it("a branch cd never recovers an unknown base (the branch may not have run)", async () => {
    // Runtime cwd after the if: $D (branch not run) or /tmp (branch run).
    // Threading /tmp would resolve ls against /tmp — an unflagged access to
    // wherever $D points. Control without the branch: same prompt.
    expect((await d('cd $D; cat y')).kind).toBe("prompt");
    expect((await d('cd $D; if [ -f x ]; then cd /tmp; fi; cat y')).kind).toBe("prompt");
    // Definite cd still recovers an unknown base (the branch cd didn't touch it).
    expect((await d('cd $D; if [ -f x ]; then cd /var/tmp; fi; cd /tmp; ls')).kind).toBe("auto-allow");
  }, 15000);

  it("trackEffectiveCwd: a branch cd threads over a known base, not an unknown one", () => {
    const branch = (text: string): BashSegment => ({ ...seg(text), conditionalBranch: true });
    // Known pre-cd base: the branch target threads (the other possibility is the in-bar base).
    expect(trackEffectiveCwd([seg("cd /tmp"), branch("cd /var/tmp"), seg("ls")], BASE)).toEqual([BASE, canon("/tmp"), canon("/var/tmp")]);
    // Unknown pre-cd base: the branch target is only ONE runtime cwd — stays unknown.
    expect(trackEffectiveCwd([seg("cd $D"), branch("cd /tmp"), seg("ls")], BASE)).toEqual([BASE, null, null]);
  });
});

describe("unknown-cwd marker hygiene (log-review display FPs)", () => {
  it("marker keeps its prefix for ..-relative tokens (no path.join normalization)", () => {
    expect(rr(seg("cat ../node_modules/x"), null))
      .toEqual([`${UNKNOWN_CWD_MARKER}/../node_modules/x`]);
  });

  it("fd-dup (2>&1) is not misread as a bare-name redirect target", async () => {
    const a = await analyzeCommand("cd $D && cat 2>&1", CWD);
    expect(a.paths).not.toContain(UNKNOWN_CWD_MARKER);
  }, 15000);

  it("marker paths display as the marker, not their dirname (e.g. '.')", async () => {
    // A marker location keeps its marker as the display dir: dirname would
    // degrade it to `.`. Records, not bare strings, are the input now.
    expect(await dirsOfLocations([
      pathWord("../node_modules/x", [`${UNKNOWN_CWD_MARKER}/../node_modules/x`]),
      pathWord("x", [UNKNOWN_CWD_MARKER]),
    ])).toEqual([UNKNOWN_CWD_MARKER]);
  }, 15000);
});

// ── baseWriteAccess (D18 — the write-mode twin of baseAccessPath) ──
//
// baseAccessPath models "operates on the base" as an undifferentiated touch
// (read bar). A segment that WRITES its base — a bare output redirect or
// opaque inline code (heredoc / -c / -e) — faces the WRITE bar instead
// (2026-09-12 incident: heredoc python rewrote a file under a read-allowed,
// non-write-granted base and the floor passed it).

describe("baseWriteAccess (D18)", () => {
  it("bare output-redirect targets are base writes", () => {
    for (const t of [
      "echo hi > f",
      "echo hi >> f",
      "echo hi >f",
      "echo hi 2> f",
      "cmd > f",
      "F=1 echo hi > f",
      // The write lands in the base in ANY stage of the pipe (3.38.0).
      "echo x | wc -l > f",
      "cat x | sed 's/a/b/' > f",
      "true | tee f",
    ]) {
      expect(baseWriteAccess(seg(t)), t).toBe(true);
    }
  });

  it("resolvable targets and fd references are not base writes", () => {
    for (const t of [
      "cmd > /abs/f",
      "echo hi > /dev/null",
      "echo hi > ./f",
      "echo hi 2>&1",
      "echo hi > &1",
      "cmd >&1",
      "echo x | wc -l > /abs/f",
      "cat f | grep needle",
    ]) {
      expect(baseWriteAccess(seg(t)), t).toBe(false);
    }
  });

  it("input redirects read the base, not write it", () => {
    expect(baseWriteAccess(seg("cat < f"))).toBe(false);
    expect(baseWriteAccess(seg("cat <f"))).toBe(false);
  });

  it("git's verb is its SUBCOMMAND: a working-tree rewrite writes the base (round 7 D3)", () => {
    // `cd repo && git apply p.patch` reads a patch and rewrites the repository
    // under the base, and git is absent from the write-verb table because its
    // operands are revisions — so the subcommand decides (config/bash-patterns,
    // gitOperandRoles). Without this the command named no write at all.
    // `init` joins: what it creates is the base itself (`git init`), or the
    // folder it names as an operand — and then the operand carries the write.
    // The whole mutating family joins (2026-11-29): the base was the only
    // location `cd repo && git checkout -- .` could have named, and the read-only
    // verbs below stayed out because a reporting verb writes nothing.
    for (const t of [
      "git apply p.patch",
      "git am mailbox/*.mbox",
      "git apply --index -p2 rel/p.patch",
      "git init",
      "git init sub",
      "git checkout -- .",
      "git checkout main",
      "git restore .",
      "git switch -c x",
      "git clean -fd",
      "git reset --hard",
      "git stash drop",
      "git stash",
      "git gc --prune=now",
      "git branch -D x",
      "git worktree remove /tmp/wt",
      "git rm -r dir",
      "git commit -m msg",
      "git -c user.name=x commit",
      "git clone https://x/y.git",
    ]) {
      expect(baseWriteAccess(seg(t)), t).toBe(true);
    }
    for (const t of [
      "git status",
      "git log origin/main..HEAD",
      "git diff HEAD~2",
      // The reporting forms of a mutating verb: `git stash list` destroys nothing.
      "git stash list",
      "git branch",
      "git branch -a",
      "git worktree list",
      "git remote show origin",
      "git reflog",
      "git clean -n",
      "git commit --dry-run",
      "git config --get user.name",
      // The repository is named by a flag, so the operand mint covers that one;
      // the base stays untouched — the command never runs in it.
      "git -C /repo status",
      "git -C /repo apply p.patch",
      "git -C /repo checkout -- .",
      // An operand of its own: that folder is the write, not the base.
      "git init /etc/foo",
      "git clone https://x/y.git /out/y",
    ]) {
      expect(baseWriteAccess(seg(t)), t).toBe(false);
    }
  });

  it("the same git subcommands touch their base — the half that reaches a prompt", () => {
    // baseWriteAccess is consulted by the /dspa floor, and the floor only runs
    // on a command the manual layer already prompted (gate/gate.ts). So the
    // read-bar twin below is what makes the question reachable at all: without
    // it, `cd /etc && git init` auto-allowed in manual and the floor's proxy
    // never saw the command (measured 2026-12-28).
    expect(baseAccessPath(seg("git init"), "/etc")).toBe("/etc");
    expect(baseAccessPath(seg("git apply p.patch"), "/etc")).toBe("/etc");
    expect(baseAccessPath(seg("git am mailbox"), "/etc")).toBe("/etc");
    expect(baseAccessPath(seg("git init sub"), "/etc")).toBe("/etc");
    expect(baseAccessPath(seg("git checkout -- ."), "/etc")).toBe("/etc");
    expect(baseAccessPath(seg("git stash drop"), "/etc")).toBe("/etc");
    for (const t of [
      "git status",
      "git log --oneline",
      "git diff HEAD~2",
      "git stash list",
      "git branch -a",
      "git -C /repo status",
      "git -C /repo apply p.patch",
      "git init /etc/foo",
    ]) {
      expect(baseAccessPath(seg(t), "/etc"), t).toBeNull();
    }
  });

  it("end to end: git's base write reaches the operator, its reads do not", async () => {
    // A repository the shell walked into has no token to name, so this is the
    // shape where the whole location model was invisible to the prompt: the
    // floor's write proxy existed, but a manual auto-allow never consults it.
    const repo = fs.realpathSync(fs.mkdtempSync(path.join(HOME, ".halter-gitbase-")));
    try {
      const ask = async (command: string) =>
        decide({ type: "bash", command, cwd: BASE } as never, createStore());
      for (const c of [
        `cd ${repo} && git init`,
        `cd ${repo} && git apply rel.patch`,
        // 2026-11-29: these named no location at all, so nothing prompted and
        // the /dspa floor had an empty write set to weigh.
        `cd ${repo} && git checkout -- .`,
        `cd ${repo} && git stash drop`,
      ]) {
        const d = await ask(c);
        expect(d.kind, c).toBe("prompt");
      }
      for (const c of [
        `cd ${repo} && git status`,
        `cd ${repo} && git log --oneline`,
        `cd ${repo} && git diff HEAD~2`,
        // The reporting forms of mutating verbs stay auto-allowed: a bar that
        // stopped `git stash list` would be pricing the verb's name, not its
        // effect.
        `cd ${repo} && git stash list`,
        `cd ${repo} && git branch -a`,
      ]) {
        const d = await ask(c);
        expect(d.kind, c).toBe("auto-allow");
      }
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it("opaque inline code (heredoc / -c / -e) is a base write", () => {
    expect(baseWriteAccess(seg("python3 - <<'EOF'", ["<<"]))).toBe(true);
    expect(baseWriteAccess(seg("python3 <<'EOF'", ["<<"]))).toBe(true);
    expect(baseWriteAccess(seg("python3 -c 'x'"))).toBe(true);
    expect(baseWriteAccess(seg("perl -e 'x'"))).toBe(true);
    expect(baseWriteAccess(seg("node -e 'x'"))).toBe(true);
    expect(baseWriteAccess(seg("sh -c 'x'"))).toBe(true);
    // An interpreter in a later stage runs its code under the base too.
    expect(baseWriteAccess(seg("cat x | python3 -c 'x'"))).toBe(true);
    // Conservative: a heredoc is present even next to a path-qualified
    // script arg — the code may still touch the base.
    expect(baseWriteAccess(seg("python3 /abs/s.py <<'EOF'", ["<<"]))).toBe(true);
  });

  it("plain commands, file scripts, and non-interpreters are not base writes", () => {
    for (const t of [
      "ls",
      "grep pat f",
      "python3 script.py",
      "python3 /abs/s.py",
      // (cat f | tee g — D21: a write verb in a later pipeline stage now
      // counts; see test/d21-write-verbs.test.ts)
    ]) {
      expect(baseWriteAccess(seg(t)), t).toBe(false);
    }
  });

  it("subshells are not modeled here (baseAccessPath flags their base for the read bar)", () => {
    expect(baseWriteAccess(seg("(cd x && echo hi > f)", [], true))).toBe(false);
  });
});

describe("2026-10-24 ledger rows end to end (redirect-carrying cd, git revspec)", () => {
  const deep = () => fs.mkdirSync(path.join(CWD, "sub", "deep"), { recursive: true });

  it("cd <dir> 2>/dev/null threads — ../../x reads under the new base, not above $HOME", async () => {
    deep();
    const a = await analyzeCommand(`cd ${CWD}/sub/deep 2>/dev/null; grep -rn x ../../x.txt | head -5`, CWD);
    expect(a.paths).toContain(path.join(CWD, "x.txt"));
    expect(a.paths).not.toContain(path.resolve(CWD, "..", "..", "x.txt"));
  }, 15000);

  it("a git revspec after a cd names no location (no fake <base>/origin outside-dir)", async () => {
    deep();
    const a = await analyzeCommand(`cd ${CWD}/sub && git rev-list --count origin/main..HEAD`, CWD);
    expect(a.paths).toEqual([]);
  }, 15000);

  it("a slash-bearing quoted label after a cd names no location", async () => {
    deep();
    const a = await analyzeCommand(`cd ${CWD}/sub && echo "=== ahead/behind (local..origin/main) ==="`, CWD);
    expect(a.paths).toEqual([]);
  }, 15000);

  it("a real `..` segment after a cd still re-bases (the tightening leaves no blind spot)", async () => {
    deep();
    const a = await analyzeCommand(`cd ${CWD}/sub/deep && cat other/../x.txt; ls ..`, CWD);
    expect(a.paths).toContain(path.join(CWD, "sub", "deep", "x.txt"));
    expect(a.paths).toContain(path.join(CWD, "sub"));
  }, 15000);
});

// ── A cd whose target is a symlink: the base is the directory it points at ──

describe("a cd through a symlink re-bases to the real directory", () => {
  // The hole this closes: with `link → out`, `cd ./link && cat ./passwd` opened
  // a file OUTSIDE the session cwd while every consumer of the analysis — the
  // read bar, the outside set, the prompt's `outside …` line — saw a path
  // *under* it. Base, location and bar have to name one place, so
  // `resolveCdTarget` answers with the target the disk gives (3.56.0).
  let root: string;
  let out: string;
  beforeAll(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(HOME, ".halter-cdl-")));
    out = fs.realpathSync(fs.mkdtempSync(path.join(HOME, ".halter-cdlout-")));
    fs.mkdirSync(path.join(out, "sub"));
    fs.writeFileSync(path.join(out, "passwd"), "x");
    fs.writeFileSync(path.join(out, "sub", "f"), "x");
    fs.symlinkSync(out, path.join(root, "link"));
  });
  afterAll(() => {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(out, { recursive: true, force: true });
  });

  it("a relative cd names the real path, and the read is outside the cwd", async () => {
    const a = await analyzeCommand("cd ./link && cat ./passwd", root);
    const target = path.join(out, "passwd");
    expect(a.effectiveCwds[a.effectiveCwds.length - 1]).toBe(out);
    expect(a.paths).toEqual([target]);
    expect(getOutsideCwdPaths(a.paths, root)).toEqual([target]);
  }, 15000);

  it("an absolute cd names it too, and a later relative cd rides the real base", async () => {
    const a = await analyzeCommand(`cd ${path.join(root, "link")} && cd sub && cat ./f`, root);
    const target = path.join(out, "sub", "f");
    expect(a.effectiveCwds[a.effectiveCwds.length - 1]).toBe(path.join(out, "sub"));
    expect(a.paths).toEqual([target]);
    expect(getOutsideCwdPaths(a.paths, root)).toEqual([target]);
  }, 15000);

  it("a session cwd that is a symlink is the base in its real spelling", async () => {
    // `trackEffectiveCwd` seeds the base list and `analyzeCommand` compares each
    // segment's base against that seed. Seeded with the link's spelling, every
    // location came back in that spelling too — not the real-disk form every bar
    // and every grant is stored in, so an already-allowed file stopped again.
    fs.symlinkSync(out, path.join(root, "cwdlink"));
    const a = await analyzeCommand("cat ./passwd", path.join(root, "cwdlink"));
    expect(a.effectiveCwds[0]).toBe(out);
    expect(a.paths).toEqual([path.join(out, "passwd")]);
  }, 15000);

  it("a cd that cannot succeed keeps the base, and the read stays under it", async () => {
    const a = await analyzeCommand("cd ./nope && cat ./passwd", root);
    expect(a.effectiveCwds[a.effectiveCwds.length - 1]).toBe(root);
    expect(a.paths).toEqual([path.join(root, "passwd")]);
    expect(getOutsideCwdPaths(a.paths, root)).toEqual([]);
  }, 15000);
});
