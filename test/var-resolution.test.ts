/**
 * Variable resolution: cwd-local substitution classification, assignment
 * dataflow binding, loop in-list classification (bare / cwd-local / pinned /
 * opaque), and worst-case candidate resolution — the replacement for the old
 * `<unresolved-var>` marker (2026-09-21 hardening).
 */
import path from "node:path";
import os from "node:os";
import fs from "node:fs";
import { describe, expect, it, beforeAll, afterAll } from "vitest";
import { parseCommand } from "../analysis/bash-parser";
import { resolveOpaqueRefs } from "../analysis/var-resolution";
import { trackEffectiveCwd } from "../analysis/cwd-tracking";
import { isCwdLocalSubstitution, isCwdLocalWord } from "../analysis/cwd-local";
import {decide} from "../decide/engine";
import { createStore } from "../gate/store";
import { canon } from "./canon";

const CWD = "/Users/u/project";
const home = os.homedir();
const sessionCwd = path.join(home, "Projects");

/** Strict base predicate: only the session cwd counts as inside. */
const strictInside = (p: string) => p === CWD || p.startsWith(CWD + "/");

/** Parse + resolve with the strict base predicate (deterministic, no config). */
async function resolve(cmd: string) {
  const p = await parseCommand(cmd, CWD);
  return resolveOpaqueRefs(
    p.opaque,
    p.segments,
    trackEffectiveCwd(p.segments, CWD),
    p.assignments,
    CWD,
    strictInside,
    p.unsets,
  );
}

describe("isCwdLocalSubstitution", () => {
  const accepted = [
    "find .",
    "find . -name '*.ts'",
    "find . -maxdepth 2 -type f",
    "find . | head",
    "find . -name x | head -5",
    "find . -name x | head -n 5",
    "find . | sort -r",
    "find . -name x | uniq -c",
    "find . | xargs grep -l pat",
    "find . -name x | xargs grep -l -e pat",
    "grep -l pat config/",
    "grep -rln 'export function expandTilde' config/ analysis/ | head -1",
    "grep -rl pat . | sort -u",
    "grep -l 'a b' config/ | head -1",
    "grep -l \"pat\" dir",
    "grep --include=x -l pat dir",
    "grep -rln 'pat' --include=\"*.ts\" . | head -1",
    "grep -rln \"type A\\|interface B\" --include=\"*.ts\" . | head -1",
    "grep -rln \"name: \\\"sr\\\"\\|name: 'sr2'\" *.ts",
    "grep -l 'a|b' dir",
  ];
  const rejected = [
    "find /abs",
    "find ..",
    "find ../x",
    "find ./*",
    "find . -exec ls {} \\;",
    "find . -ok sh -c 'ls {}' \\;",
    "find . | awk '{print $1}'",
    "find . | sed s/a/b/",
    "find . | wc -l",
    "find . | sort 5",
    "find . | grep -l pat",
    "find . | xargs grep pat",
    "find . | xargs grep -l p1 p2",
    "find . ; echo hi",
    "find . & ls",
    "find $x",
    "find . -name \"$x\"",
    "ls .",
    "grep -l pat",
    "grep -l pat /abs",
    "grep -l pat ..",
    "grep pat dir",
    "grep -el pat dir",
    "grep -f /p dir",
    "grep --include x -l pat dir",
    "grep -l pat --include x dir",
    "grep -l \"pat dir",
    "grep -l pat dir | wc -l",
    "grep -l 'a b' '/etc x'",
    "grep -l pat - | head -1",
    "",
  ];

  for (const s of accepted) {
    it(`accepts: ${s}`, () => expect(isCwdLocalSubstitution(s)).toBe(true));
  }
  for (const s of rejected) {
    it(`rejects: ${s || "(empty)"}`, () => expect(isCwdLocalSubstitution(s)).toBe(false));
  }
});

describe("isCwdLocalWord", () => {
  it("accepts a whole-word substitution", () => expect(isCwdLocalWord("$(find .)")).toBe(true));
  it("accepts single-quoted", () => expect(isCwdLocalWord("'$(find .)'")).toBe(true));
  it("rejects double-quoted (runtime expansion)", () => expect(isCwdLocalWord('"$(find .)"')).toBe(false));
  it("rejects literal glue", () => expect(isCwdLocalWord("$(find .) extra")).toBe(false));
  it("rejects a second command", () => expect(isCwdLocalWord("$(find . ; echo hi)")).toBe(false));
  it("rejects escaping find", () => expect(isCwdLocalWord("$(find ..)")).toBe(false));
  it("rejects a plain var", () => expect(isCwdLocalWord("$x")).toBe(false));
  it("rejects absolute find", () => expect(isCwdLocalWord("$(find /)")).toBe(false));
});

describe("assignment binding", () => {
  it("relative value resolves under the segment base → inside", async () => {
    const r = await resolve('f=./x.jsonl; cat "$f"');
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });

  it("absolute value resolves to the concrete outside path", async () => {
    const r = await resolve("f=/etc/passwd; cat \"$f\"");
    expect(r.paths).toEqual([canon("/etc/passwd")]);
    expect(r.unresolved).toEqual([]);
  });

  it("a glued expansion binds the REAL name (the ledger token read as $dCHANGELOG)", async () => {
    // Bash concatenates the value with the literal — the concrete name the
    // shell opens, named instead of a sentinel.
    const r = await resolve('d=/etc && cat "$d"passwd/x');
    expect(r.paths).toEqual(["/etcpasswd/x"]);
    expect(r.unresolved).toEqual([]);
  });

  it("unbound ref stays a sentinel (reason var)", async () => {
    const r = await resolve("f=$g; cat $f");
    expect(r.paths).toEqual([]);
    expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
    expect(r.unresolved[0].reason).toBe("var");
  });

  it("a token used N times yields ONE sentinel (not N identical rows)", async () => {
    // The shape that grew unresolved.jsonl: long scripts reference the same
    // token in several args.
    const r = await resolve('f=$g; echo "$f" && grep -n x "$f" | head -4 && sed -n "$f" file');
    expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
  });

  it("a reassigned ref takes the LAST write — an earlier one is dead (4.5.0)", async () => {
    const r = await resolve("f=a; f=b; cat $f");
    expect(r.unresolved).toEqual([]);
    expect(r.paths).toEqual([]); // b is relative → inside the base
  });

  it("a write that may not run is a second value, never the value", async () => {
    // Both branches are possible reads: the outside one must be named.
    const branch = await resolve("f=a; if x; then f=/etc/y; fi; cat $f");
    expect(branch.paths).toEqual([canon("/etc/y")]);
    expect(branch.unresolved).toEqual([]);
    // With no unconditional write at all the name may be UNSET — and an unset
    // expansion builds a location out of nothing, which is not a location.
    const onlyBranch = await resolve("if x; then f=/etc/y; fi; cat $f");
    expect(onlyBranch.unresolved.map((u) => u.token)).toEqual(["$f"]);
    const andTail = await resolve("test -f x && f=/etc/y; cat $f");
    expect(andTail.unresolved.map((u) => u.token)).toEqual(["$f"]);
    // A loop body of nothing but assignments emits no segment, so the two
    // writes share one `at` index — document order, not the index, decides.
    const loop = await resolve("f=/tmp; for i in 1; do f=/etc; done; cat $f/passwd");
    expect(loop.paths.sort()).toEqual([canon("/etc/passwd"), canon("/tmp/passwd")].sort());
    expect(loop.unresolved).toEqual([]);
  });

  it("subshell-local assignment does not leak to the parent", async () => {
    const r = await resolve("(f=/etc/x; cat $f); cat $f");
    // The inner occurrence resolves to the concrete path, the outer one is
    // unbound — and the list is per token, not per occurrence (a grant/
    // confirmation for "$f" covers both, and the ledger/prompt must not
    // repeat the identical row).
    expect(r.paths).toEqual([canon("/etc/x")]);
    expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
  });

  it("a sibling subshell never inherits another subshell's write", async () => {
    // The pre-4.5.0 rule bounded by subshell DEPTH, which merged the two runs
    // and answered `$f` with a value never set in this subshell.
    const r = await resolve("( f=/etc/x ); ( cat $f )");
    expect(r.paths).toEqual([]);
    expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
  });

  it("subshell inherits the parent assignment", async () => {
    const r = await resolve("f=/etc/x; (cat $f)");
    expect(r.paths).toEqual([canon("/etc/x")]);
    expect(r.unresolved).toEqual([]);
  });

  it("export form binds (declaration_command)", async () => {
    const r = await resolve("export f=/etc/x; cat $f");
    expect(r.paths).toEqual([canon("/etc/x")]);
  });

  it("export form with a relative value resolves inside", async () => {
    const r = await resolve("export f=./x; cat $f");
    expect(r.paths).toEqual([]);
  });

  it("a bare `export f` re-exports the earlier assignment", async () => {
    const r = await resolve("f=/etc/x; export f; cat $f");
    expect(r.paths).toEqual([canon("/etc/x")]);
  });

  it("an exec form in the value stays opaque", async () => {
    const r = await resolve('f=$(find . -exec ls {} \\;); cat $f');
    expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
  });

  it("a cwd-local find value resolves against the base", async () => {
    const r = await resolve('f=$(find . -name \'*.log\' | head); cat "$f"');
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });

  it("a cwd-local find value after a cd resolves against the cd base", async () => {
    const r = await resolve('f=$(find . -name \'*.log\' | head); cd /etc && cat "$f"');
    expect(r.paths).toEqual([canon("/etc")]);
  });

  it("a default chain resolves through the unbound vars", async () => {
    const r = await resolve('d=${PI_TMUX_SOCKET_DIR:-${TMPDIR:-/tmp}/sockets}; mkdir -p "$d"');
    expect(r.paths).toEqual([canon("/tmp/sockets")]);
  });

  it("an env prefix does not bind (command child, not statement position)", async () => {
    const r = await resolve('f=/etc/x cat $f');
    expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
  });

  it("a backgrounded assignment does not bind", async () => {
    const r = await resolve("f=/etc/x & cat $f");
    expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
  });

  it("a ref after a later reassignment sees only the earlier value", async () => {
    const r = await resolve("f=/etc/x; cat $f; f=./y");
    expect(r.paths).toEqual([canon("/etc/x")]);
  });
});

describe("loop in-list classification (decide level, session cwd)", () => {
  it("bare in-list with a cd outside cwd → prompt (the <unresolved-cwd> hole, closed)", async () => {
    const d = await decide({ type: "bash", command: "cd /etc && for f in a b; do cat $f; done", cwd: sessionCwd }, createStore());
    expect(d.kind).toBe("prompt");
  });

  it("bare in-list under the session cwd → auto-allow (the log false positive, gone)", async () => {
    const d = await decide({ type: "bash", command: "for f in a.txt b.txt; do cat $f; done", cwd: sessionCwd }, createStore());
    expect(d.kind).toBe("auto-allow");
  });

  it("a subshell in a command argument: worst-case candidate resolution keeps it auto-allow", async () => {
    const d = await decide({ type: "bash", command: 'for f in a.txt b.txt; do echo "$(cat $f)"; done', cwd: sessionCwd }, createStore());
    expect(d.kind).toBe("auto-allow");
  });

  it("the 2026-09-21 log shape (wc probe in an echo argument) → auto-allow", async () => {
    const d = await decide(
      { type: "bash", command: 'for f in a.txt b.txt; do echo "=== $f ($(wc -c < $f) chars) ==="; done', cwd: sessionCwd },
      createStore(),
    );
    expect(d.kind).toBe("auto-allow");
  });
});

describe("pinned in-lists (trailing static prefix)", () => {
  let base: string;
  beforeAll(() => {
    base = fs.mkdtempSync(path.join(os.tmpdir(), "halter-pin-"));
    fs.mkdirSync(path.join(base, "sess", "0123abc"), { recursive: true });
  });
  afterAll(() => {
    fs.rmSync(base, { recursive: true, force: true });
  });

  it("classifies a bounded in-list with a known-root prefix as pinned", async () => {
    const r = await parseCommand(`for d in 0123abc*; do ls ${base}/sess/$d; done`, CWD);
    expect(r.opaque).toEqual([
      { raw: `${base}/sess/$d`, segIdx: 0, kind: "pinned", prefixDir: fs.realpathSync(path.join(base, "sess")) },
    ]);
  });

  it("a pinned prefix outside the base is named, not sentinel-prompted", async () => {
    const r = await resolve(`for d in 0123abc*; do ls ${base}/sess/$d; done`);
    expect(r.paths).toEqual([fs.realpathSync(path.join(base, "sess"))]);
    expect(r.unresolved).toEqual([]);
  });

  it("an in-list word with $ stays opaque (pinned proof fails)", async () => {
    const r = await parseCommand(`for d in ${base}/sess/$d; do ls "$d"; done`, CWD);
    expect(r.opaque.every(o => o.kind === "opaque")).toBe(true);
  });
});

describe("assignment values with a glob tail (2026-08-31 log case)", () => {
  it("$F/*.js with F bound resolves to F's directory (the glob cannot cross /)", async () => {
    const r = await resolve('F=/var/lib/flatpak/x86_64/stable/1/app; grep -l "Notes" $F/*.js');
    expect(r.paths).toEqual([canon("/var/lib/flatpak/x86_64/stable/1/app")]);
    expect(r.unresolved).toEqual([]);
  });

  it("a single-quoted glob value resolves to its directory", async () => {
    const r = await resolve("F='/a/b/*.js'; cat \"$F\"");
    expect(r.paths).toEqual(["/a/b"]);
    expect(r.unresolved).toEqual([]);
  });

  it("a bare-glob value resolves against the segment base (inside when bound)", async () => {
    const r = await resolve("F=*.js; cat $F");
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });

  it("a brace-expansion value stays a sentinel (several names, one value)", async () => {
    const r = await resolve("F='/a/{x,y}'; cat $F");
    expect(r.unresolved.map(u => u.token)).toEqual(["$F"]);
  });
});

describe("literal-path loop in-lists (2026-08-31 log case)", () => {
  it("classifies an all-literal in-list as loopList with the words", async () => {
    const r = await parseCommand('for d in /var/data/a /var/data/b; do ls "$d"; done', CWD);
    expect(r.opaque).toEqual([
      { raw: "$d", segIdx: 0, kind: "loopList", words: ["/var/data/a", "/var/data/b"] },
    ]);
  });

  it("quoted words keep their spelling in the word list", async () => {
    const r = await parseCommand("for d in '/var/data/a' \"/var/data/b\"; do ls \"$d\"; done", CWD);
    expect(r.opaque[0]?.kind).toBe("loopList");
    expect(r.opaque[0]?.words).toEqual(["'/var/data/a'", '"/var/data/b"']);
  });

  it("a tail ($d/sub) is loopList too — the sub stays under the word", async () => {
    const r = await parseCommand('for d in /var/data/a; do ls "$d/sub"; done', CWD);
    expect(r.opaque).toEqual([
      { raw: "$d/sub", segIdx: 0, kind: "loopList", words: ["/var/data/a"] },
    ]);
  });

  it("resolves every word to its concrete location (outside union)", async () => {
    const r = await resolve('for d in /var/data/a /var/data/b; do ls "$d"; done');
    expect(r.paths).toEqual([canon("/var/data/a"), canon("/var/data/b")]);
    expect(r.unresolved).toEqual([]);
  });

  it("~ words resolve against the real home", async () => {
    const r = await resolve('for d in ~/.x/a ~/.x/b; do ls "$d"; done');
    expect(r.paths).toEqual([path.join(home, ".x/a"), path.join(home, ".x/b")]);
    expect(r.unresolved).toEqual([]);
  });

  it("a relative word resolves against the segment base; an outside word still names", async () => {
    const r = await resolve('for d in notes /etc/hostname; do ls "$d"; done');
    // notes → CWD/notes (inside, dropped); /etc/hostname → named.
    expect(r.paths).toEqual([canon("/etc/hostname")]);
    expect(r.unresolved).toEqual([]);
  });

  it("a word with $ stays opaque (expansion could name anything)", async () => {
    const r = await resolve('for d in /a $x; do ls "$d"; done');
    expect(r.unresolved.map(u => u.token)).toEqual(["$d"]);
  });

  it("a glob word stays opaque (the expansion set is filesystem-dependent)", async () => {
    const r = await resolve('for d in /a/* /b; do ls "$d"; done');
    expect(r.unresolved.map(u => u.token)).toEqual(["$d"]);
  });

  it("a .. word stays opaque (the value could escape the list)", async () => {
    const r = await resolve('for d in /a/../b /c; do ls "$d"; done');
    expect(r.unresolved.map(u => u.token)).toEqual(["$d"]);
  });

  it("a $-word in the list stays opaque even when the others are literal", async () => {
    const r = await parseCommand('for d in /a \"$b\"; do ls "$d"; done', CWD);
    expect(r.opaque.every(o => o.kind === "opaque")).toBe(true);
  });

  it("a mixed in-list (bare + literal path) is loopList — the bare word binds the base", async () => {
    const r = await resolve('for d in notes /etc/hostname; do echo "$d"; ls "$d"; done');
    expect(r.paths).toEqual([canon("/etc/hostname")]);
    expect(r.unresolved).toEqual([]);
  });
});

describe("embedded loop refs (2026-09-01 log case)", () => {
  it("examiner_report_$y.txt over a literal in-list, tracked cd → inside, dropped", async () => {
    const r = await resolve("cd /Users/u/project/reports && for y in 2019 2020 2021 2022 2023; do grep -n -i paper examiner_report_$y.txt; done");
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });

  it("no cd — the session base bounds the names → inside, dropped", async () => {
    const r = await resolve("for y in 2019 2020; do grep -n -i paper examiner_report_$y.txt; done");
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });

  it("a cd outside names the concrete substituted files (grantable)", async () => {
    const r = await resolve("cd /etc && for y in 2019 2020; do grep -n -i paper examiner_report_$y.txt; done");
    expect(r.paths).toEqual([canon("/etc/examiner_report_2019.txt"), canon("/etc/examiner_report_2020.txt")]);
    expect(r.unresolved).toEqual([]);
  });

  it("an unknown base stays a sentinel (reason base)", async () => {
    const r = await resolve("cd $X && for y in a b; do cat examiner_$y.txt; done");
    expect(r.unresolved).toEqual([
      { token: "examiner_$y.txt", reason: "base", marker: expect.any(String) },
    ]);
  });

  // 2026-10-04 unresolved ledger: `for d in */; do f=$(ls "$d"CHANGELOG.md …)`
  // — the glued expansion minted the name `dCHANGELOG`, so the loop binding
  // was lost and the token was a sentinel no grant could ever bind.
  it("a glued expansion over a cwd-local in-list bounds against the base → dropped", async () => {
    const r = await resolve('for d in */; do f=$(ls "$d"CHANGELOG.md); done');
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });

  it("the same loop after a cd names the base (grantable), not a sentinel", async () => {
    const r = await resolve('cd /etc && for d in */; do f=$(ls "$d"CHANGELOG.md); done');
    expect(r.paths).toEqual([canon("/etc")]);
    expect(r.unresolved).toEqual([]);
  });
});

describe("relative-glob loop in-lists (2026-08-31 log case)", () => {
  it("bounds the glob against the segment base — inside when there is no cd", async () => {
    const r = await resolve('for f in */x.ts; do cat "$f"; done');
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });

  it("after a cd the effective base is named (grantable), not sentinel-prompted", async () => {
    const r = await resolve("cd /etc && for f in */x.ts; do cat \"$f\"; done");
    expect(r.paths).toEqual([canon("/etc")]);
    expect(r.unresolved).toEqual([]);
  });

  it("a mixed bare + relative-glob in-list is bounded the same way", async () => {
    const r = await resolve('for f in dir/*.ts notes.txt; do cat "$f"; done');
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });
});

describe("cwd-local grep -l substitution (2026-08-31 log case)", () => {
  it("f=$(grep -rln …) binds to the segment base — inside when there is no cd", async () => {
    const r = await resolve('f=$(grep -rln \'pat\' config/ analysis/ | head -1); cat "$f"');
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });

  it("after a cd the bound base is named (grantable), not sentinel-prompted", async () => {
    const r = await resolve('cd /etc; f=$(grep -rln \'pat\' config/ | head -1); cat "$f"');
    expect(r.paths).toEqual([canon("/etc")]);
    expect(r.unresolved).toEqual([]);
    // The same assignment on an `&&` tail may never have run, so the name is
    // possibly UNSET — and an unset expansion names no location at all. The
    // marker stands (4.5.0): a cost of scoping, priced on the real log.
    const tail = await resolve('cd /etc && f=$(grep -rln \'pat\' config/ | head -1); cat "$f"');
    expect(tail.unresolved.map((u) => u.token)).toEqual(["$f"]);
  });

  it("the sed line-number glue form of the same substitution stays unresolved-free", async () => {
    const r = await resolve('sed -n "$(grep -rln \'pat\' config/ | head -1),+16p" file.txt');
    expect(r.paths).toEqual([]);
    expect(r.unresolved).toEqual([]);
  });
});

describe("decide level (the 2026-08-31 log shapes)", () => {
  // Outside-cwd dirs must EXIST (hermetic temp dirs under $HOME — see
  // hermetic-cwd.ts: tmpdir is config-allowed) so outsideDirs names the
  // concrete dirs, not their non-existent parents.
  let base: string;
  beforeAll(() => {
    base = fs.mkdtempSync(path.join(os.homedir(), ".halter-gaps-"));
    fs.mkdirSync(path.join(base, "a"));
    fs.mkdirSync(path.join(base, "b"));
    fs.mkdirSync(path.join(base, "app"));
    fs.mkdirSync(path.join(base, "scripts"));
  });
  afterAll(() => {
    fs.rmSync(base, { recursive: true, force: true });
  });

  it("for-loop over literal outside dirs prompts with the CONCRETE dirs, not an unresolvable sentinel", async () => {
    const d = await decide(
      { type: "bash", command: `for d in ${base}/a ${base}/b; do ls "$d"; done`, cwd: sessionCwd },
      createStore(),
    );
    expect(d.kind).toBe("prompt");
    if (d.kind !== "prompt" || d.promptData.type !== "bash") return;
    expect(d.promptData.outsideDirs).toContain(path.join(base, "a"));
    expect(d.promptData.outsideDirs).toContain(path.join(base, "b"));
  });

  it("a depth-0 assignment + glob tail prompts for the assignment's directory", async () => {
    const d = await decide(
      { type: "bash", command: `F=${base}/app; grep -l "Notes" $F/*.js`, cwd: sessionCwd },
      createStore(),
    );
    expect(d.kind).toBe("prompt");
    if (d.kind !== "prompt" || d.promptData.type !== "bash") return;
    expect(d.promptData.outsideDirs).toContain(path.join(base, "app"));
  });

  it("a heredoc script body's path joins the path set (fail-closed)", async () => {
    const d = await decide(
      { type: "bash", command: `python3 - << 'EOF'\nimport re\nopen('${base}/scripts/main.js').read()\nEOF`, cwd: sessionCwd },
      createStore(),
    );
    expect(d.kind).toBe("prompt");
    if (d.kind !== "prompt" || d.promptData.type !== "bash") return;
    expect(d.promptData.outsideDirs).toContain(path.join(base, "scripts"));
  });

  it("a relative-glob loop after a cd prompts for the CONCRETE dir, not an unresolvable sentinel", async () => {
    const d = await decide(
      { type: "bash", command: `cd ${base} && for f in *.ts; do cat "$f"; done`, cwd: sessionCwd },
      createStore(),
    );
    expect(d.kind).toBe("prompt");
    if (d.kind !== "prompt" || d.promptData.type !== "bash") return;
    expect(d.promptData.outsideDirs).toContain(base);
  });

  it("a grep -l substitution bound under a cd'd outside dir prompts for that dir (concrete, not a sentinel)", async () => {
    const d = await decide(
      { type: "bash", command: `cd ${base} && f=$(grep -rln 'pat' sub/ | head -1); cat "$f"`, cwd: sessionCwd },
      createStore(),
    );
    expect(d.kind).toBe("prompt");
    if (d.kind !== "prompt" || d.promptData.type !== "bash") return;
    expect(d.promptData.outsideDirs).toContain(base);
  });
});

// ──────────────────────────────────────────────────────────────────
// Bare `$HOME` / `${HOME}` in an assignment VALUE binds to the static home dir
// — the same closed set the parser resolves in path position (HOME_TOKEN_RE)
// and the cd threading expands. Before this it was "env var with no local
// assignment" → the whole value voided → an unbound sentinel that could never
// converge (unresolved ledger 2026-10-14, `$f` ×8: f="$HOME/…/x.jsonl").
// The strict predicate here makes home OUTSIDE, so a bound value must show up
// as a concrete path — that is the proof it is no longer a sentinel.
// ──────────────────────────────────────────────────────────────────
describe("static $HOME in assignment values", () => {
  it("f=$HOME/x binds; f=${HOME}/x binds (ledger case quoted too)", async () => {
    for (const cmd of ["f=$HOME/x; cat $f", "f=${HOME}/x; cat $f", 'f="$HOME/x"; cat "$f"']) {
      const r = await resolve(cmd);
      expect(r.unresolved.map(u => u.token)).toEqual([]);
      expect(r.paths).toContain(path.join(home, "x"));
    }
  });

  it(".. collapses against the bound value (concrete, not opaque)", async () => {
    const r = await resolve("f=$HOME/../x; cat $f");
    expect(r.unresolved).toEqual([]);
    expect(r.paths).toContain(path.join(path.dirname(home), "x"));
  });

  it("binds transitively through a second assignment", async () => {
    const r = await resolve("f=$HOME/x; g=$f/y; cat $g");
    expect(r.paths).toContain(path.join(home, "x/y"));
    expect(r.unresolved).toEqual([]);
  });

  it("a standalone HOME= assignment names the true value (the map wins)", async () => {
    const r = await resolve("HOME=/tmp; f=$HOME/x; cat $f");
    expect(r.paths).toContain(canon("/tmp/x"));
    expect(r.unresolved).toEqual([]);
  });

  it("reassignment the resolver cannot see stays a sentinel: env prefix, unset", async () => {
    for (const cmd of [
      "HOME=/tmp f=$HOME/x; cat $f", // env prefix: never reaches `assignments`
      "unset HOME; f=$HOME/x; cat $f", // $HOME is empty at runtime
    ]) {
      const r = await resolve(cmd);
      expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
    }
  });

  it("two possible values, both outside: the token names both locations", async () => {
    const r = await resolve("V=/a; if x; then V=/b; fi; cat $V/x");
    expect([...r.paths].sort()).toEqual([canon("/a/x"), canon("/b/x")].sort());
    expect(r.unresolved).toEqual([]);
  });

  it("a value chain is pinned at the write's own site, not the reference's", async () => {
    // `$A` holds B's value from BEFORE the subshell rewrote B; substituting the
    // reference's B would answer /sub and thread the cd to a dir the shell never
    // entered. Refusing the chain leaves the post-cd base unknown (the gate
    // sees `<unresolved-cwd>/f`, not a concrete path).
    const baseAfter = async (cmd: string) => {
      const p = await parseCommand(cmd, CWD);
      return trackEffectiveCwd(p.segments, CWD, p.assignments, cmd).at(-1) ?? null;
    };
    expect(await baseAfter("B=/base; A=$B; ( B=/sub; cd $A; cat f )")).toBeNull();
    // The later write is the whole problem, not the count: B has ONE visible
    // write here, and bash leaves `$B` (hence `$A`) empty at the write's site.
    expect(await baseAfter('A="p$B"; ( B=/etc; cd $A; cat f )')).toBeNull();
    // With nothing rewriting B, the chain resolves.
    const single = await resolve("B=/base; A=$B; cat $A/x");
    expect(single.paths).toEqual([canon("/base/x")]);
    expect(single.unresolved).toEqual([]);
  });

  it("single quotes keep $HOME literal — no expansion, no binding", async () => {
    const r = await resolve("f='$HOME/x'; cat $f");
    expect(r.unresolved.map(u => u.token)).toEqual(["$f"]);
  });

  it("known limit (unchanged): `${HOME:-d}` binds the stated default", async () => {
    // The closed set is the bare name; a `:-` default keeps its old meaning and
    // `${HOME:-d}/x` stays opaque as a token (HOME_TOKEN_RE needs `}` after HOME).
    const r = await resolve("f=${HOME:-/tmp}/x; cat $f");
    expect(r.paths).toContain(canon("/tmp/x"));
  });
});
