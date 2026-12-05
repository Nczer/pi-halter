/**
 * script-payload.ts — identification of the local script a command
 * executes: interpreter/direct-exec forms, effective-cwd resolution, and
 * the exclusions (trusted skill scripts, computed paths, non-script
 * extensions, missing files).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, beforeAll, afterAll, beforeEach } from "vitest";
import {
  findExecutedScripts,
  scriptFilePathInSegment,
  executedScriptPaths,
} from "../analysis/script-payload";
import { analyzeCommand } from "../analysis/command-analysis";

/** D32: the payload reader returns EVERY script a command executes; the
 *  identification cases below are about one script, so they look at the first. */
const first = (
  a: Parameters<typeof findExecutedScripts>[0],
  cwd: string,
) => findExecutedScripts(a, cwd)[0] ?? null;

let tmp: string;
beforeAll(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "script-payload-")));
});
afterAll(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});
beforeEach(() => {
  for (const f of fs.readdirSync(tmp)) {
    fs.rmSync(path.join(tmp, f), { recursive: true, force: true });
  }
});

describe("findExecutedScripts — identification", () => {
  async function analyze(command: string, cwd = tmp) {
    return analyzeCommand(command, cwd);
  }

  it("includes an interpreter-run local script", async () => {
    fs.writeFileSync(path.join(tmp, "job.py"), "print('hello from job')\n");
    const s = first(await analyze("python3 job.py"), tmp);
    expect(s?.path).toBe(path.join(tmp, "job.py"));
    expect(s?.content).toContain("hello from job");
  });

  it("includes a directly-executed local script", async () => {
    fs.writeFileSync(path.join(tmp, "job.sh"), "#!/bin/sh\necho hi\n");
    const s = first(await analyze("./job.sh"), tmp);
    expect(s?.path).toBe(path.join(tmp, "job.sh"));
    expect(s?.content).toContain("echo hi");
  });

  it("resolves the script against the effective cwd after a cd", async () => {
    const sub = path.join(tmp, "sub");
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(sub, "job.py"), "print('nested')\n");
    const s = first(await analyze(`cd ${sub} && python3 job.py`), tmp);
    expect(s?.path).toBe(path.join(sub, "job.py"));
  });

  it("returns null for bash -c (no resolvable file)", async () => {
    expect(first(await analyze("bash -c 'echo hi'"), tmp)).toBeNull();
  });

  it("returns null for computed script paths", async () => {
    expect(first(await analyze("python3 $SCRIPT"), tmp)).toBeNull();
  });

  it("returns null for executables without a script extension", async () => {
    fs.writeFileSync(path.join(tmp, "tool"), "not a script\n");
    expect(first(await analyze("./tool"), tmp)).toBeNull();
  });

  it("returns null when the file does not exist", async () => {
    expect(first(await analyze("python3 missing.py"), tmp)).toBeNull();
  });

  // 2026-10-04 judge.jsonl: `…/node_modules/.bin/vite-node /tmp/hprobe.mts`
  // identified no script, so the packet carried no content and the judge had
  // nothing to judge (defer twice, prompt on a command the floor also could
  // not see the payload of).
  it("identifies the script behind a path-like launcher", async () => {
    fs.writeFileSync(path.join(tmp, "probe.mts"), "console.log('mts payload')\n");
    const s = first(
      await analyze('./node_modules/.bin/vite-node probe.mts "x"'), tmp);
    expect(s?.path).toBe(path.join(tmp, "probe.mts"));
    expect(s?.content).toContain("mts payload");
  });

  it("a Node .mts payload is a script (the extension list must cover it)", async () => {
    fs.writeFileSync(path.join(tmp, "x.mts"), "console.log(1)\n");
    expect(first(await analyze("node x.mts"), tmp)?.path)
      .toBe(path.join(tmp, "x.mts"));
  });

  it("a script operand behind the value of an unknown flag is still found", async () => {
    // 2026-10-31 probe: `node --import jiti/register job.mts` identified no
    // script — `jiti/register` is the value of a flag halter has no arity for,
    // so it became the first positional and the scan stopped there. Every
    // consumer of that one scan (packet payload, D19 escalation, trust) saw null.
    fs.writeFileSync(path.join(tmp, "job.mts"), "console.log('behind a flag value')\n");
    const s = first(await analyze("node --import jiti/register job.mts"), tmp);
    expect(s?.path).toBe(path.join(tmp, "job.mts"));
    expect(s?.content).toContain("behind a flag value");
  });
});

// D32 (2026-11-29): the reader stopped at the FIRST script, so
// `python3 a.py && python3 b.py` judged a.py and ran b.py unseen by the model.
// The floor could not cover for it: it does not mine a file script's body for
// paths, so a body writing outside the working set analyses `writePaths: []`.
describe("findExecutedScripts — every script, not the first", () => {
  async function analyze(command: string, cwd = tmp) {
    return analyzeCommand(command, cwd);
  }

  it("returns one entry per script segment, in segment order, with content", async () => {
    fs.writeFileSync(path.join(tmp, "a.py"), "print('A')\n");
    fs.writeFileSync(path.join(tmp, "b.py"), "print('B')\n");
    const s = findExecutedScripts(await analyze("python3 a.py && python3 b.py"), tmp);
    expect(s.map((x) => path.basename(x.path))).toEqual(["a.py", "b.py"]);
    expect(s[0].content).toContain("A");
    expect(s[1].content).toContain("B");
  });

  it("resolves each script against the cwd its OWN segment runs in", async () => {
    const sub = path.join(tmp, "multi");
    fs.mkdirSync(sub, { recursive: true });
    fs.writeFileSync(path.join(sub, "a.py"), "print('nested')\n");
    fs.writeFileSync(path.join(tmp, "b.py"), "print('outer')\n");
    const s = findExecutedScripts(
      await analyze(`cd ${sub} && python3 a.py && python3 ../b.py`), tmp);
    expect(s.map((x) => x.path)).toEqual([
      path.join(sub, "a.py"),
      path.join(tmp, "b.py"),
    ]);
  });

  it("dedupes a script the command runs twice (one payload, one judgment)", async () => {
    fs.writeFileSync(path.join(tmp, "a.py"), "print('A')\n");
    const s = findExecutedScripts(
      await analyze("python3 a.py && python3 a.py --again"), tmp);
    expect(s).toHaveLength(1);
  });

  it("segments without a script contribute nothing", async () => {
    fs.writeFileSync(path.join(tmp, "a.py"), "print('A')\n");
    const s = findExecutedScripts(await analyze("ls && python3 a.py && echo done"), tmp);
    expect(s.map((x) => path.basename(x.path))).toEqual(["a.py"]);
  });

  it("an empty list when no segment runs a resolvable script", async () => {
    expect(findExecutedScripts(await analyze("ls -la && grep x f"), tmp)).toEqual([]);
  });
});

// 2026-10-14 judge.jsonl + unresolved.jsonl: every WRAPPED run identified no
// script, so the packet carried no content and the judge could only defer
// ("the script's contents … are unverifiable") — while the same command run
// directly was judged on its payload. The mandated skill-script form
// (`uv run --with <deps> python …`) is the commonest case.
describe("wrapped run forms (identification walks past wrappers)", () => {
  const p = (seg: string) => scriptFilePathInSegment(seg, tmp);
  const analyze = (command: string, cwd = tmp) => analyzeCommand(command, cwd);

  it("package run forms identify the payload when the package is a runner", () => {
    expect(p("npx tsx probe.mts")).toBe(path.join(tmp, "probe.mts"));
    expect(p("npx --yes tsx@5 probe.mts")).toBe(path.join(tmp, "probe.mts"));
    expect(p("uvx python job.py")).toBe(path.join(tmp, "job.py"));
    expect(p("npm exec tsx probe.mts")).toBe(path.join(tmp, "probe.mts"));
  });

  it("the local run forms identify the payload with or without a runner", () => {
    expect(p("uv run job.py")).toBe(path.join(tmp, "job.py"));
    expect(p("uv run --with openpyxl python job.py")).toBe(path.join(tmp, "job.py"));
    expect(p("uv run --python 3.12 python job.py")).toBe(path.join(tmp, "job.py"));
    expect(p("deno run --allow-read job.ts")).toBe(path.join(tmp, "job.ts"));
  });

  it("pass-through wrappers identify the payload of the inner command", () => {
    expect(p("timeout 60 python3 job.py")).toBe(path.join(tmp, "job.py"));
    expect(p("nice -n 5 node job.js")).toBe(path.join(tmp, "job.js"));
    expect(p("env FOO=1 python3 job.py")).toBe(path.join(tmp, "job.py"));
    expect(p("watch -n 5 bash job.sh")).toBe(path.join(tmp, "job.sh"));
    expect(p("xargs -I{} python3 job.py {}")).toBe(path.join(tmp, "job.py"));
    expect(p("FOO=1 python3 job.py")).toBe(path.join(tmp, "job.py"));
    // `time` runs its command in-process: a pass-through wrapper like the rest.
    expect(p("time python3 job.py")).toBe(path.join(tmp, "job.py"));
  });

  it("a test runner names the file it executes, in every spelling that runs it", () => {
    // One payload, several spellings (2026-11-24→29 ledgers): the install-tree
    // launcher (`…/.bin/vitest test/x.test.ts`) was content-judged 200 of 201
    // times while `npx vitest` and bare `vitest` reached a verdict only 29 of
    // 60 — the same file ran unjudged because argv0 was spelled short.
    expect(p("vitest run test/x.test.ts")).toBe(path.join(tmp, "test/x.test.ts"));
    expect(p("vitest test/x.test.ts")).toBe(path.join(tmp, "test/x.test.ts"));
    expect(p("npx vitest run test/x.test.ts")).toBe(path.join(tmp, "test/x.test.ts"));
    expect(p("npx --no-install vitest run test/x.test.ts")).toBe(path.join(tmp, "test/x.test.ts"));
    expect(p("timeout 300 npx vitest run test/x.test.ts")).toBe(path.join(tmp, "test/x.test.ts"));
    expect(p("uv run pytest tests/x.py")).toBe(path.join(tmp, "tests/x.py"));
    expect(p("pytest tests/x.py")).toBe(path.join(tmp, "tests/x.py"));
    expect(p("rspec spec/x.rb")).toBe(path.join(tmp, "spec/x.rb"));
    expect(p("jest --watchType all src/x.test.js")).toBe(path.join(tmp, "src/x.test.js"));
    // A runner with no file operand names nothing.
    expect(p("vitest run")).toBeNull();
    expect(p("npm test")).toBeNull();
  });

  it("a runner option's VALUE can be named as the payload — stated, not discovered", () => {
    // These commands' option arity is not in any table, so `--config <file>`
    // names the config as the payload. That is honest for a runner (it imports
    // and runs the config); `-c <file>` aborts instead because `-c` is an
    // INLINE_CODE_FLAGS member for interpreters. Pinned so the difference is a
    // documented shape rather than a surprise in a future packet.
    expect(p("vitest run --config vitest.config.ts")).toBe(path.join(tmp, "vitest.config.ts"));
    expect(p("vitest run -c vitest.config.ts")).toBeNull();
  });

  it("a non-runner package does not execute its file operand", () => {
    // `uvx black job.py` FORMATS job.py, `npx eslint a.ts` LINTS a.ts —
    // naming them as the payload would mislabel the packet and over-claim
    // executedScriptPaths.
    expect(p("npx eslint a.ts")).toBeNull();
    expect(p("uvx black job.py")).toBeNull();
    expect(p("npm run build")).toBeNull();
    expect(p("timeout 60 grep -f pat.txt src")).toBeNull();
  });

  it("wrapping does not make inline code or computed paths knowable", () => {
    expect(p("timeout 60 python3 -c 'print(1)'")).toBeNull();
    expect(p("uv run --with openpyxl python -c 'print(1)'")).toBeNull();
    expect(p("uv run -m pkg")).toBeNull();          // a module is not a file
    expect(p("python3 -m pkg.entry")).toBeNull();
    expect(p("npx tsx $ENTRY")).toBeNull();
    expect(p("watch -n 5 'python3 job.py'")).toBeNull(); // opaque shell string
  });

  it("a wrapped payload reaches the packet content and the D13 ledger", async () => {
    fs.writeFileSync(path.join(tmp, "probe.mts"), "console.log('wrapped payload')\n");
    const a = await analyze("npx tsx probe.mts");
    expect(first(a, tmp)?.content).toContain("wrapped payload");
    expect(executedScriptPaths(a, tmp)).toEqual([path.join(tmp, "probe.mts")]);
  });
});

// 2026-10-28 .log/decisions.jsonl + judge.jsonl: `setsid nohup sh -c 'sleep
// 15; sh /tmp/…/new4096.sh'` ran with `floorPaths: []` — the packet carried no
// content, so the judge declined and the floor counted its own blind report as
// a miss. The wrappers were one seam (test/wrapper-delegation.test.ts); the
// other was the body itself, which aborted the scan at `-c`. A SHELL body is
// now scanned for a HAND-OFF to a file: a stage of `sh -c '<body>'` names its
// payload under the same rules as the parent segment, one level deep.
describe("a shell body that hands off to a file", () => {
  const p = (seg: string) => scriptFilePathInSegment(seg, tmp);
  const analyze = (command: string, cwd = tmp) => analyzeCommand(command, cwd);

  it("identifies the file an inner stage runs, reads it, logs it", async () => {
    fs.writeFileSync(path.join(tmp, "run.sh"), "#!/bin/sh\nsleep 15\nsh deeper.sh\n");
    const a = await analyze("setsid nohup sh -c 'sleep 15; sh run.sh' >/dev/null 2>&1 &");
    expect(first(a, tmp)?.path).toBe(path.join(tmp, "run.sh"));
    expect(first(a, tmp)?.content).toContain("sleep 15");
    expect(executedScriptPaths(a, tmp)).toEqual([path.join(tmp, "run.sh")]);
  });

  it("a bare wrapped interpreter names its operand the same way", () => {
    expect(p("setsid nohup sh job.sh")).toBe(path.join(tmp, "job.sh"));
    expect(p("nohup setsid python3 job.py")).toBe(path.join(tmp, "job.py"));
  });

  it("a relative body operand resolves against the cwd the `cd` left", async () => {
    const sub = path.join(tmp, "sub");
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(sub, "job.sh"), "echo nested\n");
    const s = first(await analyze("cd sub && sh -c 'sh job.sh'"), tmp);
    expect(s?.path).toBe(path.join(sub, "job.sh"));
  });

  it("a body that computes its target or names no file stays null", () => {
    expect(p("sh -c 'sh $JOB'")).toBeNull();
    expect(p("sh -c 'echo hi'")).toBeNull();
    expect(p("sh -c 'cat a b'")).toBeNull();
  });

  it("a non-shell body names no payload — its file operand is an argument", () => {
    // `python3 -c 'open("job.py")'` may READ job.py, it does not run it; only
    // a SHELL body's operand is a hand-off to execution.
    expect(p("python3 -c 'open(\"job.py\")'")).toBeNull();
  });

  it("a `-c` inside a `-c` stays unidentified (MAX_BODY_DEPTH = 1)", () => {
    expect(p("sh -c 'sh -c \"sh job.sh\"'")).toBeNull();
  });

  it("the hand-off names a payload without minting a location", async () => {
    // A path inside someone else's code is not evidence about WHERE the
    // command operates — only about what it runs (the role rule).
    fs.writeFileSync(path.join(tmp, "job.sh"), "echo hi\n");
    const a = await analyze("sh -c 'sh job.sh'");
    expect(a.paths).not.toContain(path.join(tmp, "job.sh"));
    expect(first(a, tmp)?.path).toBe(path.join(tmp, "job.sh"));
  });
});

describe("scriptFilePathInSegment (D19 — pure, no file read)", () => {
  it("interpreter-run and direct-exec forms resolve against the base", () => {
    expect(scriptFilePathInSegment("python3 job.py", tmp)).toBe(path.join(tmp, "job.py"));
    expect(scriptFilePathInSegment("./job.sh", tmp)).toBe(path.join(tmp, "job.sh"));
    expect(scriptFilePathInSegment("/abs/dir/job.py", tmp)).toBe("/abs/dir/job.py");
  });

  it("flags and non-script tokens are skipped or stop the scan", () => {
    expect(scriptFilePathInSegment("python3 -u job.py", tmp)).toBe(path.join(tmp, "job.py"));
    expect(scriptFilePathInSegment("python3 -m x", tmp)).toBeNull();
    expect(scriptFilePathInSegment("python3 -c 'print(1)'", tmp)).toBeNull();
  });

  it("a path-like launcher does not end the scan; an interpreter's non-script token still does", () => {
    // A path-like first token with no script extension reads as a LAUNCHER,
    // so the payload one token later is identified. The misread direction (a
    // reader invoked by absolute path — `/bin/cat job.py`) costs scrutiny,
    // never grants: the payload is fenced for the judge and D19 only converts
    // an auto-allow into a prompt.
    expect(scriptFilePathInSegment("./node_modules/.bin/vite-node probe.mts", tmp))
      .toBe(path.join(tmp, "probe.mts"));
    expect(scriptFilePathInSegment("./tool run.py", tmp)).toBe(path.join(tmp, "run.py"));
    expect(scriptFilePathInSegment("python3 -m x", tmp)).toBeNull();
  });

  it("computed paths, bare commands, and trusted skill scripts are null", () => {
    expect(scriptFilePathInSegment("python3 $SCRIPT", tmp)).toBeNull();
    expect(scriptFilePathInSegment("ls job.py", tmp)).toBeNull();
    const skill = path.join(os.homedir(), ".pi", "agent", "skills");
    expect(scriptFilePathInSegment(`python3 ${skill}/foo/job.py`, tmp)).toBeNull();
  });
});

describe("executedScriptPaths (D13 floor knowledge)", () => {
  async function analyze(command: string, cwd = tmp) {
    return analyzeCommand(command, cwd);
  }

  it("includes trusted skill scripts — the floor saw them when it trusted them", async () => {
    const skill = path.join(os.homedir(), ".pi", "agent", "skills");
    const a = await analyze(`bash ${skill}/doc-search/scripts/q.sh -P x`);
    expect(executedScriptPaths(a, tmp)).toEqual([`${skill}/doc-search/scripts/q.sh`]);
    // …while the payload view stays null (trusted scripts are never payloads).
    expect(first(a, tmp)).toBeNull();
  });

  it("includes non-trusted scripts and dedupes", async () => {
    const a = await analyze("python3 job.py && python3 job.py");
    expect(executedScriptPaths(a, tmp)).toEqual([path.join(tmp, "job.py")]);
  });

  it("bash -c and computed paths yield nothing", async () => {
    expect(executedScriptPaths(await analyze("bash -c 'echo hi'"), tmp)).toEqual([]);
    expect(executedScriptPaths(await analyze("python3 $SCRIPT"), tmp)).toEqual([]);
  });

  it("extracts scripts from non-first pipeline stages (seq | xargs nice script.sh)", async () => {
    const ocr = path.join(tmp, "ocr_page.sh");
    fs.writeFileSync(ocr, "#!/bin/bash\necho ocr\n");
    const a = await analyze(`seq 1 5 | xargs -P4 -n1 nice -n 10 ${ocr}`);
    expect(executedScriptPaths(a, tmp)).toEqual([ocr]);
    expect(findExecutedScripts(a, tmp).map((s) => s.path)).toEqual([ocr]);
  });

  it("extracts scripts behind xargs -I {} value flags in pipelines", async () => {
    const run = path.join(tmp, "run.sh");
    fs.writeFileSync(run, "#!/bin/bash\necho $1\n");
    const a = await analyze(`printf 'a\\n' | xargs -I {} bash ${run} {}`);
    expect(executedScriptPaths(a, tmp)).toEqual([run]);
    expect(findExecutedScripts(a, tmp).map((s) => s.path)).toEqual([run]);
  });

  it("threads cd into a backgrounded && chain so relative scripts resolve (and restores parent cwd after &)", async () => {
    const sub = path.join(tmp, "wine-build");
    fs.mkdirSync(sub);
    const build = path.join(sub, "build-wine.sh");
    fs.writeFileSync(build, "#!/bin/bash\necho building\n");
    const after = path.join(tmp, "after.sh");
    fs.writeFileSync(after, "#!/bin/bash\necho after\n");
    const a = await analyze(
      `cd ${sub} && setsid nohup env JOBS=12 NICE=15 ./build-wine.sh > /tmp/winebuild.log 2>&1 < /dev/null & bash ./after.sh`,
    );
    expect(executedScriptPaths(a, tmp)).toEqual([build, after]);
    expect(findExecutedScripts(a, tmp).map((s) => s.path)).toEqual([build, after]);
  });
});
