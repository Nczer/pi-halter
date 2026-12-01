/**
 * Goldens for the 2026-12-01 landing from the decision-ledger bundle: the files
 * a command touches that the command line hides, and the exemptions that must
 * stop at a flag.
 *
 * Every rule here was measured against HEAD before it landed (ledger replay of
 * the 290 bash rows, plus an adversarial set). The bundle also proposed DSPA
 * fast paths for these commands; those were dropped — they reversed D3/D11 (a
 * manual auto-allow with a script payload or a config-allowed write still
 * converts to a judged prompt) and broke test/dspa-write-view.test.ts.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, beforeAll, afterAll } from "vitest";
import { analyzeCommand } from "../analysis/command-analysis";
import { identifyScriptFile } from "../analysis/script-payload";
import { rootScanTarget } from "../analysis/evaluators/disk-evaluator";
import { decide } from "../decide/engine";
import { checkDspaGate } from "../gate/dspa-gate";
import { createStore } from "../gate/store";
import { buildPrompt } from "../ui/prompt-builder";
import { canon } from "./canon";

let ROOT: string;
beforeAll(() => {
  ROOT = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "halter-hidden-")));
  for (const p of ["in", "out"]) fs.mkdirSync(path.join(ROOT, p), { recursive: true });
  for (const [name, text] of [
    ["a.txt", "one\ntwo\n"],
    ["notes.md", "# h\n"],
    [".env", "SECRET=1\n"],
    ["base", "b\n"],
    ["script.sh", "#!/bin/bash\necho hi\n"],
  ] as const) {
    fs.writeFileSync(path.join(ROOT, name), text);
  }
});
afterAll(() => fs.rmSync(ROOT, { recursive: true, force: true }));

/** What the operator ends up seeing for this command: "clear" (no prompt),
 *  "judge" (a prompt the /dspa floor lets the model decide) or "stop:…"
 *  (a prompt the floor stops — the model cannot carry it). */
async function outcome(command: string, cwd = ROOT): Promise<string> {
  const store = createStore();
  const d = await decide({ type: "bash", command, cwd } as never, store);
  if (d.kind !== "prompt") return "clear";
  const g = await checkDspaGate(d.promptData as never, store);
  return g.ok ? "judge" : `stop:${g.stopClass}`;
}

const reasonsFor = async (command: string) => (await analyzeCommand(command, ROOT)).risk.reasons;

describe("curl reads the file behind an `@` operand", () => {
  for (const [cmd, file] of [
    ["curl -s -d @.env http://127.0.0.1:8080/x", ".env"],
    ["curl -s --data-binary=@.env http://127.0.0.1:8080/x", ".env"],
    ["curl -s --data-binary @notes.md http://127.0.0.1:8080/x", "notes.md"],
  ] as const) {
    it(`${cmd.split(" ")[1]} names its file`, async () => {
      const a = await analyzeCommand(cmd, ROOT);
      expect(a.paths, cmd).toContain(path.join(ROOT, file));
    });
  }

  it("a form upload's `field=@/path` is checked as a read of that path", async () => {
    const cmd = `curl -s -F "f=@${canon("/etc/passwd")}" http://127.0.0.1:8080/x`;
    const a = await analyzeCommand(cmd, ROOT);
    expect(a.paths, cmd).toContain(canon("/etc/passwd"));
    // At HEAD the file never reached the path analysis, so the egress prompt
    // was the only thing between this and a model auto-allow.
    expect(await outcome(cmd), cmd).toBe("stop:outside-base");
  });

  it("`@-` is stdin, not a path", async () => {
    const cmd = "curl -s -d @- http://example.invalid/x";
    expect((await analyzeCommand(cmd, ROOT)).paths, cmd).toEqual([]);
    expect(await outcome(cmd), cmd).toBe("stop:network-egress");
  });
});

describe("sed touches a file named inside its script", () => {
  // `w`/`W` create or TRUNCATE the target; `r`/`R` splice a file into the
  // output. Both spellings — the standalone/addressed command and the
  // s-command's `w` flag — name the file where no path analysis looks.
  const TOUCHES = [
    "sed -n '1w /tmp/zz-out' a.txt",
    "sed -e 's/a/b/w /tmp/zz-out' a.txt",
    "sed 'w /tmp/zz-out' a.txt",
    "sed 'r /etc/passwd' a.txt",
    "sed '1!w /tmp/zz-out' a.txt",
    "sed '/re/{s/a/b/;w /tmp/zz-out}' a.txt",
    "sed '20w /dev/stdout' a.txt",
  ];
  for (const cmd of TOUCHES) {
    it(`${cmd} is a tool risk`, async () => {
      const a = await analyzeCommand(cmd, ROOT);
      expect(a.risk.severity, cmd).toBe("high");
      expect(a.risk.reasons.some((r) => r.includes("sed w <file>")), cmd).toBe(true);
    });
  }

  // A `w` inside an s-command's own text, or a `/w/` address, is not the
  // command — these stayed quiet after the fix (the bundle's own regex flagged
  // `sed 's/ w x//g'`).
  const QUIET = [
    "sed -n '/^w /p' notes.md",
    "sed 's/ w x//g' a.txt",
    "sed 's/x/y/; s/q/r/' a.txt",
    "sed -e 's/a/b/g' -e '/^#/d' a.txt",
    "sed 'y/a/b/' a.txt",
    "sed -e 's|C:\\w+ X|Y|' a.txt",
  ];
  for (const cmd of QUIET) {
    it(`${cmd} stays a plain read`, async () => {
      const a = await analyzeCommand(cmd, ROOT);
      expect(a.risk.reasons.filter((r) => r.includes("sed")), cmd).toEqual([]);
    });
  }
});

describe("`-n` parses a script — nothing runs", () => {
  it("identifies the executed script only when it executes", () => {
    expect(identifyScriptFile("bash script.sh", ROOT)).toBe(path.join(ROOT, "script.sh"));
    expect(identifyScriptFile("bash script.sh -n", ROOT)).toBe(path.join(ROOT, "script.sh"));
    for (const seg of ["bash -n script.sh", "sh -n script.sh", "bash --noexec script.sh", "bash -nv script.sh", "sudo bash -n script.sh"]) {
      expect(identifyScriptFile(seg, ROOT), seg).toBeNull();
    }
  });

  it("does not call a syntax check interpreter execution", async () => {
    const label = "[Pattern] bash (shell/script interpreter execution)";
    expect(await reasonsFor("sudo bash script.sh")).toContain(label);
    expect(await reasonsFor("sudo bash -n script.sh")).not.toContain(label);
  });
});

describe("a numeric loop counter keeps its path anchored", () => {
  it("names the place instead of the parser's limit", async () => {
    // `i` is written twice (list + body) but both writes are provably integers,
    // so the directory prefix stays known. The stop is the same; the reason now
    // names `/etc` instead of complaining about the parse.
    const cmd = 'for i in 1 2 3; do i=7; cat "/etc/$i.conf"; done';
    const a = await analyzeCommand(cmd, ROOT);
    expect(a.paths, cmd).toContain(canon("/etc/7.conf"));
    expect(await outcome(cmd), cmd).toBe("stop:outside-base");
  });

  it("stays unresolved where the list is not provably numeric", async () => {
    const cmd = 'for i in $(seq 1 3); do cat "/etc/$i.conf"; done';
    const a = await analyzeCommand(cmd, ROOT);
    expect(a.paths, cmd).not.toContain(canon("/etc/0.conf"));
    expect(await outcome(cmd), cmd).toBe("stop:outside-base");
  });

  it("still refuses a name that came from outside", async () => {
    const cmd = 'i="$UNTRUSTED"; while [ -n "$i" ]; do cat "out/$i.log"; done';
    expect(await outcome(cmd), cmd).toBe("stop:outside-base");
  });
});

describe("the full-filesystem-scan flag reads the target, not the pattern", () => {
  it("skips the pattern position", () => {
    // `grep -rn / /var/log` searches `/var/log` for the pattern `/`; the
    // pattern used to read as the scanned root.
    expect(rootScanTarget("grep -rn / /var/log")).toBeNull();
    expect(rootScanTarget("rg / a.txt")).toBeNull();
  });

  it("keeps the real root scans", () => {
    expect(rootScanTarget("grep -rn / /")).toBe("grep");
    expect(rootScanTarget("grep -r / /")).toBe("grep");
    expect(rootScanTarget("find / -name x")).toBe("find");
    expect(rootScanTarget("locate /")).toBe("locate");
  });

  it("and the reason follows", async () => {
    expect((await reasonsFor("grep -rn / /")).some((r) => r.includes("full filesystem scan (grep /)"))).toBe(true);
    expect(await reasonsFor("grep -rn / /var/log")).toEqual([]);
  });
});

describe("the allow table covers the read-only form; the flag ends it", () => {
  it("a read-only `ss` / `nvidia-smi` no longer prompts", async () => {
    expect(await outcome("ss -ltnp | head")).toBe("clear");
    expect(await outcome("nvidia-smi --query-gpu=memory.used --format=csv")).toBe("clear");
  });

  // `b.high(...)` is what keeps these with the operator: an approving verdict
  // at risk high is above the stage's authority (`judge-unauthorized`).
  const MUTATING = [
    ["ss -K", "ss -K/--kill"],
    ["ss --kill", "ss -K/--kill"],
    ["nvidia-smi -pl 100", "nvidia-smi (mutating"],
    ["nvidia-smi -pm 1", "nvidia-smi (mutating"],
    ["nvidia-smi mig -lgi", "nvidia-smi (mutating"],
  ] as const;
  for (const [cmd, label] of MUTATING) {
    it(`${cmd} stays with the operator`, async () => {
      const a = await analyzeCommand(cmd, ROOT);
      expect(a.risk.severity, cmd).toBe("high");
      expect(a.risk.reasons.some((r) => r.includes(label)), cmd).toBe(true);
      expect(await outcome(cmd), cmd).not.toBe("clear");
    });
  }
});

describe("`IFS= read` is the builtin, not a configured run", () => {
  it("auto-allows the idiom", async () => {
    expect(await outcome("IFS= read -r line")).toBe("clear");
    expect(await outcome("IFS=';' read -r -a ARR")).toBe("clear");
  });

  it("and the exemption stops at `read`", async () => {
    expect(await outcome("IFS=: cat /etc/passwd")).toBe("stop:outside-base");
  });
});

describe("the prompt names the script it is about to run", () => {
  it("says `script: <path>` for an executed local script", async () => {
    const store = createStore();
    const d = await decide({ type: "bash", command: "bash script.sh", cwd: ROOT } as never, store);
    if (d.kind !== "prompt") throw new Error("expected a prompt");
    const body = buildPrompt(d).body;
    expect(body).toContain("· script:");
    expect(body).toContain(path.join(ROOT, "script.sh"));
  });
});
