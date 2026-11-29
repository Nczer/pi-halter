/**
 * Command analysis unit tests.
 *
 * Maps to governing principles (see cases.test.ts):
 * - allSimple → principle 1 (write), principle 3 (code exec)
 * - hasUnsafePattern → principle 5 (always-prompt patterns)
 * - paths → principle 4 (outside cwd)
 */

import path from "node:path";
import os from "node:os";
import fs from "node:fs";
import { describe, expect, it, beforeAll, afterAll } from "vitest";
import { analyzeCommand, type CommandAnalysis } from "../analysis/command-analysis";
import { OPAQUE_VAR_DIR } from "../analysis/path-util";
import { createContractCwd, removeContractCwd } from "./hermetic-cwd";
import { canon } from "./canon";

// Resolve symlinks for path assertions (macOS: /tmp → /private/tmp, /etc → /private/etc)
const realPath = (p: string) => {
  try { return fs.realpathSync(p); } catch {
    const dir = path.dirname(p);
    const base = path.basename(p);
    try { return path.join(fs.realpathSync(dir), base); } catch { return p; }
  }
};

const home = os.homedir();
let cwd: string;

beforeAll(() => {
  cwd = createContractCwd();
});
afterAll(() => removeContractCwd(cwd));

describe("Signatures: basic", () => {
  it("single command → 1 signature", async () => {
    const a: CommandAnalysis = await analyzeCommand("ls -la", cwd);
    expect(a.signatures).toHaveLength(1);
    expect(a.signatures[0]).toBe("ls -la");
  });

  it("no flags → bare command", async () => {
    const a = await analyzeCommand("cat file.txt", cwd);
    expect(a.signatures[0]).toBe("cat");
  });

  it("git with flags captured", async () => {
    const a = await analyzeCommand("git -R add .", cwd);
    expect(a.signatures[0]).toBe("git -R");
  });

  it("P0 fix: QUOTE_DOUBLE_RE — escaped backslash in double quotes stripped correctly", async () => {
    // The regex fix: \\\\. → \\. (match single-backslash escapes, not double-backslash)
    // String with escaped backslash should be stripped as one quoted unit
    const a = await analyzeCommand('grep "test\\nfoo" file.txt', cwd);
    expect(a.signatures[0]).toBe("grep");
  });

  it("P0 fix: QUOTE_DOUBLE_RE — escaped quote inside double quotes stripped correctly", async () => {
    // String with escaped quote should be stripped as one quoted unit
    const a = await analyzeCommand('echo "hello \\"world\\"" ', cwd);
    expect(a.signatures[0]).toBe("echo");
  });
});

describe("Signatures: uv run dependency identity", () => {
  // A `uv run` fetches whatever its dependency flags name, so the dependency set
  // IS the grant's identity: one Always on `uv run --with pandas` must not cover
  // `uv run --with evil`, and a coarser grant must not prefix-match a dep form.
  it("bare uv run keeps the coarse signature (a project sync names nothing)", async () => {
    const a = await analyzeCommand("uv run python3 b.py", cwd);
    expect(a.signatures).toEqual(["uv run"]);
    expect(a.runOptionSegmentIndices).toEqual([]);
  });

  it("the dependency set is the signature", async () => {
    const a = await analyzeCommand("uv run --with pandas python3 b.py", cwd);
    expect(a.signatures).toEqual(["uv run --with pandas"]);
    expect(a.runOptionSegmentIndices).toEqual([0]);
    expect(a.ungrantableRunFormSegmentIndices).toEqual([]);
  });

  it("order and repeats are canonicalized", async () => {
    const a = await analyzeCommand("uv run --with pdfplumber --with pandas --with pandas python3 b.py", cwd);
    expect(a.signatures).toEqual(["uv run --with pandas --with pdfplumber"]);
  });

  it("uv's own options and the downloaded interpreter are part of the identity", async () => {
    const a = await analyzeCommand("uv run --with pandas --frozen -p 3.11 python3 b.py", cwd);
    expect(a.signatures).toEqual(["uv run --frozen --python 3.11 --with pandas"]);
  });

  it("an option placed before the deps does not hide them (walk fix)", async () => {
    const a = await analyzeCommand("uv run --isolated --with-requirements evil.txt python3 b.py", cwd);
    expect(a.signatures).toEqual([`uv run --isolated --with-requirements ${path.join(cwd, "evil.txt")}`]);
  });

  it("extras and pins are exact identity, not normalized", async () => {
    const a = await analyzeCommand('uv run --with "markitdown[pptx]" --with "pandas>=2.0" python3 b.py', cwd);
    expect(a.signatures).toEqual(["uv run --with markitdown[pptx] --with pandas>=2.0"]);
  });

  it("a local dependency source is named by its resolved path", async () => {
    const a = await analyzeCommand("uv run --with-editable ./pkg python3 b.py", cwd);
    expect(a.signatures).toEqual([`uv run --with-editable ${path.join(cwd, "pkg")}`]);
  });

  it("the source resolves against the RUNTIME cwd, not the invocation cwd", async () => {
    fs.mkdirSync(path.join(cwd, "sub"), { recursive: true }); // a `cd` to a missing dir fails: the cwd would not move
    const a = await analyzeCommand("cd sub && uv run --with-requirements req.txt python3 b.py", cwd);
    expect(a.signatures[1]).toEqual(`uv run --with-requirements ${path.join(cwd, "sub", "req.txt")}`);
  });

  it("an unknowable cwd leaves the source unnamed — and ungrantable", async () => {
    // `cd $(…)` moves the real cwd somewhere static analysis cannot know, so a
    // path signature would name a file the command does not read.
    const a = await analyzeCommand("cd $(dirname x) && uv run --with-requirements req.txt python3 b.py", cwd);
    expect(a.effectiveCwds[1]).toBeNull();
    expect(a.signatures[1]).toEqual("uv run --with-requirements <unresolved>");
    expect(a.ungrantableRunFormSegmentIndices).toEqual([1]);
  });

  it("a value the shell decides at run time cannot be granted", async () => {
    const expansion = await analyzeCommand('uv run --with "$PKG" python3 b.py', cwd);
    expect(expansion.signatures).toEqual(["uv run --with <unresolved>"]);
    expect(expansion.ungrantableRunFormSegmentIndices).toEqual([0]);
    const glob = await analyzeCommand("uv run --with pkg*.txt python3 b.py", cwd);
    expect(glob.ungrantableRunFormSegmentIndices).toEqual([0]);
  });

  it("a wrapper is transparent to the grant, its dependency set is not", async () => {
    const timeout = await analyzeCommand("timeout 60 uv run --with pandas python3 b.py", cwd);
    expect(timeout.signatures).toEqual(["timeout uv run --with pandas"]);
    expect(timeout.runOptionSegmentIndices).toEqual([0]);
    const env = await analyzeCommand("env FOO=1 uv run --frozen --with pandas python3 b.py", cwd);
    expect(env.signatures).toEqual(["env uv run --frozen --with pandas"]);
  });

  it("a wrapper of a non-fetch command is unaffected", async () => {
    const a = await analyzeCommand("timeout 60 curl -s example.com", cwd);
    expect(a.signatures).toEqual(["timeout curl"]);
    expect(a.runOptionSegmentIndices).toEqual([]);
  });

  it("a pipeline signs the fetching stage", async () => {
    const a = await analyzeCommand("uv run --with pandas python3 b.py | tee out", cwd);
    expect(a.signatures).toEqual(["uv run --with pandas"]);
  });

  it("a dangling source flag yields no dep identity", async () => {
    const a = await analyzeCommand("uv run --with-requirements", cwd);
    expect(a.signatures).toEqual(["uv run"]);
  });
});

describe("Signatures: compound", () => {
  it("&& chain → 2 signatures", async () => {
    const a = await analyzeCommand("ls && cat file.txt", cwd);
    expect(a.signatures).toHaveLength(2);
    expect(a.signatures[0]).toBe("ls");
    expect(a.signatures[1]).toBe("cat");
  });

  it("; chain → 3 signatures", async () => {
    const a = await analyzeCommand("ls; cat a; echo done", cwd);
    expect(a.signatures).toHaveLength(3);
  });
});

describe("Signatures: package managers (flag-value skipping)", () => {
  // Regression: `npm --prefix /x test` used to yield signature "npm /x" —
  // the flag's value was mistaken for the subcommand.
  it("skips space-separated flag values before the subcommand", async () => {
    const a = await analyzeCommand("npm --prefix /x test", cwd);
    expect(a.signatures[0]).toBe("npm test");
  });

  it("skips inline flag values before the subcommand", async () => {
    const a = await analyzeCommand("npm --prefix=/x test", cwd);
    expect(a.signatures[0]).toBe("npm test");
  });

  it("cargo --manifest-path <file> build → cargo build", async () => {
    const a = await analyzeCommand("cargo --manifest-path Cargo.toml build", cwd);
    expect(a.signatures[0]).toBe("cargo build");
  });

  it("pip --cache-dir <dir> install → pip install", async () => {
    const a = await analyzeCommand("pip --cache-dir /tmp/c install foo", cwd);
    expect(a.signatures[0]).toBe("pip install");
  });

  it("plain subcommand unchanged", async () => {
    const a = await analyzeCommand("npm test", cwd);
    expect(a.signatures[0]).toBe("npm test");
  });

  it("flags only → bare command", async () => {
    const a = await analyzeCommand("npm -v", cwd);
    expect(a.signatures[0]).toBe("npm");
  });
});

describe("Segments: basic", () => {
  it("single command → 1 segment", async () => {
    const a = await analyzeCommand("ls -la", cwd);
    expect(a.segments).toHaveLength(1);
    expect(a.segments[0]).toBe("ls -la");
  });

  it("pipeline → 1 segment", async () => {
    const a = await analyzeCommand("cat a | grep b", cwd);
    expect(a.segments).toHaveLength(1);
    expect(a.segments[0]).toContain("|");
  });

  it("&& → 2 segments", async () => {
    const a = await analyzeCommand("ls && cat a", cwd);
    expect(a.segments).toHaveLength(2);
  });
});

describe("allSimple: safe commands", () => {
  it("ls is simple", async () => {
    expect((await analyzeCommand("ls -la", cwd)).safety.isSimple).toBe(true);
  });

  it("cat is simple", async () => {
    expect((await analyzeCommand("cat file.txt", cwd)).safety.isSimple).toBe(true);
  });

  it("grep is simple", async () => {
    expect((await analyzeCommand("grep pattern file.txt", cwd)).safety.isSimple).toBe(true);
  });

  it("mkdir -p is simple", async () => {
    expect((await analyzeCommand("mkdir -p newdir", cwd)).safety.isSimple).toBe(true);
  });

  it("touch is simple", async () => {
    expect((await analyzeCommand("touch file.txt", cwd)).safety.isSimple).toBe(true);
  });
});

describe("allSimple: unsafe commands", () => {
  it("rm is not simple", async () => {
    expect((await analyzeCommand("rm file.txt", cwd)).safety.isSimple).toBe(false);
  });

  it("sed -i is not simple", async () => {
    expect((await analyzeCommand("sed -i s/a/b/ file.txt", cwd)).safety.isSimple).toBe(false);
  });

  it("perl -pi is not simple", async () => {
    expect((await analyzeCommand("perl -pi -e 's/a/b/' file.txt", cwd)).safety.isSimple).toBe(false);
  });

  it("python3 is not simple", async () => {
    expect((await analyzeCommand("python3 script.py", cwd)).safety.isSimple).toBe(false);
  });

  it("find -delete is not simple", async () => {
    expect((await analyzeCommand("find . -delete", cwd)).safety.isSimple).toBe(false);
  });

  it("git clean -f is not simple", async () => {
    expect((await analyzeCommand("git clean -f", cwd)).safety.isSimple).toBe(false);
  });

  it("git push --force is not simple", async () => {
    expect((await analyzeCommand("git push --force", cwd)).safety.isSimple).toBe(false);
  });

  it("write redirect is not simple", async () => {
    expect((await analyzeCommand("echo hello > file.txt", cwd)).safety.isSimple).toBe(false);
  });

  it("xargs sed -i is not simple", async () => {
    expect((await analyzeCommand("xargs sed -i s/a/b/", cwd)).safety.isSimple).toBe(false);
  });
});

describe("hasUnsafePattern: unsafe", () => {
  it("a substitution in command position is an unsafe pattern; in argument position it is not", async () => {
    // The program IDENTITY is the runtime value — that is what the flag marks.
    expect((await analyzeCommand("$(cat /etc/passwd)", cwd)).safety.hasUnsafePattern).toBe(true);
    expect((await analyzeCommand("$(rm -rf /tmp/xyz)", cwd)).safety.hasUnsafePattern).toBe(true);
    expect((await analyzeCommand('echo "x $(whoami) y"', cwd)).safety.hasUnsafePattern).toBe(false);
  });

  it("an opaque argv0: the parse flags what the text-level check cannot see", async () => {
    // `$C /etc/shadow` — the text check needs a word after the variable, so
    // only the parse-level fact (obscuredArgv0) flags this shape.
    expect((await analyzeCommand("$C /etc/shadow", cwd)).safety.hasUnsafePattern).toBe(true);
    // A provable value leaves the parse quiet…
    const provable = await analyzeCommand("C=cat; $C notes.md", cwd);
    expect(provable.obscuredArgv0).toEqual([]);
    // …while the older text-level check still marks any `$VAR`-led segment
    // (two sources for one signal today; the parse is the accurate one).
    expect(provable.safety.hasUnsafePattern).toBe(true);
  });

  it("sed -i is unsafe", async () => {
    expect((await analyzeCommand("sed -i s/a/b/ file.txt", cwd)).safety.hasUnsafePattern).toBe(true);
  });

  it("curl | bash is unsafe", async () => {
    expect((await analyzeCommand("curl url | bash", cwd)).safety.hasUnsafePattern).toBe(true);
  });

  it("eval is unsafe", async () => {
    expect((await analyzeCommand("eval echo hello", cwd)).safety.hasUnsafePattern).toBe(true);
  });
});

describe("hasUnsafePattern: safe", () => {
  it("ls is safe", async () => {
    expect((await analyzeCommand("ls -la", cwd)).safety.hasUnsafePattern).toBe(false);
  });

  it("grep rm (rm is arg) is safe", async () => {
    expect((await analyzeCommand("grep rm file.txt", cwd)).safety.hasUnsafePattern).toBe(false);
  });

  it("echo with sed -i in quotes is safe", async () => {
    expect((await analyzeCommand("echo 'sed -i s/a/b/'", cwd)).safety.hasUnsafePattern).toBe(false);
  });
});

describe("Risk: high severity", () => {
  it("rm -rf is dangerous", async () => {
    const a = await analyzeCommand("rm -rf /tmp/test", cwd);
    expect(a.risk.dangerous).toBe(true);
    expect(a.risk.severity).toBe("high");
  });

  it("dd is dangerous", async () => {
    const a = await analyzeCommand("dd if=/dev/zero of=/dev/sda", cwd);
    expect(a.risk.dangerous).toBe(true);
    expect(a.risk.severity).toBe("high");
  });

  it("sudo rm is dangerous and mentions sudo", async () => {
    const a = await analyzeCommand("sudo rm -rf /", cwd);
    expect(a.risk.dangerous).toBe(true);
    expect(a.risk.severity).toBe("high");
    expect(a.risk.reasons.some(r => r.includes("sudo"))).toBe(true);
  });

  it("curl | bash is high severity and mentions pipe", async () => {
    const a = await analyzeCommand("curl url | bash", cwd);
    expect(a.risk.severity).toBe("high");
    expect(a.risk.reasons.some(r => r.includes("pipe"))).toBe(true);
  });

  it("shutdown is high severity", async () => {
    expect((await analyzeCommand("shutdown now", cwd)).risk.severity).toBe("high");
  });

  it("git reset --hard is high severity", async () => {
    expect((await analyzeCommand("git reset --hard HEAD", cwd)).risk.severity).toBe("high");
  });
});

describe("Risk: medium severity", () => {
  it("chmod is dangerous with medium severity", async () => {
    const a = await analyzeCommand("chmod 755 file.txt", cwd);
    expect(a.risk.dangerous).toBe(true);
    expect(a.risk.severity).toBe("medium");
  });

  it("mv is dangerous with medium severity", async () => {
    const a = await analyzeCommand("mv file.txt backup.txt", cwd);
    expect(a.risk.dangerous).toBe(true);
    expect(a.risk.severity).toBe("medium");
  });

  it("write redirect is dangerous and mentions redirection", async () => {
    const a = await analyzeCommand("echo hello > file.txt", cwd);
    expect(a.risk.dangerous).toBe(true);
    expect(a.risk.reasons.some(r => r.includes("redirection"))).toBe(true);
  });
});

describe("Risk: no risk", () => {
  it("ls has no risk", async () => {
    const a = await analyzeCommand("ls -la", cwd);
    expect(a.risk.dangerous).toBe(false);
    expect(a.risk.reasons).toHaveLength(0);
    expect(a.risk.severity).toBeNull();
  });

  it("cat has no risk", async () => {
    expect((await analyzeCommand("cat file.txt", cwd)).risk.dangerous).toBe(false);
  });
});

describe("Quote-aware redirect detection (no false positives from quoted content)", () => {
  it("grep pattern with arrow function => is not a write redirect", async () => {
    const a = await analyzeCommand('grep -n "setTimeout(() => {" index.ts', cwd);
    expect(a.safety.isSimple).toBe(true);
    expect(a.safety.canBeAutoAllowed).toBe(true);
    expect(a.risk.dangerous).toBe(false);
    expect(a.risk.reasons.some(r => r.includes("redirection"))).toBe(false);
  });

  it("grep alternation pattern with => across newline is not a write redirect", async () => {
    const a = await analyzeCommand('grep -n "setTimeout(() =>\n{" index.ts', cwd);
    expect(a.safety.canBeAutoAllowed).toBe(true);
    expect(a.risk.reasons.some(r => r.includes("redirection"))).toBe(false);
  });

  it("quoted string containing > is not a write redirect (echo)", async () => {
    const a = await analyzeCommand('echo "foo > bar"', cwd);
    expect(a.safety.canBeAutoAllowed).toBe(true);
    expect(a.risk.reasons.some(r => r.includes("redirection"))).toBe(false);
  });

  it("quoted grep pattern containing < is not an input redirect", async () => {
    const a = await analyzeCommand('grep "a < b" file.txt', cwd);
    expect(a.risk.reasons.some(r => r.includes("input redirection"))).toBe(false);
  });

  it("real redirect to quoted filename IS detected", async () => {
    const a = await analyzeCommand('echo hello > "out file.txt"', cwd);
    expect(a.safety.isSimple).toBe(false);
    expect(a.risk.reasons.some(r => r.includes("redirection"))).toBe(true);
  });

  it("real unquoted write redirect still flagged", async () => {
    const a = await analyzeCommand('echo hello > file.txt', cwd);
    expect(a.safety.isSimple).toBe(false);
    expect(a.risk.dangerous).toBe(true);
  });
});

describe("isFirstTokenRelativePath: direct unit tests", () => {
  it("./foo is relative", async () => {
    const a = await analyzeCommand("./foo", cwd);
    expect(a.safety.isSimple).toBe(false);
  });

  it("../foo is relative", async () => {
    const a = await analyzeCommand("../foo", cwd);
    expect(a.safety.isSimple).toBe(false);
  });

  it("./bar/baz is relative", async () => {
    const a = await analyzeCommand("./bar/baz", cwd);
    expect(a.safety.isSimple).toBe(false);
  });

  it("/absolute/foo is NOT relative", async () => {
    const a = await analyzeCommand("/bin/cat file.txt", cwd);
    expect(a.safety.isSimple).toBe(true);
  });

  it("bare command is NOT relative", async () => {
    const a = await analyzeCommand("cat file.txt", cwd);
    expect(a.safety.isSimple).toBe(true);
  });
});

describe("allSimple: relative path edge cases", () => {
  it("./scripts/foo.sh | grep bar — pipeline stage with relative path is not simple", async () => {
    const a = await analyzeCommand("ls | ./scripts/foo.sh | grep bar", cwd);
    expect(a.safety.isSimple).toBe(false);
  });

  it("./scripts/foo.sh && ls — compound with relative path is not simple", async () => {
    const a = await analyzeCommand("./scripts/foo.sh && ls", cwd);
    expect(a.safety.isSimple).toBe(false);
  });

  it("./scripts/foo.sh 2>/dev/null — relative path with redirect is not simple", async () => {
    const a = await analyzeCommand("./scripts/foo.sh 2>/dev/null", cwd);
    expect(a.safety.isSimple).toBe(false);
  });

  it("bash -c './scripts/foo.sh' — nested script execution is not simple (bash not in allowlist)", async () => {
    const a = await analyzeCommand("bash -c './scripts/foo.sh'", cwd);
    expect(a.safety.isSimple).toBe(false);
  });

  it("timeout 30 ./scripts/foo.sh — wrapper + relative path is not simple", async () => {
    const a = await analyzeCommand("timeout 30 ./scripts/foo.sh", cwd);
    expect(a.safety.isSimple).toBe(false);
  });

  it("timeout 30 ls — wrapper + allowed command is simple", async () => {
    const a = await analyzeCommand("timeout 30 ls", cwd);
    expect(a.safety.isSimple).toBe(true);
  });

  it("find . -exec bash -c 'rm {}' \\; — find exec bash IS caught (shell interpreters treated as write-capable)", async () => {
    const a = await analyzeCommand("find . -exec bash -c 'rm {}' \\;", cwd);
    expect(a.safety.isSimple).toBe(false);
    expect(a.safety.hasUnsafePattern).toBe(true);
  });

  it("find . -exec rm {} \\; — find exec rm IS caught", async () => {
    const a = await analyzeCommand("find . -exec rm {} \\;", cwd);
    expect(a.safety.isSimple).toBe(false);
  });
});

describe("hasUnsafePattern: relative path edge cases", () => {
  it("./scripts/foo.sh is not flagged as unsafe (just not simple)", async () => {
    const a = await analyzeCommand("./scripts/foo.sh", cwd);
    expect(a.safety.hasUnsafePattern).toBe(false);
  });

  it("bash -c './scripts/foo.sh' is unsafe (bash -c pattern)", async () => {
    const a = await analyzeCommand("bash -c './scripts/foo.sh'", cwd);
    expect(a.safety.hasUnsafePattern).toBe(true);
  });
});

describe("Signature store round-trip: relative paths", () => {
  it("relative path signature is stored correctly", async () => {
    const a = await analyzeCommand("./scripts/foo.sh", cwd);
    expect(a.signatures).toContain("./scripts/foo.sh");
  });

  it("relative path signature after approval does NOT auto-allow via store", async () => {
    const { decide } = await import("../decide/engine");
    const { createStore } = await import("../gate/store");
    const store = createStore();
    store.addAllowed({ bashSigs: ["./scripts/foo.sh"] });
    const d = await decide({ type: "bash", command: "./scripts/foo.sh", cwd }, store);
    // Relative-path segments must never inherit bare-name grants — a
    // repo-shipped executable would otherwise inherit session grants.
    expect(d.kind).toBe("prompt");
  });
});

describe("Paths: extraction", () => {
  it("extracts absolute path", async () => {
    expect((await analyzeCommand("cat /etc/hosts", cwd)).paths).toContain(realPath("/etc/hosts"));
  });

  it("resolves tilde path", async () => {
    const a = await analyzeCommand("cat ~/foo", cwd);
    expect(a.paths.length).toBeGreaterThan(0);
    expect(a.paths[0]).toBe(path.join(home, "foo"));
  });

  it("does not extract relative paths", async () => {
    expect((await analyzeCommand("cat src/index.ts", cwd)).paths).toHaveLength(0);
  });

  it("extracts redirect path", async () => {
    expect((await analyzeCommand("echo hello > /tmp/out.txt", cwd)).paths).toContain(realPath("/tmp/out.txt"));
  });

  it("filters /dev/null from paths", async () => {
    expect((await analyzeCommand("echo hello 2>/dev/null", cwd)).paths).toHaveLength(0);
  });

  it("extracts / root path from find /", async () => {
    const a = await analyzeCommand("find / -iname '*.txt'", cwd);
    expect(a.paths).toContain("/");
  });

  it("extracts / root path from find / | grep pipeline", async () => {
    const a = await analyzeCommand("find / -iname '*gallop*' 2>/dev/null | grep -v proc | head -50", cwd);
    expect(a.paths).toContain("/");
  });
});

describe("Paths: outside cwd detection for root filesystem", () => {
  it("find / has outsidePaths (root is outside cwd)", async () => {
    const a = await analyzeCommand("find / -iname '*.txt'", cwd, {
      isInsideAllowedDir: () => false,
    });
    expect(a.prompt.outsidePaths).toContain("/");
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("find / | grep pipeline has outsidePaths", async () => {
    const a = await analyzeCommand("find / -iname '*gallop*' 2>/dev/null | grep -v proc | head -50", cwd, {
      isInsideAllowedDir: () => false,
    });
    expect(a.prompt.outsidePaths).toContain("/");
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("needsPathApproval is true when / is outside cwd", async () => {
    const a = await analyzeCommand("find / -iname '*.txt'", cwd, {
      isInsideAllowedDir: () => false,
    });
    // canBeAutoAllowed is about unsafe patterns only. Outside path gating
    // happens in SafetyRule via needsPathApproval.
    expect(a.prompt.needsPathApproval).toBe(true);
  });
});

describe("symlinkHops: written→resolved chain for prompt display", () => {
  const prefix = fs.mkdtempSync(path.join(home, ".halter-hop-"));
  afterAll(() => fs.rmSync(prefix, { recursive: true, force: true }));
  const real = path.join(prefix, "real");
  fs.mkdirSync(real);
  const link = path.join(prefix, "link");
  fs.symlinkSync(real, link);

  it("keeps only hops whose resolved location is in the outside set", async () => {
    const a = await analyzeCommand(`cat ${link}/f.txt`, cwd, {
      isInsideAllowedDir: () => false,
    });
    expect(a.prompt.symlinkHops).toEqual([
      { written: `${link}/f.txt`, resolved: `${real}/f.txt` },
    ]);
  });

  it("in-bar symlink (inside cwd) leaves no hop in the prompt set", async () => {
    const inReal = path.join(cwd, "real");
    const inLink = path.join(cwd, "link");
    fs.mkdirSync(inReal);
    try {
      fs.symlinkSync(inReal, inLink);
      const a = await analyzeCommand(`cat ${inLink}/f.txt`, cwd, {
        isInsideAllowedDir: () => false,
      });
      expect(a.prompt.symlinkHops).toEqual([]);
    } finally {
      fs.rmSync(inLink);
      fs.rmSync(inReal, { recursive: true, force: true });
    }
  });
});

describe("a path-qualified program is barred at the path the shell was told (D34)", () => {
  // `~/.local/bin/tsc` in miniature: a launcher directory the operator runs
  // from, holding a name that points at a payload tree somewhere else. Before
  // D34 the bar tested the REALPATH, so the prompt stopped on
  // `…/lib/node_modules/typescript/bin` — a folder the command text never
  // carried — and offered `Always` for that folder, while the thing actually
  // exec'd stayed in the directory the operator did type (2026-11-28).
  const prefix = fs.mkdtempSync(path.join(home, ".halter-argv0-"));
  afterAll(() => fs.rmSync(prefix, { recursive: true, force: true }));
  const payload = path.join(prefix, "payload");
  const bin = path.join(prefix, "bin");
  fs.mkdirSync(payload, { recursive: true });
  fs.mkdirSync(bin, { recursive: true });
  const toolReal = path.join(payload, "tool");
  fs.writeFileSync(toolReal, "#!/bin/sh\nexit 0\n");
  fs.chmodSync(toolReal, 0o755);
  const tool = path.join(bin, "tool");
  fs.symlinkSync(toolReal, tool);

  it("the outside set and the Always grant name the written directory", async () => {
    const a = await analyzeCommand(`${tool} --version`, cwd, {
      isInsideAllowedDir: () => false,
    });
    expect(a.prompt.outsidePaths).toContain(tool);
    expect(a.prompt.outsidePaths).not.toContain(toolReal);
    expect(a.prompt.outsideDirs).toContain(bin);
    expect(a.prompt.outsideDirs).not.toContain(payload);
  });

  it("the symlink line still shows where the name points", async () => {
    const a = await analyzeCommand(`${tool} --version`, cwd, {
      isInsideAllowedDir: () => false,
    });
    expect(a.prompt.symlinkHops).toEqual([
      { written: tool, resolved: toolReal, writtenAt: tool },
    ]);
  });

  it("a hop the bar never reached still shows no line", async () => {
    // The written path is INSIDE the base, so nothing stopped: a program word
    // must not turn every symlinked launcher into a `symlink:` row.
    const inBin = path.join(cwd, "bin");
    fs.mkdirSync(inBin, { recursive: true });
    const inTool = path.join(inBin, "tool");
    try {
      fs.symlinkSync(toolReal, inTool);
      const a = await analyzeCommand(`${inTool} --version`, cwd, {
        isInsideAllowedDir: () => false,
      });
      expect(a.prompt.outsidePaths ?? []).not.toContain(toolReal);
      expect(a.prompt.symlinkHops).toEqual([]);
    } finally {
      fs.rmSync(inTool);
    }
  });
});

describe("outsideDirs: unbound-token locations are not grantable", () => {
  const prefix = fs.mkdtempSync(path.join(home, ".halter-od-"));
  afterAll(() => fs.rmSync(prefix, { recursive: true, force: true }));

  it("a lone unbound token leaves no grantable dir (marker forces approval)", async () => {
    const a = await analyzeCommand(`grep -rn x ${prefix}/$e/*.ts`, cwd, {
      isInsideAllowedDir: () => false,
    });
    // The token's raw text is not a location (D12): it is excluded from the
    // approval bar, so neither its dirname nor its static prefix is offered
    // as a grant (both would be dead — the marker still stops, and an unbound
    // value can contain `..`). The marker keeps forcing approval.
    expect(a.prompt.outsideDirs).toEqual([]);
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("keeps only dirs backed by concrete outside paths", async () => {
    const a = await analyzeCommand(`cat ${prefix}/$e/*.ts ${prefix}/real.txt`, cwd, {
      isInsideAllowedDir: () => false,
    });
    // real.txt is a concrete outside path → its dir is a live grant. The
    // token's dirname is not (its raw text is excluded from the bar).
    expect(a.prompt.outsideDirs).toContain(prefix);
    expect(a.prompt.outsideDirs).not.toContain(`${prefix}/$e`);
  });

  it("keeps the unknown-cwd marker (display of an unresolvable base)", async () => {
    // A var-target cd nulls the base → the || side emits <unresolved-cwd>
    // paths. The marker is display-only (never grantable) but must stay in
    // outsideDirs — the prompt shows the base could be anywhere.
    const a = await analyzeCommand(`cd $D && ls f || cat x`, cwd, {
      isInsideAllowedDir: () => false,
    });
    expect(a.prompt.outsideDirs).toContain("<unresolved-cwd>");
  });
});

describe("outsideDirs: a brace group is asked at a folder a run can match (3.44.0 → 2b)", () => {
  // unresolved.jsonl 2026-08-… era: `ls ~/{Applications,apps,bin,.local/bin}` is
  // ONE token to the parser, so its dirname cut inside the group and yielded
  // `$HOME/{Applications,apps,bin,.local` — text no shell can produce. The intent
  // pass minted it into the session READ bar while the four real dirs got
  // nothing, so the command stopped again on every run: a grant that can never
  // bind is not convergence. 3.44.0 answered that by REFUSING any dir with a
  // brace in it — which kept the stop firing but left the command with no option
  // that could ever work. Step 2b fixes the model instead: the group opens into
  // the names it spells, and a group the caps refuse offers the folder every
  // expansion must sit under. A brace-carved dir is now unproducible by
  // construction, so the filter is gone; these pins keep the shape honest.
  const bar = {
    isInsideAllowedDir: () => false,
    isInsideAllowedWriteDir: () => false,
  };

  it("a group spanning `/` opens into its branches, and the dirs are the real ones", async () => {
    const a = await analyzeCommand(`ls ~/{Applications,apps,bin,.local/bin}`, cwd, bar);
    expect(a.paths).toEqual([
      canon(`${home}/Applications`), canon(`${home}/apps`),
      canon(`${home}/bin`), canon(`${home}/.local/bin`),
    ]);
    expect(a.prompt.outsideDirs!.filter((d) => d.includes("{"))).toEqual([]);
    expect(a.prompt.outsidePaths!.length).toBeGreaterThan(0);
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("two groups in one word open across both — four places, no brace text", async () => {
    const a = await analyzeCommand(`ls ${home}/halt-pfx-{a,b}/{c,d}/f`, cwd, bar);
    expect(a.paths).toEqual([
      canon(`${home}/halt-pfx-a/c/f`), canon(`${home}/halt-pfx-a/d/f`),
      canon(`${home}/halt-pfx-b/c/f`), canon(`${home}/halt-pfx-b/d/f`),
    ]);
    expect(a.prompt.outsideDirs).toEqual([
      canon(`${home}/halt-pfx-a/c`), canon(`${home}/halt-pfx-a/d`),
      canon(`${home}/halt-pfx-b/c`), canon(`${home}/halt-pfx-b/d`),
    ]);
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("a group the caps refuse names no place, stops, and offers the folder it sits in", async () => {
    const many = `{${Array.from({ length: 17 }, (_, i) => `n${i}`).join(",")}}`;
    const a = await analyzeCommand(`ls ${home}/${many}`, cwd, bar);
    expect(a.paths).toEqual([canon(home)]); // the anchor, not the typed token
    expect(a.prompt.outsideDirs).toEqual([canon(home)]);
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("a range is asked at its folder too — it names no place either", async () => {
    const a = await analyzeCommand(`ls ${home}/{1..200}`, cwd, bar);
    expect(a.paths).toEqual([canon(home)]);
    expect(a.prompt.outsideDirs).toEqual([canon(home)]);
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("no over-refusal: a brace suffix below the dirname keeps the real dir", async () => {
    // `/home/u/pfx-{a,b}.conf` opens into two names in ONE folder, so the grant
    // is that folder — the case 3.44.0's filter had to special-case is now just
    // an ordinary two-branch group.
    const a = await analyzeCommand(`cat ${home}/halt-pfx-{a,b}.conf`, cwd, bar);
    expect(a.paths).toEqual([canon(`${home}/halt-pfx-a.conf`), canon(`${home}/halt-pfx-b.conf`)]);
    expect(a.prompt.outsideDirs).toContain(home);
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("the write tier refuses it too — an \"Always: write\" could not bind", async () => {
    const a = await analyzeCommand(`rm -rf ${home}/halt-pfx-{a,b}`, cwd, bar);
    expect(a.prompt.outsideWriteDirs!.filter((d) => d.includes("{"))).toEqual([]);
    expect(a.prompt.outsideWritePaths!.length).toBeGreaterThan(0);
    expect(a.prompt.needsWriteApproval).toBe(true);
  });
});

describe("outsideDirs: the root is never an approvable folder (step 1)", () => {
  // Corpus replay of the step-1 refactor (the frozen .log rows + 37 probes for
  // the moved seams): `ls /optfoo && ls /opt` gained `/` in the dir list. That
  // is the honest containment answer — `/optfoo` really does sit under `/` — but
  // the old prefix test could never match `/`, so the grant was dead by accident
  // and a session-wide "everything readable" grant appeared the moment one
  // containment verb answered the root correctly. Refused, as 3.44.0 refused a
  // brace dir: a folder no operator meant is not a grant; the stop still fires
  // because the approval comes from the PATH set.
  const bar = {
    isInsideAllowedDir: () => false,
    isInsideAllowedWriteDir: () => false,
  };

  it("no `/` among the read dirs, and the read still stops", async () => {
    const a = await analyzeCommand("ls /halt-pfx-nonexistent/x", cwd, bar);
    expect(a.prompt.outsideDirs!.includes("/")).toBe(false);
    expect(a.prompt.outsidePaths).toContain("/halt-pfx-nonexistent/x");
    expect(a.prompt.needsPathApproval).toBe(true);
  });

  it("no `/` among the write dirs, and the write still stops", async () => {
    const a = await analyzeCommand("rm -rf /halt-pfx-nonexistent/y", cwd, bar);
    expect(a.prompt.outsideWriteDirs!.includes("/")).toBe(false);
    expect(a.prompt.outsideWritePaths!.length).toBeGreaterThan(0);
    expect(a.prompt.needsWriteApproval).toBe(true);
  });

  it("no over-refusal: a real folder one level down is still a grant", async () => {
    const a = await analyzeCommand("cat /etc/hosts", cwd, bar);
    expect(a.prompt.outsideDirs).toContain(canon("/etc"));
  });
});

describe("confirmed resolutions converge the approval bar (D12)", () => {
  const prefix = fs.mkdtempSync(path.join(home, ".halter-cf-"));
  afterAll(() => fs.rmSync(prefix, { recursive: true, force: true }));
  const token = `${prefix}/$e/f.txt`;
  const opts = (confirmed: Map<string, string[]> | null) => ({
    isInsideAllowedDir: () => false,
    getConfirmedResolution: confirmed
      ? (t: string) => confirmed.get(t) ?? null
      : undefined,
  });

  it("unconfirmed → the marker keeps the token outside (approval forced)", async () => {
    const a = await analyzeCommand(`cat ${token}`, cwd, opts(null));
    expect(a.prompt.needsPathApproval).toBe(true);
    expect(a.prompt.outsidePaths?.some((p) => p.startsWith(`${OPAQUE_VAR_DIR}/`))).toBe(true);
    // The raw token text is not a location — it never joins the approval bar.
    expect(a.prompt.outsidePaths).not.toContain(token);
  });

  it("confirmed all-in-bar → no outside paths (auto-allowable, no LLM)", async () => {
    const a = await analyzeCommand(`cat ${token}`, cwd, opts(new Map([[token, [`${cwd}/sub`]]])));
    expect(a.prompt.outsidePaths).toEqual([]);
    expect(a.prompt.needsPathApproval).toBe(false);
  });

  it("confirmed one-out-of-bar → exactly the outside dir is named (grantable)", async () => {
    const a = await analyzeCommand(
      `cat ${token}`, cwd, opts(new Map([[token, [`${cwd}/sub`, prefix]]])),
    );
    expect(a.prompt.needsPathApproval).toBe(true);
    expect(a.prompt.outsidePaths).toEqual([prefix]);
    expect(a.prompt.outsidePaths).not.toContain(token);
    // The outside dir is a live grant for "Always (paths)" — one click converges.
    expect(a.prompt.outsideDirs).toContain(prefix);
  });
});

describe("Tilde path tokens (word-initial ~)", () => {
  // 2026-09-06: isPathCandidate only accepted `~/…`, so bare `~` and
  // `~user` never joined the path set — `du ~` was a recursive $HOME read
  // the analyzer never saw.
  it("bare ~ joins the path set (as $HOME)", async () => {
    const a = await analyzeCommand("ls ~", cwd);
    expect(a.paths).toContain(home);
  });

  it("~user joins the path set (/home/<user>)", async () => {
    const a = await analyzeCommand("ls ~root", cwd);
    expect(a.paths).toContain(canon("/home/root"));
  });

  it("~user/… resolves below the modeled home", async () => {
    const a = await analyzeCommand("cat ~root/.bashrc", cwd);
    expect(a.paths).toContain(canon("/home/root/.bashrc"));
  });

  it("cd ~ is navigation, not a path (control)", async () => {
    const a = await analyzeCommand("cd ~", cwd);
    expect(a.paths).not.toContain(home);
  });
});

// ── round 7 (3.53.0): git's operands are decided by the SUBCOMMAND ──
//
// git stayed out of the path-aware table for a good reason — its arguments are
// revisions and refs (`origin/main`, `HEAD~2`), and a generic "operands are
// paths" rule invents locations in the current folder. What it paid for that
// was worse than the cost of going in: nothing was minted at all, so
// `git apply /var/x.patch` — an out-of-folder patch read — auto-allowed with no
// location in the packet (2026-11-13 probe; the 11-10 ledger row where the judge
// reported `/tmp/halter-mac.patch` as a floor blind spot was this gap, not
// judge noise). The rule: mint only what the subcommand states outright.

describe("git: the subcommand's own words reach the path set", () => {
  // An anonymized out-of-folder root: identity on both platforms (`/Users`
  // exists on macOS, the walk-up stops at / on Linux).
  const OUT = "/Users/u/elsewhere";

  it("an out-of-folder patch is a read the bar can see", async () => {
    const a = await analyzeCommand(`git apply ${OUT}/x.patch`, cwd);
    expect(a.paths).toEqual([`${OUT}/x.patch`]);
    expect(a.writePaths).toEqual([]);
  });

  it("the repository a location flag names is a write for apply/am", async () => {
    const a = await analyzeCommand(`git -C ${OUT} apply --index -p2 rel.patch`, cwd);
    expect(a.paths).toEqual([OUT]);
    expect(a.writePaths).toEqual([OUT]);
    // apply/am's own options carry their value inline (`--index`, `-p2`), so the
    // bare-relative patch is the only operand left — and it stays unminted.
  });

  it("-C and --git-dir name the place in every spelling the shell allows", async () => {
    // What these shapes prompted on was always honest; the prompt just had no
    // folder to hand over, so "always allow this folder" was not on offer.
    for (const [cmd, place] of [
      [`git -C ${OUT} status`, OUT],
      [`git -C${OUT} status`, OUT],
      [`git --git-dir=${OUT}/g status`, `${OUT}/g`],
      [`git --git-dir ${OUT}/g status`, `${OUT}/g`],
      [`git --work-tree=${OUT}/w status`, `${OUT}/w`],
    ] as const) {
      const a = await analyzeCommand(cmd, cwd);
      expect(a.paths, cmd).toEqual([place]);
      expect(a.writePaths, cmd).toEqual([]);
    }
    // The same flag on a write subcommand makes that place a WRITE.
    const a = await analyzeCommand(`git -C${OUT} init`, cwd);
    expect(a.paths).toEqual([OUT]);
    expect(a.writePaths).toEqual([OUT]);
  });

  it("a folder `git init` creates is a write operand, not a read", async () => {
    // Minting it as a READ would have been the bypass: `~/.pi` and the other
    // read-allowed dirs carry no write grant, so the write bar never saw it.
    const a = await analyzeCommand(`git init ${OUT}/repo`, cwd);
    expect(a.paths).toEqual([`${OUT}/repo`]);
    expect(a.writePaths).toEqual([`${OUT}/repo`]);
    // A bare operand stays unminted like every other command's bare word; the
    // base carries it (see the base goldens in test/cwd-threading.test.ts).
    const b = await analyzeCommand("git init sub", cwd);
    expect(b.paths).toEqual([]);
    expect(b.writePaths).toEqual([]);
  });

  it("a mailbox is a read while the tree is the write", async () => {
    const a = await analyzeCommand(`git -C ${OUT} am ${OUT}/1.mbox`, cwd);
    expect(a.paths).toEqual([OUT, `${OUT}/1.mbox`]);
    expect(a.writePaths).toEqual([OUT]);
  });

  it("a commit message file is a read, never a write", async () => {
    const a = await analyzeCommand(`git commit -q -F ${OUT}/msg.txt`, cwd);
    expect(a.paths).toEqual([`${OUT}/msg.txt`]);
    expect(a.writePaths).toEqual([]);
  });

  it("revisions and refs invent no locations", async () => {
    for (const cmd of [
      "git status",
      "git log origin/main..HEAD --oneline",
      "git checkout main",
      "git commit -m msg",
      "git push origin HEAD",
      "git diff HEAD~2",
    ]) {
      const a = await analyzeCommand(cmd, cwd);
      expect(a.paths, cmd).toEqual([]);
      expect(a.writePaths, cmd).toEqual([]);
    }
  });

  it("a bare-relative patch operand stays unminted — the base carries it (gap (b))", async () => {
    // Minting `rel.patch` against the PARSE-time cwd invented a location after a
    // `cd`, and a resolvable operand suppresses the base flag: measured with
    // that rule in place, `cd repo && git apply rel.patch` AUTO-ALLOWED. The
    // coarse base prompt (baseWriteAccess, D-h) is the honest outcome while
    // operand minting stays as it is — docs/dspa-redesign.md, known gaps.
    const a = await analyzeCommand("git apply rel.patch", cwd);
    expect(a.paths).toEqual([]);
    expect(a.writePaths).toEqual([]);
  });

  it("the mutating family makes the named repository a WRITE", async () => {
    // The location flag minted the repository as a READ for every subcommand
    // (2026-11-29), so in a folder the read bar admits — `~/.pi`, or any granted
    // dir — these reached the judge with an EMPTY write set: nothing for the
    // write bar to check, and `checkout main` / `stash push` / `reset HEAD~1`
    // auto-allowed without even reaching one. `apply`/`am`/`init` already minted
    // it; the rest of the family was the inconsistency.
    for (const verb of [
      "clean -fd", "reset --hard", "checkout -- .", "restore .", "switch main",
      "stash drop", "gc --prune=now", "branch -D x", "worktree remove /tmp/wt",
      "rm -r dir", "add .", "commit -m msg", "push origin main", "fetch",
    ]) {
      const a = await analyzeCommand(`git -C ${OUT} ${verb}`, cwd);
      expect(a.writePaths, verb).toEqual([OUT]);
    }
    // The reporting forms of the SAME verbs stay a read — `git stash list`
    // destroys nothing, and a bar that stopped it priced the verb's name.
    for (const verb of [
      "status", "log --oneline", "diff HEAD~2", "stash list", "branch -a", "tag",
      "worktree list", "remote show origin", "reflog", "config --get user.name",
      "clean -n", "commit --dry-run",
    ]) {
      const a = await analyzeCommand(`git -C ${OUT} ${verb}`, cwd);
      expect(a.paths, verb).toEqual([OUT]);
      expect(a.writePaths, verb).toEqual([]);
    }
  });

  it("clone mints the folder it lays down; a remote source is no location", async () => {
    const a = await analyzeCommand(`git clone ${OUT}/repo.git ${OUT}/copy`, cwd);
    expect(a.paths).toEqual([`${OUT}/repo.git`, `${OUT}/copy`]);
    expect(a.writePaths).toEqual([`${OUT}/copy`]);
    // With no destination the new folder lands in the folder the command runs in
    // — the base carries it, as for a bare-relative operand.
    const b = await analyzeCommand("git clone https://example.invalid/x.git dest", cwd);
    expect(b.paths).toEqual([]);
    expect(b.writePaths).toEqual([]);
  });
});
