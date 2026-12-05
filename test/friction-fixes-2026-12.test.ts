import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { analyzeCommand } from "../analysis/command-analysis";
import { checkCommandForCredentialPaths } from "../analysis/credentials";
import { tokenizeSegment } from "../analysis/tokenizer";
import { checkDspaGate, intentGuardFaults } from "../gate/dspa-gate";
import { createStore } from "../gate/store";
import { HALTER_DEFAULTS } from "../halter-settings";
import { canRunSandboxed } from "../sandbox";
import { twoTierAlwaysPrompt } from "../ui/prompts";
import { updateStatus } from "../ui/widget";
import { store as globalStore } from "../gate/store";
import { resetDspa, setDspaActive } from "../modes/dspa-mode";
import { createContractCwd, removeContractCwd } from "./hermetic-cwd";
import type { BashPromptData } from "../decide/types";
import type { BuiltPrompt } from "../ui/prompt-builder";

let cwd: string;

beforeEach(() => {
  cwd = createContractCwd();
  globalStore.reset();
  resetDspa();
});

afterEach(() => {
  globalStore.reset();
  resetDspa();
  removeContractCwd(cwd);
});

async function makeBashPd(command: string, baseCwd = cwd): Promise<BashPromptData> {
  const analysis = await analyzeCommand(command, baseCwd);
  return {
    type: "bash",
    command,
    cwd: baseCwd,
    analysis,
    segments: analysis.segments,
    signatures: [],
    relativeToolIds: [],
    nonAllowedSegmentIndices: [],
    riskDangerous: analysis.risk.dangerous,
    riskSeverity: analysis.risk.severity,
    riskReasons: analysis.risk.reasons,
    outsideDirs: analysis.prompt.outsideDirs ?? [],
    outsideWriteDirs: analysis.prompt.outsideWriteDirs ?? [],
    needsCommandApproval: false,
    needsPathApproval: (analysis.prompt.outsidePaths?.length ?? 0) > 0,
    needsWriteApproval: (analysis.prompt.outsideWriteDirs?.length ?? 0) > 0,
    hasUnsafePattern: analysis.safety.hasUnsafePattern,
    credentialRule: analysis.credentialRule ?? null,
    unresolved: analysis.prompt.unresolved,
    fetchableForms: [],
  };
}

describe("2026-12 friction fixes", () => {
  it("quoted python3 -c glued to ';' does not trigger glob-unverified on ['key']", () => {
    const cmd = `cd ~/.pi/agent && python3 -c "\nimport json\nd=json.load(open('models-store.json'))['local-2']['models']\nfor m in d:\n    print(m['id'])\n"; echo done`;
    expect(checkCommandForCredentialPaths(cmd, cwd)).toBeNull();
  });

  it("backslash-newline line continuation splices env assignments cleanly", () => {
    const toks = tokenizeSegment("WORK_DIR=/tmp/a \\\nINSTALL_PREFIX=/tmp/b ./build.sh");
    expect(toks).toEqual(["WORK_DIR=/tmp/a", "INSTALL_PREFIX=/tmp/b", "./build.sh"]);
  });

  it("npm ls and curl --version | head do not trigger egress or RCE risk", async () => {
    const store = createStore();
    const npmPd = await makeBashPd("npm ls -g --depth=0 2>/dev/null | head");
    expect((await checkDspaGate(npmPd, store)).ok).toBe(true);

    const curlPd = await makeBashPd("curl --version | head -2");
    expect(curlPd.riskReasons.join(" ")).not.toContain("possible remote code execution");
    expect(curlPd.riskReasons.join(" ")).not.toContain("[Tool] curl/wget");
    expect((await checkDspaGate(curlPd, store)).ok).toBe(true);
  });

  it("df -h / does not flag root as an outside path", async () => {
    const analysis = await analyzeCommand("df -h /", cwd);
    expect(analysis.prompt.outsidePaths ?? []).toEqual([]);
  });

  it("body-write prose paths pass intentGuardFaults when stage 2 returns non-empty actual paths, fail when empty", () => {
    const miss = {
      kind: "body-write" as const,
      token: "/home/user/projects/example-app",
      prefix: "/home/user/projects/example-app",
      role: "write" as const,
      confirmedPrior: false,
    };
    // Stage 2 inspected the script and reported the real touched files (not the prose mention)
    expect(intentGuardFaults([miss], ["/tmp/output.md"])).toEqual([]);
    // Empty report still fails closed (D-h)
    expect(intentGuardFaults([miss], [])).toEqual(["no reported path under /home/user/projects/example-app"]);
    // Credential-shaped body-write still fails closed (§4.3)
    const credMiss = { ...miss, token: "/home/user/.ssh/id_rsa", prefix: "/home/user/.ssh/id_rsa" };
    expect(intentGuardFaults([credMiss], ["/tmp/out.md"]).join()).toContain("credential class");
  });

  it("bodyPaths ignores HTTP API route literals like /v1/status when /v1 does not exist", async () => {
    const cmd = `python3 - <<'PY'\nopen('/tmp/out.txt', 'w').write('GET /v1/status ok')\nPY`;
    const analysis = await analyzeCommand(cmd, cwd);
    expect(analysis.paths.some((p) => p.startsWith("/v1"))).toBe(false);
    expect(analysis.writePaths.some((p) => p.startsWith("/v1"))).toBe(false);
  });

  it("resolves mktemp, cwdLocal tail ($d/dist/*.js), for-in-$f, and grep -rl | while read f", async () => {
    const mk = await analyzeCommand(`f=$(mktemp -t handoff-XXXXXX.md); echo "$f"; cat "$f"`, cwd);
    expect(mk.prompt.unresolved).toEqual([]);

    const tail = await analyzeCommand(
      `d=$(find . -path "*mode-watcher*" -maxdepth 6 -type d | head -1); echo $d; ls $d; grep -o "x" $d/dist/*.js $d/dist/*.mjs 2>/dev/null | head -5`,
      cwd,
    );
    expect(tail.prompt.unresolved).toEqual([]);

    const loopVar = await analyzeCommand(
      `f=$(find . -name "*.svg" | head -3); for x in $f; do head -c 600 "$x"; done`,
      cwd,
    );
    expect(loopVar.prompt.unresolved).toEqual([]);

    const whileRead = await analyzeCommand(
      `grep -rl 'pi gate' . | while read f; do echo "--- $f"; head -1 "$f"; done`,
      cwd,
    );
    expect(whileRead.prompt.unresolved).toEqual([]);
  });

  it("npx <pkg> passes untrusted-package floor when local node_modules/.bin/<pkg> exists in bar", async () => {
    const binDir = path.join(cwd, "node_modules", ".bin");
    fs.mkdirSync(binDir, { recursive: true });
    fs.writeFileSync(path.join(binDir, "tsc"), "#!/bin/sh\necho ok\n");

    const store = createStore();
    const localPd = await makeBashPd("npx tsc --noEmit");
    expect((await checkDspaGate(localPd, store)).ok).toBe(true);

    // Absent local bin still stops as untrusted-package
    const remotePd = await makeBashPd("npx nonexistent-pkg-xyz");
    const r = await checkDspaGate(remotePd, store);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.stopClass).toBe("untrusted-package");
  });

  it("sandbox defaults on, rejects host-PID/GPU/IPC commands, and omits (sandbox) tag in widget", async () => {
    expect(HALTER_DEFAULTS.sandbox).toBe(true);
    for (const hostCmd of [
      "nvidia-smi --query-gpu=memory.used --format=csv,noheader",
      "pgrep -af llama-server",
      "ps aux | grep python",
      "kill -TERM 12345",
      "wl-copy < out.txt",
    ]) {
      expect(canRunSandboxed(await makeBashPd(hostCmd)), hostCmd).toBe(false);
    }
    expect(canRunSandboxed(await makeBashPd("npm ls --depth=0"))).toBe(true);

    setDspaActive(true);
    globalStore.trustHost("github.com");
    globalStore.approveScriptSha("/tmp/run.sh", "abcdef123456");
    let status = "";
    const ctx = {
      hasUI: true,
      model: { provider: "local", id: "qwen" },
      ui: {
        theme: { fg: (_c: string, s: string) => s, bold: (s: string) => s },
        setStatus: (_id: string, text?: string) => { status = text ?? ""; },
        setWidget: vi.fn(),
      },
    } as unknown as ExtensionContext;
    updateStatus(ctx);
    expect(status).not.toContain("sandbox");
    expect(status).toContain("Host: github.com");
    expect(status).toContain("Script: run.sh");
  });

  it("Trust host and Approve script apply on single click without tier-2 modal", async () => {
    const store = createStore();
    const selectMock = vi.fn(async (_t: string, opts: string[]) => opts[1]);
    const ctx = { ui: { select: selectMock, input: vi.fn() } } as unknown as ExtensionContext;
    const onTrustHosts = vi.fn();
    const onApproveScripts = vi.fn();
    const prompt: BuiltPrompt = {
      title: "DSPA · network egress",
      body: "",
      tier2Everything: { title: "Confirm", body: "" },
      includePathsOption: false,
      includeFileOption: false,
      includeBroaderOption: false,
      includeAlwaysOption: false,
      alwaysLabel: "",
      pathGrantDirs: [],
      trustHosts: ["github.com"],
    };
    const r1 = await twoTierAlwaysPrompt(
      prompt, store, ctx, vi.fn(), vi.fn(), vi.fn(), undefined, undefined, undefined, undefined, undefined, undefined, onTrustHosts,
    );
    expect(r1).toBe("always");
    expect(onTrustHosts).toHaveBeenCalledTimes(1);
    expect(selectMock).toHaveBeenCalledTimes(1);

    selectMock.mockClear();
    const r2 = await twoTierAlwaysPrompt(
      { ...prompt, trustHosts: undefined, approveScripts: [{ path: "/tmp/a.sh", sha: "1234567890ab" }] },
      store, ctx, vi.fn(), vi.fn(), vi.fn(), undefined, undefined, undefined, undefined, undefined, undefined, undefined, onApproveScripts,
    );
    expect(r2).toBe("always");
    expect(onApproveScripts).toHaveBeenCalledTimes(1);
    expect(selectMock).toHaveBeenCalledTimes(1);
  });
});
