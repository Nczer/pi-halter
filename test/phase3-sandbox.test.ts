import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { createStore } from "../gate/store";
import { analyzeCommand } from "../analysis/command-analysis";
import {
  buildBwrapArgs,
  buildSandboxPolicy,
  buildSeatbeltProfile,
  canRunSandboxed,
  consumeSandboxPlan,
  createSandboxedBashOperations,
  planSandboxedCall,
  resetSandboxPlans,
  setSandboxBackendForTest,
  setSandboxEnabledOverride,
} from "../sandbox";
import { tryDspaAutoAllow } from "../gate/fallthrough";
import { resetDspa, setDspaActive } from "../modes/dspa-mode";
import * as judgePrompt from "../judge/verdict";
import { createContractCwd, removeContractCwd } from "./hermetic-cwd";
import type { BashPromptData, Decision } from "../decide/types";

vi.mock("../judge/verdict", async () => {
  const actual = await vi.importActual<typeof import("../judge/verdict")>("../judge/verdict");
  return {
    ...actual,
    getJudgeVerdict: vi.fn(),
    getStage2Verdict: vi.fn(),
    getStage1Outcome: vi.fn(async () => ({ verdict: null })),
    getStage2Outcome: vi.fn(async () => ({ verdict: null })),
    judgeStatus: vi.fn(() => ({ state: "ok" as const, modelLabel: "local/qwen" })),
  };
});

let cwd: string;

beforeEach(() => {
  vi.clearAllMocks();
  resetDspa();
  resetSandboxPlans();
  setSandboxBackendForTest(null);
  setSandboxEnabledOverride(null);
  cwd = createContractCwd();
});

afterEach(() => {
  resetDspa();
  resetSandboxPlans();
  setSandboxBackendForTest(null);
  setSandboxEnabledOverride(null);
  removeContractCwd(cwd);
});

async function bashPd(command: string, baseCwd = cwd): Promise<BashPromptData> {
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
    outsideDirs: [],
    outsideWriteDirs: [],
    needsCommandApproval: true,
    needsPathApproval: false,
    needsWriteApproval: false,
    hasUnsafePattern: analysis.safety.hasUnsafePattern,
    credentialRule: analysis.credentialRule ?? null,
    fetchableForms: [],
  };
}

function makeCtx(): ExtensionContext {
  return {
    hasUI: true,
    cwd,
    ui: {
      notify: vi.fn(),
      setStatus: vi.fn(),
      setWidget: vi.fn(),
      getToolsExpanded: () => false,
      setToolsExpanded: vi.fn(),
    },
    model: { provider: "local", id: "qwen" },
    sessionManager: {
      getBranch: () => [],
      getEntries: () => [],
      getSessionId: () => "sandbox-test",
    },
  } as unknown as ExtensionContext;
}

describe("Phase 3: OS sandbox policy & argv/SBPL builders (#1)", () => {
  it("builds Linux bwrap argv with RO root, RW cwd/writeDirs, net+pid isolation, and credential masks", () => {
    const fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), "halter-sb-home-"));
    try {
      fs.mkdirSync(path.join(fakeHome, ".ssh"));
      fs.writeFileSync(path.join(fakeHome, ".netrc"), "machine x password secret");
      fs.writeFileSync(path.join(cwd, ".env"), "API_KEY=secret");

      const store = createStore();
      const policy = buildSandboxPolicy(cwd, store, "bwrap", fakeHome);
      const args = buildBwrapArgs("python3 -c 'print(1)'", policy);

      expect(args).toContain("--unshare-net");
      expect(args).toContain("--unshare-pid");
      expect(args).toContain("--die-with-parent");
      expect(args).toContain("--ro-bind");
      // Workspace bound RW
      const bindIdx = args.indexOf("--bind");
      expect(bindIdx).toBeGreaterThan(-1);
      expect(args[bindIdx + 1]).toBe(policy.cwd);
      // .ssh masked with --tmpfs
      const tmpfsIdx = args.indexOf("--tmpfs");
      expect(tmpfsIdx).toBeGreaterThan(-1);
      expect(args[tmpfsIdx + 1]).toBe(fs.realpathSync(path.join(fakeHome, ".ssh")));
      // .netrc and cwd/.env masked with --ro-bind /dev/null <file>
      expect(policy.maskedFiles).toContain(fs.realpathSync(path.join(fakeHome, ".netrc")));
      expect(policy.maskedFiles).toContain(path.join(policy.cwd, ".env"));
      expect(args.slice(-3)).toEqual(["bash", "-c", "python3 -c 'print(1)'"]);
    } finally {
      fs.rmSync(fakeHome, { recursive: true, force: true });
    }
  });

  it("builds macOS Seatbelt SBPL profile denying network-outbound, outside writes, and credential reads", () => {
    const store = createStore();
    const policy = buildSandboxPolicy(cwd, store, "seatbelt", "/Users/alice");
    const sbpl = buildSeatbeltProfile(policy, "/Users/alice");

    expect(sbpl).toContain("(version 1)");
    expect(sbpl).toContain("(deny network-outbound)");
    expect(sbpl).toContain("(deny file-write*)");
    expect(sbpl).toContain(`(subpath "${policy.cwd}")`);
    expect(sbpl).toContain('(subpath "/Users/alice/.ssh")');
    expect(sbpl).toContain('(literal "/Users/alice/.netrc")');
    expect(sbpl).toContain('(regex #"/\\.env($|\\.)")');
  });

  it("canRunSandboxed accepts workspace builds/scripts/heredocs and rejects network/daemons/backgrounded ops", async () => {
    expect(canRunSandboxed(await bashPd("python3 -c 'print(1+1)'"))).toBe(true);
    expect(canRunSandboxed(await bashPd("npm test"))).toBe(true);
    expect(canRunSandboxed(await bashPd("bash ./build.sh"))).toBe(true);
    expect(canRunSandboxed(await bashPd("sed -i 's/a/b/g' file.txt"))).toBe(true);

    // Host-only / network / backgrounded commands fall through to host gate + judge
    expect(canRunSandboxed(await bashPd("curl -s http://127.0.0.1:8080/health"))).toBe(false);
    expect(canRunSandboxed(await bashPd("git push origin main"))).toBe(false);
    expect(canRunSandboxed(await bashPd("git fetch origin"))).toBe(false);
    expect(canRunSandboxed(await bashPd("setsid nohup ./server.sh &"))).toBe(false);
    expect(canRunSandboxed(await bashPd("python3 server.py &"))).toBe(false);
    expect(canRunSandboxed(await bashPd("docker ps"))).toBe(false);
  });
});

describe("Phase 3: /dspa sandbox fast-path skips judge calls when enabled (#1)", () => {
  it("plans sandboxed execution and skips Stage 1 & Stage 2 when sandbox is ON and floor passes", async () => {
    setDspaActive(true);
    setSandboxEnabledOverride(true);
    setSandboxBackendForTest("bwrap");

    const store = createStore();
    const ctx = makeCtx();
    const pd = await bashPd("python3 -c 'print(42)'");
    const decision: Extract<Decision, { kind: "prompt" }> = { kind: "prompt", promptData: pd };
    const req = { type: "bash" as const, command: pd.command, cwd, toolCallId: "tc-sandbox-1" };

    const res = await tryDspaAutoAllow(req, decision, ctx, store);
    expect(res.autoAllowed).toBe(true);
    expect(judgePrompt.getStage1Outcome).not.toHaveBeenCalled();
    expect(judgePrompt.getStage2Outcome).not.toHaveBeenCalled();

    const plan = consumeSandboxPlan("tc-sandbox-1");
    expect(plan).toBeDefined();
    expect(plan?.backend).toBe("bwrap");
    expect(plan?.cwd).toBe(fs.realpathSync(cwd));
    // Consumed once
    expect(consumeSandboxPlan("tc-sandbox-1")).toBeUndefined();
  });

  it("still enforces floor bars (e.g. credentials) even when sandbox is ON", async () => {
    setDspaActive(true);
    setSandboxEnabledOverride(true);
    setSandboxBackendForTest("bwrap");

    const store = createStore();
    const ctx = makeCtx();
    const pd = await bashPd("cat ~/.ssh/id_rsa");
    const decision: Extract<Decision, { kind: "prompt" }> = { kind: "prompt", promptData: pd };
    const req = { type: "bash" as const, command: pd.command, cwd, toolCallId: "tc-sandbox-cred" };

    const res = await tryDspaAutoAllow(req, decision, ctx, store);
    expect(res.autoAllowed).toBe(false);
    expect(consumeSandboxPlan("tc-sandbox-cred")).toBeUndefined();
  });

  it("real bwrap smoke test (runs when host kernel permits bwrap namespaces)", async () => {
    if (process.platform !== "linux") return;
    const probe = spawnSync("bwrap", ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-net", "--", "echo", "ok"], {
      encoding: "utf-8",
      timeout: 3000,
    });
    if (probe.status !== 0) return; // skip inside restricted containers

    fs.writeFileSync(path.join(cwd, ".env"), "TOP_SECRET=12345");
    const store = createStore();
    const policy = buildSandboxPolicy(cwd, store, "bwrap");
    const ops = createSandboxedBashOperations(policy);
    planSandboxedCall("live-1", policy);
    expect(consumeSandboxPlan("live-1")).toBeDefined();

    let out = "";
    const res = await ops.exec("echo hello > ok.txt && cat ok.txt", cwd, {
      onData: (buf) => { out += buf.toString("utf-8"); },
    });
    expect(res.exitCode).toBe(0);
    expect(out.trim()).toBe("hello");

    // `.env` is kernel-masked (either Permission denied on nodev or 0 bytes — never leaks secret!)
    let envOut = "";
    await ops.exec("cat .env 2>&1 || true", cwd, {
      onData: (buf) => { envOut += buf.toString("utf-8"); },
    });
    expect(envOut).not.toContain("TOP_SECRET");

    // Writing outside cwd/tmp fails with Read-only file system and tells the
    // agent how to request one-time unsandboxed approval!
    let roOut = "";
    const roRes = await ops.exec("touch /etc/halter-sandbox-test-denied", cwd, {
      onData: (buf) => { roOut += buf.toString("utf-8"); },
    });
    expect(roRes.exitCode).not.toBe(0);
    expect(roOut).toContain("[Halter sandbox (bwrap):");
    expect(roOut).toContain("bypassSandbox: true");
  });

  it("bypassSandbox: true skips OS sandbox fast-path and prompts the user for one-time host approval", async () => {
    setDspaActive(true);
    setSandboxEnabledOverride(true);
    setSandboxBackendForTest("bwrap");
    vi.mocked(judgePrompt.getJudgeVerdict).mockResolvedValue({
      approve: "approve",
      risk: "low",
      explanation: "Local test server probe.",
      reason: "routine",
      latencyMs: 10,
      model: "local/qwen",
      cached: false,
    });
    vi.mocked(judgePrompt.getStage2Verdict).mockResolvedValue({
      approve: "approve",
      risk: "low",
      explanation: "Retrying on host after sandbox restriction.",
      reason: "matches session context",
      latencyMs: 12,
      model: "local/qwen",
      cached: false,
    });

    const store = createStore();
    const ctx = makeCtx();
    const pd = await bashPd("python3 -c 'print(42)'");
    const decision: Extract<Decision, { kind: "prompt" }> = { kind: "prompt", promptData: pd };
    const req = { type: "bash" as const, command: pd.command, cwd, toolCallId: "tc-bypass-1", bypassSandbox: true };

    const res = await tryDspaAutoAllow(req, decision, ctx, store);
    expect(res.autoAllowed).toBe(false);
    expect(consumeSandboxPlan("tc-bypass-1")).toBeUndefined();
    expect(res.fallthrough.gate.ok).toBe(false);
    if (!res.fallthrough.gate.ok) {
      expect(res.fallthrough.gate.stopClass).toBe("sandbox-bypass");
    }
    expect(res.fallthrough.stage).toBe(2);
    expect(res.fallthrough.verdict?.approve).toBe("approve");
  });
});
