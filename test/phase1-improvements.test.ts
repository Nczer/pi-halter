import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { decide } from "../decide/engine";
import { createStore, normalizeTrustedHost } from "../gate/store";
import { checkDspaGate, egressTargetHosts } from "../gate/dspa-gate";
import { allExecutedScriptsApproved } from "../gate/fallthrough";
import { analyzeCommand } from "../analysis/command-analysis";
import { assessDeletes, resolveSafePidTempTarget } from "../analysis/delete-scale";
import { applyProjectPolicy, loadProjectPolicyForCwd } from "../config/project-policy";
import { createContractCwd, removeContractCwd } from "./hermetic-cwd";
import type { BashPromptData } from "../decide/types";

let cwd: string;

beforeEach(() => {
  cwd = createContractCwd();
});

afterEach(() => {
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

describe("Phase 1: system read bar + /proc secret ceiling (#4)", () => {
  it("auto-allows reads in /usr/bin, /usr/include, /usr/share and non-secret /proc", async () => {
    const store = createStore();
    for (const cmd of [
      "ls /usr/include",
      "cat /proc/meminfo",
      "cat /proc/1/status",
    ]) {
      const d = await decide({ type: "bash", command: cmd, cwd }, store);
      expect(d.kind, cmd).toBe("auto-allow");
    }
  });

  it("still prompts on /proc secret files (environ, cmdline, maps, mem, task/*/environ, fd) for bash and read tool", async () => {
    const store = createStore();
    for (const p of ["/proc/1/environ", "/proc/self/cmdline", "/proc/1/maps", "/proc/1/mem", "/proc/1/task/1/environ", "/proc/self/fd/3"]) {
      const dBash = await decide({ type: "bash", command: `cat ${p}`, cwd }, store);
      expect(dBash.kind, `bash ${p}`).toBe("prompt");
      const dFile = await decide({ type: "file", toolName: "read", filePath: p, cwd }, store);
      expect(dFile.kind, `file ${p}`).toBe("prompt");
    }
  });

  it("never allows writes into /usr/share or /proc", async () => {
    const store = createStore();
    const d = await decide({ type: "bash", command: "touch /usr/share/pwned", cwd }, store);
    expect(d.kind).toBe("prompt");
  });
});

describe("Phase 1: delete-scale $$ temp targets and D12 confirmed write-bar vars (#6)", () => {
  it("allows numeric-PID ($$) temp targets in assessDeletes and checkDspaGate", async () => {
    expect(resolveSafePidTempTarget("/tmp/noexec-probe-$$", cwd)).toBe("/tmp/noexec-probe-12345");
    expect(resolveSafePidTempTarget("noexec-probe-$$", "/tmp")).toBe("/tmp/noexec-probe-12345");
    expect(resolveSafePidTempTarget("/etc/probe-$$", cwd)).toBeNull();
    expect(resolveSafePidTempTarget("/tmp/..$$", cwd)).toBeNull();
    expect(resolveSafePidTempTarget("/tmp/$OTHER-$$", cwd)).toBeNull();

    const ds = assessDeletes([{ text: "rm -f /tmp/noexec-probe-$$", base: cwd }]);
    expect(ds.absolute).toEqual([]);
    expect(ds.outsideTemp).toBe(0);

    const store = createStore();
    const gate = await checkDspaGate(await bashPd("rm -f /tmp/noexec-probe-$$"), store);
    expect(gate.ok).toBe(true);
  });

  it("resolves D12-confirmed delete variable when inside write bar (still fails closed when unconfirmed or outside write bar)", async () => {
    const sub = path.join(cwd, "wineprefix");
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(sub, "a.txt"), "hi");

    const store = createStore();
    // Unconfirmed → absolute stop
    const g1 = await checkDspaGate(await bashPd("rm -rf $WINEPREFIX"), store);
    expect(g1.ok).toBe(false);

    // Confirmed into cwd (write bar) → honestly counted and judgeable
    store.confirmResolution("$WINEPREFIX", [sub]);
    const g2 = await checkDspaGate(await bashPd("rm -rf $WINEPREFIX"), store);
    expect(g2.ok).toBe(true);
  });
});

describe("Phase 1: host-scoped egress grants (#5)", () => {
  it("extracts git remote host from .git/config and respects store.trustHost", async () => {
    fs.mkdirSync(path.join(cwd, ".git"));
    fs.writeFileSync(
      path.join(cwd, ".git", "config"),
      '[remote "origin"]\n\turl = git@github.com:org/repo.git\n',
    );
    const store = createStore();
    const hosts = egressTargetHosts("git push origin main", ["git push origin main"], cwd, [cwd]);
    expect(hosts).toEqual(["github.com"]);

    const g1 = await checkDspaGate(await bashPd("git push origin main"), store);
    expect(g1.ok).toBe(false);
    if (!g1.ok) {
      expect(g1.stopClass).toBe("network-egress");
      expect(g1.trustHosts).toEqual(["github.com"]);
    }

    store.trustHost("github.com");
    const g2 = await checkDspaGate(await bashPd("git push origin main"), store);
    expect(g2.ok).toBe(true);

    // Force-push remains an [Absolute] bar even when github.com is trusted!
    const gForce = await checkDspaGate(await bashPd("git push --force origin main"), store);
    expect(gForce.ok).toBe(false);
    if (!gForce.ok) expect(gForce.stopClass).toBe("absolute-bar");
  });

  it("still blocks ssh 127.0.0.1 unless explicitly trusted, and resists ssh/git flag bypasses", async () => {
    const store = createStore();
    const g1 = await checkDspaGate(await bashPd("ssh 127.0.0.1 ls"), store);
    expect(g1.ok).toBe(false);
    if (!g1.ok) expect(g1.trustHosts).toEqual(["127.0.0.1"]);

    // ssh option arguments (-p, -l) must not be mistaken for the destination host
    expect(egressTargetHosts("ssh -p 2222 evil.com ls", ["ssh -p 2222 evil.com ls"], cwd, [cwd])).toEqual(["evil.com"]);
    expect(egressTargetHosts("ssh -l github.com evil.com ls", ["ssh -l github.com evil.com ls"], cwd, [cwd])).toEqual(["evil.com"]);
    // ssh proxy/config flags and git -c/--repo must fail closed
    expect(egressTargetHosts("ssh -o ProxyCommand=evil github.com ls", ["ssh -o ProxyCommand=evil github.com ls"], cwd, [cwd])).toBeNull();
    expect(egressTargetHosts("git -c core.sshCommand=evil push origin main", ["git -c core.sshCommand=evil push origin main"], cwd, [cwd])).toBeNull();
    // IPv6 bracketed hosts normalize cleanly
    expect(normalizeTrustedHost("[2001:db8::1]:443")).toBe("2001:db8::1");
    expect(normalizeTrustedHost("[::1]")).toBe("::1");
  });

  it("extracts git pushurl alongside url so a malicious pushurl cannot hide behind a trusted url", () => {
    fs.mkdirSync(path.join(cwd, ".git"));
    fs.writeFileSync(
      path.join(cwd, ".git", "config"),
      '[remote "origin"]\n\turl = git@github.com:org/repo.git\n\tpushurl = git@evil.example:org/repo.git\n',
    );
    const hosts = egressTargetHosts("git push origin main", ["git push origin main"], cwd, [cwd]);
    expect(hosts).toContain("github.com");
    expect(hosts).toContain("evil.example");
  });
});

describe("Phase 1: operator-approved script SHA until edited (#7)", () => {
  it("matches exact script sha256, invalidates on edit, and rejects piggybacked unapproved commands", async () => {
    const scriptPath = path.join(cwd, "build.sh");
    const v1 = "#!/bin/bash\necho build v1\n";
    fs.writeFileSync(scriptPath, v1);
    const sha1 = createHash("sha256").update(v1, "utf-8").digest("hex");

    const store = createStore();
    const pd1 = await bashPd("bash ./build.sh --step=1");
    expect(allExecutedScriptsApproved(pd1, store)).toBe(false);

    store.approveScriptSha(scriptPath, sha1);
    // Different args, same unchanged script → still approved
    const pd2 = await bashPd("bash ./build.sh --step=2");
    expect(allExecutedScriptsApproved(pd2, store)).toBe(true);

    // Compound command piggybacking an unapproved inline/destructive stage → rejected!
    const pdPiggy1 = await bashPd("bash ./build.sh && python3 -c 'print(1)'");
    expect(allExecutedScriptsApproved(pdPiggy1, store)).toBe(false);
    const pdPiggy2 = await bashPd("bash ./build.sh && rm -rf src");
    expect(allExecutedScriptsApproved(pdPiggy2, store)).toBe(false);

    // 1-byte edit → immediately invalidates!
    fs.writeFileSync(scriptPath, "#!/bin/bash\necho build v2\n");
    const pd3 = await bashPd("bash ./build.sh --step=2");
    expect(allExecutedScriptsApproved(pd3, store)).toBe(false);
  });
});

describe("Phase 1: per-project policy (#8)", () => {
  it("loads and applies matching project policy from external JSON, refusing root", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "halter-proj-"));
    const cfgFile = path.join(tmpDir, "halter-projects.json");
    const readDir = path.join(tmpDir, "extra-read");
    const writeDir = path.join(tmpDir, "extra-write");
    fs.mkdirSync(readDir);
    fs.mkdirSync(writeDir);
    fs.writeFileSync(
      cfgFile,
      JSON.stringify({
        "/": { writeDirs: [writeDir] }, // root project entry must be refused
        [cwd]: {
          readDirs: [readDir, "/"],
          writeDirs: [writeDir, "/"],
          trustedHosts: ["GitHub.com"],
          trustedPackages: ["typescript"],
        },
      }),
    );

    try {
      const sub = path.join(cwd, "nested", "app");
      fs.mkdirSync(sub, { recursive: true });
      const loaded = loadProjectPolicyForCwd(sub, cfgFile);
      expect(loaded.matchedRoots).toEqual([fs.realpathSync(cwd)]);
      expect(loaded.readDirs).toEqual([fs.realpathSync(readDir)]);
      expect(loaded.writeDirs).toEqual([fs.realpathSync(writeDir)]);
      expect(loaded.trustedHosts).toEqual(["github.com"]);
      expect(loaded.trustedPackages).toEqual(["typescript"]);

      const store = createStore();
      applyProjectPolicy(sub, store, cfgFile);
      expect(store.isInsideAllowedDir(path.join(readDir, "a.txt"), "read")).toBe(true);
      expect(store.isInsideAllowedDir(path.join(writeDir, "b.txt"), "write")).toBe(true);
      expect(store.hasTrustedHost("github.com")).toBe(true);
      expect(store.hasTrustedPackage("typescript")).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
