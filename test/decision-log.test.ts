/**
 * JSONL decision log (decision-log.ts, wired into gate()).
 *
 * The log is the blast-radius measurement: one line per gated tool call.
 * Tests run against an env-redirected path (logging is off by default via
 * ~/.pi/agent/settings-ext.json, which the tests never touch — the toggle state is
 * driven through setDecisionLogEnabled with a tmp settings file); the
 * off-by-default toggle, settings round-trip, rotation, and the never-throw
 * guarantee are pinned here.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { gate } from "../gate/gate";
import { createStore } from "../gate/store";
import { canon } from "./canon";
import {
  logDecision,
  resolveLogPath,
  readToggleSetting,
  writeToggleSetting,
  setDecisionLogEnabled,
  isDecisionLogEnabled,
  logUnresolved,
  MAX_LOG_BYTES,
  DEFAULT_LOG_FILE,
  resolveJudgeLogPath,
  resolveUnresolvedLogPath,
  logJudge,
  logJudgeDiff,
  logJudgeInfra,
  logJudgePaths,
  type DecisionLogEntry,
} from "../gate/decision-log";
import { DECISION_LOG_ENABLED, setLedgerLogEnabled } from "../config/logging";
import type {BashRequest, Decision, FileRequest} from "../decide/types";
import type {JudgeResult} from "../judge/judge";

// The prompt is mocked so the L1 tests can see the ledger from BOTH sides of
// the answer — what is on disk while the prompt is open, and what the row says
// after. The click→answer mapping itself is prompt-flow's contract and is
// pinned in prompt-flow.test.ts.
const { promptMock } = vi.hoisted(() => ({ promptMock: vi.fn() }));
vi.mock("../ui/prompt-flow", () => ({ showPrompt: promptMock }));

const noUiCtx = { hasUI: false } as never;
const noReject = (() => {
  throw new Error("onReject should not be called with hasUI=false");
}) as never;
// A UI ctx just deep enough for gate(): the tools-panel expand/restore.
const uiCtx = {
  hasUI: true,
  cwd: "/tmp",
  ui: { notify: () => {}, setWidget: () => {}, getToolsExpanded: () => false, setToolsExpanded: () => {} },
} as never;
const denyReject = (() => ({ block: true as const, reason: "denied" })) as never;

/** A tool prompt at the session-consent bar — the manual stop whose class the
 *  prompt data states without any prose to parse (L3's manualStopClass). */
function consentDecision(): Decision {
  return {
    kind: "prompt",
    promptData: { type: "tool", tool: "exa", label: "search", gate: "consent", argsPreview: "{}" },
  } as Decision;
}

function lines(file: string): DecisionLogEntry[] {
  return fs
    .readFileSync(file, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

describe("decision log", () => {
  let tmp: string;
  let logFile: string;
  let settingsFile: string;
  const savedEnv = process.env.HALTER_DECISION_LOG;

  beforeAll(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "halter-log-"));
    logFile = path.join(tmp, "decisions.jsonl");
    settingsFile = path.join(tmp, "halter.json");
  });
  afterAll(() => {
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  beforeEach(() => {
    process.env.HALTER_DECISION_LOG = logFile;
  });
  afterEach(() => {
    if (savedEnv === undefined) delete process.env.HALTER_DECISION_LOG;
    else process.env.HALTER_DECISION_LOG = savedEnv;
    for (const f of [logFile, logFile + ".1"]) {
      try {
        fs.unlinkSync(f);
      } catch {
        /* not created */
      }
    }
  });

  it("logs an auto-allow bash decision", async () => {
    const result = await gate({ type: "bash", command: "ls", cwd: tmp } as BashRequest, noUiCtx, createStore(), noReject);
    expect(result).toBeUndefined();
    const [entry] = lines(logFile);
    expect(entry).toMatchObject({ tool: "bash", kind: "auto-allow", reason: null, target: "ls", cwd: tmp });
    expect(new Date(entry.ts).toString()).not.toBe("Invalid Date");
  });

  it("writes the dsp mode tag when passed; untagged lines carry no mode key", () => {
    // The dspa judge auto-allow line shape (gate.ts): auto-allow + audit reason + tag.
    logDecision(
      { type: "bash", command: "make test", cwd: tmp } as BashRequest,
      { kind: "auto-allow", reason: "dspa: judge approved (m-test)" },
      { mode: "dspa" },
    );
    logDecision({ type: "bash", command: "pwd", cwd: tmp } as BashRequest, { kind: "auto-allow" });
    const [tagged, plain] = lines(logFile);
    expect(tagged).toMatchObject({ kind: "auto-allow", mode: "dspa", reason: "dspa: judge approved (m-test)" });
    expect(plain.mode).toBeUndefined();
    expect("mode" in plain).toBe(false);
  });

  it("writes the dspa stop-tag on prompt fall-throughs; absent when omitted", () => {
    const filePrompt = {
      kind: "prompt",
      promptData: {
        type: "file",
        action: "Write",
        filePath: "x.txt",
        resolved: "/x/x.txt",
        cwd: tmp,
        outsideDir: null,
        isWriteOp: true,
        warnedRule: null,
        symlinkHint: null,
        exists: false,
      },
    } as Decision;
    logDecision(
      { type: "bash", command: "make test", cwd: tmp } as BashRequest,
      filePrompt,
      { mode: "dspa", dspa: "gate: unsafe pattern (obfuscation/subshell/redirect)" },
    );
    logDecision(
      { type: "bash", command: "make test", cwd: tmp } as BashRequest,
      filePrompt,
      { mode: "dspa", dspa: "judge: declined" },
    );
    logDecision({ type: "bash", command: "pwd", cwd: tmp } as BashRequest, { kind: "auto-allow" });
    const [gateStop, judgeStop, plain] = lines(logFile);
    expect(gateStop).toMatchObject({
      kind: "prompt",
      mode: "dspa",
      dspa: "gate: unsafe pattern (obfuscation/subshell/redirect)",
    });
    expect(judgeStop.dspa).toBe("judge: declined");
    expect(plain.dspa).toBeUndefined();
    expect("dspa" in plain).toBe(false);
  });

  // L2 (docs/dspa-credential-vouch.md §7): the verdict state is a VALUE, and
  // the explanation covers every non-approve. The old `judgeDeny` wrote only a
  // REJECT's words (2 rows in 69), so approve / defer / skipped-stage / off all
  // read as the same blank.
  it("logs the verdict state, and the LLM's words for any non-approve", () => {
    const filePrompt = {
      kind: "prompt",
      promptData: {
        type: "file",
        action: "Write",
        filePath: "x.txt",
        resolved: "/x/x.txt",
        cwd: tmp,
        outsideDir: null,
        isWriteOp: true,
        warnedRule: null,
        symlinkHint: null,
        exists: false,
      },
    } as Decision;
    logDecision(
      { type: "bash", command: "make test", cwd: tmp } as BashRequest,
      filePrompt,
      {
        mode: "dspa",
        dspa: "judge: declined (stage 2)",
        judgeVerdict: "deny",
        judgeStage: 2,
        judgeModel: "m-test",
        judgeExplain: "wipes the build output the user asked to keep",
      },
    );
    logDecision(
      { type: "bash", command: "make test", cwd: tmp } as BashRequest,
      filePrompt,
      { mode: "dspa", dspa: "judge: declined (stage 2)", judgeVerdict: "defer", judgeStage: 2 },
    );
    logDecision(
      { type: "bash", command: "make test", cwd: tmp } as BashRequest,
      filePrompt,
      // A floor stop with an approving verdict: the floor outranked the judge,
      // and the row has to say so instead of looking like a judge refusal.
      {
        mode: "dspa",
        dspa: "gate: credential pattern (*.pem)",
        stopClass: "credential-pattern",
        stopDetail: "credential pattern (*.pem)",
        judgeVerdict: "approve",
        judgeStage: 1,
        judgeModel: "m-test",
        judgeSkipped: "d22",
      },
    );
    const [denied, deferred, approved] = lines(logFile);
    expect(denied).toMatchObject({
      kind: "prompt",
      mode: "dspa",
      dspa: "judge: declined (stage 2)",
      judgeVerdict: "deny",
      judgeStage: 2,
      judgeModel: "m-test",
      judgeExplain: "wipes the build output the user asked to keep",
    });
    expect("judgeDeny" in denied).toBe(false);
    // A DEFER is no longer silent-but-identical to a deny: it carries its own
    // verdict value and no explanation (none was asked for).
    expect(deferred.judgeVerdict).toBe("defer");
    expect(deferred.judgeExplain).toBeUndefined();
    expect("judgeExplain" in deferred).toBe(false);
    expect(approved).toMatchObject({
      judgeVerdict: "approve",
      judgeSkipped: "d22",
      stopClass: "credential-pattern",
      stopDetail: "credential pattern (*.pem)",
    });
    expect(approved.judgeExplain).toBeUndefined();
  });

  // L1: the row is written after the answer, so the click survives. Before
  // this the row was written at decision CREATION — so what happened after the
  // prompt was invisible, and a false positive (a stop the operator allowed
  // anyway) could not be counted at all.
  it("writes a prompt row only AFTER the answer, carrying the click", async () => {
    let rowsWhileOpen = -1;
    promptMock.mockImplementation(async () => {
      rowsWhileOpen = fs.existsSync(logFile) ? lines(logFile).length : 0;
      return { allowed: true, answer: "allowCred" as const };
    });
    const r = await gate(
      { type: "bash", command: "ls", cwd: tmp } as BashRequest,
      uiCtx, createStore(), noReject, consentDecision(),
    );
    expect(r).toBeUndefined();
    expect(rowsWhileOpen).toBe(0); // nothing on disk while the prompt was open
    const [row] = lines(logFile);
    expect(row).toMatchObject({ kind: "prompt", answer: "allowCred" });
  });

  it("records a rejection's answer too, and none on a row nobody answered", async () => {
    promptMock.mockResolvedValue({ allowed: false, answer: "abort" as const });
    const r = await gate(
      { type: "bash", command: "ls", cwd: tmp } as BashRequest,
      uiCtx, createStore(), denyReject, consentDecision(),
    );
    expect(r).toEqual({ block: true, reason: "denied" });
    const [row] = lines(logFile);
    expect(row).toMatchObject({ kind: "prompt", answer: "abort" });

    // An auto-allow was never a question, so it carries no answer key at all.
    fs.unlinkSync(logFile);
    expect(await gate({ type: "bash", command: "ls", cwd: tmp } as BashRequest, noUiCtx, createStore(), noReject)).toBeUndefined();
    expect("answer" in lines(logFile)[0]).toBe(false);
  });

  // L3: a slug is a slug — one field, no sentence to regex per class.
  it("names the stop class as one slug, beside the human reason", async () => {
    promptMock.mockResolvedValue({ allowed: true, answer: "allow" as const });
    await gate(
      { type: "bash", command: "ls", cwd: tmp } as BashRequest,
      uiCtx, createStore(), noReject, consentDecision(),
    );
    const [row] = lines(logFile);
    expect(row).toMatchObject({ kind: "prompt", stopClass: "tool-consent" });
    expect(typeof row.stopDetail).toBe("string");
    expect(typeof row.reason).toBe("string"); // the operator's sentence stays (L4 filed)
  });

  it("logs the prompted directory for file prompts (path-resolver debug)", async () => {
    // Inside cwd: the "Always (path)" dir is the resolved path's parent.
    await gate(
      { type: "file", toolName: "write", filePath: "src/a/b.txt", cwd: "/Users/u/project", resolvedPath: "/Users/u/project/src/a/b.txt" } as FileRequest,
      noUiCtx, createStore(), noReject,
    );
    // Outside cwd: the outside dir (also the resolved path's parent).
    await gate({ type: "file", toolName: "read", filePath: "/etc/passwd", cwd: tmp } as FileRequest, noUiCtx, createStore(), noReject);
    // Root file: the prompt offers the file, not a dir → no promptDir.
    await gate({ type: "file", toolName: "write", filePath: "/top.txt", cwd: tmp } as FileRequest, noUiCtx, createStore(), noReject);
    const [inside, outside, root] = lines(logFile);
    expect(inside).toMatchObject({ tool: "file", kind: "prompt", promptDir: "/Users/u/project/src/a" });
    expect(outside).toMatchObject({ tool: "file", kind: "prompt", promptDir: canon("/etc") });
    expect(root.promptDir).toBeUndefined();
    expect("promptDir" in root).toBe(false);
  });

  it("logs a block decision with the reason", async () => {
    // The only bash hard-block is the abort-retry guard — a recently aborted
    // command is refused without a second prompt.
    const st = createStore();
    st.recordAbort("rm -rf /tmp");
    await gate({ type: "bash", command: "rm -rf /tmp", cwd: tmp } as BashRequest, noUiCtx, st, noReject);
    const [entry] = lines(logFile);
    expect(entry.kind).toBe("block");
    expect(typeof entry.reason).toBe("string");
    expect(entry.reason?.length).toBeGreaterThan(0);
  });

  it("logs a prompt decision with a one-line why (and gate blocks without UI)", async () => {
    const result = await gate({ type: "bash", command: "cat /etc/passwd", cwd: tmp } as BashRequest, noUiCtx, createStore(), noReject);
    expect(result).toMatchObject({ block: true });
    const [entry] = lines(logFile);
    expect(entry.kind).toBe("prompt");
    expect(typeof entry.reason).toBe("string");
    expect(entry.reason?.length).toBeGreaterThan(0);
  });

  it("names the cwd-bound identity for relative tools with empty signatures", async () => {
    // Real log shape: a relative tool whose basename IS allowlisted (tsc —
    // so no prompt signature) + a pipe (needsCmd) + outside base (the
    // prompt actually fires on the path, command approval has no sig).
    await gate({ type: "bash", command: "cd /etc && ./node_modules/.bin/tsc --noEmit index.ts | head", cwd: tmp } as BashRequest, noUiCtx, createStore(), noReject);
    const [entry] = lines(logFile);
    expect(entry.kind).toBe("prompt");
    expect(entry.reason).toContain("./node_modules/.bin/tsc");
    expect(entry.reason).toContain("(unlisted)");
  });

  it("logs file decisions with their target shape", async () => {
    await gate({ type: "file", toolName: "read", filePath: "/etc/passwd", cwd: tmp } as FileRequest, noUiCtx, createStore(), noReject);
    const [fileEntry] = lines(logFile);
    expect(fileEntry).toMatchObject({ tool: "file", target: "/etc/passwd", cwd: tmp });
  });

  it("truncates long bash commands and marks the cut", async () => {
    const cmd = "echo " + "x".repeat(2000);
    await gate({ type: "bash", command: cmd, cwd: tmp } as BashRequest, noUiCtx, createStore(), noReject);
    const [entry] = lines(logFile);
    expect(entry.target.length).toBeLessThanOrEqual(1000);
    // A replay must be able to distrust a row whose command is incomplete —
    // 50 of the 810 rows in the 2026-11-06 ledger were cut in silence.
    expect(entry.targetCut).toBe(true);
  });

  it("marks no cut on a whole command", async () => {
    await gate({ type: "bash", command: "ls -la", cwd: tmp } as BashRequest, noUiCtx, createStore(), noReject);
    const [entry] = lines(logFile);
    expect(entry.target).toBe("ls -la");
    expect(entry.targetCut).toBeUndefined();
  });

  it("HALTER_DECISION_LOG=off writes nothing", async () => {
    process.env.HALTER_DECISION_LOG = "off";
    await gate({ type: "bash", command: "ls", cwd: tmp } as BashRequest, noUiCtx, createStore(), noReject);
    expect(fs.existsSync(logFile)).toBe(false);
  });

  it("no env override: resolution follows the persisted toggle state", () => {
    delete process.env.HALTER_DECISION_LOG;
    expect(DEFAULT_LOG_FILE).toContain(path.join("halter", ".log"));
    const orig = isDecisionLogEnabled();
    try {
      setDecisionLogEnabled(false, settingsFile);
      expect(resolveLogPath()).toBeNull();
      setDecisionLogEnabled(true, settingsFile);
      expect(resolveLogPath()).toBe(DEFAULT_LOG_FILE);
    } finally {
      setDecisionLogEnabled(orig, settingsFile);
    }
  });

  it("env path override enables logging even with the toggle off", () => {
    process.env.HALTER_DECISION_LOG = logFile;
    expect(resolveLogPath()).toBe(logFile);
  });

  it("settings round-trip: write → read, merge with other keys, missing file → default", () => {
    fs.writeFileSync(settingsFile, JSON.stringify({ halter: { otherHalterKey: 1 } }) + "\n");
    writeToggleSetting("decisionLog", true, settingsFile);
    expect(readToggleSetting("decisionLog", settingsFile)).toBe(true);
    const saved = JSON.parse(fs.readFileSync(settingsFile, "utf-8"));
    expect(saved.halter.otherHalterKey).toBe(1);
    expect(saved.halter.decisionLog).toBe(true);
    expect(readToggleSetting("decisionLog", path.join(tmp, "missing.json"))).toBe(DECISION_LOG_ENABLED);
    expect(readToggleSetting("ledgerLog", path.join(tmp, "missing.json"))).toBe(true); // ledgers default ON
  });

  it("never throws when the log path is impossible", () => {
    const blocker = path.join(tmp, "blocker");
    fs.writeFileSync(blocker, "i am a file");
    process.env.HALTER_DECISION_LOG = path.join(blocker, "sub", "decisions.jsonl");
    expect(() =>
      logDecision({ type: "bash", command: "ls", cwd: tmp } as BashRequest, { kind: "auto-allow" }),
    ).not.toThrow();
  });

  it("rotates to .1 when the size limit is exceeded", async () => {
    fs.writeFileSync(logFile, "y".repeat(MAX_LOG_BYTES));
    await gate({ type: "bash", command: "ls", cwd: tmp } as BashRequest, noUiCtx, createStore(), noReject);
    expect(fs.existsSync(logFile + ".1")).toBe(true);
    expect(fs.statSync(logFile + ".1").size).toBe(MAX_LOG_BYTES);
    const [entry] = lines(logFile);
    expect(entry.kind).toBe("auto-allow");
  });

  it("ledgers default ON in the settings namespace (decisionLog stays OFF)", () => {
    expect(readToggleSetting("ledgerLog", path.join(tmp, "missing.json"))).toBe(true);
  });
});

describe("unresolved-token log (logUnresolved)", () => {
  let tmp: string;
  let unresolvedFile: string;
  let settingsFile: string;
  const savedEnv = process.env.HALTER_UNRESOLVED_LOG;

  beforeAll(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "halter-unres-"));
    unresolvedFile = path.join(tmp, "unresolved.jsonl");
    settingsFile = path.join(tmp, "halter.json");
  });
  afterAll(() => {
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  beforeEach(() => {
    process.env.HALTER_UNRESOLVED_LOG = unresolvedFile;
    process.env.HALTER_DECISION_LOG = path.join(tmp, "decisions.jsonl");
  });
  afterEach(() => {
    setLedgerLogEnabled(true, settingsFile); // restore the on-by-default module state
    setDecisionLogEnabled(false, settingsFile);
    if (savedEnv === undefined) delete process.env.HALTER_UNRESOLVED_LOG;
    else process.env.HALTER_UNRESOLVED_LOG = savedEnv;
    process.env.HALTER_DECISION_LOG = "off";
    for (const f of [unresolvedFile, unresolvedFile + ".1"]) {
      try {
        fs.unlinkSync(f);
      } catch {
        /* not created */
      }
    }
  });

  it("writes one entry per call (ts, full token, cmd truncated to 1000 + marked)", () => {
    logUnresolved({
      cmd: "x".repeat(1200),
      cwd: "/c",
      token: "/x/$e/f",
      llm: ["/a"],
      persisted: true,
      outcome: "prompted",
      decision: "yes",
    });
    const [entry] = fs.readFileSync(unresolvedFile, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(entry).toMatchObject({
      cmd: "x".repeat(1000),
      cmdCut: true,
      cwd: "/c",
      token: "/x/$e/f",
      llm: ["/a"],
      persisted: true,
      outcome: "prompted",
      decision: "yes",
    });
    expect(new Date(entry.ts).toString()).not.toBe("Invalid Date");
  });

  it("a short cmd carries no cmdCut, and a capped judgePaths row says how much it left out", () => {
    // 3.44.0: the caps used to be silent, which hid evidence when mining — a
    // cut heredoc cmd reads as a real command (the replay hazard) and a sliced
    // `judgePaths` list reads as the whole answer set.
    logUnresolved({
      cmd: "ls",
      cwd: "/c",
      token: "/x/$e/f",
      persisted: false,
      outcome: "intent-allowed",
      decision: "auto-allow",
      missKind: "outside-path",
      judgePaths: ["/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h"],
      judgePathsMore: 3,
    });
    logUnresolved({ cmd: "ls", cwd: "/c", token: "$FOO", persisted: false, outcome: "gate-stop" });
    const [a, b] = fs
      .readFileSync(unresolvedFile, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    expect(a.judgePaths).toHaveLength(8);
    expect(a.judgePathsMore).toBe(3);
    expect(a.cmdCut).toBeUndefined();
    expect(b.judgePaths).toBeUndefined();
    expect(b.judgePathsMore).toBeUndefined();
  });

  it("omits the llm key when the resolver found nothing", () => {
    logUnresolved({ cmd: "ls", cwd: "/c", token: "$FOO", persisted: false, outcome: "gate-stop" });
    const entry = JSON.parse(fs.readFileSync(unresolvedFile, "utf8").trim());
    expect("llm" in entry).toBe(false);
    expect(entry.outcome).toBe("gate-stop");
  });

  it("D17: writes even when the decision-log toggle is OFF (the ledgers are independent)", () => {
    setDecisionLogEnabled(false, settingsFile);
    logUnresolved({ cmd: "ls", cwd: "/c", token: "$FOO", persisted: false, outcome: "prompted" });
    const entry = JSON.parse(fs.readFileSync(unresolvedFile, "utf8").trim());
    expect(entry.token).toBe("$FOO");
  });

  it("stays silent under HALTER_UNRESOLVED_LOG=off (test hermeticity guard)", () => {
    process.env.HALTER_UNRESOLVED_LOG = "off";
    logUnresolved({ cmd: "ls", cwd: "/c", token: "$FOO", persisted: false, outcome: "prompted" });
    expect(fs.existsSync(unresolvedFile)).toBe(false);
  });

  it("resolveUnresolvedLogPath: toggle off → null (no env), on → default file, seam wins", () => {
    const orig = process.env.HALTER_UNRESOLVED_LOG;
    try {
      delete process.env.HALTER_UNRESOLVED_LOG;
      setLedgerLogEnabled(false, settingsFile);
      expect(resolveUnresolvedLogPath()).toBeNull();
      logUnresolved({ cmd: "ls", cwd: "/c", token: "$FOO", persisted: false, outcome: "prompted" }); // must write nowhere
      setLedgerLogEnabled(true, settingsFile);
      expect(resolveUnresolvedLogPath()).toContain(path.join("halter", ".log", "unresolved.jsonl"));
      // env seam still wins with the toggle off (test hermeticity)
      process.env.HALTER_UNRESOLVED_LOG = unresolvedFile;
      setLedgerLogEnabled(false, settingsFile);
      logUnresolved({ cmd: "ls", cwd: "/c", token: "$BAR", persisted: false, outcome: "prompted" });
      const last = fs.readFileSync(unresolvedFile, "utf8").trim().split("\n").map((l) => JSON.parse(l)).pop();
      expect(last.token).toBe("$BAR");
    } finally {
      if (orig === undefined) delete process.env.HALTER_UNRESOLVED_LOG;
      else process.env.HALTER_UNRESOLVED_LOG = orig;
    }
  });

  it("never throws when the log path is impossible", () => {
    const blocker = path.join(tmp, "blocker");
    fs.writeFileSync(blocker, "i am a file");
    process.env.HALTER_UNRESOLVED_LOG = path.join(blocker, "sub", "unresolved.jsonl");
    expect(() =>
      logUnresolved({ cmd: "ls", cwd: "/c", token: "$FOO", persisted: false, outcome: "auto-allowed" }),
    ).not.toThrow();
  });
});

describe("judge ledger (logJudge, on by default, D17)", () => {
  let tmp: string;
  let judgeFile: string;
  let settingsFile: string;
  const savedEnv = process.env.HALTER_JUDGE_LOG;

  function v(approve: "approve" | "defer" | "deny", risk: "low" | "medium" | "high", paths?: string[], writes?: string[]): JudgeResult {
    return {
      model: "llama-cpp/qwen", explanation: "x", approve, risk, paths, writes,
      reason: "r", latencyMs: 100, cached: false,
    } as JudgeResult;
  }
  const bashPd = {
    type: "bash" as const,
    command: "rm -rf /tmp/x",
    cwd: "/Users/u/project",
  } as any;

  beforeAll(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "halter-judge-"));
    judgeFile = path.join(tmp, "judge.jsonl");
    settingsFile = path.join(tmp, "halter.json");
  });
  afterAll(() => {
    fs.rmSync(tmp, { recursive: true, force: true });
  });
  beforeEach(() => {
    process.env.HALTER_JUDGE_LOG = judgeFile;
  });
  afterEach(() => {
    setLedgerLogEnabled(true, settingsFile); // restore the on-by-default module state
    if (savedEnv === undefined) delete process.env.HALTER_JUDGE_LOG;
    else process.env.HALTER_JUDGE_LOG = savedEnv;
    for (const f of [judgeFile, judgeFile + ".1"]) {
      try {
        fs.unlinkSync(f);
      } catch {
        /* not created */
      }
    }
  });

  function judgeLines() {
    return fs.readFileSync(judgeFile, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
  }

  it("resolveJudgeLogPath: default file, scratch path, off → null", () => {
    const orig = process.env.HALTER_JUDGE_LOG;
    try {
      setLedgerLogEnabled(true, settingsFile); // hermetic: do not depend on the live settings file
      delete process.env.HALTER_JUDGE_LOG;
      expect(resolveJudgeLogPath()).toContain(path.join("halter", ".log", "judge.jsonl"));
      process.env.HALTER_JUDGE_LOG = judgeFile;
      expect(resolveJudgeLogPath()).toBe(judgeFile);
      process.env.HALTER_JUDGE_LOG = "off";
      expect(resolveJudgeLogPath()).toBeNull();
    } finally {
      if (orig === undefined) delete process.env.HALTER_JUDGE_LOG;
      else process.env.HALTER_JUDGE_LOG = orig;
    }
  });

  it("diff: logs only a stage-2 TIGHTENING (s1 stricter is the expected direction)", () => {
    logJudgeDiff(bashPd, "dspa", v("approve", "low"), v("approve", "low")); // agree → no line
    logJudgeDiff(bashPd, "dspa", null, v("approve", "low")); // one stage absent → no line
    // Stage 1 stricter (stateless = expected conservative) → no line:
    logJudgeDiff(bashPd, "dspa", v("defer", "medium"), v("approve", "low"));
    logJudgeDiff(bashPd, "dspa", v("approve", "medium"), v("approve", "low"));
    logJudgeDiff(bashPd, "dspa", v("deny", "high"), v("approve", "low"));
    // Stage 2 tighter (context reveals risk) → line:
    logJudgeDiff(bashPd, "dspat", v("approve", "low"), v("approve", "high")); // risk diff
    logJudgeDiff(bashPd, "dspa", v("approve", "medium"), v("deny", "medium")); // approve diff
    const entries = judgeLines();
    expect(entries).toHaveLength(2);
    expect(entries[0]).toMatchObject({
      kind: "diff", mode: "dspat", cwd: "/Users/u/project", model: "llama-cpp/qwen",
      cmd: "rm -rf /tmp/x", s1: "approve/low", s2: "approve/high",
    }); // cwd: the base a relative word resolves against — replay needs it
    expect(entries[1]).toMatchObject({ s1: "approve/medium", s2: "deny/medium" });
    expect(new Date(entries[0].ts).toString()).not.toBe("Invalid Date");
  });

  it("infra: one line per failure site, labelled with judge()'s own failure class", () => {
    logJudgeInfra(bashPd, "dspa", 2, "call-failed", "llama-cpp/qwen");
    logJudgeInfra(bashPd, "dspat", 1, "model-unresolved");
    logJudgeInfra(bashPd, "manual", 1, "no-tool-call", "llama-cpp/qwen", "no-tool-call");
    logJudgeInfra(bashPd, "dspa", 2, "context-window", "llama-cpp/qwen",
      "context-window: 400: request exceeds the context window", 195762);
    const entries = judgeLines();
    expect(entries.map((e) => e.error)).toEqual(["call-failed", "model-unresolved", "no-tool-call", "context-window"]);
    expect(entries[0]).toMatchObject({ kind: "infra", mode: "dspa", cwd: "/Users/u/project", stage: 2, cmd: "rm -rf /tmp/x" });
    expect(entries[1].model).toBeUndefined();
    // The message rides along (detail) — a class alone says which rule fired,
    // detail says why.
    expect(entries[2].detail).toBe("no-tool-call");
    expect(entries[0].detail).toBeUndefined();
    // A size refusal is only actionable with the size on the line — which
    // payload to bound, not just that one overflowed.
    expect(entries[3].packetChars).toBe(195762);
  });

  it("paths: logs the floor mismatches (D13) — the no-analysis no-op is pinned by the D13 suite", () => {
    // A bash pd WITHOUT analysis: judgePathLogFields returns {} → no line.
    logJudgePaths(bashPd, {} as never, v("approve", "low", ["/secret/dir"]), "dspa");
    expect(fs.existsSync(judgeFile)).toBe(false);
  });

  it("paths: a stage-2 context echo is its own field, and still writes a line", () => {
    const cwd = "/Users/u/project";
    const pd = {
      type: "bash",
      command: "cat notes.md",
      cwd,
      analysis: {
        paths: [`${cwd}/notes.md`],
        segments: ["cat notes.md"],
        effectiveCwds: [cwd],
        prompt: { unresolved: [], outsidePaths: [] },
      },
    } as never;
    // The session read a transcript in an earlier turn — the judge named it
    // as a path of THIS command (the 2026-10-04 bleed).
    const ctx = {
      sessionManager: {
        getBranch: () => [
          { type: "message", message: { role: "assistant", content: [{ type: "toolCall", id: "x", name: "read", arguments: { path: "/Users/u/project/../sessions/x.jsonl" } }] } },
        ],
      },
    } as never;
    logJudgePaths(
      pd,
      createStore(),
      v("approve", "low", [`${cwd}/notes.md`, "/Users/u/sessions/x.jsonl", "/never/seen"]),
      "dspa",
      ctx,
    );
    const [e] = judgeLines();
    expect(e.kind).toBe("paths");
    expect(e.cwd).toBe(cwd); // every judge row carries its base, as unresolved.jsonl does
    expect(e.floorMisses).toEqual(["/never/seen"]);
    expect(e.contextMisses).toEqual(["/Users/u/sessions/x.jsonl"]);
  });

  it("paths: a ROLE-only disagreement writes a line (3.43.0) — and no-analysis still writes nothing", () => {
    const cwd = "/Users/u/project";
    // `cp /srv/data/app.db ./copy` — the floor knows the source location but
    // records it as a READ; the judge says it writes there.
    const cp = {
      type: "bash", command: "cp /srv/data/app.db ./copy", cwd,
      analysis: {
        paths: ["/srv/data/app.db", `${cwd}/copy`],
        writePaths: [`${cwd}/copy`],
        segments: ["cp /srv/data/app.db ./copy"],
        effectiveCwds: [cwd],
        prompt: { unresolved: [], outsidePaths: [] },
      },
    } as never;
    // Same command read the other way: the floor HAS an out-of-cwd write
    // operand, the verdict claims no write at all.
    const tee = {
      type: "bash", command: "tee /srv/data/app.db", cwd,
      analysis: {
        paths: ["/srv/data/app.db"],
        writePaths: ["/srv/data/app.db"],
        segments: ["tee /srv/data/app.db"],
        effectiveCwds: [cwd],
        prompt: { unresolved: [], outsidePaths: [] },
      },
    } as never;
    const before = fs.existsSync(judgeFile) ? judgeLines().length : 0;
    logJudgePaths(cp, createStore(), v("approve", "low", ["/srv/data/app.db"], ["/srv/data/app.db"]), "dspa");
    logJudgePaths(tee, createStore(), v("approve", "low", ["/srv/data/app.db"]), "dspa");
    const [a, b] = judgeLines().slice(before);
    expect(a.roleFloorMisses).toEqual(["/srv/data/app.db"]);
    expect(a.floorMisses).toBeUndefined();
    expect(a.roleJudgeMisses).toBeUndefined();
    expect(b.roleJudgeMisses).toEqual(["/srv/data/app.db"]);
    expect(b.roleFloorMisses).toBeUndefined();
    // A pd with no analysis has no write set to compare — role fields cannot
    // conjure a line on their own.
    logJudgePaths(bashPd, createStore(), v("approve", "low", ["/srv/data/app.db"], ["/srv/data/app.db"]), "dspa");
    expect(judgeLines()).toHaveLength(before + 2);
  });

  it("cmd is truncated to 1000 (log economy, still attributable — a heredoc head cut at 200 said nothing)", () => {
    logJudge({ kind: "infra", mode: "manual", stage: 1, error: "model-unresolved", cmd: "x".repeat(1200) });
    const [e] = judgeLines();
    expect(e.cmd).toHaveLength(1000);
  });

  it("a truncated row marks the cut: cmdCut, judgePathsMore, floorPathsMore (3.44.0)", () => {
    // Silent cuts hid evidence: the 2026-10-26 row stored 8 of 12 reported
    // paths, so `/tmp/snap-x/memory` — a real floor blind spot — never made it
    // into the corpus. Now the row says how much it left out.
    const cwd = "/Users/u/project";
    const pd = {
      type: "bash",
      command: "diff -rq $p/x x",
      cwd,
      analysis: {
        paths: Array.from({ length: 12 }, (_, i) => `${cwd}/d${i}/f`),
        segments: ["diff -rq $p/x x"],
        effectiveCwds: [cwd],
        prompt: { unresolved: [], outsidePaths: [] },
      },
    } as never;
    logJudgePaths(
      pd,
      createStore(),
      v("approve", "low", Array.from({ length: 12 }, (_, i) => `/never/seen/p${i}`)),
      "dspa",
    );
    logJudge({ kind: "infra", mode: "manual", stage: 1, error: "model-unresolved", cmd: "y".repeat(1200) });
    const pathsRow = judgeLines().find((e) => e.kind === "paths");
    expect(pathsRow.judgePaths).toHaveLength(8);
    expect(pathsRow.judgePathsMore).toBe(4);
    expect(pathsRow.floorPaths).toHaveLength(8);
    // 12 operands + the base the command runs in (3.49.0) — 13 to store 8.
    expect(pathsRow.floorPathsMore).toBe(5);
    // The disagreement lists are uncapped (3.44.1): the cap rule applies to the
    // SETS above, and a cut miss list would hide the finding the row exists for.
    expect(pathsRow.floorMisses).toHaveLength(12);
    const infraRow = judgeLines().find((e) => e.kind === "infra");
    expect(infraRow.cmd).toHaveLength(1000);
    expect(infraRow.cmdCut).toBe(true);
  });

  it("never throws when the log path is impossible", () => {
    const blocker = path.join(tmp, "blocker");
    fs.writeFileSync(blocker, "i am a file");
    process.env.HALTER_JUDGE_LOG = path.join(blocker, "sub", "judge.jsonl");
    expect(() =>
      logJudgeDiff(bashPd, "dspa", v("approve", "low"), v("deny", "high")),
    ).not.toThrow();
  });

  it("toggle: off resolves null and writes nothing; env seam wins over the toggle", () => {
    delete process.env.HALTER_JUDGE_LOG;
    setLedgerLogEnabled(false, settingsFile);
    expect(resolveJudgeLogPath()).toBeNull();
    logJudgeDiff(bashPd, "dspa", v("approve", "low"), v("deny", "high"));
    expect(fs.existsSync(judgeFile)).toBe(false);
    setLedgerLogEnabled(true, settingsFile);
    expect(resolveJudgeLogPath()).toContain(path.join("halter", ".log", "judge.jsonl"));
    // env seam still wins with the toggle off (test hermeticity)
    process.env.HALTER_JUDGE_LOG = judgeFile;
    setLedgerLogEnabled(false, settingsFile);
    logJudgeDiff(bashPd, "dspa", v("approve", "low"), v("deny", "high"));
    expect(judgeLines()).toHaveLength(1);
  });
});
