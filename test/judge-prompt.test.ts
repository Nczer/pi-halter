/**
 * judge-prompt.ts — judge verdict wiring: explanation extraction and the
 * fail-safe behavior of getJudgeVerdict through an injected `stream` seam
 * (no real model, no network). Script-payload identification is tested in
 * test/script-payload.test.ts (analysis layer).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, beforeAll, afterAll, beforeEach, afterEach } from "vitest";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { AssistantMessage, Context, Model } from "@earendil-works/pi-ai";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai";
import { createStore } from "../gate/store";
import {getJudgeVerdict, getStage2Verdict, getStage1Outcome, getStage2Outcome, judgeFailPhrase, judgeStatus, judgeVerdictBlock} from "../judge/verdict";
import { analyzeCommand } from "../analysis/command-analysis";
import {DEFAULT_JUDGE_SETTINGS, JudgeStreamFn, JudgeResult, JudgeSettings} from "../judge/judge";
import {resetScriptVerdictCache} from "../judge/script-verdicts";
import {setDspaActive, resetDspa} from "../modes/dspa-mode";
import {resetDspat, setDspatActive} from "../modes/dspat-mode";
import type {BashPromptData as BashPromptDataType} from "../decide/types";

// ── Fakes ──

function fakeModel(): Model<any> {
  return {
    id: "qwen3-27b",
    name: "qwen3-27b",
    api: "openai-completions",
    provider: "llama-cpp",
    baseUrl: "http://localhost:8080/v1",
    reasoning: true,
    input: ["text"],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    contextWindow: 32768,
    maxTokens: 8192,
  } as unknown as Model<any>;
}

function toolCallReply(args: Record<string, unknown>): AssistantMessage {
  return {
    role: "assistant",
    content: [{ type: "toolCall", id: "1", name: "report_verdict", arguments: args }] as never,
    api: "openai-completions",
    provider: "llama-cpp",
    model: "m",
    usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } },
    stopReason: "stop" as never,
    timestamp: Date.now(),
  } as unknown as AssistantMessage;
}

const VERDICT = {
  explanation: "Runs the job script.",
  risk: "low",
  approve: "approve",
  reason: "local script, inside cwd",
};

interface CapturedCall {
  context: Context;
  options: { signal?: AbortSignal; apiKey?: string; toolChoice?: string; sessionId?: string; headers?: Record<string, string> } | undefined;
}

/** Fake stream: pushes start → toolcall_start → done (or error, matching
 *  the reply's stop reason) on a microtask, and captures the call. */
function fixedStream(reply: () => AssistantMessage, calls: CapturedCall[]): JudgeStreamFn {
  return (_model, context, options) => {
    calls.push({ context, options: options as CapturedCall["options"] });
    const s = createAssistantMessageEventStream();
    queueMicrotask(() => {
      const msg = reply();
      s.push({ type: "start", partial: msg } as never);
      s.push({ type: "toolcall_start", contentIndex: 0, partial: msg } as never);
      if (msg.stopReason === "aborted" || msg.stopReason === "error") {
        s.push({ type: "error", reason: msg.stopReason, error: msg } as never);
      } else {
        s.push({ type: "done", reason: "stop", message: msg } as never);
      }
      s.end();
    });
    return s;
  };
}

interface FakeCtx {
  ctx: ExtensionContext;
  widgets: Array<{ id: string; fn: unknown }>;
}

function makeCtx(model: Model<any> | undefined, authOk = true): FakeCtx {
  const widgets: FakeCtx["widgets"] = [];
  const ctx = {
    hasUI: true,
    model,
    sessionManager: { getSessionId: () => "sess-42" },
    modelRegistry: {
      find: () => undefined,
      getApiKeyAndHeaders: async () =>
        authOk ? { ok: true, apiKey: "k" } : { ok: false, error: "no key" },
    },
    ui: { setWidget: (id: string, fn: unknown) => widgets.push({ id, fn }) },
  };
  return { ctx: ctx as unknown as ExtensionContext, widgets };
}

function makePd(command: string, cwd: string): BashPromptDataType {
  return {
    type: "bash",
    command,
    cwd,
    outsideDirs: [],
    segments: [command],
    signatures: [command.split(/\s+/)[0]],
    relativeToolIds: [],
    nonAllowedSegmentIndices: [0],
    riskDangerous: false,
    riskSeverity: null,
    riskReasons: [],
    hasUnsafePattern: false,
    credentialRule: null,
    needsCommandApproval: true,
    needsPathApproval: false,
  } as BashPromptDataType;
}

const ON: JudgeSettings = { ...DEFAULT_JUDGE_SETTINGS, enabled: true, timeoutMs: 4000 };
const OFF: JudgeSettings = { ...DEFAULT_JUDGE_SETTINGS, enabled: false };

let tmp: string;
beforeAll(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "judge-prompt-")));
});
afterAll(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});
beforeEach(() => {
  for (const f of fs.readdirSync(tmp)) {
    fs.rmSync(path.join(tmp, f), { recursive: true, force: true });
  }
});

// ── getJudgeVerdict ──

describe("getJudgeVerdict", () => {
  it("disabled → no model call, no widget", async () => {
    const calls: CapturedCall[] = [];
    const { ctx, widgets } = makeCtx(fakeModel());
    const r = await getJudgeVerdict(makePd("ls", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: OFF,
    });
    expect(r).toBeNull();
    expect(calls).toHaveLength(0);
    expect(widgets).toHaveLength(0);
  });

  it("no model resolvable → null", async () => {
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(undefined);
    const r = await getJudgeVerdict(makePd("ls", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(r).toBeNull();
    expect(calls).toHaveLength(0);
  });

  it("auth failure → null", async () => {
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel(), false);
    const r = await getJudgeVerdict(makePd("ls", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(r).toBeNull();
    expect(calls).toHaveLength(0);
  });

  it("OpenCode gets the routing headers from the session id, merged under the auth headers", async () => {
    // pi's stream wrapper adds these; a direct pi-ai call (the judge) must add
    // them itself, or OpenCode rejects it with 400 MissingSessionID.
    const calls: CapturedCall[] = [];
    const oc = { ...fakeModel(), provider: "opencode-go", baseUrl: "https://opencode.ai/zen/go/v1" } as Model<any>;
    const { ctx } = makeCtx(oc);
    const r = await getJudgeVerdict(makePd("ls opencode-routing", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(r?.approve).toBe("approve");
    expect(calls[0].options?.headers).toMatchObject({
      "x-opencode-session": "sess-42",
      "x-opencode-client": "pi",
    });
  });

  it("a non-OpenCode provider gets no routing header", async () => {
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    await getJudgeVerdict(makePd("ls plain-provider", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(calls[0].options?.headers).toBeUndefined();
  });

  it("valid verdict → explanation; widget shown then cleared; call forced", async () => {
    const calls: CapturedCall[] = [];
    const { ctx, widgets } = makeCtx(fakeModel());
    const r = await getJudgeVerdict(makePd("ls -la", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(r?.explanation).toBe(VERDICT.explanation);
    expect(calls).toHaveLength(1);
    expect(calls[0].options?.toolChoice).toBe("required");
    expect(calls[0].options?.apiKey).toBe("k");
    const judgeWidgets = widgets.filter(w => w.id === "judge");
    expect(judgeWidgets).toHaveLength(2);
    expect(judgeWidgets[0].fn).toBeDefined();
    expect(judgeWidgets[1].fn).toBeUndefined(); // cleared in finally
  });

  it("no-tool-call reply → null", async () => {
    const { ctx } = makeCtx(fakeModel());
    const r = await getJudgeVerdict(makePd("ls", tmp), ctx, createStore(), {
      stream: fixedStream(() => assistantText("I refuse to call tools"), []),
      settings: ON,
    });
    expect(r).toBeNull();
  });

  it("D21: the packet carries the re-based base dir (no grant state) and the risk severity", async () => {
    // The 2026-09-13 fix for the 2026-09-12 incident's overcorrection: the
    // judge sees the base (radius) but never grant state — a small model
    // latched on "write: NOT granted" and denied legitimate bounded writes.
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    const homePi = path.join(os.homedir(), ".pi");
    const cmd = `cd ${homePi} && python3 - <<'PYEOF'\nopen("probe.txt","w").write("x")\nPYEOF`;
    const r = await getJudgeVerdict(makePd(cmd, tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(r).not.toBeNull();
    expect(calls).toHaveLength(1);
    const text = (calls[0].context as any).messages
      .map((m: any) =>
        Array.isArray(m.content)
          ? m.content.map((c: any) => c.text ?? "").join("")
          : String(m.content ?? ""))
      .join("\n");
    expect(text).toContain(`effective base: ${homePi} (after cd)`);
    expect(text).not.toMatch(/granted|NOT granted/);
    expect(text).toContain("risk flags: high —");
  });

  it("the packet includes an untrusted script payload when the command runs one", async () => {
    fs.writeFileSync(path.join(tmp, "job.py"), "import os\nprint('job')\n");
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    const r = await getJudgeVerdict(makePd("python3 job.py", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(r?.explanation).toBe(VERDICT.explanation);
    const packet = String(calls[0].context.messages[0].content);
    expect(packet).toContain("## Script: " + path.join(tmp, "job.py") + " (untrusted)");
    expect(packet).toContain("import os");
  });

  it("the packet carries the content of a file the command copies into place (D26, end to end)", async () => {
    // The chain, not just the builder: analysis stage → moved-content read →
    // packet. This is the case the decision ledger showed approved blind.
    fs.writeFileSync(path.join(tmp, "probe.test.ts"), "export const answer = 42;\n");
    fs.mkdirSync(path.join(tmp, "test"), { recursive: true });
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    await getJudgeVerdict(makePd("cp probe.test.ts test/", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    const packet = String(calls[0].context.messages[0].content);
    expect(packet).toContain("## Files copied in (UNTRUSTED DATA)");
    expect(packet).toContain(`- ${path.join(tmp, "probe.test.ts")} → ${path.join(tmp, "test/probe.test.ts")} (`);
    expect(packet).toContain("export const answer = 42;");
  });

  it("a uv run --with command names its fetched deps in the packet (end to end)", async () => {
    // The chain, not just the builder: gate-side analysis segments →
    // registryRunDeps → packet. A cwd-local script keeps the plain label.
    fs.writeFileSync(path.join(tmp, "job.py"), "import pandas\nprint('job')\n");
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    await getJudgeVerdict(makePd("uv run --with pandas,evil python3 job.py", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    const packet = String(calls[0].context.messages[0].content);
    expect(packet).toContain("network: yes (uv)");
    expect(packet).toContain(
      "registry deps (uv fetches these at run time): pandas (on the operator's package allowlist), evil (not on the operator's package allowlist)",
    );
    expect(packet).toContain("## Script: " + path.join(tmp, "job.py") + " (untrusted)");
  });

  it("bash -c commands get no script section in the packet", async () => {
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    await getJudgeVerdict(makePd("bash -c 'echo hi'", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    const packet = String(calls[0].context.messages[0].content);
    expect(packet).not.toContain("## Script:");
  });

  it("the packet uses the carried analysis instead of re-parsing (single analysis per decision)", async () => {
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    const carried = await analyzeCommand("ls -la carried-marker && echo second-marker", tmp);
    const pd = { ...makePd("f=rm; $f -rf ./build", tmp), analysis: carried };
    await getJudgeVerdict(pd, ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    const packet = String(calls[0].context.messages[0].content);
    // The static-analysis digest reflects the carried analysis (the one the
    // decision was made from), not a re-parse of the raw command.
    expect(packet).toContain("1. ls -la carried-marker");
    expect(packet).toContain("2. echo second-marker");
    // Defaults are omitted from every packet, carried or not: no network here.
    expect(packet).not.toContain("network:");
  });

  it("an internal throw still resolves to null (fail-safe)", async () => {
    const { ctx } = makeCtx(fakeModel());
    const r = await getJudgeVerdict(makePd("ls", tmp), ctx, createStore(), {
      stream: (() => {
        throw new Error("boom");
      }) as JudgeStreamFn,
      settings: ON,
    });
    expect(r).toBeNull();
  });
});

function assistantText(text: string): AssistantMessage {
  return {
    role: "assistant",
    content: [{ type: "text", text }] as never,
    api: "openai-completions",
    provider: "llama-cpp",
    model: "m",
    usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 } },
    stopReason: "stop" as never,
    timestamp: Date.now(),
  } as unknown as AssistantMessage;
}

// ── judgeVerdictBlock ──

describe("stage-2 first-token headroom", () => {
  it("stage 2 gets 3× the first-token deadline (STAGE2_TIMEOUT_FACTOR); stage 1 keeps the base", async () => {
    // The first token arrives at 100ms: inside stage 2's extended window
    // (3 × 40ms = 120ms), outside stage 1's (40ms). Unique command — the
    // LRU is per (model, operation bytes) and must not see earlier tests.
    const lateStream: JudgeStreamFn = (_m, _c, options) => {
      const s = createAssistantMessageEventStream();
      const t = setTimeout(() => {
        const msg = toolCallReply(VERDICT);
        s.push({ type: "start", partial: msg } as never);
        s.push({ type: "toolcall_start", contentIndex: 0, partial: msg } as never);
        s.push({ type: "done", reason: "stop", message: msg } as never);
        s.end();
      }, 100);
      options?.signal?.addEventListener(
        "abort",
        () => {
          clearTimeout(t);
          s.push({
            type: "error",
            reason: "aborted",
            error: { ...assistantText(""), stopReason: "aborted" } as never,
          } as never);
          s.end();
        },
        { once: true },
      );
      return s;
    };
    const settings: JudgeSettings = { ...ON, timeoutMs: 40 };
    const { ctx } = makeCtx(fakeModel());
    const pd = makePd("ls stage-two-headroom", tmp);
    const v2 = await getStage2Verdict(pd, ctx, createStore(), { stream: lateStream, settings });
    expect(v2?.approve).toBe("approve"); // 100ms < 3 × 40ms
    const v1 = await getJudgeVerdict(pd, ctx, createStore(), { stream: lateStream, settings });
    expect(v1).toBeNull(); // 100ms > 40ms → aborted
  });
});

describe("judgeVerdictBlock", () => {
  const v = (approve: string, risk: string) =>
    ({ approve, risk, explanation: "Ex.", reason: "", latencyMs: 1, model: "m", cached: false }) as JudgeResult;

  it("approve → APPROVE with the verdict's own risk", () => {
    expect(judgeVerdictBlock(v("approve", "low"), 1)).toBe(
      "✓ APPROVE (low): Ex.",
    );
  });

  it("deny → REJECT", () => {
    expect(judgeVerdictBlock(v("deny", "high"), 2)).toContain("✗ REJECT (high, +ctx)");
  });

  it("defer → DEFER (distinct from REJECT — 'could not verify' ≠ 'saw something bad')", () => {
    const block = judgeVerdictBlock(v("defer", "medium"), 1);
    expect(block).toContain("⚠ DEFER (medium)");
    expect(block).not.toContain("REJECT");
  });

  it("risk is independent of the verdict word (defer can carry any risk)", () => {
    expect(judgeVerdictBlock(v("defer", "low"), 1)).toContain("⚠ DEFER (low)");
    expect(judgeVerdictBlock(v("approve", "medium"), 2)).toContain("✓ APPROVE (medium, +ctx)");
  });

  it("note appends after · inside the compact verdict header (the /dspa not-auto-allowed case)", () => {
    expect(judgeVerdictBlock(v("approve", "medium"), 1, "risk > low")).toContain(
      "✓ APPROVE (medium · risk > low): Ex.",
    );
  });
});

// ── judgeStatus ──

describe("judgeStatus", () => {
  it("off when disabled in settings — silent (no reason surfaced)", () => {
    const { ctx } = makeCtx(fakeModel());
    expect(judgeStatus(ctx, OFF)).toEqual({ state: "off", modelLabel: null, reason: null });
  });

  it("ok with the session model, labeled as session", () => {
    const { ctx } = makeCtx(fakeModel());
    expect(judgeStatus(ctx, ON)).toEqual({
      state: "ok",
      modelLabel: "llama-cpp/qwen3-27b (session)",
      reason: null,
    });
  });

  it("ok with an explicitly configured model, labeled as configured", () => {
    const m = fakeModel();
    const ctx = {
      hasUI: true,
      model: undefined,
      modelRegistry: {
        find: (p: string, id: string) => (p === "p" && id === "m" ? m : undefined),
        getApiKeyAndHeaders: async () => ({ ok: true, apiKey: "k" }),
      },
      ui: { setWidget: () => {} },
    } as unknown as ExtensionContext;
    expect(judgeStatus(ctx, { ...ON, provider: "p", model: "m" })).toEqual({
      state: "ok",
      modelLabel: "llama-cpp/qwen3-27b (configured)",
      reason: null,
    });
  });

  it("invalid when the session model is unresolvable", () => {
    const { ctx } = makeCtx(undefined);
    expect(judgeStatus(ctx, ON)).toEqual({
      state: "invalid",
      modelLabel: null,
      reason: "session model not resolvable",
    });
  });

  it("invalid when the configured model is not found", () => {
    const { ctx } = makeCtx(fakeModel());
    expect(judgeStatus(ctx, { ...ON, provider: "p", model: "m" })).toEqual({
      state: "invalid",
      modelLabel: null,
      reason: "configured model not found (p/m)",
    });
  });
});

// ── judgeStatus.state (drives the "💭 Explain" option) ──

describe("judgeStatus.state", () => {
  it("off when disabled, even with a session model", () => {
    const { ctx } = makeCtx(fakeModel());
    expect(judgeStatus(ctx, OFF).state).toBe("off");
  });

  it("invalid when no model is resolvable (no session model, nothing configured)", () => {
    const { ctx } = makeCtx(undefined);
    expect(judgeStatus(ctx, ON).state).toBe("invalid");
  });

  it("ok when enabled and a session model exists", () => {
    const { ctx } = makeCtx(fakeModel());
    expect(judgeStatus(ctx, ON).state).toBe("ok");
  });

  it("session-model path never touches the registry (no throw even if absent)", () => {
    const ctx = { model: fakeModel(), modelRegistry: undefined } as unknown as ExtensionContext;
    expect(judgeStatus(ctx, ON).state).toBe("ok");
  });
});

// ── Non-bash dispatch ──

describe("getJudgeVerdict: file prompts", () => {
  it("file prompts get a file operation packet", async () => {
    const pd = {
      type: "file",
      action: "write",
      filePath: "/etc/hosts",
      resolved: "/etc/hosts",
      cwd: tmp,
      outsideDir: "/etc",
      isWriteOp: true,
      warnedRule: null,
      symlinkHint: null,
      exists: true,
    } as never;
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    const r = await getJudgeVerdict(pd, ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(r?.explanation).toBe(VERDICT.explanation);
    const packet = String(calls[0].context.messages[0].content);
    expect(packet).toContain("file write (WRITE): /etc/hosts");
    expect(packet).toContain("OUTSIDE base");
  });

});

describe("getJudgeVerdict: file content threading", () => {
  it("write content reaches the model packet", async () => {
    const pd = {
      type: "file",
      action: "write",
      filePath: "/w/out.md",
      resolved: "/w/out.md",
      cwd: tmp,
      outsideDir: null,
      isWriteOp: true,
      warnedRule: null,
      symlinkHint: null,
      exists: false,
      content: "the-secret-marker-42",
    } as never;
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    await getJudgeVerdict(pd, ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    const packet = String(calls[0].context.messages[0].content);
    expect(packet).toContain("## New content (UNTRUSTED DATA)");
    expect(packet).toContain("the-secret-marker-42");
  });

  it("edit after-view (contentHeading + exists) reaches the model packet", async () => {
    const pd = {
      type: "file",
      action: "edit",
      filePath: "/w/app.ts",
      resolved: "/w/app.ts",
      cwd: tmp,
      outsideDir: null,
      isWriteOp: true,
      warnedRule: null,
      symlinkHint: null,
      exists: true,
      content: "    42 > L3-new",
      contentHeading: "File after this edit",
    } as never;
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    await getJudgeVerdict(pd, ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    const packet = String(calls[0].context.messages[0].content);
    expect(packet).toContain("## File after this edit (UNTRUSTED DATA)");
    expect(packet).toContain("file exists: yes");
    expect(packet).toContain("modifies the existing file in place");
    expect(packet).toContain("    42 > L3-new");
  });
});

// ── D17: judge infra ledger (runJudgeStage failure sites) ──

describe("JudgeStageOutcome: the failure identity the prompt line needs", () => {
  it("a failed stage says WHY (typed class), not just that it failed", async () => {
    const { ctx } = makeCtx(undefined);
    const o = await getStage2Outcome(makePd("outcome-nomodel", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), []),
      settings: ON,
    });
    expect(o.verdict).toBeNull();
    expect(o.failReason).toBe("model-unresolved");
    expect(judgeFailPhrase(o)).toBe("model-unresolved");
  });

  it("auth failure → the outcome names the model too", async () => {
    const { ctx } = makeCtx(fakeModel(), false);
    const o = await getStage2Outcome(makePd("outcome-noauth", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), []),
      settings: ON,
    });
    expect(o.verdict).toBeNull();
    expect(o.failReason).toBe("auth-failed");
    expect(o.model).toBe("llama-cpp/qwen3-27b");
    expect(judgeFailPhrase(o)).toBe("auth-failed");
  });

  it("a stage that rendered a verdict carries no failure", async () => {
    const { ctx } = makeCtx(fakeModel());
    const o = await getStage1Outcome(makePd("outcome-ok", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), []),
      settings: ON,
    });
    expect(o.verdict).not.toBeNull();
    expect(o.failReason).toBeUndefined();
    expect(judgeFailPhrase(o)).toBe("");
    expect(judgeFailPhrase(null)).toBe("");
  });

  it("judgeFailPhrase formats class + seconds", () => {
    expect(judgeFailPhrase({ verdict: null, failReason: "timeout", latencyMs: 8020 })).toBe("timeout 8.0s");
    expect(judgeFailPhrase({ verdict: null, failReason: "no-tool-call" })).toBe("no-tool-call");
    expect(judgeFailPhrase({ verdict: null })).toBe(""); // judge not run (off) — not a failure
  });
});

describe("the session id on the model call", () => {
  // OpenCode/OpenCode Go answers 400 MissingSessionID to a request with no
  // x-opencode-session; pi-ai derives that header from options.sessionId, so
  // every judge call has to carry pi's session id (2026-10-21 ledger: 10/10
  // opencode-go judge calls failed while local models were fine).
  it("stage 1 and stage 2 both forward it", async () => {
    const calls: CapturedCall[] = [];
    const { ctx } = makeCtx(fakeModel());
    await getStage1Outcome(makePd("sessid-stage1", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    await getStage2Outcome(makePd("sessid-stage2", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(calls).toHaveLength(2);
    expect(calls.map((c) => c.options?.sessionId)).toEqual(["sess-42", "sess-42"]);
  });

  it("a context with no session id still calls (the id is best-effort)", async () => {
    const calls: CapturedCall[] = [];
    const ctx = {
      hasUI: true,
      model: fakeModel(),
      modelRegistry: { find: () => undefined, getApiKeyAndHeaders: async () => ({ ok: true, apiKey: "k" }) },
      ui: { setWidget: () => {} },
    } as unknown as ExtensionContext;
    const o = await getStage1Outcome(makePd("sessid-none", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), calls),
      settings: ON,
    });
    expect(calls).toHaveLength(1);
    expect(calls[0].options?.sessionId).toBeUndefined();
    expect(o.verdict).not.toBeNull();
  });
});

describe("D17: infra lines in the always-on judge ledger", () => {
  const judgeLog = path.join(os.tmpdir(), `judge-infra-${process.pid}.jsonl`);
  const savedJudgeLog = process.env.HALTER_JUDGE_LOG;

  function judgeLines(): Array<Record<string, unknown>> {
    if (!fs.existsSync(judgeLog)) return [];
    return fs.readFileSync(judgeLog, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  }

  beforeEach(() => {
    fs.rmSync(judgeLog, { force: true });
    process.env.HALTER_JUDGE_LOG = judgeLog;
  });
  afterEach(() => {
    if (savedJudgeLog === undefined) delete process.env.HALTER_JUDGE_LOG;
    else process.env.HALTER_JUDGE_LOG = savedJudgeLog;
    fs.rmSync(judgeLog, { force: true });
  });

  it("settings off → silent (a choice, not an infra failure)", async () => {
    const { ctx } = makeCtx(fakeModel());
    await getJudgeVerdict(makePd("infra-off-test", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), []),
      settings: OFF,
    });
    expect(fs.existsSync(judgeLog)).toBe(false);
  });

  it("no model resolvable → infra line (model-unresolved)", async () => {
    const { ctx } = makeCtx(undefined);
    await getJudgeVerdict(makePd("infra-nomodel-test", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), []),
      settings: ON,
    });
    expect(judgeLines()).toEqual([
      expect.objectContaining({ kind: "infra", mode: "manual", stage: 1, error: "model-unresolved" }),
    ]);
  });

  it("auth failure → infra line (auth-failed, model named)", async () => {
    const { ctx } = makeCtx(fakeModel(), false);
    await getJudgeVerdict(makePd("infra-noauth-test", tmp), ctx, createStore(), {
      stream: fixedStream(() => toolCallReply(VERDICT), []),
      settings: ON,
    });
    expect(judgeLines()).toEqual([
      expect.objectContaining({ kind: "infra", error: "auth-failed", model: "llama-cpp/qwen3-27b" }),
    ]);
  });

  it("reply without explanation (a thrown stream normalizes to the same) → line labelled by judge()'s own class", async () => {
    const { ctx } = makeCtx(fakeModel());
    await getJudgeVerdict(makePd("infra-noexpl-test", tmp), ctx, createStore(), {
      stream: (() => { throw new Error("boom"); }) as JudgeStreamFn,
      settings: ON,
    });
    await getJudgeVerdict(makePd("infra-noexpl-test-2", tmp), ctx, createStore(), {
      stream: fixedStream(() => assistantText("I refuse to call tools"), []),
      settings: ON,
    });
    expect(judgeLines().map((l) => l.error)).toEqual(["call-failed", "no-tool-call"]);
    // The message stays in `detail` so each class is still diagnosable, and
    // from 3.34.0 the reply travels with it: finish_reason, part kinds, token
    // counts, the reply head — and `attempts=2`, the one retry a retryable
    // failure gets. From 3.52.0 that retry covers `call-failed` too, after a
    // short pause, so a thrown stream carries the marker as well.
    expect(judgeLines().map((l) => l.detail)).toEqual([
      "call-failed: boom attempts=2",
      'no-tool-call: stop=stop parts=text out=0 in=0 cache=0 text="I refuse to call tools" attempts=2',
    ]);
  });
});

// ── D32: one session verdict per script payload ──
// Measured 2026-11-29: 41 script runs in the last 260 bash ledger rows, one
// test file sent 8× at 81 KB — stage 2 is uncached, so the same script text
// was re-verdicted on every run. The rules being pinned here are WHERE reuse
// applies (stage 2, /dspa, never on "Judge again") and what busts it.

describe("D32: a judged script payload is not re-litigated", () => {
  const judgeLog = path.join(os.tmpdir(), `judge-script-${process.pid}.jsonl`);
  const savedJudgeLog = process.env.HALTER_JUDGE_LOG;

  function scriptLines(): Array<Record<string, unknown>> {
    if (!fs.existsSync(judgeLog)) return [];
    return fs
      .readFileSync(judgeLog, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l))
      .filter((r) => r.kind === "script");
  }

  function deps(calls: CapturedCall[]) {
    return { stream: fixedStream(() => toolCallReply(VERDICT), calls), settings: ON };
  }

  beforeEach(() => {
    resetDspa();
    resetDspat();
    resetScriptVerdictCache();
    fs.writeFileSync(path.join(tmp, "job.py"), "print('the job')\n");
    fs.rmSync(judgeLog, { force: true });
    process.env.HALTER_JUDGE_LOG = judgeLog;
  });
  afterEach(() => {
    resetDspa();
    resetDspat();
    resetScriptVerdictCache();
    if (savedJudgeLog === undefined) delete process.env.HALTER_JUDGE_LOG;
    else process.env.HALTER_JUDGE_LOG = savedJudgeLog;
    fs.rmSync(judgeLog, { force: true });
  });

  it("/dspa stage 2, second run on the same payload → no second model call", async () => {
    setDspaActive(true);
    const calls: CapturedCall[] = [];
    const ctx = makeCtx(fakeModel()).ctx;
    const first = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
    const second = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
    expect(calls).toHaveLength(1);
    expect(first.verdict?.cached).toBe(false);
    expect(second.verdict?.cached).toBe(true);
    expect(second.verdict?.explanation).toBe(first.verdict?.explanation);
    expect(second.verdict?.approve).toBe("approve");
  });

  it("an edit to the script busts it — the new content gets its own call", async () => {
    setDspaActive(true);
    const calls: CapturedCall[] = [];
    const ctx = makeCtx(fakeModel()).ctx;
    await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
    fs.writeFileSync(path.join(tmp, "job.py"), "import os\nos.system('rm -rf /')\n");
    const after = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
    expect(calls).toHaveLength(2);
    expect(after.verdict?.cached).toBe(false);
  });

  it("a different argument on the same script busts it", async () => {
    setDspaActive(true);
    const calls: CapturedCall[] = [];
    const ctx = makeCtx(fakeModel()).ctx;
    await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
    await getStage2Outcome(makePd("python3 job.py --all", tmp), ctx, createStore(), deps(calls));
    expect(calls).toHaveLength(2);
  });

  it("'Judge again' (forceFresh) asks the model again", async () => {
    setDspaActive(true);
    const calls: CapturedCall[] = [];
    const ctx = makeCtx(fakeModel()).ctx;
    await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
    const retry = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), {
      ...deps(calls),
      forceFresh: true,
    });
    expect(calls).toHaveLength(2);
    expect(retry.verdict?.cached).toBe(false);
  });

  // /dspat and manual Explain show a reading the operator asked for; reusing a
  // stored verdict there would present an old judgment as a fresh one.
  for (const mode of ["/dspat", "manual Explain"] as const) {
    it(`${mode} keeps calling — the script cache is /dspa's`, async () => {
      if (mode === "/dspat") setDspatActive(true);
      const calls: CapturedCall[] = [];
      const ctx = makeCtx(fakeModel()).ctx;
      await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
      const again = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
      expect(calls).toHaveLength(2);
      expect(again.verdict?.cached).toBe(false);
    });
  }

  it("a command with no script payload is unaffected (stage 2 stays uncached)", async () => {
    setDspaActive(true);
    const calls: CapturedCall[] = [];
    const ctx = makeCtx(fakeModel()).ctx;
    await getStage2Outcome(makePd("ls -la", tmp), ctx, createStore(), deps(calls));
    await getStage2Outcome(makePd("ls -la", tmp), ctx, createStore(), deps(calls));
    expect(calls).toHaveLength(2);
  });

  it("stage 1 never feeds the script cache (a shared Map would hand stage 2 its verdict)", async () => {
    setDspaActive(true);
    const calls: CapturedCall[] = [];
    const ctx = makeCtx(fakeModel()).ctx;
    await getStage1Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
    const s2 = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps(calls));
    expect(calls).toHaveLength(2);
    expect(s2.verdict?.cached).toBe(false);
  });

  it("a stored DEFER is reused too — the operator stays the decider either way", async () => {
    setDspaActive(true);
    const calls: CapturedCall[] = [];
    const ctx = makeCtx(fakeModel()).ctx;
    const defer = () =>
      toolCallReply({ ...VERDICT, approve: "defer", risk: "medium", reason: "cannot verify the payload" });
    const d = { stream: fixedStream(defer, calls), settings: ON };
    const first = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), d);
    const second = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), d);
    expect(calls).toHaveLength(1);
    expect(second.verdict?.approve).toBe("defer");
    expect(second.verdict?.cached).toBe(true);
    expect(first.verdict?.approve).toBe("defer");
  });

  it("the prompt line says `cached` — a re-read must not look like a judgment", async () => {
    setDspaActive(true);
    const ctx = makeCtx(fakeModel()).ctx;
    const fresh = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps([]));
    const hit = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps([]));
    expect(judgeVerdictBlock(fresh.verdict!, 2)).toContain("(low, +ctx)");
    expect(judgeVerdictBlock(hit.verdict!, 2)).toContain("(low, +ctx, cached)");
  });

  it("the ledger carries one script line per stage-2 pass, reused marked, sha per payload", async () => {
    setDspaActive(true);
    const ctx = makeCtx(fakeModel()).ctx;
    await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps([]));
    const hit = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps([]));
    expect(hit.verdict?.cached).toBe(true);
    const rows = scriptLines();
    expect(rows.map((r) => r.reused)).toEqual([false, true]);
    expect(rows[0]).toMatchObject({ mode: "dspa", stage: 2, model: "llama-cpp/qwen3-27b" });
    expect(rows[0].files).toEqual([
      expect.objectContaining({
        p: path.join(tmp, "job.py"),
        bytes: fs.readFileSync(path.join(tmp, "job.py"), "utf8").length,
      }),
    ]);
    const sha = (rows[0].files as Array<{ sha: string }>)[0].sha;
    expect(sha).toMatch(/^[0-9a-f]{12}$/);
    // A sha, so an edit shows as a new sha on the same path (the reuse rule,
    // readable from the ledger without the packet).
    expect(rows[1].files).toEqual((rows[0].files as unknown[]).slice());
    // No script line for a no-script pass, and none for stage 1 (the reuse
    // question is stage 2's; the packet is the same, the ledger stays readable).
    fs.rmSync(judgeLog, { force: true });
    await getStage2Outcome(makePd("ls -la", tmp), ctx, createStore(), deps([]));
    await getStage1Outcome(makePd("python3 job.py", tmp), ctx, createStore(), deps([]));
    expect(scriptLines()).toEqual([]);
  });

  it("a failure verdict is not stored — the next run gets a real call", async () => {
    setDspaActive(true);
    const calls: CapturedCall[] = [];
    const ctx = makeCtx(fakeModel()).ctx;
    const broken = { stream: fixedStream(() => toolCallReply({ ...VERDICT, explanation: "" }), calls), settings: ON };
    const first = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), broken);
    const afterFirst = calls.length;
    const second = await getStage2Outcome(makePd("python3 job.py", tmp), ctx, createStore(), broken);
    expect(first.verdict).toBeNull();
    // Each pass spends its own calls (2 = the one retry a retryable failure
    // gets, judge.ts); the point is the second pass did NOT reuse anything.
    expect(afterFirst).toBeGreaterThan(0);
    expect(calls.length).toBe(afterFirst * 2);
  });
});
