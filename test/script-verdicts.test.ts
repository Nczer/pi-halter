/**
 * script-verdicts.ts — the session's script verdict cache (D32): the key is
 * the whole evidence set plus the model, only a complete verdict is stored,
 * and a stored one comes back marked `cached`. The wiring that decides WHEN
 * to ask (stage 2, /dspa only, never on "Judge again") is tested in
 * test/judge-prompt.test.ts.
 */
import { describe, expect, it, beforeEach } from "vitest";
import { judgmentCacheKey, type JudgeResult } from "../judge/judge";
import type { JudgmentInput } from "../judge/packet";
import {
  resetScriptVerdictCache,
  scriptVerdictGet,
  scriptVerdictKey,
  scriptVerdictSet,
} from "../judge/script-verdicts";

const MODEL = "llama-cpp/qwen3-27b";

const baseInput: JudgmentInput = {
  command: "python3 job.py",
  cwd: "/w",
  segments: ["python3 job.py"],
  riskReasons: [],
  hasUnsafePattern: false,
  paths: ["/w/job.py"],
  outsidePaths: [],
  scripts: [{ path: "/w/job.py", content: "print('the job')\n" }],
};

const verdict = (over: Partial<JudgeResult> = {}): JudgeResult => ({
  approve: "approve",
  risk: "low",
  explanation: "Runs the job script.",
  reason: "local script, inside cwd",
  latencyMs: 900,
  model: MODEL,
  cached: false,
  ...over,
});

beforeEach(() => resetScriptVerdictCache());

describe("the key is the whole evidence set (D32)", () => {
  it("equals the judge's own cache key — same model, same input, same key", () => {
    expect(scriptVerdictKey(baseInput, MODEL, "off")).toBe(judgmentCacheKey(baseInput, MODEL, "off"));
  });

  // The reuse rule: anything that could change the verdict has to bust it.
  // Each of these is a real re-run shape, not a synthetic variant.
  const variants: [string, JudgmentInput][] = [
    ["the script was edited", {
      ...baseInput,
      scripts: [{ path: "/w/job.py", content: "import os; os.system('rm -rf /')\n" }],
    }],
    ["a second script joined the command", {
      ...baseInput,
      command: "python3 job.py && python3 other.py",
      segments: ["python3 job.py", "python3 other.py"],
      scripts: [
        ...baseInput.scripts!,
        { path: "/w/other.py", content: "print('other')\n" },
      ],
    }],
    ["the command line changed", { ...baseInput, command: "python3 job.py --dry-run" }],
    ["the working set changed", { ...baseInput, cwd: "/elsewhere" }],
    ["a risk reason appeared", { ...baseInput, riskReasons: ["writes outside cwd"] }],
  ];

  for (const [what, other] of variants) {
    it(`busts when ${what}`, () => {
      scriptVerdictSet(scriptVerdictKey(baseInput, MODEL, "off"), verdict());
      expect(scriptVerdictGet(scriptVerdictKey(other, MODEL, "off"))).toBeUndefined();
    });
  }

  it("busts when the model changes", () => {
    scriptVerdictSet(scriptVerdictKey(baseInput, MODEL, "off"), verdict());
    expect(scriptVerdictGet(scriptVerdictKey(baseInput, "other/other-model", "off"))).toBeUndefined();
  });

  it("busts when the thinking level changes — a `high` sample never answers an `off` run", () => {
    scriptVerdictSet(scriptVerdictKey(baseInput, MODEL, "off"), verdict());
    expect(scriptVerdictGet(scriptVerdictKey(baseInput, MODEL, "high"))).toBeUndefined();
  });
});

describe("stored verdicts", () => {
  it("come back marked cached, without mutating the stored copy", () => {
    scriptVerdictSet(scriptVerdictKey(baseInput, MODEL, "off"), verdict());
    const hit = scriptVerdictGet(scriptVerdictKey(baseInput, MODEL, "off"));
    expect(hit?.cached).toBe(true);
    expect(hit?.explanation).toBe("Runs the job script.");
    // The same key again: still a hit, and the stored entry stayed uncached
    // (a mutation here would leak a fake freshness state into later hits).
    expect(scriptVerdictGet(scriptVerdictKey(baseInput, MODEL, "off"))?.cached).toBe(true);
  });

  it("reuses every outcome, not just approve — a deny re-shows the same prompt for free", () => {
    for (const approve of ["defer", "deny"] as const) {
      scriptVerdictSet(scriptVerdictKey(baseInput, MODEL, "off"), verdict({ approve, risk: "high" }));
      expect(scriptVerdictGet(scriptVerdictKey(baseInput, MODEL, "off"))?.approve).toBe(approve);
    }
  });

  it("an incomplete verdict is never stored — the next run gets a real call", () => {
    // A no-explanation defer is a failure (timeout, refusal, bad reply), and a
    // typed failReason is one by definition; caching either would freeze a
    // verdict the model never made.
    scriptVerdictSet("k", verdict({ explanation: "", approve: "defer" }));
    expect(scriptVerdictGet("k")).toBeUndefined();
    scriptVerdictSet("k", verdict({ failReason: "timeout", approve: "defer", explanation: "" }));
    expect(scriptVerdictGet("k")).toBeUndefined();
  });

  it("holds a bounded set and evicts the oldest (a session's distinct payloads are few)", () => {
    for (let i = 0; i < 30; i++) scriptVerdictSet(`k${i}`, verdict({ reason: `v${i}` }));
    expect(scriptVerdictGet("k0")).toBeUndefined();
    expect(scriptVerdictGet("k29")?.reason).toBe("v29");
  });

  it("a hit refreshes the entry's position, so a live script is not evicted by idle ones", () => {
    for (let i = 0; i < 24; i++) scriptVerdictSet(`k${i}`, verdict({ reason: `v${i}` }));
    expect(scriptVerdictGet("k0")).toBeDefined(); // touches k0 → most recent
    scriptVerdictSet("new", verdict({ reason: "new" })); // evicts the oldest → k1
    expect(scriptVerdictGet("k0")).toBeDefined();
    expect(scriptVerdictGet("k1")).toBeUndefined();
  });

  it("reset forgets everything (session shutdown)", () => {
    scriptVerdictSet("k", verdict());
    resetScriptVerdictCache();
    expect(scriptVerdictGet("k")).toBeUndefined();
  });
});
