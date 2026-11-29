/**
 * The dspa intent floor (docs/dspa-intent-floor.md, §8 step 4) — the gate's
 * typed `misses` and the intent pass that may clear a MISS stop.
 *
 * Same harness as test/dspa.test.ts: the judge is mocked, the floor runs REAL
 * analysis, the prompt is mocked, and all three logs are redirected to tmp
 * files so the ledger contract (§7) is asserted, not just the outcome.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { gate, rejectBash } from "../gate/gate";
import { createStore, type Store } from "../gate/store";
import { checkDspaGate, intentGuardFaults, makeManualBar } from "../gate/dspa-gate";
import * as pathResolver from "../judge/path-resolver";
import type { BashPromptData, Decision } from "../decide/types";
import * as decisionEngine from "../decide/engine";
import { analyzeCommand } from "../analysis/command-analysis";
import * as judgePrompt from "../judge/verdict";
import * as promptFlow from "../ui/prompt-flow";
import { setDspaActive, resetDspa, getDspaStats } from "../modes/dspa-mode";
import type { JudgeResult } from "../judge/judge";
import { canon } from "./canon";

vi.mock("../judge/verdict", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../judge/verdict")>();
  const getJudgeVerdict = vi.fn();
  const getStage2Verdict = vi.fn();
  return {
    ...actual,
    getJudgeVerdict,
    getStage2Verdict,
    getStage1Outcome: vi.fn(async (...a: any[]) => ({ verdict: await getJudgeVerdict(...a) })),
    getStage2Outcome: vi.fn(async (...a: any[]) => ({ verdict: await getStage2Verdict(...a) })),
    judgeStatus: vi.fn(() => ({ state: "ok", modelLabel: "test/model (session)", reason: null })),
  };
});
vi.mock("../ui/prompt-flow", async () => {
  // The intent-declined row is written by prompt-flow AFTER the click (the
  // stop carries `missLedger`), so the mock answers the prompt and writes the
  // deferred row exactly as the real flow does — one row per miss, with the
  // decision.
  const { logMissDecision } = await import("../gate/fallthrough");
  return {
    showPrompt: vi.fn(async (decision: any, _ctx: any, _store: any, dspa?: any) => {
      if (decision?.promptData?.type === "bash" && dspa?.missLedger) {
        logMissDecision(decision.promptData, dspa.missLedger, "yes", new Set());
      }
      return { allowed: true };
    }),
  };
});
// 3.41: the intent pass asks the path resolver for the tokens it has no
// static anchor for (§4.2 amendment). Mocked here so the test names the
// answer instead of the wire, and so the ask itself is observable.
vi.mock("../judge/path-resolver", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../judge/path-resolver")>();
  return { ...actual, resolveUnresolvedPaths: vi.fn(async () => null) };
});

const CWD = "/Users/u/project";
const tmp = (name: string) => path.join(os.tmpdir(), `intent-${name}-${process.pid}.jsonl`);
const decLog = tmp("decisions");
const unresLog = tmp("unresolved");
const judgeLog = tmp("judge");

const verdict = (p: Partial<JudgeResult> = {}): JudgeResult => ({
  approve: "approve",
  risk: "low",
  explanation: "reads a file the operator works in",
  reason: "r",
  latencyMs: 100,
  model: "m-test",
  cached: false,
  ...p,
});

const bashPd = (command: string): BashPromptData => ({
  type: "bash",
  command,
  cwd: CWD,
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
});

function lines(file: string): Array<Record<string, unknown>> {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf-8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
}

/** Run the real gate + judge mocks over one command, analysis carried. */
async function run(
  command: string,
  v1: JudgeResult | null,
  v2: JudgeResult | null,
  store: Store = createStore(),
): Promise<void> {
  const pd = bashPd(command);
  pd.analysis = await analyzeCommand(command, CWD, {
    isInsideAllowedDir: (p) => store.isInsideAllowedDir(p, "read"),
    isInsideAllowedWriteDir: (p) => store.isInsideAllowedDir(p, "write") || store.hasAllowedWritePath(p),
    getConfirmedResolution: (t) => store.getConfirmedResolution(t),
  });
  // decide() carries the analysis' prompt dirs onto the prompt data
  // (decide/bash-rules.ts:304) — they are what an "Always (paths)" click and
  // the 3.42 learned grant are built from, so the harness has to carry them too.
  pd.outsideDirs = pd.analysis.prompt.outsideDirs ?? [];
  pd.outsideWriteDirs = pd.analysis.prompt.outsideWriteDirs ?? [];
  // decide() carries the unresolved tokens the same way (decide/bash-rules.ts:346)
  // — they are what the auto-allow convergence row is written from.
  pd.unresolved = pd.analysis.prompt.unresolved;
  vi.mocked(judgePrompt.getJudgeVerdict).mockResolvedValue(v1);
  vi.mocked(judgePrompt.getStage2Verdict).mockResolvedValue(v2);
  setDspaActive(true);
  const spy = vi.spyOn(decisionEngine, "decide").mockResolvedValue({
    kind: "prompt",
    promptData: pd,
  } as Decision);
  try {
    const ctx = {
      cwd: CWD,
      hasUI: true,
      ui: { notify: vi.fn(), setWidget: vi.fn(), getToolsExpanded: () => false, setToolsExpanded: () => {} },
    } as any;
    await gate(
      { type: "bash", command, cwd: CWD },
      ctx,
      store,
      (d, r) => rejectBash(d, r, store, ctx),
    );
  } finally {
    spy.mockRestore();
  }
}

const unres = () => lines(unresLog);

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(pathResolver.resolveUnresolvedPaths).mockResolvedValue(null);
  vi.mocked(judgePrompt.judgeStatus).mockReturnValue({ state: "ok", modelLabel: "test/model (session)", reason: null });
  vi.mocked(judgePrompt.getJudgeVerdict).mockResolvedValue(null);
  vi.mocked(judgePrompt.getStage2Verdict).mockResolvedValue(null);
  vi.mocked(judgePrompt.getStage1Outcome).mockImplementation(
    async (...a: any[]) => ({ verdict: await (judgePrompt.getJudgeVerdict as any)(...a) }),
  );
  vi.mocked(judgePrompt.getStage2Outcome).mockImplementation(
    async (...a: any[]) => ({ verdict: await (judgePrompt.getStage2Verdict as any)(...a) }),
  );
  resetDspa();
  for (const f of [decLog, unresLog, judgeLog]) fs.rmSync(f, { force: true });
  process.env.HALTER_DECISION_LOG = decLog;
  process.env.HALTER_UNRESOLVED_LOG = unresLog;
  process.env.HALTER_JUDGE_LOG = judgeLog;
});

afterEach(() => {
  delete process.env.HALTER_DECISION_LOG;
  delete process.env.HALTER_UNRESOLVED_LOG;
  delete process.env.HALTER_JUDGE_LOG;
  for (const f of [decLog, unresLog, judgeLog]) fs.rmSync(f, { force: true });
  resetDspa();
  vi.restoreAllMocks();
});

// ── The gate's miss facts (§3) ─────────────────────────────────────────────

describe("miss facts (gate)", () => {
  const miss = async (command: string) => {
    const r = await checkDspaGate(bashPd(command), createStore());
    return { r, reason: r.ok ? null : r.reason, m: r.ok ? [] : (r.misses ?? []) };
  };

  it("an outside-path READ carries the location it names", async () => {
    const { reason, m } = await miss("cat /Users/u/Strata/design.dxf");
    expect(reason).toContain("touches paths outside base");
    expect(m).toEqual([
      { kind: "outside-path", token: canon("/Users/u/Strata/design.dxf"), prefix: canon("/Users/u/Strata/design.dxf"), role: "read", confirmedPrior: false },
    ]);
  });

  it("an unresolvable token carries its STATIC prefix as the answer to name", async () => {
    const { m } = await miss("cat /Users/u/Strata/$SUB/f.txt");
    expect(m.map((f) => [f.kind, f.prefix, f.role])).toEqual([["unresolved", canon("/Users/u/Strata"), "read"]]);
  });

  it("3.41 G-a: a location with nothing static about it IS a miss — unanchored, prefix \"\"", async () => {
    const { reason, m } = await miss("cat $fi");
    expect(reason).toContain("runtime location unresolvable");
    expect(m).toEqual([
      { kind: "unresolved", token: "$fi", prefix: "", role: "read", confirmedPrior: false },
    ]);
  });

  it("3.41 G-a: the writeOpDirs veto survives — a concrete out-of-bar WRITE carries no misses",
    async () => {
      const { m } = await miss("echo hi > /Users/u/out/file.txt");
      expect(m).toEqual([]);
    });

  it("3.41 G-a: an unnamed WRITE target is an unanchored miss with a WRITE role", async () => {
    const { m } = await miss("echo hi > $OUT");
    expect(m.map((f) => [f.kind, f.token, f.prefix, f.role])).toEqual([["unresolved", "$OUT", "", "write"]]);
  });

  it("a link written under a variable directory is a WRITE miss however the path is spelled", async () => {
    // The destination of `ln -s` is a WRITE. An opaque one names no location for
    // the parse to mint, so the role was lost at the resolver: the unbound
    // `"$D/$n"` arrived as a READ miss (an in-bar resolver answer could clear
    // it), and the bound `"$D/link.txt"` — a concrete out-of-bar write, which D-g
    // never lets a grant clear — arrived as a read outside-path. A var-initial
    // READ (`cat $F`) is still a read.
    const unbound = await miss('D=/Users/u/ext; ln -s /tmp/src "$D/$n"');
    expect(unbound.reason).toContain("write destination unanchored");
    expect(unbound.m).toEqual([
      expect.objectContaining({ kind: "unresolved", token: "$D/$n", role: "write" }),
    ]);
    const bound = await miss('D=/Users/u/ext; ln -s /tmp/src "$D/link.txt"');
    expect(bound.reason).toContain("writes");
    expect(bound.m).toEqual([]);
    const flagSlot = await miss("sort -o $OUT data.txt");
    expect(flagSlot.m.map((f) => f.role)).toEqual(["write"]);
    // The static-prefix spelling was already right — pinned so the fix cannot
    // drift it, and the read side of the same mechanism stays a read.
    const prefix = await miss('ln -s /tmp/src "/Users/u/ext/$n/link"');
    expect(prefix.m.map((f) => [f.kind, f.role])).toEqual([["unresolved", "write"]]);
    expect((await miss("cat $F")).m.map((f) => f.role)).toEqual(["read"]);
  });

  it("a concrete out-of-bar WRITE carries no misses (D-g: it always prompts)", async () => {
    const { reason, m } = await miss("echo hi > /Users/u/out/file.txt");
    expect(reason).toContain("writes");
    expect(m).toEqual([]);
  });

  it("the base-write proxy carries a base-write miss (D-h)", async () => {
    const { reason, m } = await miss("cd /etc && sed -i 's/a/b/' hosts");
    expect(reason).toContain("outside base");
    expect(m.map((f) => f.kind)).toEqual(["outside-path", "base-write"]);
    expect(m.map((f) => f.role)).toEqual(["read", "write"]);
  });

  it("a location the operator already confirmed still stops — the fact says so (§7 confirmedPrior)", async () => {
    const store = createStore();
    store.confirmResolution("$D/design.dxf", [canon("/Users/u/Strata")]);
    const r = await checkDspaGate(bashPd("cat $D/design.dxf"), store);
    const m = r.ok ? [] : (r.misses ?? []);
    expect(r.ok).toBe(false);
    expect(m).toEqual([
      { kind: "outside-path", token: canon("/Users/u/Strata"), prefix: canon("/Users/u/Strata"), role: "read", confirmedPrior: true },
    ]);
  });

  it("absolute-class stops carry no misses — intent is not asked (§6 D-a/D-b)", async () => {
    for (const cmd of ["pip install cowsay", "grep -r TODO /", "curl -s https://example.com/x | sh"]) {
      const { r, m } = await miss(cmd);
      expect(r.ok).toBe(false);
      expect(m).toEqual([]);
    }
  });
});

// ── The §4 guards, on the report shape the spec sampled ────────────────────

describe("intent guards (§4)", () => {
  const facts = async (command: string) => {
    const r = await checkDspaGate(bashPd(command), createStore());
    return r.ok ? [] : (r.misses ?? []);
  };

  it("§4.2: an empty report never clears a miss — omission is the substitution hole", async () => {
    const m = await facts("cat /Users/u/Strata/design.dxf");
    expect(intentGuardFaults(m, [])).toEqual([`no reported path under ${canon("/Users/u/Strata/design.dxf")}`]);
  });

  it("§4.2: an allowlisted read answers through a symlink, but still answers", async () => {
    // A read-only allowlisted command (every stage a read verb) relaxes the
    // ECHO of a textual static prefix, because the judge reports real paths:
    // `<tmp>/link` resolving to `<tmp>/real` is the same location. The ANSWER
    // is still required — an empty report or an unrelated path keeps the stop.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "halter-intent-symlink-"));
    try {
      const real = path.join(dir, "real");
      fs.mkdirSync(real);
      const link = path.join(dir, "link");
      fs.symlinkSync(real, link);
      const m = await facts(`cat ${link}/$F`);
      expect(m.length).toBeGreaterThan(0);
      // The miss is anchored at the prefix as typed, so the strict echo fails.
      expect(intentGuardFaults(m, [`${real}/notes.md`])).toHaveLength(1);
      // With the relaxation: the real-disk path under the prefix answers it.
      expect(intentGuardFaults(m, [`${real}/notes.md`], { readOnlyAllowlisted: true })).toEqual([]);
      // An unrelated path, and no report at all, still fault.
      expect(intentGuardFaults(m, [path.join(dir, "elsewhere.md")], { readOnlyAllowlisted: true })).toHaveLength(1);
      expect(intentGuardFaults(m, [], { readOnlyAllowlisted: true })).toHaveLength(1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("§4.2: the report must name the location itself, not merely live under it", async () => {
    const m = await facts("cat /Users/u/Strata/design.dxf");
    expect(intentGuardFaults(m, [canon("/Users/u/Strata")])).toHaveLength(1);
    expect(intentGuardFaults(m, [canon("/Users/u/Strata/design.dxf")])).toEqual([]);
  });

  it("§4.3: a credential class cannot be unlocked, even by a naming report", async () => {
    const m = await facts("cat /Users/u/.aws/$F");
    expect(intentGuardFaults(m, [canon("/Users/u/.aws/credentials")]).join()).toContain("credential class");
    const ssh = await facts("cat /Users/u/.ssh/id_rsa");
    expect(intentGuardFaults(ssh, [canon("/Users/u/.ssh/id_rsa")]).join()).toContain("credential class");
  });

  it("§4.1: a WRITE role never rides a miss (D-g), while the two proxies may", async () => {
    const w = await facts("echo hi > /Users/u/out/$D/f");
    expect(intentGuardFaults(w, [canon("/Users/u/out/f")]).join()).toContain("write effect at an unnamed location");
    const b = await facts("cd /etc && sed -i 's/a/b/' hosts");
    expect(intentGuardFaults(b.filter((f) => f.kind === "base-write"), [canon("/etc/hosts")])).toEqual([]);
    // 3.49.0: the other proxy is a location only a body's TEXT names. Nothing
    // sits in a write operand slot, so §4.1 does not refuse the intent pass;
    // D19's bar on the judge's own `writes` report is what holds the line.
    const p = await facts(`python3 -c "open('/Users/u/probe-target/out.json', 'w').write('{}')"`);
    expect(p.map((f) => f.kind)).toEqual(["body-write"]);
    expect(intentGuardFaults(p, [canon("/Users/u/probe-target/out.json")])).toEqual([]);
  });

  it("e2e: a payload write reaches stage 2, and its own write report stops it (D19)", async () => {
    // The shape the floor used to refuse without asking anyone — now a
    // `body-write` miss. The judge names the location, so §4.2 is satisfied,
    // and reports it as a WRITE, so D19's bar keeps the stop: the bar never
    // moved, only the question did.
    const t = canon("/Users/u/probe-target/out.json");
    await run(
      `python3 -c "open('${t}', 'w').write('{}')"`,
      null,
      verdict({ approve: "approve", risk: "low", paths: [t], writes: [t] }),
    );
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(String(unres()[0].guard)).toContain("reported write outside the write bar");
    expect(unres()[0]).toMatchObject({ missKind: "body-write", outcome: "intent-declined" });
  });
});

// ── The §4.2 amendment: an UNANCHORED miss (3.41.0 G-a/G-b) ────────────────

describe("intent guards over an unanchored miss", () => {
  const facts = async (command: string) => {
    const r = await checkDspaGate(bashPd(command), createStore());
    return r.ok ? [] : (r.misses ?? []);
  };
  const bar = makeManualBar(createStore(), CWD);
  const inBar = new Map([["$fi", [`${CWD}/notes.md`]]]);
  const outBar = new Map([["$fi", [canon("/Users/u/Strata/notes.md")]]]);

  it("with no resolver answer at all the stop stands (fail closed)", async () => {
    const m = await facts("cat $fi");
    expect(intentGuardFaults(m, [])).toEqual(["unanchored location unanswerable ($fi)"]);
    expect(intentGuardFaults(m, [`${CWD}/notes.md`])).toEqual([
      "unanchored location unanswerable ($fi)",
    ]);
  });

  it("an out-of-bar resolver answer keeps the stop (D-g: the bar is absolute)", async () => {
    const m = await facts("cat $fi");
    expect(intentGuardFaults(m, [], { resolved: outBar, inBar: bar }).join()).toContain(
      "outside the read bar",
    );
  });

  it("an in-bar resolver answer is the answer this miss needs", async () => {
    const m = await facts("cat $fi");
    expect(intentGuardFaults(m, [], { resolved: inBar, inBar: bar })).toEqual([]);
  });

  // 4.3.0: the TOKENLESS miss. A `cd $D` leaves `<unresolved-cwd>` behind as
  // the location of every path taken under the unknown base; no shell word
  // names it, so the per-token resolver can never answer it and the command
  // prompted every run for a read inside the read bar. The report answers it
  // — only when the judge's whole picture is inside the bar.
  const markerFacts = async (command: string) =>
    (await facts(command)).filter((f) => f.token.startsWith("<unresolved"));

  it("4.3.0: a marker miss is answered by a wholly in-bar report", async () => {
    const m = await markerFacts("cd $D && cat notes.md");
    expect(m.length).toBeGreaterThan(0);
    expect(m.map((f) => [f.kind, f.role])).toEqual([["unresolved", "read"]]);
    // No report: fail closed, as every other miss.
    expect(intentGuardFaults(m, [], { inBar: bar })).toHaveLength(1);
    // A report inside the bar is the location authority.
    expect(intentGuardFaults(m, [`${CWD}/notes.md`], { inBar: bar })).toEqual([]);
    // A report with anything outside the bar is not.
    expect(
      intentGuardFaults(m, [`${CWD}/notes.md`, canon("/Users/u/Strata/other.md")], { inBar: bar }).join(),
    ).toContain("outside the read bar");
  });

  it("4.3.0: a marker miss with a WRITE role never rides the report (D-g)", async () => {
    const m = await markerFacts("cd $D && echo hi > out.txt");
    expect(m.length).toBeGreaterThan(0);
    expect(
      intentGuardFaults(m, [`${CWD}/out.txt`], { inBar: bar }).join(),
    ).toContain("write effect at an unnamed location");
  });

  it("4.3.0: the report never answers a bare `$fi` — attribution stays per token", async () => {
    const m = await facts("cat $fi");
    expect(intentGuardFaults(m, [`${CWD}/notes.md`], { inBar: bar })).toEqual([
      "unanchored location unanswerable ($fi)",
    ]);
  });

  it("attribution is per token: another token's answer never vouches for this one", async () => {
    // `cat $fi notes.md` — the flat stage-2 report names notes.md; §4.2's
    // omission hole is exactly that name standing in for $fi.
    const m = await facts("cat $fi notes.md");
    const unanchored = m.filter((f) => f.prefix === "");
    expect(unanchored.map((f) => f.token)).toEqual(["$fi"]);
    expect(
      intentGuardFaults(unanchored, [`${CWD}/notes.md`], { resolved: new Map([["$x", [`${CWD}/notes.md`]]]), inBar: bar }),
    ).toEqual(["unanchored location unanswerable ($fi)"]);
  });

  it("a WRITE-role unanchored token never rides the resolver answer (§4.1)", async () => {
    const m = await facts("echo hi > /Users/u/out/$D/f");
    expect(
      intentGuardFaults(m, [], { resolved: new Map([["$D", [`${CWD}/f`]]]), inBar: bar }).join(),
    ).toContain("write effect at an unnamed location");
  });

  it("e2e: an in-bar answer auto-allows and the row names the answer (§7 judgePaths)", async () => {
    vi.mocked(pathResolver.resolveUnresolvedPaths).mockResolvedValue(inBar);
    await run("cat $fi", null, verdict({ paths: [] }));
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    expect(String(lines(decLog)[0].reason)).toContain("dspa: intent over miss stop (unresolved, m-test)");
    expect(unres()).toEqual([
      expect.objectContaining({
        token: "$fi",
        missKind: "unresolved",
        outcome: "intent-allowed",
        judgePaths: [`${CWD}/notes.md`],
      }),
    ]);
  });

  it("e2e: no answer prompts, and the guard names the miss as unanswerable", async () => {
    await run("cat $fi", null, verdict({ paths: [`${CWD}/notes.md`] }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(String(unres()[0].guard)).toContain("unanchored location unanswerable ($fi)");
  });

  it("e2e: an out-of-bar answer prompts", async () => {
    vi.mocked(pathResolver.resolveUnresolvedPaths).mockResolvedValue(outBar);
    await run("cat $fi", null, verdict({ paths: [canon("/Users/u/Strata/notes.md")] }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(String(unres()[0].guard)).toContain("outside the read bar");
  });

  it("the resolver is asked ONLY when a miss has no anchor (no cost for anchored stops)", async () => {
    await run("cat /Users/u/Strata/design.dxf", null,
      verdict({ paths: [canon("/Users/u/Strata/design.dxf")] }));
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    expect(pathResolver.resolveUnresolvedPaths).not.toHaveBeenCalled();
  });

  it("the resolver is not asked when the verdict never gets that far", async () => {
    await run("cat $fi", null, null);
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(pathResolver.resolveUnresolvedPaths).not.toHaveBeenCalled();
  });

  // 4.3.0, end to end: the tokenless miss. `<unresolved-cwd>` is not a shell
  // word, so the resolver could never answer it and the read prompted on every
  // run; the report inside the read bar now settles it — and the unknown
  // location is still recorded, so the parser-gap probe keeps seeing it.
  it("4.3.0 e2e: an unresolvable cd whose reads all land in the read bar runs, and records the unknown", async () => {
    await run("cd $D && cat notes.md", null,
      verdict({ paths: [canon(`${CWD}/notes.md`), canon(`${CWD}/other.md`)] }));
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    expect(unres()).toEqual([
      expect.objectContaining({
        token: "<unresolved-cwd>",
        missKind: "unresolved",
        outcome: "intent-allowed",
        decision: "auto-allow",
        judgePaths: [canon(`${CWD}/notes.md`), canon(`${CWD}/other.md`)],
      }),
    ]);
  });

  it("4.3.0 e2e: the same shape with a RELATIVE write still prompts", async () => {
    await run("cd $D && echo hi > out.txt", null, verdict({ paths: [canon(`${CWD}/out.txt`)] }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(String(unres()[0].guard)).toContain("write effect at an unnamed location");
  });
});

// ── Intent over a miss stop (the fall-through, §3) ─────────────────────────

describe("intent over a miss stop", () => {
  it("report names the location + approve/low → runs with no prompt", async () => {
    await run("cat /Users/u/Strata/design.dxf", null,
      verdict({ paths: [canon("/Users/u/Strata/design.dxf"), canon("/Users/u/Strata/notes.md")] }));
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    const l = lines(decLog);
    expect(l[0].kind).toBe("auto-allow");
    expect(String(l[0].reason)).toContain("dspa: intent over miss stop (outside-path, m-test)");
    // §7: one convergence row per miss, tagged as an intent allow.
    expect(unres()).toEqual([
      expect.objectContaining({
        token: canon("/Users/u/Strata/design.dxf"),
        outcome: "intent-allowed",
        decision: "auto-allow",
        missKind: "outside-path",
        persisted: false,
        confirmedPrior: false,
        // §7: the row names the report paths that ANSWERED this token — the
        // other reported path is not evidence for it and stays out.
        judgePaths: [canon("/Users/u/Strata/design.dxf")],
      }),
    ]);
    // The judge report reached an execution: the parser-gap line is written —
    // exactly ONE (dspaAutoAllowed writes it; a second call would double-count
    // the row in `log-inspect dspa --paths`).
    expect(lines(judgeLog).filter((l) => l.kind === "paths")).toHaveLength(1);
  });

  it("stage 1 is skipped on a miss stop — the stateless pass cannot answer (§3.4)", async () => {
    await run("cat /Users/u/Strata/design.dxf", null, verdict({ paths: [canon("/Users/u/Strata/design.dxf")] }));
    expect(judgePrompt.getJudgeVerdict).not.toHaveBeenCalled();
    expect(judgePrompt.getStage2Verdict).toHaveBeenCalledTimes(1);
  });

  it("a verdict that never names the location keeps the stop (empty report)", async () => {
    await run("cat /Users/u/Strata/design.dxf", null, verdict({ paths: [] }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    const row = unres()[0];
    expect(row.outcome).toBe("intent-declined");
    expect(String(row.guard)).toContain("no reported path under");
    // A declined attempt never executed, so the parser-gap probe stays clean.
    expect(lines(judgeLog).some((l) => l.kind === "paths")).toBe(false);
    expect(getDspaStats().gate).toBe(1);
  });

  it("the guard fault that kept the stop is carried to the prompt, not only to the row (2026-11-29)", async () => {
    // The title is the one line that survives the scroll, so it is built from
    // what DECIDED. Until now the fault text existed only in the ledger row's
    // `guard`, while the operator read the floor's parse complaint.
    await run('ln -s /tmp/src "$EXTDIR/$n"', null, verdict({ paths: [] }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    const dspa = vi.mocked(promptFlow.showPrompt).mock.calls[0][3] as unknown as {
      judgeSkipped?: string;
      guardFault?: string;
    };
    expect(dspa.judgeSkipped).toBe("floor-before-verdict");
    expect(String(dspa.guardFault)).toContain("write effect at an unnamed location ($EXTDIR/$n)");
    // The WRITE wording, not the read one: `ln`'s destination is a write operand
    // even when the token never resolves, so the guard applies the hold a write
    // gets instead of the read question (which an in-bar resolver answer could
    // have answered away).
    // One fact, one text: what the title is built from and what the row records.
    expect(dspa.guardFault).toBe(unres()[0].guard);
  });

  it("deny / high-risk verdicts keep the stop and count their own kind", async () => {
    await run("cat /Users/u/Strata/design.dxf", null, verdict({ approve: "deny", risk: "high" }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(String(unres()[0].guard)).toContain("stage 2 deny (high)");
    expect(getDspaStats().deny).toBe(1);
  });

  it("a judge failure on a miss stop resolves to the prompt, never an allow", async () => {
    await run("cat /Users/u/Strata/design.dxf", null, null);
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(unres()[0]).toEqual(
      expect.objectContaining({ outcome: "intent-declined", guard: "no verdict", missKind: "outside-path" }),
    );
  });

  it("the credential ceiling holds end-to-end: naming report + approve/low still prompts", async () => {
    await run("cat /Users/u/.aws/$F", null, verdict({ paths: [canon("/Users/u/.aws/credentials")] }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(String(unres()[0].guard)).toContain("credential class");
  });

  it("D-g end-to-end: a stage-2 write outside the write bar prompts with the grant offer", async () => {
    await run("cd /etc && sed -i 's/a/b/' hosts", null,
      verdict({ paths: [canon("/etc/hosts")], writes: [canon("/etc/hosts")] }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    const row = unres()[0];
    expect(row.outcome).toBe("intent-declined");
    expect(String(row.guard)).toContain("reported write outside the write bar");
    expect(String(lines(decLog)[0].dspa)).toContain("write outside base");
  });

  it("D-h end-to-end: the base-write proxy clears when the verdict names the base", async () => {
    // The stop carries TWO facts for one location (the concrete outside path
    // and the base-write proxy); both anchors are realpath'd (3.41.0), so the
    // single spelling the judge reports answers both — on a Mac too, where the
    // `cd` base is threaded as `/etc` while the report says `/private/etc/…`.
    await run("cd /etc && sed -i 's/a/b/' hosts", null,
      verdict({ paths: [canon("/etc/hosts")], writes: [] }));
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    expect(String(lines(decLog)[0].reason)).toContain("dspa: intent over miss stop (outside-path+base-write, m-test)");
    expect(unres().map((r) => r.outcome)).toEqual(["intent-allowed", "intent-allowed"]);
  });

  it("§7: a confirmed-location stop records confirmedPrior on the row", async () => {
    const store = createStore();
    store.confirmResolution("$D/design.dxf", [canon("/Users/u/Strata")]);
    await run("cat $D/design.dxf", null,
      verdict({ paths: [canon("/Users/u/Strata/design.dxf")] }), store);
    expect(unres()).toEqual([
      expect.objectContaining({
        outcome: "intent-allowed",
        missKind: "outside-path",
        token: canon("/Users/u/Strata"),
        confirmedPrior: true,
        judgePaths: [canon("/Users/u/Strata/design.dxf")],
      }),
    ]);
  });

  it("§7: the auto-allow-on-confirmed-resolution row carries confirmedPrior too", async () => {
    // Convergence's only witness: the gate PASSES because a prior grant made
    // the token judgeable, so there is no miss fact and the intent path never
    // runs — the row comes from the unresolved-token branch instead, which
    // wrote llm/persisted but no confirmedPrior (the 3.55.0 corpus: 5 such
    // rows, all reading as though no confirmation existed).
    const store = createStore();
    store.addAllowed({ readDirs: [canon("/Users/u/Strata")] });
    store.confirmResolution("/Users/u/Strata/$E/f.txt", [canon("/Users/u/Strata")]);
    await run("cat /Users/u/Strata/$E/f.txt", verdict(), null, store);
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    expect(unres()).toEqual([
      expect.objectContaining({
        outcome: "auto-allowed",
        decision: "auto-allow",
        token: "/Users/u/Strata/$E/f.txt",
        persisted: true,
        confirmedPrior: true,
        llm: [canon("/Users/u/Strata")],
      }),
    ]);
  });

  it("an absolute-class stop never reaches the intent pass at all", async () => {
    await run("pip install cowsay", verdict({ risk: "low" }), null);
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(unres()).toEqual([]);
    // The D16 advisory path ran stage 1; the intent pass did not run.
    expect(judgePrompt.getJudgeVerdict).toHaveBeenCalledTimes(1);
    expect(judgePrompt.getStage2Verdict).not.toHaveBeenCalled();
  });

  it("the unresolved-token class clears when the report names its static prefix", async () => {
    await run("cat /Users/u/Strata/$SUB/f.txt", null, verdict({ paths: [canon("/Users/u/Strata/sub")] }));
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    expect(unres()).toEqual([
      expect.objectContaining({
        token: canon("/Users/u/Strata") + "/$SUB/f.txt",
        outcome: "intent-allowed",
        missKind: "unresolved",
        judgePaths: [canon("/Users/u/Strata/sub")],
      }),
    ]);
  });

  it("§4.5: a mangled URL cannot answer a miss — cwd-resolved garbage is not a location", async () => {
    // The sampled report sent `http://127.0.0.1:8080`; resolved against the
    // cwd it becomes `<cwd>/http:/127.0.0.1:8080`, which sits under this
    // miss's static prefix (`/Users/u`) and would satisfy §4.2 — a report
    // defect clearing a stop.
    await run("cat /Users/u/$V/data", null, verdict({ paths: ["http://127.0.0.1:8080"] }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    const row = unres()[0];
    expect(row.outcome).toBe("intent-declined");
    expect(String(row.guard)).toContain("no reported path under");
    expect(row.judgePaths).toBeUndefined();
  });

  it("a prefix-less miss with no resolver answer keeps the stop — the guard fails closed", async () => {
    // 3.41.0 rewrote this test: an unresolvable token with nothing static to
    // answer with USED to skip intent entirely (no stage 2, no row). Now it is
    // a miss like any other — stage 2 runs, the resolver is asked once, and no
    // answer means the §4.2 guard keeps the floor's stop (fail closed).
    await run("du -sh $D", null, verdict({ risk: "low" }));
    expect(promptFlow.showPrompt).toHaveBeenCalledTimes(1);
    expect(judgePrompt.getStage2Verdict).toHaveBeenCalledTimes(1);
    expect(pathResolver.resolveUnresolvedPaths).toHaveBeenCalledTimes(1);
    expect(unres()).toEqual([
      expect.objectContaining({
        token: "$D",
        missKind: "unresolved",
        outcome: "intent-declined",
      }),
    ]);
    expect(String(unres()[0].guard)).toContain("unanchored location unanswerable ($D)");
  });
});

// ── The learned session read grant (docs/dspa-intent-floor.md §8 3.42 build notes) ─────

describe("intent-learned session read grant (3.42 notes)", () => {
  /** gate() with the REAL decide(): whether the second run reaches the judge at
   *  all is decided inside decide(), which `run()` mocks away. */
  async function runForReal(command: string, store: Store) {
    setDspaActive(true);
    const ctx = {
      cwd: CWD,
      hasUI: true,
      ui: { notify: vi.fn(), setWidget: vi.fn(), getToolsExpanded: () => false, setToolsExpanded: () => {} },
    } as any;
    await gate(
      { type: "bash", command, cwd: CWD },
      ctx,
      store,
      (d, r) => rejectBash(d, r, store, ctx),
    );
  }

  it("an outside-path allow records the dir; the same command needs NO judge", async () => {
    const store = createStore();
    await run("cat /Users/u/Strata/design.dxf", null,
      verdict({ paths: [canon("/Users/u/Strata/design.dxf")] }), store);
    // The grant is the prompt's "Always (paths)" shape: the DIR (siblings
    // converge), tracked as learned so the UI can tell it from a click.
    expect([...store.listLearnedReadDirs()]).toEqual([canon("/Users/u/Strata")]);
    expect(store.isLearnedReadDir(canon("/Users/u/Strata"))).toBe(true);
    // §7: the row names the fast track it created.
    expect(unres()[0].grantedDirs).toEqual([canon("/Users/u/Strata")]);

    const stage2Before = vi.mocked(judgePrompt.getStage2Verdict).mock.calls.length;
    await runForReal("cat /Users/u/Strata/design.dxf", store);
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    // The whole point: no stage 2, and no stage 1 either — an in-bar read is a
    // manual auto-allow and reads are never dspa-converted (gate/conversions).
    expect(vi.mocked(judgePrompt.getStage2Verdict).mock.calls.length).toBe(stage2Before);
    expect(judgePrompt.getJudgeVerdict).not.toHaveBeenCalled();
  });

  it("a stop the floor could not name grants nothing (3.42 boundary 1)", async () => {
    // An opaque token answered by the resolver auto-allows, but the FLOOR never
    // saw a location — minting a grant here is §4.2's omission hole.
    vi.mocked(pathResolver.resolveUnresolvedPaths).mockResolvedValue(new Map([["$fi", [`${CWD}/notes.md`]]]));
    const store = createStore();
    await run("cat $fi", null, verdict({ paths: [] }), store);
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    expect(store.listAllowedReadDirs().size).toBe(0);
    expect(unres()[0].grantedDirs).toBeUndefined();
  });

  it("a write-shaped stop grants nothing (D-g)", async () => {
    // The D-h base-write proxy shape clears on a verdict that names the base.
    // Its dir (`/etc`) sits in the prompt data's READ tier — the write target
    // is relative to the cd base and never reaches the analysis write set — so
    // the fact kind is what keeps the read bar from moving under a write stop.
    const store = createStore();
    await run("cd /etc && sed -i 's/a/b/' hosts", null,
      verdict({ paths: [canon("/etc/hosts")], writes: [] }), store);
    expect(promptFlow.showPrompt).not.toHaveBeenCalled();
    expect(store.listAllowedReadDirs().size).toBe(0);
    expect(unres().every((r) => r.grantedDirs === undefined)).toBe(true);
  });

  it("the grant is read-half only: a write in the learned dir still stops", async () => {
    const store = createStore();
    store.addLearnedReadDirs([canon("/Users/u/Strata")]);
    for (const cmd of ["rm -rf /Users/u/Strata/logs", "echo x > /Users/u/Strata/notes.md"]) {
      const r = await checkDspaGate(bashPd(cmd), store);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(String(r.reason)).toContain("outside base");
      expect(r.ok ? [] : (r.misses ?? [])).toEqual([]); // never grantable (D-g)
    }
  });
});
