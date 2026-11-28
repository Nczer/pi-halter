/**
 * D31 (docs/dspa-redesign.md): the deterministic READ bar on the locations the
 * stage-2 judge named and the floor never derived. The strict half of the
 * judge's path report — a named location outside the manual read bar stops the
 * auto-allow; a context echo, a template, or an in-bar location does not.
 */
import { describe, it, expect } from "vitest";
import os from "node:os";
import path from "node:path";
import { judgeReadOutside } from "../gate/dspa-gate";
import { createStore } from "../gate/store";
import { analyzeCommand } from "../analysis/command-analysis";
import type { BashPromptData } from "../decide/types";

const CWD = "/Users/u/project";
const OUTSIDE_FILE = "/opt/nowhere-xyz/data.csv";
const OUTSIDE_DIR = "/opt/nowhere-xyz";

function pd(command: string, store = createStore()): BashPromptData {
  return {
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
    analysis: undefined as never,
  };
}

async function feed(command: string, report: string[], ctx?: unknown, store = createStore()) {
  const p = pd(command, store);
  p.analysis = await analyzeCommand(command, CWD, {
    isInsideAllowedDir: (x) => store.isInsideAllowedDir(x, "read"),
    getConfirmedResolution: (t) => store.getConfirmedResolution(t),
  });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return judgeReadOutside(p, store, report, ctx as any);
}

/** A session whose only user turn names `text` — the shape sessionContextPaths
 *  reads (ctx.sessionManager.getBranch). */
function ctxWith(text: string) {
  return {
    sessionManager: {
      getBranch: () => [
        { type: "message", message: { role: "user", content: [{ type: "text", text }] } },
      ],
    },
  };
}

describe("D31: judgeReadOutside — the strict read feed", () => {
  it("names a report location the floor never derived, outside the read bar", async () => {
    expect(await feed("cat README.md", [OUTSIDE_FILE])).toEqual([OUTSIDE_DIR]);
  });

  it("drops a location the manual read bar admits (cwd, config-allowed)", async () => {
    expect(await feed("cat README.md", [path.join(CWD, "sub", "x.csv")])).toEqual([]);
    // ~/.pi is config-allowed for reading — an interpreter outside the cwd but
    // inside a read-allowed tree is not a scope question.
    expect(await feed("cat README.md", [path.join(os.homedir(), ".pi", "agent", "settings.json")])).toEqual([]);
  });

  it("drops a location the floor already saw (covered — the gate faced it)", async () => {
    expect(await feed("cat README.md", [path.join(CWD, "README.md")])).toEqual([]);
    expect(await feed("cat README.md", [CWD])).toEqual([]);
  });

  it("drops a stage-2 context echo when the floor has its own location", async () => {
    expect(await feed("cat README.md", [OUTSIDE_FILE], ctxWith(`the report mentions
${OUTSIDE_FILE}`))).toEqual([]);
  });

  it("drops a template report and a word pinned only to the root — no grant can admit either", async () => {
    expect(await feed("echo hi", ["/proc/<pid>/status"])).toEqual([]);
    expect(await feed("echo hi", ["/"])).toEqual([]);
  });

  it("names the deepest folder a dynamic location pins, once", async () => {
    expect(await feed("echo hi", [`${OUTSIDE_DIR}/$arm/out.json`, `${OUTSIDE_DIR}/other.csv`])).toEqual([OUTSIDE_DIR]);
  });

  it("a session read grant for the named dir empties the feed (steady state)", async () => {
    const store = createStore();
    store.addAllowed({ readDirs: [OUTSIDE_DIR] });
    expect(await feed("cat README.md", [OUTSIDE_FILE], undefined, store)).toEqual([]);
  });
});
