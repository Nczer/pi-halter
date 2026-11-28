/**
 * judge-paths.ts (D13) — sanitizing the stage-2 judge's path report and
 * cross-checking it against the floor's own knowledge. Pure functions plus one
 * row-level test through judgePathLogFields; no model, no disk.
 */
import { describe, expect, it } from "vitest";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import { canon } from "./canon";
import {
  sanitizeJudgePaths,
  judgePathReport,
  judgePathLogFields,
  type JudgePathFloor,
} from "../judge/paths";
import { createStore } from "../gate/store";
import { OPAQUE_VAR_DIR, UNKNOWN_CWD_MARKER } from "../analysis/path-util";

const cwd = "/Users/u/project";
const home = os.homedir();

describe("sanitizeJudgePaths", () => {
  it("resolves relatives against the cwd and expands ~", () => {
    expect(sanitizeJudgePaths(["target/x", "~/data"], cwd)).toEqual([
      "/Users/u/project/target/x",
      `${home}/data`,
    ]);
  });

  it("keeps absolute paths, trims, dedupes", () => {
    expect(
      sanitizeJudgePaths(["  /a/b  ", "/a/b", "/a/c"], cwd),
    ).toEqual(["/a/b", "/a/c"]);
  });

  it("drops the floor's sentinel markers (model echo, not paths)", () => {
    const s = sanitizeJudgePaths(
      [`${OPAQUE_VAR_DIR}/base/$e/f`, `${UNKNOWN_CWD_MARKER}/x`, "/real"],
      cwd,
    );
    expect(s).toEqual(["/real"]);
  });

  it("§4.5: URL-shaped tokens are dropped, never resolved against the cwd", () => {
    // The sampled report sent `http://127.0.0.1:8080`; resolving it made
    // `<cwd>/http:/127.0.0.1:8080`, a fake path under the operation's base.
    expect(
      sanitizeJudgePaths(["http://127.0.0.1:8080", "s3://bucket/key", "real/file"], cwd),
    ).toEqual([`${cwd}/real/file`]);
  });

  it("keeps the WHOLE report — the sanitizer is not capped (3.44.0)", () => {
    // The 8-path cap used to live here, so it also cut the INPUTS: the D19
    // write bar checked 8 of 12 reported writes, and §4.2's answer set hid
    // answers past #8. The cap is a row-writing concern (JUDGE_PATHS_MAX),
    // and a cut row records the remainder.
    const many = Array.from({ length: 20 }, (_, i) => `/p${i}`);
    expect(sanitizeJudgePaths(many, cwd)).toHaveLength(20);
    expect(sanitizeJudgePaths(undefined, cwd)).toEqual([]);
    expect(sanitizeJudgePaths([], cwd)).toEqual([]);
    expect(sanitizeJudgePaths(["  "], cwd)).toEqual([]);
  });
});

describe("judgePathReport", () => {
  const floor: JudgePathFloor = {
    cwd,
    floorPaths: ["/Users/u/project/target", "/Users/u/project/data/*.log"],
    confirmedDirs: ["/granted/dir"],
  };

  it("covers: equal, under-a-floor-path, glob-ancestor, confirmed dir, cwd", () => {
    const r = judgePathReport(
      [
        "/Users/u/project/target", // equal
        "/Users/u/project/target/release", // under a floor path
        "/Users/u/project/data/app.log", // under a GLOB floor path
        "/granted/dir/f", // confirmed dir
        cwd, // the cwd itself
      ],
      floor,
    );
    expect(r.paths).toHaveLength(5);
    expect(r.floorMisses).toBeUndefined();
  });

  it("floorMisses: unrelated paths (the parser-gap signal)", () => {
    const r = judgePathReport([canon("/etc/shadow"), "/Users/u/project/target"], {
      cwd,
      floorPaths: ["/Users/u/project/target"],
    });
    expect(r.paths).toEqual([canon("/etc/shadow"), "/Users/u/project/target"]);
    expect(r.floorMisses).toEqual([canon("/etc/shadow")]);
  });

  it("a literal floor path under the report is COVERED (2026-10-04, D23)", () => {
    // The floor saw /y/z; the judge named /y — the same location generalized
    // upward, not a place the gate never saw. A broader claim still escalates
    // where it matters (the write bar, dspa-gate.ts judgeWriteOutside, sees
    // the sanitized `writes` list directly); this is the diagnostic only.
    const r = judgePathReport(["/y"], { cwd: "/x", floorPaths: ["/y/z"] });
    expect(r.floorMisses).toBeUndefined();
  });

  it("a dynamic floor path covers its ANCHOR dir — the gate's own rule (3.44.0)", () => {
    // The floor's `$e`/glob token cannot name a leaf but pins the directory:
    // the 2026-10-26 ledger burned 2 of 5 miss slots on /tmp/snap-x/exa and
    // /tmp/snap-x/gallop for a floor that had /tmp/snap-x/$e.
    const r = judgePathReport(
      ["/tmp/snap-x/exa", "/tmp/snap-x/gallop", "/tmp/snap-x/memory"],
      { cwd, floorPaths: ["/tmp/snap-x/$e", "/Users/u/project/data/*.log"] },
    );
    expect(r.floorMisses).toBeUndefined();
    // …and the anchor is a directory, not a free pass: an unrelated report
    // under no floor path is still a blind spot.
    const r2 = judgePathReport(["/tmp/elsewhere/x"], {
      cwd,
      floorPaths: ["/tmp/snap-x/$e"],
    });
    expect(r2.floorMisses).toEqual([canon("/tmp/elsewhere/x")]);
  });

  it("a floor path whose FIRST segment is dynamic gives the floor no anchor", () => {
    // `/[abc]/x` pins no directory — the whole first segment is unknown — so
    // the report stays a blind spot instead of being absorbed by a fake root.
    const r = judgePathReport(["/[abc]/y"], {
      cwd,
      floorPaths: ["/[abc]/x"],
    });
    expect(r.floorMisses).toEqual(["/[abc]/y"]);
  });

  it("contextMisses: a miss the judge only saw in the Session context section is split out, never suppressed", () => {
    const r = judgePathReport(["/seen/in/context", "/never/seen"], {
      cwd: "/x",
      floorPaths: ["/x"],
      contextPaths: ["/seen/in"],
    });
    expect(r.floorMisses).toEqual(["/never/seen"]);
    expect(r.contextMisses).toEqual(["/seen/in/context"]);
  });

  it("3.49.0: a miss whose TEXT the command carries is the floor's, not a context echo", () => {
    // judge.jsonl 2026-10-31: `uv run … python - <<PY` bodies held the literal
    // `'/mnt/Ndr/Download/Untitled.jpg'`; the floor never minted it (the body
    // assigned it to a variable first), and the row blamed the Session context.
    // 7 of 26 miss entries in the window were like this.
    const floor: JudgePathFloor = {
      cwd,
      floorPaths: [`${cwd}/scan.py`],
      contextPaths: ["/mnt/Ndr/Download"],
      commandText: "uv run python - <<'PY'\nImage.open('/mnt/Ndr/Download/Untitled.jpg')\nPY",
    };
    const r = judgePathReport(["/mnt/Ndr/Download/Untitled.jpg"], floor);
    expect(r.floorMisses).toEqual(["/mnt/Ndr/Download/Untitled.jpg"]);
    expect(r.contextMisses).toBeUndefined();
    // Without the command text the split stays what it was (the field is opt-in).
    const { commandText: _gone, ...noText } = floor;
    expect(judgePathReport(["/mnt/Ndr/Download/Untitled.jpg"], noText).contextMisses)
      .toEqual(["/mnt/Ndr/Download/Untitled.jpg"]);
  });

  it("a location the command never mentions still reads as context bleed", () => {
    const r = judgePathReport(["/mnt/Ndr/Download/Untitled.jpg"], {
      cwd,
      floorPaths: [`${cwd}/scan.py`],
      contextPaths: ["/mnt/Ndr/Download"],
      commandText: "uv run python - <<'PY'\nImage.open(p)\nPY",
    });
    expect(r.contextMisses).toEqual(["/mnt/Ndr/Download/Untitled.jpg"]);
    expect(r.floorMisses).toBeUndefined();
  });

  it("§4.4: with no concrete floor path the row stays a floorMiss, never context bleed", () => {
    // The floor named nothing of its own, so it cannot have been out-of-date
    // about a path it never derived — calling this context bleed hid a parser
    // gap (2026-10-18T03:02:28, the sweep.sh row).
    const r = judgePathReport(["/seen/in/context"], {
      cwd: "/x",
      floorPaths: [`${OPAQUE_VAR_DIR}/base`],
      contextPaths: ["/seen/in"],
    });
    expect(r.floorMisses).toEqual(["/seen/in/context"]);
    expect(r.contextMisses).toBeUndefined();
  });

  it("sentinels in the floor set are not knowledge", () => {
    const r = judgePathReport(["/a"], {
      cwd: "/x",
      floorPaths: [`${OPAQUE_VAR_DIR}/a`],
    });
    expect(r.floorMisses).toEqual(["/a"]);
  });

  it("the base a `cd` set is floor knowledge — no miss for the folder itself (3.49.0)", () => {
    // The 2026-10-31 ledger: `cd <dir> && git fetch --all && git push` logged
    // `MISS: <that same base>` — the floor ran every later segment there, but
    // its knowledge set carried only operands, so the judge's honest report of
    // the folder read as a blind spot.
    const base = "/Users/u/work";
    const row = (cwds: (string | null)[]) => ({
      type: "bash",
      command: `cd ${base} && git fetch --all && git push`,
      cwd: "/Users/u/project",
      analysis: {
        paths: [],
        writePaths: [],
        segments: [`cd ${base}`, "git fetch --all", "git push"],
        effectiveCwds: cwds,
        prompt: { unresolved: [], outsidePaths: [] },
      },
    });
    const f = judgePathLogFields(row(["/Users/u/project", base, base]) as never, createStore(), [base]);
    expect(f.floorMisses).toBeUndefined();
    expect(f.contextMisses).toBeUndefined();
    expect(f.floorPaths).toContain(base);
    // A `cd` that never resolved stays a real blind spot: an unresolvable base
    // is null in effectiveCwds, so nothing joins the floor set.
    const blind = judgePathLogFields(row(["/Users/u/project", null, null]) as never, createStore(), [base]);
    expect(blind.floorMisses).toEqual([base]);
  });

  it("a program word's symlink target is the SAME file, not a floor blind spot (D34)", () => {
    // The bar now names a path-qualified program where the shell was told to
    // exec it, so the file behind the link is the one location the floor
    // deliberately carries nowhere. Reporting it is the judge naming the same
    // binary, not a gap — and `dspa-gate.judgeReadOutside` reads this same
    // field, so logging it would resurrect the D31 stop one grant deeper.
    const written = "/Users/u/.local/bin/tsc";
    const target = "/Users/u/.local/lib/node_modules/typescript/bin/tsc";
    const row = (hops: unknown[]) => ({
      type: "bash",
      command: `${written} --noEmit -p tsconfig.json`,
      cwd: "/Users/u/project",
      analysis: {
        paths: [written],
        writePaths: [],
        segments: [`${written} --noEmit -p tsconfig.json`],
        effectiveCwds: ["/Users/u/project"],
        prompt: { unresolved: [], outsidePaths: [written], symlinkHops: hops },
      },
    });
    const hop = [{ written, resolved: target, writtenAt: written }];
    const f = judgePathLogFields(row([hop[0]]) as never, createStore(), [target]);
    expect(f.floorMisses).toBeUndefined();
    // Control: with no recorded hop the target genuinely is unseen knowledge.
    const blind = judgePathLogFields(row([]) as never, createStore(), [target]);
    expect(blind.floorMisses).toEqual([target]);
  });

  it("a judge path reaching the floor's path through a symlink is covered (resolved both sides)", () => {
    const real = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "halter-jp-real-")));
    const linkRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "halter-jp-link-")));
    try {
      const link = path.join(linkRoot, "link");
      fs.symlinkSync(real, link);
      const r = judgePathReport([path.join(link, "target")], {
        cwd: "/x",
        floorPaths: [path.join(real, "target")],
      });
      expect(r.floorMisses).toBeUndefined();
    } finally {
      fs.rmSync(real, { recursive: true, force: true });
      fs.rmSync(linkRoot, { recursive: true, force: true });
    }
  });

  it("the miss lists are uncapped (3.44.1); {} when the model reported nothing", () => {
    // The report of a long command is exactly where a blind spot hides, so a
    // silent cut here costs the most: the cap lives on the stored SETS at the
    // row site and is marked (judgePathsMore / floorPathsMore).
    const r = judgePathReport(
      Array.from({ length: 12 }, (_, i) => `/m${i}`),
      { cwd, floorPaths: [] },
    );
    expect(r.floorMisses).toHaveLength(12);
    expect(judgePathReport(undefined, { cwd, floorPaths: [] })).toEqual({});
    expect(judgePathReport([], { cwd, floorPaths: [] })).toEqual({});
  });
});

/**
 * 3.43.0: the floor↔judge disagreement split by ROLE instead of location.
 * Both directions share one question — "does the command WRITE here" — and
 * are owned by opposite sides, so they must stay disjoint and separate.
 */
describe("judgePathReport — role disagreement", () => {
  it("roleFloorMisses: the judge reports a write the floor's write set does not cover", () => {
    // The floor derived /srv/data/app.db as an operand (so it is NOT a
    // floorMiss) but as a READ — `cp /srv/data/app.db ./copy`. The judge
    // says it writes there: the parser's role table is the gap to mine.
    const r = judgePathReport(["/srv/data/app.db"], {
      cwd,
      floorPaths: ["/srv/data/app.db"],
      floorWritePaths: ["/Users/u/project/copy"],
    }, ["/srv/data/app.db"]);
    expect(r.floorMisses).toBeUndefined();
    expect(r.roleFloorMisses).toEqual(["/srv/data/app.db"]);
    expect(r.roleJudgeMisses).toBeUndefined();
  });

  it("roleJudgeMisses: an out-of-cwd floor write the verdict never claims as a write", () => {
    // Variant A — the omission counts: a report that leaves `writes` empty
    // while the floor has an out-of-cwd write operand reasoned about a write
    // as if it were a read.
    const floor: JudgePathFloor = {
      cwd,
      floorPaths: ["/srv/data/app.db"],
      floorWritePaths: ["/srv/data/app.db"],
    };
    const r = judgePathReport(["/srv/data/app.db"], floor);
    expect(r.floorMisses).toBeUndefined();
    expect(r.roleJudgeMisses).toEqual(["/srv/data/app.db"]);
    expect(r.roleFloorMisses).toBeUndefined();
    // …and the same when a writes list exists but names somewhere else: the
    // floor operand is still unclaimed.
    const r2 = judgePathReport(["/srv/data/app.db", "/srv/other/x"], floor, ["/srv/other/x"]);
    expect(r2.roleJudgeMisses).toEqual(["/srv/data/app.db"]);
  });

  it("writes inside the session cwd are the working set — no role row either way", () => {
    const r = judgePathReport(["build/out.js"], {
      cwd,
      floorPaths: [`${cwd}/build/out.js`],
      floorWritePaths: [`${cwd}/build/other.js`],
    }, [`${cwd}/build/out.js`]);
    expect(r.roleFloorMisses).toBeUndefined();
    expect(r.roleJudgeMisses).toBeUndefined();
  });

  it("attribution stays disjoint: a location the floor never derived is only a floorMiss", () => {
    const r = judgePathReport(["/never/derived"], {
      cwd,
      floorPaths: [],
      floorWritePaths: [],
    }, ["/never/derived"]);
    expect(r.floorMisses).toEqual(["/never/derived"]);
    expect(r.roleFloorMisses).toBeUndefined();
  });

  it("ancestor-tolerant both ways (the gate's own writeRoleAt rule)", () => {
    // The judge names the directory, the floor has the file under it: the
    // same location, and the write bar sees the raw list regardless.
    const r = judgePathReport(["/srv/data"], {
      cwd,
      floorPaths: ["/srv/data/app.db"],
      floorWritePaths: ["/srv/data/app.db"],
    }, ["/srv/data"]);
    expect(r.floorMisses).toBeUndefined();
    expect(r.roleFloorMisses).toBeUndefined();
    expect(r.roleJudgeMisses).toBeUndefined();
  });

  it("no role comparison at all without both sides; sentinels are not write operands", () => {
    expect(judgePathReport([canon("/etc/shadow")], { cwd, floorPaths: [] }).roleJudgeMisses).toBeUndefined();
    const r = judgePathReport(["/srv/data/app.db"], {
      cwd,
      floorPaths: ["/srv/data/app.db"],
      floorWritePaths: [`${OPAQUE_VAR_DIR}/app.db`, `${UNKNOWN_CWD_MARKER}/app.db`],
    }, []);
    expect(r.roleJudgeMisses).toBeUndefined();
    expect(r.roleFloorMisses).toBeUndefined();
  });

  it("the role lists are uncapped too (3.44.1)", () => {
    const writes = Array.from({ length: 8 }, (_, i) => `/w${i}`);
    const r = judgePathReport(writes, {
      cwd,
      floorPaths: writes,
      floorWritePaths: writes,
    }, []);
    expect(r.roleJudgeMisses).toHaveLength(8);
  });
});

// ── round 7 (3.53.0): the join bases — a folderless report after a `cd` ──
//
// The judge reports what it read: `test/out.bin`, no folder. Resolving that
// against the SESSION cwd answered a question the command had already changed
// (2026-11-13 round-7 ledger: rows blaming the judge for absolute paths under
// the session cwd that never existed there — and the D19 write bar admitting
// `out.bin` because the session cwd happened to be inside the bar). The join
// set is the honest form: one candidate per folder the command sat in, with the
// row flagging that the word itself carried no folder.

describe("a folderless report joins every folder the command visited", () => {
  const visited = "/Users/u/work";

  it("a relative entry yields one candidate per base, in base order", () => {
    expect(sanitizeJudgePaths(["out.bin"], cwd, [visited])).toEqual([
      `${cwd}/out.bin`,
      `${visited}/out.bin`,
    ]);
  });

  it("an absolute or ~ entry is unaffected by the extra bases", () => {
    expect(sanitizeJudgePaths(["/abs/f", "~/f"], cwd, [visited])).toEqual([
      "/abs/f",
      `${home}/f`,
    ]);
  });

  it("a base equal to the cwd is not joined twice, and no bases keep the old shape", () => {
    expect(sanitizeJudgePaths(["out.bin"], cwd, [cwd])).toEqual([`${cwd}/out.bin`]);
    expect(sanitizeJudgePaths(["out.bin"], cwd)).toEqual([`${cwd}/out.bin`]);
  });

  it("the row flags a folderless word, and only when the command moved", () => {
    expect(
      judgePathReport(["out.bin"], { cwd, cwdBases: [visited], floorPaths: [`${cwd}/seed`] }).relativeReports,
    ).toEqual(["out.bin"]);
    // One folder: the ordinary join, nothing ambiguous to flag. An absolute
    // report never enters the flag either.
    expect(judgePathReport(["out.bin"], { cwd, floorPaths: [`${cwd}/seed`] }).relativeReports)
      .toBeUndefined();
    expect(judgePathReport([`${visited}/out.bin`], { cwd, cwdBases: [visited], floorPaths: [] }).relativeReports)
      .toBeUndefined();
  });

  it("an invented join is logged, but it never becomes a blind spot", () => {
    // `paths` carries every candidate (the decision D1b: visible, not silently
    // resolved). The miss fields stay about what the FLOOR lacked: a join is a
    // guess of ours, and a guess cannot manufacture a floorMiss — pre-fix, the
    // cd base was never joined, so these rows wrote nothing.
    const r = judgePathReport(["out.bin"], {
      cwd,
      cwdBases: [visited],
      floorPaths: [`${cwd}/seed`, `${visited}/other`],
    });
    expect(r.paths).toEqual([`${cwd}/out.bin`, `${visited}/out.bin`]);
    expect(r.floorMisses).toBeUndefined();
    expect(r.contextMisses).toBeUndefined();
    // Same when the floor knows neither folder's leaf.
    expect(judgePathReport(["deep/out.bin"], { cwd, cwdBases: [visited], floorPaths: [] }).floorMisses)
      .toBeUndefined();
  });

  it("the flag reaches the row through judgePathLogFields", () => {
    const base = "/Users/u/work";
    const pd = {
      type: "bash",
      command: `cd ${base} && make`,
      cwd,
      analysis: {
        paths: [`${base}/Makefile`],
        writePaths: [],
        segments: [`cd ${base}`, "make"],
        effectiveCwds: [cwd, base],
        prompt: { unresolved: [], outsidePaths: [] },
      },
    };
    const f = judgePathLogFields(pd as never, createStore(), ["out.bin"]);
    expect(f.relativeReports).toEqual(["out.bin"]);
    expect(f.judgePaths).toEqual([`${cwd}/out.bin`, `${base}/out.bin`]);
    expect(f.floorMisses).toBeUndefined();
  });
});
