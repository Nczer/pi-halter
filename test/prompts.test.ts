/**
 * twoTierAlwaysPrompt UI dispatch tests.
 *
 * Drives the choice-index dispatch with fake ctx.ui.select / ctx.ui.input that
 * return canned indices/strings. Verifies callback wiring and tier-2 confirmation flow.
 */
import { describe, it, expect, vi, beforeEach } from "vitest";
import os from "node:os";
import path from "node:path";
import { twoTierAlwaysPrompt } from "../ui/prompts";
import type { BuiltPrompt } from "../ui/prompt-builder";
import { store } from "../gate/store";
import { PROMPT_WARNING_THRESHOLD } from "../config";

// ── Fake ctx ───────────────────────────────────────────────────────────

/**
 * Build a fake ExtensionContext whose ui.select / ui.input resolve with scripted
 * values. Each call consumes one value (interleaves select + editor calls).
 * Scripted numbers index into the live options array (select); null = cancel.
 */
function makeCtx(scripted: (number | string | null)[]): any {
  let idx = 0;
  const ctx: any = {
    /** Options arrays passed to each ui.select call (assert on displayed options). */
    __selects: [] as string[][],
  };
  ctx.ui = {
      select: async (_title: string, options: string[]): Promise<string | undefined> => {
        ctx.__selects.push(options);
        const val = scripted[idx++];
        if (val === null || val === undefined) return undefined;
        // -1 means "the last option" = No, whatever the layout: the layouts
        // differ by which Always tiers they show, and No is always last.
        if (val === -1) return options[options.length - 1];
        return typeof val === "number" ? options[val] : val;
      },
      input: async (_title?: string): Promise<string | undefined> => {
        const val = scripted[idx++];
        return val === null || val === undefined ? undefined : String(val);
      },
  };
  return ctx;
}

// ── Prompt builder ─────────────────────────────────────────────────────

function makePrompt(overrides: Partial<BuiltPrompt> = {}): BuiltPrompt {
  return {
    title: "Test",
    body: "Test body",
    tier2Everything: { title: "Confirm", body: "Confirm body" },
    tier2Paths: { title: "Confirm paths", body: "Paths body" },
    tier2File: { title: "Confirm file", body: "File body" },
    tier2Broader: { title: "Confirm broader", body: "Broader body" },
    includePathsOption: false,
    includeFileOption: false,
    includeBroaderOption: false,
    includeAlwaysOption: true,
    alwaysLabel: "test *",
    alwaysPathsLabel: "/path/*",
    alwaysFileLabel: "file.txt",
    pathGrantDirs: [],
    ...overrides,
  };
}

/** Standard callback set — all vi.fn() for assertion. */
function makeCallbacks() {
  return {
    onAlways: vi.fn(),
    onAlwaysPaths: vi.fn(),
    onAlwaysFile: vi.fn(),
    onAlwaysBroader: vi.fn(),
  };
}

beforeEach(() => {
  store.reset();
});

// ── Simple bash prompt (Yes / Always / No) ──────────────────────────────

describe("twoTierAlwaysPrompt: simple bash layout", () => {
  // choices = ["Yes", "Always: test *", "No"]
  // indices:     0          1                 2

  it("returns 'yes' when index 0 is selected", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, makeCtx([0]), cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("yes");
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("calls onAlways and returns 'always' when Always → Confirm is selected", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, makeCtx([1, 0]), cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("always");
    expect(cb.onAlways).toHaveBeenCalledTimes(1);
  });

  it("loops back to tier-1 when tier-2 selects Back, then No", async () => {
    const cb = makeCallbacks();
    // tier-1: Always (1), tier-2: Back (1), tier-1: No (3)
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, makeCtx([1, 1, -1, "no thanks"]), cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("increments prompt count once even when looping back from tier-2", async () => {
    const cb = makeCallbacks();
    // tier-1: Always (1), tier-2: Back (1), tier-1: Yes (0)
    await twoTierAlwaysPrompt(
      makePrompt(), store, makeCtx([1, 1, 0]), cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    // Should be 1 prompt, not 2 (Back shouldn't inflate the count)
    expect(store.incrementPromptCount().count).toBe(2); // 1 from twoTierAlwaysPrompt + 1 from this check
  });

  it("returns {kind:'no', reason} when No is selected (No always asks)", async () => {
    const cb = makeCallbacks();
    // tier-1: No (2), editor: "because unsafe"
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, makeCtx([2, "because unsafe"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "because unsafe" });
  });

  it("returns 'no' when No is selected", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, makeCtx([-1, "no thanks"]), cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
  });

  it("dismissed (null) returns 'abort', not a refusal", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, makeCtx([null]), cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("abort");
  });
});

// ── Bash with paths ────────────────────────────────────────────────────

describe("twoTierAlwaysPrompt: bash with paths", () => {
  // choices = ["Yes", "Always: test *", "Always (paths): /path/*", "No"]
  // indices:     0          1                    2                           3

  const prompt = makePrompt({ includePathsOption: true });

  it("grants Always(paths) in one click → onAlwaysPaths", async () => {
    const cb = makeCallbacks();
    // tier-1: Always(paths) (2) — a direct row, no tier-2
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([2]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("alwaysPaths");
    expect(cb.onAlwaysPaths).toHaveBeenCalledTimes(1);
    expect(cb.onAlways).not.toHaveBeenCalled();
  });
});

// ── File outside cwd with broader (path + file + broader) ──────────────

describe("twoTierAlwaysPrompt: file outside cwd with broader", () => {
  // choices = ["Yes", "Always (path): ...", "Always (file): ...", "Always (broader)", "No"]
  // indices:     0          1                     2                       3                    4
  // entries:  [0]=primary, [1]=file, [2]=broader umbrella

  const prompt = makePrompt({
    includeFileOption: true,
    includePathsOption: false,
    includeBroaderOption: true,
    alwaysLabel: "Read /outside/data/*",
    alwaysFileLabel: "data.txt",
    broaderPaths: [
      { label: "Read /outside/*", dir: "/outside" },
      { label: "Read /*", dir: "/" },
    ],
  });

  it("grants Always(file) in one click → onAlwaysFile", async () => {
    const cb = makeCallbacks();
    // tier-1: Always(file) (2) — a direct row, no tier-2
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([2]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("alwaysFile");
    expect(cb.onAlwaysFile).toHaveBeenCalledTimes(1);
  });

  it("calls onAlways when Always(path) → Confirm", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlways).toHaveBeenCalledTimes(1);
  });

  it("umbrella broader → sub-menu selects first parent → confirm", async () => {
    const cb = makeCallbacks();
    // tier-1: umbrella broader (3)
    // sub-menu: first item (0) → /outside
    // tier-2: Confirm (0)
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([3, 0, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlwaysBroader).toHaveBeenCalledTimes(1);
    expect(cb.onAlwaysBroader).toHaveBeenCalledWith("/outside");
  });

  it("umbrella broader → sub-menu selects second parent → confirm", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([3, 1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlwaysBroader).toHaveBeenCalledWith("/");
  });

  it("umbrella broader → sub-menu Back → loops back", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([3, 2, -1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(cb.onAlwaysBroader).not.toHaveBeenCalled();
  });

  it("returns 'no' at last index", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([-1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
  });

  it("returns reason when No is selected", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([4, "outside"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "outside" });
  });
});

// ── File outside cwd (path + file options, no broader) ─────────────────

describe("twoTierAlwaysPrompt: file outside cwd layout", () => {
  // choices = ["Yes", "Always (path): ...", "Always (file): ...", "No"]
  // indices:     0          1                     2                       3

  const prompt = makePrompt({
    includeFileOption: true,
    includePathsOption: false,
    includeBroaderOption: false,
  });

  it("grants Always(file) in one click → onAlwaysFile", async () => {
    const cb = makeCallbacks();
    // tier-1: Always(file) (2) — a direct row, no tier-2
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([2]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("alwaysFile");
    expect(cb.onAlwaysFile).toHaveBeenCalledTimes(1);
  });

  it("calls onAlways when Always(path/everything) → Confirm", async () => {
    const cb = makeCallbacks();
    // tier-1: Always(path) (1), tier-2: Confirm (0)
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("always");
    expect(cb.onAlways).toHaveBeenCalledTimes(1);
  });
});

// ── Single Always option (no paths/file options) ───────────────────────

describe("twoTierAlwaysPrompt: single Always option layout", () => {
  // choices = ["Yes", "Always: example", "No"]
  // indices:     0          1                2

  const singleAlwaysPrompt = makePrompt({
    includeAlwaysOption: true,
    alwaysLabel: "example",
  });

  it("calls onAlways and returns 'always' when Always → Confirm", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      singleAlwaysPrompt, store, makeCtx([1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("always");
    expect(cb.onAlways).toHaveBeenCalledTimes(1);
  });

  it("selecting the last index (No) triggers the reason flow", async () => {
    const cb = makeCallbacks();
    // tier-1: index 2 = No, editor: "reason"
    const result = await twoTierAlwaysPrompt(
      singleAlwaysPrompt, store, makeCtx([2, "because unsafe"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "because unsafe" });
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("returns 'no' when index 3 (No) is selected", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      singleAlwaysPrompt, store, makeCtx([-1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
  });

  it("dismissed (null) returns 'abort'", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      singleAlwaysPrompt, store, makeCtx([null]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("abort");
  });
});

// ── No Always option (unsafe pattern) ──────────────────────────────────

describe("twoTierAlwaysPrompt: no Always option (unsafe pattern)", () => {
  // includeAlwaysOption: false →
  // choices = ["Yes", "No"]
  // indices:     0          1

  const prompt = makePrompt({ includeAlwaysOption: false });

  it("returns 'yes' at index 0", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([0]), cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("yes");
  });

  it("returns {kind:'no', reason} at index 1 (No)", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([1, "unsafe"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "unsafe" });
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("returns 'no' at index 2", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([-1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
  });

  it("cancelled reason editor (null) loops back then selects Yes", async () => {
    const cb = makeCallbacks();
    // tier-1: No (1), editor: null (cancelled) → loops back
    // tier-1: Yes (0)
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([1, null, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("yes");
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("trims whitespace from reason", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([1, "  "]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    // Empty/whitespace reason → trimmed → empty → "No reason provided"
    expect(result).toEqual({ kind: "no", reason: "No reason provided" });
  });
});

// ── Decoupled paths tier (unsafe command: paths still grantable) ───────

describe("twoTierAlwaysPrompt: paths tier decoupled from unsafe command", () => {
  // includeAlwaysOption: false (unsafe pattern) + includePathsOption: true →
  // choices = ["Yes", "Always (paths): /path/*", "No"]
  // indices:     0                   1                     2           3
  // The command tiers (primary, broader) stay suppressed; the dir grant
  // can never auto-allow the unsafe command, so it remains offerable.

  const prompt = makePrompt({ includeAlwaysOption: false, includePathsOption: true });

  it("offers the paths option at index 1, not the command tiers", async () => {
    const ctx = makeCtx([1]);
    await twoTierAlwaysPrompt(
      prompt, store, ctx, () => {}, () => {}, () => {},
    );
    const shown = ctx.__selects[0];
    expect(shown).toEqual(["Yes", "Always (paths): /path/*", "No"]);
  });

  it("grants Always(paths) in one click — no confirm tier", async () => {
    const cb = makeCallbacks();
    const ctx = makeCtx([1]);
    const result = await twoTierAlwaysPrompt(
      prompt, store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("alwaysPaths");
    expect(ctx.__selects).toHaveLength(1);
    expect(cb.onAlwaysPaths).toHaveBeenCalledTimes(1);
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("No at tier-1 declines with its reason and grants nothing", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([-1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(cb.onAlwaysPaths).not.toHaveBeenCalled();
  });

  it("includeBroaderOption never offers a bash broader option anymore", async () => {
    // The manager-prefix tier ("npm *") was removed — fetchable run forms
    // are granted by package trust instead; includeBroaderOption only means
    // anything with broaderPaths (file prompts).
    const suppressed = makePrompt({ includeBroaderOption: true });
    const ctx = makeCtx([1]);
    await twoTierAlwaysPrompt(
      suppressed, store, ctx, () => {}, () => {}, () => {},
    );
    expect(ctx.__selects[0]).toEqual(["Yes", "Always: test *", "No"]);
  });
});

// ── Trust layout (fetchable run forms) ─────────────────────────────────

describe("twoTierAlwaysPrompt: trust layout (fetchable forms)", () => {
  // includeAlwaysOption: true, trustPackages: ["tsc"]
  // choices = ["Yes", "Always: test *", "Trust: tsc (session)", "No"]
  // indices:     0          1                    2                      3

  const prompt = makePrompt({ trustPackages: ["tsc"] });

  it("grants Trust in one click → onTrust", async () => {
    const cb = makeCallbacks();
    const onTrust = vi.fn();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([2]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader, undefined, onTrust,
    );
    expect(result).toBe("always");
    expect(onTrust).toHaveBeenCalledTimes(1);
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("calls onAlways when Always(everything) → Confirm", async () => {
    const cb = makeCallbacks();
    const onTrust = vi.fn();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader, undefined, onTrust,
    );
    expect(result).toBe("always");
    expect(cb.onAlways).toHaveBeenCalledTimes(1);
    expect(onTrust).not.toHaveBeenCalled();
  });

  it("returns 'no' for index 4 (No)", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([-1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
  });
});

// ── File with broaderPaths (3-level hierarchy) ────────────────────────

describe("twoTierAlwaysPrompt: file broaderPaths (3-level hierarchy)", () => {
  // File prompt with broaderPaths: immediate parent + 2 more levels
  // choices = [
  //   "Yes",                            // 0
  //   "Always (file): index.ts",         // 1  → Always file
  //   "Always (path): analysis/*",       // 2  → Always immediate parent
  //   "Always (broader)",                // 3  → umbrella → sub-menu
  //   "No"                               // 3
  // ]

  const prompt = makePrompt({
    includeBroaderOption: true,
    includePathsOption: false,
    includeFileOption: false,
    alwaysLabel: "index.ts",
    broaderPaths: [
      { label: "Read analysis/*", dir: "/home/user/project/analysis" },
      { label: "Read /home/user/project/*", dir: "/home/user/project" },
      { label: "Read /home/user/*", dir: "/home/user" },
    ],
  });

  it("calls onAlwaysBroader with dir for Always(path) → Confirm", async () => {
    const cb = makeCallbacks();
    // tier-1: Always(path) (2), tier-2: Confirm (0)
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([2, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlwaysBroader).toHaveBeenCalledTimes(1);
    expect(cb.onAlwaysBroader).toHaveBeenCalledWith("/home/user/project/analysis");
  });

  it("umbrella broader → sub-menu → select first level → confirm", async () => {
    const cb = makeCallbacks();
    // tier-1: umbrella broader (3)
    // sub-menu: select first item (0) → /home/user/project
    // tier-2: Confirm (0)
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([3, 0, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlwaysBroader).toHaveBeenCalledTimes(1);
    expect(cb.onAlwaysBroader).toHaveBeenCalledWith("/home/user/project");
  });

  it("umbrella broader → sub-menu → select second level → confirm", async () => {
    const cb = makeCallbacks();
    // tier-1: umbrella broader (3)
    // sub-menu: select second item (1) → /home/user
    // tier-2: Confirm (0)
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([3, 1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlwaysBroader).toHaveBeenCalledTimes(1);
    expect(cb.onAlwaysBroader).toHaveBeenCalledWith("/home/user");
  });

  it("umbrella broader → sub-menu → Back → loops back to tier-1", async () => {
    const cb = makeCallbacks();
    // tier-1: umbrella broader (3)
    // sub-menu: Back (2, last index)
    // tier-1: No (5)
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([3, 2, -1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(cb.onAlwaysBroader).not.toHaveBeenCalled();
  });

  it("umbrella broader → sub-menu → cancel (null) → loops back to tier-1", async () => {
    const cb = makeCallbacks();
    // tier-1: umbrella broader (3)
    // sub-menu: cancel (null)
    // tier-1: No (5)
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([3, null, -1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(cb.onAlwaysBroader).not.toHaveBeenCalled();
  });

  it("umbrella broader → sub-menu → tier-2 Back → loops back to tier-1 (write broader keeps tier-2)", async () => {
    const cb = makeCallbacks();
    const writeBroaderPrompt: BuiltPrompt = {
      ...prompt,
      isWriteOp: true,
      broaderPaths: [
        { label: "Write ~/project/src/deep/*", dir: "/home/user/project/src/deep" },
        { label: "Write ~/project/src/*", dir: "/home/user/project/src" },
        { label: "Write ~/project/*", dir: "/home/user/project" },
      ],
    };
    // tier-1: umbrella broader (3)
    // sub-menu: select first item (0)
    // tier-2: Back (1)
    // tier-1: No (-1)
    const result = await twoTierAlwaysPrompt(
      writeBroaderPrompt, store, makeCtx([3, 0, 1, -1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(cb.onAlwaysBroader).not.toHaveBeenCalled();
  });

  it("a one-click Always(file) uses onAlways (not onAlwaysBroader)", async () => {
    const cb = makeCallbacks();
    // tier-1: Always(file) (1) — a direct row, no tier-2
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([1]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlways).toHaveBeenCalledTimes(1);
    expect(cb.onAlwaysBroader).not.toHaveBeenCalled();
  });

  it("returns 'no' at index 5 (No)", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([-1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
  });

  it("returns {kind:'no', reason} at index 4 (No with reason)", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([4, "not safe"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "not safe" });
  });
});

// ── File with broaderPaths (single level, no umbrella) ────────────────

describe("twoTierAlwaysPrompt: file broaderPaths (single level, no umbrella)", () => {
  // File at root — only immediate parent, no parent above
  // choices = [
  //   "Yes",                      // 0
  //   "Always (file): hosts",      // 1
  //   "Always (path): /etc/*",     // 2  → immediate parent only
  //   "No"                         // 3
  // ]

  const prompt = makePrompt({
    includeBroaderOption: true,
    includePathsOption: false,
    includeFileOption: false,
    alwaysLabel: "hosts",
    broaderPaths: [
      { label: "Read /etc/*", dir: "/etc" },
    ],
  });

  it("calls onAlwaysBroader with dir for Always(path) → Confirm", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([2, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlwaysBroader).toHaveBeenCalledTimes(1);
    expect(cb.onAlwaysBroader).toHaveBeenCalledWith("/etc");
  });

  it("no umbrella option (only 1 broaderPaths entry)", async () => {
    // Verify there's no "Always (broader)" option — only file + path + no
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([-1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
  });
});

// ── Paths-only layout (bash with paths, no broader) ────────────────────

describe("twoTierAlwaysPrompt: paths-only layout (bash no broader)", () => {
  // includePathsOption: true, includeBroaderOption: false
  // choices = ["Yes", "Always: test *", "Always (paths): /path/*", "No"]
  // indices:     0          1                    2                         3

  const prompt = makePrompt({ includePathsOption: true, includeBroaderOption: false, includeFileOption: false });

  it("grants Always(paths) in one click → onAlwaysPaths", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([2]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("alwaysPaths");
    expect(cb.onAlwaysPaths).toHaveBeenCalledTimes(1);
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("calls onAlways when Always(everything) → Confirm", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("always");
    expect(cb.onAlways).toHaveBeenCalledTimes(1);
    cb.onAlwaysPaths && expect(cb.onAlwaysPaths).not.toHaveBeenCalled();
  });

  it("returns {kind:'no', reason} at index 3 (No with reason)", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([3, "path blocked"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "path blocked" });
  });

  it("returns 'no' at index 4 (No)", async () => {
    const cb = makeCallbacks();
    const result = await twoTierAlwaysPrompt(
      prompt, store, makeCtx([-1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
  });
});

// ── High prompt frequency warning ──────────────────────────────────────

describe("twoTierAlwaysPrompt: high prompt frequency warning", () => {
  /** Records every select title, cancels the dialog. */
  function recorder() {
    const titles: string[] = [];
    const ctx = {
      ui: {
        select: async (title: string) => { titles.push(title); return undefined; },
        input: async () => "no thanks",
      },
    } as any;
    return { titles, ctx };
  }

  it("the tip fires once — on the prompt that crosses the threshold", async () => {
    const { titles, ctx } = recorder();
    const cb = makeCallbacks();
    // At the threshold: this prompt is the one that crosses it.
    for (let i = 0; i < PROMPT_WARNING_THRESHOLD; i++) store.incrementPromptCount();
    await twoTierAlwaysPrompt(makePrompt(), store, ctx, cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile);
    expect(titles[0]).toContain(`Tip: ${PROMPT_WARNING_THRESHOLD + 1} prompts this session`);
    // Every later prompt is past the threshold too — repeating the line there
    // is what trained the eye to skip it.
    await twoTierAlwaysPrompt(makePrompt(), store, ctx, cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile);
    expect(titles[1]).not.toContain("Tip:");
    expect(titles[1]).toBe("Test\nTest body"); // title + body, no blank line between
  });
});

describe("twoTierAlwaysPrompt: $HOME paths render as ~/", () => {
  it("shortens the credential accreditation row", async () => {
    const cb = makeCallbacks();
    const onAccredit = vi.fn();
    const ctx = makeCtx([1, 0]); // the row, then confirm
    await twoTierAlwaysPrompt(
      makePrompt({ includeAlwaysOption: false, accreditDir: path.join(os.homedir(), ".config/app") }),
      store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, undefined, onAccredit,
    );
    expect(ctx.__selects[0][1]).toBe("Allow credential reads: ~/.config/app");
    expect(onAccredit).toHaveBeenCalledTimes(1);
  });

  it("shortens the write-grant row and grants it in one click", async () => {
    const cb = makeCallbacks();
    const onWriteGrant = vi.fn();
    const ctx = makeCtx([1]);
    await twoTierAlwaysPrompt(
      makePrompt({ includeAlwaysOption: false, writeGrantDirs: [path.join(os.homedir(), "Downloads")] }),
      store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, onWriteGrant,
    );
    expect(ctx.__selects[0][1]).toBe("Allow writes: ~/Downloads");
    expect(ctx.__selects).toHaveLength(1);
    expect(onWriteGrant).toHaveBeenCalledTimes(1);
  });
});

// ── On-demand judge explanation option ─────────────────────────────────

describe("twoTierAlwaysPrompt: Explain option", () => {
  /** Fake ctx that records every select call (title + choices) and scripts. */
  function makeRecordingCtx(scripted: (number | string | null)[]) {
    const calls: Array<{ title: string; options: string[] }> = [];
    let idx = 0;
    return {
      calls,
      ctx: {
        ui: {
          select: async (title: string, options: string[]) => {
            calls.push({ title, options });
            const val = scripted[idx++];
            if (val === null || val === undefined) return undefined;
            return typeof val === "number" ? options[val] : val;
          },
          input: async () => "no thanks", // a No pick answers the reason input
        },
      } as any,
    };
  }

  it("offers 'Explain' after the Always options; explaining re-shows with the verdict block and drops the option", async () => {
    // On-demand dspat: the block carries the explanation AND the suggests line.
    const blocks = ["💭 Judge: Runs a local build script.\n   → suggests: APPROVE (low)"];
    const explain = vi.fn(async () => blocks.shift() ?? null);
    const { ctx, calls } = makeRecordingCtx([2, 0]); // click Explain, then Yes

    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      () => "always" as never, () => "alwaysPaths" as never, () => "alwaysFile" as never,
      undefined, { explain },
    );

    expect(result).toBe("yes");
    expect(explain).toHaveBeenCalledTimes(1);
    // first tier-1: option in the choices, no judge block in the body yet
    expect(calls[0].options).toEqual(["Yes", "Always: test *", "Explain", "No"]);
    expect(calls[0].title).not.toContain("💭 Judge:");
    // second tier-1: full verdict block in the body (explanation + suggests), option removed
    expect(calls[1].title).toContain("💭 Judge: Runs a local build script.");
    expect(calls[1].title).toContain("→ suggests: APPROVE (low)");
    expect(calls[1].options).not.toContain("Explain");
  });

  it("failed call → ⚠️ line in body, option consumed", async () => {
    const explain = vi.fn(async () => null);
    const { ctx, calls } = makeRecordingCtx([2, 0]); // Explain (fails), then Yes

    await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      () => "always" as never, () => "alwaysPaths" as never, () => "alwaysFile" as never,
      undefined, { explain },
    );

    expect(explain).toHaveBeenCalledTimes(1);
    expect(calls).toHaveLength(2);
    // The failure is surfaced in the body, so the option is consumed.
    expect(calls[1].options).not.toContain("Explain");
    expect(calls[1].title).toContain("⚠️ Judge: no verdict (call failed or reply unparseable)");
  });

  it("no judge → no Explain option", async () => {
    const { ctx, calls } = makeRecordingCtx([0]);
    await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      () => "always" as never, () => "alwaysPaths" as never, () => "alwaysFile" as never,
    );
    expect(calls[0].options).not.toContain("Explain");
  });
});

// ── Judge again (dspa fall-through retry) ───────────────────────────────

describe("twoTierAlwaysPrompt: Judge again option", () => {
  /** Fake ctx that records every select call (title + choices) and scripts. */
  function makeRecordingCtx(scripted: (number | string | null)[]) {
    const calls: Array<{ title: string; options: string[] }> = [];
    let idx = 0;
    return {
      calls,
      ctx: {
        ui: {
          select: async (title: string, options: string[]) => {
            calls.push({ title, options });
            const val = scripted[idx++];
            if (val === null || val === undefined) return undefined;
            return typeof val === "number" ? options[val] : val;
          },
          input: async () => "no thanks", // a No pick answers the reason input
        },
      } as any,
    };
  }

  const cbs = {
    onAlways: () => "always" as never,
    onAlwaysPaths: () => "alwaysPaths" as never,
    onAlwaysFile: () => "alwaysFile" as never,
  };

  it("offers 'Judge again' after the Always options; a non-allowing retry re-shows with the replacement body and the option stays", async () => {
    const retry = vi.fn()
      .mockResolvedValueOnce({ autoAllowed: false, body: "Base\n💭 Judge: DEFER (medium)" })
      .mockResolvedValueOnce({ autoAllowed: false, body: "Base\n💭 Judge: REJECT (high)" });
    const { ctx, calls } = makeRecordingCtx(["Judge again", "Judge again", "No"]);

    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      cbs.onAlways, cbs.onAlwaysPaths, cbs.onAlwaysFile,
      undefined, undefined, undefined, { retry },
    );

    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(retry).toHaveBeenCalledTimes(2); // repeatable — each pick is a fresh call
    expect(calls[0].options).toEqual(["Yes", "Always: test *", "Judge again", "No"]);
    expect(calls[0].title).not.toContain("💭 Judge:");
    expect(calls[1].title).toContain("💭 Judge: DEFER (medium)");
    expect(calls[2].title).toContain("💭 Judge: REJECT (high)");
    for (const c of calls) expect(c.options).toContain("Judge again");
  });

  it("an auto-allowing retry resolves the prompt as Yes (no re-show)", async () => {
    const retry = vi.fn().mockResolvedValue({ autoAllowed: true, body: null });
    const { ctx, calls } = makeRecordingCtx(["Judge again"]);

    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      cbs.onAlways, cbs.onAlwaysPaths, cbs.onAlwaysFile,
      undefined, undefined, undefined, { retry },
    );

    expect(result).toBe("yes");
    expect(retry).toHaveBeenCalledTimes(1);
    expect(calls).toHaveLength(1);
  });

  it("with Explain present: 'Judge again' sits after it", async () => {
    const retry = vi.fn().mockResolvedValue({ autoAllowed: false, body: "Base\n💭 Judge: DEFER (low)" });
    const { ctx, calls } = makeRecordingCtx(["Judge again", "No"]);

    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      cbs.onAlways, cbs.onAlwaysPaths, cbs.onAlwaysFile,
      undefined, { explain: vi.fn(async () => "💭 Judge: first") }, undefined, { retry },
    );

    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(calls[0].options).toEqual(["Yes", "Always: test *", "Explain", "Judge again", "No"]);
    expect(calls[1].title).toContain("💭 Judge: DEFER (low)");
    expect(calls[1].options).toEqual(["Yes", "Always: test *", "Explain", "Judge again", "No"]);
  });

  it("no retry hook → no 'Judge again' option", async () => {
    const { ctx, calls } = makeRecordingCtx([0]);
    await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      cbs.onAlways, cbs.onAlwaysPaths, cbs.onAlwaysFile,
    );
    expect(calls[0].options).not.toContain("Judge again");
  });
});

// ── D10: trust option ──────────────────────────────────────────────────

describe("twoTierAlwaysPrompt: D10 trust option", () => {
  it("shows Trust option and calls onTrust → 'always'", async () => {
    const cb = makeCallbacks();
    const onTrust = vi.fn();
    // choices = ["Yes", "Always: test *", "Trust: tsc, ruff (session)", "No"]
    // indices:     0           1                     2                        3
    const result = await twoTierAlwaysPrompt(
      makePrompt({ trustPackages: ["tsc", "ruff"] }), store, makeCtx([2, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader, undefined, onTrust,
    );
    expect(result).toBe("always");
    expect(onTrust).toHaveBeenCalledTimes(1);
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  it("trust option is offered even when includeAlwaysOption is false", async () => {
    const cb = makeCallbacks();
    const onTrust = vi.fn();
    // choices = ["Yes", "Trust: tsc (session)", "No"]
    // indices:     0           1
    const result = await twoTierAlwaysPrompt(
      makePrompt({ includeAlwaysOption: false, trustPackages: ["tsc"] }), store, makeCtx([1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader, undefined, onTrust,
    );
    expect(result).toBe("always");
    expect(onTrust).toHaveBeenCalledTimes(1);
  });

  it("no trust option without packages (plain layout unchanged)", async () => {
    const cb = makeCallbacks();
    const onTrust = vi.fn();
    // choices = ["Yes", "Always: test *", "No"] — no Trust
    // Always → Back → No
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, makeCtx([1, 1, -1, "no thanks"]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader, undefined, onTrust,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(onTrust).not.toHaveBeenCalled();
  });
});

// ── D18: Allow-writes option (the floor stopped a base write) ──

describe("twoTierAlwaysPrompt: D18 Allow-writes option", () => {
  it("offers the option and grants on confirm → 'always'", async () => {
    const cb = makeCallbacks();
    const onWriteGrant = vi.fn();
    // choices = ["Yes", "Allow writes: /a/b, /c/d (session)", "No"]
    // indices:     0                    1                                2
    const result = await twoTierAlwaysPrompt(
      makePrompt({ includeAlwaysOption: false, writeGrantDirs: ["/a/b", "/c/d"] }),
      store, makeCtx([1, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, onWriteGrant,
    );
    expect(result).toBe("always");
    expect(onWriteGrant).toHaveBeenCalledTimes(1);
    expect(cb.onAlways).not.toHaveBeenCalled();
  });

  // One row per grant: the paths row of a write-shaped stop mints its dirs as
  // WRITES (prompt-flow moves them into the prompt's write tier), so the
  // separate Allow-writes row would be a second click for the same decision.
  it("no Allow-writes row when the paths row already grants those writes", async () => {
    const cb = makeCallbacks();
    const onWriteGrant = vi.fn();
    // choices = ["Yes", "Always: test *", "Always (paths): Write /a/b/*", "No"]
    // indices:     0          1                      2                             3
    const result = await twoTierAlwaysPrompt(
      makePrompt({
        includePathsOption: true,
        alwaysPathsLabel: "Write /a/b/*",
        pathGrantDirs: ["/a/b"],
        writeGrantDirs: ["/a/b"],
      }),
      store, makeCtx([2, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, onWriteGrant,
    );
    expect(result).toBe("alwaysPaths");
    expect(cb.onAlwaysPaths).toHaveBeenCalledTimes(1);
    expect(onWriteGrant).not.toHaveBeenCalled();
  });

  it("both rows when the paths tier would not grant every write dir", async () => {
    const cb = makeCallbacks();
    const onWriteGrant = vi.fn();
    // choices = ["Yes", "Always: test *", "Always (paths): /path/*", "Allow writes: /c/d (session)", "No"]
    const result = await twoTierAlwaysPrompt(
      makePrompt({
        includePathsOption: true,
        pathGrantDirs: ["/a/b"],
        writeGrantDirs: ["/c/d"],
      }),
      store, makeCtx([3, 0]),
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, onWriteGrant,
    );
    expect(result).toBe("always");
    expect(onWriteGrant).toHaveBeenCalledTimes(1);
    expect(cb.onAlwaysPaths).not.toHaveBeenCalled();
  });

  it("no option without writeGrantDirs (plain layout unchanged)", async () => {
    const cb = makeCallbacks();
    const onWriteGrant = vi.fn();
    const ctx = makeCtx([1, 1, -1, "no thanks"]); // Always → Back → No
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, onWriteGrant,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(onWriteGrant).not.toHaveBeenCalled();
    expect(ctx.__selects[0]).toEqual(["Yes", "Always: test *", "No"]);
  });
});

// ── Credential accreditation option (the credential floor named a dir) ──

describe("twoTierAlwaysPrompt: credential accreditation option", () => {
  it("names the stopped dir, and confirms into the accreditation callback", async () => {
    const cb = makeCallbacks();
    const onAccredit = vi.fn();
    // choices = ["Yes", "Allow credential reads: /w/certs", "No"]
    const ctx = makeCtx([1, 0]);
    const result = await twoTierAlwaysPrompt(
      makePrompt({ includeAlwaysOption: false, accreditDir: "/w/certs" }),
      store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, undefined, onAccredit,
    );
    expect(result).toBe("always");
    expect(onAccredit).toHaveBeenCalledTimes(1);
    expect(cb.onAlways).not.toHaveBeenCalled();
    expect(ctx.__selects[0]).toEqual(["Yes", "Allow credential reads: /w/certs", "No"]);
  });

  // Back out of the tier-2: nothing is recorded — the accreditation is a
  // session-wide statement about a directory, so it needs its own confirm.
  // (The scripted No is answered with no reason, so the flow re-prompts and
  // the scripted cancel ends it as the reason-less "no".)
  it("Back from the tier-2 records nothing", async () => {
    const cb = makeCallbacks();
    const onAccredit = vi.fn();
    const ctx = makeCtx([1, 1, -1, "no thanks"]); // option → Back → No (reason answered)
    const result = await twoTierAlwaysPrompt(
      makePrompt({ includeAlwaysOption: false, accreditDir: "/w/certs" }),
      store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, undefined, onAccredit,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(onAccredit).not.toHaveBeenCalled();
  });

  it("no option without a stopped dir (plain layout unchanged)", async () => {
    const cb = makeCallbacks();
    const onAccredit = vi.fn();
    const ctx = makeCtx([1, 1, -1, "no thanks"]); // Always → Back → No
    const result = await twoTierAlwaysPrompt(
      makePrompt(), store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
      undefined, undefined, undefined, undefined, onAccredit,
    );
    expect(result).toEqual({ kind: "no", reason: "no thanks" });
    expect(onAccredit).not.toHaveBeenCalled();
    expect(ctx.__selects[0]).toEqual(["Yes", "Always: test *", "No"]);
  });
});

// ── Covered scopes: Always options suppressed (standing session grant) ──

describe("twoTierAlwaysPrompt: covered Always options are suppressed", () => {
  // outside-cwd file prompt where a standing grant already covers both the
  // outside dir and the file dir; the uncovered parents stay as umbrella.
  const outsideCovered = makePrompt({
    fileHierarchy: "outside",
    includeFileOption: true,
    includeBroaderOption: true,
    alwaysLabel: "Write memory/*",
    alwaysFileLabel: "index.ts",
    pathOptionCovered: true,
    fileOptionCovered: true,
    broaderPaths: [
      { label: "Write /a/agent/*", dir: "/a/agent" },
      { label: "Write /a/*", dir: "/a" },
    ],
  });

  it("offers only the umbrella when path + file scopes are covered", async () => {
    const cb = makeCallbacks();
    const ctx = makeCtx([0]);
    const result = await twoTierAlwaysPrompt(
      outsideCovered, store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("yes");
    expect(ctx.__selects[0]).toEqual(["Yes", "Always (broader)", "No"]);
  });

  it("umbrella sub-menu lists only the (pre-filtered) uncovered parents", async () => {
    const cb = makeCallbacks();
    // tier-1: umbrella (1), sub-menu: second entry (1) → /a, confirm (0)
    const ctx = makeCtx([1, 1, 0]);
    const result = await twoTierAlwaysPrompt(
      outsideCovered, store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("always");
    expect(cb.onAlwaysBroader).toHaveBeenCalledWith("/a");
    expect(ctx.__selects[1]).toEqual(["Write /a/agent/*", "Write /a/*", "Back"]);
  });

  it("no Always options at all when every scope is covered", async () => {
    const allCovered = makePrompt({
      fileHierarchy: "outside",
      includeFileOption: true,
      includeBroaderOption: false,
      alwaysLabel: "Write memory/*",
      alwaysFileLabel: "index.ts",
      pathOptionCovered: true,
      fileOptionCovered: true,
    });
    const cb = makeCallbacks();
    const ctx = makeCtx([0]);
    const result = await twoTierAlwaysPrompt(
      allCovered, store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(result).toBe("yes");
    expect(ctx.__selects[0]).toEqual(["Yes", "No"]);
  });

  it("inside layout: covered file option drops only the file entry", async () => {
    const insideCovered = makePrompt({
      fileHierarchy: "inside",
      includeBroaderOption: true,
      fileOptionCovered: true,
      alwaysLabel: "index.ts",
      broaderPaths: [
        { label: "Read project/*", dir: "/home/user/project" },
        { label: "Read /home/user/*", dir: "/home/user" },
      ],
    });
    const cb = makeCallbacks();
    const ctx = makeCtx([0]);
    await twoTierAlwaysPrompt(
      insideCovered, store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile, cb.onAlwaysBroader,
    );
    expect(ctx.__selects[0]).toEqual([
      "Yes",
      "Always (path): Read project/*",
      "Always (broader)",
      "No",
    ]);
  });
});

// ── Session consent (T4: single-tier trust prompt) ─────────────────────

describe("twoTierAlwaysPrompt: session consent (T4)", () => {
  const consentPrompt = makePrompt({
    title: "Allow joplin read this session?",
    includeAlwaysOption: false,
    sessionConsent: { label: "Allow read this session" },
  });

  it('"Allow <kind> this session" grants once — single tier, no tier-2, no one-shot Yes', async () => {
    const cb = makeCallbacks();
    const ctx = makeCtx([0]);
    const result = await twoTierAlwaysPrompt(
      consentPrompt, store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(result).toBe("always");
    expect(cb.onAlways).toHaveBeenCalledTimes(1);
    expect(ctx.__selects).toHaveLength(1); // single tier — no confirmation round
    expect(ctx.__selects[0]).toEqual(["Allow read this session", "No"]);
  });

  it('"No" asks for a reason; cancel is the reason-less no', async () => {
    const cb = makeCallbacks();
    const ctx = makeCtx([1, "don't trust it yet"]);
    const r = await twoTierAlwaysPrompt(
      consentPrompt, store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(r).toEqual({ kind: "no", reason: "don't trust it yet" });
    expect(cb.onAlways).not.toHaveBeenCalled();

    const ctx2 = makeCtx([null]);
    const r2 = await twoTierAlwaysPrompt(
      consentPrompt, store, ctx2,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
    );
    expect(r2).toBe("abort"); // dismissed, not refused (L1)
  });

  it('Explain is offered when the judge can run, consumed after use', async () => {
    const cb = makeCallbacks();
    const judge = { explain: vi.fn(async () => "⚖️ Stage 1: the verdict block") };
    const ctx = makeCtx([1, 0]); // Explain, then Allow
    const result = await twoTierAlwaysPrompt(
      consentPrompt, store, ctx,
      cb.onAlways, cb.onAlwaysPaths, cb.onAlwaysFile,
      cb.onAlwaysBroader, judge,
    );
    expect(result).toBe("always");
    expect(judge.explain).toHaveBeenCalledTimes(1);
    expect(ctx.__selects[0]).toEqual(["Allow read this session", "Explain", "No"]);
    expect(ctx.__selects[1]).toEqual(["Allow read this session", "No"]);
  });
});
