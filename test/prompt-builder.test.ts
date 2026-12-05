import { describe, expect, it } from "vitest";
import os from "node:os";
import path from "node:path";
import { buildPrompt, pdTargetLabel, shortenSig, summarizePrompt } from "../ui/prompt-builder";
import { createStore } from "../gate/store";
import type {PromptDecision, BashPromptData, FilePromptData} from "../decide/types";

// ── Helpers ────────────────────────────────────────────────────────────────

function bashDecision(overrides: Partial<BashPromptData> = {}): PromptDecision {
  return {
    kind: "prompt",
    promptData: {
      type: "bash",
      command: "ls -la",
      cwd: "/home/user/project",
      outsideDirs: [],
      segments: ["ls -la"],
      signatures: ["ls"],
      relativeToolIds: [],
      nonAllowedSegmentIndices: [],
      riskDangerous: false,
      riskSeverity: null,
      riskReasons: [],
      hasUnsafePattern: false,
      credentialRule: null,
      needsCommandApproval: false,
      needsPathApproval: false,
      ...overrides,
    },
  };
}

function fileDecision(overrides: Partial<FilePromptData> = {}): PromptDecision {
  return {
    kind: "prompt",
    promptData: {
      type: "file",
      action: "Read",
      filePath: "src/index.ts",
      resolved: "/home/user/project/src/index.ts",
      cwd: "/home/user/project",
      outsideDir: null,
      isWriteOp: false,
      warnedRule: null,
      symlinkHint: null,
      exists: false,
      ...overrides,
    },
  };
}

// ── Bash: risk lines under the judge's prose (D30) ─────────────────────────

describe("risk lines under the judge's prose (D30)", () => {
  // The vocabulary as the analysis layer mints it (tags included — they are
  // stripped for display but the KEEP test runs on the raw string).
  const REASONS = [
    "[Tool] python (script execution)",
    "[Risk] pipe operator (chained commands)",
    "[Shell] shell output redirection (can overwrite files)",
    "[Risk] shell input redirection",
    "[System] recursive delete (-r/-R)",
    "[System] forced delete (-f)",
    "[Pattern] rm (any file deletion)",
    "[Pattern] rmdir/unlink/mv/cp (file modification)",
    "[Disk] full filesystem scan (find /)",
    "[Git] git location outside the working set (/repo)",
  ];
  const flags = { riskDangerous: true, riskSeverity: "high" as const, riskReasons: REASONS, needsCommandApproval: true };
  const KEPT = [
    "rm (any file deletion)",
    "recursive delete (-r/-R)",
    "rmdir/unlink/mv/cp (file modification)",
    "full filesystem scan",
    "git location outside the working set",
  ];
  const KEPT_UNDER_VERDICT = [
    "rm",
    "recursive delete (-r/-R)",
    "rmdir/unlink/mv/cp",
    "full filesystem scan",
    "git location outside the working set",
  ];
  const DROPPED = [
    "python (script execution)",
    "pipe operator",
    "output redirection",
    "input redirection",
    "forced delete (-f)",
  ];

  it("with no verdict every flag line still renders (the flags are the message)", () => {
    const body = buildPrompt(bashDecision(flags)).body;
    for (const s of [...KEPT, ...DROPPED]) expect(body, s).toContain(s);
  });

  it("under a verdict the prose replaces the shape-only lines", () => {
    const body = buildPrompt(bashDecision(flags), undefined, undefined, undefined, undefined, undefined, true).body;
    for (const s of KEPT_UNDER_VERDICT) expect(body, s).toContain(s);
    for (const s of DROPPED) expect(body, s).not.toContain(s);
  });

  it("the tier-2 Always warning keeps the full flag set either way", () => {
    const withVerdict = buildPrompt(
      bashDecision({ ...flags, outsideDirs: ["/etc"], needsPathApproval: true }),
      undefined, undefined, undefined, undefined, undefined, true,
    );
    const tier2 = withVerdict.tier2Everything.body;
    for (const s of DROPPED) expect(tier2, s).toContain(s);
  });
});

// ── Bash: body content ─────────────────────────────────────────────────────

describe("bash body content", () => {
  it("no re-listing of the command in body (the transcript carries it)", () => {
    const prompt = buildPrompt(bashDecision({ needsCommandApproval: true }));
    expect(prompt.body).not.toContain("ls -la");
  });

  it("title is Bash when only command needs approval", () => {
    const prompt = buildPrompt(bashDecision({ needsCommandApproval: true }));
    expect(prompt.title).toBe("Bash");
    // The category title is what a /dspa decline replaces (prompt-flow.ts).
    expect(prompt.genericTitle).toBe(true);
  });

  it("the bare category titles are marked generic; a location title is not", () => {
    const file = buildPrompt(fileDecision({ action: "Write", isWriteOp: true }));
    expect(file.title).toBe("Write"); // inside cwd — the bare action word
    expect(file.genericTitle).toBe(true);
    const outside = buildPrompt(fileDecision({
      action: "Write",
      isWriteOp: true,
      filePath: "/etc/hosts",
      resolved: "/etc/hosts",
      outsideDir: "/etc",
    }));
    expect(outside.title).toBe("⚠️ Write outside cwd"); // a fact, not a category
    expect(outside.genericTitle).toBeUndefined();
  });

  it("renders an unverifiable-glob stop honestly, not as a credential match", () => {
    const prompt = buildPrompt(bashDecision({
      needsCommandApproval: true,
      credentialRule: "glob-unverified:judge/*.ts",
    }));
    expect(prompt.body).toContain("judge/*.ts");
    expect(prompt.body).toContain("unverified glob: judge/*.ts");
    expect(prompt.body).not.toContain("⚠️ credential:");
  });

  it("title is Path when only path needs approval", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], needsPathApproval: true, needsCommandApproval: false }));
    expect(prompt.title).toBe("Path");
  });

  it("root-only path prompt offers no dir Always tier (never grant /)", () => {
    const prompt = buildPrompt(bashDecision({
      command: "find / -name tty.js",
      signatures: [],
      outsideDirs: ["/"],
      needsPathApproval: true,
      needsCommandApproval: false,
    }));
    expect(prompt.includeAlwaysOption).toBe(false);
    expect(prompt.includePathsOption).toBe(false);
    expect(prompt.alwaysLabel).toBe("");
  });

  it("mixed root+dir path prompt grants only the dir, never the root", () => {
    const prompt = buildPrompt(bashDecision({
      command: "ls / /etc",
      outsideDirs: ["/", "/etc"],
      needsPathApproval: true,
      needsCommandApproval: false,
    }));
    expect(prompt.includeAlwaysOption).toBe(true);
    expect(prompt.alwaysLabel).toBe("Read /etc/*");
  });

  it("title is Bash + Path when both need approval", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], signatures: ["rm"], needsCommandApproval: true, needsPathApproval: true }));
    expect(prompt.title).toBe("Bash + Path");
  });

  // D31 (docs/dspa-redesign.md): the strict read feed names a location the
  // analysis never derived and the flow sets the flags for it. The tier is
  // keyed on the flags, not on how the dir got into outsideDirs, so a
  // judge-only location is as grantable as a floor-only one.
  it("a dir the floor never derived is grantable (D31)", () => {
    const prompt = buildPrompt(bashDecision({
      outsideDirs: ["/opt/nowhere-xyz"],
      needsPathApproval: true,
      needsCommandApproval: true,
    }));
    expect(prompt.includePathsOption).toBe(true);
    expect(prompt.pathGrantDirs).toEqual(["/opt/nowhere-xyz"]);
    expect(prompt.alwaysPathsLabel).toBe("Read /opt/nowhere-xyz/*");
    expect(prompt.writeGrantDirs).toBeUndefined();
  });

  it("without the flags the same dir offers no tier (why the flow must set them)", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/opt/nowhere-xyz"] }));
    expect(prompt.includePathsOption).toBe(false);
  });

  it("adds warning emoji for high risk", () => {
    const prompt = buildPrompt(bashDecision({ riskSeverity: "high", riskDangerous: true, riskReasons: ["sudo"] }));
    expect(prompt.title).toContain("⚠");
  });

  it("D18: renders the write-grant gap line and exposes writeGrantDirs", () => {
    const prompt = buildPrompt(
      bashDecision({
        command: "cd ~/.pi && python3 - <<'PYEOF'\nopen('x','w')\nPYEOF",
        segments: ["cd ~/.pi", "python3 - <<'PYEOF'"],
      }),
      undefined, undefined, undefined, ["/Users/u/.pi"],
    );
    // The dir is named by the tier-1 `Allow writes:` row (prompts.ts), not by
    // a body line repeating the title's stop.
    expect(prompt.body).not.toContain("writes not granted");
    expect(prompt.writeGrantDirs).toEqual(["/Users/u/.pi"]);
  });

  it("D18: no write-grant line when the gate stopped for another reason", () => {
    const prompt = buildPrompt(bashDecision());
    expect(prompt.body).not.toContain("writes not granted");
    expect(prompt.writeGrantDirs).toBeUndefined();
  });

  it("includes danger flags in body (one · line per reason, no header, no source tags)", () => {
    const prompt = buildPrompt(bashDecision({ riskDangerous: true, riskSeverity: "high", riskReasons: ["[System] sudo (privilege escalation)"] }));
    expect(prompt.body).toContain("· sudo (privilege escalation)");
    expect(prompt.body).not.toContain("[System]");
    expect(prompt.body).not.toContain("Danger flags");
  });

  it("merges same-source single-line reasons and leads with the pattern class", () => {
    const prompt = buildPrompt(bashDecision({
      riskDangerous: true, riskSeverity: "high",
      riskReasons: ["[System] forced delete (-f)", "[System] recursive delete (-r/-R)", "[Pattern] rm (any file deletion)"],
    }));
    const lines = prompt.body.split("\n").filter(l => l.startsWith("·"));
    expect(lines).toEqual([
      "· rm (any file deletion)",
      "· forced delete (-f), recursive delete (-r/-R)",
    ]);
  });

  it("includes paths outside cwd in body", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], needsPathApproval: true }));
    expect(prompt.body).toContain("/etc");
  });

  it("long multiline commands are not re-listed (no truncation marker)", () => {
    const longCmd = Array.from({ length: 25 }, (_, i) => `echo line ${i}`).join("\n");
    const prompt = buildPrompt(bashDecision({ command: longCmd }));
    expect(prompt.body).not.toContain("(+");
    expect(prompt.body).not.toContain("echo line 0");
  });

  it("shows formatted breakdown with numbered segments for tmux chains", () => {
    // Breakdown format used when at least one segment is a tmux command
    const segments = ["mkdir -p /tmp/foo", "tmux -f /dev/null -S $SOCKET new -d -s foo", "sleep 1"];
    const cmd = segments.join("; ");
    const prompt = buildPrompt(bashDecision({ command: cmd, segments, nonAllowedSegmentIndices: [1] }));
    expect(prompt.body).toContain("bash (3 segments)");
    expect(prompt.body).toContain("1.");
    expect(prompt.body).toContain("2.");
    expect(prompt.body).toContain("3.");
  });

  it("marks non-allowed segments with warning in formatted tmux output", () => {
    const segments = ["mkdir -p /tmp/foo", "tmux -f /dev/null -S $SOCKET new -d -s foo", "sleep 1"];
    const cmd = segments.join("; ");
    const prompt = buildPrompt(bashDecision({ command: cmd, segments, nonAllowedSegmentIndices: [1] }));
    const segmentLines = prompt.body.split("\n").filter(l => l.includes("2."));
    expect(segmentLines.some(l => l.includes("⚠"))).toBe(true);
  });

  it("non-tmux chains re-list nothing (the pending call above carries the chain)", () => {
    // The transcript's pending tool call is the chain; repeating flagged
    // segment texts under it added lines without adding information.
    const cmd = "ls && rm -rf /";
    const prompt = buildPrompt(bashDecision({ command: cmd, segments: ["ls", "rm -rf /"], nonAllowedSegmentIndices: [1] }));
    expect(prompt.body).not.toContain("rm -rf /");
    expect(prompt.body).not.toContain("bash (");
    expect(prompt.body).not.toContain("ls &&");
  });

  it("a flagged non-tmux segment is not re-printed, ⚠ marker included", () => {
    const prompt = buildPrompt(bashDecision({ command: "ls && rm -rf /", segments: ["ls", "rm -rf /"], nonAllowedSegmentIndices: [1] }));
    expect(prompt.body.split("\n").filter(l => l.includes("rm -rf /"))).toEqual([]);
  });

  it("shows formatted breakdown even when tmux command has no boilerplate", () => {
    // Multi-segment tmux commands always get the structured "bash (N segments)" format
    const segments = ["tmux list-sessions", "sleep 1"];
    const cmd = segments.join("; ");
    const prompt = buildPrompt(bashDecision({ command: cmd, segments, nonAllowedSegmentIndices: [0] }));
    expect(prompt.body).toContain("bash (2 segments)");
    // ⚠ marker on segment 1 (index 0)
    const lines = prompt.body.split("\n");
    const line1 = lines.find(l => l.includes("1."));
    expect(line1).toContain("⚠");
  });

  it("compresses multi-line segments inside a tmux breakdown", () => {
    // The breakdown is the one place a chain is re-printed; a heredoc there
    // shows its first line + a line count.
    const multiLine = "cat <<'EOF'\nline1\nline2\nline3\nEOF";
    const segments = ["tmux new -d -s s", multiLine];
    const prompt = buildPrompt(bashDecision({
      command: segments.join(" && "),
      segments,
      nonAllowedSegmentIndices: [1],
    }));
    // Flagged line shows the compressed form
    const chainLines = prompt.body.split("\n").filter(l => l.includes("cat <<'EOF'"));
    expect(chainLines[0]).toContain("(5 lines)"); // heredoc has 5 lines including EOF markers
    expect(chainLines[0]).not.toContain("line2");
  });

  it("long chains list only the flagged segments (no off-screen prompts)", () => {
    const segs = Array.from({ length: 30 }, (_, i) => `echo part ${i}`);
    segs[9] = 'head -30 ~/.config/joplin-desktop/userchrome.css';
    const prompt = buildPrompt(bashDecision({
      command: segs.join("\n"),
      segments: segs,
      nonAllowedSegmentIndices: [9],
      needsPathApproval: true,
      outsideDirs: ["/home/user/.config/joplin-desktop"],
    }));
    expect(prompt.body).toContain("· outside cwd: /home/user/.config/joplin-desktop");
    expect(prompt.body).not.toContain("head -30");
    expect(prompt.body).not.toContain("echo part 0");
    expect(prompt.body).not.toContain("echo part 29");
  });

  it("renders symlink hops under the outside-cwd line (written → resolved)", () => {
    const prompt = buildPrompt(bashDecision({
      command: "ls -la ~/.local/bin/Joplin",
      outsideDirs: ["/mnt/Ndr/Download"],
      needsPathApproval: true,
      symlinkHops: [{ written: "~/.local/bin/Joplin", resolved: "/mnt/Ndr/Download/Joplin-3.7.16.appimage" }],
    }));
    expect(prompt.body).toContain("· outside cwd: /mnt/Ndr/Download");
    expect(prompt.body).toContain("· symlink: ~/.local/bin/Joplin → /mnt/Ndr/Download/Joplin-3.7.16.appimage");
  });

  it("caps symlink hops at 3 lines with a +N more tail", () => {
    const hops = Array.from({ length: 5 }, (_, i) => ({ written: `~/.local/bin/a${i}`, resolved: `/mnt/x/a${i}.bin` }));
    const prompt = buildPrompt(bashDecision({
      outsideDirs: ["/mnt/x"],
      needsPathApproval: true,
      symlinkHops: hops,
    }));
    const hopLines = prompt.body.split("\n").filter(l => l.startsWith("· symlink:"));
    expect(hopLines).toHaveLength(3);
    expect(prompt.body).toContain("· +2 more symlinks");
  });

  it("no hop lines when symlinkHops is absent", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], needsPathApproval: true }));
    expect(prompt.body).not.toContain("symlink:");
  });

  it("body names the one parent a set of dirs hangs under", () => {
    const prompt = buildPrompt(bashDecision({
      outsideDirs: ["/proj/halter/a", "/proj/halter/b", "/proj/halter/c", "/proj/halter/d", "/mnt/other"],
      needsPathApproval: true,
    }));
    expect(prompt.body).toContain("· outside cwd: /proj/halter/ (4 dirs under it) +1 others");
    expect(prompt.body).not.toContain("/proj/halter/a");
  });

  it("body shows only the parent when the parent itself is in the grant set", () => {
    const prompt = buildPrompt(bashDecision({
      outsideDirs: ["/a/aa", "/a/ab", "/a"],
      needsPathApproval: true,
    }));
    expect(prompt.body).toBe("· outside cwd: /a");
    expect(prompt.body).not.toContain("/a/aa");
  });

  it("scattered dirs stay listed in full in the body", () => {
    const prompt = buildPrompt(bashDecision({
      outsideDirs: ["/vol1/a", "/vol2/b", "/vol3/c", "/vol4/d"],
      needsPathApproval: true,
    }));
    for (const d of ["/vol1/a", "/vol2/b", "/vol3/c", "/vol4/d"]) {
      expect(prompt.body).toContain(d);
    }
  });

  it("Always label summarizes the tier; tier-2 and the grant set stay exact", () => {
    const prompt = buildPrompt(bashDecision({
      needsCommandApproval: true,
      needsPathApproval: true,
      signatures: ["grep"],
      outsideDirs: ["/p/x/a", "/p/x/b", "/p/x/c", "/p/x/d", "/mnt/other"],
    }));
    expect(prompt.alwaysPathsLabel).toBe("Read 4 dirs under /p/x/ +1 more");
    expect(prompt.alwaysLabel).toBe("grep *"); // commands keep their own label
    expect(prompt.pathGrantDirs).toHaveLength(5); // display-only: minted set unchanged
    expect(prompt.tier2Paths?.body).toContain("/p/x/a/*");
    expect(prompt.tier2Paths?.body).toContain("/mnt/other/*");
  });

  it("scattered dirs cap the label at 3 entries + …+N more dirs", () => {
    const prompt = buildPrompt(bashDecision({
      needsPathApproval: true,
      outsideDirs: ["/vol1/a", "/vol2/b", "/vol3/c", "/vol4/d", "/vol5/e"],
    }));
    expect(prompt.alwaysLabel).toBe(
      "Read /vol1/a/*, Read /vol2/b/*, Read /vol3/c/* …+2 more dirs",
    );
  });

  it("unflagged chains list no segments (nothing to show)", () => {
    const segs = Array.from({ length: 12 }, (_, i) => `echo part ${i}`);
    const prompt = buildPrompt(bashDecision({
      command: segs.join("\n"),
      segments: segs,
      nonAllowedSegmentIndices: [],
      needsPathApproval: true,
      outsideDirs: ["/etc"],
    }));
    expect(prompt.body).not.toContain("echo part 0"); // no re-listing at all
    expect(prompt.body).not.toContain("echo part 11");
    expect(prompt.body).toContain("· outside cwd: /etc"); // risk signal still shows
  });

  it("short chains re-list nothing either", () => {
    const segs = Array.from({ length: 8 }, (_, i) => `echo part ${i}`);
    const prompt = buildPrompt(bashDecision({
      command: segs.join("\n"),
      segments: segs,
      nonAllowedSegmentIndices: [3],
    }));
    expect(prompt.body).not.toContain("echo part 3");
    expect(prompt.body).not.toContain("echo part 0");
    expect(prompt.body).not.toContain("echo part 7");
  });

  it("truncates long segment display inside a tmux breakdown", () => {
    const longSegment = "a".repeat(100);
    const segments = ["tmux new -d -s s", longSegment];
    const prompt = buildPrompt(bashDecision({
      command: segments.join(" && "),
      segments,
      nonAllowedSegmentIndices: [1],
    }));
    // Flagged segment display is truncated to 80 chars inside the breakdown
    const segLines = prompt.body.split("\n").filter(l => l.includes("..."));
    expect(segLines[0]).toContain("⚠️");
    expect(segLines[0].length).toBeLessThanOrEqual(80 + 12); // "  2. ⚠️ " prefix + ellipsis
  });

  it("hasUnsafePattern no longer adds a note line (Always is withheld, not explained)", () => {
    const prompt = buildPrompt(bashDecision({ needsCommandApproval: true, hasUnsafePattern: true }));
    expect(prompt.body).not.toContain("danger pattern: always prompts");
    expect(prompt.includeAlwaysOption).toBe(false);
  });
});

// ── Bash: labels ───────────────────────────────────────────────────────────

describe("bash labels", () => {
  it("alwaysLabel shows command sig when only command needs approval", () => {
    const prompt = buildPrompt(bashDecision({ signatures: ["rm -rf"], needsCommandApproval: true, needsPathApproval: false }));
    expect(prompt.alwaysLabel).toBe("rm -rf *");
  });

  it("alwaysLabel shows path text when only path needs approval (command trusted)", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/mnt/data"], signatures: ["uv run"], needsPathApproval: true, needsCommandApproval: false }));
    expect(prompt.alwaysLabel).toBe("Read /mnt/data/*");
    expect(prompt.alwaysLabel).not.toContain("uv run");
  });

  it("alwaysLabel shows command sig when both need approval", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], signatures: ["rm"], needsCommandApproval: true, needsPathApproval: true }));
    expect(prompt.alwaysLabel).toBe("rm *");
  });

  it("alwaysPathsLabel shows path text when both need approval", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], signatures: ["rm"], needsCommandApproval: true, needsPathApproval: true }));
    expect(prompt.alwaysPathsLabel).toBe("Read /etc/*");
  });

  it("alwaysPathsLabel is undefined when only command needs approval", () => {
    const prompt = buildPrompt(bashDecision({ signatures: ["rm"], needsCommandApproval: true, needsPathApproval: false }));
    expect(prompt.alwaysPathsLabel).toBeUndefined();
  });

  it("fetchable run forms are granted by trust, not the command tier", () => {
    const prompt = buildPrompt(bashDecision({
      command: "npx tsc",
      segments: ["npx tsc"],
      signatures: ["npx tsc"],
      nonAllowedSegmentIndices: [0],
      needsCommandApproval: true,
      fetchableForms: [{ sig: "npx tsc", pkg: "tsc" }],
    }));
    expect(prompt.trustPackages).toEqual(["tsc"]);
    expect(prompt.includeAlwaysOption).toBe(false);
    expect(prompt.includeBroaderOption).toBe(false);
    expect(prompt.alwaysLabel).toBe("");
  });

  it("mixed command: only the fetchable sig drops out of the command tier", () => {
    const prompt = buildPrompt(bashDecision({
      command: "npx tsc && npm test",
      segments: ["npx tsc", "npm test"],
      signatures: ["npx tsc", "npm test"],
      nonAllowedSegmentIndices: [0, 1],
      needsCommandApproval: true,
      fetchableForms: [{ sig: "npx tsc", pkg: "tsc" }],
    }));
    expect(prompt.trustPackages).toEqual(["tsc"]);
    expect(prompt.alwaysLabel).toBe("npm test *");
    expect(prompt.tier2Everything.body).toContain("npm test *");
    expect(prompt.tier2Everything.body).not.toContain("npx tsc");
  });

  it("same package across run forms dedupes to one trust entry", () => {
    const prompt = buildPrompt(bashDecision({
      command: "npx tsc && uvx tsc",
      segments: ["npx tsc", "uvx tsc"],
      signatures: ["npx tsc", "uvx tsc"],
      nonAllowedSegmentIndices: [0, 1],
      needsCommandApproval: true,
      fetchableForms: [{ sig: "npx tsc", pkg: "tsc" }, { sig: "uvx tsc", pkg: "tsc" }],
    }));
    expect(prompt.trustPackages).toEqual(["tsc"]);
    expect(prompt.includeAlwaysOption).toBe(false);
  });
});

// ── Bash: tier2 confirmations ──────────────────────────────────────────────

describe("bash tier2 confirmations", () => {
  it("tier2 everything shows commands only when only command needs approval", () => {
    const prompt = buildPrompt(bashDecision({ signatures: ["ls -la"], needsCommandApproval: true, needsPathApproval: false }));
    expect(prompt.tier2Everything.body).toContain("ls -la");
    expect(prompt.tier2Paths).toBeUndefined();
  });

  it("tier2 everything shows paths only when only path needs approval", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], needsPathApproval: true, needsCommandApproval: false }));
    expect(prompt.tier2Everything.body).toContain("/etc");
  });

  it("tier2 everything includes both commands and paths when both need approval", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], signatures: ["rm"], needsCommandApproval: true, needsPathApproval: true }));
    expect(prompt.tier2Everything.body).toContain("rm *");
    expect(prompt.tier2Everything.body).toContain("/etc/*");
  });

  it("tier2 paths option exists when both command and path approval needed", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], signatures: ["rm"], needsCommandApproval: true, needsPathApproval: true }));
    expect(prompt.tier2Paths).toBeDefined();
    expect(prompt.tier2Paths!.body).toContain("/etc");
    expect(prompt.tier2Paths!.body).toContain("(command still prompts)");
  });

  it("tier2 paths option is undefined when only path needs approval", () => {
    const prompt = buildPrompt(bashDecision({ outsideDirs: ["/etc"], needsPathApproval: true, needsCommandApproval: false }));
    expect(prompt.tier2Paths).toBeUndefined();
  });
});

// ── Bash: includeAlwaysOption logic ────────────────────────────────────────

describe("bash includeAlwaysOption logic", () => {
  it("hasUnsafePattern=true disables Always option", () => {
    const prompt = buildPrompt(bashDecision({
      signatures: ["rm"], needsCommandApproval: true, hasUnsafePattern: true,
    }));
    expect(prompt.includeAlwaysOption).toBe(false);
  });

  it("hasUnsafePattern disables command tier but keeps paths tier (decoupled)", () => {
    // The heredoc-to-interpreter class: unsafe command + outside-base dir.
    // A dir grant can never auto-allow the unsafe command, so the paths-only
    // tier stays offerable even though the command tier is suppressed.
    const prompt = buildPrompt(bashDecision({
      command: "uv run --with pymupdf python - <<'EOF'\n...\nEOF",
      signatures: ["uv run"], needsCommandApproval: true, hasUnsafePattern: true,
      outsideDirs: ["/mnt/Ndr/Samples/Handbook"], needsPathApproval: true,
    }));
    expect(prompt.includeAlwaysOption).toBe(false);
    expect(prompt.includePathsOption).toBe(true);
    expect(prompt.alwaysPathsLabel).toBe("Read /mnt/Ndr/Samples/Handbook/*");
  });

  it("credentialRule non-null disables Always option", () => {
    const prompt = buildPrompt(bashDecision({
      signatures: ["cat"], needsCommandApproval: true, credentialRule: ".env",
    }));
    expect(prompt.includeAlwaysOption).toBe(false);
  });

  it("hasUnsafePattern AND credentialRule disables Always option", () => {
    const prompt = buildPrompt(bashDecision({
      signatures: ["rm"], needsCommandApproval: true, hasUnsafePattern: true, credentialRule: ".env",
    }));
    expect(prompt.includeAlwaysOption).toBe(false);
  });

  it("no signatures + no outside dirs disables Always option (degenerate case)", () => {
    const prompt = buildPrompt(bashDecision({
      signatures: [], outsideDirs: [], needsCommandApproval: false, needsPathApproval: false,
    }));
    expect(prompt.includeAlwaysOption).toBe(false);
  });

  it("hasUnsafePattern=false + credentialRule=null + has sigs enables Always", () => {
    const prompt = buildPrompt(bashDecision({
      signatures: ["npm test"], needsCommandApproval: true,
    }));
    expect(prompt.includeAlwaysOption).toBe(true);
  });

  it("hasUnsafePattern=false + credentialRule=null + has outside dirs enables Always", () => {
    const prompt = buildPrompt(bashDecision({
      outsideDirs: ["/mnt/data"], needsPathApproval: true, needsCommandApproval: false,
    }));
    expect(prompt.includeAlwaysOption).toBe(true);
  });

  it("no unsafe pattern + only path approval: Always shows path label not command", () => {
    const prompt = buildPrompt(bashDecision({
      outsideDirs: ["/mnt/data"], signatures: ["uv run"],
      needsPathApproval: true, needsCommandApproval: false,
    }));
    expect(prompt.alwaysLabel).toContain("Read /mnt/data/*");
    expect(prompt.alwaysLabel).not.toContain("uv run");
  });
});

// ── File: body content ─────────────────────────────────────────────────────

describe("file body content", () => {
  it("produces title for read inside cwd", () => {
    const prompt = buildPrompt(fileDecision({ outsideDir: null }));
    expect(prompt.title).toBe("Read");
    expect(prompt.body).toContain("src/index.ts");
  });

  it("shows outside cwd warning with emoji", () => {
    const prompt = buildPrompt(fileDecision({ action: "Write", outsideDir: "/etc", isWriteOp: true, filePath: "/etc/config.conf", resolved: "/etc/config.conf" }));
    expect(prompt.title).toContain("⚠");
    expect(prompt.title).toContain("outside cwd");
    // The title carries the warning; the body is the path alone (the label
    // and the repeated flag were the same fact three times).
    expect(prompt.body.trim()).toBe("/etc/config.conf");
  });

  it("shows symlink hint", () => {
    const prompt = buildPrompt(fileDecision({ outsideDir: "/mnt/data", symlinkHint: "/home/user/link → /mnt/data" }));
    expect(prompt.body).toContain("symlink");
    expect(prompt.body).toContain("/home/user/link");
  });

  it("blocked paths never reach prompt builder (deniedRule field removed)", () => {
    // deniedRule was removed from FilePromptData — denied paths are blocked before prompt.
    // Warned paths still appear as expected.
    const prompt = buildPrompt(fileDecision({ warnedRule: ".env" }));
    expect(prompt.body).toContain(".env");
  });

  it("shows warned rule match", () => {
    const prompt = buildPrompt(fileDecision({ warnedRule: ".env.*" }));
    expect(prompt.body).toContain(".env.*");
  });

  it("shows warned rule outside cwd", () => {
    const prompt = buildPrompt(fileDecision({ warnedRule: ".aws", outsideDir: "/home/user" }));
    expect(prompt.body).toContain(".aws");
  });

  it("inside-cwd write has no outside-dir warning", () => {
    const prompt = buildPrompt(fileDecision({ action: "Write", isWriteOp: true, outsideDir: null }));
    expect(prompt.title).toBe("Write");
    expect(prompt.body).not.toContain("Outside cwd");
  });

  it("inside-cwd write with credential warn still shows warning", () => {
    const prompt = buildPrompt(fileDecision({ action: "Edit", isWriteOp: true, outsideDir: null, warnedRule: ".env" }));
    expect(prompt.title).toBe("Edit");
    expect(prompt.body).toContain(".env");
    expect(prompt.body).not.toContain("Outside cwd");
  });
});

// ── File: labels and tier2 ─────────────────────────────────────────────────

describe("file labels and tier2", () => {
  it("alwaysLabel shows read path for outside cwd read", () => {
    const prompt = buildPrompt(fileDecision({ action: "Read", outsideDir: "/etc", resolved: "/etc/hosts" }));
    expect(prompt.alwaysLabel).toBe("Read /etc/*");
  });

  it("alwaysLabel shows write path for outside cwd write", () => {
    const prompt = buildPrompt(fileDecision({ action: "Write", outsideDir: "/etc", isWriteOp: true, filePath: "/etc/config.conf", resolved: "/etc/config.conf" }));
    expect(prompt.alwaysLabel).toBe("Write /etc/*");
  });

  it("alwaysLabel shows file name for inside cwd read", () => {
    const prompt = buildPrompt(fileDecision({ action: "Read", outsideDir: null }));
    expect(prompt.alwaysLabel).toContain("index.ts");
  });

  it("broaderPaths label shows directory for inside cwd", () => {
    const prompt = buildPrompt(fileDecision({ action: "Read", outsideDir: null }));
    expect(prompt.broaderPaths![0].label).toContain("src");
    expect(prompt.broaderPaths![0].label).toContain("/*");
  });

  it("generates tier2 file option for outside cwd", () => {
    const prompt = buildPrompt(fileDecision({ action: "Read", outsideDir: "/etc", resolved: "/etc/hosts" }));
    expect(prompt.includeFileOption).toBe(true);
    expect(prompt.tier2File).toBeDefined();
    expect(prompt.tier2File!.body).toContain("/etc/hosts");
  });

  it("generates tier2 broader option for inside cwd", () => {
    const prompt = buildPrompt(fileDecision({ action: "Read", outsideDir: null }));
    expect(prompt.includeBroaderOption).toBe(true);
    expect(prompt.tier2Broader).toBeDefined();
  });

  it("outside cwd: no broader option when the only parent is the root", () => {
    // parent of /etc is / — a root grant is never offered (one click must
    // not hand out the whole disk); the file-level tiers remain.
    const prompt = buildPrompt(fileDecision({ action: "Read", outsideDir: "/etc", resolved: "/etc/hosts" }));
    expect(prompt.broaderPaths).toBeUndefined();
    expect(prompt.includeBroaderOption).toBe(false);
    expect(prompt.includeFileOption).toBe(true);
    expect(prompt.includeAlwaysOption).toBe(true);
  });

  it("broaderPaths for outside cwd includes up to 3 levels above outsideDir", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Write",
      isWriteOp: true,
      outsideDir: "/home/user/project/a/b",
      resolved: "/home/user/project/a/b/file.ts",
    }));
    expect(prompt.broaderPaths).toBeDefined();
    expect(prompt.broaderPaths!.map(p => p.dir)).toEqual([
      "/home/user/project/a",
      "/home/user/project",
      "/home/user",
    ]);
    // all labels use path.join so no double slashes
    expect(prompt.broaderPaths![0].label).toBe("Write /home/user/project/a/*");
  });

  it("outside cwd broader paths includeBroaderOption is true when parents exist", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Read",
      outsideDir: "/mnt/data",
      resolved: "/mnt/data/file.txt",
    }));
    expect(prompt.includeBroaderOption).toBe(true);
  });

  it("outside cwd excludes root as broader path (loops stops at root)", () => {
    const prompt = buildPrompt(fileDecision({ action: "Read", outsideDir: "/", resolved: "/hosts" }));
    // When outsideDir is /, no parent beyond root exists → broaderPaths undefined
    expect(prompt.broaderPaths).toBeUndefined();
    expect(prompt.includeBroaderOption).toBe(false);
  });

  it("a file directly under root offers file-level tiers only (never a root grant)", () => {
    const prompt = buildPrompt(fileDecision({ action: "Write", isWriteOp: true, outsideDir: "/", resolved: "/hosts" }));
    // primary label is the file, not "Write /*" (the rule is sanitized too)
    expect(prompt.alwaysLabel).toBe("Write hosts");
    expect(prompt.tier2Everything.body).toContain("/hosts");
    expect(prompt.broaderPaths).toBeUndefined();
    expect(prompt.includeBroaderOption).toBe(false);
  });

  it("generates broaderPaths for inside cwd with immediate parent at index 0", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Read",
      outsideDir: null,
      filePath: "analysis/file.ts",
      resolved: "/home/user/project/analysis/file.ts",
    }));
    expect(prompt.broaderPaths).toBeDefined();
    expect(prompt.broaderPaths!.length).toBeGreaterThanOrEqual(1);
    expect(prompt.broaderPaths![0].dir).toBe("/home/user/project/analysis");
    expect(prompt.broaderPaths![0].label).toBe("Read /home/user/project/analysis/*");
  });

  it("broaderPaths includes up to 3 parent levels above immediate parent", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Read",
      outsideDir: null,
      filePath: "a/b/file.ts",
      resolved: "/home/user/project/a/b/file.ts",
    }));
    expect(prompt.broaderPaths).toBeDefined();
    // immediate: /home/user/project/a/b
    // level 1:   /home/user/project/a
    // level 2:   /home/user/project
    // level 3:   /home/user
    expect(prompt.broaderPaths!.map(p => p.dir)).toEqual([
      "/home/user/project/a/b",
      "/home/user/project/a",
      "/home/user/project",
      "/home/user",
    ]);
  });

  it("broaderPaths stops before the root", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Read",
      outsideDir: null,
      filePath: "file.ts",
      resolved: "/etc/file.ts",
    }));
    expect(prompt.broaderPaths).toBeDefined();
    // immediate: /etc — then root, which is never offered
    expect(prompt.broaderPaths!.map(p => p.dir)).toEqual([
      "/etc",
    ]);
    // labels use path.join so no double slashes
    expect(prompt.broaderPaths!.map(p => p.label)).toEqual([
      "Read /etc/*",
    ]);
  });

  it("broaderPaths labels use the action (Read/Write/Edit)", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Write",
      outsideDir: null,
      isWriteOp: true,
      filePath: "src/index.ts",
      resolved: "/home/user/project/src/index.ts",
    }));
    expect(prompt.broaderPaths).toBeDefined();
    for (const bp of prompt.broaderPaths!) {
      expect(bp.label).toMatch(/^Write /);
    }
  });

  it("broaderPaths dir values are absolute paths", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Read",
      outsideDir: null,
      filePath: "src/index.ts",
      resolved: "/home/user/project/src/index.ts",
    }));
    expect(prompt.broaderPaths).toBeDefined();
    for (const bp of prompt.broaderPaths!) {
      expect(bp.dir).toMatch(/^\//);
    }
  });
});

// ── Edge cases ─────────────────────────────────────────────────────────────

describe("edge cases", () => {
  it("handles minimal prompt data gracefully", () => {
    const decision: PromptDecision = {
      kind: "prompt",
      promptData: { type: "bash", command: "ls", cwd: "/tmp", outsideDirs: [], segments: ["ls"], signatures: ["ls"], relativeToolIds: [], nonAllowedSegmentIndices: [], riskDangerous: false, riskSeverity: null, riskReasons: [], hasUnsafePattern: false, credentialRule: null, needsCommandApproval: false, needsPathApproval: false },
    };
    expect(() => buildPrompt(decision)).not.toThrow();
  });

  it("handles empty command", () => {
    const prompt = buildPrompt(bashDecision({ command: "" }));
    expect(prompt.body).not.toContain("undefined");
  });
});

describe("cwd-bound relative tool grants in the prompt", () => {
  it("offers Always when only a relative-tool identity exists (empty signatures)", () => {
    const prompt = buildPrompt(bashDecision({
      signatures: [],
      relativeToolIds: [{ sig: "./node_modules/.bin/tsc --noEmit", base: "/home/user/project" }],
      needsCommandApproval: true,
    }));
    expect(prompt.includeAlwaysOption).toBe(true);
    expect(prompt.alwaysLabel).toContain("./node_modules/.bin/tsc --noEmit");
    expect(prompt.alwaysLabel).toContain("(this cwd)");
  });

  it("lists relative tools in the tier-2 body, deduped against signatures", () => {
    const prompt = buildPrompt(bashDecision({
      signatures: ["./node_modules/.bin/unknown-tool", "rm"],
      relativeToolIds: [
        { sig: "./node_modules/.bin/unknown-tool", base: "/home/user/project" },
        { sig: "./node_modules/.bin/tsc --noEmit", base: "/home/user/project" },
      ],
      needsCommandApproval: true,
    }));
    const tier2 = prompt.tier2Everything;
    expect(tier2).toBeDefined();
    if (tier2) {
      expect(tier2.body).toContain("rm *");
      expect(tier2.body).toContain("./node_modules/.bin/unknown-tool *");
      expect(tier2.body).toContain("./node_modules/.bin/tsc --noEmit (this cwd)");
      // deduped: unknown-tool is already a sig bullet — not repeated cwd-bound
      expect(tier2.body.match(/unknown-tool/g)?.length).toBe(1);
      expect(tier2.body.match(/tsc --noEmit/g)?.length).toBe(1);
    }
  });
});

// ── pdTargetLabel / summarizePrompt (prompt-shaped labels) ──

describe("pdTargetLabel", () => {
  it("one label shape per prompt type (widgets + audit + dspat stats)", () => {
    const bash = bashDecision();
    expect(pdTargetLabel(bash.promptData)).toBe("ls -la");
    const file = {
      kind: "prompt" as const,
      promptData: {
        type: "file" as const,
        action: "Write",
        filePath: "a.md",
        resolved: "/Users/u/p/a.md",
        cwd: "/Users/u/p",
        outsideDir: null,
        isWriteOp: true,
        warnedRule: null,
        symlinkHint: null,
        exists: false,
      },
    };
    expect(pdTargetLabel(file.promptData)).toBe("Write /Users/u/p/a.md");
  });
});

describe("summarizePrompt", () => {
  it("names the cwd-bound grant identity for relative tools (unlisted)", () => {
    // signatures empty + relativeToolIds set = the unlisted case (no segment
    // carries a namable sig, e.g. relative binary with allowlisted basename).
    const d = bashDecision({
      signatures: [],
      relativeToolIds: [{ sig: "./node_modules/.bin/unknown-tool", base: "/home/user/project" }],
      needsCommandApproval: true,
    });
    expect(summarizePrompt(d)).toBe("cmd ./node_modules/.bin/unknown-tool (unlisted)");
  });

  it("file prompts name outsideDir as the location, not the thing the file is outside of", () => {
    const d = fileDecision({
      action: "Write",
      isWriteOp: true,
      filePath: "x.ts",
      resolved: "/etc/config/x.ts",
      outsideDir: "/etc/config",
    });
    expect(summarizePrompt(d)).toBe("file write outside cwd (/etc/config)");
  });
});

describe("buildPrompt: unresolved references", () => {
  it("lists the tokens that could not be statically bound", () => {
    const d = bashDecision({
      outsideDirs: ["/etc"],
      needsPathApproval: true,
      relativeToolIds: [],
      unresolved: [{ token: "$f", reason: "var" }, { token: "$x/sub", reason: "base" }],
    });
    const b = buildPrompt(d);
    expect(b.body).toContain("· unresolved: $f\n");
    expect(b.body).toContain("· unresolved: $x/sub (unknown cwd)");
  });

  it("omits the section when everything resolved", () => {
    const d = bashDecision({ outsideDirs: ["/etc"], needsPathApproval: true, relativeToolIds: [] });
    expect(buildPrompt(d).body).not.toContain("unresolved ");
  });

  it("never offers a sentinel dir in the Always grant label", () => {
    const d = bashDecision({
      outsideDirs: ["/etc", "<unresolved-cwd>"],
      needsPathApproval: true,
      relativeToolIds: [],
    });
    const b = buildPrompt(d);
    // The marker stays visible in the body (a base the cd chain could not
    // resolve), but the grant covers only the real dir.
    expect(b.body).toContain("<unresolved-cwd>");
    expect(b.alwaysLabel).toBe("Read /etc/*");
    expect(b.alwaysLabel).not.toContain("<");
  });
});

describe("bash prompt: LLM/confirmed token resolutions", () => {
  const token = "/Users/u/ext/$e/*.ts";

  it("renders a `→ LLM:` line under a resolved token (first 3 dirs + N more)", () => {
    const prompt = buildPrompt(
      bashDecision({
        needsPathApproval: true,
        outsideDirs: ["/Users/u/ext/$e"],
        unresolved: [{ token, reason: "var" }],
      }),
      new Map([[token, ["/Users/u/ext/a", "/Users/u/ext/b", "/Users/u/ext/c", "/Users/u/ext/d", "/Users/u/ext/e"]]]),
    );
    expect(prompt.body).toContain("→ LLM: /Users/u/ext/a, /Users/u/ext/b, /Users/u/ext/c (+2)");
  });

  it("renders `→ confirmed:` for user-confirmed resolutions", () => {
    const prompt = buildPrompt(
      bashDecision({
        needsPathApproval: true,
        outsideDirs: ["/Users/u/ext/$e"],
        unresolved: [{ token, reason: "var" }],
      }),
      new Map([[token, ["/Users/u/ext/a"]]]),
      new Set([token]),
    );
    expect(prompt.body).toContain("→ confirmed: /Users/u/ext/a");
    expect(prompt.body).not.toContain("→ LLM:");
  });

  it("unresolved tokens render shortened when long", () => {
    const long = "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/$e/file.txt";
    const prompt = buildPrompt(
      bashDecision({
        needsPathApproval: true,
        outsideDirs: [],
        unresolved: [{ token: long, reason: "var" }],
      }),
    );
    expect(prompt.body).toContain(long.slice(0, 59) + "…");
    expect(prompt.body).not.toContain(long);
  });

  it("resolver dirs join the paths grant (pathGrantDirs, labels, option)", () => {
    const prompt = buildPrompt(
      bashDecision({
        needsCommandApproval: true,
        needsPathApproval: true,
        signatures: ["grep"],
        outsideDirs: ["/Users/u/ext/$e"],
        unresolved: [{ token, reason: "var" }],
      }),
      new Map([[token, ["/Users/u/ext/a", "/Users/u/ext/b"]]]),
    );
    expect(prompt.pathGrantDirs).toEqual(["/Users/u/ext/$e", "/Users/u/ext/a", "/Users/u/ext/b"]);
    expect(prompt.resolverDirs).toEqual(["/Users/u/ext/a", "/Users/u/ext/b"]);
    expect(prompt.includePathsOption).toBe(true);
    expect(prompt.alwaysPathsLabel).toContain("Read /Users/u/ext/a/*");
    expect(prompt.alwaysPathsLabel).toContain("Read /Users/u/ext/b/*");
    expect(prompt.tier2Paths?.body).toContain("/Users/u/ext/a/*");
  });

  it("resolver dirs alone enable the paths option (no concrete dirs)", () => {
    const prompt = buildPrompt(
      bashDecision({
        needsCommandApproval: true,
        needsPathApproval: true,
        signatures: ["grep"],
        outsideDirs: [],
        unresolved: [{ token, reason: "var" }],
      }),
      new Map([[token, ["/Users/u/ext/a"]]]),
    );
    expect(prompt.pathGrantDirs).toEqual(["/Users/u/ext/a"]);
    expect(prompt.includePathsOption).toBe(true);
    // Without resolutions the same prompt has nothing to grant.
    const bare = buildPrompt(
      bashDecision({
        needsCommandApproval: true,
        needsPathApproval: true,
        signatures: ["grep"],
        outsideDirs: [],
        unresolved: [{ token, reason: "var" }],
      }),
    );
    expect(bare.pathGrantDirs).toEqual([]);
    expect(bare.includePathsOption).toBe(false);
  });

  it("filters root and sentinel dirs from resolutions", () => {
    const prompt = buildPrompt(
      bashDecision({
        needsPathApproval: true,
        outsideDirs: [],
        unresolved: [{ token, reason: "var" }],
      }),
      new Map([[token, ["/", "<unresolved-cwd>", "/ok/dir"]]]),
    );
    expect(prompt.pathGrantDirs).toEqual(["/ok/dir"]);
    expect(prompt.resolverDirs).toEqual(["/ok/dir"]);
  });

  // 4.3.0, one location one row: every path taken under an unresolvable `cd`
  // collapses to the marker `<unresolved-cwd>` in the read dir list (it is a
  // DIR list), which restates the unresolved token's own row. Once the judge
  // has put every read inside the read bar, the marker row carries nothing.
  const readBar = (p: string) => p.startsWith("/home/user/.pi/");
  const inBarRes = new Map([["$L/$f", ["/home/user/.pi/agent/extensions/halter"]]]);
  const markerDup = () =>
    bashDecision({
      needsPathApproval: true,
      outsideDirs: ["<unresolved-cwd>"],
      unresolved: [{ token: "$L/$f", reason: "var" }],
    });

  it("drops the bare marker collapse once every read is in the read bar", () => {
    const body = buildPrompt(markerDup(), inBarRes, undefined, undefined, undefined, readBar).body;
    expect(body).not.toContain("outside cwd:");
    expect(body).toContain("→ LLM: /home/user/.pi/agent/extensions/halter");
  });

  it("keeps the marker when the resolution lands outside the read bar", () => {
    const out = new Map([["$L/$f", ["/mnt/elsewhere/work"]]]);
    const body = buildPrompt(markerDup(), out, undefined, undefined, undefined, readBar).body;
    expect(body).toContain("outside cwd: <unresolved-cwd>");
  });

  it("keeps the marker when the caller supplies no read bar", () => {
    expect(buildPrompt(markerDup(), inBarRes).body).toContain("outside cwd: <unresolved-cwd>");
  });

  it("keeps a marker that names a path tail", () => {
    const d = bashDecision({
      needsPathApproval: true,
      outsideDirs: ["<unresolved-cwd>/src/app.ts"],
      unresolved: [{ token: "$L/$f", reason: "var" }],
    });
    const body = buildPrompt(d, inBarRes, undefined, undefined, undefined, readBar).body;
    expect(body).toContain("outside cwd: <unresolved-cwd>/src/app.ts");
  });

  it("renders a signal two passes report identically only once", () => {
    const d = bashDecision({
      needsPathApproval: true,
      outsideDirs: ["/etc"],
      riskDangerous: true,
      riskReasons: [
        "[Shell] shell output redirection (can overwrite files)",
        "[Risk] shell output redirection (can overwrite files)",
      ],
    });
    const hits = buildPrompt(d).body.split("shell output redirection (can overwrite files)").length - 1;
    expect(hits).toBe(1);
  });

  it("summarizePrompt shortens unresolved tokens", () => {
    const long = "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/u/v/w/x/y/z/$e/file.txt";
    const decision = bashDecision({
      needsPathApproval: true,
      outsideDirs: ["/x"],
      unresolved: [{ token: long, reason: "var" }],
    });
    const s = summarizePrompt(decision);
    expect(s).toContain(long.slice(0, 59) + "…");
    expect(s).not.toContain(long);
  });

  it("names the write target when a write-role dir is the only path trigger (G3)", () => {
    // An allowlisted command writing outside the base fires on
    // needsWriteApproval alone: outsideDirs is empty there, and the reason
    // used to carry no location at all (`cmd …` / `unclassified`).
    const d = bashDecision({
      command: "touch notes.md",
      signatures: ["touch"],
      needsCommandApproval: false,
      needsPathApproval: false,
      needsWriteApproval: true,
      outsideWriteDirs: ["/home/user/notes"],
    });
    expect(summarizePrompt(d)).toBe("write outside /home/user/notes");
  });

  it("names read and write dirs separately, a write dir never repeated as a read",
    () => {
      const d = bashDecision({
        needsPathApproval: true,
        outsideDirs: ["/etc/config", "/home/user/notes"],
        needsWriteApproval: true,
        outsideWriteDirs: ["/home/user/notes"],
      });
      expect(summarizePrompt(d)).toBe("outside /etc/config; write outside /home/user/notes");
    });

  it("keeps the root and sentinel write dirs out of the reason", () => {
    // Same filter as the prompt body: the root is never a grant, and a
    // <unresolved-…> marker can never match one — `unresolved` carries those.
    const d = bashDecision({
      needsWriteApproval: true,
      outsideWriteDirs: ["/", "<unresolved-token>"],
    });
    expect(summarizePrompt(d)).toBe("unclassified");
  });
});

// ── Coverage: Always options whose scope a standing grant covers ────────

describe("file prompt: covered scopes are suppressed", () => {
  const extGrant = "/home/user/.pi/agent/extensions";
  const covered = (dir: string) => dir === extGrant || dir.startsWith(extGrant + "/");

  it("outside cwd: path + file options covered, broader list pre-filtered", () => {
    // a standing grant for extensions/ covers both the outside dir and the
    // file dir — only genuinely new parents remain.
    const prompt = buildPrompt(fileDecision({
      action: "Write",
      isWriteOp: true,
      outsideDir: "/home/user/.pi/agent/extensions/memory",
      resolved: "/home/user/.pi/agent/extensions/memory/index.ts",
    }), undefined, undefined, covered);
    expect(prompt.fileHierarchy).toBe("outside");
    expect(prompt.pathOptionCovered).toBe(true);
    expect(prompt.fileOptionCovered).toBe(true);
    expect(prompt.includeBroaderOption).toBe(true);
    expect(prompt.broaderPaths!.map((p) => p.dir)).toEqual([
      "/home/user/.pi/agent",
      "/home/user/.pi",
    ]);
  });

  it("outside cwd: no grants → nothing suppressed (status quo)", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Write",
      isWriteOp: true,
      outsideDir: "/home/user/.pi/agent/extensions/memory",
      resolved: "/home/user/.pi/agent/extensions/memory/index.ts",
    }));
    expect(prompt.fileHierarchy).toBe("outside");
    expect(prompt.pathOptionCovered).toBe(false);
    expect(prompt.fileOptionCovered).toBe(false);
    expect(prompt.broaderPaths!.map((p) => p.dir)).toEqual([
      "/home/user/.pi/agent/extensions",
      "/home/user/.pi/agent",
      "/home/user/.pi",
    ]);
  });

  it("inside cwd: containing dir granted → file option suppressed, parent filtered", () => {
    const srcGrant = "/home/user/project/src";
    const coveredSrc = (dir: string) => dir === srcGrant || dir.startsWith(srcGrant + "/");
    const prompt = buildPrompt(fileDecision({}), undefined, undefined, coveredSrc);
    expect(prompt.fileHierarchy).toBe("inside");
    expect(prompt.fileOptionCovered).toBe(true);
    expect(prompt.broaderPaths!.map((p) => p.dir)).toEqual([
      "/home/user/project",
      "/home/user",
      "/home",
    ]);
    // tier2Broader tracks the surviving first level, not the filtered-out one
    expect(prompt.tier2Broader!.body).toContain("/home/user/project/*");
  });

  it("inside cwd: no grants → status quo", () => {
    const prompt = buildPrompt(fileDecision({}));
    expect(prompt.fileHierarchy).toBe("inside");
    expect(prompt.fileOptionCovered).toBe(false);
    expect(prompt.broaderPaths!.map((p) => p.dir)).toEqual([
      "/home/user/project/src",
      "/home/user/project",
      "/home/user",
      "/home",
    ]);
  });

  // ── The tier the coverage question is asked at ─────────────────────────
  // A standing READ grant does not cover a WRITE prompt (file-policy checks the
  // write tier); asking the read tier suppressed the dir + file Always tiers
  // and left only the umbrella, one level up (3.40.1).
  const storeCovered = (rules: { readDirs?: string[]; writeDirs?: string[] }) => {
    const s = createStore();
    s.addAllowed(rules);
    // Same predicate ui/prompt-flow.ts hands the builder.
    return (dir: string, kind: "read" | "write") => s.isInsideAllowedDir(dir, kind);
  };
  const BIN = { // the reported shape: a file outside cwd
    action: "Edit",
    isWriteOp: true,
    outsideDir: "/home/user/.local/bin",
    resolved: "/home/user/.local/bin/tool",
  };

  it("write prompt: a READ grant on the dir covers nothing — tiers stay offered", () => {
    const prompt = buildPrompt(fileDecision(BIN), undefined, undefined, storeCovered({ readDirs: ["/home/user/.local/bin"] }));
    expect(prompt.pathOptionCovered).toBe(false);
    expect(prompt.fileOptionCovered).toBe(false);
    expect(prompt.alwaysLabel).toBe("Edit /home/user/.local/bin/*");
    // The umbrella starts where the dir tier ends.
    expect(prompt.broaderPaths![0].dir).toBe("/home/user/.local");
  });

  it("write prompt: a WRITE grant on the dir covers path + file tiers", () => {
    const prompt = buildPrompt(fileDecision(BIN), undefined, undefined, storeCovered({ writeDirs: ["/home/user/.local/bin"] }));
    expect(prompt.pathOptionCovered).toBe(true);
    expect(prompt.fileOptionCovered).toBe(true);
  });

  it("read prompt: a READ grant on the dir covers it (suppression intact)", () => {
    const prompt = buildPrompt(
      fileDecision({ ...BIN, action: "Read", isWriteOp: false }),
      undefined, undefined, storeCovered({ readDirs: ["/home/user/.local/bin"] }),
    );
    expect(prompt.pathOptionCovered).toBe(true);
    expect(prompt.fileOptionCovered).toBe(true);
  });
});

// ── Bash: write-role dirs (G3) ────────────────────────────────────────────
// The read bar already allowed these dirs, so the prompt is the only place
// the write is visible — it must say WRITE, and grant it as a write.

describe("bash write dirs", () => {
  const W = { outsideWriteDirs: ["/home/user/.pi/agent"], needsWriteApproval: true, needsPathApproval: true };

  it("a write-only trigger titles the prompt Write", () => {
    const prompt = buildPrompt(bashDecision({ ...W, outsideDirs: [] }));
    expect(prompt.title).toBe("Write");
    expect(prompt.body).toContain("writes outside cwd: /home/user/.pi/agent");
    // The dir is named once, under writes — repeating it as a read dir would
    // imply a grant that cannot satisfy the write.
    expect(prompt.body).not.toContain("\u26a0\ufe0f outside cwd: /home/user/.pi/agent");
    expect(prompt.pathGrantDirs).toContain("/home/user/.pi/agent");
  });

  it("read and write dirs each get their own line", () => {
    const prompt = buildPrompt(bashDecision({
      ...W,
      outsideDirs: ["/mnt/Ndr/Download", "/home/user/.pi/agent"],
      needsCommandApproval: true,
    }));
    expect(prompt.title).toBe("Bash + Path");
    expect(prompt.body).toContain("outside cwd: /mnt/Ndr/Download");
    expect(prompt.body).toContain("writes outside cwd: /home/user/.pi/agent");
    // The Always tier marks which of its dirs is a write grant.
    expect(prompt.tier2Everything.body).toContain("/home/user/.pi/agent/* (write)");
  });

  it("no write dirs → the prompt is byte-identical to before G3", () => {
    const a = buildPrompt(bashDecision({ outsideDirs: ["/etc"], needsPathApproval: true }));
    const b = buildPrompt(bashDecision({ outsideDirs: ["/etc"], needsPathApproval: true, outsideWriteDirs: [], needsWriteApproval: false }));
    expect(b).toEqual(a);
  });
});

// ── The paths tier of a WRITE-shaped stop is labeled WRITE ────────────────
// "Always (paths)" mints the prompt's write tier, so a prompt whose stop is a
// write grants those dirs as writes. A row labeled Read reads as a grant that
// cannot clear the stop — and the same command prompts again next run.

describe("bash paths-tier labels for write dirs", () => {
  const W = {
    outsideDirs: ["/home/user/Downloads"],
    outsideWriteDirs: ["/home/user/Downloads"],
    needsWriteApproval: true,
    needsPathApproval: true,
    needsCommandApproval: true,
  };

  it("labels the paths row Write when every dir it grants is a write target", () => {
    const prompt = buildPrompt(bashDecision(W));
    expect(prompt.alwaysPathsLabel).toBe("Write /home/user/Downloads/*");
    // The confirm tier says the same thing it always did.
    expect(prompt.tier2Everything.body).toContain("/home/user/Downloads/* (write)");
  });

  it("labels each dir of a mixed tier by its own kind", () => {
    const prompt = buildPrompt(bashDecision({
      ...W,
      outsideDirs: ["/mnt/Ndr/Download", "/home/user/Downloads"],
    }));
    expect(prompt.alwaysPathsLabel).toBe(
      "Read /mnt/Ndr/Download/* + Write /home/user/Downloads/*",
    );
  });

  it("a dir the D18 write stop names is left to the Allow writes row", () => {
    const prompt = buildPrompt(bashDecision(W), undefined, undefined, undefined, ["/home/user/Downloads"]);
    // Not in the body twice, and not in the body at all: the tier-1 row
    // (`Allow writes: …`, prompts.ts) names it with its grant state, and the
    // write line would only repeat the stop the title already made.
    expect(prompt.body).not.toContain("writes outside cwd:");
    expect(prompt.writeGrantDirs).toEqual(["/home/user/Downloads"]);
  });
});

// ── $HOME shortening in the file prompt ───────────────────────────────

describe("file prompt: $HOME paths render as ~/", () => {
  const home = os.homedir();
  const dir = path.join(home, ".pi/agent/memories");
  const resolved = path.join(dir, "DEEP.md");

  it("shortens the body path and every grant label that names it", () => {
    const prompt = buildPrompt(fileDecision({
      action: "Write",
      filePath: resolved,
      resolved,
      cwd: "/work",
      outsideDir: dir,
      isWriteOp: true,
    }));
    expect(prompt.body).toBe("~/.pi/agent/memories/DEEP.md");
    expect(prompt.alwaysLabel).toBe("Write ~/.pi/agent/memories/*");
    expect(prompt.tier2Everything.body).toBe(
      "Auto-allow write (and read) this session:\n  ~/.pi/agent/memories/*",
    );
    expect(prompt.broaderPaths![0].label).toBe("Write ~/.pi/agent/*");
  });

  it("a path outside $HOME is not touched", () => {
    const prompt = buildPrompt(fileDecision({ outsideDir: "/etc/ssh", resolved: "/etc/ssh/sshd_config", filePath: "/etc/ssh/sshd_config" }));
    expect(prompt.body).toBe("/etc/ssh/sshd_config");
    expect(prompt.alwaysLabel).toBe("Read /etc/ssh/*");
  });
});

// ── The command label keeps the program, drops the values (display only) ───

describe("a long env prefix compacts in the Always label", () => {
  const LONG_ENV = "RUN=v(1|2) COMBOS=A1|A2|B1|B2|B3|C1|C2|C3|C4|C5 OUT=/tmp/out bash run.sh";

  it("ellipsizes the values and keeps the program", () => {
    expect(shortenSig(LONG_ENV)).toBe("RUN=… COMBOS=… OUT=… bash run.sh");
  });

  it("falls back to the tail plus (+env) when the tail itself is long", () => {
    expect(shortenSig("FOO=1 npm test -- --filter=a -- --filter=b -- --filter=c -- --filter=d"))
      .toBe("npm test -- --filter=a -- --filter=b -- --filter (+env)");
  });

  it("leaves a short signature alone", () => {
    expect(shortenSig("bash run.sh")).toBe("bash run.sh");
  });

  it("is the label only — the grant it names is the full signature", () => {
    const prompt = buildPrompt(bashDecision({ needsCommandApproval: true, signatures: [LONG_ENV] }));
    expect(prompt.alwaysLabel).toBe("RUN=… COMBOS=… OUT=… bash run.sh *");
    expect(prompt.tier2Everything.body).toContain(`${LONG_ENV} *`);
  });
});
