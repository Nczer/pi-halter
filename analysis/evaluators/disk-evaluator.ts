import { EvaluationBuilder } from "./builder";
import { EvalCache, EvaluatorResult, RiskEvaluator } from "./types";
import { getFirstWord } from "../segment-helpers";
import { tokenizeSegment } from "../tokenizer";
import { skipEnvPrefixes } from "../../config";
import { searchPatternArgIndices } from "../bash-parser";

// ── Disk command handlers ──

/** Disk command → handler (reason, severity, extra checks). */
const DISK_HANDLERS: Array<{ match: (cmd: string) => boolean; reason: (cmd: string) => string; severity: "high" | "medium"; extra?: (cmd: string, rest: string[]) => string[] }> = [
  { match: (c) => c.startsWith("mkfs"), reason: () => "mkfs (filesystem formatting)", severity: "high" },
  { match: (c) => c.startsWith("newfs_"), reason: () => "newfs_* (filesystem formatting)", severity: "high" },
  { match: (c) => c === "wipefs", reason: () => "wipefs (disk signature wipe)", severity: "high" },
  { match: (c) => c === "diskutil", reason: () => "diskutil (disk management command)", severity: "high",
    extra: (c, rest) => (rest.includes("eraseDisk") || rest.includes("eraseVolume")) ? ["diskutil erase (destructive disk operation)"] : [] },
  { match: (c) => c === "hdiutil", reason: () => "hdiutil (disk image management command)", severity: "high" },
  { match: (c) => c === "gpt", reason: () => "gpt (partition table manipulation)", severity: "high" },
  { match: (c) => c === "asr", reason: () => "asr (Apple Software Restore; can overwrite volumes)", severity: "high" },
  { match: (c) => ["parted", "fdisk", "gdisk", "sgdisk"].includes(c), reason: (c) => `${c} (disk/partition management)`, severity: "high" },
  { match: (c) => c === "lsblk", reason: () => "lsblk (disk listing)", severity: "medium" },
  { match: (c) => c === "cryptsetup", reason: () => "cryptsetup (disk encryption management)", severity: "high" },
  { match: (c) => ["pvcreate", "vgcreate", "lvcreate"].includes(c), reason: (c) => `${c} (LVM volume management)`, severity: "high" },
  { match: (c) => c === "zpool", reason: () => "zpool (ZFS pool management)", severity: "high" },
];

/** Commands that traverse the filesystem. */
const ROOT_SCANNERS = new Set(["find", "grep", "egrep", "fgrep", "rg", "ag", "locate"]);

/**
 * A full-filesystem scan: a scanner whose path argument is exactly `/`
 * (`find / -name x`, `grep -rn pat /`). Conspicuous in plain sight — it gets
 * its own reason instead of the generic "outside base (/)" (2026-08-24 log:
 * a `find /` probe stopped with a reason that hid what the command does).
 * Returns the scanner name, or null.
 */
export function rootScanTarget(segment: string): string | null {
  const words = tokenizeSegment(segment);
  const start = skipEnvPrefixes(words);
  const cmd = words[start]?.split("/").pop()?.toLowerCase() ?? "";
  if (!ROOT_SCANNERS.has(cmd)) return null;
  const args = words.slice(start + 1);
  const skip = (cmd === "grep" || cmd === "egrep" || cmd === "fgrep" || cmd === "rg" || cmd === "ag")
    ? searchPatternArgIndices(cmd === "ag" ? "rg" : cmd, args)
    : null;
  for (let i = 0; i < args.length; i++) {
    if (skip?.has(i)) continue;
    if (args[i] === "/") return cmd;
  }
  return null;
}

/**
 * Evaluates disk/volume management commands.
 */
export const DiskEvaluator: RiskEvaluator = {
  name: "disk",
  evaluate(seg, cwd, cache): EvaluatorResult {
    const segment = seg.text;
    const firstWord = cache?.firstWord ?? getFirstWord(segment);
    const rest = segment.trim().split(/\s+/).slice(1);
    const b = new EvaluationBuilder();

    for (const handler of DISK_HANDLERS) {
      if (handler.match(firstWord)) {
        const extras = handler.extra ? handler.extra(firstWord, rest) : [];
        if (handler.severity === "high") b.high(handler.reason(firstWord));
        else b.danger(handler.reason(firstWord));
        for (const extra of extras) b.note(extra);
        return b.build();
      }
    }

    const scan = rootScanTarget(segment);
    if (scan) {
      // Medium, not dangerous: read-only traversal, but heavy and
      // conspicuous — the dspa floor stops it with the same dedicated reason.
      b.medium(`full filesystem scan (${scan} /)`);
      return b.build();
    }

    return b.build();
  },
};
