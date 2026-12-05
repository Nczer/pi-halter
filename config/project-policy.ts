/**
 * project-policy.ts — per-workspace permission policies stored OUTSIDE repos
 * (`~/.pi/agent/halter-projects.json`, or `HALTER_PROJECTS_FILE` for tests).
 *
 * Keeping the file under `agentDir()` ensures an untrusted repository can
 * never check in a policy that self-grants writeDirs / trustedHosts / packages.
 *
 * Schema:
 * {
 *   "/home/user/projects": {
 *     "readDirs": ["~/docs"],
 *     "writeDirs": ["~/build-out", "~/.local/opt"],
 *     "trustedHosts": ["github.com"],
 *     "trustedPackages": ["typescript"]
 *   }
 * }
 *
 * Applied per session into the volatile Store on `session_start`, so grants
 * only take effect in sessions whose `cwd` sits under a configured project
 * root and never bleed into unrelated workspaces.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { agentDir } from "../ext-settings";
import { under } from "../analysis/path-util";
import { resolvePathReal } from "../analysis/path-analysis";
import { normalizeTrustedHost, type Store } from "../gate/store";

export interface ProjectPolicyEntry {
  readDirs: string[];
  writeDirs: string[];
  trustedHosts: string[];
  trustedPackages: string[];
}

export interface AppliedProjectPolicy {
  matchedRoots: string[];
  readDirs: string[];
  writeDirs: string[];
  trustedHosts: string[];
  trustedPackages: string[];
}

export function projectPolicyPath(): string {
  const override = process.env.HALTER_PROJECTS_FILE?.trim();
  if (override) return override;
  return path.join(agentDir(), "halter-projects.json");
}

function expandHome(p: string): string {
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return p;
}

function sanitizeDirList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed) continue;
    const expanded = expandHome(trimmed);
    if (!path.isAbsolute(expanded) || expanded === "/") continue;
    const abs = path.resolve(expanded);
    const real = resolvePathReal(abs, "/");
    if (abs === "/" || real === "/") continue;
    if (!out.includes(real)) out.push(real);
  }
  return out;
}

function sanitizeStringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const t = item.trim();
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

/**
 * Load all matching project policy entries for `cwd` (shallowest to deepest).
 * Missing or malformed files degrade silently to an empty policy.
 */
export function loadProjectPolicyForCwd(
  cwd: string,
  filePath: string = projectPolicyPath(),
): AppliedProjectPolicy {
  const empty: AppliedProjectPolicy = {
    matchedRoots: [],
    readDirs: [],
    writeDirs: [],
    trustedHosts: [],
    trustedPackages: [],
  };
  if (!cwd) return empty;
  let parsed: unknown;
  try {
    if (!fs.existsSync(filePath)) return empty;
    parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
  } catch {
    return empty;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return empty;

  const realCwd = resolvePathReal(expandHome(cwd), "/");
  const matches: Array<{ root: string; entry: Record<string, unknown> }> = [];
  for (const [rawRoot, rawEntry] of Object.entries(parsed as Record<string, unknown>)) {
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) continue;
    const expandedRoot = expandHome(rawRoot.trim());
    if (!path.isAbsolute(expandedRoot) || expandedRoot === "/") continue;
    const realRoot = resolvePathReal(path.resolve(expandedRoot), "/");
    if (realRoot === "/") continue;
    if (under(realCwd, realRoot)) {
      matches.push({ root: realRoot, entry: rawEntry as Record<string, unknown> });
    }
  }
  // Shallowest → deepest so specific project rules layer cleanly on top.
  matches.sort((a, b) => a.root.length - b.root.length);

  const readDirs = new Set<string>();
  const writeDirs = new Set<string>();
  const trustedHosts = new Set<string>();
  const trustedPackages = new Set<string>();
  const matchedRoots: string[] = [];

  for (const { root, entry } of matches) {
    matchedRoots.push(root);
    for (const d of sanitizeDirList(entry.readDirs)) readDirs.add(d);
    for (const d of sanitizeDirList(entry.writeDirs)) writeDirs.add(d);
    for (const h of sanitizeStringList(entry.trustedHosts)) {
      const norm = normalizeTrustedHost(h);
      if (norm) trustedHosts.add(norm);
    }
    for (const p of sanitizeStringList(entry.trustedPackages)) trustedPackages.add(p);
  }

  return {
    matchedRoots,
    readDirs: [...readDirs],
    writeDirs: [...writeDirs],
    trustedHosts: [...trustedHosts],
    trustedPackages: [...trustedPackages],
  };
}

/** Apply matching per-project policy entries for `cwd` into the session store. */
export function applyProjectPolicy(
  cwd: string,
  store: Store,
  filePath: string = projectPolicyPath(),
): AppliedProjectPolicy {
  const policy = loadProjectPolicyForCwd(cwd, filePath);
  if (policy.readDirs.length > 0 || policy.writeDirs.length > 0) {
    store.addAllowed({
      ...(policy.readDirs.length > 0 ? { readDirs: policy.readDirs } : {}),
      ...(policy.writeDirs.length > 0 ? { writeDirs: policy.writeDirs } : {}),
    });
  }
  for (const h of policy.trustedHosts) store.trustHost(h);
  for (const p of policy.trustedPackages) store.trustPackage(p);
  return policy;
}
