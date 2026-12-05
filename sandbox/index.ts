/**
 * sandbox/index.ts — OS-level terminal sandbox for halter `/dspa` mode.
 *
 * Platforms:
 *  - Linux: `bwrap` (Bubblewrap user + mount + pid + network namespaces)
 *  - macOS: `sandbox-exec` (Seatbelt SBPL profile)
 *  - Other: `"none"` (graceful no-op — falls back to normal host gate + judge)
 *
 * Enabled by default in `/dspa` (`halter.sandbox` in settings-ext.json,
 * default `true`; toggle via `/halter-sandbox off`). Workspace-scoped commands
 * that pass the deterministic floor and do not require host networking, PIDs,
 * GPUs, IPC, or daemons run directly inside the OS sandbox with ZERO LLM judge
 * calls. Host-escape commands (network, daemons, host process/GPU inspection,
 * outside-bar writes, credentials) still go through halter's full floor +
 * two-stage judge + human prompt flow.
 */
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { BashOperations } from "@earendil-works/pi-coding-agent";
import { allowedWritePaths } from "../config/path-rules";
import { NETWORK_COMMANDS, NETWORK_URL_RE, gitNetworkSubcommand, goCargoFetchForm } from "../config/bash-patterns";
import { resolvePathReal } from "../analysis/path-analysis";
import { expandTilde, isUnresolvedPath, under } from "../analysis/path-util";
import { operativeTokens } from "../analysis/delete-scale";
import { getFirstWord } from "../analysis/segment-helpers";
import { tokenizeSegment } from "../analysis/tokenizer";
import type { BashPromptData } from "../decide/types";
import type { Store } from "../gate/store";
import { readSandboxEnabled } from "../halter-settings";

export type SandboxBackend = "bwrap" | "seatbelt" | "none";

export interface SandboxPolicy {
  backend: Exclude<SandboxBackend, "none">;
  cwd: string;
  /** Extra directories mounted read-write in addition to `cwd` and temp dirs. */
  writeDirs: string[];
  /** Sensitive credential directories masked empty inside the sandbox. */
  maskedDirs: string[];
  /** Sensitive credential files masked to /dev/null inside the sandbox. */
  maskedFiles: string[];
}

/** Commands that require host namespaces (PIDs, network, IPC), daemons, GPU/
 *  device access (`/dev/nvidia*`, `/dev/dri`), or container runtimes — always
 *  fall through to the normal host gate + judge so they never silently fail or
 *  return empty results under `--unshare-pid` / `--dev /dev` / `--unshare-net`. */
const HOST_ONLY_CMDS = new Set([
  "setsid", "nohup", "systemctl", "service", "journalctl", "loginctl",
  "docker", "podman", "kubectl", "helm",
  "bwrap", "firejail", "unshare", "nsenter", "chroot",
  "sudo", "su", "doas", "pkexec",
  "mount", "umount", "losetup", "modprobe",
  "wine", "wine64", "wineserver", "winetricks", "flatpak",
  "tmux", "screen", "ssh", "scp", "sftp", "rsync",
  "ss", "ip", "iptables", "nft", "wg", "tailscale",
  // Host process visibility / signaling (invisible inside `--unshare-pid`)
  "ps", "pgrep", "pkill", "kill", "killall", "top", "htop", "btop", "lsof", "fuser", "pidof",
  // GPU / local inference tools (device nodes hidden under minimal `--dev /dev`)
  "nvidia-smi", "rocm-smi", "radeontop", "vulkaninfo", "glxinfo",
  "llama-cli", "llama-server", "llama-bench", "ollama",
  // Desktop / audio / clipboard / D-Bus IPC
  "xrandr", "xdotool", "wl-copy", "wl-paste", "xclip", "xsel",
  "notify-send", "xdg-open", "pactl", "wpctl", "busctl", "gdbus", "dbus-send",
]);

/** Sensitive directories under $HOME masked inside the sandbox. */
const SENSITIVE_HOME_DIRS = [
  ".ssh", ".gnupg", ".gpg", ".aws", ".gcloud", ".azure",
  ".vault", ".secret", ".secrets",
];

/** Sensitive files under $HOME masked to /dev/null inside the sandbox. */
const SENSITIVE_HOME_FILES = [
  ".git-credentials", ".netrc", ".npmrc", ".pypirc", ".docker/config.json",
];

/** Sensitive `.env*` files in cwd masked inside the sandbox. */
const CWD_ENV_RE = /^\.env($|\.)/i;

let cachedBackend: SandboxBackend | null = null;
let cachedBwrapBin = "bwrap";

/** Detect the available (and actually usable) OS sandbox backend for the current platform. */
export function detectSandboxBackend(platform: NodeJS.Platform = process.platform): SandboxBackend {
  if (platform === process.platform && cachedBackend !== null) return cachedBackend;
  let result: SandboxBackend = "none";
  if (platform === "linux") {
    const check = spawnSync("which", ["bwrap"], { encoding: "utf-8", timeout: 2000 });
    const bin = check.status === 0 && check.stdout.trim().length > 0
      ? check.stdout.trim().split("\n")[0]
      : fs.existsSync("/usr/bin/bwrap")
        ? "/usr/bin/bwrap"
        : null;
    if (bin) {
      // Probe once whether unprivileged namespaces actually work on this kernel
      // (AppArmor / restricted containers may have bwrap installed yet block userns).
      const probe = spawnSync(
        bin,
        ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-net", "--", "true"],
        { encoding: "utf-8", timeout: 3000 },
      );
      if (probe.status === 0) {
        result = "bwrap";
        if (platform === process.platform) cachedBwrapBin = bin;
      }
    }
  } else if (platform === "darwin") {
    if (fs.existsSync("/usr/bin/sandbox-exec")) result = "seatbelt";
  }
  if (platform === process.platform) cachedBackend = result;
  return result;
}

/** Test helper: override or clear cached backend detection. */
export function setSandboxBackendForTest(backend: SandboxBackend | null): void {
  cachedBackend = backend;
  if (backend === null) cachedBwrapBin = "bwrap";
}

/** Runtime in-memory toggle override (null = read from settings-ext.json). */
let runtimeEnabledOverride: boolean | null = null;

export function isSandboxEnabled(): boolean {
  return runtimeEnabledOverride ?? readSandboxEnabled();
}

export function setSandboxEnabledOverride(on: boolean | null): void {
  runtimeEnabledOverride = on;
}

/**
 * Build a concrete SandboxPolicy for one command execution.
 * Discovers existing credential dirs/files to mask at the kernel boundary.
 */
export function buildSandboxPolicy(
  cwd: string,
  store: Store,
  backend: Exclude<SandboxBackend, "none">,
  homeDir: string = os.homedir(),
): SandboxPolicy {
  const realCwd = resolvePathReal(expandTilde(cwd), "/");
  const writeSet = new Set<string>();
  for (const d of [...allowedWritePaths, ...store.listAllowedWriteDirs()]) {
    if (!d || d === "/" || isUnresolvedPath(d)) continue;
    const real = resolvePathReal(expandTilde(d), "/");
    if (real !== "/" && real !== realCwd) writeSet.add(real);
  }

  const maskedDirs: string[] = [];
  for (const rel of SENSITIVE_HOME_DIRS) {
    const p = path.join(homeDir, rel);
    try {
      if (fs.statSync(p).isDirectory()) maskedDirs.push(resolvePathReal(p, "/"));
    } catch { /* absent — nothing to mask */ }
  }

  const maskedFiles: string[] = [];
  const insideMaskedDir = (p: string): boolean => maskedDirs.some((d) => under(p, d));
  for (const rel of SENSITIVE_HOME_FILES) {
    const p = path.join(homeDir, rel);
    try {
      if (fs.statSync(p).isFile()) {
        const real = resolvePathReal(p, "/");
        if (!insideMaskedDir(real) && !maskedFiles.includes(real)) maskedFiles.push(real);
      }
    } catch { /* absent */ }
  }
  // Mask `.env` / `.env.*` (regular files and symlinks to files) in cwd root
  // so sandboxed scripts cannot read local secrets.
  try {
    for (const ent of fs.readdirSync(realCwd, { withFileTypes: true })) {
      if (!CWD_ENV_RE.test(ent.name)) continue;
      if (!ent.isFile() && !ent.isSymbolicLink()) continue;
      const full = path.join(realCwd, ent.name);
      try {
        if (fs.statSync(full).isFile() && !insideMaskedDir(full) && !maskedFiles.includes(full)) {
          maskedFiles.push(full);
        }
      } catch { /* broken symlink */ }
    }
  } catch { /* cwd unreadable */ }

  return {
    backend,
    cwd: realCwd,
    writeDirs: [...writeSet],
    maskedDirs,
    maskedFiles,
  };
}

/**
 * True when a bash command that already passed the deterministic dspa floor
 * is a good candidate for zero-judge OS-sandbox execution.
 *
 * Conservative: anything needing networking (including loopback), background
 * daemons, host process namespaces, or container/privilege tools returns false
 * so it falls through cleanly to the host two-stage judge.
 */
/** Local package-manager run subcommands that execute workspace scripts with no
 *  network access (safe to run inside the net-isolated OS sandbox). */
const LOCAL_PKG_RUN_SUBS = new Set(["run", "test", "start", "stop", "restart", "ls", "list", "root", "prefix", "version", "bin"]);
const BUN_FETCH_SUBS = new Set(["install", "i", "add", "a", "remove", "rm", "update", "up", "publish", "link", "unlink", "outdated", "patch", "pm", "upgrade", "create", "init", "x"]);

function isLocalPkgRunStage(first: string, toks: string[]): boolean {
  const sub = (toks[1] ?? "").toLowerCase();
  if ((first === "npm" || first === "pnpm" || first === "yarn") && LOCAL_PKG_RUN_SUBS.has(sub)) return true;
  if (first === "uv" && sub === "run") return true;
  if (first === "bun" && sub !== "" && !BUN_FETCH_SUBS.has(sub)) return true;
  return false;
}

export function canRunSandboxed(pd: BashPromptData): boolean {
  if (!pd.analysis) return false;
  if (NETWORK_URL_RE.test(pd.command)) return false;
  // Backgrounded commands die when `--die-with-parent` exits.
  if (pd.analysis.parsedSegments.some((s) => s.backgrounded)) return false;
  for (let i = 0; i < pd.analysis.segments.length; i++) {
    const stages = pd.analysis.stageTexts?.[i]?.length
      ? pd.analysis.stageTexts[i]
      : [pd.analysis.segments[i]];
    for (const stage of stages) {
      const rawFirst = getFirstWord(stage);
      if (!rawFirst) continue;
      const rawToks = tokenizeSegment(stage);
      if (HOST_ONLY_CMDS.has(rawFirst)) return false;
      const oper = operativeTokens(stage);
      const first = (oper[0] ? path.basename(oper[0].toLowerCase().replace(/^\\+/, "")) : rawFirst);
      const toks = oper.length > 0 ? oper : rawToks;
      if (isLocalPkgRunStage(first, toks)) continue;
      if (HOST_ONLY_CMDS.has(first) || NETWORK_COMMANDS.has(first)) return false;
      if (gitNetworkSubcommand(toks) || goCargoFetchForm(toks)) return false;
    }
  }
  return true;
}

/** Build the Linux `bwrap` argv for executing `command` under `policy`. */
export function buildBwrapArgs(command: string, policy: SandboxPolicy, shellPath = "bash"): string[] {
  const args: string[] = [
    "--die-with-parent",
    "--new-session",
    "--unshare-pid",
    "--unshare-net",
    "--ro-bind", "/", "/",
    "--dev", "/dev",
    "--proc", "/proc",
    "--bind", policy.cwd, policy.cwd,
  ];
  for (const w of policy.writeDirs) {
    try {
      if (fs.existsSync(w)) args.push("--bind", w, w);
    } catch { /* skip missing */ }
  }
  // Kernel-level credential masks applied LAST so they override `--ro-bind / /`
  // and `--bind <cwd> <cwd>`.
  for (const d of policy.maskedDirs) {
    args.push("--tmpfs", d);
  }
  for (const f of policy.maskedFiles) {
    args.push("--ro-bind", "/dev/null", f);
  }
  args.push("--chdir", policy.cwd, "--", shellPath, "-c", command);
  return args;
}

/** Escape a string literal for macOS Seatbelt SBPL (`"..."`). */
function sbplEscape(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

/** Build the macOS Seatbelt SBPL profile for `policy`. */
export function buildSeatbeltProfile(policy: SandboxPolicy, homeDir: string = os.homedir()): string {
  const writePaths = new Set<string>([policy.cwd, "/tmp", "/private/tmp", ...policy.writeDirs]);
  const writeRules = [...writePaths]
    .filter((d) => d && d !== "/")
    .map((d) => `  (subpath "${sbplEscape(d)}")`)
    .join("\n");

  const denyReadRules: string[] = [];
  for (const rel of SENSITIVE_HOME_DIRS) {
    denyReadRules.push(`  (subpath "${sbplEscape(path.join(homeDir, rel))}")`);
  }
  for (const rel of SENSITIVE_HOME_FILES) {
    denyReadRules.push(`  (literal "${sbplEscape(path.join(homeDir, rel))}")`);
  }
  denyReadRules.push(`  (regex #"/\\.env($|\\.)")`);

  return [
    "(version 1)",
    "(allow default)",
    "(deny network-outbound)",
    "(deny file-write*)",
    "(allow file-write*",
    writeRules,
    '  (literal "/dev/null")',
    '  (literal "/dev/tty")',
    '  (literal "/dev/zero")',
    ")",
    "(deny file-write*",
    denyReadRules.join("\n"),
    ")",
    "(deny file-read*",
    denyReadRules.join("\n"),
    ")",
  ].join("\n");
}

// ── Per-call handoff between tool_call (gate) and bash tool execute() ──

const pendingPlans = new Map<string, SandboxPolicy>();

export function planSandboxedCall(toolCallId: string, policy: SandboxPolicy): void {
  if (!toolCallId) return;
  pendingPlans.set(toolCallId, policy);
  if (pendingPlans.size > 128) {
    const oldest = pendingPlans.keys().next().value;
    if (oldest !== undefined) pendingPlans.delete(oldest);
  }
}

export function consumeSandboxPlan(toolCallId: string): SandboxPolicy | undefined {
  const plan = pendingPlans.get(toolCallId);
  if (plan) pendingPlans.delete(toolCallId);
  return plan;
}

export function resetSandboxPlans(): void {
  pendingPlans.clear();
}

/**
 * Create a pi `BashOperations` backend that executes commands inside the
 * chosen OS sandbox (`bwrap` on Linux, `sandbox-exec` on macOS).
 */
export function createSandboxedBashOperations(policy: SandboxPolicy): BashOperations {
  return {
    exec(command, _cwd, options) {
      return new Promise((resolve, reject) => {
        if (options.signal?.aborted) {
          reject(new Error("aborted"));
          return;
        }
        const isBwrap = policy.backend === "bwrap";
        const bin = isBwrap ? cachedBwrapBin : "/usr/bin/sandbox-exec";
        const argv = isBwrap
          ? buildBwrapArgs(command, policy)
          : ["-p", buildSeatbeltProfile(policy), "/bin/bash", "-c", command];

        const child = spawn(bin, argv, {
          cwd: policy.cwd,
          detached: process.platform !== "win32",
          env: options.env ?? process.env,
          stdio: ["ignore", "pipe", "pipe"],
        });

        const killTree = (sig: NodeJS.Signals) => {
          if (child.pid && process.platform !== "win32") {
            try { process.kill(-child.pid, sig); return; } catch { /* fall through */ }
          }
          try { child.kill(sig); } catch { /* already dead */ }
        };

        let timedOut = false;
        let aborted = false;
        let timer: NodeJS.Timeout | undefined;
        if (options.timeout && options.timeout > 0) {
          timer = setTimeout(() => {
            timedOut = true;
            killTree("SIGKILL");
          }, options.timeout * 1000);
        }

        const onAbort = () => {
          aborted = true;
          killTree("SIGTERM");
          setTimeout(() => killTree("SIGKILL"), 250).unref?.();
        };
        if (options.signal) {
          if (options.signal.aborted) onAbort();
          else options.signal.addEventListener("abort", onAbort, { once: true });
        }

        let tail = "";
        const forward = (chunk: Buffer) => {
          options.onData(chunk);
          tail = (tail + chunk.toString("utf-8")).slice(-1024);
        };
        child.stdout?.on("data", forward);
        child.stderr?.on("data", forward);

        child.on("error", (err) => {
          if (timer) clearTimeout(timer);
          options.signal?.removeEventListener("abort", onAbort);
          reject(err);
        });

        child.on("close", (code) => {
          if (timer) clearTimeout(timer);
          options.signal?.removeEventListener("abort", onAbort);
          if (aborted || options.signal?.aborted) {
            reject(new Error("aborted"));
            return;
          }
          if (timedOut) {
            options.onData(Buffer.from(`\n[Halter sandbox (${policy.backend}): command timed out]\n`));
            reject(new Error(`timeout:${options.timeout}`));
            return;
          }
          if (
            code && code !== 0 &&
            /Read-only file system|Operation not permitted|Network is unreachable|Temporary failure in name resolution|Permission denied|Cannot assign requested address|Connection refused|EACCES|EROFS|ENETUNREACH|EADDRNOTAVAIL|ECONNREFUSED|No such device|Operation not supported|\/dev\/nvidia/i.test(tail)
          ) {
            options.onData(
              Buffer.from(
                `\n[Halter sandbox (${policy.backend}): command may have failed due to OS sandbox restrictions (read-only root outside workspace/tmp, masked credentials, no network, isolated PIDs/devices). If host access is genuinely needed, retry ONLY the failing step with bypassSandbox: true to prompt the user for one-time host execution.]\n`,
              ),
            );
          }
          resolve({ exitCode: code });
        });
      });
    },
  };
}
