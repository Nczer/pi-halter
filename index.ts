import { createBashToolDefinition, createLocalBashOperations, type ExtensionAPI, type ExtensionContext } from "@earendil-works/pi-coding-agent";
import { updateStatus } from "./ui/widget";
import { handleBash, handleFile, handleTool } from "./handlers";
import { loadPlugins, setLoadedPlugins } from "./plugins/loader";
import { isDspActive, setDspActive } from "./modes/dsp-mode";
import { isDspatActive, resetDspat, setDspatActive } from "./modes/dspat-mode";
import { isDspaActive, persistDspaMode, readPersistedMode, resetDspa, setDspaActive } from "./modes/dspa-mode";
import { onStatusChange } from "./modes/status-bus";
import { isDecisionLogEnabled, setDecisionLogEnabled } from "./gate/decision-log";
import { isLedgerLogEnabled, setLedgerLogEnabled } from "./config/logging";
import {readJudgeSettings, writeJudgeSettings, resetJudgeCache, THINKING_VALUES, JudgeSettings} from "./judge/judge";
import {resetScriptVerdictCache} from "./judge/script-verdicts";
import {judgeStatus} from "./judge/verdict";
import { resetPathResolverCache } from "./judge/path-resolver";
import { store, registerConfigTrustedHosts, registerConfigTrustedPackages } from "./gate/store";
import { checkScriptBudget, resetScriptBudget } from "./gate/script-budget";
import { withUILock } from "./ui-lock";
import { registerAllowedReadDirs } from "./config";
import { applyProjectPolicy, loadProjectPolicyForCwd, projectPolicyPath } from "./config/project-policy";
import { readConfigReadDirs, readConfigTrustedHosts, readConfigTrustedPackages, readSandboxEnabled, writeSandboxEnabled } from "./halter-settings";
import { consumeSandboxPlan, createSandboxedBashOperations, detectSandboxBackend, resetSandboxPlans, setSandboxEnabledOverride } from "./sandbox";

// ── Main extension ──

/**
 * The dsp modes are one machine with four states: manual (none active — the
 * default), dsp, dspa, dspat. Enabling one leaves the others off; leaving a
 * judge mode resets its session stats (as toggling it off does). The command
 * handlers below are the only writers of mode state, so the booleans can
 * never be simultaneously true.
 *
 * @returns the mode that was active before the switch (null when manual),
 *   for the "(X off)" note in the toast.
 */
function applyMode(ctx: ExtensionContext, next: "manual" | "dsp" | "dspa" | "dspat"): string | null {
  const displaced = isDspActive() ? "DSP" : isDspaActive() ? "DSPA" : isDspatActive() ? "DSPAT" : null;
  setDspActive(false);
  resetDspa();
  resetDspat();
  if (next === "dsp") setDspActive(true);
  else if (next === "dspa") setDspaActive(true);
  else if (next === "dspat") setDspatActive(true);
  // The unified status (widget.ts) renders the active mode main ahead of
  // the session rule segments; while DSP bypasses the gate it shows the
  // warning alone (rules restored on leaving DSP).
  updateStatus(ctx);
  return displaced;
}

export default async function halterExtension(pi: ExtensionAPI) {
  // ── Tool-plugin load (fail-closed per tool, see plugins/loader.ts) ──
  // Loaded before the tool_call handler can fire; a broken plugin blocks its
  // tool rather than leaving it ungated.
  setLoadedPlugins(await loadPlugins());

  // ── Operator read-bar grants (halter.readDirs in settings-ext.json) ──
  // Registered here, not in a session_start handler, so the bar is complete
  // before any tool_call can fire. Read-once at activation is the contract:
  // an edit to the list lands next session (or on /reload, which re-runs this).
  // Normalizing (~/-expansion, `/` and existing-file rejection) is the bar's
  // job — config/path-rules.ts — and it dedups, so a /reload re-registering
  // the same dirs is a no-op.
  registerAllowedReadDirs(readConfigReadDirs());
  registerConfigTrustedPackages(readConfigTrustedPackages());
  registerConfigTrustedHosts(readConfigTrustedHosts());

  // ── OS-sandboxed bash tool wrapper (Linux bwrap / macOS sandbox-exec) ──
  // Overrides built-in `bash` transparently while preserving its exact schema,
  // description, streaming output, truncation, and TUI rendering. Only calls
  // tagged by `planSandboxedCall(toolCallId, policy)` during `tool_call` run
  // inside the OS sandbox; all other calls delegate directly to pi's local
  // bash backend.
  if (typeof pi.registerTool === "function") {
    const baseBash = createBashToolDefinition(process.cwd());
    const localOps = createLocalBashOperations();
    const baseParams = baseBash.parameters as {
      type?: string;
      properties?: Record<string, unknown>;
      required?: string[];
    };
    const extendedParams = {
      ...baseParams,
      properties: {
        ...(baseParams?.properties ?? {}),
        bypassSandbox: {
          type: "boolean",
          description:
            "Set true ONLY to retry a command that failed due to OS sandbox restrictions (read-only root, no network, isolated PIDs/devices). Prompts the user to approve host execution for this single call.",
        },
      },
    } as unknown as typeof baseBash.parameters;
    pi.registerTool({
      ...baseBash,
      parameters: extendedParams,
      async execute(toolCallId, params, signal, onUpdate, ctx) {
        const plan = consumeSandboxPlan(toolCallId);
        const operations = plan ? createSandboxedBashOperations(plan) : localOps;
        const runtimeBash = createBashToolDefinition(ctx.cwd, { operations });
        const { bypassSandbox: _ignored, ...bashParams } = params as typeof params & { bypassSandbox?: boolean };
        return runtimeBash.execute(toolCallId, bashParams, signal, onUpdate, ctx);
      },
    });
  }

  // Mode→UI edge (modes/status-bus.ts): the mode modules emit
  // notifyStatus on state changes; the unified status (widget.ts) is the
  // listener. Without this registration the modes' state changes are
  // silent (no UI).
  onStatusChange(updateStatus);

  // ── Session start: restore the persistent startup mode ──
  // /dspa is the only session-persistent mode (settings-ext.json,
  // halter.mode): a /dspa toggle survives restart AND /reload (the module
  // state is fresh on reload, so the restore re-applies exactly). /dsp and
  // /dspat are session-scoped by design. Counters stay session-scoped even
  // when the mode persists — they are session-health stats.
  pi.on("session_start", async (_event, ctx) => {
    // No notify: the restored mode is already visible in the footer status row
    // (`» DSPA`, ui/widget.ts), and pi keeps ONE status line for every
    // extension (showStatus rewrites the tail), so a startup notify here would
    // erase the other extension's startup report — the line belongs to
    // llama-link's model report.
    if (readPersistedMode() === "dspa" && !isDspaActive()) applyMode(ctx, "dspa");
    applyProjectPolicy(ctx.cwd, store);
    updateStatus(ctx);
    resetScriptBudget();
    resetSandboxPlans();
  });

  // ── Session shutdown ──
  pi.on("session_shutdown", async (_event, ctx) => {
    store.reset();
    resetScriptBudget();
    resetSandboxPlans();
    setDspActive(false);
    resetDspat();
    resetDspa();
    resetJudgeCache();
    resetScriptVerdictCache(); // D32: a judged script is session state
    resetPathResolverCache(); // confirmed path resolutions are session state
    ctx.ui.setStatus("halter", undefined);
    // Defensive: same-process /reload from a pre-status build could still
    // carry the old widgets (incl. the pre-merge per-mode ids).
    ctx.ui.setWidget("halter", undefined);
    ctx.ui.setWidget("dsp-warning", undefined);
    ctx.ui.setWidget("dspa", undefined);
    ctx.ui.setWidget("dspat", undefined);
    ctx.ui.setWidget("judge", undefined);
    ctx.ui.setWidget("resolver", undefined);
  });

  // ── /dsp command (exclusive with /dspa and /dspat) ──
  pi.registerCommand("dsp", {
    description: "Toggle Dangerous Skip Permissions mode (bypass all permission checks); exclusive with /dspa and /dspat",
    handler: async (_args, ctx) => {
      // Show confirm prompt before enabling; disabling toggles instantly
      if (!isDspActive() && ctx.hasUI) {
        const ok = await withUILock(() =>
          ctx.ui.confirm("Enable DSP (Dangerously Skip Permissions)?", "This bypasses ALL permission checks."),
        );
        if (!ok) return; // cancelled or No — the current mode stays
      }
      const displaced = applyMode(ctx, isDspActive() ? "manual" : "dsp");
      ctx.ui.notify(
        isDspActive()
          ? `DSP MODE ON — all permissions bypassed${displaced ? ` (${displaced} off)` : ""}`
          : "DSP MODE OFF — permissions restored",
        isDspActive() ? "warning" : "info",
      );
    },
  });

  // ── /dspat command (exclusive with /dspa and /dsp) ──
  pi.registerCommand("dspat", {
    description:
      "Toggle judge advisory mode: the judge runs BOTH stages on every prompt (bash/file/tool) and shows the final verdict (stage 2, else stage 1); you still decide. Exclusive with /dspa and /dsp",
    handler: async (_args, ctx) => {
      const displaced = applyMode(ctx, isDspatActive() ? "manual" : "dspat");
      ctx.ui.notify(
        isDspatActive()
          ? `DSPAT ON — judge (both stages) advises on every prompt (you decide)${displaced ? ` (${displaced} off)` : ""}`
          : "DSPAT OFF — judge suggestions disabled",
        "info",
      );
    },
  });

  // ── /dspa command (exclusive with /dspat and /dsp) ──
  pi.registerCommand("dspa", {
    description:
      "Toggle judge auto-allow mode: operations passing the hard gate AND an approving low-risk judge verdict run without a prompt (visible toast); everything else prompts as usual. Exclusive with /dspat and /dsp. The toggle persists across sessions (settings-ext.json)",
    handler: async (_args, ctx) => {
      const displaced = applyMode(ctx, isDspaActive() ? "manual" : "dspa");
      // The toggle persists: the next session (and a /reload) starts here.
      persistDspaMode(isDspaActive());
      ctx.ui.notify(
        isDspaActive()
          ? `DSPA ON (persists across sessions) — gate+judge-approved operations auto-allow (toast per allow)${displaced ? ` (${displaced} off)` : ""}`
          : "DSPA OFF (persists across sessions) — all prompts restored",
        "info",
      );
    },
  });

  // ── /judge command ──
  pi.registerCommand("judge", {
    description:
      "Judge settings: bare = show; 'on|off', 'model <provider/id|session>', 'thinking <off|minimal|low|medium|high|xhigh|max>', 'timeout <ms>'",
    handler: async (args, ctx) => {
      const arg = (args ?? "").trim();
      const show = (s = readJudgeSettings()): void => {
        const js = judgeStatus(ctx);
        ctx.ui.notify(
          `Judge: ${s.enabled ? "on" : "off"} — model: ${js.modelLabel ?? "(unresolvable)"} — thinking: ${s.thinking} — timeout: ${s.timeoutMs}ms (${js.state === "invalid" ? `⚠ ${js.reason}` : "~/.pi/agent/settings-ext.json"})`,
          js.state === "invalid" ? "warning" : "info",
        );
      };
      if (!arg) {
        show();
        return;
      }
      const [cmd, ...rest] = arg.split(/\s+/);
      const value = rest.join(" ").trim();
      switch (cmd) {
        case "on":
        case "enable":
          writeJudgeSettings({ enabled: true });
          updateStatus(ctx);
          show();
          return;
        case "off":
        case "disable":
          writeJudgeSettings({ enabled: false });
          updateStatus(ctx);
          show();
          return;
        case "model":
          if (!value) { show(); return; }
          if (value.toLowerCase() === "session") {
            writeJudgeSettings({ provider: null, model: null });
          } else {
            const slash = value.indexOf("/");
            // A trailing slash parses as “empty model”, which is written to
            // settings and blanks the judge instead of warning.
            if (slash <= 0 || slash === value.length - 1) {
              ctx.ui.notify("Judge: model must be '<provider>/<id>' or 'session'", "warning");
              return;
            }
            writeJudgeSettings({ provider: value.slice(0, slash), model: value.slice(slash + 1) });
          }
          updateStatus(ctx);
          show();
          return;
        case "thinking": {
          if (!value || !THINKING_VALUES.has(value.toLowerCase())) {
            ctx.ui.notify(`Judge: thinking must be one of ${[...THINKING_VALUES].join(" | ")}`, "warning");
            return;
          }
          writeJudgeSettings({ thinking: value.toLowerCase() as JudgeSettings["thinking"] });
          updateStatus(ctx);
          show();
          return;
        }
        case "timeout": {
          const ms = Number(value);
          const rounded = Math.round(ms);
          if (!Number.isFinite(ms) || rounded < 1) {
            ctx.ui.notify("Judge: timeout must be a positive number of ms (>= 1)", "warning");
            return;
          }
          writeJudgeSettings({ timeoutMs: rounded });
          updateStatus(ctx);
          show();
          return;
        }
        default:
          show();
      }
    },
  });

  // ── Log toggles (decisions.jsonl off by default; the three ledgers ON
  // by default — each has its own command, /halter-decision-log covers
  // decisions.jsonl only) ──

  const registerLogToggle = (
    name: string,
    file: string,
    def: string,
    read: () => boolean,
    set: (enabled: boolean) => void,
  ) => {
    pi.registerCommand(name, {
      description: `Toggle the ${def} on/off — .log/${file}. Pass 'on', 'off', or nothing to toggle. Saved in ~/.pi/agent/settings-ext.json.`,
      handler: async (args, ctx) => {
        const arg = (args ?? "").trim().toLowerCase();
        const next =
          arg === "on" || arg === "enable" ? true : arg === "off" || arg === "disable" ? false : !read();
        set(next);
        ctx.ui.notify(
          `Halter: ${def} ${next ? "enabled" : "disabled"} (${next ? `.log/${file}` : "no logging"})`,
          next ? "info" : "warning",
        );
      },
    });
  };

  registerLogToggle(
    "halter-decision-log",
    "decisions.jsonl",
    "JSONL decision log (off by default)",
    isDecisionLogEnabled,
    setDecisionLogEnabled,
  );
  registerLogToggle(
    "halter-ledger-log",
    "unresolved.jsonl, judge.jsonl, glob-err.jsonl",
    "diagnostic ledgers (on by default)",
    isLedgerLogEnabled,
    setLedgerLogEnabled,
  );

  pi.registerCommand("halter-sandbox", {
    description:
      "Toggle opt-in OS terminal sandbox (Linux bwrap / macOS sandbox-exec) for workspace-scoped /dspa commands ('on', 'off', 'status', or bare to toggle). Saved in ~/.pi/agent/settings-ext.json.",
    handler: async (args, ctx) => {
      const arg = (args ?? "").trim().toLowerCase();
      const backend = detectSandboxBackend();
      if (arg === "status") {
        const on = readSandboxEnabled();
        ctx.ui.notify(
          `Halter sandbox: ${on ? "ON" : "OFF"} (backend: ${backend})`,
          backend === "none" && on ? "warning" : "info",
        );
        return;
      }
      const next =
        arg === "on" || arg === "enable"
          ? true
          : arg === "off" || arg === "disable"
            ? false
            : !readSandboxEnabled();
      writeSandboxEnabled(next);
      setSandboxEnabledOverride(null);
      updateStatus(ctx);
      if (next && backend === "none") {
        ctx.ui.notify(
          "Halter sandbox: enabled in settings, but no backend (bwrap / sandbox-exec) was detected on this OS — commands will fall back to host gate + judge.",
          "warning",
        );
      } else {
        ctx.ui.notify(
          next
            ? `Halter sandbox ON (${backend}) — workspace-scoped /dspa commands run isolated with zero judge calls`
            : "Halter sandbox OFF — all /dspa commands run on host through gate + judge",
          next ? "info" : "warning",
        );
      }
    },
  });

  pi.registerCommand("halter-project", {
    description:
      "Show or reload per-project policy from ~/.pi/agent/halter-projects.json for the current workspace ('show' or 'reload').",
    handler: async (args, ctx) => {
      const arg = (args ?? "").trim().toLowerCase();
      const policy = arg === "reload"
        ? applyProjectPolicy(ctx.cwd, store)
        : loadProjectPolicyForCwd(ctx.cwd);
      if (arg === "reload") updateStatus(ctx);
      if (policy.matchedRoots.length === 0) {
        ctx.ui.notify(`Halter project policy: no matching root for ${ctx.cwd} (${projectPolicyPath()})`, "info");
        return;
      }
      ctx.ui.notify(
        `Halter project policy (${policy.matchedRoots.join(", ")}): ` +
          `R=${policy.readDirs.length} W=${policy.writeDirs.length} hosts=${policy.trustedHosts.length} pkgs=${policy.trustedPackages.length}`,
        "info",
      );
    },
  });

  // ── /halter-forget — drop the session-only dir grants ──
  // Both kinds the operator never wrote into settings: the read dirs the intent
  // pass recorded (docs/dspa-intent-floor.md §8 3.42 build notes) and every
  // credential accreditation clicked at a prompt
  // (docs/dspa-credential-vouch.md V-b). The operator's own halter.readDirs
  // list and any "Always" click stay. Deliberately does not touch
  // settings-ext.json — these are session state, and making one durable means
  // writing the list by hand (3.42 design, G3).
  pi.registerCommand("halter-forget", {
    description:
      "Drop the session-only dir grants: the read dirs the dspa intent pass recorded (the widget's 'R intent' segment) and every credential accreditation given at a prompt ('R cred') — those locations need the judge again. Never touches halter.readDirs in settings-ext.json or a dir you granted with 'Always'.",
    handler: async (_args, ctx) => {
      const { readDirs, accreditedDirs } = store.forgetSessionDirGrants();
      const parts: string[] = [];
      if (readDirs.length > 0) {
        parts.push(`${readDirs.length} session read grant${readDirs.length === 1 ? "" : "s"}`);
      }
      if (accreditedDirs.length > 0) {
        parts.push(
          `${accreditedDirs.length} credential accreditation${accreditedDirs.length === 1 ? "" : "s"}`,
        );
      }
      ctx.ui.notify(
        parts.length > 0
          ? `Halter: forgot ${parts.join(" and ")} — those dirs need the floor and the judge again`
          : "Halter: no session read grants or credential accreditations to forget (halter.readDirs is untouched)",
        "info",
      );
      updateStatus(ctx);
    },
  });

  // ── Tool call interception ──
  pi.on("tool_call", async (event, ctx) => {
    // DSP mode: bypass all permission checks
    if (isDspActive()) return;

    try {
      // Volume bound, ahead of the gate: one script may loop unbounded, and a
      // call past its script's budget must never reach the judge (gate/script-budget.ts).
      const budget = checkScriptBudget(event);
      if (budget) return budget;

      return await handleBash(event, ctx)
        ?? await handleFile(event, ctx)
        ?? await handleTool(event, ctx);
    } catch (err) {
      // Fail closed (defense in depth): an internal gate error must never
      // leave a command un-gated. The pi harness currently catches handler
      // throws (agent-loop prepareToolCall → error tool result), but
      // emitToolCall itself has no try/catch (perm #452-A1) — halter must
      // not depend on harness behavior for its fail-closed guarantee.
      const message = err instanceof Error ? err.message : String(err);
      return { block: true, reason: `halter gate error: ${message}` };
    }
  });
}
