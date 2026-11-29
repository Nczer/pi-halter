/**
 * risk-classes.ts — which risk reasons are SHAPES the judge may rule on (D35).
 *
 * The floor's `dangerous` stop (`gate/dspa-gate.ts`, the rm branch) fires when a
 * bounded rm shares its command with another risky reason. Measured on
 * `.log/decisions.jsonl` (2944 rows, 140 prompts): 19 prompts were that stop, and
 * every one of them went on to run the judge pair anyway (advisory), which approved
 * all 19 — the floor interrupted, the verdict agreed the command was fine (D16/D22).
 * D35 narrows that one case: when the reasons surviving the rm carve-out's own
 * exemptions are all SHAPES — script execution, archive operations, remote file
 * transfer, link creation, process termination — the stop does not fire, and the
 * judge cascade that was already running decides. `deny`, `defer` and a failed call
 * still reach the operator.
 *
 * The classification keys on the reason TEXT, the same coupling the carve-out's own
 * exemption family uses in the gate (`RM_RISK_REASON_RE` & friends): a reason string
 * is the only identity a risk flag has once analysis leaves the evaluator. It is a
 * fail-CLOSED allowlist — a reason this file never heard of is not a shape, so a new
 * evaluator reason keeps the stop. `test/risk-classes.test.ts` drives the real
 * evaluators over a corpus and asserts every reason they emit is either a released
 * shape or a named non-shape, which is where coverage ends: an unemitted reason
 * string is unclassified, and unclassified means stopped.
 *
 * What may never be released here (operator, 2026-11-29): **mass deletion** in any
 * of its forms, and everything that is not a shape — an irreversible bar, a
 * location, a scope, a remote resource teardown, a fetch-and-run. Those keep the
 * floor even next to an approved shape.
 */

/** Strip the leading `[Tool]` / `[System]` / `[Pipeline/Tool]` category tags
 *  (segment-analysis) — but never an `[Absolute]` one: that tag IS the bar, and
 *  the gate reads it (see ABSOLUTE_RE). */
function stripTags(reason: string): string {
  let text = reason;
  for (;;) {
    const tag = /^\[([^\]]+)\]\s*/.exec(text);
    if (!tag || /(?:^|\/)Absolute$/.test(tag[1])) break;
    text = text.slice(tag[0].length);
  }
  return text.trim();
}

/** An irreversible bar. The tag survives every re-tagging (see segment-analysis),
 *  and the gate's `absoluteBarHits` stops it — a shape release must not outrank it. */
const ABSOLUTE_RE = /^\[(?:[A-Za-z/]+\/)?Absolute\]/;

/** Mass deletion, in every form the evaluators can mint it (system-evaluator's
 *  counts, its tree/home targets, `aws s3 rm --recursive`). Excluded from the
 *  release by the operator: blast radius is the human's call, not the judge's. */
const MASS_DELETE_RE = /\((?:mass deletion|bulk deletion|entire (?:tree|home) deleted)\)$/;

export interface ShapeClass {
  /** Stable name for tests, docs and the stop sentence. */
  readonly cls: string;
  readonly re: RegExp;
  /** May the judge rule on this shape (D35)? */
  readonly releasable: boolean;
}

/** Ordered: the never-releasable families first, so a reason that could read as
 *  both a shape and a bar/deletion is decided by the stricter entry. */
const SHAPE_RULES: readonly ShapeClass[] = [
  // --- never released: blast radius, bars, scope (named so the audit test sees
  //     "considered and kept" rather than "never looked at") ---
  { cls: "mass-delete", re: MASS_DELETE_RE, releasable: false },
  { cls: "absolute-bar", re: ABSOLUTE_RE, releasable: false },
  // git forms that destroy pre-existing work — the same judgement `git clean` and
  // `git reset --hard` carry on the absolute bars. My conservative call, kept
  // despite the ledger's 2 rows: the judge has no copy of what was discarded.
  { cls: "git-discard", re: /^git (?:checkout \(discards|clean\b|reset --hard|filter-branch)/, releasable: false },
  // A git command pointed at a repo outside the working set is a LOCATION finding.
  { cls: "git-location", re: /^git location outside the working set/, releasable: false },
  // Fetch-and-run: the payload comes from the network, so the judge sees a body it
  // cannot attribute. (`[Tool] uv …` was 1 of the 19 ledger prompts.)
  { cls: "fetch-run", re: /^(?:uv \(python package manager\)|yarn\/cargo\/go \(package manager\/build tool\)|curl\/wget \| interpreter \(download & execute remote code\)|curl\/wget piped \(possible remote code execution\))$/, releasable: false },
  // Remote state the operator's grants do not cover.
  { cls: "remote-teardown", re: /^(?:kubectl delete \(resource deletion\)|gcloud delete \(resource deletion\)|terraform destroy \(infrastructure teardown\)|ssh \(remote command execution\))$/, releasable: false },
  // Device, filesystem and machine state: nothing here is a shape the judge can
  // scope, and most of it already sits on the absolute bars.
  { cls: "device", re: /^(?:diskutil|hdiutil|parted|sgdisk|wipefs|cryptsetup|lvcreate|vgcreate|pvcreate|newfs_|mkfs|dd)\b|full filesystem scan/, releasable: false },
  { cls: "power", re: /system power/, releasable: false },
  { cls: "arbitrary-code", re: /^(?:eval \(arbitrary code execution\)|pipe to a shell \(possible remote code execution\))$/, releasable: false },
  // A bare outbound fetch (not the fetch-and-run pair above): egress is decided
  // by its own bar, and this reason is not a shape to release next to an rm.
  { cls: "network", re: /^curl\/wget \(network access\)$/, releasable: false },
  { cls: "privilege", re: /^sudo \(privilege escalation\)$/, releasable: false },
  // In-place editors and "runs a command per file" walkers: the damage is not a
  // location the parser mints, so nothing downstream bounds it.
  { cls: "in-place-edit", re: /^(?:sed -i \(|sort -o\/--output \(|awk -i inplace \(|awk -f \(|sed -f \()/, releasable: false },
  { cls: "exec-walk", re: / with write operation$/, releasable: false },
  // Permission and service state, long-lived processes, file-copy verbs.
  { cls: "perm-service", re: /^(?:chmod -R \(|chown -R \(|crontab \(|systemctl stop\/disable \()/, releasable: false },
  { cls: "session-mgmt", re: /^(?:nohup \(|screen \(|tmux \S+ \()/, releasable: false },
  { cls: "file-modifier", re: /^(?:install \(copy and set permissions\)|patch \(file patching\))/, releasable: false },
  // rm's OWN footprint and the shell's chaining verbs: the gate exempts these
  // before this table runs (`RM_RISK_REASON_RE`, `RM_LOCATION_REASON_RE`), so
  // they are named here for the audit, not because the release sees them.
  { cls: "write-footprint", re: /^(?:tee \(file writing\)|forced delete \(-f\)|recursive delete \(-r\/-R\)|\S+ --force\/-f \(can overwrite files\)|\S+ wrapper running write operation|pipe operator \(chained commands\)|shell (?:input|output) redirection(?: \(can overwrite files\))?)$/, releasable: false },
  // --- released shapes: measured in this ledger, so their effect is not a guess ---
  { cls: "script-exec", re: /^\S+ \(script execution\)$/, releasable: true },
  { cls: "archive", re: /^tar\/zip\/unzip\/gzip\/gunzip \(archive operations\)$/, releasable: true },
  { cls: "transfer", re: /^\S+ \(remote file transfer\)$/, releasable: true },
  { cls: "link", re: /^ln \(link creation\)$/, releasable: true },
  { cls: "process-term", re: /^\S+ \(process termination\)$/, releasable: true },
];

/** Classify a raw analysis reason. `null` means this file has never seen it —
 *  the caller must treat that as not-a-shape (fail closed). */
export function classifyShape(reason: string): ShapeClass | null {
  const text = stripTags(reason);
  return SHAPE_RULES.find((r) => r.re.test(text)) ?? null;
}

/** True when this reason is a shape the judge may rule on (D35). Unknown text,
 *  an absolute bar, and every non-shape family are all false. */
export function judgeReleasableShape(reason: string): boolean {
  return classifyShape(reason)?.releasable === true;
}

/** Name the released shape of a reason, for a caller that wants to report it. */
export function releasableShapeClass(reason: string): string | null {
  const hit = classifyShape(reason);
  return hit?.releasable ? hit.cls : null;
}
