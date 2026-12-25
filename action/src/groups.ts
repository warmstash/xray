export type TelemetryLevel = "minimal" | "lite" | "standard" | "deep";

export type CollectorGroup =
  | "system"
  | "placement"
  | "github"
  | "processes"
  | "network"
  | "workspace"
  | "tools";

const ALL_GROUPS_ORDERED: readonly CollectorGroup[] = [
  "system",
  "placement",
  "github",
  "processes",
  "network",
  "workspace",
  "tools",
];

const GROUP_SET = new Set<string>(ALL_GROUPS_ORDERED);

export function presetGroups(level: TelemetryLevel): CollectorGroup[] {
  switch (level) {
    case "minimal":
      return ["system"];
    case "lite":
      return ["system", "placement", "github"];
    case "standard":
      return [
        "system",
        "placement",
        "github",
        "processes",
        "network",
        "workspace",
      ];
    case "deep":
      return [...ALL_GROUPS_ORDERED];
  }
}

function parseGroupToken(raw: string): CollectorGroup | null {
  const norm = raw.trim().toLowerCase().replace(/-/g, "_");
  return GROUP_SET.has(norm) ? (norm as CollectorGroup) : null;
}

/**
 * Resolves effective collector groups from a preset and optional `collect` spec.
 * Accepts either all delta tokens (`+tools,-workspace`) applied onto `level`, or
 * all bare group names (`system,placement,github`). Always retains `"system"`.
 * On invalid tokens, invokes `onInvalid` (if provided) and fails open to `presetGroups(level)`.
 */
export function resolveCollectorGroups(
  level: TelemetryLevel,
  collectSpec?: string,
  onInvalid?: (msg: string) => void,
): CollectorGroup[] {
  const trimmed = (collectSpec ?? "").trim();
  if (!trimmed) {
    return presetGroups(level);
  }
  const tokens = trimmed
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length === 0) {
    return presetGroups(level);
  }

  let hasDelta = false;
  let hasBare = false;
  for (const tok of tokens) {
    if (tok.startsWith("+") || tok.startsWith("-")) {
      hasDelta = true;
    } else {
      hasBare = true;
    }
  }
  if (hasDelta && hasBare) {
    onInvalid?.(
      `xray: ignoring invalid collect spec "${trimmed}" (cannot mix +/- deltas with bare group names)`,
    );
    return presetGroups(level);
  }

  const enabled = new Set<CollectorGroup>(
    hasDelta ? presetGroups(level) : ["system"],
  );
  for (const tok of tokens) {
    if (hasDelta) {
      const adding = tok.startsWith("+");
      const name = tok.slice(1);
      const group = parseGroupToken(name);
      if (!group) {
        onInvalid?.(
          `xray: ignoring invalid collect spec "${trimmed}" (unknown group "${name}")`,
        );
        return presetGroups(level);
      }
      if (adding) {
        enabled.add(group);
      } else if (group !== "system") {
        enabled.delete(group);
      }
    } else {
      const group = parseGroupToken(tok);
      if (!group) {
        onInvalid?.(
          `xray: ignoring invalid collect spec "${trimmed}" (unknown group "${tok}")`,
        );
        return presetGroups(level);
      }
      enabled.add(group);
    }
  }
  enabled.add("system");
  return ALL_GROUPS_ORDERED.filter((g) => enabled.has(g));
}
