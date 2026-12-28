import type { PathConfig } from "./settingsModel";

// A named group (including a one-member group), IP, or explicit policy
// belongs to the advanced editor. Only the public-key shorthand is simple.
export function selectedExit(paths: PathConfig[]): string {
  const rules = paths.filter((path) => path.to === "internet");
  if (!rules.length) return "";
  const [rule] = rules;
  const gateway = rule.gateway;
  if (
    rules.length === 1 &&
    !rule.mode &&
    !rule.strict &&
    !rule.layers?.length &&
    typeof gateway === "string" &&
    /^[A-Za-z0-9+/]{43}=$/.test(gateway)
  )
    return gateway;
  return "custom";
}

export function withExit(paths: PathConfig[], key: string): PathConfig[] {
  const result = paths.filter((path) => path.to !== "internet");
  if (key) result.push({ to: "internet", gateway: key });
  return result;
}
