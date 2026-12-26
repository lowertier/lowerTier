import type { Doc } from "./api";

export const REDACTED = "[REDACTED]";
export const ROUTING_PATHS = new Set([
  "path", "group", "relay.policy", "relay.use_relays", "relay.transit",
  "relay.probe_budget_bps", "routes.serve_exit", "routes.manual",
  "export", "delegate", "address.accept_delegated",
  "proxy.system_forward", "nat.p2p", "limits.max_direct_peers",
]);

export type Changes = Record<string, unknown>;
export type SecretSource = "value" | "file" | "automatic";

/** Quoted dotted keys preserve each update path, including children of opaque tables. */
export function optionPatch(changes: Changes): Doc {
  const paths = Object.keys(changes);
  for (const [index, path] of paths.entries()) {
    if (paths.slice(0, index).some((other) => path.startsWith(`${other}.`) || other.startsWith(`${path}.`))) {
      throw new Error(`Overlapping settings: ${path}. Apply one editor at a time.`);
    }
  }
  const set = Object.fromEntries(Object.entries(changes).filter(([, value]) => value !== null));
  const clear = paths.filter((path) => changes[path] === null);
  return { stage: true, ...(Object.keys(set).length ? { set } : {}), ...(clear.length ? { clear } : {}) };
}

export function secretSource(value: unknown, file: unknown): SecretSource {
  return file != null ? "file" : value != null ? "value" : "automatic";
}

export function secretChanges(path: string, source: SecretSource, value = ""): Changes {
  return {
    [path]: source === "value" ? value : null,
    [`${path}_file`]: source === "file" ? value : null,
    ...(path === "identity.private_key" ? { "identity.public_key": null } : {}),
  };
}

/** A replacement bundle supplies its own identity. The explicit root pin stays in place. */
export function credentialChanges(value: string): Changes {
  return {
    "network.credential": value,
    "network.secret": null,
    "network.secret_file": null,
    "identity.private_key": null,
    "identity.private_key_file": null,
    "identity.public_key": null,
  };
}

export interface GuiRule {
  cidr: string;
  requireKey: boolean;
  overlayDefault?: boolean;
}

export function overlaySubnet(address?: string): string | undefined {
  const match = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(address ?? "");
  if (!match) return undefined;
  const octets = match.slice(1, 5).map(Number);
  const prefix = Number(match[5]);
  if (octets.some((part) => part > 255) || prefix > 32) return undefined;
  const ip = octets.reduce((bits, part) => (bits << 8) | part, 0) >>> 0;
  const network = (ip & (prefix === 0 ? 0 : 0xffffffff << (32 - prefix))) >>> 0;
  return `${[24, 16, 8, 0].map((shift) => (network >>> shift) & 255).join(".")}/${prefix}`;
}

export function guiRules(allow?: string[], open: string[] = []): GuiRule[] {
  const rules: GuiRule[] = allow == null ? [{ cidr: "", requireKey: true, overlayDefault: true }] : [];
  for (const cidr of new Set([...(allow ?? []), ...open])) rules.push({ cidr, requireKey: !open.includes(cidr) });
  return rules;
}

export function guiChanges(rules: GuiRule[], subnet?: string): Changes {
  const normalized = new Map<string, boolean>();
  let defaultOverlay = false;
  for (const rule of rules) {
    if (rule.overlayDefault && rule.requireKey) {
      defaultOverlay = true;
      continue;
    }
    const cidr = rule.overlayDefault ? subnet : rule.cidr.trim();
    if (!cidr) throw new Error("Enter a source CIDR. Wait for the overlay address before changing its default rule.");
    if (normalized.has(cidr)) throw new Error(`Duplicate source CIDR: ${cidr}.`);
    normalized.set(cidr, rule.requireKey);
  }
  const keyed = [...normalized].some(([, requireKey]) => requireKey);
  if (defaultOverlay && keyed) {
    if (!subnet) throw new Error("Wait for the overlay address before adding source rules that require a key.");
    if (!normalized.has(subnet)) normalized.set(subnet, true);
  }
  return {
    "gui.allow": defaultOverlay && !keyed ? null : [...normalized.keys()],
    "gui.open": [...normalized].filter(([, requireKey]) => !requireKey).map(([cidr]) => cidr),
  };
}

export type PathMode = "parallel" | "flow" | "failover";

export interface DetailedStageConfig {
  nodes: string[];
  mode?: string;
  weights?: number[];
}

export type PathStageConfig = string | string[] | DetailedStageConfig;

export interface GroupConfig {
  name: string;
  nodes: string[];
  mode?: string;
  weights?: number[];
}

export interface PathConfig {
  to: string;
  mode?: string;
  layers?: PathStageConfig[];
  gateway?: PathStageConfig;
  strict?: boolean;
}

export function stageNodes(stage?: PathStageConfig): string[] {
  if (!stage) return [];
  if (typeof stage === "string") return stage ? [stage] : [];
  if (Array.isArray(stage)) return stage.filter(Boolean);
  return (stage.nodes ?? []).filter(Boolean);
}

export function stageMode(stage?: PathStageConfig): string | undefined {
  if (!stage || typeof stage === "string" || Array.isArray(stage)) return undefined;
  return stage.mode || undefined;
}

export function cloneStage(stage: PathStageConfig): PathStageConfig {
  if (typeof stage === "string") return stage;
  if (Array.isArray(stage)) return [...stage];
  return {
    nodes: [...(stage.nodes ?? [])],
    ...(stage.mode ? { mode: stage.mode } : {}),
    ...(stage.weights ? { weights: [...stage.weights] } : {}),
  };
}

export function stageFromNodes(nodes: string[], preserve?: PathStageConfig): PathStageConfig | undefined {
  const cleaned = nodes.map((item) => item.trim()).filter(Boolean);
  if (!cleaned.length) return undefined;
  if (preserve && typeof preserve === "object" && !Array.isArray(preserve)) {
    const oldNodes = preserve.nodes ?? [];
    const weights = preserve.weights?.length
      ? cleaned.map((node) => {
          const oldIdx = oldNodes.indexOf(node);
          return oldIdx >= 0 ? (preserve.weights![oldIdx] ?? 1) : 1;
        })
      : undefined;
    const hasCustomMode = Boolean(preserve.mode && preserve.mode !== "parallel");
    const hasCustomWeights = Boolean(weights?.some((w) => w !== 1));
    if (hasCustomMode || hasCustomWeights) {
      return {
        nodes: cleaned,
        ...(preserve.mode ? { mode: preserve.mode } : {}),
        ...(hasCustomWeights && weights ? { weights } : {}),
      };
    }
  }
  return cleaned.length === 1 ? cleaned[0] : cleaned;
}

export function tidyStage(stage?: PathStageConfig): PathStageConfig | undefined {
  if (!stage) return undefined;
  if (typeof stage === "string") return stage.trim() || undefined;
  if (Array.isArray(stage)) {
    const nodes = stage.map((item) => item.trim()).filter(Boolean);
    if (!nodes.length) return undefined;
    return nodes.length === 1 ? nodes[0] : nodes;
  }
  const nodes = (stage.nodes ?? []).map((item) => item.trim()).filter(Boolean);
  if (!nodes.length) return undefined;
  const mode = stage.mode && stage.mode !== "parallel" ? stage.mode : undefined;
  const weights =
    (stage.mode ?? "parallel") !== "failover" &&
    stage.weights?.length === nodes.length &&
    stage.weights.some((weight) => weight !== 1)
      ? [...stage.weights]
      : undefined;
  if (!mode && !weights) return nodes.length === 1 ? nodes[0] : nodes;
  return { nodes, ...(mode ? { mode } : {}), ...(weights ? { weights } : {}) };
}

export function tidyGroup(group: GroupConfig): GroupConfig {
  const nodes = (group.nodes ?? []).map((item) => item.trim()).filter(Boolean);
  const out: GroupConfig = { name: group.name, nodes };
  if (group.mode && group.mode !== "parallel") out.mode = group.mode;
  if (
    (group.mode ?? "parallel") !== "failover" &&
    group.weights?.length === nodes.length &&
    group.weights.some((weight) => weight !== 1)
  ) {
    out.weights = [...group.weights];
  }
  return out;
}

export function tidyPath(path: PathConfig): PathConfig {
  const out: PathConfig = { to: path.to };
  if (path.mode && path.mode !== "parallel") out.mode = path.mode;
  const layers = (path.layers ?? []).map(tidyStage).filter((stage): stage is PathStageConfig => stage !== undefined);
  if (layers.length) out.layers = layers;
  const gateway = tidyStage(path.gateway);
  if (gateway !== undefined) out.gateway = gateway;
  if (path.strict) out.strict = true;
  return out;
}

function renameInStage(stage: PathStageConfig, previous: string, next: string): PathStageConfig {
  const rename = (reference: string) => (reference === previous ? next : reference);
  if (typeof stage === "string") return rename(stage);
  if (Array.isArray(stage)) return stage.map(rename);
  return {
    ...stage,
    nodes: stage.nodes.map(rename),
    ...(stage.weights ? { weights: [...stage.weights] } : {}),
  };
}

export function renameGroupInPath(path: PathConfig, previous: string, next: string): PathConfig {
  return {
    ...path,
    layers: path.layers?.map((stage) => renameInStage(stage, previous, next)),
    gateway: path.gateway ? renameInStage(path.gateway, previous, next) : undefined,
  };
}

export function pathUsesGroup(path: PathConfig, groupName: string): boolean {
  const inLayers = (path.layers ?? []).some((stage) => stageNodes(stage).includes(groupName));
  return inLayers || stageNodes(path.gateway).includes(groupName);
}

export interface ParsedCidr {
  family: "ipv4" | "ipv6";
  bits: bigint;
  network: bigint;
  prefix: number;
  maxBits: 32 | 128;
}

export function parseIpv4Address(text: string): bigint | null {
  const parts = text.trim().split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (num < 0 || num > 255) return null;
    value = (value << 8n) | BigInt(num);
  }
  return value;
}

export function formatIpv4Address(bits: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => Number((bits >> shift) & 255n)).join(".");
}

export function parseIpv6Address(text: string): bigint | null {
  const trimmed = text.trim().toLowerCase();
  if (!trimmed || trimmed.includes(":::") || !/^[0-9a-f:.]+$/.test(trimmed)) return null;
  const halves = trimmed.split("::");
  if (halves.length > 2) return null;
  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const groups: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Address(token);
        if (v4 === null) return null;
        groups.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        groups.push(parseInt(token, 16));
      }
    }
    return groups;
  };
  const left = parsePart(halves[0]);
  if (!left) return null;
  let full: number[];
  if (halves.length === 2) {
    const right = parsePart(halves[1]);
    if (!right) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    full = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    full = left;
  }
  let bits = 0n;
  for (const group of full) bits = (bits << 16n) | BigInt(group);
  return bits;
}

export function formatIpv6Address(bits: bigint): string {
  const groups: number[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(Number((bits >> shift) & 0xffffn));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen >= 2) {
    const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
    const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
    return `${left}::${right}`;
  }
  return groups.map((g) => g.toString(16)).join(":");
}

export function parseIpCidr(text: string): ParsedCidr | null {
  const trimmed = text.trim();
  const slash = trimmed.lastIndexOf("/");
  if (slash <= 0 || slash === trimmed.length - 1) return null;
  const addrText = trimmed.slice(0, slash);
  const prefixText = trimmed.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  const v4 = parseIpv4Address(addrText);
  if (v4 !== null) {
    if (prefix < 0 || prefix > 32) return null;
    const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(32 - prefix);
    return { family: "ipv4", bits: v4, network: v4 & mask, prefix, maxBits: 32 };
  }
  const v6 = parseIpv6Address(addrText);
  if (v6 !== null) {
    if (prefix < 0 || prefix > 128) return null;
    const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
    return { family: "ipv6", bits: v6, network: v6 & mask, prefix, maxBits: 128 };
  }
  return null;
}

export function parseIpOrCidr(text: string, defaultPrefix?: number): ParsedCidr | null {
  const trimmed = text.trim();
  if (!trimmed) return null;
  if (trimmed.includes("/")) return parseIpCidr(trimmed);
  const v4 = parseIpv4Address(trimmed);
  if (v4 !== null) return parseIpCidr(`${trimmed}/${defaultPrefix ?? 32}`);
  const v6 = parseIpv6Address(trimmed);
  if (v6 !== null) return parseIpCidr(`${trimmed}/${defaultPrefix ?? 128}`);
  return null;
}

export function cidrContainsCidr(outer: ParsedCidr, inner: ParsedCidr): boolean {
  if (outer.family !== inner.family || inner.prefix < outer.prefix) return false;
  const shift = BigInt(outer.maxBits - outer.prefix);
  const mask = outer.prefix === 0 ? 0n : ((1n << BigInt(outer.prefix)) - 1n) << shift;
  return (inner.network & mask) === outer.network;
}

export function cidrsOverlap(a: ParsedCidr, b: ParsedCidr): boolean {
  return cidrContainsCidr(a, b) || cidrContainsCidr(b, a);
}

export function poolCapacity(cidrText: string, unitPrefixLen?: number): bigint | null {
  const parsed = parseIpCidr(cidrText);
  if (!parsed) return null;
  const unit = unitPrefixLen ?? parsed.maxBits;
  if (unit < parsed.prefix || unit > parsed.maxBits) return null;
  const shift = unit - parsed.prefix;
  const raw = 1n << BigInt(shift);
  if (parsed.family === "ipv4" && unit === 32 && parsed.prefix < 31) return raw > 2n ? raw - 2n : 0n;
  if (parsed.family === "ipv6" && unit === 128 && parsed.prefix < 127) return raw > 1n ? raw - 1n : 0n;
  return raw;
}

/** Suggest the next free IP/prefix inside a delegation pool, skipping boundaries, exclusions, and used entries. */
export function suggestNextPoolSlot(
  poolCidrText: string,
  unitPrefixLen: number | undefined,
  excludeTexts: string[],
  usedTexts: string[],
): string | null {
  const pool = parseIpCidr(poolCidrText);
  if (!pool) return null;
  const unit = unitPrefixLen ?? pool.maxBits;
  if (unit < pool.prefix || unit > pool.maxBits) return null;
  const blocked = [...excludeTexts, ...usedTexts]
    .map((text) => parseIpOrCidr(text))
    .filter((entry): entry is ParsedCidr => entry !== null);
  const hostBits = BigInt(pool.maxBits - unit);
  const step = 1n << hostBits;
  const totalRaw = 1n << BigInt(unit - pool.prefix);
  const limit = totalRaw < 4096n ? totalRaw : 4096n;
  const broadcast = pool.network + ((1n << BigInt(pool.maxBits - pool.prefix)) - 1n);

  for (let i = 0n; i < limit; i++) {
    const start = pool.network + i * step;
    if (pool.family === "ipv4" && unit === 32 && pool.prefix < 31 && (start === pool.network || start === broadcast)) {
      continue;
    }
    if (pool.family === "ipv6" && unit === 128 && pool.prefix < 127 && start === pool.network) {
      continue;
    }
    const candidate: ParsedCidr = {
      family: pool.family,
      bits: start,
      network: start,
      prefix: unit,
      maxBits: pool.maxBits,
    };
    if (blocked.some((entry) => cidrsOverlap(candidate, entry))) continue;
    const formatted = pool.family === "ipv4" ? formatIpv4Address(start) : formatIpv6Address(start);
    return `${formatted}/${unit}`;
  }
  return null;
}

export interface DelegatePoolConfig {
  name?: string;
  cidr: string;
  prefix_len?: number;
  exclude?: string[];
  auto?: boolean;
  default_route?: boolean;
  proxy_ndp?: boolean;
  proxy_arp?: boolean;
  assignments?: string[];
}

export function parseAssignmentEntry(entry: string): { peer: string; cidr: string } | null {
  const idx = entry.lastIndexOf("=");
  if (idx <= 0 || idx === entry.length - 1) return null;
  const peer = entry.slice(0, idx).trim();
  const cidr = entry.slice(idx + 1).trim();
  if (!peer || !cidr) return null;
  return { peer, cidr };
}

export function tidyDelegatePool(pool: DelegatePoolConfig): DelegatePoolConfig {
  const cidr = pool.cidr.trim();
  const out: DelegatePoolConfig = { cidr };
  if (pool.name?.trim()) out.name = pool.name.trim();
  const parsed = cidr.toLowerCase() === "auto" ? null : parseIpCidr(cidr);
  const defaultLen = parsed ? parsed.maxBits : 128;
  if (pool.prefix_len != null && pool.prefix_len !== defaultLen) {
    out.prefix_len = pool.prefix_len;
  }
  const exclude = (pool.exclude ?? []).map((item) => item.trim()).filter(Boolean);
  if (exclude.length) out.exclude = exclude;
  if (pool.auto) out.auto = true;
  if (pool.default_route) out.default_route = true;
  if (pool.proxy_ndp !== undefined) out.proxy_ndp = pool.proxy_ndp;
  if (pool.proxy_arp) out.proxy_arp = true;
  const assignments = (pool.assignments ?? []).map((item) => item.trim()).filter(Boolean);
  if (assignments.length) out.assignments = assignments;
  return out;
}

export interface HostInterface {
  name: string;
  ipv4_addrs?: string[];
  ipv6_addrs?: string[];
  is_default?: boolean;
  is_up?: boolean;
}

export function normalizeInterfaceList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") continue;
    const name = item.trim();
    if (!name || seen.has(name)) continue;
    seen.add(name);
    out.push(name);
  }
  return out;
}

export function selectSingleInterface(name: string): string[] {
  const trimmed = name.trim();
  return trimmed ? [trimmed] : [];
}

export function selectInterface(list: readonly string[], name: string): string[] {
  const trimmed = name.trim();
  if (!trimmed || list.includes(trimmed)) return [...list];
  return [...list, trimmed];
}

export function removeInterface(list: readonly string[], name: string): string[] {
  return list.filter((item) => item !== name);
}

export function moveInterface(list: readonly string[], fromIndex: number, toIndex: number): string[] {
  if (list.length < 2) return [...list];
  const from = Math.max(0, Math.min(list.length - 1, fromIndex));
  const to = Math.max(0, Math.min(list.length - 1, toIndex));
  if (from === to) return [...list];
  const next = [...list];
  const [moved] = next.splice(from, 1);
  next.splice(to, 0, moved);
  return next;
}

export type IpFamily = "ipv4" | "ipv6";

export interface ParsedBindIp {
  ip: string;
  family: IpFamily;
}

export interface DetectedBindIp {
  ip: string;
  family: IpFamily;
  interfaceName: string;
  isDefault: boolean;
  isUp: boolean;
}

export function parseBindIp(text: string): ParsedBindIp | null {
  const trimmed = text.trim();
  if (!trimmed) return null;
  const v4 = parseIpv4Address(trimmed);
  if (v4 !== null) {
    // Reject unspecified (0.0.0.0) and multicast (224.0.0.0/4).
    const firstOctet = Number((v4 >> 24n) & 255n);
    if (v4 === 0n || (firstOctet >= 224 && firstOctet <= 239)) return null;
    return { ip: formatIpv4Address(v4), family: "ipv4" };
  }
  const v6 = parseIpv6Address(trimmed);
  if (v6 !== null) {
    // Reject unspecified (::), multicast (ff00::/8), and unicast link-local (fe80::/10).
    const top16 = Number((v6 >> 112n) & 0xffffn);
    if (v6 === 0n || (top16 & 0xff00) === 0xff00 || (top16 & 0xffc0) === 0xfe80) return null;
    return { ip: formatIpv6Address(v6), family: "ipv6" };
  }
  return null;
}

export function normalizeBindAddressList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== "string") continue;
    const parsed = parseBindIp(item);
    const canonical = parsed ? parsed.ip : item.trim();
    if (!canonical || seen.has(canonical)) continue;
    seen.add(canonical);
    out.push(canonical);
  }
  return out;
}

export function splitBindAddresses(list: readonly string[]): { ipv4: string[]; ipv6: string[] } {
  const ipv4: string[] = [];
  const ipv6: string[] = [];
  for (const item of list) {
    const parsed = parseBindIp(item);
    if (!parsed) continue;
    if (parsed.family === "ipv4") {
      if (!ipv4.includes(parsed.ip)) ipv4.push(parsed.ip);
    } else if (!ipv6.includes(parsed.ip)) {
      ipv6.push(parsed.ip);
    }
  }
  return { ipv4, ipv6 };
}

export function mergeBindAddresses(ipv4: readonly string[], ipv6: readonly string[]): string[] {
  return [...ipv4, ...ipv6];
}

export function addBindAddress(list: readonly string[], raw: string): string[] {
  const parsed = parseBindIp(raw);
  if (!parsed) return [...list];
  const { ipv4, ipv6 } = splitBindAddresses(list);
  if (parsed.family === "ipv4") {
    if (!ipv4.includes(parsed.ip)) ipv4.push(parsed.ip);
  } else if (!ipv6.includes(parsed.ip)) {
    ipv6.push(parsed.ip);
  }
  return mergeBindAddresses(ipv4, ipv6);
}

export function removeBindAddress(list: readonly string[], target: string): string[] {
  const parsed = parseBindIp(target);
  const canonical = parsed ? parsed.ip : target.trim();
  const { ipv4, ipv6 } = splitBindAddresses(list);
  return mergeBindAddresses(
    ipv4.filter((ip) => ip !== canonical),
    ipv6.filter((ip) => ip !== canonical),
  );
}

export function toggleBindAddress(list: readonly string[], target: string): string[] {
  const parsed = parseBindIp(target);
  if (!parsed) return [...list];
  const { ipv4, ipv6 } = splitBindAddresses(list);
  if (parsed.family === "ipv4") {
    const nextV4 = ipv4.includes(parsed.ip)
      ? ipv4.filter((ip) => ip !== parsed.ip)
      : [...ipv4, parsed.ip];
    return mergeBindAddresses(nextV4, ipv6);
  }
  const nextV6 = ipv6.includes(parsed.ip)
    ? ipv6.filter((ip) => ip !== parsed.ip)
    : [...ipv6, parsed.ip];
  return mergeBindAddresses(ipv4, nextV6);
}

export function setFamilyBindAddresses(
  list: readonly string[],
  family: IpFamily,
  familyAddresses: readonly string[],
): string[] {
  const { ipv4, ipv6 } = splitBindAddresses(list);
  const clean = normalizeBindAddressList(familyAddresses).filter(
    (ip) => parseBindIp(ip)?.family === family,
  );
  return family === "ipv4"
    ? mergeBindAddresses(clean, ipv6)
    : mergeBindAddresses(ipv4, clean);
}

export function moveBindAddressInFamily(
  list: readonly string[],
  family: IpFamily,
  fromIndex: number,
  toIndex: number,
): string[] {
  const { ipv4, ipv6 } = splitBindAddresses(list);
  return family === "ipv4"
    ? mergeBindAddresses(moveInterface(ipv4, fromIndex, toIndex), ipv6)
    : mergeBindAddresses(ipv4, moveInterface(ipv6, fromIndex, toIndex));
}

export function collectHostBindIps(
  interfaces: readonly HostInterface[],
): { ipv4: DetectedBindIp[]; ipv6: DetectedBindIp[] } {
  const seenV4 = new Set<string>();
  const seenV6 = new Set<string>();
  const ipv4: DetectedBindIp[] = [];
  const ipv6: DetectedBindIp[] = [];
  const ordered = [...interfaces].sort((a, b) => Number(Boolean(b.is_default)) - Number(Boolean(a.is_default)));
  for (const iface of ordered) {
    for (const raw of iface.ipv4_addrs ?? []) {
      const parsed = parseBindIp(raw);
      if (!parsed || parsed.family !== "ipv4" || seenV4.has(parsed.ip)) continue;
      seenV4.add(parsed.ip);
      ipv4.push({
        ip: parsed.ip,
        family: "ipv4",
        interfaceName: iface.name,
        isDefault: Boolean(iface.is_default),
        isUp: iface.is_up !== false,
      });
    }
    for (const raw of iface.ipv6_addrs ?? []) {
      const parsed = parseBindIp(raw);
      if (!parsed || parsed.family !== "ipv6" || seenV6.has(parsed.ip)) continue;
      seenV6.add(parsed.ip);
      ipv6.push({
        ip: parsed.ip,
        family: "ipv6",
        interfaceName: iface.name,
        isDefault: Boolean(iface.is_default),
        isUp: iface.is_up !== false,
      });
    }
  }
  return { ipv4, ipv6 };
}
