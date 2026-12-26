// Polls the selected daemon once a second and keeps short histories for charts.
import { createMemo, createRoot, createSignal } from "solid-js";
import { api, ApiError, setTarget, type Doc } from "./api";
import { configured } from "./config";
import { ipv4, ipv6, numeric } from "./format";
import { currentIncarnations } from "./incarnations";
import { aliasFor, noteFor } from "./notes";
import { offlineRows } from "./offlineMachines";
import { DEFAULT_RETENTION } from "./retention";
import { disambiguatePeerNames, sanitizeHops, selectViaPeerId } from "./routeLoops";

export const HISTORY = 120;
const INTERVAL = 1000;
const HIDDEN_INTERVAL = 5000;

export interface PeerRow {
  id: number;
  key: string;
  /** The local alias from [[note]], or the peer's own hostname. */
  name: string;
  hostname: string;
  address: string;
  addressV6: string;
  online: boolean;
  machineId?: string;
  lastSeen?: number;
  retention: number;
  direct: boolean;
  transport: string;
  hasIpv6: boolean;
  /** First hop when traffic to the peer goes through another peer. */
  via?: number;
  hops: number[];
  rtt?: number;
  loss?: number;
  delivery?: number;
  rx: number;
  tx: number;
  rxTotal: number;
  txTotal: number;
  nat: string;
  version: string;
  secure: boolean;
  subnets: string[];
  delegatedPools: Doc[];
  delegatedLeases: Doc[];
  raw: Doc;
}

export interface Series {
  rtt: number[];
  rx: number[];
  tx: number[];
}

const [snapshot, setSnapshot] = createSignal<Doc | null>(null);
const [peers, setPeers] = createSignal<PeerRow[]>([]);
const [localPeers, setLocalPeers] = createSignal<PeerRow[]>([]);
const [error, setError] = createSignal<ApiError | null>(null);
const [sampledAt, setSampledAt] = createSignal(0);
const [tick, setTick] = createSignal(0);
const [nodes, setNodes] = createSignal<Doc[]>([]);
const [selection, setSelection] = createSignal<{
  node?: string;
  instance?: string;
  remote?: string;
  remoteLabel?: string;
  viaInstance?: string;
}>({});
const [remoteSecret, setRemoteSecretSignal] = createSignal("");
const [now, setNow] = createSignal(Date.now());

export { snapshot, peers, localPeers, error, sampledAt, tick, nodes, selection, remoteSecret, now };

const offlineIds = new Map<string, number>();
let nextOfflineId = -2;
export const machines = createRoot(() => createMemo(() => {
  const records = snapshot()?.offline_machines ?? [];
  const retained = new Set<string>(records.map((record: Doc) => record.id));
  for (const identity of offlineIds.keys()) {
    if (!retained.has(identity)) offlineIds.delete(identity);
  }
  return [
    ...peers().map((peer) => ({ ...peer, retention: noteFor(peer.key)?.offline_retention ?? peer.retention })),
    ...offlineRows(
      records,
      peers(),
      now(),
      (identity) => {
        if (!offlineIds.has(identity)) offlineIds.set(identity, nextOfflineId--);
        return offlineIds.get(identity)!;
      },
      aliasFor,
    ).map((peer) => ({
      ...peer,
      address: ipv4(peer.raw.route?.ipv4_addr),
      addressV6: ipv6(peer.raw.route?.ipv6_addr),
      hasIpv6: false,
      delegatedPools: ((peer.raw.route?.delegated_pools ?? []) as Doc[]),
      delegatedLeases: ((peer.raw.route?.delegated_leases ?? []) as Doc[]),
    })),
  ];
}));

export const history = new Map<number, Series>();
export const totals: Series = { rtt: [], rx: [], tx: [] };

function push(ring: number[], value: number) {
  if (ring.length === HISTORY) ring.shift();
  ring.push(value);
}

let previous: { at: number; counters: Map<string, { rx: bigint; tx: bigint }> } | null = null;

function median(values: number[]): number | undefined {
  if (!values.length) return undefined;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

function ingest(doc: Doc, keepHistory = true) {
  const at = doc.sampled_at_unix_ms ?? Date.now();
  const counters = new Map<string, { rx: bigint; tx: bigint }>();
  const elapsed = previous ? Math.max(0.2, (at - previous.at) / 1000) : 0;
  const rows: PeerRow[] = [];
  const selfNode = doc.node?.node ?? {};
  const selfPeerId = selfNode.peer_id as number | undefined;
  const selfInst = selfNode.inst_id as string | undefined;
  const selfHostname = selfNode.hostname as string | undefined;
  const selfKey = configured("identity.public_key") as string | undefined;
  const rawPeers = (doc.peers ?? []) as Doc[];
  const peersById = new Map<number, { key?: string; inst?: string }>(
    rawPeers.map((peer) => [
      peer.peer_id as number,
      { key: peer.peer_key as string | undefined, inst: peer.route?.inst_id as string | undefined },
    ]),
  );
  for (const peer of currentIncarnations(rawPeers, selfInst, selfPeerId)) {
    const route: Doc = peer.route ?? {};
    const conns = ((peer.conns ?? []) as Doc[]).filter((conn) => !conn.is_closed);
    let rx = 0;
    let tx = 0;
    let rxTotal = 0;
    let txTotal = 0;
    for (const conn of conns) {
      const stats = conn.stats ?? {};
      const id = `${peer.peer_id}/${conn.conn_id}`;
      // Subtract exact counters before display conversion. A reset contributes no transferred bytes.
      const current = { rx: BigInt(stats.rx_bytes ?? 0), tx: BigInt(stats.tx_bytes ?? 0) };
      counters.set(id, current);
      rxTotal += Number(current.rx);
      txTotal += Number(current.tx);
      const before = previous?.counters.get(id);
      if (before && elapsed) {
        rx += (Number(current.rx > before.rx ? current.rx - before.rx : 0n) * 8) / elapsed;
        tx += (Number(current.tx > before.tx ? current.tx - before.tx : 0n) * 8) / elapsed;
      }
    }
    const lossFromConns = conns
      .map((conn) => conn.tx_loss_ppm ?? (conn.loss_rate != null ? conn.loss_rate * 1e6 : undefined))
      .filter((value): value is number => value != null);
    const direct = conns.length > 0;
    const protoRank = (t: string) => (t === "quic" ? 0 : t === "h2" ? 1 : t === "wss" ? 2 : 3);
    const primaryConn = [...conns].sort((a, b) => {
      const pa = protoRank(String(a.tunnel?.tunnel_type ?? ""));
      const pb = protoRank(String(b.tunnel?.tunnel_type ?? ""));
      if (pa !== pb) return pa - pb;
      const la = Number(a.stats?.latency_us ?? Infinity);
      const lb = Number(b.stats?.latency_us ?? Infinity);
      return la - lb;
    })[0];
    const hasIpv6 = conns.some((conn) => {
      const localUrl = String(conn.tunnel?.local_addr?.url ?? "");
      const remoteUrl = String(conn.tunnel?.remote_addr?.url ?? "");
      return localUrl.includes("]:") || remoteUrl.includes("]:");
    });
    const hops = sanitizeHops((peer.path_peer_ids ?? []) as number[], selfPeerId, direct ? peer.peer_id : undefined);
    const via = selectViaPeerId({
      peerId: peer.peer_id,
      peerKey: peer.peer_key,
      peerInst: route.inst_id,
      direct,
      pathPeerIds: (peer.path_peer_ids ?? []) as number[],
      routeNextHop: route.next_hop_peer_id,
      selfId: selfPeerId,
      selfInst,
      selfKey,
      peersById,
    });
    const hostname = route.hostname || `peer ${peer.peer_id}`;
    const row: PeerRow = {
      id: peer.peer_id,
      key: peer.peer_key ?? "",
      name: aliasFor(peer.peer_key ?? "") || hostname,
      hostname,
      address: ipv4(route.ipv4_addr),
      addressV6: ipv6(route.ipv6_addr),
      online: true,
      lastSeen: at,
      retention: Number(route.offline_retention ?? DEFAULT_RETENTION),
      direct,
      transport: primaryConn?.tunnel?.tunnel_type ?? "",
      hasIpv6,
      via,
      hops,
      rtt: numeric(peer.rtt_us ?? (direct ? primaryConn?.stats?.latency_us : undefined)),
      loss: peer.loss_ppm ?? (lossFromConns.length ? Math.max(...lossFromConns) : undefined),
      delivery: numeric(peer.delivery_bps),
      rx,
      tx,
      rxTotal,
      txTotal,
      nat: peer.udp_nat ?? "",
      version: route.version ?? "",
      secure: peer.end_to_end_session_ready === true,
      subnets: ((route.proxy_cidrs ?? []) as string[]).filter(Boolean),
      delegatedPools: ((route.delegated_pools ?? []) as Doc[]),
      delegatedLeases: ((route.delegated_leases ?? []) as Doc[]),
      raw: peer,
    };
    rows.push(row);
    if (keepHistory) {
      let series = history.get(row.id);
      if (!series) history.set(row.id, (series = { rtt: [], rx: [], tx: [] }));
      if (previous) {
        push(series.rtt, row.rtt ?? NaN);
        push(series.rx, rx);
        push(series.tx, tx);
      }
    }
  }
  const names = disambiguatePeerNames(
    rows.map((row) => ({
      id: row.id,
      alias: aliasFor(row.key),
      hostname: row.hostname,
      address: row.address,
    })),
    selfHostname,
  );
  for (const row of rows) row.name = names.get(row.id) ?? row.name;
  const active = new Set(rows.map((row) => row.id));
  for (const id of history.keys()) {
    if (!active.has(id)) history.delete(id);
  }
  rows.sort((a, b) => a.name.localeCompare(b.name));
  if (keepHistory && previous) {
    push(totals.rx, rows.reduce((sum, row) => sum + row.rx, 0));
    push(totals.tx, rows.reduce((sum, row) => sum + row.tx, 0));
    push(totals.rtt, median(rows.flatMap((row) => (row.rtt != null ? [row.rtt] : []))) ?? NaN);
  }
  previous = { at, counters };
  setSnapshot(doc);
  setPeers(rows);
  if (keepHistory && !selection().remote) setLocalPeers(rows);
  setSampledAt(at);
  setTick((value) => value + 1);
}

let timer: number | undefined;
let generation = 0;

async function poll() {
  const mine = generation;
  let delay = INTERVAL;
  try {
    const doc = await api("snapshot");
    if (mine !== generation) return;
    ingest(doc);
    setError(null);
  } catch (caught) {
    if (mine !== generation) return;
    setError(caught instanceof ApiError ? caught : new ApiError({ message: String(caught) }));
    delay = 2000;
  }
  if (document.hidden) delay = Math.max(delay, HIDDEN_INTERVAL);
  timer = window.setTimeout(poll, delay);
}

export function restart() {
  generation++;
  window.clearTimeout(timer);
  poll();
}

export function clearSnapshot() {
  history.clear();
  for (const ring of Object.values(totals)) ring.length = 0;
  previous = null;
  setSnapshot(null);
  setPeers([]);
  offlineIds.clear();
  nextOfflineId = -2;
  setError(null);
}

/** The app supplies one native sample and does not use the browser chart histories. */
export function updateSnapshot(doc: Doc) {
  if (doc.error) {
    setError(new ApiError(doc.error));
    return;
  }
  ingest(doc, false);
  setError(null);
}

function resetView() {
  clearSnapshot();
  restart();
}

export function select(node?: string, instance?: string) {
  setSelection({ node, instance });
  setTarget(node, instance, undefined, undefined, undefined);
  resetView();
}

export function selectRemote(remote?: string, label?: string, secret?: string) {
  const current = selection();
  const nextSecret = secret !== undefined ? secret : remoteSecret();
  if (secret !== undefined) setRemoteSecretSignal(secret);
  const trimmed = remote?.trim();
  if (!trimmed) {
    const localInstance = current.viaInstance ?? current.instance;
    setSelection({ node: current.node, instance: localInstance });
    setTarget(current.node, localInstance, undefined, undefined, undefined);
    resetView();
    return;
  }
  const via = current.remote ? current.viaInstance : (current.instance ?? snapshot()?.instance);
  setSelection({
    node: current.node,
    instance: undefined,
    remote: trimmed,
    remoteLabel: label?.trim() || trimmed,
    viaInstance: via,
  });
  setTarget(current.node, undefined, trimmed, via, nextSecret);
  resetView();
}

export function updateRemoteSecret(secret: string) {
  setRemoteSecretSignal(secret);
  const current = selection();
  if (current.remote) {
    setTarget(current.node, current.instance, current.remote, current.viaInstance, secret);
    resetView();
  }
}

async function refreshNodes() {
  try {
    const doc = await api("nodes");
    setNodes(doc.nodes ?? []);
  } catch {}
}

let started = false;
const intervals: number[] = [];
const becameVisible = () => {
  if (!document.hidden) restart();
};

export function start() {
  if (started) return;
  started = true;
  previous = null;
  restart();
  refreshNodes();
  intervals.push(window.setInterval(refreshNodes, 5000), window.setInterval(() => setNow(Date.now()), 1000));
  document.addEventListener("visibilitychange", becameVisible);
}

export function stop() {
  started = false;
  generation++;
  window.clearTimeout(timer);
  for (const interval of intervals.splice(0)) window.clearInterval(interval);
  document.removeEventListener("visibilitychange", becameVisible);
}

/** The local node's peer ID. */
export const selfId = () => snapshot()?.node?.node?.peer_id as number | undefined;

export function peerName(id: number): string {
  if (id === selfId()) return snapshot()?.node?.node?.hostname || "this machine";
  return peers().find((peer) => peer.id === id)?.name ?? `peer ${id}`;
}

