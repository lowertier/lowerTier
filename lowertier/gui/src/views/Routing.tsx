import { For, Show, createMemo, createSignal } from "solid-js";
import { Segmented, Switch } from "../components/controls";
import MeshGraph from "../components/MeshGraph";
import { LayersEditor, PathStatusView, RefSelect, isGroup, refLabel } from "../components/paths";
import { DelegationPoolsPanel, SubnetsExportsPanel } from "../components/SubnetsManager";
import {
  apply,
  busy,
  configured,
  groupsConfigured,
  pathUsesGroup,
  pathsConfigured,
  renameGroupInPath,
  restartPending,
  saveRouting,
  say,
  spec,
  stageNodes,
  type GroupConfig,
  type PathConfig,
  type PathStageConfig,
} from "../config";
import { latency, rate } from "../format";
import { peerName, peers, snapshot } from "../store";
import { PathChain, pathIndexFor, routeFor, wildcardPathIndex } from "./PeerDetail";
import type { Doc } from "../api";

const POLICY: Record<string, string> = {
  hop: "Fewest hops.",
  latency: "Lowest measured round trip.",
  goodput: "Highest measured delivery rate. Needs speed tests (below).",
};

const TRANSIT: Record<string, string> = {
  allow: "Peers may route their traffic through this machine.",
  avoid: "Peers route through this machine only when every other path has more avoided nodes.",
  deny: "This machine never carries traffic for other peers. It stays reachable.",
};

function Applies(props: { path: string }) {
  return (
    <span class="applies" classList={{ pending: restartPending(props.path) }}>
      {restartPending(props.path) ? "restart pending" : spec(props.path)?.apply ?? ""}
    </span>
  );
}

// Peer keys are base64 and may contain '/': a subnet looks like an address with a prefix length.
const isSubnet = (to: string) => /^[0-9a-fA-F:.]+\/\d{1,3}$/.test(to);

function targetLabel(to: string): string {
  if (to === "*") return "All peers (*)";
  if (to === "internet") return "Internet";
  if (isSubnet(to)) return to;
  return refLabel(to);
}

function stageLabel(stage: PathStageConfig): string {
  return stageNodes(stage).map(refLabel).join(" + ");
}

const pathStatus = (index: number) => ((snapshot()?.paths ?? []) as Doc[]).find((status) => status.index === index);

function Arrow() {
  return (
    <span class="arrow" aria-hidden="true">
      <svg viewBox="0 0 12 8" width="12" height="8">
        <path d="M0 4h10M7 1l3 3-3 3" />
      </svg>
    </span>
  );
}

type TargetKind = "peer" | "any" | "internet" | "subnet";

function PathEditor(props: { initial?: PathConfig; onSave: (path: PathConfig) => void; onCancel: () => void }) {
  const initialKind = (): TargetKind => {
    const to = props.initial?.to;
    if (!to) return "peer";
    if (to === "*") return "any";
    return to === "internet" ? "internet" : isSubnet(to) ? "subnet" : "peer";
  };
  const [kind, setKind] = createSignal<TargetKind>(initialKind());
  const [to, setTo] = createSignal(
    props.initial?.to && initialKind() !== "internet" && initialKind() !== "any" ? props.initial.to : "",
  );
  const [mode, setMode] = createSignal(props.initial?.mode || "parallel");
  const [layers, setLayers] = createSignal<PathStageConfig[]>(props.initial?.layers ?? []);
  const initialGateway = props.initial?.gateway;
  const [gatewayRef, setGatewayRef] = createSignal(stageNodes(initialGateway)[0] ?? "");
  const [strict, setStrict] = createSignal(props.initial?.strict ?? false);
  const singleLayerRefs = () => layers().flatMap(stageNodes).filter((ref) => !isGroup(ref));
  const target = () => (kind() === "internet" ? "internet" : kind() === "any" ? "*" : to().trim());
  const gatewayValue = (): PathStageConfig | undefined => {
    if (kind() === "peer" || kind() === "any") return undefined;
    const chosen = gatewayRef().trim();
    if (!chosen) return undefined;
    if (initialGateway && stageNodes(initialGateway)[0] === chosen && stageNodes(initialGateway).length > 1) {
      return initialGateway;
    }
    return chosen;
  };
  const problem = () => {
    if (kind() === "internet" && !gatewayValue()) return "Choose the exit gateway.";
    if (!target()) return kind() === "subnet" ? "Enter a CIDR such as 10.8.0.0/16." : "Choose a destination peer.";
    if (kind() === "subnet" && !isSubnet(target())) return "Enter a CIDR such as 10.8.0.0/16.";
    if (kind() !== "internet" && !layers().length && !gatewayValue()) return "Add at least one relay layer.";
    return "";
  };
  return (
    <form
      class="path-editor"
      onSubmit={(event) => {
        event.preventDefault();
        if (problem()) return;
        props.onSave({
          to: target(),
          mode: mode(),
          layers: layers(),
          gateway: gatewayValue(),
          strict: strict(),
        });
      }}
    >
      <div class="editor-row">
        <span class="editor-label">Traffic to</span>
        <div class="editor-control">
          <Segmented label="Destination kind" values={["peer", "any", "internet", "subnet"]} value={kind()} onChange={(value) => setKind(value as TargetKind)} />
          <Show when={kind() === "peer"}>
            <RefSelect
              label="Destination peer"
              value={to()}
              placeholder="Choose a peer"
              exclude={singleLayerRefs()}
              groups={false}
              onChange={setTo}
            />
          </Show>
          <Show when={kind() === "any"}>
            <p class="hint">Applies to every peer without its own explicit path rule.</p>
          </Show>
          <Show when={kind() === "subnet"}>
            <input
              type="text"
              list="discovered-subnets"
              placeholder="10.8.0.0/16 or 192.168.1.0/24"
              aria-label="Destination subnet"
              value={to()}
              onInput={(event) => setTo(event.currentTarget.value)}
            />
            <datalist id="discovered-subnets">
              <For each={[...new Set(peers().flatMap((row) => row.subnets))]}>
                {(cidr) => <option value={cidr} />}
              </For>
            </datalist>
          </Show>
        </div>
      </div>
      <div class="editor-row">
        <span class="editor-label">Mode</span>
        <div class="editor-control">
          <Segmented label="Relay mode" values={["parallel", "flow", "failover"]} value={mode()} onChange={setMode} />
          <p class="hint">
            {mode() === "parallel"
              ? "Stripes bursts across relays using live RTT and queue estimates, then reorders at the destination."
              : mode() === "flow"
                ? "Pins each connection to one relay by weighted hash."
                : "Uses the first usable relay chain in order."}
          </p>
        </div>
      </div>
      <div class="editor-row">
        <span class="editor-label">Layers</span>
        <div class="editor-control">
          <LayersEditor
            value={layers()}
            exclude={[
              ...(kind() === "peer" && to() ? [to()] : []),
              ...(gatewayRef() && !isGroup(gatewayRef()) ? [gatewayRef()] : []),
            ]}
            onChange={setLayers}
          />
        </div>
      </div>
      <Show when={kind() === "internet" || kind() === "subnet"}>
        <div class="editor-row">
          <span class="editor-label">{kind() === "internet" ? "Exit at" : "Leave at"}</span>
          <div class="editor-control">
            <RefSelect
              label="Gateway"
              value={gatewayRef()}
              placeholder={kind() === "internet" ? "Choose an exit or exit group" : "Automatic subnet gateway"}
              exclude={singleLayerRefs()}
              onChange={setGatewayRef}
            />
            <p class="hint">
              {kind() === "internet"
                ? "Members need routes.serve_exit. Gateways keep per-flow affinity to preserve NAT."
                : "Members must export the subnet or serve as exits."}
            </p>
          </div>
        </div>
      </Show>
      <label class="check">
        <input type="checkbox" checked={strict()} onChange={(event) => setStrict(event.currentTarget.checked)} /> Strict: drop traffic when the path is unusable instead of
        routing automatically
      </label>
      <div class="row-actions">
        <button type="submit" class="primary" disabled={busy() || problem() !== ""}>
          Save path
        </button>
        <button type="button" class="link" onClick={props.onCancel}>
          Cancel
        </button>
        <Show when={problem()}>
          <span class="hint">{problem()}</span>
        </Show>
      </div>
    </form>
  );
}

function GroupEditor(props: { initial?: GroupConfig; onSave: (group: GroupConfig) => void; onCancel: () => void; onDelete?: () => void }) {
  const [name, setName] = createSignal(props.initial?.name ?? "");
  const [nodes, setNodes] = createSignal<string[]>(props.initial?.nodes ?? []);
  const [weights, setWeights] = createSignal<number[]>(props.initial?.weights ?? (props.initial?.nodes ?? []).map(() => 1));
  const [mode, setMode] = createSignal(props.initial?.mode || "parallel");
  const problem = () => {
    if (!/^[A-Za-z0-9_-]{1,32}$/.test(name())) return "Name: 1 to 32 letters, digits, - or _.";
    if (name() === "internet" || name() === "*") return "This name is reserved.";
    if (!nodes().length) return "Add at least one node.";
    return "";
  };
  return (
    <form
      class="path-editor"
      onSubmit={(event) => {
        event.preventDefault();
        if (problem()) return;
        props.onSave({ name: name(), nodes: nodes(), mode: mode(), weights: mode() !== "failover" ? weights() : undefined });
      }}
    >
      <div class="editor-row">
        <span class="editor-label">Name</span>
        <div class="editor-control">
          <input type="text" aria-label="Group name" placeholder="eu-relays" value={name()} onInput={(event) => setName(event.currentTarget.value)} />
        </div>
      </div>
      <div class="editor-row">
        <span class="editor-label">Mode</span>
        <div class="editor-control">
          <Segmented label="Mode" values={["parallel", "flow", "failover"]} value={mode()} onChange={setMode} />
          <p class="hint">
            {mode() === "parallel"
              ? "Aggregates bandwidth across all usable nodes by weight."
              : mode() === "flow"
                ? "Each flow goes to one node, spread by weight. A lost node moves only its own flows."
                : "Everything goes to the first usable node, in this order."}
          </p>
        </div>
      </div>
      <div class="editor-row">
        <span class="editor-label">Nodes</span>
        <div class="editor-control">
          <ol class="via-list">
            <For each={nodes()}>
              {(member, index) => (
                <li>
                  <span>{refLabel(member)}</span>
                  <span class="actions">
                    <Show when={mode() !== "failover"}>
                      <label class="weight">
                        weight
                        <input
                          type="number"
                          min="1"
                          max="1000"
                          aria-label={`Weight of ${refLabel(member)}`}
                          value={weights()[index()] ?? 1}
                          onInput={(event) => {
                            const next = [...weights()];
                            next[index()] = Math.max(1, Math.min(1000, Number(event.currentTarget.value) || 1));
                            setWeights(next);
                          }}
                        />
                      </label>
                    </Show>
                    <button
                      type="button"
                      class="quiet small"
                      aria-label={`Remove ${refLabel(member)}`}
                      onClick={() => {
                        setNodes(nodes().filter((_, at) => at !== index()));
                        setWeights(weights().filter((_, at) => at !== index()));
                      }}
                    >
                      Remove
                    </button>
                  </span>
                </li>
              )}
            </For>
          </ol>
          <RefSelect
            label="Add a node"
            placeholder="Add a peer"
            groups={false}
            exclude={nodes()}
            onChange={(reference) => {
              setNodes([...nodes(), reference]);
              setWeights([...weights(), 1]);
            }}
          />
        </div>
      </div>
      <div class="row-actions">
        <button type="submit" class="primary" disabled={busy() || problem() !== ""}>
          Save group
        </button>
        <button type="button" class="link" onClick={props.onCancel}>
          Cancel
        </button>
        <Show when={props.onDelete}>
          <button type="button" class="link danger" onClick={props.onDelete}>
            Delete group
          </button>
        </Show>
        <Show when={problem()}>
          <span class="hint">{problem()}</span>
        </Show>
      </div>
    </form>
  );
}

type PerspectiveTab = "overview" | "subnets" | "delegation" | "routes";

const PERSPECTIVE_TABS: { id: PerspectiveTab; label: string }[] = [
  { id: "overview", label: "Topology & Policy" },
  { id: "subnets", label: "Subnets & Exports" },
  { id: "delegation", label: "IP Delegation" },
  { id: "routes", label: "Paths & Routing Table" },
];

export default function Routing(props: { onOpenPeer: (id: number) => void }) {
  const [activeTab, setActiveTab] = createSignal<PerspectiveTab>("overview");
  const [routeFamily, setRouteFamily] = createSignal<"all" | "ipv4" | "ipv6">("all");
  const [routeKind, setRouteKind] = createSignal<"all" | "peer" | "subnet" | "delegated">("all");
  const [routeQuery, setRouteQuery] = createSignal("");

  const policy = () => configured("relay.policy") ?? "hop";
  const transit = () => configured("relay.transit") ?? "allow";
  const p2pMode = () => String(configured("nat.p2p") ?? "on");
  const maxDirect = () => configured("limits.max_direct_peers");
  const [maxDirectText, setMaxDirectText] = createSignal("");
  const budget = () => configured("relay.probe_budget_bps");
  const probeEvery = () => configured("relay.probe_interval_seconds") ?? 30;
  const [budgetText, setBudgetText] = createSignal("");
  // The open path or group editor: an index, "new", or none.
  const [editingPath, setEditingPath] = createSignal<number | "new" | null>(null);
  const [newPathDraft, setNewPathDraft] = createSignal<PathConfig | undefined>(undefined);
  const [editingGroup, setEditingGroup] = createSignal<number | "new" | null>(null);

  const steerSubnet = (cidr: string) => {
    setNewPathDraft({ to: cidr });
    setEditingPath("new");
    setActiveTab("routes");
  };

  const selectTab = (tab: PerspectiveTab, focusEl?: HTMLElement | null) => {
    setActiveTab(tab);
    focusEl?.scrollIntoView({ block: "nearest", inline: "nearest" });
  };

  const onTabKeyDown = (event: KeyboardEvent) => {
    const idx = PERSPECTIVE_TABS.findIndex((t) => t.id === activeTab());
    if (idx < 0) return;
    let next = idx;
    if (event.key === "ArrowRight") next = (idx + 1) % PERSPECTIVE_TABS.length;
    else if (event.key === "ArrowLeft") next = (idx - 1 + PERSPECTIVE_TABS.length) % PERSPECTIVE_TABS.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = PERSPECTIVE_TABS.length - 1;
    else return;
    event.preventDefault();
    const targetTab = PERSPECTIVE_TABS[next].id;
    const btn = document.getElementById(`routing-tab-${targetTab}`);
    btn?.focus();
    selectTab(targetTab, btn);
  };

  interface UnifiedRouteRow {
    destination: string;
    secondary?: string;
    family: "ipv4" | "ipv6";
    kind: "peer" | "subnet" | "delegated";
    ownerId?: number;
    ownerName: string;
    hops: number[];
    destinationPeerId: number;
    costText: string;
    pathIndex: number;
    pathError?: string;
    steerableCidr?: string;
  }

  const unifiedRoutes = createMemo((): UnifiedRouteRow[] => {
    const out: UnifiedRouteRow[] = [];
    for (const row of peers()) {
      const route = routeFor(row);
      const explicit = pathIndexFor(row);
      const index = explicit >= 0 ? explicit : wildcardPathIndex();
      const costText =
        route?.measured_rtt_us != null
          ? latency(route.measured_rtt_us)
          : route?.cost_ms != null
            ? `${route.cost_ms} ms`
            : latency(row.rtt);
      const hops = (route?.path_peer_ids ?? row.hops) as number[];
      if (row.address) {
        out.push({
          destination: row.address,
          secondary: row.name,
          family: "ipv4",
          kind: "peer",
          ownerId: row.id,
          ownerName: row.name,
          hops,
          destinationPeerId: row.id,
          costText,
          pathIndex: index,
          pathError: route?.path_error,
        });
      }
      if (row.addressV6) {
        out.push({
          destination: row.addressV6,
          secondary: row.name,
          family: "ipv6",
          kind: "peer",
          ownerId: row.id,
          ownerName: row.name,
          hops,
          destinationPeerId: row.id,
          costText,
          pathIndex: index,
          pathError: route?.path_error,
        });
      }
    }

    const subnetsDoc = (snapshot()?.subnets ?? null) as Doc | null;
    for (const exp of ((subnetsDoc?.exports ?? []) as Doc[])) {
      if (exp.local) continue;
      const peer = peers().find((p) => p.id === exp.owner_peer_id);
      const route = peer ? routeFor(peer) : undefined;
      const hops = ((exp.path_peer_ids ?? route?.path_peer_ids ?? peer?.hops ?? []) as number[]);
      out.push({
        destination: exp.cidr,
        secondary: exp.conflicts?.length ? `Conflict: ${exp.conflicts[0]}` : "Exported subnet",
        family: exp.family === "ipv6" ? "ipv6" : "ipv4",
        kind: "subnet",
        ownerId: exp.owner_peer_id,
        ownerName: peerName(exp.owner_peer_id) || exp.owner_hostname,
        hops,
        destinationPeerId: exp.owner_peer_id,
        costText: peer ? latency(peer.rtt) : "–",
        pathIndex: exp.path_index != null ? Number(exp.path_index) : -1,
        steerableCidr: exp.cidr,
      });
    }

    for (const lease of ((subnetsDoc?.mesh_leases ?? []) as Doc[])) {
      const peer = peers().find((p) => p.id === lease.assignee_peer_id);
      const route = peer ? routeFor(peer) : undefined;
      const hops = ((route?.path_peer_ids ?? peer?.hops ?? []) as number[]);
      out.push({
        destination: lease.cidr,
        secondary: `Pool ${lease.pool_name} (via ${peerName(lease.provider_peer_id) || lease.provider_hostname})`,
        family: lease.family === "ipv6" ? "ipv6" : "ipv4",
        kind: "delegated",
        ownerId: lease.assignee_peer_id,
        ownerName: peerName(lease.assignee_peer_id) || lease.assignee_hostname,
        hops,
        destinationPeerId: lease.assignee_peer_id,
        costText: peer ? latency(peer.rtt) : "local",
        pathIndex: -1,
        steerableCidr: lease.cidr,
      });
    }

    const q = routeQuery().trim().toLowerCase();
    return out.filter((entry) => {
      if (routeFamily() !== "all" && entry.family !== routeFamily()) return false;
      if (routeKind() !== "all" && entry.kind !== routeKind()) return false;
      if (!q) return true;
      return `${entry.destination} ${entry.ownerName} ${entry.secondary ?? ""}`.toLowerCase().includes(q);
    });
  });

  const savePath = async (index: number | "new", path: PathConfig) => {
    const paths = pathsConfigured();
    if (index === "new") paths.push(path);
    else paths[index] = path;
    if (await saveRouting(groupsConfigured(), paths)) setEditingPath(null);
  };
  const deletePath = (index: number) => {
    const paths = pathsConfigured();
    paths.splice(index, 1);
    saveRouting(groupsConfigured(), paths);
  };
  const saveGroup = async (index: number | "new", group: GroupConfig) => {
    const groups = groupsConfigured();
    let paths = pathsConfigured();
    if (groups.some((other, at) => other.name === group.name && at !== index)) {
      say(`A group named ${group.name} already exists.`, true);
      return;
    }
    if (index === "new") groups.push(group);
    else {
      const previous = groups[index].name;
      groups[index] = group;
      if (previous !== group.name) {
        paths = paths.map((path) => renameGroupInPath(path, previous, group.name));
      }
    }
    if (await saveRouting(groups, paths)) setEditingGroup(null);
  };
  const deleteGroup = (index: number) => {
    const groups = groupsConfigured();
    const name = groups[index].name;
    const users = pathsConfigured().filter((path) => pathUsesGroup(path, name));
    if (users.length) {
      say(`${name} is used by ${users.length === 1 ? "a path" : `${users.length} paths`}. Change those paths first.`, true);
      return;
    }
    groups.splice(index, 1);
    saveRouting(groups, pathsConfigured()).then((ok) => ok && setEditingGroup(null));
  };

  return (
    <div class="stack">
      <div class="perspective-tabs">
        <div
          class="perspective-tablist"
          role="tablist"
          aria-label="Routing perspectives"
          {...({ focusgroup: "tablist nomemory" } as any)}
          onKeyDown={onTabKeyDown}
        >
          <For each={PERSPECTIVE_TABS}>
            {(tab) => (
              <button
                type="button"
                role="tab"
                id={`routing-tab-${tab.id}`}
                aria-selected={activeTab() === tab.id ? "true" : "false"}
                {...(activeTab() === tab.id ? { focusgroupstart: "" } : {})}
                onClick={(event) => selectTab(tab.id, event.currentTarget)}
              >
                {tab.label}
              </button>
            )}
          </For>
        </div>

        <div class="perspective-panels">
          <div
            role="tabpanel"
            aria-labelledby="routing-tab-overview"
            hidden={activeTab() !== "overview" ? ("until-found" as any) : undefined}
            on:beforematch={() => setActiveTab("overview")}
          >
            <div class="perspective-panel-body stack">
              <section class="panel">
                <header class="panel-head">
                  <h2>Mesh topology</h2>
                  <span class="sub">{peers().filter((p) => p.direct).length} direct · {peers().filter((p) => !p.direct).length} relayed</span>
                </header>
                <MeshGraph peers={peers()} onOpenPeer={props.onOpenPeer} />
              </section>

              <section class="panel settings-group">
                <h2>Path selection & mesh scaling</h2>
                <div class="row">
                  <div class="label">
                    <b>Route by</b>
                    <p>{POLICY[policy()] ?? ""}</p>
                  </div>
                  <div class="control">
                    <Segmented
                      label="Route policy"
                      values={["hop", "latency", "goodput"]}
                      value={policy()}
                      disabled={busy()}
                      onChange={(value) => {
                        if (value === "goodput" && !budget()) {
                          apply({ "relay.policy": value, "relay.probe_budget_bps": "2Mbit" });
                        } else apply({ "relay.policy": value });
                      }}
                    />
                    <Applies path="relay.policy" />
                  </div>
                </div>
                <form
                  class="row"
                  onSubmit={(event) => {
                    event.preventDefault();
                    if (budgetText().trim()) apply({ "relay.probe_budget_bps": budgetText().trim() }).then((ok) => ok && setBudgetText(""));
                  }}
                >
                  <div class="label">
                    <b>Speed tests</b>
                    <p>
                      Every {probeEvery()} s, measure how fast each direct connection delivers. The results fill the Rate column,
                      start new traffic on each peer's fastest connection (unless you route by latency), and are required by goodput.
                      The value caps the bandwidth the tests use for the whole machine; 0 turns them off.
                    </p>
                    <p>{budget() ? `On, up to ${rate(budget())}.` : "Off. Enter a limit such as 2Mbit to turn them on."}</p>
                  </div>
                  <div class="control">
                    <input type="text" placeholder="2Mbit" aria-label="Speed test bandwidth limit" value={budgetText()} onInput={(event) => setBudgetText(event.currentTarget.value)} />
                    <button type="submit" disabled={busy() || !budgetText().trim()}>
                      Save
                    </button>
                  </div>
                </form>
                <div class="row">
                  <div class="label">
                    <b>Use relays</b>
                    <p>Automatic routing may send this machine's traffic through other peers when there is no direct link. Turn off to enforce direct P2P only.</p>
                  </div>
                  <div class="control">
                    <Switch label="Use relays" checked={configured("relay.use_relays") ?? true} disabled={busy()} onChange={(value) => apply({ "relay.use_relays": value })} />
                    <Applies path="relay.use_relays" />
                  </div>
                </div>
                <div class="row">
                  <div class="label">
                    <b>Carry traffic for others</b>
                    <p>{TRANSIT[transit()] ?? ""} Acting as a waypoint needs allow or avoid.</p>
                  </div>
                  <div class="control">
                    <Segmented label="Transit" values={["allow", "avoid", "deny"]} value={transit()} disabled={busy()} onChange={(value) => apply({ "relay.transit": value })} />
                    <Applies path="relay.transit" />
                  </div>
                </div>
                <div class="row">
                  <div class="label">
                    <b>Serve as exit</b>
                    <p>Let peers send internet traffic out through this machine.</p>
                  </div>
                  <div class="control">
                    <Switch label="Serve as exit" checked={configured("routes.serve_exit") ?? false} disabled={busy()} onChange={(value) => apply({ "routes.serve_exit": value })} />
                    <Applies path="routes.serve_exit" />
                  </div>
                </div>
                <div class="row">
                  <div class="label">
                    <b>Direct peer dialing</b>
                    <p>Lazy dials direct P2P only on traffic demand; on maintains direct mesh up to the connection budget; off avoids initiating optional P2P.</p>
                  </div>
                  <div class="control">
                    <Segmented label="Direct peer mode" values={["lazy", "on", "off"]} value={p2pMode()} disabled={busy()} onChange={(value) => apply({ "nat.p2p": value })} />
                    <Applies path="nat.p2p" />
                  </div>
                </div>
                <form
                  class="row"
                  onSubmit={(event) => {
                    event.preventDefault();
                    const parsed = Number.parseInt(maxDirectText().trim(), 10);
                    if (!Number.isNaN(parsed) && parsed >= 0) {
                      apply({ "limits.max_direct_peers": parsed }).then((ok) => ok && setMaxDirectText(""));
                    }
                  }}
                >
                  <div class="label">
                    <b>Max direct peers</b>
                    <p>Cap steady-state direct connections (0 = unlimited, default 32). Active relays and recent traffic stay connected.</p>
                  </div>
                  <div class="control inline">
                    <input
                      type="number"
                      min="0"
                      placeholder={String(maxDirect() ?? 32)}
                      aria-label="Max direct peers"
                      value={maxDirectText()}
                      onInput={(event) => setMaxDirectText(event.currentTarget.value)}
                    />
                    <button type="submit" class="quiet" disabled={busy() || maxDirectText().trim() === ""}>Set</button>
                    <Applies path="limits.max_direct_peers" />
                  </div>
                </form>
              </section>
            </div>
          </div>

          <div
            role="tabpanel"
            aria-labelledby="routing-tab-subnets"
            hidden={activeTab() !== "subnets" ? ("until-found" as any) : undefined}
            on:beforematch={() => setActiveTab("subnets")}
          >
            <div class="perspective-panel-body">
              <SubnetsExportsPanel onSteerSubnet={steerSubnet} onOpenPeer={props.onOpenPeer} />
            </div>
          </div>

          <div
            role="tabpanel"
            aria-labelledby="routing-tab-delegation"
            hidden={activeTab() !== "delegation" ? ("until-found" as any) : undefined}
            on:beforematch={() => setActiveTab("delegation")}
          >
            <div class="perspective-panel-body">
              <DelegationPoolsPanel onOpenPeer={props.onOpenPeer} />
            </div>
          </div>

          <div
            role="tabpanel"
            aria-labelledby="routing-tab-routes"
            hidden={activeTab() !== "routes" ? ("until-found" as any) : undefined}
            on:beforematch={() => setActiveTab("routes")}
          >
            <div class="perspective-panel-body stack">
              <section class="panel">
                <header class="panel-head">
                  <h2>Paths</h2>
                  <Show when={editingPath() === null}>
                    <button type="button" class="quiet" onClick={() => { setNewPathDraft(undefined); setEditingPath("new"); }}>
                      New path
                    </button>
                  </Show>
                </header>
                <p class="hint lead">
                  Steer this machine's traffic through chosen relay layers or groups, in order. Parallel layers stripe across usable nodes; relay hops forward sealed packets without
                  opening them.
                </p>
                <Show when={editingPath() === "new"}>
                  <PathEditor initial={newPathDraft()} onSave={(path) => { setNewPathDraft(undefined); savePath("new", path); }} onCancel={() => { setNewPathDraft(undefined); setEditingPath(null); }} />
                </Show>
                <Show when={!pathsConfigured().length && editingPath() !== "new"}>
                  <p class="empty">No paths. All traffic routes automatically.</p>
                </Show>
                <ol class="path-list">
                  <For each={pathsConfigured()}>
                    {(path, index) => (
                      <li>
                        <Show
                          when={editingPath() === index()}
                          fallback={
                            <div class="path-row">
                              <div class="path-summary">
                                <b>{targetLabel(path.to)}</b>
                                <span class="chain">
                                  <span class="hop self">this machine</span>
                                  <For each={[...(path.layers ?? []), ...(path.gateway ? [path.gateway] : [])]}>
                                    {(stage) => {
                                      const nodes = stageNodes(stage);
                                      const singleGroup = nodes.length === 1 && isGroup(nodes[0]);
                                      return (
                                        <>
                                          <Arrow />
                                          <span class="hop" classList={{ group: singleGroup || nodes.length > 1 }}>
                                            {stageLabel(stage)}
                                          </span>
                                        </>
                                      );
                                    }}
                                  </For>
                                  <Show when={path.to !== "internet"}>
                                    <Arrow />
                                    <span class="hop">{targetLabel(path.to)}</span>
                                  </Show>
                                </span>
                                <span class="sub">
                                  {path.mode || "parallel"}
                                  {path.strict ? " · strict" : ""}
                                  {pathStatus(index()) && path.layers?.length
                                    ? ` · ${pathStatus(index())!.relayed_packets ?? 0} relayed · ${pathStatus(index())!.reordered_packets ?? 0} reordered · ${pathStatus(index())!.fallback_packets ?? 0} fallback · ${pathStatus(index())!.dropped_packets ?? 0} dropped`
                                    : ""}
                                </span>
                              </div>
                              <div class="row-actions">
                                <button type="button" class="quiet" onClick={() => setEditingPath(index())}>
                                  Edit
                                </button>
                                <button type="button" class="link danger" disabled={busy()} onClick={() => deletePath(index())}>
                                  Delete
                                </button>
                              </div>
                              <PathStatusView status={pathStatus(index())} />
                            </div>
                          }
                        >
                          <PathEditor initial={path} onSave={(next) => savePath(index(), next)} onCancel={() => setEditingPath(null)} />
                        </Show>
                      </li>
                    )}
                  </For>
                </ol>
              </section>

              <section class="panel">
                <header class="panel-head">
                  <h2>Groups</h2>
                  <Show when={editingGroup() === null}>
                    <button type="button" class="quiet" onClick={() => setEditingGroup("new")}>
                      New group
                    </button>
                  </Show>
                </header>
                <p class="hint lead">A group is a named set of peers for a relay layer or exit gateway pool.</p>
                <Show when={editingGroup() === "new"}>
                  <GroupEditor onSave={(group) => saveGroup("new", group)} onCancel={() => setEditingGroup(null)} />
                </Show>
                <Show when={!groupsConfigured().length && editingGroup() !== "new"}>
                  <p class="empty">No groups.</p>
                </Show>
                <ul class="path-list">
                  <For each={groupsConfigured()}>
                    {(group, index) => (
                      <li>
                        <Show
                          when={editingGroup() === index()}
                          fallback={
                            <div class="path-row">
                              <div class="path-summary">
                                <b>{group.name}</b>
                                <span>
                                  {group.nodes
                                    .map((member, at) => `${refLabel(member)}${group.weights?.[at] && group.weights[at] !== 1 ? ` ×${group.weights[at]}` : ""}`)
                                    .join(", ")}
                                </span>
                                <span class="sub">
                                  {group.mode === "failover"
                                    ? "failover, in order"
                                    : group.mode === "flow"
                                      ? "balanced per flow"
                                      : "parallel across nodes"}
                                </span>
                              </div>
                              <div class="row-actions">
                                <button type="button" class="quiet" onClick={() => setEditingGroup(index())}>
                                  Edit
                                </button>
                              </div>
                            </div>
                          }
                        >
                          <GroupEditor initial={group} onSave={(next) => saveGroup(index(), next)} onCancel={() => setEditingGroup(null)} onDelete={() => deleteGroup(index())} />
                        </Show>
                      </li>
                    )}
                  </For>
                </ul>
              </section>

              <section class="panel">
                <header class="panel-head">
                  <h2>Effective routing perspective</h2>
                  <div class="toolbar">
                    <input
                      type="search"
                      class="search"
                      placeholder="Filter CIDR, IP, or peer…"
                      aria-label="Filter routing table"
                      value={routeQuery()}
                      onInput={(e) => setRouteQuery(e.currentTarget.value)}
                    />
                    <select
                      aria-label="Filter by IP family"
                      value={routeFamily()}
                      onChange={(e) => setRouteFamily(e.currentTarget.value as "all" | "ipv4" | "ipv6")}
                    >
                      <option value="all">IPv4 & IPv6</option>
                      <option value="ipv4">IPv4</option>
                      <option value="ipv6">IPv6</option>
                    </select>
                    <select
                      aria-label="Filter by route type"
                      value={routeKind()}
                      onChange={(e) => setRouteKind(e.currentTarget.value as "all" | "peer" | "subnet" | "delegated")}
                    >
                      <option value="all">All types</option>
                      <option value="peer">Peers</option>
                      <option value="subnet">Exported subnets</option>
                      <option value="delegated">Delegated IPs</option>
                    </select>
                  </div>
                </header>
                <div tabindex="0" role="region" aria-labelledby="routing-perspective-caption" class="table-wrapper">
                  <table class="responsive-table routes-perspective-table">
                    <caption id="routing-perspective-caption" class="sr-only">
                      Effective routing table covering peers, exported subnets, and delegated IPv4/IPv6 ranges
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Destination</th>
                        <th scope="col">Type</th>
                        <th scope="col">Owner / Gateway</th>
                        <th scope="col">Effective Hops</th>
                        <th scope="col" class="num">Cost</th>
                        <th scope="col">Policy / Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={unifiedRoutes()}>
                        {(item) => (
                          <tr>
                            <th scope="row" class="mono">
                              {item.destination}
                              <Show when={item.secondary}>
                                <span class="sub">{item.secondary}</span>
                              </Show>
                            </th>
                            <td>
                              <span class={`pill family-${item.family}`}>{item.family.toUpperCase()}</span>{" "}
                              <span class="pill">{item.kind}</span>
                            </td>
                            <td>
                              <Show when={item.ownerId} fallback={<span>{item.ownerName}</span>}>
                                <button type="button" class="link" onClick={() => props.onOpenPeer(item.ownerId!)}>
                                  {item.ownerName}
                                </button>
                              </Show>
                            </td>
                            <td>
                              <PathChain ids={item.hops} destination={item.destinationPeerId} />
                              <Show when={item.pathError}>
                                <span class="sub bad">{item.pathError}</span>
                              </Show>
                            </td>
                            <td class="num">{item.costText}</td>
                            <td>
                              <Show
                                when={item.pathIndex >= 0}
                                fallback={
                                  <Show
                                    when={item.steerableCidr}
                                    fallback={
                                      <Show when={item.ownerId} fallback={<span class="sub">Automatic</span>}>
                                        <button type="button" class="link" onClick={() => props.onOpenPeer(item.ownerId!)}>
                                          Automatic
                                        </button>
                                      </Show>
                                    }
                                  >
                                    <button type="button" class="quiet small" onClick={() => steerSubnet(item.steerableCidr!)}>
                                      Steer path
                                    </button>
                                  </Show>
                                }
                              >
                                <span classList={{ status: true, [pathStatus(item.pathIndex)?.state ?? ""]: true }}>
                                  through {(pathsConfigured()[item.pathIndex]?.layers ?? []).map(stageLabel).join(" → ") || "gateway"}
                                </span>
                              </Show>
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                  <Show when={!unifiedRoutes().length}>
                    <p class="empty">No matching routes.</p>
                  </Show>
                </div>
              </section>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
