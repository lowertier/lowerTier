import { ExitSelector } from "../components/ExitNode";
import { For, Show, createMemo, createSignal } from "solid-js";
import { Copy, Menu, Segmented, Spark, copyText } from "../components/controls";
import { LinkGlyph, MoreGlyph } from "../components/icons";
import { configured, say } from "../config";
import { ago, latency, loss, rate, NONE } from "../format";
import { noteFor } from "../notes";
import { olderVersion } from "../peerIssues";
import { history, machines, now, peerName, peers, restart, selectRemote, snapshot, tick, type PeerRow } from "../store";
import { rpc } from "../api";
import { retentionLabel } from "../retention";
import { MACHINE_FILTER_LABELS, MACHINE_FILTERS, type MachineFilter } from "../router";
import MachineRetention from "./MachineRetention";

export const SELF = -1;
const LOSSY = 10_000;
const FILTERS = MACHINE_FILTERS;
type Filter = MachineFilter;
const FILTER_LABEL = MACHINE_FILTER_LABELS;

type Sort = "name" | "rtt" | "traffic";

function median(values: number[]): number | undefined {
  if (!values.length) return undefined;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

export const bareAddress = (address: string) => address.split("/")[0];

export default function Machines(props: {
  selected?: number;
  filter?: Filter;
  onFilter?: (filter: Filter) => void;
  onSelect: (id?: number) => void;
  onEdit: (id: number, field: "name" | "text") => void;
  onAdd: () => void;
}) {
  const [query, setQuery] = createSignal("");
  const [localFilter, setLocalFilter] = createSignal<Filter>("all");
  const filter = () => props.filter ?? localFilter();
  const setFilter = (next: Filter) => {
    setLocalFilter(next);
    props.onFilter?.(next);
  };
  const [sort, setSort] = createSignal<Sort>("name");
  const [retention, setRetention] = createSignal<PeerRow>();
  const node = () => snapshot()?.node?.node ?? {};
  const localVersion = () => node().version ?? "";
  const attention = (row: PeerRow) => !row.direct || olderVersion(row.version, localVersion()) || (row.loss ?? 0) >= LOSSY;

  const rows = createMemo(() => {
    const text = query().trim().toLowerCase();
    const found = machines().filter((row) => {
      if (filter() === "direct" && !row.direct) return false;
      if (filter() === "relayed" && (!row.online || row.direct)) return false;
      if (filter() === "offline" && row.online) return false;
      if (filter() === "attention" && !attention(row)) return false;
      const note = noteFor(row.key)?.text ?? "";
      return !text || `${row.name} ${row.hostname} ${row.address} ${row.addressV6} ${row.transport} ${row.version} ${note}`.toLowerCase().includes(text);
    });
    if (sort() === "rtt") return [...found].sort((a, b) => (a.rtt ?? Infinity) - (b.rtt ?? Infinity));
    if (sort() === "traffic") return [...found].sort((a, b) => b.rx + b.tx - (a.rx + a.tx));
    return [...found].sort((a, b) => a.name.localeCompare(b.name));
  });
  const showSelf = () => {
    const text = query().trim().toLowerCase();
    return filter() === "all" && (!text || `${node().hostname ?? ""} ${node().ipv4_addr ?? ""} ${node().ipv6_addr ?? ""}`.toLowerCase().includes(text));
  };
  const direct = () => peers().filter((row) => row.direct).length;
  const offlineCount = () => machines().filter((row) => !row.online).length;
  const needing = () => machines().filter(attention).length;
  const totalIn = () => peers().reduce((sum, row) => sum + row.rx, 0);
  const totalOut = () => peers().reduce((sum, row) => sum + row.tx, 0);
  const mid = () => median(peers().flatMap((row) => (row.rtt != null ? [row.rtt] : [])));

  const sortHeader = (key: Sort, label: string, numeric = false) => (
    <th scope="col" class={{ num: numeric }} aria-sort={sort() === key ? (key === "traffic" ? "descending" : "ascending") : "none"}>
      <button type="button" class="sort" onClick={() => setSort(key)}>
        {label}
      </button>
    </th>
  );

  const open = (id: number) => props.onSelect(props.selected === id ? undefined : id);
  const rowKeys = (id: number) => (event: KeyboardEvent) => {
    if (event.target !== event.currentTarget) return;
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      open(id);
    }
  };
  const copy = (text: string, what: string) => copyText(text).then((done) => say(done ? `Copied ${what}.` : `Could not copy ${what}.`, !done));
  const selfKey = () => (configured("identity.public_key") as string | undefined) ?? "";
  const forget = async (row: PeerRow) => {
    try {
      await rpc("ForgetMachine", { id: row.machineId });
      if (props.selected === row.id) props.onSelect(undefined);
      say(`Removed the offline record for ${row.name}.`);
      restart();
    } catch (error) {
      say(error instanceof Error ? error.message : String(error), true);
    }
  };

  return (
    <div class="machines">
      <dl class="summary" aria-label="Network summary">
        <div>
          <dt>Machines</dt>
          <dd>
            {snapshot() ? machines().length + 1 : NONE}
            <Show when={offlineCount() > 0}>
              <span class="of"> · {offlineCount()} offline</span>
            </Show>
          </dd>
        </div>
        <div>
          <dt>Direct</dt>
          <dd>
            {direct()}
            <span class="of"> of {peers().length}</span>
          </dd>
        </div>
        <div>
          <dt>Median RTT</dt>
          <dd>{latency(mid())}</dd>
        </div>
        <div>
          <dt>Traffic</dt>
          <dd>
            {rate(totalIn())} <span class="of">in</span> · {rate(totalOut())} <span class="of">out</span>
          </dd>
        </div>
        <Show when={needing() > 0}>
          <div class="warn">
            <dt>Needs attention</dt>
            <dd>
              <button type="button" class="link" onClick={() => setFilter("attention")}>
                {needing()} {needing() === 1 ? "machine" : "machines"}
              </button>
            </dd>
          </div>
        </Show>
      </dl>

      <div class="toolbar">
        <input type="search" class="search" placeholder="Search machines…" aria-label="Search machines" value={query()} onInput={(event) => setQuery(event.currentTarget.value)} />
        <Segmented label="Show" values={FILTERS.map((value) => FILTER_LABEL[value])} value={FILTER_LABEL[filter()]} onChange={(label) => setFilter(FILTERS.find((value) => FILTER_LABEL[value] === label) ?? "all")} />
        <span class="spacer" />
        <ExitSelector />
        <button type="button" class="primary" onClick={props.onAdd}>
          Add machine
        </button>
      </div>

      <div class="table-wrap">
        <table class="machine-table">
          <thead>
            <tr>
              {sortHeader("name", "Machine")}
              <th scope="col">Address</th>
              <th scope="col">Connection</th>
              {sortHeader("rtt", "Round trip", true)}
              {sortHeader("traffic", "Traffic", true)}
              <th scope="col">Version</th>
              <th scope="col">
                <span class="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            <Show when={showSelf() && snapshot()}>
              <tr class={["self", { selected: props.selected === SELF }]} tabindex="0" onClick={() => open(SELF)} onKeyDown={rowKeys(SELF)}>
                <td>
                  <div class="who">
                    <span class="who-name">
                      <b>{node().hostname || "This machine"}</b>
                      <span class="pill local">This machine</span>
                    </span>
                  </div>
                </td>
                <td>
                  <Show when={node().ipv4_addr || node().ipv6_addr} fallback={<span class="sub">no address</span>}>
                    <div class="addr-stack">
                      <Show when={node().ipv4_addr}>
                        <Copy text={bareAddress(node().ipv4_addr)} label="Copy this machine's IPv4 address" class="address">
                          <span class="mono">{bareAddress(node().ipv4_addr)}</span>
                        </Copy>
                      </Show>
                      <Show when={node().ipv6_addr}>
                        <Copy text={bareAddress(node().ipv6_addr)} label={`Copy this machine's IPv6 address (${bareAddress(node().ipv6_addr)})`} class="address address-v6">
                          <span class="mono">{bareAddress(node().ipv6_addr)}</span>
                        </Copy>
                      </Show>
                    </div>
                  </Show>
                </td>
                <td>
                  <span class="link-cell">
                    <LinkGlyph kind="self" />
                    <span>{(node().listeners ?? []).length} listeners</span>
                  </span>
                </td>
                <td class="num sub">{NONE}</td>
                <td class="num">
                  <Show when={totalIn() > 0 || totalOut() > 0} fallback={<span class="sub">{NONE}</span>}>
                    <span class="traffic">
                      {rate(totalIn())}
                      <span class="sub">{rate(totalOut())}</span>
                    </span>
                  </Show>
                </td>
                <td class="mono-ish sub">{node().version || NONE}</td>
                <td class="actions" onClick={(event) => event.stopPropagation()}>
                  <Menu
                    label="Actions for this machine"
                    items={[
                      { label: "Rename machine…", onSelect: () => props.onEdit(SELF, "name") },
                      { label: "Copy IPv4 address", onSelect: () => copy(bareAddress(node().ipv4_addr ?? ""), "the IPv4 address"), disabled: !node().ipv4_addr },
                      ...(node().ipv6_addr ? [{ label: "Copy IPv6 address", onSelect: () => copy(bareAddress(node().ipv6_addr ?? ""), "the IPv6 address") }] : []),
                      { label: "Copy public key", onSelect: () => copy(selfKey(), "the public key"), disabled: !selfKey() },
                      { label: "Add another machine…", onSelect: props.onAdd },
                    ]}
                  >
                    <MoreGlyph />
                  </Menu>
                </td>
              </tr>
            </Show>
            <For each={rows()} keyed={false}>
              {(row) => {
                const note = () => noteFor(row().key);
                const older = () => olderVersion(row().version, localVersion());
                const activeTraffic = () => row().online && (row().rx > 0 || row().tx > 0);
                return (
                  <tr
                    class={{ selected: props.selected === row().id, offline: !row().online }}
                    tabindex="0"
                    onClick={() => open(row().id)}
                    onKeyDown={(event) => rowKeys(row().id)(event)}
                  >
                    <td>
                      <div class="who">
                        <b>{row().name}</b>
                        <Show when={row().name !== row().hostname}>
                          <span class="sub">{row().hostname}</span>
                        </Show>
                        <Show when={!row().online}>
                          <span class="sub">{retentionLabel(row().retention)}</span>
                        </Show>
                        <Show when={note()?.text}>
                          <span class="note" title={note()!.text}>
                            {note()!.text!.split("\n")[0]}
                          </span>
                        </Show>
                      </div>
                    </td>
                    <td>
                      <Show when={row().address || row().addressV6} fallback={<span class="sub">no address</span>}>
                        <div class="addr-stack">
                          <Show when={row().address}>
                            <Copy text={bareAddress(row().address)} label={`Copy the IPv4 address of ${row().name}`} class="address">
                              <span class="mono">{bareAddress(row().address)}</span>
                            </Copy>
                          </Show>
                          <Show when={row().addressV6}>
                            <Copy text={bareAddress(row().addressV6)} label={`Copy the IPv6 address of ${row().name} (${bareAddress(row().addressV6)})`} class="address address-v6">
                              <span class="mono">{bareAddress(row().addressV6)}</span>
                            </Copy>
                          </Show>
                        </div>
                      </Show>
                    </td>
                    <td>
                      <span class={["link-cell", { relayed: row().online && !row().direct }]}>
                        <LinkGlyph kind={row().direct ? "direct" : row().via != null ? "relayed" : "down"} />
                        <Show
                          when={row().direct}
                          fallback={
                            <Show
                              when={row().online}
                              fallback={
                                <span class="sub">
                                  Offline ·{" "}
                                  <time datetime={new Date(row().lastSeen ?? 0).toISOString()} title={new Date(row().lastSeen ?? 0).toLocaleString()}>
                                    {ago(Math.max(0, now() - (row().lastSeen ?? now())))} ago
                                  </time>
                                </span>
                              }
                            >
                              <span>{row().via != null ? `via ${peerName(row().via!)}` : "no route"}</span>
                            </Show>
                          }
                        >
                          <span class="conn-meta">
                            <span>
                              direct <span class="sub">{row().transport}</span>
                            </span>
                            <Show when={row().hasIpv6}>
                              <span class="pill family-ipv6 compact">v6</span>
                            </Show>
                          </span>
                        </Show>
                      </span>
                    </td>
                    <td class="num">
                      <Show when={row().online} fallback={<span class="sub">{NONE}</span>}>
                        <span class="rtt">
                          <Spark values={(tick(), history.get(row().id)?.rtt ?? [])} />
                          <span>{latency(row().rtt)}</span>
                        </span>
                        <Show when={(row().loss ?? 0) > 0}>
                          <span class={["sub", { bad: (row().loss ?? 0) >= LOSSY }]}>
                            {loss(row().loss)} loss
                          </span>
                        </Show>
                      </Show>
                    </td>
                    <td class="num">
                      <Show when={activeTraffic()} fallback={<span class="sub">{NONE}</span>}>
                        <span class="traffic">
                          {rate(row().rx)}
                          <span class="sub">{rate(row().tx)}</span>
                        </span>
                      </Show>
                    </td>
                    <td class={["mono-ish", { warn: older(), sub: !older() }]} title={older() ? "Older than this machine" : undefined}>
                      {row().version || NONE}
                    </td>
                    <td class="actions" onClick={(event) => event.stopPropagation()}>
                      <Menu
                        label={`Actions for ${row().name}`}
                        items={[
                          { label: "Manage node", onSelect: () => selectRemote(row().key, row().name), disabled: !row().key || !row().online },
                          { label: "Offline retention…", onSelect: () => setRetention(row()), disabled: !row().key },
                          ...(!row().online && row().machineId ? [{ label: "Forget offline record", onSelect: () => forget(row()), danger: true }] : []),
                          { label: "Rename…", onSelect: () => props.onEdit(row().id, "name") },
                          { label: note()?.text ? "Edit note…" : "Add note…", onSelect: () => props.onEdit(row().id, "text") },
                          { label: "Copy IPv4 address", onSelect: () => copy(bareAddress(row().address), "the IPv4 address"), disabled: !row().address },
                          ...(row().addressV6 ? [{ label: "Copy IPv6 address", onSelect: () => copy(bareAddress(row().addressV6), "the IPv6 address") }] : []),
                          { label: "Copy public key", onSelect: () => copy(row().key, "the public key"), disabled: !row().key },
                          { label: "Path and details", onSelect: () => props.onSelect(row().id) },
                        ]}
                      >
                        <MoreGlyph />
                      </Menu>
                    </td>
                  </tr>
                );
              }}
            </For>
          </tbody>
        </table>
        <Show when={snapshot() && !rows().length && !showSelf()}>
          <p class="empty">No machine matches.</p>
        </Show>
        <Show when={snapshot() && !machines().length && filter() === "all" && !query()}>
          <div class="empty first-run">
            <p>No other machines yet.</p>
            <button type="button" class="link" onClick={props.onAdd}>
              Create a join code
            </button>
          </div>
        </Show>
        <Show when={!snapshot()}>
          <p class="empty">Connecting to the node…</p>
        </Show>
      </div>
      <Show when={retention()}>{(row) => <MachineRetention row={row()} onClose={() => setRetention(undefined)} />}</Show>
    </div>
  );
}
