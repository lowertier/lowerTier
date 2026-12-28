import { For, Show } from "solid-js";
import { apply, busy, config, configured } from "../config";
import { machines, selfId, snapshot, type PeerRow } from "../store";
import { selectedExit, withExit } from "../exitNode";
import { Switch } from "./controls";

const paths = () => configured("path") ?? [];
const selected = () => selectedExit(paths());
const eligible = (peer: PeerRow) =>
  peer.id !== selfId() && peer.key && peer.online && peer.raw.can_serve_exit && (peer.direct || peer.hops.length > 0);
const pending = () => busy() || !config();
const status = () => {
  const node = snapshot()?.node;
  const key = selected();
  if (!key || key === "custom") return "";
  if (node?.selected_exit !== key) return "Pending";
  return node.active_exit === key && node.exit_status === "active" ? "Active" : "Unavailable";
};

function choose(key: string) {
  if (pending() || key === selected()) return;
  if (
    selected() === "custom" &&
    !window.confirm(
      "Replace the custom Internet path? Its gateway and relay layers will be removed. Other paths and groups will stay.",
    )
  )
    return;
  const next = withExit(paths(), key);
  void apply({ path: next.length ? next : null });
}

export function ExitSelector() {
  const available = () => machines().filter(eligible);
  const missing = () => selected() && selected() !== "custom" && !available().some((peer) => peer.key === selected());
  return (
    <div class="exit-selector">
      <label>
        Exit node
        <select
          aria-label="Exit node"
          disabled={pending()}
          value={selected()}
          onChange={(event) => {
            const next = event.currentTarget.value;
            event.currentTarget.value = selected();
            choose(next);
          }}
        >
          <option value="">None</option>
          <Show when={selected() === "custom"}>
            <option value="custom" disabled>
              Custom routing
            </option>
          </Show>
          <Show when={missing()}>
            <option value={selected()} disabled>
              Saved exit (offline)
            </option>
          </Show>
          <For each={available()} keyed={(peer) => peer.key}>
            {(peer) => <option value={peer().key}>{peer().name}</option>}
          </For>
        </select>
      </label>
      <Show when={status()}>
        <small role="status">{status()}</small>
      </Show>
    </div>
  );
}

export function PeerExit(props: { row: PeerRow }) {
  const checked = () => !!props.row.key && props.row.key === selected();
  return (
    <Show when={eligible(props.row) || checked()}>
      <section>
        <h3>Internet routing</h3>
        <div class="exit-selector">
          <Switch
            label="Use as exit node"
            disabled={pending()}
            checked={checked()}
            onChange={(enabled) => choose(enabled ? props.row.key : "")}
          />
          Use as exit node
          <small>{checked() ? status() : selected() === "custom" ? "Custom routing" : ""}</small>
        </div>
        <p class="hint">Applies to internet traffic routed into LowerTier on this machine.</p>
      </section>
    </Show>
  );
}
