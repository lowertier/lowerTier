import { For, Show, createEffect, createMemo, createSignal, createUniqueId } from "solid-js";
import type { Doc } from "../api";
import { Copy, ProgressBar, Segmented, Switch } from "./controls";
import { RefSelect, refLabel } from "./paths";
import {
  apply,
  busy,
  cidrContainsCidr,
  configured,
  delegatesConfigured,
  exportsConfigured,
  manualRoutesConfigured,
  parseAssignmentEntry,
  parseIpCidr,
  parseIpOrCidr,
  poolCapacity,
  restartPending,
  saveDelegates,
  saveExports,
  saveManualRoutes,
  say,
  spec,
  suggestNextPoolSlot,
  type DelegatePoolConfig,
  type ExportConfig,
} from "../config";
import { ago, formatSlotCount, shortKey } from "../format";
import { now, peerName, peers, snapshot } from "../store";

function Applies(props: { path: string }) {
  return (
    <span class={["applies", { pending: restartPending(props.path) }]}>
      {restartPending(props.path) ? "restart pending" : spec(props.path)?.apply ?? ""}
    </span>
  );
}

/** Validated text input that defers error feedback until blur or submit attempt. */
function ValidatedInput(props: {
  id: string;
  label: string;
  hint: string;
  placeholder: string;
  value: string;
  required?: boolean;
  error: string;
  submitted: boolean;
  onInput: (value: string) => void;
  type?: string;
  min?: string;
  max?: string;
  list?: string;
}) {
  const [touched, setTouched] = createSignal(false);
  let inputRef: HTMLInputElement | undefined;
  const showError = () => (touched() || props.submitted) && props.error !== "";
  const hintId = `${props.id}-hint`;
  const errId = `${props.id}-error`;

  createEffect(
    () => props.error,
    (err) => {
      if (inputRef) {
        inputRef.setCustomValidity(err);
      }
    },
  );

  return (
    <div class="field-validated">
      <label class="editor-sub-label" for={props.id}>{props.label}</label>
      <span id={hintId} class="hint">{props.hint}</span>
      <input
        ref={inputRef}
        id={props.id}
        type={props.type ?? "text"}
        min={props.min}
        max={props.max}
        list={props.list}
        required={props.required}
        placeholder={props.placeholder}
        value={props.value}
        class={{
          "user-invalid-fallback": showError(),
          "user-valid-fallback": touched() && props.error === "" && props.value.trim() !== "",
        }}
        aria-invalid={showError() ? "true" : "false"}
        aria-describedby={showError() ? `${hintId} ${errId}` : hintId}
        data-error={errId}
        onInput={(event) => props.onInput(event.currentTarget.value)}
        onBlur={() => setTouched(true)}
      />
      <div id={errId} class="error-msg" hidden={!showError()}>
        <span role="img" aria-label="Error">!</span> {props.error}
      </div>
    </div>
  );
}

/** IPv4 + IPv6 [[export]] entry editor. */
export function ExportEditor(props: {
  initial?: ExportConfig;
  onSave: (entry: ExportConfig) => void;
  onCancel: () => void;
}) {
  const uid = createUniqueId();
  const [cidr, setCidr] = createSignal(props.initial?.cidr ?? "");
  const [mapped, setMapped] = createSignal(props.initial?.mapped_cidr ?? "");
  const [allow, setAllow] = createSignal((props.initial?.allow ?? []).join(", "));
  const [submitted, setSubmitted] = createSignal(false);

  const cidrError = () => {
    const parsed = parseIpCidr(cidr());
    if (!parsed) return "Enter a valid IPv4 or IPv6 CIDR such as 192.168.1.0/24 or fd00:10::/64.";
    return "";
  };
  const mappedError = () => {
    if (!mapped().trim()) return "";
    const base = parseIpCidr(cidr());
    const remapped = parseIpCidr(mapped());
    if (!remapped) return "Mapped CIDR must be a valid IPv4 or IPv6 CIDR.";
    if (base && remapped.family !== base.family) {
      return `Mapped CIDR must match the ${base.family.toUpperCase()} family of the local subnet.`;
    }
    if (base && remapped.prefix !== base.prefix) {
      return `Mapped CIDR must have the same prefix length (/${base.prefix}) as the local subnet.`;
    }
    return "";
  };
  const allowError = () => {
    const tokens = allow().split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    for (const token of tokens) {
      if (!parseIpOrCidr(token)) return `Invalid source CIDR "${token}". Use IPv4 or IPv6 CIDRs.`;
    }
    return "";
  };
  const hasError = () => Boolean(cidrError() || mappedError() || allowError());

  return (
    <form
      class="path-editor"
      novalidate
      onSubmit={(event) => {
        event.preventDefault();
        setSubmitted(true);
        if (hasError()) {
          const invalid = event.currentTarget.querySelector<HTMLElement>('[aria-invalid="true"]');
          invalid?.focus();
          return;
        }
        const allowList = allow().split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
        props.onSave({
          cidr: cidr().trim(),
          mapped_cidr: mapped().trim() || undefined,
          allow: allowList.length ? allowList : undefined,
        });
      }}
    >
      <div class="editor-grid">
        <ValidatedInput
          id={`${uid}-cidr`}
          label="Local subnet CIDR (IPv4 or IPv6)"
          hint="Format: 192.168.1.0/24 or fd00:10::/64"
          placeholder="192.168.1.0/24 or fd00:10::/64"
          required
          value={cidr()}
          error={cidrError()}
          submitted={submitted()}
          onInput={setCidr}
        />
        <ValidatedInput
          id={`${uid}-mapped`}
          label="Mapped CIDR (optional)"
          hint="Remap overlapping LAN subnets using the same family and prefix length"
          placeholder="e.g. 10.201.0.0/24 or fd00:201::/64"
          value={mapped()}
          error={mappedError()}
          submitted={submitted()}
          onInput={setMapped}
        />
        <ValidatedInput
          id={`${uid}-allow`}
          label="Allowed source CIDRs (optional)"
          hint="Comma-separated source CIDRs allowed to access this subnet; leave blank for all peers"
          placeholder="e.g. 10.44.0.0/24, fd00::/48"
          value={allow()}
          error={allowError()}
          submitted={submitted()}
          onInput={setAllow}
        />
      </div>
      <div class="row-actions">
        <button type="submit" class="primary" disabled={busy()}>Save subnet</button>
        <button type="button" class="link" onClick={props.onCancel}>Cancel</button>
      </div>
    </form>
  );
}

/** IPv4 + IPv6 [[delegate]] pool editor. */
function DelegatePoolEditor(props: {
  initial?: DelegatePoolConfig;
  existingNames: string[];
  onSave: (pool: DelegatePoolConfig) => void;
  onCancel: () => void;
}) {
  const uid = createUniqueId();
  const [name, setName] = createSignal(props.initial?.name ?? "");
  const [cidr, setCidr] = createSignal(props.initial?.cidr ?? "");
  const [prefixLenText, setPrefixLenText] = createSignal(
    props.initial?.prefix_len != null ? String(props.initial.prefix_len) : "",
  );
  const [exclude, setExclude] = createSignal((props.initial?.exclude ?? []).join(", "));
  const [auto, setAuto] = createSignal(props.initial?.auto ?? false);
  const [defaultRoute, setDefaultRoute] = createSignal(props.initial?.default_route ?? false);
  const [proxyNdp, setProxyNdp] = createSignal(props.initial?.proxy_ndp ?? false);
  const [proxyArp, setProxyArp] = createSignal(props.initial?.proxy_arp ?? false);
  const [submitted, setSubmitted] = createSignal(false);

  const isAuto = () => cidr().trim().toLowerCase() === "auto";
  const parsedPool = () => (isAuto() ? null : parseIpCidr(cidr()));
  const family = () => (isAuto() ? "ipv6" : parsedPool()?.family ?? null);
  const defaultUnit = () => (family() === "ipv4" ? 32 : 128);
  const resolvedUnit = () => {
    const raw = prefixLenText().trim();
    if (!raw) return defaultUnit();
    const num = Number(raw);
    return Number.isInteger(num) ? num : NaN;
  };
  const slotPreview = createMemo(() => {
    if (isAuto()) return "Auto-detected Linux ISP IPv6 prefix";
    const cap = poolCapacity(cidr(), Number.isNaN(resolvedUnit()) ? undefined : resolvedUnit());
    if (cap === null) return "";
    return `${formatSlotCount(cap.toString())} delegatable /${resolvedUnit()} slot${cap === 1n ? "" : "s"}`;
  });

  const nameError = () => {
    const effective = name().trim() || cidr().trim();
    if (!effective) return "";
    if (effective.length > 64) return "Pool name must be 64 characters or fewer.";
    if (props.existingNames.includes(effective)) return `A pool named "${effective}" already exists.`;
    return "";
  };
  const cidrError = () => {
    if (isAuto()) return "";
    if (!parsedPool()) return 'Enter an IPv4/IPv6 CIDR (e.g. 192.168.50.0/24, 2001:db8:100::/64) or "auto".';
    return "";
  };
  const prefixError = () => {
    const raw = prefixLenText().trim();
    if (!raw) return "";
    const num = Number(raw);
    const maxBits = family() === "ipv4" ? 32 : 128;
    const minBits = parsedPool()?.prefix ?? 1;
    if (!Number.isInteger(num) || num < minBits || num > maxBits) {
      return `Enter a whole prefix length between ${minBits} and ${maxBits}.`;
    }
    return "";
  };
  const excludeError = () => {
    const tokens = exclude().split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
    const poolFamily = family();
    for (const token of tokens) {
      const parsed = parseIpOrCidr(token);
      if (!parsed) return `Invalid excluded IP/CIDR "${token}".`;
      if (poolFamily && parsed.family !== poolFamily) {
        return `"${token}" must match the ${poolFamily.toUpperCase()} pool family.`;
      }
    }
    return "";
  };
  const hasError = () => Boolean(nameError() || cidrError() || prefixError() || excludeError());

  return (
    <form
      class="path-editor"
      novalidate
      onSubmit={(event) => {
        event.preventDefault();
        setSubmitted(true);
        if (hasError()) {
          const invalid = event.currentTarget.querySelector<HTMLElement>('[aria-invalid="true"]');
          invalid?.focus();
          return;
        }
        const excludeList = exclude().split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
        const unit = prefixLenText().trim() ? Number(prefixLenText().trim()) : undefined;
        props.onSave({
          name: name().trim() || undefined,
          cidr: cidr().trim(),
          prefix_len: unit,
          exclude: excludeList.length ? excludeList : undefined,
          auto: auto(),
          default_route: defaultRoute(),
          proxy_ndp: family() === "ipv6" ? proxyNdp() : undefined,
          proxy_arp: family() === "ipv4" ? proxyArp() : false,
          assignments: props.initial?.assignments ? [...props.initial.assignments] : undefined,
        });
      }}
    >
      <div class="editor-grid">
        <ValidatedInput
          id={`${uid}-name`}
          label="Pool name (optional)"
          hint="Short label such as dmz-v4, branch-v6, or isp-pd (defaults to CIDR)"
          placeholder="dmz-v4 or isp-v6"
          value={name()}
          error={nameError()}
          submitted={submitted()}
          onInput={setName}
        />
        <ValidatedInput
          id={`${uid}-cidr`}
          label="Address range CIDR (IPv4, IPv6, or auto)"
          hint='IPv4 range (192.168.50.0/24), IPv6 range (2001:db8:abcd::/56), or "auto" for Linux ISP IPv6'
          placeholder="192.168.50.0/24 or 2001:db8:abcd::/64"
          required
          value={cidr()}
          error={cidrError()}
          submitted={submitted()}
          onInput={setCidr}
        />
        <ValidatedInput
          id={`${uid}-unit`}
          label="Delegated prefix length per peer"
          hint={`Leave blank for /${defaultUnit()} host IPs, or choose a sub-prefix such as 64 (IPv6) or 29 (IPv4)`}
          placeholder={String(defaultUnit())}
          type="number"
          min={String(parsedPool()?.prefix ?? 1)}
          max={String(defaultUnit())}
          value={prefixLenText()}
          error={prefixError()}
          submitted={submitted()}
          onInput={setPrefixLenText}
        />
        <ValidatedInput
          id={`${uid}-exclude`}
          label="Excluded IPs / CIDRs (optional)"
          hint="Reserve gateway or static host addresses from automatic leasing (comma-separated)"
          placeholder="e.g. 192.168.50.1/32, 192.168.50.254/32"
          value={exclude()}
          error={excludeError()}
          submitted={submitted()}
          onInput={setExclude}
        />
      </div>
      <Show when={slotPreview()}>
        <p class="hint pool-preview">{slotPreview()}</p>
      </Show>
      <div class="toggle-grid">
        <label class="check">
          <input type="checkbox" checked={auto()} onChange={(e) => setAuto(e.currentTarget.checked)} />
          Automatic leasing (assign free slots to unpinned peers that accept delegations)
        </label>
        <label class="check">
          <input type="checkbox" checked={defaultRoute()} onChange={(e) => setDefaultRoute(e.currentTarget.checked)} />
          Install default route (0.0.0.0/0 or ::/0) on leased peers through this node
        </label>
        <Show when={family() === "ipv6"}>
          <label class="check">
            <input type="checkbox" checked={proxyNdp()} onChange={(e) => setProxyNdp(e.currentTarget.checked)} />
            Linux NDP proxy on LAN/WAN interface for delegated /128 addresses
          </label>
        </Show>
        <Show when={family() === "ipv4"}>
          <label class="check">
            <input type="checkbox" checked={proxyArp()} onChange={(e) => setProxyArp(e.currentTarget.checked)} />
            Linux ARP proxy on LAN interface for delegated /32 addresses
          </label>
        </Show>
      </div>
      <div class="row-actions">
        <button type="submit" class="primary" disabled={busy()}>Save pool</button>
        <button type="button" class="link" onClick={props.onCancel}>Cancel</button>
      </div>
    </form>
  );
}

/** Inline form on a local delegation pool to pin a specific IP or sub-prefix to any peer. */
function PinAssignmentBar(props: {
  pool: DelegatePoolConfig;
  resolvedCidr: string;
  usedCidrs: string[];
  onPin: (peerRef: string, cidr: string) => Promise<void>;
}) {
  const uid = createUniqueId();
  const [peerRef, setPeerRef] = createSignal("");
  const [addr, setAddr] = createSignal("");
  const [submitted, setSubmitted] = createSignal(false);

  const parsedPool = () => parseIpCidr(props.resolvedCidr);
  const unitLen = () => props.pool.prefix_len ?? parsedPool()?.maxBits ?? 128;

  const addrError = () => {
    const raw = addr().trim();
    if (!raw) return "Enter an IP address or sub-prefix to delegate.";
    const parsed = parseIpOrCidr(raw, unitLen());
    if (!parsed) return "Enter a valid IPv4 or IPv6 address/CIDR.";
    const outer = parsedPool();
    if (outer && !cidrContainsCidr(outer, parsed)) {
      return `${raw} must be inside ${props.resolvedCidr}.`;
    }
    return "";
  };

  const suggest = () => {
    const next = suggestNextPoolSlot(
      props.resolvedCidr,
      props.pool.prefix_len,
      props.pool.exclude ?? [],
      props.usedCidrs,
    );
    if (next) setAddr(next);
    else say("No free slot found in this pool.", true);
  };

  const existingPeers = () =>
    (props.pool.assignments ?? [])
      .map(parseAssignmentEntry)
      .filter((entry): entry is { peer: string; cidr: string } => entry !== null)
      .map((entry) => entry.peer);

  return (
    <form
      class="pin-bar"
      novalidate
      onSubmit={async (event) => {
        event.preventDefault();
        setSubmitted(true);
        if (!peerRef().trim()) {
          say("Select a peer to delegate to.", true);
          return;
        }
        if (addrError()) {
          event.currentTarget.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
          return;
        }
        const raw = addr().trim();
        const normalized = raw.includes("/") ? raw : `${raw}/${unitLen()}`;
        await props.onPin(peerRef().trim(), normalized);
        setPeerRef("");
        setAddr("");
        setSubmitted(false);
      }}
    >
      <div class="pin-field">
        <span class="editor-sub-label">Delegate to peer</span>
        <span class="hint">Choose any mesh peer (stored by public key)</span>
        <RefSelect
          label="Peer to delegate IP to"
          value={peerRef()}
          placeholder="Select a peer…"
          groups={false}
          exclude={existingPeers()}
          disabled={busy()}
          onChange={setPeerRef}
        />
      </div>
      <div class="pin-field grow">
        <ValidatedInput
          id={`${uid}-pin-addr`}
          label={`IP or /${unitLen()} prefix inside ${props.resolvedCidr || props.pool.cidr}`}
          hint="Use Next free or enter a specific IP/CIDR inside this range"
          placeholder={parsedPool()?.family === "ipv4" ? "192.168.50.10/32" : "2001:db8:abcd::10/128"}
          required
          value={addr()}
          error={addrError()}
          submitted={submitted()}
          onInput={setAddr}
        />
      </div>
      <div class="pin-actions">
        <Show when={parsedPool()}>
          <button type="button" class="quiet" disabled={busy()} onClick={suggest}>
            Next free
          </button>
        </Show>
        <button type="submit" class="primary" disabled={busy() || !peerRef().trim()}>
          Pin & delegate
        </button>
      </div>
    </form>
  );
}

/** Subnets & Exports view (IPv4 + IPv6 [[export]], discovered mesh subnets with conflict checks, routes.manual). */
export function SubnetsExportsPanel(props: {
  onSteerSubnet: (cidr: string) => void;
  onOpenPeer: (id: number) => void;
}) {
  const [editingExport, setEditingExport] = createSignal<number | "new" | null>(null);
  const [manualText, setManualText] = createSignal("");
  const [editingManual, setEditingManual] = createSignal(false);
  const [familyFilter, setFamilyFilter] = createSignal<"all" | "ipv4" | "ipv6">("all");
  const subnetsDoc = () => (snapshot()?.subnets ?? null) as Doc | null;

  const allExports = createMemo(() => {
    const fromApi = (subnetsDoc()?.exports ?? []) as Doc[];
    if (fromApi.length > 0) return fromApi;
    // Fallback to live peer snapshot if older daemon doesn't return subnets
    const out: Doc[] = [];
    for (const entry of exportsConfigured()) {
      const parsed = parseIpCidr(entry.cidr);
      out.push({
        cidr: entry.cidr,
        mapped_cidr: entry.mapped_cidr ?? "",
        allow: entry.allow ?? [],
        family: parsed?.family ?? "ipv4",
        local: true,
        owner_peer_id: snapshot()?.node?.node?.peer_id ?? 0,
        owner_hostname: snapshot()?.node?.node?.hostname || "this machine",
        direct: true,
        conflicts: [],
      });
    }
    for (const row of peers()) {
      for (const cidr of row.subnets) {
        const parsed = parseIpCidr(cidr);
        out.push({
          cidr,
          mapped_cidr: "",
          allow: [],
          family: parsed?.family ?? "ipv4",
          local: false,
          owner_peer_id: row.id,
          owner_hostname: row.name,
          direct: row.direct,
          conflicts: [],
        });
      }
    }
    return out;
  });

  const filteredExports = createMemo(() =>
    allExports().filter((row) => familyFilter() === "all" || row.family === familyFilter()),
  );

  const saveExport = async (index: number | "new", entry: ExportConfig) => {
    const list = exportsConfigured();
    if (index === "new") list.push(entry);
    else list[index] = entry;
    if (await saveExports(list)) setEditingExport(null);
  };
  const deleteExport = (index: number) => {
    const list = exportsConfigured();
    list.splice(index, 1);
    saveExports(list);
  };

  const openManualEditor = () => {
    setManualText(manualRoutesConfigured().join("\n"));
    setEditingManual(true);
  };

  const saveManual = async () => {
    const items = manualText()
      .split(/[\n,\s]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    for (const item of items) {
      if (!parseIpCidr(item)) {
        say(`Invalid manual route CIDR "${item}". Use IPv4 or IPv6 CIDRs.`, true);
        return;
      }
    }
    if (await saveManualRoutes(items)) setEditingManual(false);
  };

  return (
    <div class="stack">
      <section class="panel">
        <header class="panel-head">
          <h2>Subnets</h2>
          <div class="row-actions">
            <Segmented
              label="Filter subnets by IP family"
              values={["All", "IPv4", "IPv6"]}
              value={familyFilter() === "all" ? "All" : familyFilter().toUpperCase()}
              onChange={(label) => setFamilyFilter(label === "All" ? "all" : (label.toLowerCase() as "ipv4" | "ipv6"))}
            />
            <Show when={editingExport() === null}>
              <button type="button" class="primary" onClick={() => setEditingExport("new")}>
                Export subnet
              </button>
            </Show>
          </div>
        </header>
        <p class="hint lead">
          Export local IPv4 or IPv6 LAN subnets to the mesh with optional NAT remapping and source filters. Overlapping CIDRs across peers are flagged automatically.
        </p>
        <div class="panel-inline-setting">
          <div class="label">
            <b>System router forwarding</b>
            <p class="hint">Use kernel IP forwarding instead of userspace NAT proxy so LAN devices reach remote IPv4/IPv6 subnets two-way.</p>
          </div>
          <div class="panel-head-control">
            <Switch
              label="System router forwarding"
              checked={configured("proxy.system_forward") ?? false}
              disabled={busy()}
              onChange={(value) => apply({ "proxy.system_forward": value })}
            />
            <Applies path="proxy.system_forward" />
          </div>
        </div>
        <Show when={editingExport() === "new"}>
          <ExportEditor onSave={(entry) => saveExport("new", entry)} onCancel={() => setEditingExport(null)} />
        </Show>

        <Show when={typeof editingExport() === "number"}>
          <ExportEditor
            initial={exportsConfigured()[editingExport() as number]}
            onSave={(next) => saveExport(editingExport() as number, next)}
            onCancel={() => setEditingExport(null)}
          />
        </Show>

        <div
          tabindex="0"
          role="region"
          aria-labelledby="subnets-exports-caption"
          class="table-wrapper"
        >
          <table class="responsive-table subnets-table">
            <caption id="subnets-exports-caption" class="sr-only">
              Local and discovered IPv4 and IPv6 mesh subnets
            </caption>
            <thead>
              <tr>
                <th scope="col">Subnet CIDR</th>
                <th scope="col">Family</th>
                <th scope="col">Owner</th>
                <th scope="col">Mapping / Policy</th>
                <th scope="col">Status</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              <For each={filteredExports()}>
                {(item) => {
                  const localIndex = () =>
                    item.local
                      ? exportsConfigured().findIndex(
                          (e) => e.cidr === item.cidr && (e.mapped_cidr ?? "") === (item.mapped_cidr ?? ""),
                        )
                      : -1;
                  const conflicts = () => ((item.conflicts ?? []) as string[]);
                  return (
                    <tr>
                      <th scope="row">
                        <div class="cell-stack">
                          <span class="mono">{item.cidr}</span>
                          <Show when={item.mapped_cidr}>
                            <span class="mono sub">→ {item.mapped_cidr}</span>
                          </Show>
                        </div>
                      </th>
                      <td>
                        <span class={["pill", `family-${item.family}`]}>{String(item.family).toUpperCase()}</span>
                      </td>
                      <td>
                        <Show
                          when={!item.local}
                          fallback={<span class="pill local">This machine</span>}
                        >
                          <div class="cell-stack">
                            <button type="button" class="link" onClick={() => props.onOpenPeer(item.owner_peer_id)}>
                              {peerName(item.owner_peer_id) || item.owner_hostname}
                            </button>
                            <span class="sub">{item.direct ? "direct" : "relayed"}</span>
                          </div>
                        </Show>
                      </td>
                      <td>
                        <Show when={item.allow?.length} fallback={<span class="sub">All mesh peers</span>}>
                          <span class="mono sub">allow: {(item.allow as string[]).join(", ")}</span>
                        </Show>
                        <Show when={item.path_index != null}>
                          <span class="sub"> · path #{Number(item.path_index) + 1}</span>
                        </Show>
                      </td>
                      <td>
                        <Show
                          when={conflicts().length > 0}
                          fallback={<span class="sub">{item.local ? "Exported" : "Active"}</span>}
                        >
                          <span class="pill warn" title={conflicts().join("; ")}>
                            Conflict: {conflicts()[0]}
                          </span>
                        </Show>
                      </td>
                      <td>
                        <div class="row-actions">
                          <Show
                            when={item.local && localIndex() >= 0}
                            fallback={
                              <button
                                type="button"
                                class="quiet small"
                                onClick={() => props.onSteerSubnet(item.mapped_cidr || item.cidr)}
                              >
                                Steer / Relay
                              </button>
                            }
                          >
                            <button
                              type="button"
                              class="quiet small"
                              onClick={() => setEditingExport(localIndex())}
                            >
                              Edit
                            </button>
                            <button
                              type="button"
                              class="link danger"
                              disabled={busy()}
                              onClick={() => deleteExport(localIndex())}
                            >
                              Remove
                            </button>
                          </Show>
                        </div>
                      </td>
                    </tr>
                  );
                }}
              </For>
            </tbody>
          </table>
          <Show when={!filteredExports().length}>
            <p class="empty">No subnets exported or discovered yet.</p>
          </Show>
        </div>
      </section>

      <section class="panel">
        <header class="panel-head">
          <h2>Manual route filter</h2>
          <Show when={!editingManual()}>
            <button type="button" class="quiet" onClick={openManualEditor}>
              {manualRoutesConfigured().length ? "Edit manual routes" : "Restrict routes"}
            </button>
          </Show>
        </header>
        <p class="hint lead">
          By default, LowTier installs OS routes for every discovered IPv4 and IPv6 subnet. Set manual routes to restrict this machine to an explicit IPv4/IPv6 CIDR list.
        </p>
        <Show when={!editingManual()}>
          <Show
            when={manualRoutesConfigured().length > 0}
            fallback={<p class="sub">Automatic — installing all discovered IPv4 & IPv6 peer subnets.</p>}
          >
            <div class="chip-row">
              <For each={manualRoutesConfigured()}>
                {(cidr) => <span class="mono pill">{cidr}</span>}
              </For>
              <button type="button" class="link danger" disabled={busy()} onClick={() => saveManualRoutes([])}>
                Restore automatic
              </button>
            </div>
          </Show>
        </Show>
        <Show when={editingManual()}>
          <div class="path-editor">
            <label class="editor-sub-label" for="manual-routes-box">Allowed IPv4 / IPv6 CIDRs (one per line)</label>
            <span class="hint">Example: 192.168.10.0/24 or fd00:10::/64. Leave empty to restore automatic routes.</span>
            <textarea
              id="manual-routes-box"
              rows={4}
              spellcheck={false}
              value={manualText()}
              onInput={(e) => setManualText(e.currentTarget.value)}
            />
            <div class="row-actions">
              <button type="button" class="primary" disabled={busy()} onClick={saveManual}>Save manual routes</button>
              <button type="button" class="link" onClick={() => setEditingManual(false)}>Cancel</button>
            </div>
          </div>
        </Show>
      </section>
    </div>
  );
}

/** Power IP Delegation Pools panel (IPv4 + IPv6 [[delegate]] pools, capacity bars, live peer IP pinning & lease table). */
export function DelegationPoolsPanel(props: {
  onOpenPeer: (id: number) => void;
}) {
  const [editingPool, setEditingPool] = createSignal<number | "new" | null>(null);
  const subnetsDoc = () => (snapshot()?.subnets ?? null) as Doc | null;
  const acceptDelegated = () => Boolean(configured("address.accept_delegated") ?? false);
  const myLeases = () => ((subnetsDoc()?.my_leases ?? []) as Doc[]);
  const apiPools = () => ((subnetsDoc()?.pools ?? []) as Doc[]);

  const configuredPools = () => delegatesConfigured();
  const localPoolNames = (skipIndex?: number) =>
    configuredPools()
      .filter((_, idx) => idx !== skipIndex)
      .map((p) => (p.name?.trim() || p.cidr.trim()));

  const savePool = async (index: number | "new", pool: DelegatePoolConfig) => {
    const list = configuredPools();
    if (index === "new") list.push(pool);
    else list[index] = pool;
    if (await saveDelegates(list)) setEditingPool(null);
  };

  const deletePool = async (index: number) => {
    const list = configuredPools();
    list.splice(index, 1);
    if (await saveDelegates(list)) setEditingPool(null);
  };

  const pinPeerToPool = async (poolIndex: number, peerRef: string, cidr: string) => {
    const list = configuredPools();
    const target = list[poolIndex];
    if (!target) return;
    const nextAssignments = (target.assignments ?? []).filter((entry) => {
      const parsed = parseAssignmentEntry(entry);
      return !parsed || (parsed.peer !== peerRef && parsed.cidr !== cidr);
    });
    nextAssignments.push(`${peerRef}=${cidr}`);
    target.assignments = nextAssignments;
    await saveDelegates(list);
  };

  const unpinFromPool = async (poolIndex: number, cidr: string) => {
    const list = configuredPools();
    const target = list[poolIndex];
    if (!target) return;
    target.assignments = (target.assignments ?? []).filter((entry) => {
      const parsed = parseAssignmentEntry(entry);
      return !parsed || parsed.cidr !== cidr;
    });
    await saveDelegates(list);
  };

  const findApiPool = (pool: DelegatePoolConfig) => {
    const effective = pool.name?.trim() || pool.cidr.trim();
    return apiPools().find((item) => item.local && item.name === effective);
  };

  const remotePools = createMemo(() => apiPools().filter((item) => !item.local));

  return (
    <div class="stack">
      <section class="panel">
        <header class="panel-head">
          <h2>Delegated addresses</h2>
          <div class="panel-head-control">
            <Switch
              label="Accept delegated IPs"
              checked={acceptDelegated()}
              disabled={busy()}
              onChange={(value) => apply({ "address.accept_delegated": value })}
            />
            <Applies path="address.accept_delegated" />
          </div>
        </header>
        <p class="hint lead">
          When enabled, this machine accepts IPv4/IPv6 addresses or sub-prefixes delegated by providing peers (pinned assignments or automatic pools) and installs return routes.
        </p>
        <Show
          when={myLeases().length > 0}
          fallback={
            <p class="sub">
              {acceptDelegated()
                ? "No delegated IPv4/IPv6 addresses received yet."
                : "Delegation client is off. Turn on the switch above to receive IPs from mesh providers."}
            </p>
          }
        >
          <div class="lease-chips">
            <For each={myLeases()} keyed={(lease) => `${lease.provider_peer_id}:${lease.pool_name}:${lease.cidr}`}>
              {(lease) => (
                <div class="lease-card">
                  <div class="lease-card-head">
                    <Copy text={lease().cidr} label={`Copy ${lease().cidr}`}>
                      <span class="mono">{lease().cidr}</span>
                    </Copy>
                    <span class={["pill", `family-${lease().family}`]}>{String(lease().family).toUpperCase()}</span>
                    <span class="pill">{lease().is_static ? "Static pin" : "Dynamic"}</span>
                    <Show when={lease().default_route}>
                      <span class="pill">Default route</span>
                    </Show>
                  </div>
                  <span class="sub">
                    Pool <b>{lease().pool_name}</b> ({lease().pool_cidr}) · Provider{" "}
                    <button type="button" class="link" onClick={() => props.onOpenPeer(lease().provider_peer_id)}>
                      {peerName(lease().provider_peer_id) || lease().provider_hostname}
                    </button>
                  </span>
                </div>
              )}
            </For>
          </div>
        </Show>
      </section>

      <section class="panel">
        <header class="panel-head">
          <h2>Delegation pools</h2>
          <Show when={editingPool() === null}>
            <button type="button" class="primary" onClick={() => setEditingPool("new")}>
              New delegation pool
            </button>
          </Show>
        </header>
        <p class="hint lead">
          Carve out IPv4 or IPv6 addresses and sub-prefixes from a range you own and delegate them to specific peers or automatically across the mesh. Applies live.
        </p>

        <Show when={editingPool() === "new"}>
          <DelegatePoolEditor
            existingNames={localPoolNames()}
            onSave={(pool) => savePool("new", pool)}
            onCancel={() => setEditingPool(null)}
          />
        </Show>

        <Show when={!configuredPools().length && editingPool() !== "new"}>
          <p class="empty">
            No local delegation pools. Create one to delegate IPv4 (e.g. 192.168.50.0/24 → /32) or IPv6 (e.g. 2001:db8:abcd::/64 → /128 or /56 → /64) addresses to peers.
          </p>
        </Show>

        <div class="pool-list">
          <For each={configuredPools()}>
            {(pool, index) => {
              const live = () => findApiPool(pool);
              const effectiveName = () => pool.name?.trim() || pool.cidr.trim();
              const resolvedCidr = () => String(live()?.resolved_cidr || (pool.cidr.toLowerCase() === "auto" ? "" : pool.cidr));
              const parsed = () => parseIpCidr(resolvedCidr());
              const family = () => String(live()?.family || parsed()?.family || "ipv6");
              const unitLen = () => Number(live()?.prefix_len ?? pool.prefix_len ?? (family() === "ipv4" ? 32 : 128));
              const totalSlotsStr = () => {
                if (live()?.total_slots) return String(live()!.total_slots);
                const cap = poolCapacity(resolvedCidr(), unitLen());
                return cap != null ? cap.toString() : "0";
              };
              const usedSlots = () => Number(live()?.used_slots ?? (pool.assignments?.length ?? 0));
              const meterMax = () => {
                try {
                  const big = BigInt(totalSlotsStr());
                  if (big <= 0n) return 1;
                  return big > 1_000_000n ? 1_000_000 : Number(big);
                } catch {
                  return 1;
                }
              };
              const meterVal = () => {
                try {
                  const big = BigInt(totalSlotsStr());
                  if (big <= 0n) return 0;
                  if (big > 1_000_000n) return Math.min(1_000_000, Math.max(usedSlots() > 0 ? 1 : 0, Math.round((usedSlots() / Number(big)) * 1_000_000)));
                  return Math.min(meterMax(), usedSlots());
                } catch {
                  return 0;
                }
              };
              const liveLeases = () => ((live()?.leases ?? []) as Doc[]);
              const usedCidrs = () => [
                ...(pool.assignments ?? [])
                  .map(parseAssignmentEntry)
                  .filter((e): e is { peer: string; cidr: string } => e !== null)
                  .map((e) => e.cidr),
                ...liveLeases().map((l) => String(l.cidr)),
              ];
              const captionId = () => `pool-leases-${index()}`;

              return (
                <article class="pool-card">
                  <Show
                    when={editingPool() === index()}
                    fallback={
                      <>
                        <header class="pool-card-head">
                          <div class="pool-title">
                            <h3>{effectiveName()}</h3>
                            <span class="mono">{resolvedCidr() || pool.cidr}</span>
                            <span class={`pill family-${family()}`}>{family().toUpperCase()}</span>
                            <span class="pill">/{unitLen()} per peer</span>
                            <span class={`pill state-${live()?.state ?? "active"}`}>{live()?.state ?? "active"}</span>
                            <Show when={pool.auto}><span class="pill">Auto-lease</span></Show>
                            <Show when={pool.default_route}><span class="pill">Default route</span></Show>
                            <Show when={pool.proxy_arp}><span class="pill">Proxy ARP</span></Show>
                            <Show when={pool.proxy_ndp}><span class="pill">Proxy NDP</span></Show>
                          </div>
                          <div class="row-actions">
                            <button type="button" class="quiet small" onClick={() => setEditingPool(index())}>Edit</button>
                            <button type="button" class="link danger" disabled={busy()} onClick={() => deletePool(index())}>Delete</button>
                          </div>
                        </header>

                        <Show when={live()?.status_detail}>
                          <p class="hint">{live()!.status_detail}</p>
                        </Show>

                        <div class="pool-utilization">
                          <div class="pool-utilization-meta">
                            <span>
                              Utilization: <b>{usedSlots()}</b> / {formatSlotCount(totalSlotsStr())} slots
                              {live() ? ` (${live()!.static_slots ?? 0} static · ${live()!.dynamic_slots ?? 0} dynamic)` : ""}
                            </span>
                            <Show when={pool.exclude?.length}>
                              <span class="sub">Excluded: {pool.exclude!.join(", ")}</span>
                            </Show>
                          </div>
                          <ProgressBar
                            value={meterVal()}
                            max={meterMax()}
                            label={`${effectiveName()} pool utilization: ${usedSlots()} of ${formatSlotCount(totalSlotsStr())} slots used`}
                          />
                        </div>

                        <Show when={liveLeases().length > 0}>
                          <div tabindex="0" role="region" aria-labelledby={captionId()} class="table-wrapper compact">
                            <table class="responsive-table leases-table">
                              <caption id={captionId()} class="sr-only">
                                Active leases and static pins in pool {effectiveName()}
                              </caption>
                              <thead>
                                <tr>
                                  <th scope="col">Delegated CIDR</th>
                                  <th scope="col">Assignee Peer</th>
                                  <th scope="col">Mode</th>
                                  <th scope="col">Status</th>
                                  <th scope="col">Actions</th>
                                </tr>
                              </thead>
                              <tbody>
                                <For each={liveLeases()}>
                                  {(lease) => (
                                    <tr>
                                      <th scope="row" class="mono">{lease.cidr}</th>
                                      <td>
                                        <Show
                                          when={lease.assignee_peer_id}
                                          fallback={<span class="mono sub">{refLabel(lease.assignee_ref || "") || shortKey(lease.assignee_ref)}</span>}
                                        >
                                          <button type="button" class="link" onClick={() => props.onOpenPeer(lease.assignee_peer_id)}>
                                            {peerName(lease.assignee_peer_id) || lease.assignee_hostname}
                                          </button>
                                        </Show>
                                      </td>
                                      <td>{lease.is_static ? "Static pin" : "Dynamic lease"}</td>
                                      <td>
                                        <Show
                                          when={lease.active}
                                          fallback={<span class="sub">Pinned (offline)</span>}
                                        >
                                          <span>
                                            Active
                                            <Show when={Number(lease.valid_until_unix_ms) > now()}>
                                              <span class="sub"> · renews in {ago(Number(lease.valid_until_unix_ms) - now())}</span>
                                            </Show>
                                          </span>
                                        </Show>
                                      </td>
                                      <td>
                                        <Show when={lease.is_static}>
                                          <button
                                            type="button"
                                            class="link danger"
                                            disabled={busy()}
                                            onClick={() => unpinFromPool(index(), lease.cidr)}
                                          >
                                            Unpin
                                          </button>
                                        </Show>
                                      </td>
                                    </tr>
                                  )}
                                </For>
                              </tbody>
                            </table>
                          </div>
                        </Show>

                        <PinAssignmentBar
                          pool={pool}
                          resolvedCidr={resolvedCidr()}
                          usedCidrs={usedCidrs()}
                          onPin={(peerRef, cidr) => pinPeerToPool(index(), peerRef, cidr)}
                        />
                      </>
                    }
                  >
                    <DelegatePoolEditor
                      initial={pool}
                      existingNames={localPoolNames(index())}
                      onSave={(next) => savePool(index(), next)}
                      onCancel={() => setEditingPool(null)}
                    />
                  </Show>
                </article>
              );
            }}
          </For>
        </div>
      </section>

      <Show when={remotePools().length > 0}>
        <section class="panel">
          <header class="panel-head">
            <h2>Remote mesh delegation pools</h2>
          </header>
          <div class="pool-list">
            <For each={remotePools()}>
              {(pool) => (
                <article class="pool-card remote">
                  <header class="pool-card-head">
                    <div class="pool-title">
                      <h3>{pool.name}</h3>
                      <span class="mono">{pool.cidr}</span>
                      <span class={`pill family-${pool.family}`}>{String(pool.family).toUpperCase()}</span>
                      <span class="pill">/{pool.prefix_len} per peer</span>
                      <Show when={pool.auto}><span class="pill">Auto-lease</span></Show>
                      <Show when={pool.default_route}><span class="pill">Default route</span></Show>
                    </div>
                    <span class="sub">
                      Provider{" "}
                      <button type="button" class="link" onClick={() => props.onOpenPeer(pool.provider_peer_id)}>
                        {peerName(pool.provider_peer_id) || pool.provider_hostname}
                      </button>
                    </span>
                  </header>
                  <p class="sub">
                    {pool.used_slots ?? 0} active lease(s) of {formatSlotCount(pool.total_slots)} slots
                  </p>
                </article>
              )}
            </For>
          </div>
        </section>
      </Show>
    </div>
  );
}
