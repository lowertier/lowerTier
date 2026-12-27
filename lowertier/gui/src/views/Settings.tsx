import { For, Match, Show, Switch as Pick, createEffect, createMemo, createSignal, createStore, onSettled } from "solid-js";
import { Collapsible, CollapsiblePanel, CollapsibleTrigger } from "@ui-sdk/solid/collapsible";
import { fromToml, rpc, toToml, type Doc } from "../api";
import { Dialog, Segmented, Switch } from "../components/controls";
import BindAddresses from "../components/BindAddresses";
import OutgoingInterfaces from "../components/OutgoingInterfaces";
import { apply, busy, config, configured, loadSchema, lookup, readDefaultBootstrapPeers, restartPending, say, schema, writeDefaultBootstrapPeers, type OptionSpec } from "../config";
import { words } from "../format";
import { SETTINGS_PAGE_TITLES, SETTINGS_PAGES, shouldInterceptClick, type Page } from "../router";
import { selection, snapshot } from "../store";
import { credentialChanges, guiChanges, guiRules, overlaySubnet, REDACTED, ROUTING_PATHS, secretChanges, secretSource, type Changes, type GuiRule, type HostInterface, type SecretSource } from "../settingsModel";

const ORDER = ["node", "network", "identity", "address", "tun", "transport", "peer", "nat", "underlay", "discovery", "relay", "routes", "export", "delegate", "proxy", "forward", "dns", "acl", "camouflage", "limits", "l2", "log", "control", "gui"];
export const PAGES = SETTINGS_PAGES;
export type { Page };
export const PAGE_TITLES = SETTINGS_PAGE_TITLES;
// Curated sections per page. "All options" lists the full registry.
const LAYOUT: Record<Exclude<Page, "advanced">, [string, string[]][]> = {
  general: [
    ["This machine", ["node.hostname", "address.dhcp", "address.ipv4", "address.ipv6"]],
    ["Virtual interface", ["tun.mode", "network.interface_mode", "l2.bridge", "tun.mtu"]],
    ["Network", ["network.name", "dns.accept", "dns.zone"]],
    ["Logs", ["log.console"]],
  ],
  keys: [
    ["Network admission", ["network.secret"]],
    ["Identity", ["identity.private_key", "identity.public_key"]],
    ["Credential issuing", ["network.credential_file"]],
    ["Remote control", ["control.keys", "control.groups", "control.secret", "control.grant"]],
  ],
  access: [
    ["Management interface", ["gui.allow", "gui.enabled", "gui.port", "gui.loopback_port"]],
    ["Firewall", ["acl"]],
    ["Control channel", ["control.default", "control.allow", "control.token_group"]],
  ],
  connectivity: [
    ["Outgoing interfaces & bind IPs", ["underlay.interfaces", "underlay.addresses"]],
    ["Listeners", ["transport.listen", "transport.advertise", "transport.protocols", "transport.prefer", "transport.parallel"]],
    ["Port 443 / SNI passthrough", ["camouflage.passthrough.mode", "camouflage.passthrough.tcp", "camouflage.passthrough.udp", "camouflage.passthrough.whitelist"]],
    ["Bootstrap peers", ["peer"]],
    ["NAT traversal", ["nat.udp_punch", "nat.tcp_punch", "nat.stun", "nat.stun_v6"]],
    ["Discovery", ["discovery.trackers"]],
  ],
};

const LABELS: Record<string, string> = {
  "node.hostname": "Machine name",
  "address.dhcp": "Automatic address",
  "address.ipv4": "IPv4 address",
  "address.ipv6": "IPv6 address",
  "tun.mode": "Interface",
  "network.interface_mode": "Packet mode",
  "l2.bridge": "Ethernet bridging",
  "tun.mtu": "MTU",
  "network.name": "Network name",
  "dns.accept": "Accept DNS",
  "dns.zone": "DNS zone",
  "log.console": "Console log level",
  "network.credential_file": "Issued credential store",
  "control.keys": "Pinned remote keys",
  "control.groups": "Remote control groups",
  "control.grant": "Remote control grants",
  "gui.enabled": "Serve the interface",
  "gui.port": "Overlay port",
  "gui.loopback_port": "Loopback port",
  "control.default": "Default remote target",
  "control.allow": "Allowed remote peers",
  "control.token_group": "Token group",
  "transport.listen": "Listen on",
  "transport.advertise": "Advertised addresses",
  "transport.protocols": "Protocols",
  "transport.prefer": "Preferred protocol",
  "transport.parallel": "Parallel connections",
  "underlay.interfaces": "Outgoing interfaces",
  "underlay.addresses": "Bind IP addresses",
  "camouflage.passthrough.mode": "Passthrough mode",
  "camouflage.passthrough.tcp": "Local TCP/TLS server",
  "camouflage.passthrough.udp": "Local UDP/QUIC server",
  "camouflage.passthrough.whitelist": "SNI whitelist",
  peer: "Bootstrap peers",
  "nat.udp_punch": "UDP hole punching",
  "nat.tcp_punch": "TCP hole punching",
  "nat.stun": "STUN servers",
  "nat.stun_v6": "IPv6 STUN servers",
  "discovery.trackers": "Trackers",
};

const GROUPED = new Set(["network.secret_file", "network.credential", "identity.private_key_file", "identity.credential_root", "control.secret_file", "gui.open", "acl.tcp_ports", "acl.udp_ports"]);

function text(option: OptionSpec, value: any): string {
  if (value == null) return "";
  if (["list", "intlist"].includes(option.kind)) return value.join("\n");
  if (["table", "tables"].includes(option.kind)) {
    const keys = option.path.split(".");
    const doc: any = {};
    let table = doc;
    for (const part of keys.slice(0, -1)) table = table[part] = {};
    table[keys[keys.length - 1]] = value;
    return toToml(doc);
  }
  return String(value);
}

function parsed(option: OptionSpec, input: string): unknown {
  const trimmed = input.trim();
  if (!trimmed) return null;
  switch (option.kind) {
    case "int": {
      const number = Number(trimmed);
      if (!Number.isInteger(number)) throw new Error(`${option.path}: "${trimmed}" is not an integer.`);
      return number;
    }
    case "list":
      return trimmed.split(/[\n,]/).map((item) => item.trim()).filter(Boolean);
    case "intlist":
      return trimmed.split(/[\n,]/).map((item) => item.trim()).filter(Boolean).map((item) => {
        const number = item.startsWith("0x") ? parseInt(item.slice(2), 16) : Number(item);
        if (!Number.isInteger(number)) throw new Error(`${option.path}: "${item}" is not an integer.`);
        return number;
      });
    case "table":
    case "tables": {
      const value = lookup(fromToml(trimmed), option.path);
      if (value == null) throw new Error(`${option.path}: use ${option.kind === "table" ? `[${option.path}]` : `[[${option.path}]]`} tables.`);
      return value;
    }
    default:
      return trimmed;
  }
}

export default function Settings(props: { page: Page; onPage: (page: Page) => void; onRouting: () => void; onAddMachine: () => void }) {
  onSettled(() => {
    loadSchema();
  });
  const [filter, setFilter] = createSignal("");
  const [raw, setRaw] = createSignal(false);
  const [pending, setPending] = createStore<Record<string, any>>({});
  const [access, setAccess] = createSignal<GuiRule[] | null>(null);
  const draft = (path: string) => path in pending ? pending[path] : configured(path);
  const credentialMode = () => draft("network.credential") != null;
  const subnet = () => overlaySubnet(draft("address.ipv4") || snapshot()?.node?.node?.ipv4_addr);
  const accessRules = () => access() ?? guiRules(configured("gui.allow"), configured("gui.open"));
  const changed = () => Object.keys(pending).length + (access() ? 1 : 0);
  const sameValue = (a: unknown, b: unknown) => {
    if (Object.is(a, b)) return true;
    if (a == null && b == null) return true;
    try {
      return JSON.stringify(a) === JSON.stringify(b);
    } catch {
      return false;
    }
  };
  const editMany = (changes: Changes) => setPending((state) => {
    for (const [path, value] of Object.entries(changes)) {
      if (sameValue(value, configured(path))) delete state[path];
      else state[path] = value;
    }
  });
  const undo = (paths: string[]) => setPending((state) => {
    paths.forEach((path) => delete state[path]);
  });
  const edit = (path: string, value: unknown) => {
    if (path === "network.credential") editMany(credentialChanges(String(value)));
    else setPending((state) => {
      if (sameValue(value, configured(path))) delete state[path];
      else state[path] = value;
    });
  };
  const discard = () => {
    undo(Object.keys(pending));
    setAccess(null);
  };
  // Drafts belong to the selected daemon, instance, and remote target.
  const target = createMemo(() => JSON.stringify([selection().node, selection().instance, selection().remote, snapshot()?.instance]));
  createEffect(() => target(), () => discard(), { defer: true });

  const matches = (paths: string[], extra = "") => {
    const query = filter().trim().toLowerCase();
    return !query || `${extra} ${schema().filter((option) => paths.includes(option.path)).map((option) => `${option.path} ${option.doc}`).join(" ")}`.toLowerCase().includes(query);
  };
  const sections = createMemo((): [string, OptionSpec[]][] => {
    if (props.page !== "advanced") {
      return LAYOUT[props.page]
        .map(([title, paths]): [string, OptionSpec[]] => [title, paths.flatMap((path) => schema().find((option) => option.path === path) ?? [])])
        .filter(([, options]) => options.length);
    }
    const groups = new Map<string, OptionSpec[]>();
    for (const option of schema()) {
      if (GROUPED.has(option.path) || ROUTING_PATHS.has(option.path)) continue;
      const paths = option.path === "network.secret" ? [option.path, "network.secret_file", "network.credential"]
        : option.path === "identity.private_key" ? [option.path, "identity.private_key_file", "identity.credential_root"]
        : option.path === "control.secret" ? [option.path, "control.secret_file"]
        : option.path === "gui.allow" ? [option.path, "gui.open"]
        : option.path === "acl" ? [option.path, "acl.tcp_ports", "acl.udp_ports"] : [option.path];
      if (!matches(paths, option.path === "network.credential_file" ? "Issued credential store" : "")) continue;
      const section = option.path.split(".")[0];
      if (!groups.has(section)) groups.set(section, []);
      groups.get(section)!.push(option);
    }
    return [...groups.entries()]
      .sort(([a], [b]) => {
        const rank = (name: string) => ORDER.indexOf(name) + 1 || ORDER.length + 1;
        return rank(a) - rank(b);
      })
      .map(([name, options]): [string, OptionSpec[]] => [words(name), options]);
  });

  const save = async () => {
    try {
      const changes: Changes = {};
      for (const [path, value] of Object.entries(pending)) {
        const option = schema().find((item) => item.path === path)!;
        changes[path] = typeof value === "string" ? parsed(option, value) : value;
      }
      for (const path of ["network.secret", "identity.private_key", "control.secret"]) {
        if (path === "network.secret" && credentialMode()) continue;
        const source = secretSource(draft(path), draft(`${path}_file`));
        const selected = source === "file" ? `${path}_file` : path;
        if (source !== "automatic" && selected in changes && changes[selected] == null) throw new Error(`Enter ${source === "file" ? "a file path" : "a value"} for ${path}.`);
      }
      if (credentialMode() && "network.credential" in changes && changes["network.credential"] == null) throw new Error("Enter a signed credential.");
      if (access()) Object.assign(changes, guiChanges(access()!, subnet()));
      if (await apply(changes)) discard();
    } catch (caught) {
      say(caught instanceof Error ? caught.message : String(caught), true);
    }
  };

  const Applies = (props: { paths: string[] }) => (
    <span class={["applies", { pending: props.paths.some(restartPending) }]}>
      {props.paths.some(restartPending) ? "restart pending" : schema().find((option) => option.path === props.paths[0])?.apply}
    </span>
  );

  const Row = (props: { option: OptionSpec; label?: string; help?: string; resetLabel?: string; placeholder?: string }) => {
    const path = props.option.path;
    const value = () => configured(path);
    const edited = () => path in pending;
    const name = path.split(".").slice(1).join(".") || path;
    const defaultPlaceholder = () => {
      if (props.placeholder) return props.placeholder;
      if (path === "address.ipv6") {
        const activeV6 = snapshot()?.node?.node?.ipv6_addr;
        return activeV6 ? `Auto (${activeV6})` : "Auto (intra-mesh ULA)";
      }
      return props.option.secret
        ? (value() === REDACTED ? "Set, unchanged" : props.resetLabel ?? "Not set")
        : props.option.default || (props.option.type === "string" ? "Not set" : props.option.type);
    };
    return (
      <div class={["row", { edited: edited() }]}>
        <div class="label"><b>{props.label ?? LABELS[path] ?? words(name)}</b><code>{path}</code><p>{props.help ?? props.option.doc}</p></div>
        <div class={["control", { column: ["list", "intlist", "tables", "table"].includes(props.option.kind) }]}>
          <Pick fallback={
            <input type={props.option.secret ? "password" : "text"} autocomplete="off" spellcheck={false} aria-label={path}
              placeholder={defaultPlaceholder()}
              value={props.option.secret ? (edited() ? draft(path) ?? "" : "") : edited() ? draft(path) ?? "" : text(props.option, value())}
              onInput={(event) => edit(path, event.currentTarget.value)} />
          }>
            <Match when={props.option.kind === "enum"}><Segmented label={path} values={props.option.values} value={draft(path) ?? props.option.default} onChange={(value) => edit(path, value)} /></Match>
            <Match when={props.option.kind === "bool"}><Switch label={path} checked={(draft(path) ?? props.option.default === "true") === true} onChange={(checked) => edit(path, checked)} /></Match>
            <Match when={["list", "intlist", "tables", "table"].includes(props.option.kind)}>
              <textarea rows={props.option.kind === "tables" || props.option.kind === "table" || path === "camouflage.passthrough.whitelist" ? 6 : 3} spellcheck={false} aria-label={path}
                placeholder={props.option.kind === "table" ? `[${path}]` : props.option.kind === "tables" ? `[[${path}]]\n${props.option.fields.map((field) => `${field} = ""`).join("\n")}` : path === "camouflage.passthrough.whitelist" ? "One domain or *.domain wildcard per line" : "One per line"}
                value={edited() ? draft(path) ?? "" : value() == null && path === "camouflage.passthrough.whitelist" ? props.option.default : text(props.option, value())} onInput={(event) => edit(path, event.currentTarget.value)} />
            </Match>
          </Pick>
          <span class="row-meta"><Applies paths={[path]} />
            <Show when={value() != null && !edited() && path !== "network.credential"}><button type="button" class="link" onClick={() => edit(path, null)}>{props.resetLabel ?? "Reset"}</button></Show>
            <Show when={edited()}><button type="button" class="link" onClick={() => undo(path === "network.credential" ? Object.keys(credentialChanges("")) : [path])}>Undo</button></Show>
          </span>
        </div>
      </div>
    );
  };

  const Secret = (props: { path: string; label: string; automatic?: string }) => {
    const paths = [props.path, `${props.path}_file`, ...(props.path === "identity.private_key" ? ["identity.public_key"] : [])];
    const source = () => secretSource(draft(props.path), draft(`${props.path}_file`));
    const selected = () => source() === "file" ? `${props.path}_file` : props.path;
    const choose = (next: SecretSource) => {
      if (next === secretSource(configured(props.path), configured(`${props.path}_file`))) undo(paths);
      else editMany(secretChanges(props.path, next));
    };
    return (
      <div class={["row", { edited: paths.some((path) => path in pending) }]}>
        <div class="label"><b>{props.label}</b><p>{props.path === "identity.private_key" ? "The public key comes from this identity key." : "Choose one source for this secret."}</p></div>
        <div class="control column">
          <select aria-label={`${props.label} source`} value={source()} onChange={(event) => choose(event.currentTarget.value as SecretSource)}>
            <Show when={props.automatic} fallback={<option value="automatic" disabled>Choose a source</option>}><option value="automatic">{props.automatic}</option></Show>
            <option value="value">Value</option><option value="file">File</option>
          </select>
          <Show when={source() !== "automatic"}>
            <input type={source() === "value" ? "password" : "text"} autocomplete="off" spellcheck={false} aria-label={selected()}
              placeholder={source() === "file" ? "Path on this machine" : configured(props.path) === REDACTED && !(props.path in pending) ? "Set, unchanged" : "Enter a value"}
              value={source() === "file" ? draft(selected()) ?? "" : selected() in pending ? draft(selected()) ?? "" : ""}
              onInput={(event) => editMany(secretChanges(props.path, source(), event.currentTarget.value))} />
            <code>{selected()}</code>
          </Show>
          <Show when={source() === "automatic" && props.automatic}><p class="hint">{props.path === "identity.private_key" ? "A key is generated when no key is stored. Clearing a stored key changes the node identity after restart." : "Remote control uses the configured key permissions."}</p></Show>
          <span class="row-meta"><Applies paths={paths} /><Show when={paths.some((path) => path in pending)}><button type="button" class="link" onClick={() => undo(paths)}>Undo</button></Show></span>
        </div>
      </div>
    );
  };

  const Authentication = () => {
    const paths = Object.keys(credentialChanges(""));
    const choose = (credential: boolean) => {
      if (credential === (configured("network.credential") != null)) undo(paths);
      else if (credential) editMany(credentialChanges(""));
      else editMany({ "network.credential": null, "network.secret": "", "network.secret_file": null });
    };
    return <>
      <div class="row"><div class="label"><b>Network authentication</b><p>Use a shared secret or a signed credential.</p></div>
        <div class="control"><select aria-label="Network authentication" value={credentialMode() ? "credential" : "secret"} onChange={(event) => choose(event.currentTarget.value === "credential")}>
          <option value="secret">Shared secret</option><option value="credential">Signed credential</option>
        </select></div>
      </div>
      <Show when={credentialMode()} fallback={<Secret path="network.secret" label="Network secret" />}>
        <Row option={schema().find((option) => option.path === "network.credential")!} label="Signed credential" help="The bundle supplies the identity key and root metadata. An explicit root pin must match the bundle." />
      </Show>
      <Show when={paths.some((path) => path in pending)}><p class="hint">Authentication changes take effect after an instance restart.</p></Show>
    </>;
  };

  const Access = () => {
    const change = (index: number, value: Partial<GuiRule>) => setAccess(accessRules().map((rule, at) => at === index ? { ...rule, ...value } : { ...rule }));
    return <div class={["row", { edited: access() != null }]}>
      <div class="label"><b>Source networks</b><p>Each source network may require an access key. Any matching rule without a key takes priority.</p><code>gui.allow · gui.open</code></div>
      <div class="control column">
        <div class="access-rules">
          <div class="access-rule access-heading"><span>Source CIDR</span><span>Require key</span><span /></div>
          <For each={accessRules()} keyed={false}>{(rule, index) => <div class="access-rule">
            <Show when={!rule().overlayDefault} fallback={<span>Overlay subnet {subnet() ? `(${subnet()})` : "(automatic)"}</span>}>
              <input type="text" aria-label={`Source CIDR ${index + 1}`} value={rule().cidr} placeholder="192.0.2.0/24" onInput={(event) => change(index, { cidr: event.currentTarget.value })} />
            </Show>
            <Switch label={`Require key for source ${index + 1}`} checked={rule().requireKey} onChange={(requireKey) => change(index, { requireKey })} />
            <button type="button" class="link" aria-label={`Remove source ${index + 1}`} onClick={() => setAccess(accessRules().filter((_, at) => at !== index).map((rule) => ({ ...rule })))}>Remove</button>
          </div>}</For>
        </div>
        <div class="row-meta"><button type="button" class="link" onClick={() => setAccess([...accessRules().map((rule) => ({ ...rule })), { cidr: "", requireKey: true }])}>Add source</button>
          <button type="button" class="link" onClick={() => setAccess(guiRules(undefined))}>Use default overlay access</button>
          <Show when={access()}><button type="button" class="link" onClick={() => setAccess(null)}>Undo</button></Show><Applies paths={["gui.allow", "gui.open"]} />
        </div>
      </div>
    </div>;
  };

  const BootstrapPeers = (optionProps: { option: OptionSpec }) => {
    const netName = () => String(draft("network.name") ?? "default").trim() || "default";
    const [savedDefaults, setSavedDefaults] = createSignal<string[]>(() => readDefaultBootstrapPeers(netName()));
    createEffect(
      () => netName(),
      (name) => {
        setSavedDefaults(readDefaultBootstrapPeers(name));
      },
    );
    const currentUris = () =>
      ((draft("peer") ?? []) as Doc[])
        .map((item) => (typeof item?.uri === "string" ? item.uri.trim() : ""))
        .filter(Boolean);
    const saveDefaults = () => {
      const next = writeDefaultBootstrapPeers(netName(), currentUris());
      setSavedDefaults(next);
      say(next.length ? `Saved ${next.length} default bootstrap peer(s) for ${netName()}.` : `Cleared default bootstrap peers for ${netName()}.`);
    };
    const applyDefaults = () => {
      const defaults = savedDefaults();
      if (!defaults.length) return;
      edit("peer", defaults.map((uri) => ({ uri })));
    };
    return <div class="bootstrap-settings">
      <Row option={optionProps.option} label={`Configured peers (${currentUris().length})`} />
      <div class="row">
        <div class="label">
          <b>Default for network “{netName()}”</b>
          <p>Pre-select these peers when creating join codes or apply them to this node.</p>
        </div>
        <div class="control column">
          <div class="row-meta">
            <span class="hint">{savedDefaults().length ? `${savedDefaults().length} saved (${savedDefaults().slice(0, 2).join(", ")}${savedDefaults().length > 2 ? ", …" : ""})` : "No default saved"}</span>
            <button type="button" class="link" onClick={saveDefaults}>Save current as default</button>
            <Show when={savedDefaults().length > 0}>
              <button type="button" class="link" onClick={applyDefaults}>Apply saved default</button>
            </Show>
          </div>
        </div>
      </div>
    </div>;
  };

  const Option = (props: { option: OptionSpec }) => <Pick fallback={<Row option={props.option} />}>
    <Match when={props.option.path === "underlay.interfaces"}>
      <OutgoingInterfaces
        value={draft("underlay.interfaces")}
        configured={configured("underlay.interfaces")}
        edited={"underlay.interfaces" in pending}
        hostInterfaces={(snapshot()?.node?.network_interfaces ?? []) as HostInterface[]}
        applyLabel={props.option.apply}
        restartPending={restartPending("underlay.interfaces")}
        onChange={(next) => edit("underlay.interfaces", next)}
        onUndo={() => undo(["underlay.interfaces"])}
      />
    </Match>
    <Match when={props.option.path === "underlay.addresses"}>
      <BindAddresses
        value={draft("underlay.addresses")}
        configured={configured("underlay.addresses")}
        edited={"underlay.addresses" in pending}
        hostInterfaces={(snapshot()?.node?.network_interfaces ?? []) as HostInterface[]}
        applyLabel={props.option.apply}
        restartPending={restartPending("underlay.addresses")}
        onChange={(next) => edit("underlay.addresses", next)}
        onUndo={() => undo(["underlay.addresses"])}
      />
    </Match>
    <Match when={props.option.path === "peer"}><BootstrapPeers option={props.option} /></Match>
    <Match when={props.option.path === "network.secret"}><Authentication /></Match>
    <Match when={props.option.path === "network.credential_file"}><Row option={props.option} label="Issued credential store" help="Stores credentials issued by this machine. This file does not supply a credential for joining the network." /></Match>
    <Match when={props.option.path === "identity.private_key"}>
      <Show when={!credentialMode()} fallback={<p class="hint credential-identity">The signed credential supplies the identity key.</p>}><Secret path="identity.private_key" label="Identity key" automatic="Generate automatically" /></Show>
      <Show when={credentialMode()}><details class="advanced-setting" open={filter().toLowerCase().includes("root")}><summary>Root trust pin</summary><Row option={schema().find((option) => option.path === "identity.credential_root")!} label="Root trust pin" help="Optional trusted root. A replacement credential must match this pin." /></details></Show>
    </Match>
    <Match when={props.option.path === "identity.public_key"}>
      <div class="row"><div class="label"><b>Public key</b><p>Derived from the identity key. Use this value to pin this machine on another peer.</p></div>
        <div class="control column"><input type="text" aria-label="identity.public_key" readonly value={configured("identity.public_key") ?? ""} /><Show when={"identity.public_key" in pending}><p class="hint">The value updates after the identity change takes effect.</p></Show></div>
      </div>
    </Match>
    <Match when={props.option.path === "control.secret"}><Secret path="control.secret" label="Control secret" automatic="No shared secret" /></Match>
    <Match when={props.option.path === "gui.allow"}><Access /></Match>
    <Match when={props.option.path === "acl"}><Row option={props.option} label="Access rules and ports" help="Edit the complete ACL here, including tcp_ports and udp_ports. Other settings keep these rules unchanged." /></Match>
    <Match when={props.option.path === "camouflage.admission_secret"}><Row option={props.option} label="Admission secret override"
      help={credentialMode() ? "Signed credentials have no shared network secret. Explicit decoy forwarding requires an admission secret of at least 16 bytes." : "Camouflage, decoy forwarding, and admission reuse the network secret automatically when this override is absent."}
      resetLabel={credentialMode() ? "Remove override" : "Use network secret"} /></Match>
  </Pick>;

  const advanced = () => props.page === "advanced";
  return (
    <div class="settings-layout">
      <nav class="subnav" aria-label="Settings pages">
        <For each={PAGES}>
          {(page) => (
            <a
              href={`/settings/${page}`}
              aria-current={props.page === page ? "page" : undefined}
              onClick={(event) => {
                if (!shouldInterceptClick(event)) return;
                event.preventDefault();
                props.onPage(page);
              }}
            >
              {PAGE_TITLES[page]}
            </a>
          )}
        </For>
      </nav>
      <div class={["stack", "settings", { dirty: changed() > 0, curated: !advanced() }]}>
        <Show when={advanced()}>
          <div class="toolbar">
            <input type="search" class="search" placeholder="Find an option" aria-label="Find an option" value={filter()} onInput={(event) => setFilter(event.currentTarget.value)} />
            <button type="button" class="quiet" aria-pressed={raw() ? "true" : "false"} onClick={() => setRaw(!raw())}>{raw() ? "Show form" : "Show TOML"}</button>
          </div>
        </Show>
        <Show when={props.page === "keys"}><JoinCodes onAddMachine={props.onAddMachine} /></Show>
        <Show when={!(advanced() && raw())} fallback={<section class="panel"><pre class="toml">{config() ? toToml(config()!.desired ?? config()!.active ?? {}) : "Loading…"}</pre></section>}>
          <Show when={config()} fallback={<p class="empty">Loading settings…</p>}>
            <Show when={advanced() && matches([...ROUTING_PATHS], "Routing paths groups exit")}><section class="panel routing-settings"><div><b>Routing</b><p class="hint">Paths, groups, route policy, relay use, transit, speed tests, and exit service live on the Routes page.</p></div><button type="button" class="quiet" disabled={changed() > 0} onClick={props.onRouting}>Open Routes</button></section></Show>
            <For each={sections()}>
              {([title, options]) => (
                <Show
                  when={advanced()}
                  fallback={
                    <section class="panel settings-group">
                      <h2>{title}</h2>
                      <For each={options}>{(option) => <Option option={option} />}</For>
                    </section>
                  }
                >
                  <Collapsible class="panel settings-group" defaultOpen={filter().trim() !== "" || ["Node", "Network", "Identity", "Tun"].includes(title)}>
                    <CollapsibleTrigger class="settings-collapse-trigger">
                      <h2>{title}</h2>
                    </CollapsibleTrigger>
                    <CollapsiblePanel>
                      <For each={options}>{(option) => <Option option={option} />}</For>
                    </CollapsiblePanel>
                  </Collapsible>
                </Show>
              )}
            </For>
            <Show when={advanced() && schema().length && !sections().length && !matches([...ROUTING_PATHS], "Routing paths groups exit")}><p class="empty">No option matches.</p></Show>
          </Show>
        </Show>
        <Show when={changed()}><div class="savebar" role="region" aria-label="Unsaved changes"><span>{changed() === 1 ? "1 unsaved change" : `${changed()} unsaved changes`}</span>
          <button type="button" class="link" onClick={discard} disabled={busy()}>Discard</button>
          <button type="button" class="primary" onClick={save} disabled={busy() || !config()}>{busy() ? "Applying…" : "Apply"}</button>
        </div></Show>
      </div>
    </div>
  );
}

/** Join codes and, on a credential issuer, the credentials it issued. */
function JoinCodes(props: { onAddMachine: () => void }) {
  const issuer = () => configured("network.credential_file") != null;
  const [credentials, setCredentials] = createSignal<Doc[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [loadError, setLoadError] = createSignal<string | null>(null);
  let loadGen = 0;

  const load = async () => {
    if (!issuer()) {
      setCredentials([]);
      setLoadError(null);
      return;
    }
    const mine = ++loadGen;
    setLoading(true);
    try {
      const response = await rpc("ListCredentials", { page: { limit: 256 } });
      if (mine !== loadGen) return;
      setCredentials((response.credentials ?? []) as Doc[]);
      setLoadError(null);
    } catch (caught) {
      if (mine !== loadGen) return;
      setLoadError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (mine === loadGen) setLoading(false);
    }
  };

  createEffect(
    () => (issuer() ? JSON.stringify([selection(), snapshot()?.instance]) : ""),
    (key) => {
      if (key) void load();
      else setCredentials([]);
    },
  );

  const [revoking, setRevoking] = createSignal<string | null>(null);
  const [revokeBusy, setRevokeBusy] = createSignal(false);

  const confirmRevoke = async () => {
    const id = revoking();
    if (!id) return;
    setRevokeBusy(true);
    try {
      const response = await rpc("RevokeCredential", { credential_id: id });
      say(response.revoked ? "The credential is revoked." : "The credential was already gone.");
      setRevoking(null);
    } catch (caught) {
      say(caught instanceof Error ? caught.message : String(caught), true);
    } finally {
      setRevokeBusy(false);
    }
    void load();
  };
  return (
    <section class="panel settings-group">
      <h2>Join codes</h2>
      <div class="row">
        <div class="label"><b>Add a machine</b><p>A join code carries the network name, admission material, and bootstrap peers. Any member can create one.</p></div>
        <div class="control"><button type="button" class="primary" onClick={props.onAddMachine}>Create join code</button></div>
      </div>
      <Show when={issuer()}>
        <div class="row column-row">
          <div class="label"><b>Issued credentials</b><p>Signed credentials issued by this machine. Revoking one removes the admission of machines that use it.</p></div>
          <Show when={!loadError()} fallback={<p class="hint bad">{loadError()}</p>}>
            <Show when={credentials().length} fallback={<p class="hint">{loading() ? "Loading…" : "No credentials issued."}</p>}>
              <div class="table-wrap">
                <table class="credentials">
                  <thead><tr><th scope="col">Credential</th><th scope="col">Groups</th><th scope="col">Expires</th><th scope="col">Use</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
                  <tbody>
                    <For each={credentials()}>{(item) => <tr>
                      <td class="mono">{item.credential_id}</td>
                      <td>{(item.groups ?? []).join(", ") || "–"}</td>
                      <td>{item.expiry_unix ? new Date(item.expiry_unix * 1000).toLocaleString() : "–"}</td>
                      <td>{item.reusable === false ? "single machine" : "reusable"}</td>
                      <td class="actions"><button type="button" class="link danger" onClick={() => setRevoking(item.credential_id)}>Revoke</button></td>
                    </tr>}</For>
                  </tbody>
                </table>
              </div>
            </Show>
          </Show>
        </div>
      </Show>
      <Show when={revoking()}>
        {(id) => (
          <Dialog title="Revoke credential" onClose={() => !revokeBusy() && setRevoking(null)}>
            <div class="edit-form">
              <p class="hint">
                Revoke credential <code class="mono">{id()}</code>? Machines using it will lose network admission.
              </p>
              <div class="row-actions">
                <button type="button" class="primary danger" disabled={revokeBusy()} onClick={confirmRevoke}>
                  {revokeBusy() ? "Revoking…" : "Revoke credential"}
                </button>
                <button type="button" class="link" disabled={revokeBusy()} onClick={() => setRevoking(null)}>
                  Cancel
                </button>
              </div>
            </div>
          </Dialog>
        )}
      </Show>
    </section>
  );
}
