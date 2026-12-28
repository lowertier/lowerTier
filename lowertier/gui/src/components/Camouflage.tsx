import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import { apply, busy, config, configured, restartPending } from "../config";
import { machines, selection, selfId, type PeerRow } from "../store";
import {
  DEFAULT_NAME,
  DEFAULT_PATH,
  describeEndpoint,
  replaceOverride,
  setPort,
  validHost,
  validName,
  validPath,
  validPort,
  type Override,
} from "../camouflage";
import type { Doc } from "../api";
import { Switch } from "./controls";

type Inputs = Record<string, string>;
const names = (s: string) =>
  s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
const fields = {
  port: "Port",
  server_name: "Domain / SNI",
  http_host: "HTTP authority",
  wss_path: "WebSocket path",
  tcp: "TCP upstream",
  udp: "UDP upstream",
  website_root: "Website directory",
  whitelist: "Allowed server names",
};
type FieldName = keyof typeof fields;
function errorFor(name: FieldName, value: string) {
  if (!value) return "";
  switch (name) {
    case "port":
      return validPort(value) ? "" : "Use a port from 1 to 65535.";
    case "server_name":
      return names(value).length && names(value).every(validName) ? "" : "Enter valid DNS names.";
    case "http_host":
      return validHost(value) ? "" : "Use a host with an optional port.";
    case "wss_path":
      return validPath(value) ? "" : "Use a non-root path without spaces, a query or a fragment.";
    case "tcp":
    case "udp":
      return validHost(value, true) ? "" : "Use host:port.";
    case "whitelist":
      return names(value).every((n) => validName(n.replace(/^\*\./, ""))) ? "" : "Use DNS names or wildcard domains.";
    default:
      return "";
  }
}

function Field(props: {
  name: FieldName;
  value: string;
  required?: boolean;
  change: (v: string) => void;
  placeholder?: string;
  single?: boolean;
}) {
  const [touched, touch] = createSignal(false);
  const issue = () =>
    touched() &&
    ((props.required && !props.value ? "Enter a value." : "") ||
      errorFor(props.name, props.value) ||
      (props.single && props.value.includes(",") ? "Enter one server name." : ""));
  return (
    <label class="camo-field">
      {fields[props.name]}
      <input
        type="text"
        aria-label={fields[props.name]}
        inputmode={props.name === "port" ? "numeric" : "text"}
        autocorrect="off"
        autocapitalize="none"
        spellcheck={false}
        placeholder={props.placeholder}
        value={props.value}
        aria-invalid={issue() ? "true" : undefined}
        onInput={(event) => {
          touch(false);
          props.change(event.currentTarget.value);
        }}
        onBlur={() => touch(true)}
      />
      <Show when={issue()}>
        <small role="alert">{issue()}</small>
      </Show>
    </label>
  );
}

const overrides = (): Override[] => configured("camouflage.peers") ?? [];
export function PeerCamouflage(props: { row: PeerRow }) {
  const saved = () => overrides().find((o) => o.peer === props.row.key);
  const [draft, set] = createSignal<Inputs | null>(null);
  createEffect(
    () => props.row.key,
    () => {
      set(null);
    },
    { defer: true },
  );
  const endpoints = createMemo(() => {
    const advertised: string[] = props.row.raw.advertised_listeners ?? [];
    const active = (props.row.raw.conns ?? [])
      .filter((c: Doc) => c.is_client && !c.is_closed)
      .map((c: Doc) => c.tunnel?.remote_addr?.url);
    return [
      ...new Set([
        ...active
          .map(describeEndpoint)
          .filter(Boolean)
          .map((v: string) => "Active · " + v),
        ...advertised
          .map(describeEndpoint)
          .filter(Boolean)
          .map((v) => "Advertised · " + v),
      ]),
    ];
  });
  const field = (k: string) => draft()?.[k] ?? "";
  const change = (k: string, v: string) => set((prev) => ({ ...prev, [k]: v }));
  const edit = () => set(Object.fromEntries(Object.entries(saved() ?? {}).map(([k, v]) => [k, String(v)])));
  const write = async (value?: Override) => {
    if (await apply({ "camouflage.peers": replaceOverride(overrides(), props.row.key, value) })) set(null);
  };
  const keys = ["port", "server_name", "http_host", "wss_path"] as const;
  const submit = () => {
    const next: Override = { peer: props.row.key };
    if (field("port")) next.port = Number(field("port"));
    for (const k of ["server_name", "http_host", "wss_path"] as const) if (field(k)) next[k] = field(k).trim();
    for (const k of ["sni_routing", "via_cdn"] as const) if (field(k)) next[k] = field(k) === "true";
    return write(Object.keys(next).length > 1 ? next : undefined);
  };
  return (
    <div class="camo">
      <Show
        when={endpoints().length}
        fallback={<p class="hint">No outbound connection or listener advertisement yet.</p>}
      >
        <For each={endpoints()}>{(value) => <div class="camo-url">{value}</div>}</For>
      </Show>
      <Show when={saved()}>
        {(value) => (
          <p class="camo-url">
            Override ·{" "}
            {Object.entries(value())
              .filter(([k]) => k !== "peer")
              .map(([k, v]) => k.replaceAll("_", " ") + " " + v)
              .join(" · ")}
          </p>
        )}
      </Show>
      <Show
        when={draft()}
        fallback={
          <div class="camo-actions">
            <button type="button" class="quiet" disabled={busy() || !config()} onClick={edit}>
              Edit camouflage
            </button>
            <Show when={saved()}>
              <button type="button" class="link" disabled={busy()} onClick={() => write()}>
                Reset override
              </button>
            </Show>
          </div>
        }
      >
        <fieldset disabled={busy()}>
          <legend>Outbound override</legend>
          <p class="hint">Blank fields inherit this machine’s advertised settings on the next connection.</p>
          <div class="camo-grid">
            <For each={keys}>
              {(k) => (
                <Field
                  name={k}
                  single={k === "server_name"}
                  value={field(k)}
                  placeholder="Inherit"
                  change={(v) => change(k, v)}
                />
              )}
            </For>
            <For each={["sni_routing", "via_cdn"]}>
              {(k) => (
                <label class="camo-field">
                  {k === "via_cdn" ? "WSS via CDN" : "SNI routing"}
                  <select value={field(k)} onChange={(e) => change(k, e.currentTarget.value)}>
                    <option value="">Inherit</option>
                    <option value="true">On</option>
                    <option value="false">Off</option>
                  </select>
                </label>
              )}
            </For>
          </div>
          <div class="camo-actions">
            <button
              type="button"
              class="primary"
              onClick={submit}
              disabled={keys.some((k) => !!errorFor(k, field(k))) || field("server_name").includes(",")}
            >
              Save override
            </button>
            <button type="button" class="link" onClick={() => set(null)}>
              Cancel
            </button>
          </div>
        </fieldset>
      </Show>
    </div>
  );
}

const camo = (key: string) => configured("camouflage." + key);
function probeMode() {
  if (["all", "whitelist"].includes(camo("passthrough.mode"))) return "passthrough";
  if (camo("website_root")) return "website";
  if (camo("decoy_upstream.tcp") || camo("decoy_upstream.udp")) return "decoy";
  return "default";
}
function listenerPort(uri: string) {
  const u = new URL(uri);
  return u.port || (u.protocol === "wss:" ? "443" : "");
}
function Listener() {
  const [draft, set] = createSignal<Inputs>({});
  createEffect(
    () => selection(),
    () => {
      set({});
    },
    { defer: true },
  );
  const listen = (): string[] => configured("transport.listen") ?? [];
  const announce = (): string[] => configured("transport.advertise") ?? [];
  const port = () =>
    listenerPort(listen().find((s) => !s.startsWith("h2:")) ?? listen()[0] ?? "quic://localhost:11012");
  const mode = () => draft().mode ?? probeMode();
  const routing = () => mode() === "decoy" && (draft().routing ?? String(camo("sni_routing"))) === "true";
  const original = (k: FieldName) => {
    if (k === "port") return port();
    if (k === "server_name") return (camo("server_names") ?? []).join(", ");
    if (k === "whitelist") return (camo("passthrough.whitelist") ?? []).join(", ");
    if (k === "tcp" || k === "udp")
      return camo((mode() === "passthrough" ? "passthrough." : "decoy_upstream.") + k) ?? "";
    return camo(k) ?? "";
  };
  const value = (k: FieldName) => draft()[k] ?? original(k);
  const change = (k: string, v: string) => set((prev) => ({ ...prev, [k]: v }));
  const field = (k: FieldName, hint = "") => (
    <Field
      name={k}
      required={k === "port" || k === "website_root"}
      placeholder={hint}
      value={value(k)}
      change={(v) => change(k, v)}
    />
  );
  const dirty = () => Object.keys(draft()).length > 0;
  const switchMode = (v: string) =>
    set((prev) => {
      const { tcp, udp, whitelist, routing, ...rest } = prev;
      return { ...rest, mode: v };
    });
  const targets = () => mode() === "decoy" || mode() === "passthrough";
  const problem = () => {
    if (mode() === "decoy" && configured("network.credential") && !camo("admission_secret"))
      return "Set an admission secret in All options before using a custom decoy with credentials.";
    const list = names(value("server_name"));
    if (list.length > 64 || list.length !== new Set(list.map((n) => n.toLowerCase())).size)
      return "Use up to 64 distinct names.";
    if (list.length && !["website", "decoy"].includes(mode()))
      return "Custom names require a custom decoy or static website.";
    if (camo("tls_cert") && !list.length) return "A configured certificate requires a server name.";
    if (targets() && !value("tcp") && !value("udp")) return "Enter a TCP or UDP upstream.";
    if (mode() === "website" && !value("website_root").trim()) return "Enter an existing website directory.";
    return "";
  };
  const invalid = () =>
    ("port" in draft() && !validPort(value("port"))) ||
    Object.keys(draft()).some((k) => !!errorFor(k as FieldName, value(k as FieldName)));
  const changedListeners = () =>
    "port" in draft() && validPort(value("port")) ? setPort(listen(), value("port"), true) : listen();
  const save = async () => {
    const changes: Record<string, unknown> = {};
    const put = (key: string, v: unknown) => {
      if (JSON.stringify(camo(key) ?? null) !== JSON.stringify(v)) changes["camouflage." + key] = v;
    };
    if ("port" in draft()) {
      changes["transport.listen"] = changedListeners();
      if (announce().length) changes["transport.advertise"] = setPort(announce(), value("port"), false);
    }
    if ("server_name" in draft())
      put("server_names", names(value("server_name")).length ? names(value("server_name")) : null);
    for (const k of ["http_host", "wss_path"] as const) if (k in draft()) put(k, value(k) || null);
    if (
      "mode" in draft() ||
      "routing" in draft() ||
      "tcp" in draft() ||
      "udp" in draft() ||
      "website_root" in draft() ||
      "whitelist" in draft()
    ) {
      put("website_root", mode() === "website" ? value("website_root") : null);
      for (const k of ["tcp", "udp"] as const) {
        put("decoy_upstream." + k, mode() === "decoy" ? value(k) || null : null);
        put("passthrough." + k, mode() === "passthrough" ? value(k) || null : null);
      }
      const allow = names(value("whitelist"));
      put("passthrough.mode", mode() === "passthrough" ? (allow.length ? "whitelist" : "all") : null);
      put("passthrough.whitelist", mode() === "passthrough" && allow.length ? allow : null);
      put("sni_routing", routing() || null);
    }
    if (!Object.keys(changes).length || (await apply(changes))) set({});
  };
  return (
    <section class="panel camo">
      <div class="panel-head">
        <h2>Listener camouflage</h2>
        <span class="camo-status">TLS 1.3 · On by default</span>
      </div>
      <p class="hint">
        QUIC / HTTP/3, HTTP/2 and WSS use TLS. These settings describe incoming connections to this machine.
      </p>
      <fieldset disabled={busy()}>
        <legend>Listener port</legend>
        <Show
          when={listen().length}
          fallback={<p class="hint">No listeners configured. Add one in Connectivity to receive connections.</p>}
        >
          <div class="camo-actions">
            {field("port")}
            <button type="button" class="quiet" onClick={() => change("port", "11012")}>
              11012 · Default
            </button>
            <button type="button" class="quiet" onClick={() => change("port", "443")}>
              443 · HTTPS
            </button>
          </div>
          <p class="hint">
            Port changes apply after restart. HTTP/2 and WSS need separate TCP sockets on the same address.
          </p>
          <div class="camo-actions">
            <For each={changedListeners()}>
              {(uri) => (
                <code>
                  {new URL(uri).protocol.slice(0, -1).toUpperCase()} · {listenerPort(uri)}
                </code>
              )}
            </For>
          </div>
          <Show when={announce().length && "port" in draft()}>
            <p class="hint">
              Advertised addresses use the selected public port. A shared TCP port needs a reverse proxy.
            </p>
          </Show>
          <Show when={restartPending("transport.listen")}>
            <p class="hint">Listener restart pending</p>
          </Show>
        </Show>
      </fieldset>
      <fieldset disabled={busy()}>
        <legend>Public connection details</legend>
        {field("server_name", DEFAULT_NAME)}
        <p class="hint">Comma-separated names. Peers use the first name unless they specify another.</p>
        <div class="camo-grid">
          {field("wss_path", DEFAULT_PATH)}
          {field("http_host", "Same as SNI")}
        </div>
      </fieldset>
      <fieldset disabled={busy()}>
        <legend>Probe handling</legend>
        <label class="camo-field">
          Unauthenticated traffic
          <select value={mode()} onChange={(e) => switchMode(e.currentTarget.value)}>
            <option value="default">Default decoy</option>
            <option value="decoy">Custom decoy</option>
            <option value="website">Static website</option>
            <option value="passthrough">Local SNI passthrough</option>
          </select>
        </label>
        <Show when={mode() === "default"}>
          <p class="hint">Default upstream · {DEFAULT_NAME}:443</p>
        </Show>
        <Show when={targets()}>
          <div class="camo-grid">
            {field("tcp", "127.0.0.1:8443")}
            {field("udp", "127.0.0.1:8443")}
          </div>
        </Show>
        <Show when={mode() === "decoy"}>
          <div class="camo-actions">
            <Switch label="SNI routing" checked={routing()} onChange={(v) => change("routing", String(v))} />
            SNI routing
          </div>
          <p class="hint">
            A custom decoy requires a shared network or admission secret. SNI routing selects the listener by name
            instead of a marker.
          </p>
        </Show>
        <Show when={mode() === "website"}>
          {field("website_root", "Directory on this machine")}
          <p class="hint">HTTP/3 serves these files. Custom names require matching certificates on this node.</p>
        </Show>
        <Show when={mode() === "passthrough"}>
          {field("whitelist", "All other names")}
          <p class="hint">Comma-separated names or wildcards. Leaving this blank forwards every other server name.</p>
        </Show>
      </fieldset>
      <Show when={dirty()}>
        <Show when={problem()}>
          <p role="status" class="hint">
            {problem()}
          </p>
        </Show>
        <div class="camo-actions">
          <button type="button" class="primary" disabled={busy() || !!problem() || invalid()} onClick={save}>
            Apply changes
          </button>
          <button type="button" class="link" disabled={busy()} onClick={() => set({})}>
            Discard
          </button>
        </div>
      </Show>
    </section>
  );
}

export default function Camouflage() {
  const [selected, select] = createSignal("");
  createEffect(
    () => selection(),
    () => {
      select("");
    },
    { defer: true },
  );
  const rows = () => machines().filter((p) => p.key && p.id !== selfId());
  const row = () => rows().find((p) => p.key === selected()) ?? rows()[0];
  return (
    <>
      <Listener />
      <section class="panel camo">
        <h2>Connection camouflage</h2>
        <p class="hint">Each hop uses its destination’s settings. Overrides follow the public key.</p>
        <Show when={row()} fallback={<p class="hint">No machines with a known public key.</p>}>
          <label class="camo-field">
            Destination
            <select value={row()?.key} onChange={(e) => select(e.currentTarget.value)}>
              <For each={rows()} keyed={(peer) => peer.key}>
                {(peer) => <option value={peer().key}>{peer().name}</option>}
              </For>
            </select>
          </label>
          <PeerCamouflage row={row()!} />
        </Show>
      </section>
    </>
  );
}
