import { For, Show, createMemo, createSignal, onCleanup } from "solid-js";
import { Segmented } from "./controls";
import {
  addBindAddress,
  collectHostBindIps,
  moveBindAddressInFamily,
  normalizeBindAddressList,
  parseBindIp,
  removeBindAddress,
  setFamilyBindAddresses,
  splitBindAddresses,
  toggleBindAddress,
  type DetectedBindIp,
  type HostInterface,
  type IpFamily,
} from "../settingsModel";

interface Props {
  value: unknown;
  configured: unknown;
  edited: boolean;
  hostInterfaces: HostInterface[];
  applyLabel: string;
  restartPending: boolean;
  onChange: (next: string[] | null) => void;
  onUndo: () => void;
}

interface FamilyPanelProps {
  family: IpFamily;
  title: string;
  placeholder: string;
  example: string;
  selected: string[];
  detected: DetectedBindIp[];
  onToggle: (ip: string) => void;
  onUseOnly: (ip: string) => void;
  onUseAutomatic: () => void;
  onSelectAll: () => void;
  onAddManual: (ip: string) => void;
  onMove: (from: number, to: number) => void;
  onRemove: (ip: string) => void;
  onAnnounce: (message: string) => void;
}

function FamilyBindPanel(props: FamilyPanelProps) {
  let inputRef: HTMLInputElement | undefined;
  const [draft, setDraft] = createSignal("");
  const [touched, setTouched] = createSignal(false);
  const [submitted, setSubmitted] = createSignal(false);

  const detectedMap = createMemo(() => {
    const map = new Map<string, DetectedBindIp>();
    for (const entry of props.detected) map.set(entry.ip, entry);
    return map;
  });

  const selectedSet = createMemo(() => new Set(props.selected));
  const mode = createMemo(() => (props.selected.length > 0 ? "selected" : "automatic"));

  const validationError = createMemo(() => {
    const trimmed = draft().trim();
    if (!trimmed) {
      return submitted()
        ? `Enter a valid ${props.title} address (for example, ${props.example}).`
        : null;
    }
    const parsed = parseBindIp(trimmed);
    if (!parsed) {
      return `Enter a valid unicast ${props.title} address (for example, ${props.example}).`;
    }
    if (parsed.family !== props.family) {
      const other = parsed.family === "ipv4" ? "IPv4" : "IPv6";
      return `${parsed.ip} is an ${other} address. Enter an ${props.title} address here (for example, ${props.example}).`;
    }
    if (selectedSet().has(parsed.ip)) {
      return `${parsed.ip} is already selected.`;
    }
    return null;
  });

  const showError = createMemo(() => (touched() || submitted()) && validationError() !== null);
  const inputId = () => `bind-ip-input-${props.family}`;
  const hintId = () => `bind-ip-hint-${props.family}`;
  const errorId = () => `bind-ip-error-${props.family}`;

  const handleModeChange = (nextMode: string) => {
    if (nextMode === "automatic") {
      props.onUseAutomatic();
      props.onAnnounce(`${props.title} bind address set to automatic.`);
    } else if (props.selected.length === 0 && props.detected.length > 0) {
      props.onUseOnly(props.detected[0].ip);
      props.onAnnounce(`Bound ${props.title} to ${props.detected[0].ip}.`);
    } else if (props.selected.length === 0) {
      inputRef?.focus();
    }
  };

  const handleSubmit = (event: Event) => {
    event.preventDefault();
    setSubmitted(true);
    setTouched(true);
    const err = validationError();
    if (err) {
      inputRef?.focus();
      return;
    }
    const parsed = parseBindIp(draft());
    if (!parsed) return;
    props.onAddManual(parsed.ip);
    setDraft("");
    setTouched(false);
    setSubmitted(false);
    props.onAnnounce(`Added ${props.title} bind address ${parsed.ip}.`);
  };

  return (
    <div class="bind-family-card">
      <div class="bind-family-head">
        <div class="bind-family-title">
          <span class={["pill", `family-${props.family}`]}>{props.title}</span>
          <span class="hint">
            {mode() === "automatic"
              ? "Automatic"
              : props.selected.length === 1
                ? "1 address bound"
                : `${props.selected.length} ranked addresses`}
          </span>
        </div>
        <Segmented
          label={`${props.title} bind mode`}
          values={["automatic", "selected"]}
          value={mode()}
          onChange={handleModeChange}
        />
      </div>

      <Show when={props.selected.length > 0}>
        <ol class="iface-list" role="list" aria-label={`Selected ${props.title} bind addresses`}>
          <For each={props.selected}>
            {(ip, index) => {
              const info = () => detectedMap().get(ip);
              return (
                <li class="iface-item bind-ip-item">
                  <span class="iface-rank" aria-hidden="true">#{index() + 1}</span>
                  <div class="iface-info">
                    <div class="iface-title-line">
                      <code class="bind-ip-code">{ip}</code>
                      <Show when={index() === 0}>
                        <span class="iface-badge primary">Primary</span>
                      </Show>
                      <Show when={info()}>
                        {(entry) => (
                          <>
                            <span class="iface-badge default">{entry().interfaceName}</span>
                            <Show when={entry().isDefault}>
                              <span class="iface-badge default">OS default</span>
                            </Show>
                          </>
                        )}
                      </Show>
                      <Show when={!info()}>
                        <span class="iface-badge offline">Custom / not detected</span>
                      </Show>
                    </div>
                  </div>
                  <div class="iface-actions">
                    <Show when={props.selected.length > 1}>
                      <button
                        type="button"
                        class="icon-button iface-move"
                        aria-label={`Move ${ip} up`}
                        disabled={index() === 0}
                        onClick={() => {
                          props.onMove(index(), index() - 1);
                          props.onAnnounce(`Moved ${ip} to rank ${index()}.`);
                        }}
                      >
                        <svg class="glyph stroke" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                          <path d="M4 10l4-4 4 4" />
                        </svg>
                      </button>
                      <button
                        type="button"
                        class="icon-button iface-move"
                        aria-label={`Move ${ip} down`}
                        disabled={index() === props.selected.length - 1}
                        onClick={() => {
                          props.onMove(index(), index() + 1);
                          props.onAnnounce(`Moved ${ip} to rank ${index() + 2}.`);
                        }}
                      >
                        <svg class="glyph stroke" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                          <path d="M4 6l4 4 4-4" />
                        </svg>
                      </button>
                    </Show>
                    <button
                      type="button"
                      class="icon-button iface-remove"
                      aria-label={`Remove ${ip}`}
                      onClick={() => {
                        props.onRemove(ip);
                        props.onAnnounce(`Removed ${ip}.`);
                      }}
                    >
                      <svg class="glyph stroke" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                        <path d="M4.5 4.5l7 7M11.5 4.5l-7 7" />
                      </svg>
                    </button>
                  </div>
                </li>
              );
            }}
          </For>
        </ol>
      </Show>

      <div class="iface-add-group">
        <div class="bind-detect-header">
          <span class="hint">
            {props.detected.length > 0
              ? `Click a detected ${props.title} address to toggle binding:`
              : `No global ${props.title} address detected on this host.`}
          </span>
          <Show when={props.detected.length > 1 && props.selected.length < props.detected.length}>
            <button type="button" class="link" onClick={props.onSelectAll}>
              Select all {props.detected.length}
            </button>
          </Show>
        </div>
        <Show when={props.detected.length > 0}>
          <div class="iface-chips" role="group" aria-label={`Detected ${props.title} addresses`}>
            <For each={props.detected} keyed={(entry) => entry.ip}>
              {(entry) => {
                const picked = () => selectedSet().has(entry().ip);
                return (
                  <button
                    type="button"
                    class={["quiet", "iface-chip", "bind-ip-chip", { selected: picked() }]}
                    aria-pressed={picked() ? "true" : "false"}
                    onClick={() => {
                      const ip = entry().ip;
                      props.onToggle(ip);
                      props.onAnnounce(
                        picked()
                          ? `Removed ${ip}.`
                          : `Selected ${props.title} bind address ${ip}.`,
                      );
                    }}
                  >
                    <span class="bind-chip-mark" aria-hidden="true">{picked() ? "✓" : "+"}</span>
                    <code class="bind-ip-code">{entry().ip}</code>
                    <span class="iface-chip-ip">{entry().interfaceName}</span>
                    <Show when={entry().isDefault}>
                      <span class="iface-badge default">default</span>
                    </Show>
                  </button>
                );
              }}
            </For>
          </div>
        </Show>
      </div>

      <form class="bind-manual-field" novalidate onSubmit={handleSubmit}>
        <label for={inputId()} class="sr-only">
          Add {props.title} bind address manually
        </label>
        <span id={hintId()} class="hint">
          Or enter a custom {props.title} address (example: <code>{props.example}</code>)
        </span>
        <div class="iface-custom-form">
          <input
            ref={inputRef}
            id={inputId()}
            type="text"
            inputmode={props.family === "ipv4" ? "decimal" : "text"}
            autocomplete="off"
            spellcheck={false}
            placeholder={props.placeholder}
            value={draft()}
            aria-invalid={showError() ? "true" : "false"}
            aria-describedby={showError() ? `${hintId()} ${errorId()}` : hintId()}
            class={{ "input-invalid": showError() }}
            onInput={(event) => {
              setDraft(event.currentTarget.value);
              if (submitted() && !event.currentTarget.value.trim()) {
                setSubmitted(false);
              }
            }}
            onBlur={() => {
              if (draft().trim()) {
                setTouched(true);
                const err = validationError();
                if (err) props.onAnnounce(`Error: ${err}`);
              } else {
                setTouched(false);
                setSubmitted(false);
              }
            }}
          />
          <button type="submit" class="quiet">
            Add {props.title}
          </button>
        </div>
        <Show when={showError()}>
          <p id={errorId()} class="bind-error-msg">
            <span class="bind-error-prefix">Error:</span> {validationError()}
          </p>
        </Show>
      </form>
    </div>
  );
}

/**
 * Local IPv4 & IPv6 bind address selector supporting both one-click selection
 * of detected host IPs and manual IP entry with per-family priority ordering.
 */
export default function BindAddresses(props: Props) {
  let announceTimer: number | undefined;
  const [announcement, setAnnouncement] = createSignal("");

  const selected = createMemo(() => normalizeBindAddressList(props.value));
  const split = createMemo(() => splitBindAddresses(selected()));
  const detected = createMemo(() => collectHostBindIps(props.hostInterfaces));

  const announce = (message: string) => {
    window.clearTimeout(announceTimer);
    setAnnouncement("");
    announceTimer = window.setTimeout(() => setAnnouncement(message), 120);
  };

  onCleanup(() => window.clearTimeout(announceTimer));

  const commit = (next: string[]) => {
    props.onChange(next.length > 0 ? next : null);
  };

  return (
    <div class={["row", "column-row", { edited: props.edited }]}>
      <div class="label">
        <b>Bind IP addresses</b>
        <code>underlay.addresses</code>
        <p>
          Select specific local IPv4 and/or IPv6 addresses to bind for underlay tunnels by clicking detected host IPs or entering an IP manually. Leaving a family unselected keeps automatic selection for that family.
        </p>
      </div>
      <div class="control column bind-editor">
        <div class="bind-family-grid">
          <FamilyBindPanel
            family="ipv4"
            title="IPv4"
            placeholder="Enter IPv4 address (e.g. 192.0.2.10)"
            example="192.0.2.10"
            selected={split().ipv4}
            detected={detected().ipv4}
            onToggle={(ip) => commit(toggleBindAddress(selected(), ip))}
            onUseOnly={(ip) => commit(setFamilyBindAddresses(selected(), "ipv4", [ip]))}
            onUseAutomatic={() => commit(setFamilyBindAddresses(selected(), "ipv4", []))}
            onSelectAll={() =>
              commit(
                setFamilyBindAddresses(
                  selected(),
                  "ipv4",
                  detected().ipv4.map((item) => item.ip),
                ),
              )
            }
            onAddManual={(ip) => commit(addBindAddress(selected(), ip))}
            onMove={(from, to) => commit(moveBindAddressInFamily(selected(), "ipv4", from, to))}
            onRemove={(ip) => commit(removeBindAddress(selected(), ip))}
            onAnnounce={announce}
          />
          <FamilyBindPanel
            family="ipv6"
            title="IPv6"
            placeholder="Enter IPv6 address (e.g. 2001:db8::10)"
            example="2001:db8::10"
            selected={split().ipv6}
            detected={detected().ipv6}
            onToggle={(ip) => commit(toggleBindAddress(selected(), ip))}
            onUseOnly={(ip) => commit(setFamilyBindAddresses(selected(), "ipv6", [ip]))}
            onUseAutomatic={() => commit(setFamilyBindAddresses(selected(), "ipv6", []))}
            onSelectAll={() =>
              commit(
                setFamilyBindAddresses(
                  selected(),
                  "ipv6",
                  detected().ipv6.map((item) => item.ip),
                ),
              )
            }
            onAddManual={(ip) => commit(addBindAddress(selected(), ip))}
            onMove={(from, to) => commit(moveBindAddressInFamily(selected(), "ipv6", from, to))}
            onRemove={(ip) => commit(removeBindAddress(selected(), ip))}
            onAnnounce={announce}
          />
        </div>

        <span class="sr-only" aria-live="polite" aria-atomic="true">
          {announcement()}
        </span>

        <span class="row-meta">
          <span class={["applies", { pending: props.restartPending }]}>
            {props.restartPending ? "restart pending" : props.applyLabel}
          </span>
          <Show when={props.configured != null && !props.edited}>
            <button type="button" class="link" onClick={() => props.onChange(null)}>
              Use automatic (IPv4 & IPv6)
            </button>
          </Show>
          <Show when={props.edited}>
            <button type="button" class="link" onClick={props.onUndo}>
              Undo
            </button>
          </Show>
        </span>
      </div>
    </div>
  );
}
