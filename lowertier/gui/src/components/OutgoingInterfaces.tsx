import { For, Show, createMemo, createSignal, onCleanup } from "solid-js";
import { Segmented } from "./controls";
import {
  moveInterface,
  normalizeInterfaceList,
  removeInterface,
  selectInterface,
  selectSingleInterface,
  type HostInterface,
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

function reducedMotion(): boolean {
  return typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}

/**
 * Outgoing underlay interface selector supporting:
 * - Automatic (all eligible interfaces, OS default first)
 * - Single interface lock
 * - Multiple ranked interfaces with pointer drag-and-drop, keyboard grab-move-drop,
 *   and explicit Move Up / Move Down controls.
 */
export default function OutgoingInterfaces(props: Props) {
  let listRef: HTMLOListElement | undefined;
  let announceTimer: number | undefined;

  const selected = createMemo(() => normalizeInterfaceList(props.value));
  const mode = createMemo(() => (selected().length > 0 ? "selected" : "automatic"));
  const hostMap = createMemo(() => {
    const map = new Map<string, HostInterface>();
    for (const item of props.hostInterfaces) map.set(item.name, item);
    return map;
  });
  const available = createMemo(() => {
    const picked = new Set(selected());
    return props.hostInterfaces.filter((item) => !picked.has(item.name));
  });

  const [customName, setCustomName] = createSignal("");
  const [announcement, setAnnouncement] = createSignal("");
  const [grabbedName, setGrabbedName] = createSignal<string | null>(null);
  const [grabOrigin, setGrabOrigin] = createSignal<string[] | null>(null);
  const [draggingName, setDraggingName] = createSignal<string | null>(null);
  const [dragTranslateY, setDragTranslateY] = createSignal(0);

  let activePointerId: number | null = null;
  let dragStartY = 0;
  let dragStartScrollTop = 0;
  let dragFromIndex = -1;
  let dragDropIndex = -1;
  let dragHandleEl: HTMLButtonElement | null = null;
  let suppressBlurDrop = false;

  const announce = (message: string, delayMs = 60) => {
    window.clearTimeout(announceTimer);
    setAnnouncement("");
    announceTimer = window.setTimeout(() => setAnnouncement(message), delayMs);
  };

  const commit = (next: string[]) => {
    props.onChange(next.length > 0 ? next : null);
  };

  const animateFlip = (beforeRects: Map<string, DOMRect>, movedName?: string, releaseRect?: DOMRect) => {
    if (reducedMotion() || !listRef) return;
    requestAnimationFrame(() => {
      if (!listRef) return;
      for (const el of listRef.querySelectorAll<HTMLLIElement>(":scope > li[data-iface]")) {
        const name = el.dataset.iface;
        if (!name) continue;
        const before = name === movedName && releaseRect ? releaseRect : beforeRects.get(name);
        if (!before) continue;
        el.getAnimations().forEach((anim) => anim.finish());
        const after = el.getBoundingClientRect();
        const dy = before.top - after.top;
        const dx = before.left - after.left;
        if (Math.abs(dy) < 0.5 && Math.abs(dx) < 0.5) continue;
        el.animate(
          [{ translate: `${dx}px ${dy}px` }, { translate: "0 0" }],
          { duration: 180, easing: "cubic-bezier(0.2, 0.8, 0.2, 1)" },
        );
      }
    });
  };

  const captureRects = (): Map<string, DOMRect> => {
    const rects = new Map<string, DOMRect>();
    if (!listRef) return rects;
    for (const el of listRef.querySelectorAll<HTMLLIElement>(":scope > li[data-iface]")) {
      const name = el.dataset.iface;
      if (name) rects.set(name, el.getBoundingClientRect());
    }
    return rects;
  };

  const clearDropMarker = () => {
    if (!listRef) return;
    delete listRef.dataset.drop;
    listRef.style.removeProperty("--drop-x");
    listRef.style.removeProperty("--drop-y");
    listRef.style.removeProperty("--drop-w");
    listRef.style.removeProperty("--drop-h");
  };

  const updateDropMarker = (pointerClientY: number) => {
    if (!listRef || dragFromIndex < 0) return;
    const items = [...listRef.querySelectorAll<HTMLLIElement>(":scope > li[data-iface]")];
    if (!items.length) return;
    const listRect = listRef.getBoundingClientRect();
    const clampedY = Math.max(listRect.top, Math.min(listRect.bottom, pointerClientY));
    const localY = clampedY - listRect.top - listRef.clientTop + listRef.scrollTop;

    // Layout-midpoint drop detection avoids hit-testing animated paint positions.
    let targetSlot = items.length;
    for (let i = 0; i < items.length; i++) {
      const mid = items[i].offsetTop + items[i].offsetHeight / 2;
      if (localY < mid) {
        targetSlot = i;
        break;
      }
    }
    const targetIndex = targetSlot > dragFromIndex ? targetSlot - 1 : targetSlot;
    dragDropIndex = targetIndex;

    // Skip no-op drops on the item's own slot.
    if (targetSlot === dragFromIndex || targetSlot === dragFromIndex + 1) {
      clearDropMarker();
      return;
    }

    let lineY: number;
    if (targetSlot === 0) {
      lineY = items[0].getBoundingClientRect().top - 3;
    } else if (targetSlot >= items.length) {
      lineY = items[items.length - 1].getBoundingClientRect().bottom + 3;
    } else {
      const prevBottom = items[targetSlot - 1].getBoundingClientRect().bottom;
      const nextTop = items[targetSlot].getBoundingClientRect().top;
      lineY = (prevBottom + nextTop) / 2;
    }
    listRef.dataset.drop = "active";
    listRef.style.setProperty("--drop-x", `${listRect.left}px`);
    listRef.style.setProperty("--drop-y", `${lineY}px`);
    listRef.style.setProperty("--drop-w", `${listRect.width}px`);
    listRef.style.setProperty("--drop-h", "2px");
  };

  const finishPointerDrag = (cancelled: boolean) => {
    if (activePointerId === null) return;
    const pointerId = activePointerId;
    const name = draggingName();
    const from = dragFromIndex;
    const to = dragDropIndex;
    const draggedEl = name && listRef
      ? listRef.querySelector<HTMLLIElement>(`:scope > li[data-iface="${CSS.escape(name)}"]`)
      : null;
    const releaseRect = draggedEl?.getBoundingClientRect();
    const beforeRects = captureRects();

    activePointerId = null;
    dragFromIndex = -1;
    dragDropIndex = -1;
    if (dragHandleEl) {
      try {
        if (dragHandleEl.hasPointerCapture(pointerId)) {
          dragHandleEl.releasePointerCapture(pointerId);
        }
      } catch {
        // Already released.
      }
      dragHandleEl = null;
    }
    document.documentElement.classList.remove("is-dragging-iface");
    window.removeEventListener("keydown", onDragKeyDown);
    document.removeEventListener("pointermove", onPointerMove);
    document.removeEventListener("pointerup", onPointerUp);
    document.removeEventListener("pointercancel", onPointerCancel);
    clearDropMarker();
    setDraggingName(null);
    setDragTranslateY(0);

    if (cancelled) {
      if (name && releaseRect) animateFlip(beforeRects, name, releaseRect);
      if (name) announce(`Reordering ${name} cancelled.`, 120);
      return;
    }
    if (name && from >= 0 && to >= 0 && to !== from) {
      const next = moveInterface(selected(), from, to);
      commit(next);
      animateFlip(beforeRects, name, releaseRect);
      announce(`${name} moved to rank ${to + 1} of ${next.length}.`, 120);
    } else if (name && releaseRect) {
      animateFlip(beforeRects, name, releaseRect);
    }
  };

  const onDragKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") {
      event.preventDefault();
      finishPointerDrag(true);
    }
  };

  const onPointerMove = (event: PointerEvent) => {
    if (event.pointerId !== activePointerId || !listRef) return;
    const scrollDelta = listRef.scrollTop - dragStartScrollTop;
    setDragTranslateY(event.clientY - dragStartY + scrollDelta);
    updateDropMarker(event.clientY);
  };

  const onPointerUp = (event: PointerEvent) => {
    if (event.pointerId !== activePointerId) return;
    finishPointerDrag(false);
  };

  const onPointerCancel = (event: PointerEvent) => {
    if (event.pointerId !== activePointerId) return;
    finishPointerDrag(true);
  };

  const startPointerDrag = (event: PointerEvent, name: string, index: number) => {
    if (event.button !== 0 || activePointerId !== null || selected().length < 2) return;
    event.preventDefault();
    const handle = event.currentTarget as HTMLButtonElement;
    activePointerId = event.pointerId;
    dragStartY = event.clientY;
    dragStartScrollTop = listRef?.scrollTop ?? 0;
    dragFromIndex = index;
    dragDropIndex = index;
    dragHandleEl = handle;
    try {
      handle.setPointerCapture(event.pointerId);
    } catch {
      // Fallback: document listeners still handle movement.
    }
    document.documentElement.classList.add("is-dragging-iface");
    setGrabbedName(null);
    setGrabOrigin(null);
    setDraggingName(name);
    setDragTranslateY(0);
    window.addEventListener("keydown", onDragKeyDown);
    document.addEventListener("pointermove", onPointerMove);
    document.addEventListener("pointerup", onPointerUp);
    document.addEventListener("pointercancel", onPointerCancel);
  };

  onCleanup(() => {
    window.clearTimeout(announceTimer);
    document.documentElement.classList.remove("is-dragging-iface");
    window.removeEventListener("keydown", onDragKeyDown);
    document.removeEventListener("pointermove", onPointerMove);
    document.removeEventListener("pointerup", onPointerUp);
    document.removeEventListener("pointercancel", onPointerCancel);
  });

  const moveByButton = (name: string, index: number, delta: -1 | 1) => {
    const list = selected();
    const nextIndex = index + delta;
    if (nextIndex < 0 || nextIndex >= list.length) return;
    const beforeRects = captureRects();
    const next = moveInterface(list, index, nextIndex);
    commit(next);
    animateFlip(beforeRects);
    announce(`${name} moved to rank ${nextIndex + 1} of ${next.length}.`, 500);
    queueMicrotask(() => {
      const row = listRef?.querySelector<HTMLLIElement>(`:scope > li[data-iface="${CSS.escape(name)}"]`);
      row?.scrollIntoView({ block: "nearest", inline: "nearest" });
      // Keep focus on the activated button, or shift to the opposite move button at boundaries.
      const atBoundary = (delta === -1 && nextIndex === 0) || (delta === 1 && nextIndex === next.length - 1);
      const targetRole = atBoundary ? (delta === -1 ? "down" : "up") : (delta === -1 ? "up" : "down");
      row?.querySelector<HTMLButtonElement>(`button[data-move="${targetRole}"]`)?.focus({ preventScroll: true });
    });
  };

  const onHandleKeyDown = (event: KeyboardEvent, name: string, index: number) => {
    if (selected().length < 2) return;
    const isGrabbed = grabbedName() === name;
    if (event.key === " " || event.key === "Enter") {
      event.preventDefault();
      if (isGrabbed) {
        setGrabbedName(null);
        setGrabOrigin(null);
        announce(`${name} dropped at rank ${index + 1} of ${selected().length}.`, 120);
      } else {
        setGrabbedName(name);
        setGrabOrigin([...selected()]);
        announce(
          `${name} grabbed, rank ${index + 1} of ${selected().length}. Use Up and Down arrows to move, Space to drop, Escape to cancel.`,
          120,
        );
      }
      return;
    }
    if (!isGrabbed) return;
    if (event.key === "Escape") {
      event.preventDefault();
      const origin = grabOrigin();
      setGrabbedName(null);
      setGrabOrigin(null);
      if (origin) {
        const beforeRects = captureRects();
        commit(origin);
        animateFlip(beforeRects);
        queueMicrotask(() => {
          const row = listRef?.querySelector<HTMLLIElement>(`:scope > li[data-iface="${CSS.escape(name)}"]`);
          row?.scrollIntoView({ block: "nearest", inline: "nearest" });
          row?.querySelector<HTMLButtonElement>(".iface-handle")?.focus({ preventScroll: true });
        });
      }
      announce(`Reordering ${name} cancelled.`, 120);
      return;
    }
    if (event.key === "ArrowUp" || event.key === "ArrowDown") {
      event.preventDefault();
      const delta = event.key === "ArrowUp" ? -1 : 1;
      const list = selected();
      const nextIndex = index + delta;
      if (nextIndex < 0 || nextIndex >= list.length) return;
      const beforeRects = captureRects();
      suppressBlurDrop = true;
      const next = moveInterface(list, index, nextIndex);
      commit(next);
      animateFlip(beforeRects);
      announce(`${name} moved to rank ${nextIndex + 1} of ${next.length}.`, 500);
      queueMicrotask(() => {
        const row = listRef?.querySelector<HTMLLIElement>(`:scope > li[data-iface="${CSS.escape(name)}"]`);
        row?.scrollIntoView({ block: "nearest", inline: "nearest" });
        row?.querySelector<HTMLButtonElement>(".iface-handle")?.focus({ preventScroll: true });
        suppressBlurDrop = false;
      });
    }
  };

  const switchMode = (nextMode: string) => {
    setGrabbedName(null);
    setGrabOrigin(null);
    if (nextMode === "automatic") {
      props.onChange(null);
    } else if (selected().length === 0) {
      const defaults = props.hostInterfaces.map((item) => item.name);
      if (defaults.length > 0) {
        // Pre-populate with the OS default interface so single-interface lock is 1 click away.
        props.onChange([defaults[0]]);
      } else {
        props.onChange([]);
      }
    }
  };

  const addCustom = (event: Event) => {
    event.preventDefault();
    const name = customName().trim();
    if (!name) return;
    const next = selectInterface(selected(), name);
    commit(next);
    setCustomName("");
    announce(`Added ${name} at rank ${next.length}.`, 120);
  };

  const ipsSummary = (info?: HostInterface) => {
    if (!info) return "Not currently detected on this host";
    const ips = [...(info.ipv4_addrs ?? []), ...(info.ipv6_addrs ?? [])];
    return ips.length ? ips.slice(0, 2).join(" · ") + (ips.length > 2 ? ` (+${ips.length - 2})` : "") : "No IP address";
  };

  return (
    <div class={["row", "column-row", { edited: props.edited }]}>
      <div class="label">
        <b>Outgoing interfaces</b>
        <code>underlay.interfaces</code>
        <p>
          Choose automatic selection, lock outbound tunnels to a single interface, or select multiple interfaces and drag them into priority rank order.
        </p>
      </div>
      <div class="control column iface-editor">
        <div class="iface-mode-bar">
          <Segmented
            label="Outgoing interface mode"
            values={["automatic", "selected"]}
            value={mode()}
            onChange={switchMode}
          />
          <Show when={mode() === "selected"}>
            <span class="hint">
              {selected().length === 1
                ? "Single interface locked"
                : `${selected().length} ranked interfaces (highest priority first)`}
            </span>
          </Show>
        </div>

        <Show
          when={mode() === "selected"}
          fallback={
            <div class="iface-auto-box">
              <p class="hint">
                Using all eligible interfaces automatically with the OS default route prioritized first.
              </p>
              <Show when={props.hostInterfaces.length > 0}>
                <div class="iface-quick-list">
                  <For each={props.hostInterfaces}>
                    {(iface) => (
                      <div class="iface-auto-chip">
                        <div class="iface-info">
                          <code>{iface.name}</code>
                          <Show when={iface.is_default}>
                            <span class="iface-badge default">OS default</span>
                          </Show>
                          <span class="iface-ips">{ipsSummary(iface)}</span>
                        </div>
                        <button
                          type="button"
                          class="link"
                          aria-label={`Use only ${iface.name}`}
                          onClick={() => commit(selectSingleInterface(iface.name))}
                        >
                          Use only
                        </button>
                      </div>
                    )}
                  </For>
                </div>
                <Show when={props.hostInterfaces.length > 1}>
                  <button
                    type="button"
                    class="link iface-rank-all"
                    onClick={() => commit(props.hostInterfaces.map((item) => item.name))}
                  >
                    Rank all {props.hostInterfaces.length} interfaces…
                  </button>
                </Show>
              </Show>
            </div>
          }
        >
          <ol
            ref={listRef}
            role="list"
            class="iface-list"
            aria-label="Ranked outgoing interfaces"
            onFocusIn={(event) => {
              const target = event.target as HTMLElement | null;
              if (!target?.matches(":focus-visible")) return;
              const row = target.closest<HTMLLIElement>("li[data-iface]");
              if (row && row.getAnimations().length === 0) {
                row.scrollIntoView({ block: "nearest", inline: "nearest" });
              }
            }}
          >
            <For each={selected()}>
              {(name, index) => {
                const info = () => hostMap().get(name);
                const isDragging = () => draggingName() === name;
                const isGrabbed = () => grabbedName() === name;
                return (
                  <li
                    class={[
                      "iface-item",
                      {
                        dragging: isDragging(),
                        grabbed: isGrabbed(),
                      },
                    ]}
                    data-iface={name}
                    style={isDragging() ? { translate: `0 ${dragTranslateY()}px` } : undefined}
                  >
                    <button
                      type="button"
                      class="iface-handle"
                      aria-label={`Reorder ${name}`}
                      aria-pressed={isGrabbed() ? "true" : "false"}
                      disabled={selected().length < 2}
                      onPointerDown={(event) => startPointerDrag(event, name, index())}
                      onLostPointerCapture={() => {
                        if (activePointerId !== null) finishPointerDrag(false);
                      }}
                      onKeyDown={(event) => onHandleKeyDown(event, name, index())}
                      onBlur={() => {
                        if (!suppressBlurDrop && grabbedName() === name) {
                          setGrabbedName(null);
                          setGrabOrigin(null);
                        }
                      }}
                    >
                      <svg class="glyph" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                        <circle cx="5.5" cy="4" r="1.2" />
                        <circle cx="10.5" cy="4" r="1.2" />
                        <circle cx="5.5" cy="8" r="1.2" />
                        <circle cx="10.5" cy="8" r="1.2" />
                        <circle cx="5.5" cy="12" r="1.2" />
                        <circle cx="10.5" cy="12" r="1.2" />
                      </svg>
                    </button>

                    <span class="iface-rank" aria-hidden="true">#{index() + 1}</span>

                    <div class="iface-info">
                      <div class="iface-title-line">
                        <code>{name}</code>
                        <Show when={index() === 0}>
                          <span class="iface-badge primary">Primary</span>
                        </Show>
                        <Show when={info()?.is_default}>
                          <span class="iface-badge default">OS default</span>
                        </Show>
                        <Show when={!info()}>
                          <span class="iface-badge offline">Not detected</span>
                        </Show>
                      </div>
                      <span class="iface-ips">{ipsSummary(info())}</span>
                      <Show when={selected().length > 1}>
                        <span class="iface-key-hint" aria-hidden="true">
                          {isGrabbed() ? "Arrows to move · Space to drop · Esc to cancel" : "Space to reorder"}
                        </span>
                      </Show>
                    </div>

                    <div class="iface-actions">
                      <Show when={selected().length > 1}>
                        <button
                          type="button"
                          class="icon-button iface-move"
                          data-move="up"
                          aria-label={`Move ${name} up`}
                          disabled={index() === 0}
                          onClick={() => moveByButton(name, index(), -1)}
                        >
                          <svg class="glyph stroke" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                            <path d="M4 10l4-4 4 4" />
                          </svg>
                        </button>
                        <button
                          type="button"
                          class="icon-button iface-move"
                          data-move="down"
                          aria-label={`Move ${name} down`}
                          disabled={index() === selected().length - 1}
                          onClick={() => moveByButton(name, index(), 1)}
                        >
                          <svg class="glyph stroke" viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
                            <path d="M4 6l4 4 4-4" />
                          </svg>
                        </button>
                      </Show>
                      <button
                        type="button"
                        class="icon-button iface-remove"
                        aria-label={`Remove ${name}`}
                        onClick={() => {
                          const next = removeInterface(selected(), name);
                          commit(next);
                          announce(`Removed ${name}.`, 120);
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

          <Show when={available().length > 0}>
            <div class="iface-add-group">
              <span class="hint">Add detected interface:</span>
              <div class="iface-chips">
                <For each={available()}>
                  {(iface) => (
                    <button
                      type="button"
                      class="quiet iface-chip"
                      aria-label={`Add ${iface.name}`}
                      onClick={() => {
                        const next = selectInterface(selected(), iface.name);
                        commit(next);
                        announce(`Added ${iface.name} at rank ${next.length}.`, 120);
                      }}
                    >
                      <span>+ {iface.name}</span>
                      <Show when={iface.ipv4_addrs?.[0]}>
                        <span class="iface-chip-ip">{iface.ipv4_addrs![0]}</span>
                      </Show>
                    </button>
                  )}
                </For>
              </div>
            </div>
          </Show>

          <form class="iface-custom-form" onSubmit={addCustom}>
            <label for="custom-outgoing-iface" class="sr-only">
              Add interface by name
            </label>
            <input
              id="custom-outgoing-iface"
              type="text"
              autocomplete="off"
              spellcheck={false}
              placeholder="Add interface name (e.g. en0, wan0, pppoe-wan)"
              value={customName()}
              onInput={(event) => setCustomName(event.currentTarget.value)}
            />
            <button type="submit" class="quiet" disabled={!customName().trim()}>
              Add
            </button>
          </form>
        </Show>

        <span class="sr-only" aria-live="polite" aria-atomic="true">
          {announcement()}
        </span>

        <span class="row-meta">
          <span class={["applies", { pending: props.restartPending }]}>
            {props.restartPending ? "restart pending" : props.applyLabel}
          </span>
          <Show when={props.configured != null && !props.edited}>
            <button type="button" class="link" onClick={() => props.onChange(null)}>
              Use automatic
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
