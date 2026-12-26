import type { JSX } from "@solidjs/web";
import { For, createMemo, createSignal, onCleanup } from "solid-js";
import {
  Dialog as UiDialog,
  DialogBackdrop,
  DialogClose,
  DialogContent,
  DialogTitle,
} from "@ui-sdk/solid/dialog";
import {
  Drawer as UiDrawer,
  DrawerClose,
  DrawerContent,
  DrawerTitle,
} from "@ui-sdk/solid/drawer";
import {
  Menu as UiMenu,
  MenuContent,
  MenuItem as UiMenuItem,
  MenuTrigger,
} from "@ui-sdk/solid/menu";
import {
  Progress as UiProgress,
  ProgressIndicator,
  ProgressTrack,
} from "@ui-sdk/solid/progress";
import {
  SegmentedControl,
  SegmentedControlIndicator,
  SegmentedControlItem,
} from "@ui-sdk/solid/segmented-control";
import { Switch as UiSwitch, SwitchThumb } from "@ui-sdk/solid/switch";
import { CheckGlyph, CloseGlyph, CopyGlyph } from "./icons";

export function Segmented(props: {
  label: string;
  values: readonly string[];
  value?: string;
  onChange: (value: string) => void;
  disabled?: boolean;
}) {
  const current = createMemo(() => (props.value && props.values.includes(props.value) ? props.value : null));
  return (
    <SegmentedControl
      class={["segmented", { unset: current() == null, long: props.values.join("").length > 22 }]}
      aria-label={props.label}
      value={current()}
      disabled={props.disabled}
      onValueChange={(next) => {
        if (next != null) props.onChange(next);
      }}
    >
      <SegmentedControlIndicator class="thumb" />
      <For each={props.values}>
        {(value) => (
          <SegmentedControlItem value={value} disabled={props.disabled}>
            {value}
          </SegmentedControlItem>
        )}
      </For>
    </SegmentedControl>
  );
}

export function Switch(props: { label: string; checked: boolean; onChange: (value: boolean) => void; disabled?: boolean }) {
  return (
    <UiSwitch
      class="switch"
      aria-label={props.label}
      checked={props.checked}
      disabled={props.disabled}
      onCheckedChange={(next) => props.onChange(next)}
    >
      <SwitchThumb />
    </UiSwitch>
  );
}

export function ProgressBar(props: { value: number; max: number; label: string }) {
  return (
    <UiProgress class="pool-progress" value={props.value} min={0} max={Math.max(1, props.max)} aria-label={props.label}>
      <ProgressTrack class="pool-meter-track">
        <ProgressIndicator class="pool-meter-fill" />
      </ProgressTrack>
    </UiProgress>
  );
}

export function Spark(props: { values: number[]; height?: number; class?: string }) {
  const W = 72;
  const H = () => props.height ?? 18;
  const path = createMemo(() => {
    const values = props.values;
    const finite = values.filter(Number.isFinite);
    if (finite.length < 2) return "";
    const max = Math.max(...finite);
    const min = Math.min(...finite);
    const span = max - min || 1;
    let d = "";
    let pen = false;
    values.forEach((value, index) => {
      if (!Number.isFinite(value)) {
        pen = false;
        return;
      }
      const x = (index / Math.max(1, values.length - 1)) * W;
      const y = H() - 2 - ((value - min) / span) * (H() - 4);
      d += `${pen ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`;
      pen = true;
    });
    return d;
  });
  return (
    <svg class={["spark", props.class]} viewBox={`0 0 ${W} ${H()}`} width={W} height={H()} aria-hidden="true">
      <path d={path()} />
    </svg>
  );
}

export interface MenuItem {
  label: string;
  onSelect: () => void;
  danger?: boolean;
  disabled?: boolean;
}

/** Top-layer action menu powered by @ui-sdk/solid/menu. */
export function Menu(props: { label: string; items: MenuItem[]; children: JSX.Element }) {
  return (
    <UiMenu>
      <MenuTrigger
        class="icon-button"
        aria-label={props.label}
        onClick={(event) => event.stopPropagation()}
      >
        {props.children}
      </MenuTrigger>
      <MenuContent class="menu" side="bottom" align="end" sideOffset={4} aria-label={props.label}>
        <For each={props.items}>
          {(item) => (
            <UiMenuItem
              class={["menu-item", { danger: !!item.danger }]}
              value={item.label}
              destructive={item.danger}
              disabled={item.disabled}
              onSelect={() => item.onSelect()}
            >
              {item.label}
            </UiMenuItem>
          )}
        </For>
      </MenuContent>
    </UiMenu>
  );
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Plain HTTP on a non-loopback address has no clipboard API: fall back to a selection.
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.append(area);
    area.select();
    const done = document.execCommand("copy");
    area.remove();
    return done;
  }
}

/** Copy a value and confirm in place. */
export function Copy(props: { text: string; label: string; children?: JSX.Element; class?: string }) {
  const [done, setDone] = createSignal(false);
  let timer: number | undefined;
  onCleanup(() => window.clearTimeout(timer));
  return (
    <button
      type="button"
      class={["copy", props.class, { done: done() }]}
      aria-label={props.label}
      title={props.label}
      onClick={async (event) => {
        event.stopPropagation();
        if (await copyText(props.text)) {
          setDone(true);
          window.clearTimeout(timer);
          timer = window.setTimeout(() => setDone(false), 1400);
        }
      }}
    >
      {props.children}
      <span class="copy-mark">{done() ? <CheckGlyph /> : <CopyGlyph />}</span>
      <span class="sr-only" aria-live="polite">{done() ? "Copied" : ""}</span>
    </button>
  );
}

/** Top-layer modal dialog powered by @ui-sdk/solid/dialog: traps focus, Escape and backdrop close it. */
export function Dialog(props: { title: string; onClose: () => void; children: JSX.Element; wide?: boolean }) {
  return (
    <UiDialog
      open={true}
      onOpenChange={(open) => {
        if (!open) props.onClose();
      }}
    >
      <DialogBackdrop class="dialog-backdrop" />
      <DialogContent class={["dialog", { wide: !!props.wide }]}>
        <div class="dialog-body">
          <header class="dialog-head">
            <DialogTitle>{props.title}</DialogTitle>
            <DialogClose class="icon-button" aria-label="Close">
              <CloseGlyph />
            </DialogClose>
          </header>
          {props.children}
        </div>
      </DialogContent>
    </UiDialog>
  );
}

/** Non-modal side inspector drawer powered by @ui-sdk/solid/drawer: Escape, swipe, and close button dismiss it while keeping the table interactive. */
export function Sheet(props: {
  title: string;
  subtitle?: JSX.Element;
  label: string;
  onClose: () => void;
  children: JSX.Element;
}) {
  return (
    <UiDrawer
      side="right"
      modal={false}
      open={true}
      onOpenChange={(open) => {
        if (!open) props.onClose();
      }}
    >
      <DrawerContent class="sheet" aria-label={props.label} initialFocus="content">
        <header class="sheet-head">
          <div>
            <DrawerTitle>{props.title}</DrawerTitle>
            {props.subtitle}
          </div>
          <DrawerClose class="icon-button" aria-label="Close details">
            <CloseGlyph />
          </DrawerClose>
        </header>
        <div class="sheet-scroll">{props.children}</div>
      </DrawerContent>
    </UiDrawer>
  );
}
