// Pure URL <-> UI tab state helpers shared by the control panel and unit tests.

export const VIEWS = ["machines", "routes", "logs", "settings"] as const;
export type View = (typeof VIEWS)[number];

export const VIEW_TITLES: Record<View, string> = {
  machines: "Machines",
  routes: "Routes",
  logs: "Logs",
  settings: "Settings",
};

export const ROUTE_TABS = ["overview", "subnets", "delegation", "routes"] as const;
export type RouteTab = (typeof ROUTE_TABS)[number];

export const ROUTE_TAB_SLUGS: Record<RouteTab, string> = {
  overview: "topology",
  subnets: "subnets",
  delegation: "delegation",
  routes: "paths",
};

export const ROUTE_TAB_TITLES: Record<RouteTab, string> = {
  overview: "Topology & Policy",
  subnets: "Subnets & Exports",
  delegation: "IP Delegation",
  routes: "Paths & Routing Table",
};

const ROUTE_SLUG_TO_TAB: Record<string, RouteTab> = {
  topology: "overview",
  overview: "overview",
  subnets: "subnets",
  delegation: "delegation",
  paths: "routes",
  routes: "routes",
};

export const SETTINGS_PAGES = ["general", "keys", "access", "connectivity", "camouflage", "advanced"] as const;
export type Page = (typeof SETTINGS_PAGES)[number];

export const SETTINGS_PAGE_TITLES: Record<Page, string> = {
  general: "General",
  keys: "Keys",
  access: "Access",
  connectivity: "Connectivity",
  camouflage: "Camouflage",
  advanced: "All options",
};

export const MACHINE_FILTERS = ["all", "direct", "relayed", "offline", "attention"] as const;
export type MachineFilter = (typeof MACHINE_FILTERS)[number];

export const MACHINE_FILTER_LABELS: Record<MachineFilter, string> = {
  all: "All",
  direct: "Direct",
  relayed: "Relayed",
  offline: "Offline",
  attention: "Attention",
};

export const LOG_LEVELS = ["error", "warn", "info", "debug", "trace"] as const;
export type LogLevel = (typeof LOG_LEVELS)[number];

export interface Place {
  view: View;
  routeTab: RouteTab;
  page: Page;
  filter: MachineFilter;
  logLevel: LogLevel;
}

export function parsePlace(pathname: string, search = ""): Place {
  const parts = pathname.replace(/^\/+|\/+$/g, "").split("/").filter(Boolean);
  const first = (parts[0] ?? "").toLowerCase();
  const second = (parts[1] ?? "").toLowerCase();
  const params = new URLSearchParams(search);

  const view: View =
    first === "" || first === "machines"
      ? "machines"
      : (VIEWS as readonly string[]).includes(first)
        ? (first as View)
        : "machines";

  const routeTab: RouteTab =
    view === "routes" && second in ROUTE_SLUG_TO_TAB ? ROUTE_SLUG_TO_TAB[second] : "overview";

  const page: Page =
    view === "settings" && (SETTINGS_PAGES as readonly string[]).includes(second)
      ? (second as Page)
      : "general";

  const rawFilter = (params.get("filter") ?? "").toLowerCase();
  const filter: MachineFilter =
    view === "machines" && (MACHINE_FILTERS as readonly string[]).includes(rawFilter)
      ? (rawFilter as MachineFilter)
      : "all";

  const rawLevel = (params.get("level") ?? "").toLowerCase();
  const logLevel: LogLevel =
    view === "logs" && (LOG_LEVELS as readonly string[]).includes(rawLevel)
      ? (rawLevel as LogLevel)
      : "info";

  return { view, routeTab, page, filter, logLevel };
}

export function formatHref(place: Place): string {
  switch (place.view) {
    case "machines":
      return place.filter === "all" ? "/" : `/?filter=${encodeURIComponent(place.filter)}`;
    case "routes":
      return `/routes/${ROUTE_TAB_SLUGS[place.routeTab]}`;
    case "logs":
      return place.logLevel === "info" ? "/logs" : `/logs?level=${encodeURIComponent(place.logLevel)}`;
    case "settings":
      return `/settings/${place.page}`;
  }
}

export function pageTitle(place: Place): string {
  switch (place.view) {
    case "machines":
      return place.filter === "all"
        ? "Machines · lowertier"
        : `${MACHINE_FILTER_LABELS[place.filter]} · Machines · lowertier`;
    case "routes":
      return `${ROUTE_TAB_TITLES[place.routeTab]} · Routes · lowertier`;
    case "logs":
      return "Logs · lowertier";
    case "settings":
      return `${SETTINGS_PAGE_TITLES[place.page]} · Settings · lowertier`;
  }
}

export function shouldInterceptClick(event: MouseEvent): boolean {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}
