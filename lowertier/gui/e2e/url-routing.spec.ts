import { expect, test } from "@playwright/test";

test.use({ viewport: { width: 1280, height: 900 }, isMobile: false, hasTouch: false });

async function installFixture(page: import("@playwright/test").Page) {
  await page.route("**/api/**", async (route) => {
    const path = new URL(route.request().url()).pathname.replace("/api/", "");
    let response: Record<string, any> = {};
    if (path === "snapshot") {
      response = {
        instance: "web-fixture",
        sampled_at_unix_ms: Date.now(),
        node: { node: { peer_id: 1, hostname: "Control node", inst_id: "self", ipv4_addr: "10.44.0.1/24", version: "0.0.5" } },
        peers: [{
          peer_id: 2,
          peer_key: "live-key",
          path_peer_ids: [1, 2],
          route: { hostname: "Online server", inst_id: "online-server", ipv4_addr: { address: { addr: 170655746 } } },
          conns: [{ conn_id: "live", tunnel: { tunnel_type: "quic" } }],
        }],
        offline_machines: [],
        routes: [],
      };
    } else if (path === "config") {
      response = { revision: 1, active: { network: { name: "web-fixture" }, identity: { public_key: "self-key" } } };
    } else if (path === "nodes") {
      response = { nodes: [] };
    } else if (path === "schema") {
      response = {
        options: [
          { path: "node.hostname", kind: "string", type: "string", apply: "live", doc: "Hostname.", values: [], fields: [] },
          { path: "address.dhcp", kind: "bool", type: "bool", apply: "instance restart", default: "false", doc: "Assign virtual IPv4 and IPv6 addresses automatically when not set explicitly.", values: [], fields: [] },
          { path: "address.ipv6", kind: "string", type: "string", apply: "instance restart", default: "", doc: "Virtual IPv6 address.", values: [], fields: [] },
          { path: "gui.enabled", kind: "bool", type: "bool", apply: "instance restart", default: "true", doc: "Enable GUI.", values: [], fields: [] },
        ],
      };
    } else if (path === "rpc/GetLogConfig") {
      response = { level: "info" };
    } else if (path === "rpc/ReadLogs") {
      response = { logs: [] };
    }
    await route.fulfill({ json: response });
  });
}

test("clicking tabs reflects in the URL and supports reload and browser back/forward", async ({ page }) => {
  await installFixture(page);
  await page.goto("/#key=fixture");
  await expect(page.getByText("Online server", { exact: true })).toBeVisible();
  await expect(page).toHaveURL(/\/$/);

  // Machines filter updates URL query
  await page.getByRole("radio", { name: "Direct", exact: true }).click();
  await expect(page).toHaveURL(/\/\?filter=direct$/);
  await page.getByRole("radio", { name: "All", exact: true }).click();
  await expect(page).toHaveURL(/\/$/);

  // Routes top tab and all 4 perspective sub-tabs reflect in URL
  await page.getByRole("link", { name: "Routes", exact: true }).click();
  await expect(page).toHaveURL(/\/routes\/topology$/);

  await page.getByRole("tab", { name: "Subnets & Exports", exact: true }).click();
  await expect(page).toHaveURL(/\/routes\/subnets$/);
  await expect(page.getByRole("heading", { name: "Subnets", exact: true })).toBeVisible();

  await page.getByRole("tab", { name: "IP Delegation", exact: true }).click();
  await expect(page).toHaveURL(/\/routes\/delegation$/);
  await expect(page.getByRole("heading", { name: "Delegation pools", exact: true })).toBeVisible();

  await page.getByRole("tab", { name: "Paths & Routing Table", exact: true }).click();
  await expect(page).toHaveURL(/\/routes\/paths$/);
  await expect(page.getByRole("heading", { name: "Routing table", exact: true })).toBeVisible();

  // Browser back/forward navigates sub-tabs
  await page.goBack();
  await expect(page).toHaveURL(/\/routes\/delegation$/);
  await expect(page.getByRole("heading", { name: "Delegation pools", exact: true })).toBeVisible();

  await page.goForward();
  await expect(page).toHaveURL(/\/routes\/paths$/);
  await expect(page.getByRole("heading", { name: "Routing table", exact: true })).toBeVisible();

  // Direct reload on /routes/delegation lands directly on IP Delegation
  await page.goto("/routes/delegation");
  await expect(page.getByRole("tab", { name: "IP Delegation", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("heading", { name: "Delegation pools", exact: true })).toBeVisible();

  // Logs level and Settings sub-pages reflect in URL
  await page.getByRole("link", { name: "Logs", exact: true }).click();
  await expect(page).toHaveURL(/\/logs$/);
  await page.getByRole("radio", { name: "debug", exact: true }).click();
  await expect(page).toHaveURL(/\/logs\?level=debug$/);

  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/general$/);
  await page.getByRole("link", { name: "Connectivity", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/connectivity$/);

  await page.goBack();
  await expect(page).toHaveURL(/\/settings\/general$/);

  // Editing a setting and switching tabs must NOT trigger a native browser confirm/alert dialog
  let nativeDialogs = 0;
  page.on("dialog", async (d) => {
    nativeDialogs++;
    await d.dismiss();
  });
  await page.getByLabel("node.hostname").fill("renamed-node");
  await expect(page.getByRole("region", { name: "Unsaved changes" })).toContainText("1 unsaved change");
  await page.getByRole("link", { name: "Access", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/access$/);
  await expect(page.getByRole("region", { name: "Unsaved changes" })).toContainText("1 unsaved change");
  expect(nativeDialogs).toBe(0);
  await page.getByRole("button", { name: "Discard", exact: true }).click();
  await expect(page.getByRole("region", { name: "Unsaved changes" })).toHaveCount(0);
});
