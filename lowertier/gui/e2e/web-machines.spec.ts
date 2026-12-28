import { expect, test } from "@playwright/test";

test.use({ viewport: { width: 1280, height: 900 }, isMobile: false, hasTouch: false });

async function installFixture(page: import("@playwright/test").Page, paths: unknown[] = []) {
  const requests: { path: string; body: any }[] = [];
  const current: Record<string, any> = {
    revision: 1,
    active: { path: paths, transport: {listen:["quic://0.0.0.0:11012","h2://0.0.0.0:11010","wss://0.0.0.0:11012"], advertise:["wss://192.0.2.3:11012/custom?via=cdn"]}, network: { name: "web-fixture" }, identity: { public_key: "self-key" } },
  };
  const offline = {
    id: "instance:offline-vm:key:offline-key",
    peer_key: "offline-key",
    route: { hostname: "Offline VM", inst_id: "offline-vm", ipv4_addr: { address: { addr: 170655747 } }, version: "0.02" },
    last_seen_unix_ms: String(Date.now() - 3_600_000),
    offline_retention: "604800",
  };
  const snapshot: Record<string, any> = {
    instance: "web-fixture",
    node: { node: { peer_id: 1, hostname: "Control node", inst_id: "self", ipv4_addr: "10.44.0.1/24", version: "0.02" } },
    peers: [{
      peer_id: 2, can_serve_exit: true, peer_key: Buffer.alloc(32, 1).toString("base64"), path_peer_ids: [1, 2],
      route: { hostname: "Online server", inst_id: "online-server", offline_retention: "-1", ipv4_addr: { address: { addr: 170655746 } } },
      advertised_listeners: ["wss://192.0.2.2:11012/lowertier-transport"],
      conns: [{ conn_id: "live", is_client:true, tunnel: { tunnel_type: "quic", remote_addr:{url:"quic://192.0.2.2:11012"} } }],
    }],
    offline_machines: [offline],
  };
  await page.route("**/api/**", async (route) => {
    const path = new URL(route.request().url()).pathname.replace("/api/", "");
    const body = route.request().postDataJSON();
    requests.push({ path, body });
    let response: Record<string, any> = {};
    if (path === "snapshot") response = { ...snapshot, sampled_at_unix_ms: Date.now() };
    if (path === "config") {
      for (const [path, value] of Object.entries(body?.set ?? {})) {
        const keys = path.split(".");
        const last = keys.pop()!;
        const target = keys.reduce((t, k) => t[k] ??= {}, current.active);
        target[last] = value;
      }
      if (body?.clear?.includes("path")) delete current.active.path;
      const key = current.active.path?.find((p: any) => p.to === "internet")?.gateway;
      Object.assign(snapshot.node, { selected_exit: key, active_exit: key, exit_status: key ? "active" : "off" });
      if (body?.clear?.includes("camouflage.peers")) delete current.active.camouflage.peers;
      response = current;
    }
    if (path === "nodes") response = { nodes: [] };
    if (path === "schema") response = { options: [] };
    if (path === "rpc/CreateJoinCode") {
      response = { code: "lt1.fixture", network_name: "web-fixture", offline_retention: String(body.offline_retention) };
    }
    if (path === "rpc/ForgetMachine") snapshot.offline_machines = [];
    await route.fulfill({ json: response });
  });
  await page.goto("/#key=fixture");
  await expect(page.locator("table").getByText("Online server", { exact: true })).toBeVisible();
  return { requests, current, snapshot };
}

test("onboarding carries each retention policy into the join request", async ({ page }, info) => {
  const { requests } = await installFixture(page);
  await page.getByRole("button", { name: "Add machine", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Add a machine", exact: true });
  await expect(dialog.getByLabel("Keep for a period", { exact: false })).toBeChecked();
  await expect(dialog.getByLabel("Remove after being offline for")).toHaveValue("604800");
  await page.screenshot({ path: info.outputPath("onboarding-desktop.png"), fullPage: true });
  await dialog.getByLabel("Temporary", { exact: false }).check();
  await dialog.getByRole("button", { name: "Create join code", exact: true }).click();
  await expect(dialog.getByRole("status")).toContainText("Temporary");
  await expect(dialog.getByText("Linux & macOS", { exact: true })).toBeVisible();
  await expect(dialog.locator(".command pre")).toContainText("install.sh | sudo bash -s -- install --join ");
  await dialog.getByText("iPhone & iPad", { exact: true }).click();
  await expect(dialog.locator(".command pre")).toHaveText("lt1.fixture");
  await expect(dialog.locator(".step-label")).toContainText("Set Up Network → Join");
  await dialog.getByText("Windows", { exact: true }).click();
  await expect(dialog.locator(".command pre").first()).toContainText("install.ps1");
  expect(requests.find((request) => request.path === "rpc/CreateJoinCode")?.body.offline_retention).toBe(0);
  for (const [choice, expected] of [["Keep until removed", -1], ["Keep for a period", 3600]] as const) {
    await dialog.getByRole("button", { name: "Change options" }).click();
    await dialog.getByLabel(choice, { exact: false }).check();
    if (expected > 0) await dialog.getByLabel("Remove after being offline for").selectOption("3600");
    await dialog.getByRole("button", { name: "Create join code", exact: true }).click();
    expect(requests.filter((request) => request.path === "rpc/CreateJoinCode").at(-1)?.body.offline_retention).toBe(expected);
  }
  await dialog.getByRole("button", { name: "Change options" }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: info.outputPath("onboarding-mobile.png"), fullPage: true });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await expect(dialog.getByLabel("Remove after being offline for")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).not.toBeVisible();
});

test("offline rows retain their last seen time and support local retention and removal", async ({ page }, info) => {
  const { requests } = await installFixture(page);
  await page.getByRole("radio", { name: "Offline", exact: true }).click();
  const row = page.getByRole("row").filter({ hasText: "Offline VM" });
  await expect(row).toBeVisible();
  await expect(row).toContainText("1h ago");
  await expect(page.getByRole("row").filter({ hasText: "Online server" })).toHaveCount(0);
  await row.getByRole("button", { name: "Actions for Offline VM" }).click();
  await expect(page.getByRole("menuitem", { name: "Manage node" })).toBeDisabled();
  await page.getByRole("menuitem", { name: "Offline retention…" }).click();
  const dialog = page.getByRole("dialog", { name: "Offline retention for Offline VM" });
  await dialog.getByLabel("Keep until removed", { exact: false }).check();
  await dialog.getByRole("button", { name: "Save retention" }).click();
  await expect(dialog).not.toBeVisible();
  expect(requests.find((request) => request.path === "config" && request.body)?.body.set.note)
    .toEqual([{ peer: "offline-key", offline_retention: -1 }]);
  await row.click();
  await expect(page.getByRole("heading", { name: "Offline", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Connections", exact: true })).toHaveCount(0);
  await page.screenshot({ path: info.outputPath("offline-machine.png"), fullPage: true });
  await row.getByRole("button", { name: "Actions for Offline VM" }).click();
  await page.getByRole("menuitem", { name: "Forget offline record" }).click();
  await expect(row).not.toBeVisible();
  expect(requests.find((request) => request.path === "rpc/ForgetMachine")?.body).toEqual({ id: "instance:offline-vm:key:offline-key" });
});

test("camouflage settings and peer overrides use the selected destination", async ({page},info)=>{
  const {requests,current}=await installFixture(page);
  await page.getByText("Light",{exact:true}).first().click();
  await page.getByRole("link",{name:"Settings",exact:true}).click();
  await page.getByRole("link",{name:"Camouflage",exact:true}).click();
  await expect(page).toHaveURL(/\/settings\/camouflage$/);
  await expect(page.getByText("TLS 1.3 · On by default")).toBeVisible();
  await expect(page.getByText(/Advertised · WSS/)).toBeVisible();
  const port=page.getByRole("textbox",{name:"Port",exact:true});
  await expect(port).toHaveAttribute("inputmode","numeric");
  await expect(port).toHaveValue("11012");
  await expect(page.getByRole("link",{name:"Camouflage",exact:true})).toHaveAttribute("aria-current","page");
  await page.screenshot({path:info.outputPath("camouflage-light.png"),fullPage:true,animations:"disabled"});
  await port.fill("99999");
  await expect(port).not.toHaveAttribute("aria-invalid","true");
  await port.blur();
  await expect(port).toHaveAttribute("aria-invalid","true");
  await page.getByText("443 · HTTPS",{exact:true}).click();
  await page.getByLabel("WebSocket path").fill("/custom");
  const probe=page.getByLabel("Unauthenticated traffic");
  await probe.selectOption("website");
  await expect(page.getByLabel("Website directory")).toBeVisible();
  await expect(page.getByText("Apply changes",{exact:true})).toBeDisabled();
  await probe.selectOption("passthrough");
  await expect(page.getByLabel("Allowed server names")).toBeVisible();
  await expect(page.getByLabel("Website directory")).toHaveCount(0);
  await probe.selectOption("decoy");
  await expect(page.getByText("Apply changes",{exact:true})).toBeDisabled();
  await page.getByLabel("TCP upstream").fill("127.0.0.1:8443");
  await page.getByRole("switch",{name:"SNI routing"}).click();
  await page.getByText("Apply changes",{exact:true}).click();
  await expect.poll(()=>current.active.camouflage?.wss_path).toBe("/custom");
  expect(current.active.transport.listen).toEqual(["quic://0.0.0.0:443","h2://0.0.0.0:11010","wss://0.0.0.0/"]);
  expect(current.active.transport.advertise).toEqual(["wss://192.0.2.3/custom?via=cdn"]);
  expect(current.active.camouflage.sni_routing).toBe(true);
  await page.getByText("Edit camouflage",{exact:true}).click();
  await page.getByRole("group",{name:"Outbound override"}).getByLabel("WebSocket path").fill("/edge");
  await page.getByText("Save override",{exact:true}).click();
  await expect.poll(()=>current.active.camouflage?.peers).toEqual([{peer:Buffer.alloc(32, 1).toString("base64"),wss_path:"/edge"}]);
  await page.getByRole("link",{name:"Machines",exact:true}).click();
  await page.locator("table").getByText("Online server",{exact:true}).click();
  await page.getByText("Edit camouflage",{exact:true}).click();
  await expect(page.getByLabel("WebSocket path")).toHaveValue("/edge");
  await page.getByLabel("Port",{exact:true}).fill("443");
  await page.screenshot({path:info.outputPath("peer-editor-light.png"),animations:"disabled"});
  await page.getByText("Save override",{exact:true}).click();
  await expect.poll(()=>current.active.camouflage.peers[0].port).toBe(443);
  await page.getByText("Reset override",{exact:true}).scrollIntoViewIfNeeded();
  await page.screenshot({path:info.outputPath("peer-camouflage-light.png")});
  await page.getByText("Reset override",{exact:true}).click();
  await expect.poll(()=>requests.some(r=>r.body?.clear?.includes("camouflage.peers"))).toBe(true);
  await page.setViewportSize({width:390,height:844});
  await page.getByText("Edit camouflage",{exact:true}).click();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
});

test("exit selection and drawer share the internet path", async ({ page }, info) => {
  const { current, snapshot } = await installFixture(page);
  await page.getByText("Light", { exact: true }).first().click();
  const selector = page.getByLabel("Exit node", { exact: true });
  const key = snapshot.peers[0].peer_key;
  await selector.selectOption(key);
  await expect(selector).toHaveValue(key);
  await expect(page.locator(".exit-selector small")).toHaveText("Active");
  expect(current.active.path).toEqual([{to: "internet", gateway: key}]);
  await page.screenshot({ path: info.outputPath("exit-light.png") });
  await page.locator("table").getByText("Online server", { exact: true }).click();
  const toggle = page.getByRole("switch", { name: "Use as exit node" });
  await expect(toggle).toBeChecked();
  await page.screenshot({ path: info.outputPath("exit-peer-light.png") });
  await toggle.click();
  await expect(toggle).not.toBeChecked();
  expect(current.active.path).toBeUndefined();
});

test("custom internet policy requires confirmation and preserves subnets", async ({ page }) => {
  const subnet = { to: "10.44.0.0/24", gateway: "office" };
  const custom = { to: "internet", gateway: "pool", layers: ["office"] };
  const { current } = await installFixture(page, [subnet, custom]);
  const selector = page.getByLabel("Exit node", { exact: true });
  await expect(selector).toHaveValue("custom");
  page.once("dialog", (dialog) => dialog.dismiss());
  await selector.selectOption("");
  await expect(selector).toHaveValue("custom");
  expect(current.active.path).toEqual([subnet, custom]);
  page.once("dialog", (dialog) => dialog.accept());
  await selector.selectOption("");
  await expect.poll(() => current.active.path).toEqual([subnet]);
});
