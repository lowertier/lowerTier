import assert from "node:assert/strict";
import test from "node:test";
import { parse, stringify } from "smol-toml";
import {
  addBindAddress,
  cidrContainsCidr,
  collectHostBindIps,
  credentialChanges,
  guiChanges,
  guiRules,
  moveBindAddressInFamily,
  moveInterface,
  normalizeBindAddressList,
  normalizeInterfaceList,
  optionPatch,
  overlaySubnet,
  parseAssignmentEntry,
  parseBindIp,
  parseIpCidr,
  pathUsesGroup,
  poolCapacity,
  removeBindAddress,
  removeInterface,
  renameGroupInPath,
  ROUTING_PATHS,
  secretChanges,
  selectInterface,
  selectSingleInterface,
  setFamilyBindAddresses,
  splitBindAddresses,
  stageFromNodes,
  stageNodes,
  suggestNextPoolSlot,
  tidyDelegatePool,
  tidyGroup,
  tidyPath,
  toggleBindAddress,
} from "../src/settingsModel.ts";

test("ACL child updates retain the exact path through JSON serialization", () => {
  const body = JSON.parse(JSON.stringify(optionPatch({ "acl.tcp_ports": ["22"], "acl.udp_ports": null })));
  assert.deepEqual(Object.entries(body.set), [["acl.tcp_ports", ["22"]]]);
  assert.deepEqual(body.clear, ["acl.udp_ports"]);
  assert.throws(() => optionPatch({ acl: {}, "acl.tcp_ports": null }), /Overlapping settings/);
});

test("credential source changes clear the conflicting source and derived public key", () => {
  assert.deepEqual(secretChanges("control.secret", "file", "/private/control.secret"), {
    "control.secret": null, "control.secret_file": "/private/control.secret",
  });
  assert.deepEqual(secretChanges("identity.private_key", "value", "new-key"), {
    "identity.private_key": "new-key", "identity.private_key_file": null, "identity.public_key": null,
  });
  const credential = credentialChanges("signed-bundle");
  assert.equal(credential["network.secret"], null);
  assert.equal(credential["identity.private_key"], null);
  assert.equal(credential["identity.private_key_file"], null);
  assert.equal(credential["identity.public_key"], null);
  assert.equal(credential["network.credential"], "signed-bundle");
  assert.equal("identity.credential_root" in credential, false);
});

test("GUI access rules preserve key requirements and explicit empty access", () => {
  const rules = guiRules(["192.0.2.0/24", "198.51.100.0/24"], ["198.51.100.0/24"]);
  assert.equal(rules.length, 2);
  assert.deepEqual(guiChanges(rules), {
    "gui.allow": ["192.0.2.0/24", "198.51.100.0/24"], "gui.open": ["198.51.100.0/24"],
  });
  assert.deepEqual(guiChanges(guiRules([])), { "gui.allow": [], "gui.open": [] });
  assert.deepEqual(guiChanges(guiRules(undefined)), { "gui.allow": null, "gui.open": [] });
  assert.throws(() => guiChanges([...rules, rules[0]]), /Duplicate source CIDR/);
});

test("adding a keyed source preserves the default overlay subnet", () => {
  const subnet = overlaySubnet("10.201.70.2/24");
  assert.equal(subnet, "10.201.70.0/24");
  const changes = guiChanges([...guiRules(undefined), { cidr: "192.0.2.0/24", requireKey: true }], subnet);
  assert.deepEqual(changes, { "gui.allow": ["192.0.2.0/24", "10.201.70.0/24"], "gui.open": [] });
  assert.throws(() => guiChanges([...guiRules(undefined), { cidr: "192.0.2.0/24", requireKey: true }]), /Wait for the overlay address/);
});

test("configured keyless source networks remain in both access lists", () => {
  const open = ["192.0.2.0/24", "198.51.100.0/24"];
  const keyed = "203.0.113.0/24";
  const changes = guiChanges(guiRules([keyed, ...open], open));
  assert.deepEqual(changes["gui.allow"], [keyed, ...open]);
  assert.deepEqual(changes["gui.open"], open);
});

test("group and multipath path helpers round-trip cleanly through TOML", () => {
  const group = tidyGroup({
    name: "relays",
    nodes: ["10.0.0.2", "10.0.0.3"],
    mode: "parallel",
    weights: [2, 1],
  });
  assert.equal("mode" in group, false);
  assert.deepEqual(group.weights, [2, 1]);

  const failoverGroup = tidyGroup({
    name: "backup",
    nodes: ["10.0.0.4", "10.0.0.5"],
    mode: "failover",
    weights: [3, 1],
  });
  assert.equal(failoverGroup.mode, "failover");
  assert.equal("weights" in failoverGroup, false);

  const stage2 = stageFromNodes(["r1", "r2"], undefined);
  assert.deepEqual(stage2, ["r1", "r2"]);
  assert.deepEqual(stageNodes(stage2), ["r1", "r2"]);

  const path = tidyPath({
    to: "*",
    mode: "parallel",
    layers: [
      stage2,
      "relays",
      { nodes: ["r4", "r5"], mode: "flow", weights: [3, 1] },
    ],
    strict: true,
  });
  const doc = parse(stringify({ group: [group, failoverGroup], path: [path] }));
  assert.deepEqual(doc.group[0].nodes, ["10.0.0.2", "10.0.0.3"]);
  assert.equal(doc.path[0].to, "*");
  assert.deepEqual(doc.path[0].layers[0], ["r1", "r2"]);
  assert.equal(doc.path[0].layers[1], "relays");
  assert.deepEqual({ ...doc.path[0].layers[2] }, { nodes: ["r4", "r5"], mode: "flow", weights: [3, 1] });
  assert.equal(doc.path[0].strict, true);

  assert.equal(pathUsesGroup(path, "relays"), true);
  assert.equal(pathUsesGroup(path, "other"), false);
  const renamed = renameGroupInPath(path, "relays", "edge-relays");
  assert.equal(pathUsesGroup(renamed, "relays"), false);
  assert.equal(pathUsesGroup(renamed, "edge-relays"), true);
});

test("IPv4 and IPv6 CIDR parsing, delegation pool math, and ROUTING_PATHS deduplication", () => {
  const v4 = parseIpCidr("198.51.100.0/29");
  const v6 = parseIpCidr("2001:db8:ab00::/56");
  assert.equal(v4?.family, "ipv4");
  assert.equal(v6?.family, "ipv6");
  assert.equal(parseIpCidr("999.0.0.1/24"), null);
  assert.equal(cidrContainsCidr(v4, parseIpCidr("198.51.100.4/32")), true);
  assert.equal(cidrContainsCidr(v4, parseIpCidr("203.0.113.4/32")), false);
  assert.equal(cidrContainsCidr(v6, parseIpCidr("2001:db8:ab00:1::/64")), true);
  assert.equal(cidrContainsCidr(v6, parseIpCidr("2001:db8:ab01::/64")), false);

  assert.equal(poolCapacity("198.51.100.0/29", 32), 6n);
  assert.equal(poolCapacity("2001:db8:ab00::/56", 64), 256n);
  assert.equal(
    suggestNextPoolSlot("198.51.100.0/29", 32, ["198.51.100.1/32"], ["198.51.100.2/32"]),
    "198.51.100.3/32",
  );
  assert.equal(
    suggestNextPoolSlot("2001:db8:ab00::/56", 64, [], ["2001:db8:ab00::/64"]),
    "2001:db8:ab00:1::/64",
  );

  // Assignment parsing must handle base64 public keys ending with '=' padding.
  assert.deepEqual(
    parseAssignmentEntry("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/== = 192.168.50.10/32"),
    { peer: "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/==", cidr: "192.168.50.10/32" },
  );

  const tidied = tidyDelegatePool({
    name: " dmz ",
    cidr: " 192.168.50.0/24 ",
    prefix_len: 32,
    auto: true,
    assignments: ["key1== =192.168.50.10/32"],
  });
  assert.deepEqual(tidied, {
    cidr: "192.168.50.0/24",
    name: "dmz",
    auto: true,
    assignments: ["key1== =192.168.50.10/32"],
  });

  for (const path of ["export", "delegate", "address.accept_delegated", "routes.manual", "proxy.system_forward", "nat.p2p", "limits.max_direct_peers"]) {
    assert.equal(ROUTING_PATHS.has(path), true, `missing ${path} in ROUTING_PATHS`);
  }
});

test("outgoing interface selection supports single, multiple, and ranked reorder", () => {
  assert.deepEqual(normalizeInterfaceList([" en0 ", "", "en1", "en0", "pppoe0"]), [
    "en0",
    "en1",
    "pppoe0",
  ]);
  assert.deepEqual(selectSingleInterface(" en0 "), ["en0"]);
  let list = selectInterface(["en0"], "en1");
  list = selectInterface(list, "pppoe0");
  list = selectInterface(list, "en1");
  assert.deepEqual(list, ["en0", "en1", "pppoe0"]);

  // Dragging bottom item to rank #1 and moving #1 down preserves exact order.
  assert.deepEqual(moveInterface(list, 2, 0), ["pppoe0", "en0", "en1"]);
  assert.deepEqual(moveInterface(list, 0, 1), ["en1", "en0", "pppoe0"]);
  assert.deepEqual(moveInterface(list, 1, 1), ["en0", "en1", "pppoe0"]);

  assert.deepEqual(removeInterface(list, "en1"), ["en0", "pppoe0"]);
});

test("IPv4 and IPv6 bind IP selection supports click toggling, manual input, validation, and per-family ranking", () => {
  assert.deepEqual(parseBindIp(" 192.0.2.10 "), { ip: "192.0.2.10", family: "ipv4" });
  assert.deepEqual(parseBindIp("2001:0db8:0000::0001"), { ip: "2001:db8::1", family: "ipv6" });
  assert.equal(parseBindIp("0.0.0.0"), null);
  assert.equal(parseBindIp("::"), null);
  assert.equal(parseBindIp("fe80::1"), null);
  assert.equal(parseBindIp("224.0.0.1"), null);
  assert.equal(parseBindIp("ff02::1"), null);
  assert.equal(parseBindIp("not-an-ip"), null);

  assert.deepEqual(
    normalizeBindAddressList([" 192.0.2.10 ", "2001:0db8::01", "2001:db8::1", "192.0.2.10"]),
    ["192.0.2.10", "2001:db8::1"],
  );

  let selected = toggleBindAddress([], "192.0.2.10");
  selected = addBindAddress(selected, "192.0.2.20");
  selected = addBindAddress(selected, "2001:db8::10");
  selected = addBindAddress(selected, "2001:db8::20");
  assert.deepEqual(splitBindAddresses(selected), {
    ipv4: ["192.0.2.10", "192.0.2.20"],
    ipv6: ["2001:db8::10", "2001:db8::20"],
  });

  // Reordering within IPv6 does not disturb IPv4 order, and toggling removes cleanly.
  selected = moveBindAddressInFamily(selected, "ipv6", 1, 0);
  assert.deepEqual(splitBindAddresses(selected), {
    ipv4: ["192.0.2.10", "192.0.2.20"],
    ipv6: ["2001:db8::20", "2001:db8::10"],
  });
  selected = toggleBindAddress(selected, "192.0.2.10");
  assert.deepEqual(splitBindAddresses(selected), {
    ipv4: ["192.0.2.20"],
    ipv6: ["2001:db8::20", "2001:db8::10"],
  });
  selected = setFamilyBindAddresses(selected, "ipv4", []);
  assert.deepEqual(selected, ["2001:db8::20", "2001:db8::10"]);
  selected = removeBindAddress(selected, "2001:db8::20");
  assert.deepEqual(selected, ["2001:db8::10"]);

  // Detected host IPs place the OS default interface first and filter link-local/unspecified.
  const detected = collectHostBindIps([
    { name: "en1", ipv4_addrs: ["10.44.0.14"], ipv6_addrs: ["fe80::1", "2001:db8:2::2"], is_default: false, is_up: true },
    { name: "en0", ipv4_addrs: ["10.44.0.18"], ipv6_addrs: ["2001:db8:1::1"], is_default: true, is_up: true },
  ]);
  assert.deepEqual(detected.ipv4.map((d) => [d.ip, d.interfaceName, d.isDefault]), [
    ["10.44.0.18", "en0", true],
    ["10.44.0.14", "en1", false],
  ]);
  assert.deepEqual(detected.ipv6.map((d) => [d.ip, d.interfaceName, d.isDefault]), [
    ["2001:db8:1::1", "en0", true],
    ["2001:db8:2::2", "en1", false],
  ]);
});
