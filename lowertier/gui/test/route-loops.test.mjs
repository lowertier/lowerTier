import assert from "node:assert/strict";
import test from "node:test";
import { disambiguatePeerNames, sanitizeHops, selectViaPeerId } from "../src/routeLoops.ts";

test("sanitizeHops strips self and collapses cyclic detours", () => {
  assert.deepEqual(sanitizeHops([10, 20, 30, 20, 40], 10, 40), [20, 40]);
  assert.deepEqual(sanitizeHops([10, 10], 10, 99), [99]);
  assert.deepEqual(sanitizeHops([10], 10, 10), []);
});

test("selectViaPeerId blocks self-via, direct peers, and same-incarnation loops", () => {
  const peersById = new Map([
    [1, { key: "k-self", inst: "inst-self" }],
    [2, { key: "k-peer", inst: "inst-peer" }],
    [3, { key: "k-peer-old", inst: "inst-peer" }],
    [4, { key: "k-self-old", inst: "inst-self" }],
    [5, { key: "k-relay", inst: "inst-relay" }],
  ]);

  // Direct peer never gets a via label.
  assert.equal(
    selectViaPeerId({
      peerId: 2,
      peerKey: "k-peer",
      peerInst: "inst-peer",
      direct: true,
      pathPeerIds: [1, 5, 2],
      routeNextHop: 5,
      selfId: 1,
      selfInst: "inst-self",
      selfKey: "k-self",
      peersById,
    }),
    undefined,
  );

  // Fallback next_hop_peer_id === self is rejected instead of showing "via <this node>".
  assert.equal(
    selectViaPeerId({
      peerId: 2,
      direct: false,
      pathPeerIds: [1],
      routeNextHop: 1,
      selfId: 1,
      peersById,
    }),
    undefined,
  );

  // Hop sharing peer's inst_id or key is rejected (stale incarnation loop).
  assert.equal(
    selectViaPeerId({
      peerId: 2,
      peerKey: "k-peer",
      peerInst: "inst-peer",
      direct: false,
      pathPeerIds: [1, 3, 2],
      routeNextHop: 3,
      selfId: 1,
      peersById,
    }),
    undefined,
  );

  // Hop sharing self's inst_id or key is rejected.
  assert.equal(
    selectViaPeerId({
      peerId: 2,
      direct: false,
      pathPeerIds: [1, 4, 2],
      routeNextHop: 4,
      selfId: 1,
      selfInst: "inst-self",
      selfKey: "k-self",
      peersById,
    }),
    undefined,
  );

  // Distinct relay hop is preserved.
  assert.equal(
    selectViaPeerId({
      peerId: 2,
      peerKey: "k-peer",
      peerInst: "inst-peer",
      direct: false,
      pathPeerIds: [1, 5, 2],
      routeNextHop: 5,
      selfId: 1,
      selfInst: "inst-self",
      selfKey: "k-self",
      peersById,
    }),
    5,
  );
});

test("disambiguatePeerNames qualifies dual-instance same-hostname peers without affecting aliases", () => {
  const names = disambiguatePeerNames(
    [
      { id: 101, alias: "", hostname: "peer-1.example", address: "192.0.2.11" },
      { id: 102, alias: "", hostname: "peer-2.example", address: "192.0.2.12" },
      { id: 103, alias: "custom-peer-1", hostname: "peer-2.example", address: "192.0.2.13" },
    ],
    "peer-1.example",
  );
  assert.equal(names.get(101), "peer-1.example (192.0.2.11)");
  assert.equal(names.get(102), "peer-2.example");
  assert.equal(names.get(103), "custom-peer-1");

  // Remote view where two distinct instances share the same hostname.
  const remoteNames = disambiguatePeerNames(
    [
      { id: 104, alias: "", hostname: "peer-1.example", address: "192.0.2.14" },
      { id: 101, alias: "", hostname: "peer-1.example", address: "192.0.2.11" },
    ],
    "peer-3.example",
  );
  assert.equal(remoteNames.get(104), "peer-1.example (192.0.2.14)");
  assert.equal(remoteNames.get(101), "peer-1.example (192.0.2.11)");
});
