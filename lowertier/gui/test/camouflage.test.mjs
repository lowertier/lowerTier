import test from "node:test";
import assert from "node:assert/strict";
import {
  setPort,
  validPort,
  validPath,
  validHost,
  validName,
  describeEndpoint,
  replaceOverride,
} from "../src/camouflage.ts";

test("listener ports keep distinct TCP bindings, URL options and literal IPv6", () => {
  const urls = [
    "h2://[::]:11010",
    "wss://[::]:11012/custom?via=cdn",
    "quic://0.0.0.0:11012?sni=challenges.cloudflare.com",
  ];
  assert.deepEqual(setPort(urls, "443", true), [
    urls[0],
    "wss://[::]/custom?via=cdn",
    "quic://0.0.0.0:443?sni=challenges.cloudflare.com",
  ]);
  assert.equal(setPort(urls, "443", false)[0], "h2://[::]:443");
  assert.equal(setPort(urls.slice(0, 1), "443", true)[0], "h2://[::]:443");
  assert.equal(setPort(urls, "11010", true)[0], "h2://[::]:11012");
});
test("public metadata and listener validation", () => {
  for (const bad of ["0", "-1", "65536", "1e2", "443 "]) assert.equal(validPort(bad), false);
  for (const bad of ["/", "missing", "/a?secret", "/path#x", "/a b", "/a/../b"]) assert.equal(validPath(bad), false);
  assert.equal(validHost("user@my.test"), false);
  assert.equal(validHost("[::1]:443", true), true);
  assert.equal(validName("192.0.2.1"), false);
  assert.equal(describeEndpoint("wss://192.0.2.10/"), "WSS · challenges.cloudflare.com:443/lowertier-transport");
  assert.equal(
    describeEndpoint("wss://192.0.2.2/path?via=cdn&sni=challenges.cloudflare.com&token=secret"),
    "WSS · challenges.cloudflare.com:443/path · CDN",
  );
});
test("editing one key keeps unrelated overrides and explicit off", () => {
  const old = { peer: "a", sni_routing: true },
    next = { peer: "a", sni_routing: false },
    b = { peer: "b", port: 443 };
  assert.deepEqual(replaceOverride([old, b], "a", next), [b, next]);
  assert.deepEqual(replaceOverride([old, b], "a"), [b]);
  assert.equal(replaceOverride([old], "a"), null);
});
