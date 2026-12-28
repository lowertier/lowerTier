import assert from "node:assert/strict";
import test from "node:test";
import { formatHref, pageTitle, parsePlace } from "../src/router.ts";

test("parsePlace maps top-level sections, aliases, and sub-tabs", () => {
  assert.deepEqual(parsePlace("/"), {
    view: "machines",
    routeTab: "overview",
    page: "general",
    filter: "all",
    logLevel: "info",
  });
  assert.equal(parsePlace("/machines").view, "machines");
  assert.equal(parsePlace("/machines", "?filter=offline").filter, "offline");
  assert.equal(parsePlace("/", "?filter=bogus").filter, "all");

  assert.equal(parsePlace("/routes").view, "routes");
  assert.equal(parsePlace("/routes").routeTab, "overview");
  assert.equal(parsePlace("/routes/topology").routeTab, "overview");
  assert.equal(parsePlace("/routes/overview").routeTab, "overview");
  assert.equal(parsePlace("/routes/subnets").routeTab, "subnets");
  assert.equal(parsePlace("/routes/delegation").routeTab, "delegation");
  assert.equal(parsePlace("/routes/paths").routeTab, "routes");
  assert.equal(parsePlace("/routes/routes").routeTab, "routes");
  assert.equal(parsePlace("/routes/unknown").routeTab, "overview");

  assert.equal(parsePlace("/settings").page, "general");
  assert.equal(parsePlace("/settings/connectivity").page, "connectivity");
  assert.equal(parsePlace("/settings/camouflage").page, "camouflage");
  assert.equal(parsePlace("/settings/advanced").page, "advanced");
  assert.equal(parsePlace("/settings/unknown").page, "general");

  assert.equal(parsePlace("/logs").logLevel, "info");
  assert.equal(parsePlace("/logs", "?level=debug").logLevel, "debug");
  assert.equal(parsePlace("/logs", "?level=invalid").logLevel, "info");
});

test("formatHref and pageTitle round-trip cleanly across all tabs", () => {
  const cases = [
    ["/", "Machines · lowertier"],
    ["/?filter=direct", "Direct · Machines · lowertier"],
    ["/?filter=offline", "Offline · Machines · lowertier"],
    ["/routes/topology", "Topology & Policy · Routes · lowertier"],
    ["/routes/subnets", "Subnets & Exports · Routes · lowertier"],
    ["/routes/delegation", "IP Delegation · Routes · lowertier"],
    ["/routes/paths", "Paths & Routing Table · Routes · lowertier"],
    ["/logs", "Logs · lowertier"],
    ["/logs?level=trace", "Logs · lowertier"],
    ["/settings/general", "General · Settings · lowertier"],
    ["/settings/keys", "Keys · Settings · lowertier"],
    ["/settings/access", "Access · Settings · lowertier"],
    ["/settings/connectivity", "Connectivity · Settings · lowertier"],
    ["/settings/camouflage", "Camouflage · Settings · lowertier"],
    ["/settings/advanced", "All options · Settings · lowertier"],
  ];

  for (const [url, expectedTitle] of cases) {
    const parsedUrl = new URL(url, "http://127.0.0.1");
    const place = parsePlace(parsedUrl.pathname, parsedUrl.search);
    assert.equal(formatHref(place), url);
    assert.equal(pageTitle(place), expectedTitle);
  }
});
