const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const assets = path.join(__dirname, "../scopelens/reporting/assets");
const context = vm.createContext({});
for (const name of ["host-view", "timeline"]) {
  vm.runInContext(fs.readFileSync(path.join(assets, name + ".js"), "utf8"), context);
}

test("timeline groups equivalent offset instants and distinguishes adjacent nanoseconds", () => {
  const record = (observed_at, fields) => ({data: {observed_at}, ...fields});
  const late = record("2025-12-31T23:59:59.999999999Z");
  const early = record("2026-01-01T00:59:59.999999998+01:00");
  const same = record("2025-12-31T18:59:59.999999999-05:00");
  const undated = record(undefined, {generated_at: "2025-01-01T12:23:36Z"});
  const index = context.indexEvidenceTimes([late, undated, early, same]);
  assert.equal(index.ticks.length, 2);
  assert.equal(index.ticks[1].time - index.ticks[0].time, 1n);
  assert.equal(index.ticks[1].count, 2);
  assert.equal(index.dated[0].record, early);
  assert.equal(index.undated[0].record, undated);
});

test("time parser accepts importer timestamp formats and ignores invalid or local times", () => {
  const stamp = context.evidenceInstant;
  assert.equal(stamp("1970-01-01t00:00Z"), 0n);
  assert.equal(stamp("1969-12-31 23:59:59.9Z"), -100000000n);
  assert.equal(stamp("1970-01-01T00:00:00+00:20"), -1200000000000n);
  for (const bad of [false, undefined, "", "2025-02-29T04:05Z",
    "2024-01-02T03:04:05", "2024-01-02T24:00:00Z", "2024-01-02T00:00:00+24:00"]) {
    assert.equal(stamp(bad), null);
  }
});

test("host sections separate historical service installs, fingerprints and host-scoped facts", () => {
  const computer = "desk.example.test";
  const record = (kind, data) => ({kind, asset: computer, data});
  const service = record("service", {protocol: "tcp", port: 443, service: "https", state: "open", product: "ExampleApp", version: "2.0"});
  const install = record("event", {category: "application", value: "Sample service", event_id: 4697});
  const os = record("note", {category: "os", value: "Example OS"});
  const network = record("note", {category: "network", value: "192.0.2.0/24", detail: "LAN interface"});
  const name = record("target", {host: computer, ip: "192.0.2.10"});
  const otherHostNote = {...os, asset: "other.example.test"};
  const sections = context.hostInteriorSections(computer, [service, install, os, otherHostNote, network, name]);
  const pick = kind => sections.find(section => section.kind === kind).rows;
  assert.equal(pick("os").length, 1);
  assert.equal(pick("os")[0].record, os);
  assert.equal(pick("application")[0].record, service);
  assert.equal(pick("application")[0].title, "ExampleApp 2.0");
  assert.equal(pick("service")[1].detail, "Service installation recorded");
  assert.equal(pick("service")[1].record, install);
  assert.equal(pick("network").length, 3);
  assert.equal(pick("network")[0].record, network);
  assert.equal(pick("device").length, 0);
});
