// Run with node --test tests/test_graph_model.cjs.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const source = path.join(__dirname, "../scopelens/reporting/assets/graph-model.js");
const build = vm.runInNewContext(fs.readFileSync(source, "utf8") + "\nbuildEvidenceGraph");

function note(asset, category, value) {
  return {kind: "note", asset, data: {category, value}};
}

test("a name relationship requires both independent anchors and explicit source evidence", () => {
  const asset = "192.0.2.40";
  const name = "inventory.example.test";
  const target = {asset, kind: "target", data: {host: name, ip: asset}};
  const onlyAddress = build([target]);
  assert.equal(onlyAddress.nodes.length, 1);
  assert.equal(onlyAddress.edges.length, 0);

  const os = note(name, "os", "Windows");
  assert.equal(build([os, note(asset, "os", "Windows")]).edges.filter(e => e.relation === "reported name").length, 0);
  const map = build([os, target]);
  const edge = map.edges.find(e => e.relation === "reported name");
  assert.equal(map.nodes.find(n => n.id === edge.from).label, asset);
  assert.equal(map.nodes.find(n => n.id === edge.to).label, name);
  assert.equal(edge.records.length, 1);
  assert.equal(edge.records[0], target);
});

test("same names on different computers preserve host-specific identities", () => {
  const notes = [];
  for (const host of ["first.example.test", "second.example.test"]) {
    notes.push(note(host, "user", "EXAMPLE\\avery"), note(host, "user", "avery"),
      note(host, "user", "NT AUTHORITY\\SYSTEM"), note(host, "device", "USB disk"),
      note(host, "network", "192.0.2.0/24"));
  }
  const map = build(notes);
  assert.equal(map.nodes.filter(n => n.kind === "network").length, 1);
  assert.equal(map.nodes.filter(n => n.kind === "device").length, 2);
  assert.equal(map.nodes.filter(n => n.kind === "user").length, 5);
  const shared = map.nodes.find(n => n.label === "EXAMPLE\\avery");
  assert.equal(shared.records.length, 2);
  assert.equal(map.edges.filter(e => e.to === shared.id).length, 2);
});

test("transport identities and conflicting fingerprints keep their distinct source records", () => {
  const service = {kind: "service", asset: "192.0.2.40", data: {port: 53, protocol: "tcp", product: "Resolver"}};
  const newer = {...service, data: {...service.data, version: "2.0"}};
  const other = {...service, data: {...service.data, protocol: "udp"}};
  const packageOnly = {kind: "package", asset: "dependency:Resolver", data: {name: "Resolver"}};
  const map = build([service, newer, other, packageOnly]);
  assert.equal(map.nodes.filter(n => n.kind === "host").length, 1);
  assert.equal(map.nodes.filter(n => n.kind === "service").length, 2);
  const app = map.nodes.find(n => n.kind === "application");
  assert.equal(app.records.length, 3);
  const serviceNode = map.nodes.find(n => n.label === "53/tcp");
  const edge = map.edges.find(e => e.from === serviceNode.id && e.to === app.id);
  assert.equal(edge.records.length, 2);
  assert.equal(edge.records[0], service);
  assert.equal(edge.records[1], newer);
});
