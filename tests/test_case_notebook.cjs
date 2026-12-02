const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const source = fs.readFileSync(path.join(__dirname, "../scopelens/reporting/assets/case-notebook.js"), "utf8");
const {readCaseNotebook: read, reconcileCaseNotebook: merge} = vm.runInNewContext(
  source + "\n({readCaseNotebook, reconcileCaseNotebook})", {Blob});

function state(pins = [], view = null) {
  return {format: "scopelens-case", version: 1, caseId: "test", pins, view};
}
function pin(id, text = "What does this record establish?") {
  return {id, label: "Example host", target: '["host","example.test"]', kind: "question",
    status: "open", text, citation: "Log record 20", answer: "", answerSource: ""};
}
test("portable round-trip preserves notes, citations, and a view", () => {
  const resolved = {...pin("pin-1"), status: "resolved", answer: "Clock is UTC", answerSource: "Settings export, line 7"};
  const notebook = state([resolved], {layer: "focus", selection: resolved.target, camera: {scale: 1.5, x: -3, y: 80}});
  assert.deepEqual(JSON.parse(JSON.stringify(read(notebook))), notebook);
  assert.throws(() => read(state([resolved, resolved])), /Invalid/);
  assert.throws(() => read(state([{...resolved, answerSource: ""}])), /Invalid/);
  assert.throws(() => read(state([], JSON.parse('{"__proto__":{}}'))), /Invalid/);
});
test("optimistic save reconciles independent pins and views without dropping edits", () => {
  const start = state([pin("a")], {layer: "overview"});
  const local = state([...start.pins, pin("b")], start.view);
  const disk = state([pin("a", "Revised?"), pin("c")], {layer: "infrastructure"});
  const combined = merge(start, local, disk);
  assert.equal(combined.pins.length, 3);
  assert.equal(combined.pins.find(p => p.id === "a").text, "Revised?");
  assert.equal(combined.view.layer, "infrastructure");
  assert.equal(merge(start, state([pin("a", "Local?")], start.view), disk), null);
});
test("different saved views, competing restores, and replaced cases require a choice", () => {
  const original = state([pin("a")], {layer: "overview"});
  assert.equal(merge(original, state(original.pins, {x: 2}), state(original.pins, {x: 3})), null);
  assert.equal(merge(original, original, {...original, caseId: "replacement"}), null);
  assert.equal(merge(original, {...original, caseId: "portable"}, original), null);
  const added = merge(null, {...state([pin("a")]), caseId: "first-tab"}, {...state([pin("b")]), caseId: "second-tab"});
  assert.equal(added.pins.length, 2);
  assert.equal(added.caseId, "second-tab");
});
