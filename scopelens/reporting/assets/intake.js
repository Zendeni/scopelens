// This module is bundled only in pages served by the local case process.
async function scopeLensCaseRequest(path, payload, upload) {
  const token = document.querySelector('meta[name="scopelens-case-token"]').content;
  const headers = {"X-ScopeLens-Token": token};
  const options = {headers, credentials: "same-origin", redirect: "error", cache: "no-store"};
  if (upload) {
    options.method = "POST";
    options.body = upload.file;
    headers["Content-Type"] = "application/octet-stream";
    headers["X-ScopeLens-Filename"] = encodeURIComponent(upload.file.name);
    headers["X-ScopeLens-Revision"] = String(upload.revision);
  } else if (payload !== undefined) {
    options.method = "POST";
    options.body = JSON.stringify(payload);
    headers["Content-Type"] = "application/json";
  }
  const response = await fetch(path, options);
  const body = await response.json();
  if (!response.ok) {
    const error = new Error(body.error || "The case request failed.");
    error.status = response.status;
    throw error;
  }
  return body;
}

function createEvidenceIntake(container, observations, {flush} = {}) {
  const make = (tag, text) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const block = make("section");
  block.className = "case-intake";
  const title = make("h3", "Import evidence");
  const summary = make("p", "Drop a saved artifact to preview its contribution to this case.");
  const pick = make("input");
  pick.type = "file";
  pick.setAttribute("aria-label", "Choose evidence file to preview");
  const status = make("p");
  status.setAttribute("role", "status");
  const preview = make("div");
  preview.className = "intake-preview";
  const actions = make("div");
  const accept = make("button", "Accept import");
  const cancel = make("button", "Discard preview");
  for (const action of [accept, cancel]) { action.type = "button"; actions.append(action); }
  actions.hidden = true;
  let ticket = null, serial = 0, saving = false;
  let destination = "#latest-import";
  const revision = Number(document.getElementById("lens-map").dataset.importRevision);
  const baseGraph = buildEvidenceGraph(observations);
  const nodeIds = new Set(baseGraph.nodes.map(n => n.id));
  const edgeIds = new Set(baseGraph.edges.map(e => e.id));

  function reset() {
    serial++;
    ticket = null;
    actions.hidden = true;
    accept.disabled = cancel.disabled = false;
    status.textContent = "";
    preview.replaceChildren();
    pick.value = "";
  }
  async function load(file) {
    if (!file || saving) return;
    reset();
    const current = serial;
    if (file.size > 4 * 1024 * 1024) { status.textContent = "Choose a file up to 4 MiB."; return; }
    status.textContent = "Reading " + file.name + "…";
    try {
      const result = await scopeLensCaseRequest("/api/preview", undefined, {file, revision});
      if (current !== serial) return;
      if (result.coverage_reason) {
        preview.append(make("p", "This file will appear in Import coverage."), make("p", result.coverage_reason));
        destination = "#coverage";
      } else {
        destination = "#latest-import";
        const after = buildEvidenceGraph(result.observations);
        const nodes = after.nodes.filter(node => !nodeIds.has(node.id));
        const edges = after.edges.filter(edge => !edgeIds.has(edge.id));
        const facts = [
          [nodes.filter(n => n.kind === "host").length, "new hosts"],
          [nodes.length, "new entities"], [edges.length, "new connections"],
          [result.added, "new observations"], [result.reinforced, "observations with additional evidence"],
        ];
        const metrics = make("dl");
        for (const [value, label] of facts) {
          const group = make("div");
          group.append(make("dt", label), make("dd", String(value)));
          metrics.append(group);
        }
        preview.append(metrics);
        if (nodes.length) {
          preview.append(make("p", "New entities include " + nodes.slice(0, 5).map(n => n.label).join(", ")));
        }
      }
      for (const warning of result.warnings) {
        if (warning !== result.coverage_reason) preview.append(make("p", warning));
      }
      ticket = result.ticket;
      actions.hidden = false;
      status.textContent = "Preview for " + file.name;
    } catch (error) {
      if (current === serial) status.textContent = error.message;
    }
  }
  pick.addEventListener("change", () => load(pick.files[0]));
  // The graph itself accepts a drop, including when the file chooser is below it.
  const target = document.getElementById("lens-map") || block;
  target.addEventListener("dragover", event => {
    if (event.dataTransfer.types.includes("Files")) {
      event.preventDefault();
      event.dataTransfer.dropEffect = "copy";
    }
  });
  target.addEventListener("drop", event => {
    if (!event.dataTransfer.types.includes("Files")) return;
    event.preventDefault();
    if (saving) return;
    block.scrollIntoView({block: "nearest"});
    if (event.dataTransfer.files.length === 1) load(event.dataTransfer.files[0]);
    else { reset(); status.textContent = "Preview one file at a time."; }
  });
  cancel.addEventListener("click", reset);
  accept.addEventListener("click", async () => {
    if (!ticket || saving) return;
    saving = true;
    accept.disabled = cancel.disabled = pick.disabled = true;
    try {
      if (flush && await flush() === false) throw new Error("Save your case notes before accepting this import.");
      await scopeLensCaseRequest("/api/accept", {ticket});
      window.history.replaceState(null, "", destination);
      window.location.reload();
    } catch (error) {
      saving = false;
      accept.disabled = cancel.disabled = pick.disabled = false;
      status.textContent = error.message;
    }
  });
  block.append(title, summary, pick, status, preview, actions);
  container.append(block);
}
