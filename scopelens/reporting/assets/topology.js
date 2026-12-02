// The canvas renders a bounded view. Search and the inspector use the complete graph.
function createTopologyExplorer(panel, observations, {renderFact, openHost, changedRecords}) {
  const fullGraph = buildEvidenceGraph(observations);
  const fullNodes = new Map(fullGraph.nodes.map(n => [n.id, n]));
  const fullEdges = new Map(fullGraph.edges.map(e => [e.id, e]));
  let graph = fullGraph;
  const kinds = new Map([
    ["network", "Network"], ["host", "Host"], ["user", "Account"], ["device", "Device"],
    ["os", "OS"], ["service", "Service"], ["application", "Application"],
    ["web", "Web endpoint"], ["configuration", "Setting"],
  ]);
  const layers = new Map([
    ["overview", ["Overview", [...kinds.keys()]]],
    ["infrastructure", ["Networks & hosts", ["network", "host"]]],
    ["identities", ["Accounts & devices", ["host", "user", "device"]]],
    ["software", ["Software & services", ["host", "application", "web", "service", "os", "configuration"]]],
    ["all", ["All evidence", [...kinds.keys()]]],
  ]);
  let byId, edgeById, adjacent, sorted;
  const other = (edge, id) => byId.get(edge.from === id ? edge.to : edge.from);
  const sortLabels = new Intl.Collator(undefined, {numeric: true});
  function indexGraph() {
    byId = new Map(graph.nodes.map(node => [node.id, node]));
    edgeById = new Map(graph.edges.map(edge => [edge.id, edge]));
    sorted = [...graph.nodes].sort((a, b) => sortLabels.compare(a.label, b.label));
    adjacent = new Map(graph.nodes.map(node => [node.id, []]));
    for (const edge of graph.edges) {
      adjacent.get(edge.from).push(edge);
      adjacent.get(edge.to).push(edge);
    }
  }
  indexGraph();
  const recent = new Set([...graph.nodes, ...graph.edges].filter(item =>
    item.records.some(record => changedRecords.has(record.id))).map(item => item.id));
  const maxNodes = 36;
  let visible = new Set();
  let selection = null;
  let focusId = null;
  let requiredPeer = null;
  let pins = new Set(), notebook, timeline, hostInterior = null, restoring = false;
  const viewChanged = () => { if (!restoring) notebook?.viewChanged(); };

  function make(tag, className, text) {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }
  function button(label, className, click, aria) {
    const el = make("button", className, label);
    el.type = "button";
    if (aria) { el.setAttribute("aria-label", aria); el.title = aria; }
    el.addEventListener("click", click);
    return el;
  }
  function swatch(kind) {
    const el = make("span", "tg-swatch");
    el.style.backgroundColor = "var(--tg-" + kind + ")";
    el.setAttribute("aria-hidden", "true");
    return el;
  }
  const casePanel = make("div", "tg-case-panel");
  const intakePanel = make("div", "tg-intake-panel");
  function mountIntake() {
    if (typeof createEvidenceIntake === "function") {
      createEvidenceIntake(intakePanel, observations, {flush: () => notebook.flush()});
    }
  }
  if (!graph.nodes.length) {
    panel.append(make("p", "tg-empty", "The map needs a host observation. Add a field note or import a supported artifact."), intakePanel, casePanel);
    notebook = createCaseNotebook(casePanel, {getView: () => ({}), restoreView() {}, navigate() {}, labelFor: () => null, onPinsChanged() {}});
    mountIntake();
    return;
  }

  const toolbar = make("div", "tg-toolbar");
  const searchWrap = make("div", "tg-search");
  const search = make("input");
  search.id = "topology-search";
  search.type = "search";
  search.placeholder = "Find a host, account, or artifact…";
  search.setAttribute("aria-label", "Find an entity in the full graph");
  search.autocomplete = "off";
  const results = make("div", "tg-results");
  results.id = "topology-results";
  results.hidden = true;
  search.setAttribute("aria-controls", results.id);
  searchWrap.append(search, results);
  const layerLabel = make("label", "tg-view", "View");
  const layer = make("select");
  layer.id = "topology-layer";
  for (const [value, [label]] of layers) layer.add(new Option(label, value));
  if (recent.size) {
    layer.add(new Option("Latest import", "import"));
    if (location.hash === "#latest-import") layer.value = "import";
  }
  const focusOption = new Option("Selected neighborhood", "focus");
  focusOption.hidden = true;
  layer.add(focusOption);
  layerLabel.append(layer);
  toolbar.append(searchWrap, layerLabel);
  const workbench = make("div", "tg-workbench");
  const stage = make("div", "tg-stage");
  const viewport = make("div");
  viewport.id = "topology-viewport";
  const zoomBar = make("div", "tg-zoom");
  const zoomLevel = make("output", "tg-scale", "100%");
  zoomLevel.setAttribute("aria-label", "Graph scale");
  const inspector = make("aside", "tg-inspector");
  inspector.id = "topology-inspector";
  inspector.setAttribute("aria-label", "Selected evidence");
  inspector.hidden = true;
  stage.append(viewport, zoomBar);
  workbench.append(stage, inspector);
  const footer = make("div", "tg-footer");
  const legend = make("div", "tg-legend");
  legend.setAttribute("aria-label", "Visible node types");
  const count = make("span", "tg-count");
  footer.append(legend, count);
  const hostPanel = make("div", "tg-host-panel");
  hostPanel.hidden = true;
  const timePanel = make("div", "tg-time-panel");
  panel.append(toolbar, workbench, hostPanel, footer, timePanel, casePanel, intakePanel);
  const diagram = createEvidenceDiagram(viewport, {
    onSelect: showSelection,
    onHostOpen: showHost,
    onCameraChange: viewChanged,
    onZoom: percent => { zoomLevel.textContent = Math.round(percent) + "%"; },
  });
  function zoom(action) { action(); viewChanged(); }
  zoomBar.append(button("−", "", () => zoom(() => diagram.zoom(1 / 1.25)), "Zoom out"), zoomLevel,
    button("+", "", () => zoom(() => diagram.zoom(1.25)), "Zoom in"), button("Fit", "tg-fit", () => zoom(diagram.fit), "Fit graph"));

  function neighbors(id) {
    return adjacent.get(id).map(edge => other(edge, id));
  }
  function viewNodes() {
    const ids = new Set();
    const add = node => { if (node && ids.size < maxNodes) ids.add(node.id); };
    if (layer.value === "import") {
      for (const edge of graph.edges) {
        if (recent.has(edge.id)) { add(byId.get(edge.from)); add(byId.get(edge.to)); }
      }
      for (const node of graph.nodes) if (recent.has(node.id)) add(node);
      return ids;
    }
    if (layer.value === "focus" && focusId) {
      add(byId.get(focusId));
      add(byId.get(requiredPeer));
      const near = neighbors(focusId);
      near.forEach(add);
      for (const node of near) {
        if (ids.size >= maxNodes) break;
        neighbors(node.id).forEach(add);
      }
      return ids;
    }
    const overview = layer.value === "overview";
    const allowed = new Set(layers.get(layer.value)[1]);
    if (layer.value === "all" && sorted.length <= maxNodes) return new Set(byId.keys());
    const hosts = sorted.filter(n => n.kind === "host");
    const candidates = hosts.filter(h => neighbors(h.id).some(n => n.kind !== "host" && allowed.has(n.kind)));
    const showStandalones = ["overview", "all", "infrastructure"].includes(layer.value);
    const anchors = (candidates.length || !showStandalones ? candidates : hosts).slice(0, 8);
    const batches = [];
    for (const host of anchors) {
      add(host);
      let linked = neighbors(host.id).filter(n => allowed.has(n.kind));
      if (overview) {
        const sampled = new Set();
        linked = linked.filter(n => {
          if (!["service", "web"].includes(n.kind)) return true;
          if (sampled.has(n.kind)) return false;
          sampled.add(n.kind);
          return true;
        });
      }
      batches.push(linked);
    }
    // Alternate hosts so one busy machine cannot consume every place in the diagram.
    const longest = Math.max(0, ...batches.map(batch => batch.length));
    for (let i = 0; i < longest && ids.size < maxNodes; i++) {
      for (const batch of batches) add(batch[i]);
    }
    for (const id of [...ids]) {
      const node = byId.get(id);
      if (node.kind !== "service" && node.kind !== "web") continue;
      const next = neighbors(id).filter(n => allowed.has(n.kind) && n.kind !== "host");
      (overview ? next.slice(0, 1) : next).forEach(add);
    }
    if (showStandalones) {
      // Fill spare places via real relationships before including isolated hosts.
      for (const id of [...ids]) {
        if (byId.get(id).kind === "network") neighbors(id).forEach(add);
      }
      for (const h of hosts) {
        if (ids.size >= maxNodes) break;
        if (ids.has(h.id)) continue;
        add(h);
        for (const n of neighbors(h.id)) if (n.kind === "network") add(n);
      }
    }
    return ids;
  }
  function draw() {
    visible = viewNodes();
    const nodes = graph.nodes.filter(n => visible.has(n.id));
    const edges = graph.edges.filter(e => visible.has(e.from) && visible.has(e.to));
    const present = new Set(nodes.map(n => n.kind));
    legend.replaceChildren();
    for (const [kind, label] of kinds) {
      if (present.has(kind)) {
        const item = make("span");
        item.append(swatch(kind), document.createTextNode(label));
        legend.append(item);
      }
    }
    const pinKey = make("span", "tg-key-pin", "Pinned");
    pinKey.hidden = !pins.size;
    legend.append(pinKey);
    if (recent.size) legend.append(make("span", "tg-key-recent", "Latest import"));
    count.textContent = nodes.length + " of " + graph.nodes.length + " nodes · " + edges.length + " links";
    const empty = stage.querySelector(".tg-no-results");
    if (empty) empty.remove();
    if (!nodes.length) stage.append(make("p", "tg-no-results", "No observations in this view."));
    diagram.render(nodes, edges, selection);
    diagram.mark(pins, recent);
  }
  function closeInspector() {
    selection = null;
    inspector.hidden = true;
    workbench.classList.remove("tg-inspecting");
    diagram.select(null);
    notebook?.select(null, "");
    viewChanged();
  }
  function focusOn(id, peer = null) {
    if (!byId.has(id)) return;
    hideHost();
    focusId = id;
    requiredPeer = peer;
    focusOption.hidden = false;
    layer.value = "focus";
    selection = id;
    draw();
    showSelection(id);
  }
  function showSource(record) {
    const data = record.data || {};
    const caption = data.detail || data.product || data.service || data.name || data.url || record.kind;
    return renderFact({label: record.asset + " · " + caption, obs: record});
  }
  function appendPage(container, items, pageSize, render, label) {
    let offset = 0;
    function next() {
      for (const item of items.slice(offset, offset + pageSize)) container.append(render(item));
      offset += pageSize;
      if (offset >= items.length) more.remove();
      else container.append(more);
    }
    const more = button("More " + label, "tg-text", next);
    next();
  }
  function showSelection(id, preferredRecord = null) {
    const node = byId.get(id);
    const edge = edgeById.get(id);
    if (!node && !edge) { closeInspector(); return; }
    selection = id;
    notebook?.select(id, labelFor(id));
    diagram.select(id);
    inspector.hidden = false;
    workbench.classList.add("tg-inspecting");
    inspector.replaceChildren();
    inspector.scrollTop = 0;
    const top = make("div", "tg-detail-top");
    top.append(make("span", "", node ? kinds.get(node.kind) : "Connection"),
      button("×", "", closeInspector, "Close selection"));
    inspector.append(top, make("h3", "", node ? node.label : edge.relation));
    inspector.append(button("Pin a note or question", "tg-text", () => notebook.annotate(id, labelFor(id))));
    if (node) {
      const links = adjacent.get(id);
      const actions = make("div", "tg-detail-actions");
      if (focusId !== id || layer.value !== "focus") actions.append(button("Focus connections", "tg-text", () => focusOn(id)));
      if (node.kind === "host") actions.append(button("Inside host", "tg-text", () => showHost(node.id)),
        button("Open host notebook", "tg-text", () => openHost(node.label)));
      inspector.append(actions);
      if (links.length) {
        inspector.append(make("h4", "", "Connections (" + links.length + ")"));
        const connections = make("div", "tg-connections");
        appendPage(connections, links, 4, link => {
          const peer = other(link, id);
          const row = button("", "tg-connection", () => {
            if (!visible.has(peer.id)) focusOn(node.id, peer.id);
            showSelection(link.id);
          });
          row.append(swatch(peer.kind), make("span", "", peer.label), make("small", "", link.relation));
          return row;
        }, "connections");
        inspector.append(connections);
      }
    } else {
      const ends = make("div", "tg-ends");
      for (const endpoint of [byId.get(edge.from), byId.get(edge.to)]) {
        const item = button("", "tg-end", () => visible.has(endpoint.id) ? showSelection(endpoint.id) : focusOn(endpoint.id));
        item.append(swatch(endpoint.kind), make("span", "", endpoint.label));
        ends.append(item);
        if (endpoint.id === edge.from) ends.append(make("span", "tg-direction", "↓"));
      }
      inspector.append(ends);
    }
    const original = (node || edge).records;
    const records = preferredRecord && original.includes(preferredRecord)
      ? [preferredRecord, ...original.filter(record => record !== preferredRecord)] : original;
    inspector.append(make("h4", "", "Evidence (" + records.length + ")"));
    const sources = make("div", "tg-records");
    appendPage(sources, records, 4, showSource, "records");
    inspector.append(sources);
    const first = sources.querySelector("details");
    if (first) first.open = true;
    viewChanged();
  }
  layer.addEventListener("change", () => {
    if (layer.value !== "focus") { focusId = null; requiredPeer = null; focusOption.hidden = true; }
    hideHost();
    closeInspector();
    search.value = "";
    results.hidden = true;
    draw();
    viewChanged();
  });
  function searchEntities() {
    const query = search.value.trim().toLowerCase();
    results.replaceChildren();
    results.hidden = !query;
    if (!query) return;
    const matches = sorted.filter(n => n.label.toLowerCase().includes(query));
    if (!matches.length) results.append(make("p", "", "No matching entities."));
    appendPage(results, matches, 8, node => {
      const row = button("", "tg-result", () => {
        results.hidden = true;
        search.value = node.label;
        focusOn(node.id);
        search.focus({preventScroll: true});
      });
      const qualifier = ["network", "host"].includes(node.kind) ? "" :
        " · " + (node.records.length ? node.records[0].asset : "");
      row.append(swatch(node.kind), make("strong", "", node.label), make("small", "", kinds.get(node.kind) + qualifier));
      return row;
    }, "results");
    results.scrollTop = 0;
  }
  search.addEventListener("input", searchEntities);
  search.addEventListener("click", searchEntities);
  searchWrap.addEventListener("keydown", event => {
    if (event.key === "Escape") { results.hidden = true; search.focus(); }
    if (event.target === search && ["ArrowDown", "Enter"].includes(event.key) && !results.hidden) {
      event.preventDefault();
      const first = results.querySelector("button");
      if (event.key === "Enter") first?.click();
      else first?.focus();
    }
  });
  searchWrap.addEventListener("focusout", event => {
    if (!searchWrap.contains(event.relatedTarget)) results.hidden = true;
  });
  function labelFor(id) {
    const node = fullNodes.get(id);
    if (node) return node.label;
    const edge = fullEdges.get(id);
    return edge ? [fullNodes.get(edge.from).label, edge.relation, fullNodes.get(edge.to).label].join(" · ") : null;
  }
  function hideHost() {
    hostInterior = null;
    hostPanel.hidden = true;
    workbench.hidden = false;
    footer.hidden = false;
  }
  function showHost(id) {
    const host = byId.get(id);
    if (host?.kind !== "host") return;
    hostInterior = id;
    selection = id;
    notebook?.select(id, host.label);
    workbench.hidden = true;
    footer.hidden = true;
    hostPanel.hidden = false;
    showHostInterior(hostPanel, host, host.records, {onRecord: inspectRecord, onClose() {
      hideHost();
      showSelection(id);
      viewport.focus({preventScroll: true});
    }});
    viewChanged();
  }
  function inspectRecord(record) {
    // Prefer the relationship that actually describes this record.
    const edges = graph.edges.filter(edge => edge.records.includes(record));
    const edge = edges.find(e => !["reported name", "service observed", "web endpoint"].includes(e.relation)) || edges[0];
    if (edge) {
      focusOn(edge.from, edge.to);
      showSelection(edge.id, record);
    } else {
      const host = graph.nodes.find(n => n.kind === "host" && n.records.includes(record));
      if (host) { focusOn(host.id); showSelection(host.id, record); }
    }
    inspector.scrollIntoView({block: "nearest"});
  }
  function timeSlice(records) {
    if (records.length === observations.length) graph = fullGraph;
    else {
      // Keep canonical IDs and attribution from the original projection. A time
      // filter can hide an identifying observation without renaming its subject.
      const allowed = new Set(records);
      const evidenced = item => ({...item, records: item.records.filter(r => allowed.has(r))});
      const edges = fullGraph.edges.map(evidenced).filter(e => e.records.length);
      const endpoints = new Set(edges.flatMap(e => [e.from, e.to]));
      const nodes = fullGraph.nodes.map(evidenced).filter(n => n.records.length || endpoints.has(n.id));
      graph = {nodes, edges};
    }
    indexGraph();
    if (layer.value === "focus" && !byId.has(focusId)) { focusId = null; layer.value = "overview"; }
    if (selection && !byId.has(selection) && !edgeById.has(selection)) closeInspector();
    const oldInterior = hostInterior;
    hideHost();
    results.hidden = true;
    draw();
    if (oldInterior && byId.has(oldInterior)) showHost(oldInterior);
    else if (selection) showSelection(selection);
    viewChanged();
  }
  function navigate(id) {
    if (!labelFor(id)) return;
    if (!byId.has(id) && !edgeById.has(id)) timeline.restore({includeUndated: true, open: true});
    const edge = edgeById.get(id);
    if (edge) { focusOn(edge.from, edge.to); showSelection(id); }
    else focusOn(id);
    viewport.scrollIntoView({block: "nearest"});
  }
  function restoreView(view) {
    if (!view || typeof view !== "object") return;
    restoring = true;
    try {
      hideHost();
      closeInspector();
      timeline.restore(view.timeline);
      focusId = byId.has(view.focus) ? view.focus : null;
      requiredPeer = byId.has(view.peer) ? view.peer : null;
      focusOption.hidden = !focusId;
      layer.value = layers.has(view.layer) || (view.layer === "focus" && focusId) ||
        (view.layer === "import" && recent.size) ? view.layer : "overview";
      draw();
      if (visible.has(view.selection) || graph.edges.some(e => e.id === view.selection && visible.has(e.from) && visible.has(e.to))) {
        showSelection(view.selection);
      }
      diagram.restoreCamera(view.camera);
      if (view.host) showHost(view.host);
    } finally { restoring = false; }
  }
  timeline = createEvidenceTimeline(timePanel, observations, {onChange: timeSlice, onRecord: inspectRecord});
  notebook = createCaseNotebook(casePanel, {
    labelFor, navigate, restoreView,
    getView: () => ({layer: layer.value, focus: focusId, peer: requiredPeer, selection, host: hostInterior,
      camera: diagram.getCamera(), timeline: timeline.getState()}),
    onPinsChanged(ids) {
      pins = ids;
      const key = legend.querySelector(".tg-key-pin");
      if (key) key.hidden = !pins.size;
      diagram.mark(pins, recent);
    },
  });
  mountIntake();
  draw();
}
