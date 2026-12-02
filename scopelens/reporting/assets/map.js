// All report fields reach the page as text. No relationship requires a network lookup.
(() => {
  "use strict";
  const root = document.getElementById("lens-map");
  if (!root) return;

  const labels = new Map([
    ["identity", "Host identity"], ["os", "Operating system"], ["user", "Users"],
    ["service", "Services"], ["application", "Apps & technology"], ["web", "Web endpoints"],
    ["configuration", "Configuration"], ["device", "Devices"], ["network", "Networks"],
  ]);
  const checklist = ["os", "user", "application", "configuration", "device", "network"];
  const hosts = new Map();
  const networks = new Map();
  const observations = JSON.parse(root.dataset.observations || "[]");
  for (const obs of observations) {
    if (!obs || !obs.asset || obs.asset === "unattributed" ||
        !["target", "host", "service", "web", "note", "event"].includes(obs.kind)) continue;
    if (!hosts.has(obs.asset)) hosts.set(obs.asset, []);
    hosts.get(obs.asset).push(obs);
    if (obs.kind === "note" && obs.data.category === "network" && obs.data.value) {
      if (!networks.has(obs.data.value)) networks.set(obs.data.value, new Set());
      networks.get(obs.data.value).add(obs.asset);
    }
  }
  const collator = new Intl.Collator(undefined, {numeric: true});
  const sortNames = values => Array.from(values).sort(collator.compare);
  const hostNames = sortNames(hosts.keys());
  const networkNames = sortNames(networks.keys());
  const state = {mode: "hosts", host: hostNames[0], network: null, query: "", page: 0};
  let groups = new Map();

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }
  function button(className, text, action) {
    const node = element("button", className, text);
    node.type = "button";
    node.addEventListener("click", action);
    return node;
  }
  function countText(number, singular, plural = singular + "s") {
    return number + " " + (number === 1 ? singular : plural);
  }
  function heading(tag, text) {
    const node = element(tag, "", text);
    node.tabIndex = -1;
    return node;
  }
  function captureLink(category) {
    const node = element("a", "lm-add", "Record an observation");
    node.href = "#capture-note";
    if (checklist.includes(category)) node.dataset.kind = category;
    return node;
  }
  function pager(total, page, size, change) {
    const nav = element("div", "lm-pager");
    if (total <= size) return nav;
    const last = Math.ceil(total / size) - 1;
    const prev = button("", "Previous", () => change(page - 1));
    const next = button("", "Next", () => change(page + 1));
    prev.disabled = page === 0;
    next.disabled = page >= last;
    nav.append(prev, element("span", "", (page * size + 1) + "–" + Math.min(total, (page + 1) * size) + " / " + total), next);
    return nav;
  }
  function asText(value) {
    if (typeof value === "object" && value !== null) return JSON.stringify(value, null, 2);
    return String(value ?? "");
  }
  function groupObservations(observations) {
    const result = new Map();
    const add = (category, label, obs) => {
      if (!result.has(category)) result.set(category, []);
      result.get(category).push({label, obs});
    };
    for (const obs of observations) {
      const d = obs.data || {};
      if ((obs.kind === "note" || obs.kind === "event") && checklist.includes(d.category)) {
        add(d.category, d.value, obs);
      } else if (obs.kind === "target" || obs.kind === "host") {
        add("identity", d.name || d.host || obs.asset, obs);
      } else if (obs.kind === "service") {
        const port = [d.port, d.protocol].filter(Boolean).join("/");
        add("service", [port, d.service || d.name, d.state].filter(Boolean).join(" · ") || "Service observation", obs);
        if (d.product) add("application", [d.product, d.version].filter(Boolean).join(" "), obs);
      } else if (obs.kind === "web") {
        add("web", d.url || "Web observation", obs);
        if (Array.isArray(d.technologies)) {
          for (const tech of d.technologies) if (tech) add("application", tech, obs);
        }
        if (d.headers && Object.keys(d.headers).length) {
          add("configuration", "HTTP headers · " + (d.url || obs.asset), obs);
        }
      }
    }
    return result;
  }

  // Keep the first source row per distinct term. Large evidence excerpts and hashes
  // remain in their records and are never copied into the search index.
  const searchIndex = new Map();
  for (const [host, observations] of hosts) {
    const terms = new Map();
    for (const [category, rows] of groupObservations(observations)) {
      rows.forEach(({label, obs}, index) => {
        const termsForRow = [label];
        const data = obs.data || {};
        if (category === "identity") termsForRow.push(data.host, data.ip);
        if (category === "configuration" && data.headers) termsForRow.push(...Object.keys(data.headers));
        if (obs.kind === "event") termsForRow.push(data.event_id);
        const match = {category, label, index};
        for (const value of termsForRow) {
          const term = String(value ?? "").trim().toLowerCase();
          if (term && !terms.has(term)) terms.set(term, match);
        }
      });
    }
    searchIndex.set(host, terms);
  }
  function findMatch(host, query) {
    const terms = searchIndex.get(host);
    if (terms.has(query)) return terms.get(query);
    for (const [term, match] of terms) if (term.includes(query)) return match;
  }

  const header = element("div", "lm-heading");
  header.append(element("h2", "", "Network topology"), element("span", "lm-total",
    countText(hosts.size, "host identifier") + " · " + countText(networks.size, "recorded network")));
  const layout = element("div", "lm-layout");
  const index = element("div", "lm-index");
  const toggle = element("div", "lm-toggle");
  toggle.setAttribute("role", "group");
  toggle.setAttribute("aria-label", "Browse evidence by");
  const hostToggle = button("", "Hosts", () => switchMode("hosts"));
  const netToggle = button("", "Networks", () => switchMode("networks"));
  toggle.append(hostToggle, netToggle);
  const search = element("input", "lm-search");
  search.type = "search";
  search.autocomplete = "off";
  const indexRows = element("div", "lm-index-rows");
  const searchStatus = element("small", "lm-search-status");
  searchStatus.setAttribute("role", "status");
  const workbench = element("div", "lm-workbench");
  const canvas = element("div", "lm-canvas");
  const inspector = element("div", "lm-inspector");
  const coverage = element("div", "lm-checklist");
  index.append(toggle, search, searchStatus, indexRows);
  workbench.append(canvas, inspector, coverage);
  layout.append(index, workbench);
  const graphPanel = element("div", "topology");
  const notebook = element("details", "lm-notebook");
  notebook.append(element("summary", "", "Host notebook"), layout);
  root.append(header, graphPanel, notebook);

  function renderIndex(focusFirst = false) {
    const byHost = state.mode === "hosts";
    hostToggle.setAttribute("aria-pressed", String(byHost));
    netToggle.setAttribute("aria-pressed", String(!byHost));
    search.placeholder = byHost ? "Host, user, app…" : "Find a network…";
    search.setAttribute("aria-label", byHost ? "Search hosts by identifier or recorded fact, such as a user or application" : "Search recorded networks");
    const names = byHost ? hostNames : networkNames;
    const cues = new Map();
    const matched = state.query ? names.filter(name => {
      if (name.toLowerCase().includes(state.query)) return true;
      const match = byHost && findMatch(name, state.query);
      if (match) cues.set(name, match);
      return Boolean(match);
    }) : names;
    searchStatus.textContent = state.query ? countText(matched.length, byHost ? "matching host" : "matching network") : "";
    const size = 14;
    const list = element("ul", "lm-list");
    for (const name of matched.slice(state.page * size, (state.page + 1) * size)) {
      const row = element("li");
      const cue = cues.get(name);
      const node = button("lm-index-item", "", () => {
        if (byHost) selectHost(name, cue?.category, true, cue?.index);
        else selectNetwork(name, true);
      });
      const detail = byHost ? countText(hosts.get(name).length, "observation") : countText(networks.get(name).size, "member");
      node.append(element("span", "", name), element("small", cue ? "lm-match" : "", cue ? labels.get(cue.category) + " · " + cue.label : detail));
      if (name === (byHost ? state.host : state.network)) node.setAttribute("aria-current", "true");
      row.append(node);
      list.append(row);
    }
    indexRows.replaceChildren(list);
    if (!matched.length) indexRows.append(element("p", "lm-index-empty", names.length
      ? (byHost ? "No matching hosts or facts." : "No matching networks.") : (byHost ? "No hosts in this report." : "No recorded network memberships.")));
    indexRows.append(pager(matched.length, state.page, size, p => {
      state.page = p;
      renderIndex(true);
    }));
    if (focusFirst) list.querySelector("button")?.focus({preventScroll: true});
  }
  search.addEventListener("input", () => {
    state.query = search.value.trim().toLowerCase();
    state.page = 0;
    renderIndex();
  });
  function resetIndex(mode) {
    state.mode = mode;
    state.query = search.value = "";
    state.page = 0;
  }
  function switchMode(mode) {
    if (state.mode === mode) return;
    resetIndex(mode);
    if (mode === "hosts") selectHost(state.host || hostNames[0]);
    else selectNetwork(state.network || networkNames[0]);
  }
  function canvasHeading(title, caption) {
    const top = element("div", "lm-canvas-head");
    const titleNode = heading("h3", title);
    top.append(titleNode, element("span", "", caption));
    canvas.replaceChildren(top);
    return titleNode;
  }
  function branchNode(category, title, preview, total, action) {
    const node = button("lm-branch lm-type-" + category, "", action);
    const caption = element("span", "lm-node-copy");
    caption.append(element("strong", "", title));
    if (preview) caption.append(element("small", "", preview));
    node.append(caption);
    if (total !== undefined) node.append(element("span", "lm-node-count", total));
    return node;
  }
  function rootNode(type, title, action) {
    const node = action ? button("lm-root-node", "", action) : element("div", "lm-root-node");
    node.append(element("span", "lm-root-type", type), element("strong", "", title));
    return node;
  }
  function drawTree(center, branches) {
    const tree = element("div", "lm-tree");
    const focus = element("div", "lm-center");
    focus.append(center);
    const children = element("div", "lm-children");
    for (const branch of branches) {
      const wrapper = element("div", "lm-branch-wrap");
      wrapper.append(branch);
      children.append(wrapper);
    }
    tree.append(focus);
    if (branches.length) tree.append(children);
    else tree.classList.add("lm-single");
    canvas.append(tree);
  }
  function selectHost(name, category, focusTitle = false, selectedRow) {
    if (state.mode !== "hosts") {
      resetIndex("hosts");
      state.page = Math.max(0, Math.floor(hostNames.indexOf(name) / 14));
    }
    state.host = name;
    root.dataset.host = name || "";
    root.dispatchEvent(new CustomEvent("scopelens:select-host", {bubbles: true, detail: {host: name || ""}}));
    renderIndex();
    if (!name) {
      canvasHeading("Host relationships", "");
      canvas.append(element("p", "lm-canvas-empty", "No host observations in this report."));
      inspector.replaceChildren(captureLink());
      coverage.replaceChildren();
      return;
    }
    const observations = hosts.get(name);
    groups = groupObservations(observations);
    const title = canvasHeading("Host relationships", countText(observations.length, "observation"));
    const center = rootNode("Host identifier", name, () => selectCategory("identity", true));
    center.dataset.lensCategory = "identity";
    const branches = [];
    for (const [key, label] of labels) {
      const rows = groups.get(key);
      if (!rows || key === "identity") continue;
      const node = branchNode(key, label, rows[0].label, rows.length, () => selectCategory(key, true));
      node.dataset.lensCategory = key;
      branches.push(node);
    }
    drawTree(center, branches);
    renderChecklist();
    category = category || (groups.has("identity") ? "identity" : groups.keys().next().value || "identity");
    // A CIDR link supplies its literal label; a search result already has the row index.
    const rowIndex = typeof selectedRow === "string" ? (groups.get(category) || []).findIndex(row => row.label === selectedRow) : selectedRow;
    const page = rowIndex >= 0 ? Math.floor(rowIndex / 8) : 0;
    selectCategory(category, false, page);
    if (rowIndex >= 0) inspector.querySelectorAll(".lm-fact")[rowIndex % 8].open = true;
    if (focusTitle) title.focus();
  }
  function selectNetwork(name, focusTitle = false, page = 0) {
    if (state.mode !== "networks") {
      resetIndex("networks");
      state.page = Math.max(0, Math.floor(networkNames.indexOf(name) / 14));
    }
    state.network = name;
    if (root.dataset.host) {
      root.dataset.host = "";
      root.dispatchEvent(new CustomEvent("scopelens:select-host", {bubbles: true, detail: {host: ""}}));
    }
    renderIndex();
    inspector.replaceChildren();
    coverage.replaceChildren();
    if (!name) {
      canvasHeading("Recorded network members", "");
      canvas.append(element("p", "lm-canvas-empty", "No network membership has been recorded in this report."));
      inspector.append(captureLink());
      return;
    }
    const members = sortNames(networks.get(name));
    const title = canvasHeading("Recorded network members", countText(members.length, "host identifier"));
    const size = 8;
    const branches = members.slice(size * page, size * (page + 1)).map(host =>
      branchNode("identity", host, "View membership evidence", undefined, () => selectHost(host, "network", true, name)));
    drawTree(rootNode("Recorded network", name), branches);
    canvas.append(pager(members.length, page, size, p => selectNetwork(name, true, p)));
    inspector.append(element("p", "lm-note", "Each connection represents an explicit network-membership observation. Select a host to inspect its source."));
    if (focusTitle) title.focus();
  }
  function renderChecklist() {
    const present = checklist.filter(key => groups.has(key)).length;
    const head = element("div", "lm-subhead");
    head.append(element("h3", "", "Evidence checklist"), element("small", "", present + " of " + checklist.length + " documented"));
    const list = element("div", "lm-check-grid");
    for (const key of checklist) {
      const found = groups.has(key);
      const item = button("lm-check" + (found ? " lm-documented" : ""), "", () => selectCategory(key, true));
      const status = found ? "Recorded" : "No evidence";
      item.append(element("span", "", labels.get(key)), element("small", "", status));
      list.append(item);
    }
    coverage.replaceChildren(head, list);
  }
  function sourceList(refs, page = 0) {
    const area = element("div", "lm-sources");
    const size = 4;
    for (const ref of refs.slice(size * page, size * (page + 1))) {
      const block = element("div", "lm-source");
      block.append(element("strong", "", ref.path || "Unknown file"));
      if (ref.line || ref.locator) block.append(element("small", "", [ref.line && "Line " + ref.line, ref.locator].filter(Boolean).join(" · ")));
      if (ref.sha256) block.append(element("code", "", "SHA-256 " + ref.sha256));
      if (ref.excerpt) block.append(element("pre", "", ref.excerpt));
      area.append(block);
    }
    area.append(pager(refs.length, page, size, p => {
      const replacement = sourceList(refs, p);
      area.replaceWith(replacement);
      replacement.tabIndex = -1;
      replacement.focus();
    }));
    return area;
  }
  function renderFact(row) {
    const {obs} = row;
    const data = obs.data || {};
    const refs = Array.isArray(obs.evidence) ? obs.evidence : [];
    const card = element("details", "lm-fact");
    const summary = element("summary");
    summary.append(element("strong", "", row.label), element("small", "", countText(refs.length, "source")));
    card.append(summary);
    card.addEventListener("toggle", () => {
      if (!card.open || card.childElementCount > 1) return;
      const body = element("div", "lm-fact-body");
      const fields = element("dl", "lm-fields");
      const addField = (label, value) => {
        if (value !== undefined && value !== null && value !== "") fields.append(element("dt", "", label), element("dd", "", asText(value)));
      };
      if (obs.kind === "note" || obs.kind === "event") {
        if (obs.kind === "note") addField("Analyst citation", data.source);
        else {
          addField("Windows event", data.event_id);
          addField("Record ID", data.record_id);
        }
        addField("Observation time", data.observed_at);
        addField("Detail", data.detail);
      } else {
        for (const [key, value] of Object.entries(data)) {
          if (Array.isArray(value) && !value.length) continue;
          if (value && typeof value === "object" && !Object.keys(value).length) continue;
          addField(key.replaceAll("_", " "), value);
        }
      }
      addField("Confidence", obs.confidence);
      body.append(fields, sourceList(refs));
      card.append(body);
    });
    return card;
  }
  function selectCategory(key, focusTitle = false, page = 0) {
    for (const node of canvas.querySelectorAll("[data-lens-category]")) {
      node.setAttribute("aria-pressed", String(node.dataset.lensCategory === key));
    }
    const rows = groups.get(key) || [];
    const head = element("div", "lm-subhead");
    const title = heading("h3", labels.get(key));
    head.append(title, element("small", "", countText(rows.length, "record")));
    inspector.replaceChildren(head);
    if (!rows.length) {
      inspector.append(element("p", "lm-note", key === "identity"
        ? "This identifier appears in the host’s observations. No separate identity record was supplied."
        : "No " + labels.get(key).toLowerCase() + " evidence has been recorded for " + state.host + "."));
      inspector.append(captureLink(key));
    }
    const size = 8;
    for (const row of rows.slice(page * size, (page + 1) * size)) {
      const card = renderFact(row);
      inspector.append(card);
      if (key === "network" && networks.has(row.label)) {
        inspector.append(button("lm-network-link", "View " + countText(networks.get(row.label).size, "recorded member") + " of " + row.label,
          () => selectNetwork(row.label, true)));
      }
    }
    inspector.append(pager(rows.length, page, size, p => selectCategory(key, true, p)));
    if (focusTitle) title.focus();
  }

  selectHost(state.host);
  createTopologyExplorer(graphPanel, observations, {
    renderFact, changedRecords: new Set(JSON.parse(root.dataset.changedObservations || "[]")),
    openHost(name) {
      notebook.open = true;
      resetIndex("hosts");
      state.page = Math.max(0, Math.floor(hostNames.indexOf(name) / 14));
      selectHost(name, null, true);
    }
  });
})();
