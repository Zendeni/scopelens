// A host section carries the original record for every displayed fact.
function hostInteriorSections(host, observations) {
  const sections = new Map([
    ["os", "Operating system"], ["user", "Accounts"], ["service", "Services"],
    ["application", "Software & technology"], ["network", "Network"],
    ["configuration", "Configuration"], ["device", "Devices"],
  ].map(([kind, label]) => [kind, {kind, label, rows: []}]));
  for (const record of observations) {
    if (record.asset !== host || record.kind === "package") continue;
    const data = record.data || {};
    function add(kind, title, detail) {
      if (title) sections.get(kind).rows.push({title, detail, record});
    }
    if (record.kind === "note" || record.kind === "event") {
      const category = data.category;
      if (!sections.has(category)) continue;
      if (record.kind === "event" && data.event_id === 4697) {
        add("service", data.value, "Service installation recorded");
      } else {
        add(category, data.value, data.detail || (category === "network" ? "Cited network membership" : "Analyst observation"));
      }
    } else if (record.kind === "host" || record.kind === "target") {
      add("network", data.ip, "Reported IP address");
      add("network", data.host, "Reported host name");
      if (!data.ip && !data.host) add("network", data.name || host, "Recorded host identifier");
    } else if (record.kind === "service") {
      const service = data.port + "/" + data.protocol;
      add("service", service, [data.service, data.state].filter(Boolean).join(" · ") || "Observed service");
      if (data.product) add("application", [data.product, data.version].filter(Boolean).join(" "), "Fingerprint on " + service);
    } else if (record.kind === "web") {
      add("service", data.url, data.status ? "HTTP response " + data.status : "Recorded web endpoint");
      for (const tech of data.technologies || []) add("application", tech, "Web technology on " + data.url);
      if (Object.keys(data.headers || {}).length) add("configuration", "HTTP headers", data.url);
      if (data.cookies?.length) add("configuration", "Cookie attributes", data.url);
    }
  }
  return [...sections.values()];
}

function showHostInterior(container, host, records, {onClose, onRecord}) {
  const asset = typeof host === "string" ? host : host.label;
  const sections = hostInteriorSections(asset, records);
  const make = (tag, className, text) => {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  };
  const root = make("section", "cv-host");
  root.setAttribute("aria-label", "Inside host " + asset);
  const top = make("div", "cv-host-head");
  const id = make("div", "cv-host-title");
  const icon = make("span", "cv-monitor");
  icon.setAttribute("aria-hidden", "true");
  const heading = make("h3", "", asset);
  heading.tabIndex = -1;
  id.append(icon, heading);
  const back = make("button", "cv-back", "Back to graph");
  back.type = "button";
  back.addEventListener("click", onClose);
  top.append(id, back);
  const grid = make("div", "cv-host-grid");
  root.append(top, grid);
  const palette = getComputedStyle(container);
  for (const {kind, label, rows} of sections) {
    const card = make("section", "cv-host-module");
    card.dataset.kind = kind;
    card.style.setProperty("--cv-tint", "var(--tg-" + kind + ")");
    const title = make("h4");
    const glyph = make("canvas", "cv-host-glyph");
    glyph.width = glyph.height = 52;
    glyph.setAttribute("aria-hidden", "true");
    const ctx = glyph.getContext("2d");
    ctx.translate(26, 26);
    ctx.strokeStyle = palette.getPropertyValue("--tg-" + kind).trim() || "#bfdfdf";
    drawEvidenceGlyph(ctx, kind, 32);
    title.append(glyph, document.createTextNode(label), make("span", "", String(rows.length)));
    card.append(title);
    if (!rows.length) {
      card.append(make("p", "cv-host-empty", "No records in this view."));
    } else {
      const list = make("ul", "cv-host-rows");
      const more = make("button", "cv-more", "Show more");
      more.type = "button";
      let end = 0;
      function appendRows() {
        for (const row of rows.slice(end, end + 4)) {
          const item = make("li");
          const button = make("button", "cv-host-value");
          button.type = "button";
          button.append(make("strong", "", row.title), make("small", "", row.detail));
          button.addEventListener("click", () => onRecord(row.record));
          item.append(button);
          list.append(item);
        }
        end += 4;
        more.hidden = end >= rows.length;
      }
      more.addEventListener("click", appendRows);
      appendRows();
      card.append(list, more);
    }
    grid.append(card);
  }
  container.replaceChildren(root);
  heading.focus({preventScroll: true});
}
