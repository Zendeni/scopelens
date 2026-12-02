// Sort exact source instants, retaining the supplied UTC offset and up to nine fractional digits.
function evidenceInstant(stamp) {
  if (typeof stamp !== "string") return null;
  const m = /^(\d{4}-\d\d-\d\d)[Tt ](\d\d):(\d\d)(?::(\d\d)(?:\.(\d{1,9}))?)?(Z|[+-]\d\d:\d\d)$/.exec(stamp);
  if (!m || m[1].startsWith("0000-")) return null;
  const wall = m[1] + "T" + m[2] + ":" + m[3] + ":" + (m[4] || "00");
  const milliseconds = Date.parse(wall + "Z");
  if (!Number.isFinite(milliseconds) || new Date(milliseconds).toISOString().slice(0, 19) !== wall) return null;
  const zone = m[6];
  let offset = 0;
  if (zone !== "Z") {
    const hours = Number(zone.slice(1, 3)), minutes = Number(zone.slice(4));
    if (hours > 23 || minutes > 59) return null;
    offset = (zone[0] === "+" ? 1 : -1) * (hours * 60 + minutes) * 60000;
  }
  return BigInt(milliseconds - offset) * 1000000n + BigInt((m[5] || "").padEnd(9, "0"));
}

function indexEvidenceTimes(observations) {
  const rows = observations.map(record => {
    const stamp = record.data?.observed_at;
    return {record, stamp, time: evidenceInstant(stamp)};
  });
  const dated = rows.filter(r => r.time !== null).sort((a, b) => a.time < b.time ? -1 : a.time > b.time ? 1 : 0);
  const ticks = [];
  for (const row of dated) {
    if (!ticks.length || ticks[ticks.length - 1].time !== row.time) {
      ticks.push({time: row.time, stamp: row.stamp, count: 0});
    }
    ticks[ticks.length - 1].count++;
  }
  return {rows, ticks, dated, undated: rows.filter(r => r.time === null)};
}

function createEvidenceTimeline(container, observations, {onChange, onRecord}) {
  const {rows, ticks, dated, undated} = indexEvidenceTimes(observations);
  const last = ticks.length - 1;
  const make = (tag, className, text) => {
    const el = document.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  };
  const root = make("details", "cv-timeline");
  const summary = make("summary", "cv-timeline-title", "Timeline");
  const counter = make("span");
  summary.append(counter);
  const body = make("div", "cv-timeline-body");
  const controls = make("div", "cv-time-controls");
  const bounds = {from: null, to: null};
  const histogram = make("div", "cv-time-histogram");
  histogram.setAttribute("role", "group");
  histogram.setAttribute("aria-label", "Recorded activity across the full time span");
  histogram.hidden = last < 1;
  const bins = [];
  if (last > 0) {
    const size = Math.min(20, Math.max(6, ticks.length));
    const span = ticks[last].time - ticks[0].time;
    for (let i = 0; i < size; i++) bins.push({count: 0});
    for (const tick of ticks) {
      // Bucket in nanoseconds so sub-millisecond source times still occupy distinct bins.
      const position = Number((tick.time - ticks[0].time) * BigInt(size) / span);
      const bin = bins[Math.min(size - 1, position)];
      if (!bin.count) bin.first = tick;
      bin.last = tick;
      bin.count += tick.count;
    }
    const peak = Math.max(...bins.map(bin => bin.count));
    for (const bin of bins) {
      if (!bin.count) { histogram.append(make("span", "cv-time-silence")); continue; }
      const column = make("button", "cv-time-column");
      column.type = "button";
      const range = bin.first === bin.last ? bin.first.stamp : bin.first.stamp + " – " + bin.last.stamp;
      column.title = bin.count + (bin.count === 1 ? " observation · " : " observations · ") + range;
      column.setAttribute("aria-label", column.title);
      column.style.setProperty("--cv-height", (12 + 88 * bin.count / peak) + "%");
      column.addEventListener("click", () => {
        bounds.from = bin.first.time;
        bounds.to = bin.last.time;
        update(true);
      });
      bin.column = column;
      histogram.append(column);
    }
  }
  function reposition(kind) {
    const time = bounds[kind];
    if (time === null) return kind === "from" ? 0 : Math.max(0, last);
    const index = ticks.findIndex(t => t.time >= time);
    return index < 0 ? Math.max(0, last) : index;
  }
  const sliders = {};
  const captions = {};
  for (const [kind, title] of [["from", "From"], ["to", "Through"]]) {
    const label = make("label", "cv-time-bound", title);
    const caption = make("span");
    const slider = make("input");
    slider.type = "range";
    slider.min = "0";
    slider.max = String(Math.max(0, last));
    slider.step = "1";
    slider.disabled = last < 1;
    slider.setAttribute("aria-label", title + " observation time");
    captions[kind] = caption;
    sliders[kind] = slider;
    label.append(caption, slider);
    controls.append(label);
    slider.addEventListener("input", () => {
      const step = Number(slider.value);
      bounds[kind] = (kind === "from" && step === 0) || (kind === "to" && step === last) ? null : ticks[step].time;
      if (bounds.from !== null && bounds.to !== null && bounds.from > bounds.to) {
        bounds[kind === "from" ? "to" : "from"] = ticks[step].time;
      }
      update(true);
    });
  }
  const undatedControl = make("label", "cv-undated");
  const include = make("input");
  include.type = "checkbox";
  include.checked = true;
  undatedControl.append(include, document.createTextNode("Include undated evidence (" + undated.length + ")"));
  const reset = make("button", "cv-more", "All times");
  reset.type = "button";
  reset.addEventListener("click", () => {
    bounds.from = bounds.to = null;
    include.checked = true;
    update(true);
  });
  include.addEventListener("change", () => update(true));
  const actions = make("div", "cv-time-actions");
  actions.append(undatedControl, reset);
  const eventCount = make("p", "cv-time-count");
  eventCount.setAttribute("role", "status");
  const events = make("ol", "cv-time-events");
  const more = make("button", "cv-more", "Show more dated observations");
  more.type = "button";
  function inWindow(row) {
    if (row.time === null) return include.checked;
    return (bounds.from === null || row.time >= bounds.from) && (bounds.to === null || row.time <= bounds.to);
  }
  let windowRows = [], shown = 0;
  function appendRows() {
    for (const {record, stamp} of windowRows.slice(shown, shown + 8)) {
      const data = record.data || {};
      const item = make("li");
      item.dataset.kind = data.category || record.kind;
      const button = make("button", "cv-time-event");
      button.type = "button";
      const when = make("span", "cv-time-stamp", stamp);
      const label = make("span", "cv-event-label");
      label.append(make("strong", "", data.value || data.url || record.asset),
        make("small", "", [record.asset, data.time_label || data.detail, data.event_id && "Event " + data.event_id].filter(Boolean).join(" · ")));
      button.append(when, label);
      button.addEventListener("click", () => onRecord(record));
      item.append(button);
      events.append(item);
    }
    shown += 8;
    more.hidden = shown >= windowRows.length;
  }
  more.addEventListener("click", appendRows);
  function getRecords() { return rows.filter(inWindow).map(row => row.record); }
  // Persist the source text (JSON-safe) rather than the slider position, which changes on import.
  const citedBounds = {from: null, to: null};
  function update(notify) {
    for (const kind of ["from", "to"]) {
      const index = reposition(kind), tick = ticks[index];
      sliders[kind].value = String(index);
      if (bounds[kind] === null) citedBounds[kind] = null;
      else if (tick?.time === bounds[kind]) citedBounds[kind] = tick.stamp;
      const caption = citedBounds[kind] || tick?.stamp || "—";
      captions[kind].textContent = caption;
      sliders[kind].setAttribute("aria-valuetext", caption);
    }
    windowRows = dated.filter(inWindow);
    for (const bin of bins) {
      if (!bin.column) continue;
      const selected = (bounds.from === null || bin.last.time >= bounds.from) &&
        (bounds.to === null || bin.first.time <= bounds.to);
      bin.column.classList.toggle("cv-in-window", selected);
    }
    const count = windowRows.length;
    counter.textContent = count + " dated · " + (include.checked ? undated.length : 0) + " undated";
    eventCount.textContent = dated.length
      ? count + " of " + dated.length + " dated observations shown"
      : "No observations in this report have a recorded source time.";
    shown = 0;
    events.replaceChildren();
    appendRows();
    if (notify) onChange(getRecords());
  }
  function getState() {
    return {...citedBounds, includeUndated: include.checked, open: root.open};
  }
  function restore(state) {
    state = state || {};
    for (const kind of ["from", "to"]) {
      bounds[kind] = evidenceInstant(state[kind]);
      citedBounds[kind] = bounds[kind] === null ? null : state[kind];
    }
    if (bounds.from !== null && bounds.to !== null && bounds.from > bounds.to) {
      bounds.from = bounds.to = null;
    }
    root.open = state.open === true;
    include.checked = state.includeUndated !== false;
    update(true);
  }
  controls.hidden = !ticks.length;
  if (last < 1) reset.title = "Show all observations";
  root.append(summary, body);
  body.append(histogram, controls, actions, eventCount, events, more);
  container.replaceChildren(root);
  update(false);
  return {getRecords, getState, restore};
}
