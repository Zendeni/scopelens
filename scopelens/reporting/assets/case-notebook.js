// Portable case files contain analyst work and a view of the graph. Evidence
// stays in the source report and is always looked up by its stable graph ID.
function readCaseNotebook(value) {
  const invalid = () => { throw Error("Invalid ScopeLens case file."); };
  const object = item => item !== null && typeof item === "object" && !Array.isArray(item);
  const string = (item, limit, required = false) => {
    if (typeof item !== "string" || item.length > limit || (required && !item.trim())) invalid();
    return item;
  };
  function viewItem(item, depth) {
    if (depth > 6) invalid();
    if (item === null || typeof item === "boolean" || Number.isFinite(item)) return item;
    if (typeof item === "string") return string(item, 32768);
    if (Array.isArray(item) && item.length <= 64) return item.map(v => viewItem(v, depth + 1));
    if (!object(item) || Object.keys(item).length > 64) invalid();
    const entries = Object.entries(item);
    for (const [key] of entries) {
      if (key.length > 64 || ["__proto__", "constructor", "prototype"].includes(key)) invalid();
    }
    return Object.fromEntries(entries.map(([k, v]) => [k, viewItem(v, depth + 1)]));
  }
  if (!object(value) || value.format !== "scopelens-case" || value.version !== 1 ||
      !Array.isArray(value.pins) || value.pins.length > 2000 ||
      (value.view !== null && !object(value.view))) invalid();
  const ids = new Set();
  const pins = value.pins.map(p => {
    if (!object(p) || !["note", "question"].includes(p.kind) ||
        !(p.kind === "note" ? p.status === "recorded" : ["open", "resolved"].includes(p.status))) invalid();
    const pin = {id: string(p.id, 80, true), target: string(p.target, 32768, true),
      label: string(p.label, 8192, true), kind: p.kind, text: string(p.text, 4000, true),
      citation: string(p.citation, 2000), status: p.status,
      answer: string(p.answer, 4000), answerSource: string(p.answerSource, 2000)};
    if (ids.has(pin.id) || (p.status === "resolved" && !(pin.answer.trim() && pin.answerSource.trim()))) invalid();
    ids.add(pin.id);
    return pin;
  });
  const state = {format: "scopelens-case", version: 1, caseId: string(value.caseId, 100, true),
    pins, view: viewItem(value.view, 0)};
  if (new Blob([JSON.stringify(state)]).size > 960 * 1024) throw Error("Case file exceeds 960 KiB.");
  return state;
}

// Preserve independent edits from two tabs. Divergent edits to the same pin
// or saved view are left for the analyst to resolve using a portable copy.
function reconcileCaseNotebook(base, local, remote) {
  if ((base && base.caseId !== remote.caseId) || (base && local.caseId !== remote.caseId)) return null;
  const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const conflict = Symbol();
  const merge = (a, b, c) => equal(b, c) ? b : equal(b, a) ? c : equal(c, a) ? b : conflict;
  const view = merge(base?.view ?? null, local.view, remote.view);
  if (view === conflict) return null;
  const index = pins => new Map(pins.map(p => [p.id, p]));
  const original = index(base?.pins || []), ours = index(local.pins), theirs = index(remote.pins);
  const pins = [];
  for (const id of new Set([...theirs.keys(), ...ours.keys(), ...original.keys()])) {
    const pin = merge(original.get(id), ours.get(id), theirs.get(id));
    if (pin === conflict) return null;
    if (pin) pins.push(pin);
  }
  return readCaseNotebook({...remote, pins, view});
}

function createCaseNotebook(container, {getView, restoreView, navigate, labelFor, onPinsChanged}) {
  const make = (tag, cls, text) => {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
  };
  function button(text, fn) {
    const el = make("button", "", text);
    el.type = "button";
    el.addEventListener("click", fn);
    return el;
  }
  function field(parent, title, multi = false, max = 2000) {
    const label = make("label", "cn-field", title);
    const input = make(multi ? "textarea" : "input");
    input.maxLength = max;
    if (multi) input.rows = 2;
    label.append(input);
    parent.append(label);
    return input;
  }
  const uuid = () => crypto.randomUUID();
  const blank = () => ({format: "scopelens-case", version: 1, caseId: uuid(), pins: [], view: null});
  const live = Boolean(document.querySelector('meta[name="scopelens-case-token"]'));
  let state = blank(), base = null, revision = 0, loaded = false, selected = null;
  let changed = 0, saved = 0, timer, saving = null, blocked = false, restoring = false;
  let composing = null, editingAnswer = null, pendingImport = null, openedFile = false, page = 0;
  const box = make("section", "cn-notebook");
  box.id = "case-notebook";
  const bar = make("div", "cn-bar"), body = make("div", "cn-body"), summary = make("span", "cn-count");
  const status = make("p", "cn-status");
  status.setAttribute("role", "status");
  const toggle = button("Case notebook", () => expand(body.hidden));
  toggle.className = "cn-toggle";
  toggle.setAttribute("aria-label", "Case notebook");
  body.id = "case-notebook-body";
  toggle.setAttribute("aria-controls", body.id);
  function expand(open) {
    body.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
  }
  const resume = button("Resume case", async () => {
    if (!state.view) return;
    restoring = true;
    try {
      await restoreView(structuredClone(state.view));
      status.textContent = "Restored saved graph view.";
    } catch { status.textContent = "This report could not restore the saved view. Your pins are available below."; }
    finally { restoring = false; }
  });
  const pinSelected = button("Pin to selection", () => selected && annotate(selected.id, selected.label));
  const selectFile = make("input");
  selectFile.type = "file";
  selectFile.accept = ".json,application/json";
  selectFile.setAttribute("aria-label", "Open a ScopeLens case JSON file");
  selectFile.hidden = true;
  const openFile = button("Open case file", () => selectFile.click());
  const exportFile = button("Download case", download);
  const retry = button("Retry save", () => { void flush(); });
  const reload = button("Load disk copy", async () => {
    if (changed !== saved) download();
    await loadServer();
  });
  const actions = make("div", "cn-row");
  actions.append(pinSelected, openFile, exportFile, retry, reload, selectFile);
  const importChoice = make("div", "cn-confirm");
  importChoice.hidden = true;
  importChoice.append(make("span", "", "Switch to the opened case? Download the current case to keep a copy."),
    button("Switch case", () => { if (pendingImport) adopt(pendingImport); }),
    button("Cancel", () => { pendingImport = null; importChoice.hidden = true; }));
  const composer = make("div", "cn-composer");
  composer.hidden = true;
  const targetText = make("h4");
  const typeLabel = make("label", "cn-field", "Pin type");
  const type = make("select");
  type.add(new Option("Open question", "question"));
  type.add(new Option("Note", "note"));
  typeLabel.append(type);
  composer.append(targetText, typeLabel);
  const question = field(composer, "Note or question", true, 4000);
  const source = field(composer, "Source citation (optional)");
  const actions2 = make("div", "cn-row");
  actions2.append(button("Save pin", commitPin), button("Cancel", () => { composing = null; composer.hidden = true; }));
  composer.append(actions2);
  const filterRow = make("div", "cn-row cn-filter");
  const filterLabel = make("label", "", "Show ");
  const filter = make("select");
  for (const [key, title] of [["all", "All pins"], ["open", "Open questions"], ["resolved", "Resolved questions"],
    ["recorded", "Notes"], ["selection", "On selected item"]]) filter.add(new Option(title, key));
  filterLabel.append(filter);
  filter.addEventListener("change", () => { page = 0; renderList(); });
  filterRow.append(filterLabel);
  const list = make("div", "cn-list");
  const resolution = make("div", "cn-composer");
  resolution.hidden = true;
  const resolveTitle = make("h4");
  resolution.append(resolveTitle);
  const answer = field(resolution, "Answer", true, 4000);
  const answerSource = field(resolution, "Supporting citation");
  const resolveActions = make("div", "cn-row");
  resolveActions.append(button("Save resolution", () => {
    if (!answer.value.trim() || !answerSource.value.trim()) {
      status.textContent = "Enter the answer and its supporting citation.";
      (!answer.value.trim() ? answer : answerSource).focus();
      return;
    }
    const id = editingAnswer;
    if (replacePin(id, {status: "resolved", answer: answer.value.trim(), answerSource: answerSource.value.trim()})) {
      editingAnswer = null; resolution.hidden = true;
    }
  }), button("Cancel", () => { editingAnswer = null; resolution.hidden = true; }));
  resolution.append(resolveActions);
  bar.append(toggle, summary, resume);
  body.append(actions, importChoice, composer, filterRow, resolution, list);
  box.append(bar, status, body);
  container.append(box);
  expand(false);
  function renderList() {
    list.replaceChildren();
    const filtered = state.pins.filter(p => filter.value === "all" ||
      (filter.value === "selection" ? p.target === selected?.id : p.status === filter.value)).reverse();
    page = Math.max(0, Math.min(page, Math.ceil(filtered.length / 8) - 1));
    if (!filtered.length) list.append(make("p", "cn-muted", state.pins.length ? "No pins match this filter." :
      "Select a node or connection to pin a note or question."));
    for (const p of filtered.slice(page * 8, (page + 1) * 8)) {
      const card = make("article", "cn-card");
      const meta = make("p", "cn-meta", p.status === "recorded" ? "Note" : p.status === "open" ? "Open question" : "Resolved question");
      const label = labelFor(p.target);
      if (label) meta.append(button(label, () => navigate(p.target)));
      else meta.append(make("span", "cn-muted", p.label + " (outside this graph)"));
      card.append(meta, make("p", "cn-pin-text", p.text));
      if (p.citation) card.append(make("p", "cn-citation", "Source · " + p.citation));
      if (p.answer) card.append(make("p", "cn-pin-text", (p.status === "resolved" ? "Answer · " : "Previous answer · ") + p.answer),
        make("p", "cn-citation", "Supporting source · " + p.answerSource));
      if (p.kind === "question") {
        card.append(p.status === "resolved"
          ? button("Reopen question", () => replacePin(p.id, {status: "open"}))
          : button("Resolve question", () => {
            editingAnswer = p.id;
            resolution.hidden = false;
            resolveTitle.textContent = p.text;
            answer.value = p.answer;
            answerSource.value = p.answerSource;
            answer.focus();
          }));
      }
      list.append(card);
    }
    if (filtered.length > 8) {
      const pager = make("div", "cn-row");
      const prev = button("Previous", () => { page--; renderList(); });
      const next = button("Next", () => { page++; renderList(); });
      prev.disabled = page === 0;
      next.disabled = (page + 1) * 8 >= filtered.length;
      pager.append(prev, make("span", "", (page + 1) + " / " + Math.ceil(filtered.length / 8)), next);
      list.append(pager);
    }
  }
  function refresh() {
    summary.textContent = state.pins.length + " pins · " + state.pins.filter(p => p.status === "open").length + " open";
    resume.disabled = !state.view;
    pinSelected.disabled = !selected || !loaded;
    openFile.disabled = exportFile.disabled = !loaded;
    renderList();
    onPinsChanged?.(new Set(state.pins.map(p => p.target)));
  }
  function markDirty() {
    changed++;
    status.textContent = live ? (blocked ? "Case has unsaved changes. Load the disk copy or download your work." : "Saving case…")
      : "Download the case to keep your pins and view.";
    clearTimeout(timer);
    if (live && !blocked) timer = setTimeout(() => { void flush(); }, 350);
  }
  function updatePins(pins) {
    try { state = readCaseNotebook({...state, pins, view: state.view ?? getView() ?? null}); }
    catch (e) { status.textContent = e.message; return false; }
    markDirty(); refresh(); return true;
  }
  function replacePin(id, values) {
    if (!state.pins.some(p => p.id === id)) return false;
    return updatePins(state.pins.map(p => p.id === id ? {...p, ...values} : p));
  }
  function select(id, label) {
    selected = id && label ? {id, label} : null;
    pinSelected.disabled = !selected || !loaded;
    if (filter.value === "selection") { page = 0; renderList(); }
  }
  function annotate(id, label) {
    if (!id || !label || !loaded) return;
    expand(true);
    if (composing && composing.id !== id && (question.value || source.value)) {
      status.textContent = "Finish or cancel the open pin for " + composing.label + ".";
      question.focus();
      return;
    }
    if (!composing || composing.id !== id) { question.value = ""; source.value = ""; type.value = "question"; }
    composing = {id, label};
    targetText.textContent = "Pin to " + label;
    composer.hidden = false;
    question.focus();
  }
  function commitPin() {
    if (!composing || !question.value.trim()) {
      status.textContent = "Enter a note or question.";
      question.focus();
      return;
    }
    const pin = {id: uuid(), target: composing.id, label: composing.label, kind: type.value,
      status: type.value === "question" ? "open" : "recorded", text: question.value.trim(),
      citation: source.value.trim(), answer: "", answerSource: ""};
    if (updatePins([...state.pins, pin])) {
      composing = null; question.value = ""; source.value = ""; composer.hidden = true;
      page = 0; filter.value = "all"; renderList();
    }
  }
  function viewChanged() {
    if (!loaded || restoring) return;
    const view = getView();
    if (view && JSON.stringify(view) !== JSON.stringify(state.view)) {
      state = {...state, view: structuredClone(view)};
      resume.disabled = false;
      markDirty();
    }
  }
  function download() {
    const portable = {...state, view: state.view ?? getView() ?? null};
    const blob = new Blob([JSON.stringify(portable, null, 2) + "\n"], {type: "application/json"});
    const url = URL.createObjectURL(blob);
    const link = make("a");
    link.href = url; link.download = "scopelens-case.json";
    document.body.append(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    if (!live) saved = changed;
    status.textContent = "Case download requested.";
  }
  function adopt(incoming) {
    state = incoming; openedFile = true; pendingImport = null; importChoice.hidden = true;
    composing = editingAnswer = null; composer.hidden = resolution.hidden = true;
    filter.value = "all"; page = 0;
    markDirty(); refresh();
    if (!live) { saved = changed; status.textContent = "Case opened. Resume case to restore its view."; }
  }
  selectFile.addEventListener("change", async () => {
    const file = selectFile.files[0]; selectFile.value = "";
    if (!file) return;
    try {
      if (file.size > 2 * 1024 * 1024) throw Error("Case file exceeds 2 MiB.");
      const incoming = readCaseNotebook(JSON.parse(await file.text()));
      if (state.pins.length || changed !== saved || composing || editingAnswer) {
        pendingImport = incoming; importChoice.hidden = false; expand(true);
      } else adopt(incoming);
    } catch (e) { status.textContent = "Case file could not be opened. " + e.message; }
  });
  function setBlocked(message) {
    blocked = true; reload.hidden = false; retry.hidden = true;
    status.textContent = message;
  }
  async function loadServer() {
    loaded = false;
    try {
      const reply = await scopeLensCaseRequest("/api/state");
      const stored = Object.keys(reply.state).length ? readCaseNotebook(reply.state) : null;
      revision = reply.revision; base = stored; state = stored || blank();
      changed = saved = 0; loaded = true; blocked = false;
      reload.hidden = retry.hidden = true;
      status.textContent = state.view ? "Saved case available." : "Case saves on this computer.";
      refresh();
    } catch (e) { setBlocked("Could not load the saved case. " + e.message); }
  }
  async function write() {
    try {
      while (changed !== saved && !blocked) {
        const seq = changed, snapshot = state;
        try {
          const result = await scopeLensCaseRequest("/api/state", {revision, state: snapshot});
          base = snapshot; revision = result.revision; saved = seq;
        } catch (e) {
          if (e.status !== 409) throw e;
          const disk = await scopeLensCaseRequest("/api/state");
          const remote = readCaseNotebook(disk.state);
          const merged = reconcileCaseNotebook(base, state, remote);
          if (!merged) {
            setBlocked("Another tab changed the same case data. Download your copy or load the disk copy.");
            return false;
          }
          state = merged; revision = disk.revision; base = remote; refresh();
        }
      }
      retry.hidden = true; status.textContent = "Case saved on this computer.";
      return !blocked;
    } catch (e) {
      status.textContent = "Case save failed. " + e.message;
      retry.hidden = false;
      return false;
    }
  }
  async function flush() {
    if (!live) return true;
    if (!loaded || blocked) return false;
    clearTimeout(timer);
    if (saving) return saving;
    if (changed === saved) return true;
    saving = write().finally(() => { saving = null; });
    return saving;
  }
  function hasDraft() {
    if (composing && (question.value.trim() || source.value.trim())) return true;
    if (!editingAnswer) return false;
    const pin = state.pins.find(p => p.id === editingAnswer);
    return answer.value.trim() !== (pin?.answer || "") || answerSource.value.trim() !== (pin?.answerSource || "");
  }
  async function beforeReload() {
    if (hasDraft()) {
      status.textContent = "Save or cancel the unfinished notebook entry before applying the import.";
      expand(true);
      (editingAnswer ? answer : question).focus();
      return false;
    }
    return flush();
  }
  window.addEventListener("beforeunload", e => {
    if ((changed !== saved && (live || openedFile || state.pins.length)) || hasDraft()) {
      e.preventDefault(); e.returnValue = "";
    }
  });
  retry.hidden = reload.hidden = true;
  loaded = !live;
  status.textContent = live ? "Loading case…" : "Use a case file to keep pins and resume this snapshot.";
  refresh();
  const ready = live ? loadServer() : Promise.resolve();
  return {select, annotate, viewChanged, flush: beforeReload, ready};
}
