// Compose a local CSV for the next analysis. The displayed snapshot stays immutable.
(() => {
  const form = document.getElementById("capture-form");
  if (!form) return;
  const columns = ["host", "kind", "value", "source", "detail", "observed_at"];
  const kindLabels = new Map(Array.from(form.elements.kind.options, option => [option.value, option.text]));
  const examples = {
    os: "Windows 11 Pro", user: "LAB\\morgan", application: "Print Management",
    configuration: "Audit log retention = 30 days", device: "USB storage device",
    network: "192.0.2.0/24"
  };
  const maxBytes = 4 * 1024 * 1024;
  const maxRecords = 5000;
  const pageSize = 10;
  const get = name => document.getElementById("capture-" + name);
  const fileInput = get("file");
  get("existing").hidden = !document.querySelector('#note-inventory [data-category="note"]');
  const list = get("list");
  const status = get("status");
  let base = [];
  let drafts = [];
  let page = 0;
  let dirty = false;
  let editing = false;

  function message(value, error = false) {
    status.toggleAttribute("data-error", error);
    status.textContent = value;
  }

  function rowsOfCSV(text) {
    const records = [];
    let row = [], value = "", quoted = false, closedQuote = false;
    let line = 1, start = 1;
    text = text.replace(/^\uFEFF/, "");
    for (let i = 0; i <= text.length; i++) {
      const ch = text[i];
      if (quoted) {
        if (ch === undefined) throw Error("Unclosed quotation mark at line " + start + ".");
        if (ch === '"') {
          if (text[i + 1] === '"') { value += '"'; i++; }
          else { quoted = false; closedQuote = true; }
        } else {
          if (ch === "\n" || (ch === "\r" && text[i + 1] !== "\n")) line++;
          value += ch;
        }
      } else if (ch === "," || ch === "\r" || ch === "\n" || ch === undefined) {
        if (ch === ",") {
          row.push(value);
          if (row.length >= columns.length) throw Error("Too many columns at line " + start + ".");
        } else {
          if (row.length || value || closedQuote) {
            row.push(value);
            records.push({line: start, values: row});
            if (records.length > maxRecords + 1) throw Error("The file exceeds the 5,000-note limit.");
          }
          if (ch === "\r" && text[i + 1] === "\n") i++;
          row = [];
          start = ++line;
        }
        value = "";
        closedQuote = false;
      } else if (ch === '"' && value === "" && !closedQuote) {
        quoted = true;
      } else {
        if (closedQuote) throw Error("Unexpected text after a quoted field at line " + start + ".");
        value += ch;
      }
    }
    return records;
  }

  // Use the URL parser only for local IPv6 text normalization, including dotted tails.
  function addressBits(host) {
    if (host.includes(":") && /^[\da-f:.]+$/i.test(host)) {
      let parts;
      try {
        parts = new URL("http://[" + host + "]/").hostname.slice(1, -1).split("::");
      } catch { return null; }
      const left = parts[0] ? parts[0].split(":") : [];
      const right = parts[1] ? parts[1].split(":") : [];
      const middle = Array(8 - left.length - right.length).fill("0");
      const hex = [...left, ...middle, ...right].map(word => word.padStart(4, "0")).join("");
      return {number: BigInt("0x" + hex), width: 128};
    }
    const octets = host.split(".");
    if (octets.length !== 4 || octets.some(n => !/^(?:0|[1-9]\d{0,2})$/.test(n) || Number(n) > 255)) {
      return null;
    }
    const numeric = octets.reduce((total, octet) => total * 256 + Number(octet), 0);
    return {number: BigInt(numeric), width: 32};
  }

  function isHostname(host) {
    if (!host || /[\s:/\\@%?#\[\]\u0000-\u001f]/.test(host) || (/^[\d.]+$/.test(host) && host.includes("."))) {
      return false;
    }
    // Appending a DNS suffix avoids interpreting a numeric label as an IPv4 shorthand.
    let ascii;
    try { ascii = new URL("http://" + host + ".example/").hostname.slice(0, -8); }
    catch { return false; }
    return ascii.length <= 253 && ascii.split(".").every(label =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
  }

  function validTimestamp(value) {
    const match = /^(\d{4})-(\d\d)-(\d\d)[Tt ](\d\d):(\d\d)(?::(\d\d)(?:\.\d{1,9})?)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/.exec(value);
    if (!match) return false;
    const [, year, month, day, hours, minutes, seconds] = match;
    const lastDay = new Date(0);
    lastDay.setUTCFullYear(Number(year), Number(month), 0);
    return Number(year) > 0 && Number(month) > 0 && Number(month) <= 12 &&
      Number(day) > 0 && Number(day) <= lastDay.getUTCDate() &&
      Number(hours) < 24 && Number(minutes) < 60 && Number(seconds || 0) < 60;
  }

  function verify(row) {
    if (Object.values(row).some(value => value.includes("\0"))) throw Error("A field contains a null character.");
    const host = row.host.replace(/\.$/, "");
    const ip = addressBits(host);
    if (!ip && !isHostname(host)) throw Error("Enter a host IP address or DNS name.");
    if (!kindLabels.has(row.kind)) throw Error("Choose a supported observation type.");
    if (!row.value || !row.source) throw Error("Enter both an observed value and a source reference.");
    if (["value", "source", "detail"].some(name => Array.from(row[name]).length > 2000)) {
      throw Error("Value, source and detail each allow up to 2,000 characters.");
    }
    if (row.kind === "network") {
      const match = /^([^/]+)\/(\d+)$/.exec(row.value);
      const net = match && addressBits(match[1]);
      if (!net || Number(match[2]) > net.width) throw Error("Enter a CIDR network, such as 192.0.2.0/24.");
      const shift = BigInt(net.width - Number(match[2]));
      if ((net.number >> shift << shift) !== net.number) throw Error("Use the network address for that prefix.");
      if (ip && (ip.width !== net.width || (ip.number >> shift) !== (net.number >> shift))) {
        throw Error("The host address falls outside this network.");
      }
    }
    if (row.observed_at && !validTimestamp(row.observed_at)) {
      throw Error("Enter a valid date and time with a UTC offset or Z.");
    }
  }

  function parseNotes(text) {
    if (text.includes("\0")) throw Error("Open a UTF-8 CSV text file.");
    const records = rowsOfCSV(text);
    const header = (records.shift()?.values || []).map(field => field.trim().toLowerCase());
    if (header.length !== new Set(header).size || header.some(name => !columns.includes(name)) ||
        columns.slice(0, 4).some(name => !header.includes(name))) {
      throw Error("Use the columns host, kind, value and source, with optional detail and observed_at.");
    }
    return records.map(({line, values}) => {
      if (values.length !== header.length) throw Error("Column count differs at line " + line + ".");
      const row = {detail: "", observed_at: ""};
      header.forEach((name, i) => { row[name] = values[i].trim(); });
      row.kind = row.kind.toLowerCase();
      try { verify(row); } catch (error) { throw Error("Line " + line + ". " + error.message); }
      return row;
    });
  }

  function csvField(value) {
    // The importer trims the text prefix, preserving account names such as @morgan.
    const prefix = /^[=+\-@＝＋－＠]/.test(value.trimStart()) ? "\t" : "";
    return '"' + prefix + value.replaceAll('"', '""') + '"';
  }

  function notesFile(rows) {
    if (rows.length > maxRecords) throw Error("A notes file can hold up to 5,000 observations.");
    const lines = rows.map(row => columns.map(name => csvField(row[name])).join(","));
    const file = new Blob([[columns.join(","), ...lines, ""].join("\r\n")], {type: "text/csv;charset=utf-8"});
    if (file.size > maxBytes) throw Error("The resulting file exceeds ScopeLens’s 4 MiB artifact limit.");
    return file;
  }

  function element(tag, value) {
    const node = document.createElement(tag);
    node.textContent = value;
    return node;
  }

  function render() {
    const total = base.length + drafts.length;
    page = Math.min(page, Math.max(0, Math.ceil(total / pageSize) - 1));
    const end = total - page * pageSize;
    const start = Math.max(0, end - pageSize);
    get("count").textContent = String(total);
    get("download").disabled = total === 0;
    list.replaceChildren();
    for (let i = end - 1; i >= start; i--) {
      const draft = i >= base.length;
      const row = draft ? drafts[i - base.length] : base[i];
      const item = document.createElement("li");
      const detail = document.createElement("details");
      detail.append(element("summary", row.host + " · " + kindLabels.get(row.kind) + " · " + row.value));
      detail.append(element("small", (draft ? "New note" : "From file") + " · " + row.source));
      if (row.detail) detail.append(element("p", row.detail));
      if (row.observed_at) detail.append(element("small", row.observed_at));
      if (draft) {
        const remove = element("button", "Remove new note");
        remove.className = "button";
        remove.type = "button";
        remove.addEventListener("click", () => {
          drafts.splice(i - base.length, 1);
          dirty = true;
          render();
          message("Removed the note from this draft.");
          get("value").focus();
        });
        detail.append(remove);
      }
      item.append(detail);
      list.append(item);
    }
    get("paging").hidden = total <= pageSize;
    get("range").textContent = total ? (start + 1) + "–" + end + " of " + total : "";
    get("newer").disabled = page === 0;
    get("older").disabled = start === 0;
  }

  fileInput.addEventListener("change", async () => {
    const file = fileInput.files[0];
    if (!file) return;
    fileInput.disabled = true;
    try {
      if (file.size > maxBytes) throw Error("The selected file exceeds 4 MiB.");
      const text = new TextDecoder("utf-8", {fatal: true}).decode(await file.arrayBuffer());
      const imported = parseNotes(text);
      notesFile([...imported, ...drafts]);
      base = imported;
      get("existing").hidden = true;
      page = 0;
      render();
      message("Opened " + file.name + " with " + imported.length + " notes.");
    } catch (error) {
      fileInput.value = "";
      message("File could not be opened. " + error.message, true);
    } finally {
      fileInput.disabled = false;
    }
  });

  form.addEventListener("input", () => { editing = true; });
  get("kind").addEventListener("change", () => {
    get("value").placeholder = "e.g. " + examples[get("kind").value];
  });
  form.addEventListener("submit", event => {
    event.preventDefault();
    const row = Object.fromEntries(columns.map(name => [name, form.elements[name].value.trim()]));
    try {
      verify(row);
      notesFile([...base, ...drafts, row]);
    } catch (error) {
      message(error.message, true);
      return;
    }
    drafts.push(row);
    dirty = true;
    editing = false;
    page = 0;
    for (const name of ["value", "source", "detail", "observed_at"]) form.elements[name].value = "";
    render();
    message("Added to the draft. Download the CSV to keep your notes.");
    get("value").focus();
  });
  get("download").addEventListener("click", () => {
    try {
      const url = URL.createObjectURL(notesFile([...base, ...drafts]));
      const link = document.createElement("a");
      link.href = url;
      link.download = "scopelens-notes.csv";
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
      dirty = false;
      message("CSV download requested. Save it in your evidence folder and run the next review." +
        (editing ? " The unfinished form is outside this download." : ""));
    } catch (error) { message(error.message, true); }
  });
  get("newer").addEventListener("click", () => { page--; render(); });
  get("older").addEventListener("click", () => { page++; render(); });
  document.addEventListener("click", event => {
    const anchor = event.target.closest("a");
    const map = anchor?.closest("#lens-map");
    if (!editing && map && anchor.hash === "#capture-note") {
      form.elements.host.value = map.dataset.host || "";
      const selected = anchor.dataset.kind;
      if (kindLabels.has(selected)) {
        form.elements.kind.value = selected;
        get("value").placeholder = "e.g. " + examples[selected];
      }
    }
  });
  window.addEventListener("beforeunload", event => {
    const unfinished = editing && ["value", "source", "detail", "observed_at"].some(name => form.elements[name].value);
    if (dirty || unfinished) { event.preventDefault(); event.returnValue = ""; }
  });
})();
