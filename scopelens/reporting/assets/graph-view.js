function drawEvidenceGlyph(ctx, kind, r) {
  ctx.save(); ctx.scale(r / 16, r / 16);
  ctx.lineWidth = 1.55; ctx.lineCap = "round"; ctx.lineJoin = "round";
  const line = (ax, ay, bx, by) => { ctx.moveTo(ax, ay); ctx.lineTo(bx, by); };
  const circle = (a, b, radial) => { ctx.moveTo(a + radial, b); ctx.arc(a, b, radial, 0, 2 * Math.PI); };
  const box = (ax, ay, w, h) => ctx.rect(ax, ay, w, h);
  ctx.beginPath();
  switch (kind) {
    case "host":
      box(-8, -6.5, 16, 11); line(0, 4.5, 0, 8); line(-4, 8, 4, 8); break;
    case "network":
      box(-3, -8, 6, 4.5); line(0, -3.5, 0, .2); line(-6, .2, 6, .2);
      line(-6, .2, -6, 4); line(6, .2, 6, 4); box(-8.5, 4, 5, 4); box(3.5, 4, 5, 4); break;
    case "user":
      circle(0, -3.8, 3.5); ctx.moveTo(-7, 7); ctx.bezierCurveTo(-7, -.5, 7, -.5, 7, 7); line(-7, 7, 7, 7); break;
    case "device":
      box(-7.5, -5.3, 15, 11); line(-7, 1.8, 7, 1.8); line(-4.4, 3.6, -2.4, 3.6); break;
    case "service":
      box(-7, -7, 14, 5); box(-7, 2, 14, 5); line(-3.9, -4.5, -3, -4.5); line(-3.9, 4.5, -3, 4.5); break;
    case "application":
      box(-7, -7, 5.2, 5.2); box(1.8, -7, 5.2, 5.2); box(-7, 1.8, 5.2, 5.2); box(1.8, 1.8, 5.2, 5.2); break;
    case "os":
      box(-5, -5, 10, 10); box(-2.1, -2.1, 4.2, 4.2);
      for (const t of [-2.7, 2.7]) { line(t, -8, t, -5); line(t, 5, t, 8); line(-8, t, -5, t); line(5, t, 8, t); } break;
    case "web":
      circle(0, 0, 7.6); ctx.moveTo(2.9, 0); ctx.ellipse(0, 0, 2.9, 7.6, 0, 0, 2 * Math.PI); line(-7.3, 0, 7.3, 0); break;
    case "configuration":
      for (const [t, pivot] of [[-5, -2], [0, 3], [5, -1.5]]) {
        line(-7, t, pivot - 1.7, t); circle(pivot, t, 1.7); line(pivot + 1.7, t, 7, t);
      } break;
    default: circle(0, 0, 4);
  }
  ctx.stroke(); ctx.restore();
}

// All geometry and interaction stay inside the generated report.
function createEvidenceDiagram(mount, {onSelect, onZoom, onHostOpen, onCameraChange} = {}) {
  const kinds = {
    host: "Host", network: "Network", user: "User", device: "Device", service: "Service",
    application: "Application", os: "Operating system", configuration: "Configuration", web: "Web endpoint",
  };
  mount.classList.add("gd-diagram");
  mount.tabIndex = 0;
  mount.setAttribute("role", "region");
  mount.setAttribute("aria-label", "Relationship diagram. Drag to pan, use plus or minus to zoom, or Home to fit. Tab to a node or connection.");
  const canvas = document.createElement("canvas");
  canvas.className = "gd-canvas";
  canvas.setAttribute("aria-hidden", "true");
  const hits = document.createElement("div");
  hits.className = "gd-hits";
  mount.replaceChildren(canvas, hits);
  const ctx = canvas.getContext("2d");
  const zoomControls = mount.parentElement?.querySelector(".tg-zoom");
  const styles = getComputedStyle(mount);
  const colors = new Map(Object.keys(kinds).map(kind => [kind, styles.getPropertyValue("--tg-" + kind).trim() || "#a7bdcf"]));
  const buttons = new Map();
  const pointers = new Map();
  const arcs = new Map();
  let items = [], links = [], lookup = new Map(), neighbors = new Map();
  let selected = null, hovered = null, keyboard = null, gesture = null;
  let width = 1, height = 1, ratio = 1, x = 0, y = 0, scale = 1, fitScale = 1, frame = 0;
  let suppressClick = false, didMoveCamera = false;
  let pins = new Set(), recent = new Set(), lastTap = null;
  const clamp = (v, min, max) => Math.min(max, Math.max(min, v));
  const colorOf = n => colors.get(n.kind) || "#a7bdcf";
  const hub = n => n.kind === "network" || n.kind === "host";
  function nodeSize(n) { return n.kind === "network" ? 23 : n.kind === "host" ? 20 : 15; }

  // Lay out connected components independently so an unrelated artifact never looks
  // attached to the nearest host. Stable traversal also keeps rerenders predictable.
  function layout() {
    const seen = new Set(), parts = [];
    for (const n of items) {
      if (seen.has(n.id)) continue;
      const part = [n];
      seen.add(n.id);
      for (let i = 0; i < part.length; i++) {
        for (const id of neighbors.get(part[i].id)) {
          if (!seen.has(id)) { seen.add(id); part.push(lookup.get(id)); }
        }
      }
      parts.push(part);
    }
    parts.sort((a, b) => b.length - a.length);
    const aspect = clamp(width / height, 0.65, 3.2);
    const area = Math.max(2, items.length) * 11200;
    const totalW = Math.sqrt(area * aspect), totalH = area / totalW;
    const weights = part => part.length + .6;
    function pack(group, left, top, w, h) {
      if (!group.length) return;
      if (group.length === 1) { place(group[0], left, top, w, h); return; }
      const total = group.reduce((v, part) => v + weights(part), 0);
      let cut = 1, sum = weights(group[0]);
      while (cut < group.length - 1 && Math.abs(sum + weights(group[cut]) - total / 2) < Math.abs(sum - total / 2)) {
        sum += weights(group[cut++]);
      }
      const fraction = sum / total;
      if (w >= h) {
        pack(group.slice(0, cut), left, top, w * fraction, h);
        pack(group.slice(cut), left + w * fraction, top, w * (1 - fraction), h);
      } else {
        pack(group.slice(0, cut), left, top, w, h * fraction);
        pack(group.slice(cut), left, top + h * fraction, w, h * (1 - fraction));
      }
    }
    function place(part, left, top, w, h) {
      const cx = left + w / 2, cy = top + h / 2;
      if (part.length === 1) { part[0].x = cx; part[0].y = cy; return; }
      const byDegree = (a, b) => neighbors.get(b.id).size - neighbors.get(a.id).size ||
        Number(hub(b)) - Number(hub(a)) || a.id.localeCompare(b.id);
      const root = part.filter(n => n.kind === "network" && neighbors.get(n.id).size > 1).sort(byDegree)[0] ||
        part.slice().sort(byDegree)[0];
      const order = [root], children = new Map(), depth = new Map([[root.id, 0]]), weight = new Map();
      for (let i = 0; i < order.length; i++) {
        const n = order[i];
        const branches = Array.from(neighbors.get(n.id), id => lookup.get(id)).filter(b => !depth.has(b.id)).sort(byDegree);
        children.set(n.id, branches);
        for (const b of branches) { depth.set(b.id, depth.get(n.id) + 1); order.push(b); }
      }
      for (let i = order.length - 1; i >= 0; i--) {
        const n = order[i];
        weight.set(n.id, Math.max(1, children.get(n.id).reduce((s, b) => s + weight.get(b.id), 0)));
      }
      function fan(n, from, to) {
        const angle = (from + to) / 2, radius = depth.get(n.id) * 111;
        n.x = Math.cos(angle) * radius; n.y = Math.sin(angle) * radius;
        n.vx = 0; n.vy = 0;
        let start = from;
        for (const b of children.get(n.id)) {
          const end = start + (to - from) * weight.get(b.id) / weight.get(n.id);
          fan(b, start, end);
          start = end;
        }
      }
      fan(root, -.38 * Math.PI, 1.62 * Math.PI);
      const ids = new Set(part.map(n => n.id));
      const internal = links.filter(e => ids.has(e.from));
      // Start from a radial tree, then accommodate cross-links and repel labels.
      for (let step = 0; step < 140; step++) {
        for (let i = 0; i < part.length; i++) {
          const a = part[i];
          a.vx -= a.x * .0025; a.vy -= a.y * .0025;
          for (let j = i + 1; j < part.length; j++) {
            const b = part[j];
            const dx = a.x - b.x || .05, dy = a.y - b.y || .05;
            const dist = Math.max(2, Math.hypot(dx, dy));
            const force = Math.min(7, 8200 / (dist * dist));
            a.vx += dx / dist * force; a.vy += dy / dist * force;
            b.vx -= dx / dist * force; b.vy -= dy / dist * force;
          }
        }
        for (const e of internal) {
          const a = lookup.get(e.from), b = lookup.get(e.to);
          const dx = b.x - a.x, dy = b.y - a.y, dist = Math.max(1, Math.hypot(dx, dy));
          const k = .052 * (dist - (hub(a) && hub(b) ? 135 : 88)) / dist;
          a.vx += k * dx; a.vy += k * dy; b.vx -= k * dx; b.vy -= k * dy;
        }
        for (const n of part) {
          n.vx *= .68; n.vy *= .68; n.x += n.vx; n.y += n.vy;
        }
      }
      // The longest axis follows its allocated space, including portrait screens.
      const bounds = key => Math.max(...part.map(n => n[key])) - Math.min(...part.map(n => n[key]));
      if ((bounds("x") > bounds("y")) !== (w > h)) {
        for (const n of part) [n.x, n.y] = [n.y, n.x];
      }
      const minX = Math.min(...part.map(n => n.x)), minY = Math.min(...part.map(n => n.y));
      const spanX = bounds("x"), spanY = bounds("y");
      for (const n of part) {
        n.x = cx + ((n.x - minX) / Math.max(1, spanX) - .5) * (spanX < 1 ? 0 : Math.max(30, w - 80));
        n.y = cy + ((n.y - minY) / Math.max(1, spanY) - .5) * (spanY < 1 ? 0 : Math.max(30, h - 63));
      }
    }
    pack(parts, -totalW / 2, -totalH / 2, totalW, totalH);
  }

  function target(id, noun, label) {
    const b = document.createElement("button");
    b.className = "gd-target gd-" + noun; b.type = "button";
    b.dataset[noun + "Id"] = id;
    b.setAttribute("aria-label", label);
    b.title = label;
    b.addEventListener("focus", () => { if (b.matches(":focus-visible")) { keyboard = id; schedule(); } });
    b.addEventListener("blur", () => { keyboard = null; schedule(); });
    b.addEventListener("click", e => {
      if (suppressClick && e.detail !== 0) return;
      choose(id);
    });
    buttons.set(id, b);
    return b;
  }
  function positionTarget(id, px, py, w, h) {
    const b = buttons.get(id);
    b.hidden = px + w / 2 < 0 || px - w / 2 > width || py + h / 2 < 0 || py - h / 2 > height;
    b.style.left = px + "px"; b.style.top = py + "px";
    b.style.width = w + "px"; b.style.height = h + "px";
    b.setAttribute("aria-pressed", String(selected === id));
  }
  function choose(id) {
    if (!id) return;
    selected = id; schedule();
    if (onSelect) onSelect(id);
  }
  function render(nodes, edges, selectionId) {
    items = nodes.map(n => ({...n}));
    lookup = new Map(items.map(n => [n.id, n]));
    neighbors = new Map(items.map(n => [n.id, new Set()]));
    links = edges.filter(e => lookup.has(e.from) && lookup.has(e.to) && e.from !== e.to);
    arcs.clear(); buttons.clear();
    const fragment = document.createDocumentFragment(), pairs = new Map();
    for (const e of links) {
      neighbors.get(e.from).add(e.to); neighbors.get(e.to).add(e.from);
      const key = JSON.stringify([e.from, e.to].sort());
      if (!pairs.has(key)) pairs.set(key, []);
      pairs.get(key).push(e);
      fragment.append(target(e.id, "edge", lookup.get(e.from).label + " · " + e.relation + " · " + lookup.get(e.to).label));
    }
    for (const group of pairs.values()) group.forEach((e, i) => {
      const sign = e.from === group[0].from ? 1 : -1;
      arcs.set(e.id, sign * (i - (group.length - 1) / 2) * 27);
    });
    for (const n of items) {
      const b = target(n.id, "node", (kinds[n.kind] || "Observation") + " · " + n.label);
      b.dataset.kind = n.kind; fragment.append(b);
    }
    hits.replaceChildren(fragment);
    selected = selectionId ?? null; hovered = null; keyboard = null;
    measure(); layout(); fit();
  }
  function measure() {
    width = Math.max(1, mount.clientWidth); height = Math.max(1, mount.clientHeight);
    ratio = Math.min(3, window.devicePixelRatio || 1);
    if (canvas.width !== Math.round(width * ratio) || canvas.height !== Math.round(height * ratio)) {
      canvas.width = Math.round(width * ratio); canvas.height = Math.round(height * ratio);
    }
  }
  function fit() {
    let minX = 0, maxX = 0, minY = 0, maxY = 0;
    if (items.length) {
      minX = Math.min(...items.map(n => n.x)); maxX = Math.max(...items.map(n => n.x));
      minY = Math.min(...items.map(n => n.y)); maxY = Math.max(...items.map(n => n.y));
    }
    const topMargin = width < 600 ? 31 : 43, bottomMargin = width < 600 ? 64 : 57;
    fitScale = clamp(Math.min((width - Math.min(145, width * .23)) / Math.max(1, maxX - minX),
                              (height - topMargin - bottomMargin) / Math.max(1, maxY - minY)), .12, 1.8);
    scale = fitScale; x = (width - (minX + maxX) * scale) / 2;
    y = (height - (minY + maxY) * scale + topMargin - bottomMargin) / 2;
    didMoveCamera = false; changed();
  }
  function changed() {
    const percent = Math.round(100 * scale / fitScale);
    if (Number(mount.dataset.zoom) !== percent) {
      mount.dataset.zoom = String(percent);
      if (onZoom) onZoom(percent);
    }
    mount.dataset.panX = String(Math.round(x)); mount.dataset.panY = String(Math.round(y));
    schedule();
  }
  function getCamera() {
    return {zoom: scale / fitScale, cx: (width / 2 - x) / scale, cy: (height / 2 - y) / scale};
  }
  function restoreCamera(camera) {
    if (!camera || ![camera.zoom, camera.cx, camera.cy].every(Number.isFinite)) return;
    // The inspector changes the available width before the resize observer fires.
    measure(); layout(); fit();
    scale = fitScale * clamp(camera.zoom, .32, 5);
    x = width / 2 - clamp(camera.cx, -100000, 100000) * scale;
    y = height / 2 - clamp(camera.cy, -100000, 100000) * scale;
    didMoveCamera = true;
    changed();
  }
  function pinBadge(px, py) {
    ctx.fillStyle = "#ffda84";
    ctx.strokeStyle = "#233042"; ctx.lineWidth = 1.4;
    ctx.beginPath(); ctx.arc(px, py, 5, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
  }
  function zoomAt(factor, px, py) {
    if (!Number.isFinite(factor) || factor <= 0) return;
    const next = clamp(scale * factor, fitScale * .32, fitScale * 5), change = next / scale;
    x = px - (px - x) * change; y = py - (py - y) * change;
    scale = next; didMoveCamera = true; changed();
  }
  function center(id) {
    let n = lookup.get(id);
    if (!n) {
      const link = links.find(e => e.id === id);
      if (!link) return;
      const a = lookup.get(link.from), b = lookup.get(link.to);
      n = {x: (a.x + b.x) / 2, y: (a.y + b.y) / 2};
    }
    scale = Math.max(scale, Math.min(1.08, fitScale * 2));
    x = width / 2 - n.x * scale; y = height / 2 - n.y * scale;
    didMoveCamera = true; changed();
  }
  function schedule() {
    if (!frame) frame = requestAnimationFrame(() => { frame = 0; paint(); });
  }
  function shortLabel(text, limit) {
    text = String(text || "");
    if (ctx.measureText(text).width <= limit) return text;
    let low = 0, high = text.length;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      if (ctx.measureText(text.slice(0, mid) + "…").width <= limit) low = mid;
      else high = mid - 1;
    }
    return text.slice(0, low) + "…";
  }
  const overlap = (a, b) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;
  function paint() {
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, width, height);
    const active = keyboard || hovered || selected;
    const symbolScale = clamp(scale, .71, 1.36);
    const near = new Set([active, ...(neighbors.get(active) || [])]);
    const selectedEdge = links.find(e => e.id === active);
    if (selectedEdge) { near.add(selectedEdge.from); near.add(selectedEdge.to); }
    const occupied = [];
    if (zoomControls) {
      const origin = mount.getBoundingClientRect(), controls = zoomControls.getBoundingClientRect();
      occupied.push({left: controls.left - origin.left - 5, right: controls.right - origin.left + 5,
                     top: controls.top - origin.top - 5, bottom: controls.bottom - origin.top + 5});
    }
    for (const n of items) {
      n.px = x + n.x * scale; n.py = y + n.y * scale;
      n.r = nodeSize(n) * symbolScale;
    }
    let edgeLabel = null;
    for (const e of links) {
      const a = lookup.get(e.from), b = lookup.get(e.to);
      const dx = b.px - a.px, dy = b.py - a.py, len = Math.max(1, Math.hypot(dx, dy));
      const bend = arcs.get(e.id) * symbolScale;
      const midX = (a.px + b.px) / 2, midY = (a.py + b.py) / 2;
      const controlX = midX - dy / len * bend, controlY = midY + dx / len * bend;
      e.mx = (midX + controlX) / 2; e.my = (midY + controlY) / 2;
      e.cx = controlX; e.cy = controlY;
      const picked = e.id === active, lit = e.from === active || e.to === active || picked;
      const stem = hub(a) && hub(b);
      ctx.strokeStyle = picked ? "#effaf8" : lit ? colorOf(b) + "e0" : stem ? "#7baeb9b0" : "#809db28a";
      if (active && !lit) ctx.strokeStyle = stem ? "#63818d99" : "#60819773";
      ctx.lineWidth = picked ? 2.6 : lit ? 1.9 : stem ? 1.65 : 1.05;
      if (recent.has(e.id) && !picked) { ctx.strokeStyle = "#65f0c4"; ctx.lineWidth = 2.3; }
      ctx.beginPath(); ctx.moveTo(a.px, a.py); ctx.quadraticCurveTo(controlX, controlY, b.px, b.py); ctx.stroke();
      if (pins.has(e.id)) pinBadge(e.mx, e.my);
      if (picked) edgeLabel = e;
      positionTarget(e.id, e.mx, e.my, 16, 16);
    }
    for (const n of items) {
      const {px, py, r} = n, color = colorOf(n);
      occupied.push({left: px - r - 2, right: px + r + 2, top: py - r - 2, bottom: py + r + 2});
      ctx.save(); ctx.translate(px, py);
      const halo = n.id === active || hub(n);
      if (halo) {
        ctx.fillStyle = color + (n.id === active ? "26" : "10");
        ctx.beginPath(); ctx.arc(0, 0, r + (n.id === active ? 9 : 6), 0, 2 * Math.PI); ctx.fill();
      }
      if (n.kind === "network" || n.id === active) {
        ctx.strokeStyle = color + "99"; ctx.lineWidth = 1;
        if (n.kind === "network" && n.id !== active) ctx.setLineDash([2.6, 3.4]);
        ctx.beginPath(); ctx.arc(0, 0, r + 4, 0, 2 * Math.PI); ctx.stroke(); ctx.setLineDash([]);
      }
      ctx.beginPath(); ctx.arc(0, 0, r, 0, 2 * Math.PI);
      ctx.fillStyle = "#132635"; ctx.fill();
      ctx.fillStyle = color + (n.id === active ? "34" : "20"); ctx.fill();
      ctx.strokeStyle = color; ctx.lineWidth = hub(n) || near.has(n.id) ? 1.8 : 1.25; ctx.stroke();
      ctx.strokeStyle = color; drawEvidenceGlyph(ctx, n.kind, r);
      if (recent.has(n.id)) {
        ctx.strokeStyle = "#65f0c4"; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(0, 0, r + 6, 0, Math.PI * 2); ctx.stroke();
      }
      if (pins.has(n.id)) pinBadge(r * .74, -r * .74);
      ctx.restore();
      positionTarget(n.id, px, py, Math.max(22, r * 2 + 5), Math.max(22, r * 2 + 5));
    }
    const labelOrder = items.slice().sort((a, b) => Number(b.id === active) - Number(a.id === active) ||
      Number(hub(b)) - Number(hub(a)) || Number(near.has(b.id)) - Number(near.has(a.id)));
    ctx.textBaseline = "middle"; ctx.textAlign = "center"; ctx.lineJoin = "round";
    for (const n of labelOrder) {
      const primary = hub(n), size = clamp((primary ? 12 : 11.5) * symbolScale, 10.5, 15);
      ctx.font = (primary ? "600 " : "500 ") + size + "px " + (primary ? "Consolas, monospace" : "system-ui, sans-serif");
      const label = shortLabel(n.label, primary ? 157 : 133), half = ctx.measureText(label).width / 2;
      const gap = n.r + Math.ceil(size / 2) + 5;
      const candidates = [[n.px, n.py + gap], [n.px, n.py - gap],
        [n.px + n.r + 5 + half, n.py], [n.px - n.r - 5 - half, n.py]];
      for (const [lx, ly] of candidates) {
        const box = {left: lx - half - 2, right: lx + half + 2, top: ly - size / 2 - 1, bottom: ly + size / 2 + 1};
        if (occupied.some(other => overlap(box, other))) continue;
        if (box.left < 1 || box.right > width - 1 || box.top < 0 || box.bottom > height) continue;
        occupied.push(box);
        ctx.strokeStyle = "#132431"; ctx.lineWidth = 3.5; ctx.strokeText(label, lx, ly);
        ctx.fillStyle = n.id === active ? "#ffffff" : primary ? "#e2f1f8" : "#c2d6e0";
        ctx.fillText(label, lx, ly);
        break;
      }
    }
    if (!active) {
      ctx.font = "500 10.5px system-ui, sans-serif";
      const relations = ["member of", "reported name", "logon recorded", "service observed"];
      let drawn = 0;
      for (const relation of relations) {
        const labelWidth = ctx.measureText(relation).width;
        const matching = links.filter(e => e.relation === relation);
        const length = e => Math.hypot(lookup.get(e.from).px - lookup.get(e.to).px,
                                        lookup.get(e.from).py - lookup.get(e.to).py);
        matching.sort((a, b) => length(b) - length(a));
        let placed = false;
        for (const e of matching) {
          const a = lookup.get(e.from), b = lookup.get(e.to);
          if (length(e) < a.r + b.r + labelWidth + 18) continue;
          for (const t of [.5, .61, .39]) {
            const q = 1 - t;
            const px = q*q*a.px + 2*q*t*e.cx + t*t*b.px, py = q*q*a.py + 2*q*t*e.cy + t*t*b.py;
            const box = {left: px - labelWidth / 2 - 4, right: px + labelWidth / 2 + 4, top: py - 7, bottom: py + 7};
            if (box.left < 4 || box.right > width - 4 || box.top < 3 || box.bottom > height - 3 ||
                occupied.some(other => overlap(box, other))) continue;
            occupied.push(box);
            ctx.fillStyle = "#162a38"; ctx.fillRect(box.left, box.top, box.right - box.left, 14);
            ctx.fillStyle = "#a3bfce"; ctx.fillText(relation, px, py);
            placed = true; drawn++; break;
          }
          if (placed) break;
        }
        if (drawn >= (width < 560 ? 1 : 3)) break;
      }
    } else if (edgeLabel) {
      const e = edgeLabel;
      ctx.font = "600 11px system-ui, sans-serif";
      const label = shortLabel(e.relation, 165), w = ctx.measureText(label).width;
      ctx.fillStyle = "#183447"; ctx.fillRect(e.mx - w / 2 - 6, e.my - 12, w + 12, 18);
      ctx.fillStyle = "#e9f8ff"; ctx.fillText(label, e.mx, e.my - 3);
    }
  }

  function local(e) {
    const box = mount.getBoundingClientRect();
    return {x: e.clientX - box.left, y: e.clientY - box.top};
  }
  function edgeAt(p) {
    let nearest = null, best = 6;
    for (const e of links) {
      const a = lookup.get(e.from), b = lookup.get(e.to);
      let ux = a.px, uy = a.py;
      // Distances to a few chords cover curved parallel connections as well.
      for (let i = 1; i <= 8; i++) {
        const t = i / 8, q = 1 - t;
        const vx = q*q*a.px + 2*q*t*e.cx + t*t*b.px, vy = q*q*a.py + 2*q*t*e.cy + t*t*b.py;
        const dx = vx - ux, dy = vy - uy;
        const at = clamp(((p.x - ux) * dx + (p.y - uy) * dy) / (dx*dx + dy*dy || 1), 0, 1);
        const distance = Math.hypot(p.x - ux - at * dx, p.y - uy - at * dy);
        if (distance < best) { best = distance; nearest = e.id; }
        ux = vx; uy = vy;
      }
    }
    return nearest;
  }
  function nodeAt(p) {
    return items.find(n => Math.hypot(p.x - n.px, p.y - n.py) <= Math.max(12, n.r + 3))?.id;
  }
  function touchGeometry() {
    const [a, b] = Array.from(pointers.values());
    if (!b) return {x: a.x, y: a.y, size: 0};
    return {x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, size: Math.max(1, Math.hypot(b.x - a.x, b.y - a.y))};
  }
  mount.addEventListener("pointerdown", e => {
    if (e.button !== 0) return;
    const p = local(e);
    if (!pointers.size) suppressClick = false;
    pointers.set(e.pointerId, p);
    gesture = {...touchGeometry(), moved: pointers.size > 1 || suppressClick};
    if (pointers.size > 1) suppressClick = true;
    mount.setPointerCapture(e.pointerId);
  });
  mount.addEventListener("pointermove", e => {
    const p = local(e);
    if (!pointers.has(e.pointerId)) {
      if (e.pointerType === "touch") return;
      const id = nodeAt(p) || edgeAt(p);
      if (hovered !== id) { hovered = id; schedule(); }
      mount.style.cursor = id ? "pointer" : "";
      return;
    }
    pointers.set(e.pointerId, p);
    const next = touchGeometry(), dx = next.x - gesture.x, dy = next.y - gesture.y;
    if (!gesture.moved && Math.hypot(dx, dy) < 4) return;
    suppressClick = true; hovered = null; didMoveCamera = true;
    mount.classList.add("gd-dragging");
    mount.style.cursor = "grabbing";
    if (next.size && gesture.size) zoomAt(next.size / gesture.size, gesture.x, gesture.y);
    x += dx; y += dy;
    gesture = {...next, moved: true}; changed();
  });
  function end(e, cancelled) {
    if (!pointers.has(e.pointerId)) return;
    const p = local(e);
    pointers.delete(e.pointerId);
    if (mount.hasPointerCapture(e.pointerId)) mount.releasePointerCapture(e.pointerId);
    if (!cancelled && !suppressClick && !pointers.size) {
      const id = nodeAt(p) || edgeAt(p);
      const now = performance.now();
      // Selecting the first host can open the side panel and move the diagram.
      if (onHostOpen && lastTap && now - lastTap.time < 450 &&
          (id === lastTap.id || Math.hypot(p.x - lastTap.x, p.y - lastTap.y) < 10)) {
        onHostOpen(lastTap.id);
        lastTap = null;
      } else {
        lastTap = lookup.get(id)?.kind === "host" ? {...p, id, time: now} : null;
        choose(id);
      }
    } else if (suppressClick) { lastTap = null; onCameraChange?.(); }
    if (pointers.size) { gesture = {...touchGeometry(), moved: true}; return; }
    gesture = null; mount.classList.remove("gd-dragging"); mount.style.cursor = "";
  }
  mount.addEventListener("pointerup", e => end(e, false));
  mount.addEventListener("pointercancel", e => end(e, true));
  mount.addEventListener("pointerleave", () => { hovered = null; schedule(); });
  mount.addEventListener("wheel", e => {
    e.preventDefault();
    const p = local(e), delta = e.deltaY * (e.deltaMode === 1 ? 15 : e.deltaMode === 2 ? height : 1);
    zoomAt(Math.exp(-clamp(delta, -300, 300) * .0022), p.x, p.y);
    onCameraChange?.();
  }, {passive: false});
  mount.addEventListener("keydown", e => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === "+" || e.key === "=") zoomAt(1.25, width / 2, height / 2);
    else if (e.key === "-") zoomAt(.8, width / 2, height / 2);
    else if (e.key === "Home") fit();
    else if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)) {
      const step = e.shiftKey ? 100 : 40;
      x += e.key === "ArrowLeft" ? step : e.key === "ArrowRight" ? -step : 0;
      y += e.key === "ArrowUp" ? step : e.key === "ArrowDown" ? -step : 0;
      didMoveCamera = true; changed();
    } else return;
    onCameraChange?.();
    e.preventDefault();
  });
  new ResizeObserver(() => {
    if (!mount.clientWidth || !mount.clientHeight) return;
    const oldW = width, oldH = height;
    measure();
    if (oldW === width && oldH === height) return;
    if (!didMoveCamera) { layout(); fit(); }
    else { x += (width - oldW) / 2; y += (height - oldH) / 2; changed(); }
  }).observe(mount);
  return {
    render, fit, center, getCamera, restoreCamera,
    select(id) { selected = id; schedule(); },
    mark(pinnedIds, recentIds) { pins = pinnedIds; recent = recentIds; schedule(); },
    zoom(factor) { zoomAt(factor, width / 2, height / 2); },
  };
}
