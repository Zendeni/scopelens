// Project already-scoped observations into entities and source-backed relationships.
function buildEvidenceGraph(observations) {
  const nodes = new Map();
  const edges = new Map();
  const hosts = new Map();
  const supported = new Set(["target", "host", "service", "web", "event", "note"]);
  const noteRelations = new Map([
    ["network", "member of"], ["user", "recorded account"], ["os", "recorded OS"],
    ["application", "recorded software"], ["device", "recorded device"],
    ["configuration", "recorded setting"],
  ]);
  const eventRelations = new Map([
    [4624, "logon recorded"], [4697, "service installed"], [6416, "device recognized"],
  ]);
  const localAuthorities = new Set([".", "localhost", "builtin", "nt authority", "nt service",
    "iis apppool", "window manager", "font driver host", "workgroup"]);

  function node(kind, key, label, record) {
    const id = JSON.stringify([kind, ...key]);
    if (!nodes.has(id)) nodes.set(id, {id, kind, label, records: new Set()});
    const item = nodes.get(id);
    item.records.add(record);
    return item;
  }

  function connect(from, to, relation, record) {
    const id = JSON.stringify([from.id, to.id, relation]);
    if (!edges.has(id)) edges.set(id, {id, from: from.id, to: to.id, relation, records: new Set()});
    edges.get(id).records.add(record);
  }

  // Only observations that independently passed host scope can create host nodes.
  for (const obs of observations) {
    if (!obs || !supported.has(obs.kind) || !obs.asset || obs.asset === "unattributed") continue;
    hosts.set(obs.asset, node("host", [obs.asset], obs.asset, obs));
  }

  const hostNames = new Map();
  for (const [asset, host] of hosts) {
    const names = new Set([asset.toLowerCase(), asset.toLowerCase().split(".")[0]]);
    for (const obs of host.records) {
      if (obs.kind !== "target" && obs.kind !== "host") continue;
      const {ip, host: name} = obs.data || {};
      if (!ip || !name || typeof name !== "string") continue;
      const normalized = name.toLowerCase().replace(/\.$/, "");
      if (asset !== ip && asset !== normalized) continue;
      names.add(normalized);
      names.add(normalized.split(".")[0]);
      const addressHost = hosts.get(ip);
      const namedHost = hosts.get(normalized);
      if (addressHost && namedHost && namedHost !== addressHost) {
        connect(addressHost, namedHost, "reported name", obs);
      }
    }
    hostNames.set(asset, names);
  }

  function noteKey(kind, value, asset) {
    if (kind === "application" || kind === "network") return [value];
    if (kind === "user") {
      const qualified = /^([^\\]+)\\([^\\]+)$/.exec(value);
      if (qualified) {
        const authority = qualified[1].toLowerCase();
        if (!localAuthorities.has(authority) && !hostNames.get(asset).has(authority)) return [value];
      }
    }
    return [asset, value];
  }

  for (const [asset, host] of hosts) {
    for (const obs of host.records) {
      const data = obs.data || {};
      if (obs.kind === "service" && data.port && data.protocol) {
        // All fingerprints for the same transport and port describe one service.
        const label = data.port + "/" + data.protocol;
        const service = node("service", [asset, data.protocol, data.port], label, obs);
        connect(host, service, "service observed", obs);
        if (data.product) {
          const app = node("application", [data.product], data.product, obs);
          connect(service, app, "identified as", obs);
        }
      } else if (obs.kind === "web" && data.url) {
        const web = node("web", [asset, data.url], data.url, obs);
        connect(host, web, "web endpoint", obs);
        for (const tech of Array.isArray(data.technologies) ? data.technologies : []) {
          if (typeof tech !== "string" || !tech) continue;
          connect(web, node("application", [tech], tech, obs), "reported technology", obs);
        }
        if (data.headers && Object.keys(data.headers).length) {
          const config = node("configuration", [asset, data.url, "headers"], "HTTP headers", obs);
          connect(web, config, "response headers", obs);
        }
      } else if ((obs.kind === "event" || obs.kind === "note") && noteRelations.has(data.category) &&
                 typeof data.value === "string" && data.value) {
        const entity = node(data.category, noteKey(data.category, data.value, asset), data.value, obs);
        const relation = (obs.kind === "event" && eventRelations.get(data.event_id)) || noteRelations.get(data.category);
        connect(host, entity, relation, obs);
      }
    }
  }

  function finish(items) {
    return Array.from(items.values(), item => ({...item, records: Array.from(item.records)}));
  }
  return {nodes: finish(nodes), edges: finish(edges)};
}
