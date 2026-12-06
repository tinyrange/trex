// Virtual Lab Editor — vanilla client for the /api lab contract.
"use strict";

(() => {
const $ = (sel, root = document) => root.querySelector(sel);
const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k === "html") n.innerHTML = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(n.dataset, v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  return n;
};
// A refresh must not wipe text the user is selecting: while a selection
// lies inside a container, its periodic re-render waits.
const holdsSelection = (node) => {
  const sel = window.getSelection?.();
  return !!sel && !sel.isCollapsed && sel.rangeCount > 0 && node.contains(sel.getRangeAt(0).commonAncestorContainer);
};
const fill = (parent, ...kids) => {
  if (holdsSelection(parent)) return;
  parent.replaceChildren(...kids.flat().filter((k) => k != null && k !== false));
};
const appendAll = (parent, ...kids) => parent.append(...kids.flat().filter((k) => k != null && k !== false));
const clone = (v) => (v == null ? v : JSON.parse(JSON.stringify(v)));
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const NODE_W = 176, NODE_H = 48;
const DRAFT_KEY = "tinyrangex.lab.draft", UI_KEY = "tinyrangex.lab.ui";

// ---------------------------------------------------------------- API
async function api(method, path, body) {
  const opts = { method, headers: {}, cache: "no-store" };
  if (method !== "GET") opts.headers["X-TinyRangeX"] = "lab";
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  if (!res.ok) {
    const text = (await res.text().catch(() => "")).trim();
    throw new Error(text || `${method} ${path}: ${res.status} ${res.statusText}`);
  }
  const ct = res.headers.get("Content-Type") || "";
  return ct.includes("json") ? res.json() : res.text();
}

// ---------------------------------------------------------------- state
const S = {
  catalog: { recipes: [], templates: [] },
  recipes: new Map(),
  draft: emptyDefinition(),
  saved: null,          // last definition the server reported as saved
  applied: null,        // definition currently applied, if any
  view: null,           // last GET /api/lab response
  sel: { nodes: new Set(), link: -1 },
  tool: "select",
  cam: { x: 0, y: 0, k: 1 },
  undo: [], redo: [],
  connecting: null,     // {node, port}
  polling: false,
  ui: { view: "machines", filter: "" },
  chain: null,          // machines to start once the current stop finishes
  fitPending: false,
};

function emptyDefinition() { return { version: 1, name: "Untitled lab", nodes: [], links: [] }; }

function normalizeDefinition(d) {
  const def = d && typeof d === "object" ? clone(d) : {};
  const normalized = {
    version: 1,
    name: typeof def.name === "string" && def.name ? def.name : "Untitled lab",
    nodes: Array.isArray(def.nodes) ? def.nodes.filter((n) => n && n.id).map((n) => {
      const server = S.catalog.recipes.find((r) => r.legacyController && r.legacyController === n.recipe)?.id;
      const config = n.config && typeof n.config === "object" ? n.config : {};
      if (n.recipe === "web-server") delete config.memoryMiB;
      return {
        id: String(n.id), name: String(n.name ?? n.id), recipe: server || String(n.recipe ?? ""),
        x: Number.isFinite(+n.x) ? +n.x : 0, y: Number.isFinite(+n.y) ? +n.y : 0,
        config: normalizeNodeConfig(server ? { ...config, role: "domain-controller" } : config),
        media: n.media && typeof n.media === "object" ? n.media : {},
        ...(exposedPorts(n.expose).length ? { expose: exposedPorts(n.expose) } : {}),
      };
    }) : [],
    links: Array.isArray(def.links) ? def.links.filter((l) => l && l.a && l.b).map((l) => ({
      a: { node: String(l.a.node), port: String(l.a.port) },
      b: { node: String(l.b.node), port: String(l.b.port) },
    })) : [],
  };
  const switches = new Map(normalized.nodes.filter((n) => n.recipe === "switch").map((n) => [n.id, new Set()]));
  const ends = normalized.links.flatMap((l) => [l.a, l.b]);
  for (const end of ends) if (end.port !== "lan") switches.get(end.node)?.add(end.port);
  for (const end of ends) {
    const used = switches.get(end.node);
    if (!used || end.port !== "lan") continue;
    for (let number = 1; number < 64; number++) {
      const port = `port${number}`;
      if (used.has(port)) continue;
      end.port = port;
      used.add(port);
      break;
    }
  }
  return normalized;
}
// Guest TCP ports published on the lab host: unique, in range, ascending.
function exposedPorts(value) {
  return [...new Set((Array.isArray(value) ? value : []).map(Number).filter((p) => Number.isInteger(p) && p > 0 && p < 65536))].sort((a, b) => a - b);
}
function softwareSelection(value) {
  if (typeof value === "string") return value ? [value] : [];
  return Array.isArray(value) ? [...new Set(value)].sort() : [];
}
function normalizeNodeConfig(config) {
  if (Object.hasOwn(config, "software")) {
    const selected = softwareSelection(config.software);
    if (selected.length) config.software = selected; else delete config.software;
  }
  return config;
}
function orderedRecord(record) {
  return Object.fromEntries(Object.entries(record || {}).sort(([a], [b]) => a.localeCompare(b)));
}
const defKey = (d) => JSON.stringify(normalizeDefinition(d), (key, value) =>
  key === "config" || key === "media" ? orderedRecord(value) : value);
const isDirty = () => !S.saved || defKey(S.draft) !== defKey(S.saved);
const nodeById = (id, def = S.draft) => def.nodes.find((n) => n.id === id);
const recipeOf = (node) => S.recipes.get(node.recipe);

function mutate(fn, { history = true } = {}) {
  if (history) {
    S.undo.push(JSON.stringify(S.draft));
    if (S.undo.length > 150) S.undo.shift();
    S.redo.length = 0;
  }
  fn(S.draft);
  draftChanged();
}
function draftChanged() {
  storeDraft();
  renderAll();
}
function storeDraft() {
  const def = clone(S.draft);
  for (const node of def.nodes) {
    for (const field of recipeOf(node)?.fields || []) {
      if (field.kind !== "password" || typeof node.config[field.key] !== "object") continue;
      const previous = S.saved?.nodes.find((n) => n.id === node.id && n.recipe === node.recipe)?.config[field.key];
      if (typeof previous === "string") node.config[field.key] = previous;
      else delete node.config[field.key];
    }
  }
  try { localStorage.setItem(DRAFT_KEY, JSON.stringify(def)); } catch (_) {}
}
function undo() {
  if (!S.undo.length) return;
  S.redo.push(JSON.stringify(S.draft));
  S.draft = JSON.parse(S.undo.pop());
  pruneSelection(); draftChanged();
}
function redo() {
  if (!S.redo.length) return;
  S.undo.push(JSON.stringify(S.draft));
  S.draft = JSON.parse(S.redo.pop());
  pruneSelection(); draftChanged();
}
function replaceDraft(def, { history = true } = {}) {
  mutate((d) => { const n = normalizeDefinition(def); d.version = 1; d.name = n.name; d.nodes = n.nodes; d.links = n.links; }, { history });
  pruneSelection();
}
function pruneSelection() {
  for (const id of [...S.sel.nodes]) if (!nodeById(id)) S.sel.nodes.delete(id);
  if (S.sel.link >= S.draft.links.length) S.sel.link = -1;
}

// ---------------------------------------------------------------- icons
const ICONS = {
  windows: '<svg viewBox="0 0 24 24"><path d="M3 5.5l7.5-1v7H3zM12 4.3L21 3v8.5h-9zM3 12.5h7.5v7L3 18.5zM12 12.5h9V21l-9-1.3z"/></svg>',
  linux: '<svg viewBox="0 0 24 24"><path d="M8 8a4 4 0 1 1 8 0c0 2 1 3 2 5l1 2a4 4 0 0 1-2 5H7a4 4 0 0 1-2-5l1-2c1-2 2-3 2-5Z"/><path d="m10 9 2 1 2-1m-5 3c-1 1-2 3-2 5m8-5c1 1 2 3 2 5m-8 3-2 1H4m11-1 2 1h3"/><path d="M10 7h.1m3.8 0h.1"/></svg>',
  dos: '<svg viewBox="0 0 24 24"><path d="M4 7l5 5-5 5M12 18h8"/></svg>',
  bsd: '<svg viewBox="0 0 24 24"><ellipse cx="12" cy="12" rx="9" ry="5.5"/><path d="M8 12h8"/></svg>',
  mac: '<svg viewBox="0 0 24 24"><path d="M12 7c-1-1-2.5-1.5-4-1-2.5.8-3.5 4-2.5 7.5S8.5 20 10 20c1 0 1.300-.5 2-.5s1 .5 2 .5c1.500 0 3.500-3 4.500-6.500.5-1.800-.5-3-1.500-3.500C15.500 5.500 13.500 6 12 7z"/><path d="M12 7c0-2 1-3.500 3-4"/></svg>',
  ibm: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9h10M7 12h10M7 15h6"/></svg>',
  switch: '<svg viewBox="0 0 24 24"><rect x="3" y="7" width="18" height="10" rx="2"/><circle cx="8" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="16" cy="12" r="1.3"/></svg>',
  router: '<svg viewBox="0 0 24 24"><circle cx="6" cy="18" r="2.2"/><circle cx="18" cy="18" r="2.2"/><circle cx="12" cy="6" r="2.2"/><path d="M11 8l-4 8M13 8l4 8M8 18h8"/></svg>',
  network: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8" stroke-dasharray="3 3"/></svg>',
  nat: '<svg viewBox="0 0 24 24"><path d="M7 18a5 5 0 010-10 6 6 0 0111.5 1.5A4.3 4.3 0 0118 18z"/></svg>',
  internet: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.500 3 14.500 0 18M12 3c-3 3.500-3 14.500 0 18"/></svg>',
  server: '<svg viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/><path d="M8 7.5h.01M8 16.5h.01"/></svg>',
  file: '<svg viewBox="0 0 24 24"><path d="M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2z"/></svg>',
  log: '<svg viewBox="0 0 24 24"><path d="M6 3h9l4 4v14H6z"/><path d="M15 3v4h4M9 11h7M9 14h7M9 17h5"/></svg>',
  web: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M6.5 6.5h.01M9 6.5h.01"/></svg>',
  monitor: '<svg viewBox="0 0 24 24"><path d="M3 12h4l3-7 4 14 3-7h4"/></svg>',
  lab: '<svg viewBox="0 0 24 24"><path d="M9 3h6M10 3v6l-5 9a2 2 0 001.700 3h10.600a2 2 0 001.700-3l-5-9V3"/></svg>',
  box: '<svg viewBox="0 0 24 24"><rect x="4" y="4" width="7" height="7" rx="1.500"/><rect x="13" y="4" width="7" height="7" rx="1.500"/><rect x="4" y="13" width="7" height="7" rx="1.500"/><rect x="13" y="13" width="7" height="7" rx="1.500"/></svg>',
  gear: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.200 4.200l2.100 2.100M17.700 17.700l2.100 2.100M2 12h3M19 12h3M4.200 19.800l2.100-2.100M17.700 6.300l2.100-2.100"/></svg>',
  term: '<svg viewBox="0 0 24 24"><path d="M4 7l5 5-5 5M12 18h8"/></svg>',
  screen: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
  play: '<svg viewBox="0 0 24 24"><path d="M7 4l13 8-13 8z"/></svg>',
  chev: '<svg class="chev" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></svg>',
  back: '<svg viewBox="0 0 24 24"><path d="M19 12H5M11 6l-6 6 6 6"/></svg>',
  forward: '<svg viewBox="0 0 24 24"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
  reload: '<svg viewBox="0 0 24 24"><path d="M20 11a8 8 0 10-2.300 5.700M20 4v7h-7"/></svg>',
  fullscreen: '<svg viewBox="0 0 24 24"><path d="M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5"/></svg>',
  exitFullscreen: '<svg viewBox="0 0 24 24"><path d="M9 4v5H4M20 9h-5V4M15 20v-5h5M4 15h5v5"/></svg>',
};
const ICON_RULES = [
  [/switch|hub|bridge/, "switch"], [/router|gateway(?!.*nat)/, "router"], [/nat/, "nat"],
  [/internet|wan/, "internet"], [/isolated|network|lan|segment/, "network"],
  [/win(dows)?|nt\d|xp|vista/, "windows"], [/dos|legacy|cp\/?m/, "dos"],
  [/mac|apple|darwin/, "mac"], [/bsd|unix|irix|solaris|aix|hp-?ux/, "bsd"],
  [/linux|debian|ubuntu|fedora|alpine|arch|centos|redhat|suse/, "linux"],
  [/ibm|as\/?400|mainframe|z\/?os|390|power/, "ibm"],
  [/file|share|nfs|smb/, "file"], [/dns|dhcp|server|domain|controller/, "server"],
  [/web|http/, "web"], [/monitor|capture/, "monitor"],
];
function iconFor(r) {
  if (!r) return ICONS.box;
  const text = `${r.id} ${r.title} ${r.family}`.toLowerCase();
  for (const [re, key] of ICON_RULES) if (re.test(text)) return ICONS[key];
  return ICONS.box;
}

// ---------------------------------------------------------------- operating-system identity
// Machines are identified by the system they run. Everything here is derived
// from a recipe's group, family and title, so new catalog entries need no
// editor change: a rule gives a lineage its place and colour, and anything
// unrecognised sorts after the known lineages with a colour of its own.
// Each rule: pattern, sort position, badge colour, and the section the picker files the group under.
const LINEAGES = [
  [/ms-?dos|\bdos\b|cp\/?m/i, 10, "#9aa4b2", "DOS"],
  [/windows\s*[123]\b|win16|windows for workgroups/i, 20, "#4fc1b0", "Windows"],
  [/windows\s*(9[x\d]|me\b|millennium|nashville)/i, 30, "#5aa9f0", "Windows"],
  [/\bnt\s*3/i, 40, "#7c8cf8", "Windows"], [/\bnt\s*4/i, 41, "#a78bfa", "Windows"], [/windows\s*2000/i, 42, "#d08cf0", "Windows"],
  [/windows\s*xp|server\s*2003/i, 43, "#8fce5a", "Windows"], [/vista|windows\s*7\b|server\s*2008/i, 44, "#4fd1c5", "Windows"],
  [/windows\s*(8|10|11)\b/i, 46, "#38bdf8", "Windows"], [/windows\s*server/i, 48, "#94a3b8", "Windows"],
  [/reactos/i, 49.5, "#f0a35e", "Windows"], [/windows/i, 49, "#a78bfa", "Windows"],
  [/mac\s?os|os\s?x\b|macintosh|apple|nextstep|darwin/i, 55, "#c9d1d9", "Apple"],
  [/mainframe|z\/os|z\/vm|\bmvs\b|vm\/370|s\/?3[679]0|esa\/390/i, 50, "#6ea8fe", "IBM"],
  [/ibm\s*i\b|as\/?400|os\/400|i5\/os/i, 51, "#56d4dd", "IBM"], [/\baix\b/i, 52, "#7ee0a8", "IBM"], [/os\/2|warp/i, 53, "#f0883e", "IBM"],
  [/linux/i, 60, "#e3b341", "Linux"],
  [/bsd/i, 65, "#f47067", "Unix"], [/\bsun\b|sunos|solaris/i, 70, "#f2a65a", "Unix"], [/helios|illumos/i, 71, "#f7768e", "Unix"],
  [/sgi|irix/i, 72, "#e879b9", "Unix"], [/hp-?ux|ultrix|tru64|unix/i, 73, "#d4a5ff", "Unix"],
  [/vms|\bvax\b|\bdec\b/i, 75, "#c084fc", "DEC"], [/\bibm\b/i, 54, "#6ea8fe", "IBM"],
  [/network/i, 90, "#7d8794", "Lab"], [/service|infrastructure/i, 91, "#7d8794", "Lab"],
];
const lineageCache = new Map();
function lineage(r) {
  if (!r) return { rank: 80, color: "#9aa4b2", section: "Other" };
  let hit = lineageCache.get(r.id);
  if (hit) return hit;
  for (const text of [r.group || "", r.family || "", r.title || ""]) {
    const rule = text && LINEAGES.find(([re]) => re.test(text));
    if (rule) { hit = { rank: rule[1], color: rule[2], section: rule[3] }; break; }
  }
  if (!hit) {
    // A lineage the rules do not know: after the known ones, under its own family, in a stable colour.
    let h = 0;
    for (const ch of r.family || r.group || r.id) h = (h * 31 + ch.charCodeAt(0)) % 360;
    hit = { rank: 80, color: `hsl(${h} 42% 68%)`, section: r.family || r.group || "Other" };
  }
  lineageCache.set(r.id, hit);
  return hit;
}
const isInfra = (r) => !!r && (r.family === "Infrastructure" || lineage(r).rank >= 90);
const ID_BADGES = [[/^switch$/, "SW"], [/^router$/, "RTR"], [/^web-server$/, "WEB"]];
const TITLE_BADGES = [
  [/ms-?dos/i, "DOS"], [/workgroups/i, "WfW"], [/windows nt\s*(\d)/i, (m) => `NT${m[1]}`],
  [/windows\s*(95|98)/i, (m) => m[1]], [/windows\s*(me\b|millennium)/i, "ME"], [/windows\s*2000/i, "2K"], [/windows\s*xp/i, "XP"],
  [/windows\s*vista/i, "VIS"], [/server\s*(\d{4})/i, (m) => `S${m[1].slice(2)}`],
  [/windows\s*(\d+)/i, (m) => `W${m[1]}`], [/windows\s+(\w+)/i, (m) => m[1].slice(0, 3).toUpperCase()],
  [/reactos/i, "ROS"], [/os\/2/i, "OS2"], [/z\/os/i, "zOS"], [/z\/vm/i, "zVM"], [/vm\/370/i, "VM"], [/\bmvs\b/i, "MVS"],
  [/ibm\s*i\b|i5\/os|os\/400/i, "IBMi"], [/sunos/i, "SUN"], [/helios/i, "HEL"], [/solaris/i, "SOL"], [/mac\s?os/i, "MAC"],
  [/(free|net|open|dragonfly)bsd/i, (m) => `${m[1][0].toUpperCase()}BSD`], [/vms/i, "VMS"], [/irix/i, "IRIX"],
];
function osBadge(r) {
  if (!r) return { code: "?", color: "#9aa4b2" };
  const { color } = lineage(r);
  for (const [re, code] of ID_BADGES) if (re.test(r.id)) return { code, color };
  for (const [re, code] of TITLE_BADGES) {
    const m = re.exec(r.title || "");
    if (m) return { code: typeof code === "function" ? code(m) : code, color };
  }
  // First word of the title: "Alpine Linux 3.22" is ALP, "AIX 4.1.5" is AIX.
  const word = String(r.title || r.id).split(/[^A-Za-z0-9]+/).find((w) => /[A-Za-z]/.test(w)) || r.id || "?";
  return { code: word.slice(0, word.length === 4 ? 4 : 3).toUpperCase(), color };
}
// Evidence that a system has worked inside the lab, when its recipe records some.
const PROVEN_ICON = '<svg viewBox="0 0 24 24"><path d="M12 2.5l2.4 1.9 3-.4 1.200 2.800 2.800 1.200-.4 3 1.900 2.400-1.900 2.400.4 3-2.800 1.200-1.200 2.800-3-.4L12 22.500l-2.400-1.900-3 .4-1.200-2.800-2.800-1.200.4-3L1.100 12 3 9.600l-.4-3 2.800-1.200 1.200-2.800 3 .4z"/><path d="M8.300 12.200l2.500 2.500 4.900-5.200"/></svg>';
function provenEl(r) {
  if (!r?.verified) return null;
  return el("span", { class: "proven", role: "img", "aria-label": `Proven in the lab: ${r.verified}`, title: `Proven in the lab\n${r.verified}`, html: PROVEN_ICON });
}
function badgeEl(r, extra = "") {
  const b = osBadge(r);
  return el("span", { class: `os-badge ${extra}`, style: `--tone:${b.color}`, "aria-hidden": "true", text: b.code });
}
function formatRAM(mib) {
  if (!Number.isFinite(+mib) || +mib <= 0) return "";
  return +mib >= 1024 ? `${+(+mib / 1024).toFixed(1)}G` : `${+mib}M`;
}
// Facts that tell one system from another before it is added.
function recipeFacts(r) {
  const field = (key) => (r.fields || []).find((f) => f.key === key);
  const slots = (r.media || []).filter((m) => mediaVisible(m, r, {}));
  const software = field("software");
  return {
    ram: formatRAM(field("memoryMiB")?.default),
    net: (r.ports || []).length > 0,
    slots, bound: slots.filter((m) => m.default).length,
    apps: software?.options?.length || 0,
    packages: (r.fields || []).some((f) => f.kind === "alpine-packages"),
    controller: (field("role")?.options || []).some((o) => o.value === "domain-controller"),
    member: !!field("domain"),
    blocked: r.blocked ? (typeof r.blocked === "string" ? r.blocked : "Unavailable on this host") : "",
  };
}
// Catalog grouped as the recipes declare, ordered by lineage, then by each group's earliest release.
function catalogGroups(filter = () => true) {
  const groups = new Map();
  for (const r of S.catalog.recipes) {
    if (!filter(r)) continue;
    const name = r.group || r.family || "Other";
    const l = lineage(r);
    if (!groups.has(name)) groups.set(name, { name, rank: l.rank, color: l.color, section: l.section, year: Infinity, items: [] });
    const g = groups.get(name);
    g.items.push(r);
    g.year = Math.min(g.year, releaseYear(r) ?? Infinity);
  }
  const out = [...groups.values()].sort((a, b) => a.rank - b.rank || a.year - b.year || natural(a.name, b.name));
  for (const g of out) g.items = orderReleases(g.items);
  return out;
}
// Groups under their sections ("Windows", "IBM", "Unix"), sections in the order of their first group.
function catalogSections(groups) {
  const sections = [];
  for (const g of groups) {
    let sec = sections.find((x) => x.name === g.section);
    if (!sec) sections.push(sec = { name: g.section, groups: [] });
    sec.groups.push(g);
  }
  return sections;
}
// A group's name inside its section: "Windows NT 4.0" under Windows reads "NT 4.0".
function shortGroupName(g) {
  const short = g.name.replace(new RegExp(`^${g.section.replace(/[^\w ]/g, "")}\\s+`, "i"), "");
  return short.length >= 3 && short !== g.name ? short : g.name;
}
const versionOf = (title) => /^(\D*?)(\d+(?:\.\d+)*)/.exec(title || "");
function compareVersions(a, b) {
  const x = a.split(".").map(Number), y = b.split(".").map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? -1) !== (y[i] ?? -1)) return (x[i] ?? -1) - (y[i] ?? -1);
  return 0;
}
// One product line ("MS-DOS 3.30" … "MS-DOS 6.22") sorts by version, with the year breaking ties.
// A mixed group sorts by year when every entry is dated, and by title otherwise.
function orderReleases(items) {
  const rows = items.map((r, i) => ({ r, i, v: versionOf(r.title), y: releaseYear(r) }));
  if (items.length > 1 && rows.every((x) => x.v && x.v[1] === rows[0].v[1])) {
    return rows.sort((a, b) => compareVersions(a.v[2], b.v[2]) || (a.y ?? Infinity) - (b.y ?? Infinity) || a.i - b.i).map((x) => x.r);
  }
  if (rows.every((x) => x.y !== null)) return rows.sort((a, b) => a.y - b.y || a.i - b.i).map((x) => x.r);
  return rows.sort((a, b) => natural(a.r.title, b.r.title)).map((x) => x.r);
}

// ---------------------------------------------------------------- toasts / status / modal
function toast(msg, kind = "") {
  const t = el("div", { class: `toast ${kind}`, text: msg });
  $("#toasts").append(t);
  setTimeout(() => t.remove(), kind === "err" ? 8000 : 3500);
}
function setStatus(msg) { $("#status").textContent = msg || ""; }

// modal shows one dialog at a time and resolves with the value it closed with.
// `sticky` keeps a click on the backdrop from closing a dialog that holds
// work in progress; `closeButton` adds a close control beside the title.
function modal({ title, body, buttons = [], wide = false, sticky = false, closeButton = false }) {
  return new Promise((resolve) => {
    const back = $("#modal-back"), box = $("#modal");
    if (box._close) box._close(undefined); // a dialog still open gives way and is told so
    const opener = document.activeElement;
    box.classList.toggle("wide", wide);
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-modal", "true");
    box.setAttribute("aria-labelledby", "modal-title");
    box.replaceChildren(
      el("div", { class: "m-head" }, el("h2", { id: "modal-title", text: title }),
        closeButton ? el("button", { class: "icon-btn small m-close", type: "button", "aria-label": "Close", title: "Close (Esc)", text: "✕", onclick: () => close(undefined) }) : null),
      el("div", { class: "m-body" }, body),
      ...(buttons.length ? [el("div", { class: "m-foot" }, buttons.map((b) => el("button", {
        class: `btn ${b.primary ? "primary" : ""} ${b.danger ? "danger" : ""}`, text: b.label, disabled: !!b.disabled,
        onclick: b.onclick || (() => close(b.value)),
      })))] : []));
    back.hidden = false;
    const onKey = (e) => {
      if (e.key === "Escape") { e.stopPropagation(); close(undefined); return; }
      if (e.key !== "Tab") return;
      // Keep the focus inside the dialog.
      const stops = [...box.querySelectorAll("button, input, select, textarea, [tabindex]")]
        .filter((n) => !n.disabled && n.tabIndex >= 0 && n.getClientRects().length);
      if (!stops.length) { e.preventDefault(); return; }
      const first = stops[0], last = stops[stops.length - 1], at = document.activeElement;
      if (!box.contains(at) || (e.shiftKey ? at === first : at === last)) { e.preventDefault(); (e.shiftKey ? last : first).focus(); }
    };
    let open = true;
    function close(v) {
      if (!open) return;
      open = false;
      back.hidden = true; box.replaceChildren(); box._close = null; document.removeEventListener("keydown", onKey, true);
      if (opener?.isConnected) opener.focus?.({ preventScroll: true });
      resolve(v);
    }
    back.onclick = (e) => { if (e.target === back && !sticky) close(undefined); };
    document.addEventListener("keydown", onKey, true);
    box._close = close;
    (box.querySelector(".m-foot .btn.primary:not(:disabled)") || box.querySelector(".m-foot .btn"))?.focus();
  });
}
function closeModal(v) { const box = $("#modal"); if (box._close) box._close(v); }

const releaseYear = (recipe) => (Number.isInteger(recipe?.releaseYear) && recipe.releaseYear > 0 ? recipe.releaseYear : null);
// Order dated recipes oldest first within the slots they already occupy, so
// undated entries and equal years keep their catalog placement.
function sortByReleaseYear(items) {
  const slots = [];
  items.forEach((r, i) => { if (releaseYear(r) !== null) slots.push(i); });
  const dated = slots.map((i) => items[i]).sort((a, b) => releaseYear(a) - releaseYear(b));
  const out = items.slice();
  slots.forEach((i, k) => { out[i] = dated[k]; });
  return out;
}

async function useTemplate(t) {
  let mode = "replace";
  if (S.draft.nodes.length) {
    mode = await modal({
      title: `Use template “${t.title}”`,
      body: el("div", { text: "The draft already has machines. Replace it with this template, or add the template's machines beside the existing ones?" }),
      buttons: [{ label: "Cancel", value: undefined }, { label: "Add beside", value: "merge" }, { label: "Replace draft", value: "replace", primary: true }],
    });
    if (!mode) return;
  }
  const tdef = normalizeDefinition(t.definition);
  if (mode === "replace") {
    replaceDraft(tdef);
    S.sel.nodes.clear();
    fitView();
  } else {
    const bb = bbox(S.draft.nodes), tb = bbox(tdef.nodes);
    const dx = bb ? bb.x2 + 120 - (tb ? tb.x1 : 0) : 0, dy = bb && tb ? bb.y1 - tb.y1 : 0;
    const remap = new Map();
    mutate((d) => {
      for (const n of tdef.nodes) {
        const id = uniqueId(n.id, d, remap);
        remap.set(n.id, id);
        d.nodes.push({ ...n, id, x: n.x + dx, y: n.y + dy });
      }
      for (const l of tdef.links) d.links.push({ a: { node: remap.get(l.a.node), port: l.a.port }, b: { node: remap.get(l.b.node), port: l.b.port } });
      for (const n of d.nodes) if (remap.has(n.id) && typeof n.config?.domain === "string" && remap.has(n.config.domain)) n.config.domain = remap.get(n.config.domain);
    });
    S.sel.nodes = new Set(remap.values());
    renderAll();
  }
  toast(`Template “${t.title}” loaded into the draft.`);
}

// ---------------------------------------------------------------- node creation
function slug(s) { return String(s).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "node"; }
function uniqueId(base, def = S.draft, extra = new Map()) {
  const b = slug(base);
  const taken = new Set([...def.nodes.map((n) => n.id), ...extra.values()]);
  if (!taken.has(b)) return b;
  for (let i = 2; ; i++) if (!taken.has(`${b}-${i}`)) return `${b}-${i}`;
}
function uniqueName(base, def = S.draft) {
  const taken = new Set(def.nodes.map((n) => n.name));
  if (!taken.has(base)) return base;
  for (let i = 2; ; i++) if (!taken.has(`${base} ${i}`)) return `${base} ${i}`;
}
function makeNode(recipeId, config = {}, def = S.draft) {
  const r = S.recipes.get(recipeId);
  if (!r) return null;
  if (r.blocked) { toast(`${r.title} is unavailable: ${typeof r.blocked === "string" ? r.blocked : "blocked"}`, "err"); return null; }
  const node = { id: uniqueId(r.id, def), name: uniqueName(r.title, def), recipe: r.id, x: 0, y: 0, config: {}, media: {} };
  for (const f of r.fields || []) if (f.default !== undefined && f.key !== "software") node.config[f.key] = clone(f.default);
  Object.assign(node.config, config);
  if (recipeId === "vax-vms55") {
    // Cluster members need distinct SCS IDs and node names.
    const members = def.nodes.filter((n) => n.recipe === recipeId);
    const ids = new Set(members.map((n) => n.config?.scsID ?? 1025));
    const names = new Set(members.map((n) => n.config?.member ?? "VAXA"));
    let scs = 1025;
    while (ids.has(scs) || names.has(`V${scs}`)) scs++;
    node.config.scsID = scs;
    node.name = node.config.member = `V${scs}`;
  }
  return node;
}
// A new VMS machine joins an existing cluster: same switch, same media, cluster boot.
function clusterPeerSwitch(node, def) {
  if (node.recipe !== "vax-vms55") return null;
  const peer = def.nodes.find((n) => n.recipe === node.recipe && n.config?.boot === "cluster");
  const link = peer && def.links.find((l) => l.a.node === peer.id || l.b.node === peer.id);
  const sw = link && nodeById(link.a.node === peer.id ? link.b.node : link.a.node, def);
  if (!sw || sw.recipe !== "switch" || !freeSwitchPort(sw, def)) return null;
  node.config.boot = "cluster";
  node.media = clone(peer.media || {});
  return sw;
}
// Topology position for a machine created outside the canvas: under its switch, or the next free cell.
function freeSlot(def, from = null) {
  const GX = NODE_W + 28, GY = NODE_H + 40;
  const taken = (x, y) => def.nodes.some((n) => x < n.x + nodeWidth(n) + 12 && x + NODE_W + 12 > n.x && y < n.y + NODE_H + 12 && y + NODE_H + 12 > n.y);
  if (from) {
    const y = from.y + NODE_H + 64;
    for (let i = 0; i < 64; i++) if (!taken(from.x + i * GX, y)) return { x: from.x + i * GX, y };
  }
  const bb = bbox(def.nodes);
  const ox = bb ? bb.x1 : 0, oy = bb ? bb.y1 : 0;
  for (let row = 0; ; row++) for (let col = 0; col < 5; col++) if (!taken(ox + col * GX, oy + row * GY)) return { x: ox + col * GX, y: oy + row * GY };
}
// Add a machine to the draft. attach: "" none, a switch ID, or "+new" for a switch of its own.
function addMachine(recipeId, { config = {}, attach = "" } = {}) {
  const node = makeNode(recipeId, config);
  if (!node) return;
  mutate((d) => {
    let sw = clusterPeerSwitch(node, d) || (attach && attach !== "+new" ? nodeById(attach, d) : null);
    if (!sw && attach === "+new") {
      sw = makeNode("switch", {}, d);
      if (sw) { Object.assign(sw, freeSlot(d)); d.nodes.push(sw); }
    }
    Object.assign(node, freeSlot(d, sw));
    d.nodes.push(node);
    const port = S.recipes.get(recipeId)?.ports?.[0]?.id;
    const free = sw && port && freeSwitchPort(sw, d);
    if (free) d.links.push({ a: { node: node.id, port }, b: { node: sw.id, port: free } });
  });
  S.fitPending = S.ui.view !== "topology";
  focusMachine(node.id);
  return nodeById(node.id);
}
function addNodeAtCenter(recipeId, config) { return addMachine(recipeId, { config }); }

function removeSelection() {
  if (S.sel.link >= 0) {
    const i = S.sel.link;
    mutate((d) => d.links.splice(i, 1));
    S.sel.link = -1; renderAll(); return;
  }
  if (!S.sel.nodes.size) return;
  const ids = new Set(S.sel.nodes);
  mutate((d) => {
    d.nodes = d.nodes.filter((n) => !ids.has(n.id));
    d.links = d.links.filter((l) => !ids.has(l.a.node) && !ids.has(l.b.node));
    for (const n of d.nodes) if (typeof n.config?.domain === "string" && ids.has(n.config.domain)) delete n.config.domain;
  });
  S.sel.nodes.clear(); renderAll();
}

// ---------------------------------------------------------------- canvas geometry
const stage = $("#stage"), world = $("#world");
function applyCam() {
  world.style.transform = `translate(${S.cam.x}px, ${S.cam.y}px) scale(${S.cam.k})`;
  stage.style.backgroundPosition = `${S.cam.x}px ${S.cam.y}px`;
  stage.style.backgroundSize = `${24 * S.cam.k}px ${24 * S.cam.k}px`;
  $("#zoom-val").textContent = `${Math.round(S.cam.k * 100)}%`;
}
function toWorld(cx, cy) {
  const r = stage.getBoundingClientRect();
  return { x: (cx - r.left - S.cam.x) / S.cam.k, y: (cy - r.top - S.cam.y) / S.cam.k };
}
function zoomAt(k, cx, cy) {
  const r = stage.getBoundingClientRect();
  const nk = clamp(k, 0.2, 3);
  const px = cx - r.left, py = cy - r.top;
  S.cam.x = px - ((px - S.cam.x) / S.cam.k) * nk;
  S.cam.y = py - ((py - S.cam.y) / S.cam.k) * nk;
  S.cam.k = nk; applyCam();
}
function bbox(nodes) {
  if (!nodes.length) return null;
  let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
  for (const n of nodes) { x1 = Math.min(x1, n.x); y1 = Math.min(y1, n.y); x2 = Math.max(x2, n.x + nodeWidth(n)); y2 = Math.max(y2, n.y + NODE_H); }
  return { x1, y1, x2, y2 };
}
function fitView() {
  const r = stage.getBoundingClientRect();
  if (!r.width || !r.height) { S.fitPending = true; return; }
  const bb = bbox(S.draft.nodes);
  if (!bb) { S.cam = { x: r.width / 2, y: r.height / 2, k: 1 }; applyCam(); return; }
  const pad = 80;
  const k = clamp(Math.min((r.width - pad * 2) / (bb.x2 - bb.x1), (r.height - pad * 2) / (bb.y2 - bb.y1)), 0.3, 1);
  S.cam = { k, x: r.width / 2 - ((bb.x1 + bb.x2) / 2) * k, y: r.height / 2 - ((bb.y1 + bb.y2) / 2) * k };
  applyCam();
}

function visiblePorts(node) {
  const ports = recipeOf(node)?.ports || [];
  if (node.recipe !== "switch") return ports;
  const used = new Set();
  for (const link of S.draft.links) {
    if (link.a.node === node.id) used.add(link.a.port);
    if (link.b.node === node.id) used.add(link.b.port);
  }
  const next = ports.find((p) => !used.has(p.id));
  return ports.filter((p) => p === next || used.has(p.id));
}
function nodeWidth(node) {
  return Math.max(NODE_W, 26 * (visiblePorts(node).length + 1));
}
function portLayout(node) {
  const ports = visiblePorts(node);
  if (node.recipe !== "switch") return ports.map((p) => ({ ...p, dx: NODE_W / 2, dy: 0, side: -1 }));
  const width = Math.max(NODE_W, 26 * (ports.length + 1));
  return ports.map((p, i) => ({ ...p, dx: width * (i + 1) / (ports.length + 1), dy: NODE_H, side: 1 }));
}
function portPos(nodeId, portId) {
  const n = nodeById(nodeId);
  if (!n) return null;
  const p = portLayout(n).find((q) => q.id === portId);
  if (!p) return { x: n.x + nodeWidth(n) / 2, y: n.y + NODE_H, side: 1, missing: true };
  return { x: n.x + p.dx, y: n.y + p.dy, side: p.side };
}
function edgePath(a, b) {
  const d = Math.max(40, Math.abs(b.y - a.y) / 2);
  return `M${a.x},${a.y} C${a.x},${a.y + a.side * d} ${b.x},${b.y + (b.side ?? -1) * d} ${b.x},${b.y}`;
}
function linkFor(nodeId, portId) {
  return S.draft.links.findIndex((l) => (l.a.node === nodeId && l.a.port === portId) || (l.b.node === nodeId && l.b.port === portId));
}

// ---------------------------------------------------------------- drift (draft vs applied)
function nodeSig(n) {
  const recipe = recipeOf(n);
  const media = recipe ? recipe.media.filter((slot) => mediaVisible(slot, recipe, n.config)).map((slot) => mediaReference(slot, n.media)) : orderedRecord(n.media);
  return JSON.stringify([n.recipe, orderedRecord(n.config), media]);
}
function linkSig(l) { const a = `${l.a.node}/${l.a.port}`, b = `${l.b.node}/${l.b.port}`; return a < b ? `${a}|${b}` : `${b}|${a}`; }
function computeDrift() {
  const ap = S.applied ? normalizeDefinition(S.applied) : null;
  const res = { nodes: new Map(), removed: [], links: 0, any: false };
  if (!ap) return res;
  const am = new Map(ap.nodes.map((n) => [n.id, n]));
  for (const n of S.draft.nodes) {
    const a = am.get(n.id);
    if (!a) res.nodes.set(n.id, "new");
    else if (nodeSig(a) !== nodeSig(n) || a.name !== n.name) res.nodes.set(n.id, "changed");
  }
  const dm = new Set(S.draft.nodes.map((n) => n.id));
  res.removed = ap.nodes.filter((n) => !dm.has(n.id));
  // A cable to a machine that is off is part of that machine being off, not a separate change.
  const al = new Set(ap.links.map(linkSig)), dl = new Set(S.draft.links.filter((l) => am.has(l.a.node) && am.has(l.b.node)).map(linkSig));
  for (const s of al) if (!dl.has(s)) res.links++;
  for (const s of dl) if (!al.has(s)) res.links++;
  res.any = res.nodes.size > 0 || res.removed.length > 0 || res.links > 0;
  return res;
}

// ---------------------------------------------------------------- machine facts
const PHASE_LABEL = {
  stopped: "off", preparing: "preparing", starting: "starting", booting: "booting",
  provisioning: "provisioning", running: "running", stopping: "stopping", failed: "failed",
};
const isLive = (id) => !!S.applied?.nodes?.some((n) => n.id === id);
const labBusy = () => S.view?.state === "applying" || S.view?.state === "stopping";
function machineState(n, drift) {
  const rt = S.view?.nodes?.[n.id];
  const live = isLive(n.id);
  const phase = rt?.phase && (live || rt.phase !== "running") ? rt.phase : "stopped";
  const tone = phase === "failed" ? "err" : phase === "running" ? "ok" : phase === "stopped" ? "off" : "busy";
  const pending = live ? drift.nodes.get(n.id) === "changed" : false;
  const busy = STARTUP.has(phase);
  return { rt, live, phase, tone, pending, busy, label: PHASE_LABEL[phase] || phase, since: phase === "stopped" ? "" : rt?.since || "",
    activity: phase === "stopped" ? "" : rt?.activity || LAST_ACTIVITY.get(n.id) || "" };
}

// ---------------------------------------------------------------- startup progress
// A machine comes up in four stages. The lab reports the phase, when it began, a message and the
// latest console line; the editor keeps the order and times of the phases it has watched.
const STARTUP = new Set(["preparing", "booting", "provisioning", "starting"]);
const STAGES = [["preparing", "Prepare", "Build the disk from its media"], ["booting", "Boot", "Start the virtual machine"],
  ["starting", "Start OS", "The operating system is coming up"], ["running", "Ready", "The machine is up"]];
const stageOf = (phase) => (phase === "preparing" ? 0 : phase === "booting" ? 1 : phase === "starting" || phase === "provisioning" ? 2 : phase === "running" ? 3 : -1);
const LAST_ACTIVITY = new Map(); // node ID → last console line seen, kept for a failed machine
function recordActivity(v) {
  const nodes = v?.nodes || {};
  for (const id of [...LAST_ACTIVITY.keys()]) if (!nodes[id] || nodes[id].phase === "preparing") LAST_ACTIVITY.delete(id);
  for (const [id, nv] of Object.entries(nodes)) if (nv.activity) LAST_ACTIVITY.set(id, nv.activity);
}
// The steps of a machine's current run, read from its log ("phase — message") and the time of each entry.
function historyOf(id) {
  const rt = S.view?.nodes?.[id];
  const steps = [];
  (rt?.log || []).forEach((entry, i) => {
    const m = /^(preparing|booting|provisioning|starting|running|stopping|stopped|failed) — (.*)$/s.exec(entry);
    if (!m) return;
    const at = Date.parse(rt.logTimes?.[i] || "");
    steps.push({ phase: m[1], message: m[2], at: Number.isFinite(at) && at > 86400000 ? at : null });
  });
  // Only the latest run: from the last time the machine began preparing.
  const start = steps.findLastIndex((x, i) => x.phase === "preparing" && steps[i - 1]?.phase !== "preparing");
  return start > 0 ? steps.slice(start) : steps;
}
function formatElapsed(ms) {
  const t = Math.max(0, Math.floor(ms / 1000));
  if (t < 60) return `${t}s`;
  const m = Math.floor(t / 60) % 60, sec = String(t % 60).padStart(2, "0"), h = Math.floor(t / 3600);
  return h ? `${h}:${String(m).padStart(2, "0")}:${sec}` : `${m}:${sec}`;
}
// Elapsed time since an instant; one timer keeps every such element current between polls.
function elapsedEl(since, cls = "") {
  const at = Date.parse(since);
  if (!since || !Number.isFinite(at)) return null;
  return el("span", { class: `elapsed ${cls}`, dataset: { since: String(at) }, title: `Since ${new Date(at).toLocaleTimeString()}`, text: formatElapsed(Date.now() - at) });
}
setInterval(() => {
  if (document.hidden) return;
  for (const node of document.querySelectorAll("[data-since]")) node.textContent = formatElapsed(Date.now() - +node.dataset.since);
}, 1000);
// The stage track: done, current and still to come. A failed machine marks the stage it reached.
function stageTrack(id, st, { labels = false } = {}) {
  let at = stageOf(st.phase);
  const failed = st.phase === "failed";
  if (failed) at = Math.max(0, ...historyOf(id).map((h) => stageOf(h.phase)));
  if (at < 0) return null;
  return el("div", { class: `stages ${labels ? "labelled" : ""}`, role: "img", "aria-label": `Stage ${at + 1} of ${STAGES.length}: ${STAGES[at][1]}${failed ? ", failed" : ""}` },
    STAGES.map(([, name, hint], i) => el("span", { class: `stg ${i < at || (i === at && st.phase === "running") ? "done" : i === at ? (failed ? "err" : "now") : ""}`, title: `${name}: ${hint}` },
      labels ? el("span", { class: "stg-name", text: name }) : null)));
}
// The latest console line, updated in place as new views arrive.
function activityEl(id, st, cls = "") {
  if (!st.activity) return el("span", { class: `activity ${cls}`, dataset: { activity: id }, hidden: true });
  return el("span", { class: `activity ${cls}`, dataset: { activity: id }, title: st.activity, text: st.activity });
}
function refreshActivity() {
  for (const node of document.querySelectorAll("[data-activity]")) {
    const text = S.view?.nodes?.[node.dataset.activity]?.activity || LAST_ACTIVITY.get(node.dataset.activity) || "";
    if (!text) continue;
    node.hidden = false;
    if (node.textContent !== text) { node.textContent = text; node.title = text; }
  }
}
function historyList(id, limit = 12) {
  const list = historyOf(id).slice(-limit);
  if (!list.length) return null;
  return el("ol", { class: "history" }, list.map((h, i) => {
    const next = list[i + 1];
    const tone = h.phase === "failed" ? "err" : h.phase === "running" ? "ok" : h.phase === "stopped" ? "off" : "busy";
    return el("li", { class: `tone-${tone}` },
      el("span", { class: "h-time mono", text: h.at ? new Date(h.at).toLocaleTimeString([], { hour12: false }) : "" }),
      el("span", { class: "h-phase mono", text: PHASE_LABEL[h.phase] || h.phase }),
      el("span", { class: "h-msg", text: h.message }),
      el("span", { class: "h-took mono", text: h.at && next?.at ? formatElapsed(next.at - h.at) : "" }));
  }));
}
// A small live picture of a machine's display, so a black screen while it boots reads as booting.
function displayThumb(id) {
  const s = surfacesOf(id).find((x) => !isWeb(x) && !isTerminal(x) && !isStation(x));
  if (!s) return null;
  const img = el("img", { class: "thumb", alt: "", draggable: "false", dataset: { frame: `${surfacePath(id, s)}/frame` } });
  img.onerror = () => { img.classList.add("blank"); };
  img.onload = () => { img.classList.remove("blank"); };
  img.src = `${img.dataset.frame}?t=${Date.now()}`;
  return el("button", { class: "thumb-box", title: "Open the display", onclick: () => openSurface(id, s) }, img);
}
setInterval(() => {
  if (document.hidden) return;
  for (const img of document.querySelectorAll("img[data-frame]")) if (img.offsetParent && img.complete) img.src = `${img.dataset.frame}?t=${Date.now()}`;
}, 2500);
function networkOf(n) {
  if (n.recipe === "switch") {
    const members = S.draft.links.filter((l) => l.a.node === n.id || l.b.node === n.id)
      .map((l) => (l.a.node === n.id ? { port: l.a.port, other: l.b } : { port: l.b.port, other: l.a }))
      .sort((a, b) => natural(a.port, b.port));
    return { kind: "switch", members };
  }
  const ports = recipeOf(n)?.ports || [];
  if (!ports.length) return { kind: "none" };
  const link = S.draft.links.find((l) => l.a.node === n.id || l.b.node === n.id);
  if (!link) return { kind: "free" };
  const far = link.a.node === n.id ? link.b : link.a;
  return { kind: "linked", link, far, peer: nodeById(far.node) };
}
const portNumber = (port) => String(port).replace(/^port/, "");
function softwareSummary(n) {
  const r = recipeOf(n);
  const out = [];
  if (n.config.role === "domain-controller") out.push("domain controller");
  if (typeof n.config.domain === "string" && n.config.domain) out.push(`member of ${nodeById(n.config.domain)?.name || n.config.domain}`);
  const field = (r?.fields || []).find((f) => f.key === "software");
  for (const id of softwareSelection(n.config.software)) out.push(field?.options?.find((o) => o.value === id)?.label || id);
  for (const f of r?.fields || []) {
    if (f.kind === "alpine-packages" && Array.isArray(n.config[f.key]) && n.config[f.key].length) out.push(`${n.config[f.key].length} pkg${n.config[f.key].length === 1 ? "" : "s"}`);
  }
  return out;
}
function primarySurface(id) {
  const list = S.view?.nodes?.[id]?.surfaces || [];
  return list.find((s) => !isWeb(s) && !isTerminal(s) && !isStation(s)) || list.find(isStation) || list.find(isTerminal) || list[0] || null;
}
function surfaceShort(s) {
  if (isWeb(s)) return "Browser";
  if (isStation(s)) return "5250";
  if (!isTerminal(s)) return "Display";
  if (s.name === "Root shell") return s.name;
  return /serial/i.test(`${s.id} ${s.name || ""}`) ? "Serial" : "Terminal";
}

// ---------------------------------------------------------------- render
function renderAll() {
  renderMachines(); renderNodes(); renderEdges(); renderChrome(); renderDetail(); syncConsole(); refreshLogs();
}
function refreshInspectors() {}

function surfaceButtons(n, st, cls = "act") {
  return (st.rt?.surfaces || []).map((s) => el("button", {
    class: cls, title: `Open ${surfaceLabel(s).toLowerCase()} · ${s.name || s.id}`,
    onclick: (e) => { e.stopPropagation(); openSurface(n.id, s); },
  }, surfaceShort(s)));
}
function powerButton(n, st, cls = "act") {
  const busy = labBusy();
  if (st.live) return el("button", { class: `${cls} power`, disabled: busy, title: `Stop ${n.name}`, onclick: (e) => { e.stopPropagation(); power("stop", [n.id]); } }, "Stop");
  return el("button", { class: `${cls} power`, disabled: busy || !recipeOf(n) || !!recipeOf(n).blocked, title: `Start ${n.name}`, onclick: (e) => { e.stopPropagation(); power("start", [n.id]); } }, "Start");
}

function renderMachines() {
  const root = $("#machines");
  const count = $("#machine-count");
  if (!S.draft.nodes.length) {
    count.textContent = "";
    root.replaceChildren(emptyState());
    return;
  }
  const drift = computeDrift();
  const q = S.ui.filter.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const rows = { machines: [], infra: [] };
  let shown = 0;
  for (const n of S.draft.nodes) {
    const r = recipeOf(n);
    const st = machineState(n, drift);
    const net = networkOf(n);
    const sw = softwareSummary(n);
    const missing = missingMedia(n);
    const slots = (r?.media || []).filter((m) => mediaVisible(m, r, n.config || {}));
    const address = st.rt?.address || (typeof n.config.address === "string" ? n.config.address : "") || (n.recipe === "router" ? effective((r?.fields || []).find((f) => f.key === "routerAddress") || {}, n.config) || "" : "");
    const netText = net.kind === "linked" ? `${net.peer?.name || net.far.node}:${portNumber(net.far.port)}`
      : net.kind === "switch" ? `${net.members.length} linked` : net.kind === "free" ? "unlinked" : "no NIC";
    const hay = `${n.name} ${n.id} ${r?.title || n.recipe} ${r?.group || ""} ${st.label} ${address} ${netText} ${sw.join(" ")}`.toLowerCase();
    if (q.length && !q.every((w) => hay.includes(w))) continue;
    shown++;
    const ram = formatRAM(n.config.memoryMiB ?? (r?.fields || []).find((f) => f.key === "memoryMiB")?.default);
    const stateCell = el("td", { class: `c-state tone-${st.tone}`, title: [st.label, st.rt?.message, st.pending ? "The draft differs from the running machine. Apply changes to update it." : ""].filter(Boolean).join("\n") },
      el("span", { class: "dot" }), el("span", { class: "st-label", text: st.label }),
      st.busy ? elapsedEl(st.since) : null,
      st.busy ? (st.activity ? activityEl(n.id, st, "st-msg") : el("span", { class: "st-msg", text: st.rt?.message || "" })) : null,
      st.phase === "failed" && st.rt?.message ? el("span", { class: "st-msg", text: st.rt.message }) : null,
      st.pending ? el("span", { class: "tag warn", text: "changed" }) : null,
      st.busy ? stageTrack(n.id, st) : null);
    if (st.busy) stateCell.title = [`${st.label}: ${st.rt?.message || ""}`, st.activity].filter(Boolean).join("\n");
    if (st.phase === "failed") { stateCell.classList.add("clickable"); stateCell.onclick = (e) => { e.stopPropagation(); inspectFailure(n.id); }; }
    const mediaCell = el("td", { class: "c-media" });
    if (missing.length) {
      mediaCell.append(el("button", { class: "tag err", title: `Missing media: ${missing.map((m) => m.label || m.key).join(", ")}`,
        text: `${missing.length} missing`, onclick: (e) => { e.stopPropagation(); openInspector(n.id, "Media"); } }));
    } else if (slots.length) mediaCell.append(el("span", { class: "dim", title: slots.map((m) => `${m.label || m.key}: ${mediaReference(m, n.media)}`).join("\n"), text: `${slots.length}/${slots.length}` }));
    const tr = el("tr", {
      class: `${S.sel.nodes.has(n.id) ? "selected" : ""} ${st.live ? "live" : ""}`, dataset: { id: n.id },
    },
      el("td", { class: "c-name", title: n.name }, el("div", { class: "cell" }, badgeEl(r), el("span", { class: "nm", text: n.name }))),
      el("td", { class: "c-os", title: r?.description || "" }, r ? r.title : el("span", { class: "tag err", text: `unknown system ${n.recipe}` }),
        provenEl(r), releaseYear(r) !== null ? el("span", { class: "dim yr", text: String(releaseYear(r)) }) : null),
      stateCell,
      el("td", { class: `c-net mono ${net.kind === "linked" || (net.kind === "switch" && net.members.length) ? "" : "dim"}`,
        title: [net.kind === "switch" ? net.members.map((m) => `port ${portNumber(m.port)}: ${nodeById(m.other.node)?.name || m.other.node}`).join("\n") : netText,
          address ? `${address} (${st.rt?.address ? (st.rt.addressObserved ? "observed on the switch" : "reported by the guest") : "configured in the draft"})` : ""].filter(Boolean).join("\n") },
        el("span", { class: "net-text", text: netText }), address ? el("span", { class: `addr ${st.rt?.address ? "" : "dim"}`, text: address }) : null, servicesTag(n)),
      el("td", { class: "c-ram mono", text: ram }),
      el("td", { class: "c-sw", title: sw.join(", "), text: sw.join(", ") }),
      mediaCell,
      el("td", { class: "c-acts" }, isInfra(r) && n.recipe === "switch" ? null : surfaceButtons(n, st),
        st.busy && !surfacesOf(n.id).length ? el("button", { class: "act", title: `Watch ${n.name} start`, onclick: (e) => { e.stopPropagation(); watchMachine(n.id); } }, "Watch") : null,
        st.rt?.log?.length ? el("button", { class: "act", title: `Logs from ${n.name}`, onclick: (e) => { e.stopPropagation(); openLogs(n.id); } }, "Logs") : null,
        powerButton(n, st),
        el("button", { class: "act more", title: "More actions", "aria-label": `More actions for ${n.name}`, onclick: (e) => {
          e.stopPropagation();
          const b = e.currentTarget.getBoundingClientRect();
          openNodeMenu(n.id, b.right - 4, b.bottom + 2);
        } }, "⋯")));
    (isInfra(r) ? rows.infra : rows.machines).push(tr);
  }
  count.textContent = q.length ? `${shown} of ${S.draft.nodes.length}` : "";
  const head = el("thead", {}, el("tr", {},
    ["Name", "System", "State", "Network · address", "RAM", "Role · software", "Media", ""].map((h, i) =>
      el("th", { class: ["c-name", "c-os", "c-state", "c-net", "c-ram", "c-sw", "c-media", "c-acts"][i], text: h }))));
  const section = (label, list) => (list.length ? [el("tr", { class: "sect" }, el("td", { colspan: "8" }, label, el("span", { class: "n", text: String(list.length) }))), ...list] : []);
  const body = el("tbody", {}, section("Machines", rows.machines), section("Network and services", rows.infra));
  const scroll = root.querySelector(".table-scroll")?.scrollTop || 0;
  const wrap = el("div", { class: "table-scroll" }, el("table", { class: "machines" }, head, body),
    shown ? null : el("div", { class: "empty-note", text: "No machines match the filter." }));
  root.replaceChildren(wrap);
  wrap.scrollTop = scroll;
}
function emptyState() {
  const groups = catalogGroups();
  return el("div", { class: "empty" },
    el("div", { class: "empty-main" },
      el("h2", { text: "No machines yet" }),
      el("p", { text: "A lab is a set of machines, each built from an operating system. Pick a system to create the first one." }),
      el("div", { class: "empty-groups" }, groups.map((g) => el("button", { class: "group-chip", title: g.items.map((r) => r.title).join("\n"),
        onclick: () => openPicker("os", { group: g.name }) },
        badgeEl(g.items[0]), el("span", { class: "g-name", text: g.name }), el("span", { class: "n", text: String(g.items.length) })))),
      el("div", { class: "empty-keys" }, el("kbd", { text: "N" }), " new machine", el("kbd", { text: "T" }), " template", el("kbd", { text: "Ctrl K" }), " search everything")),
    S.catalog.templates.length ? el("div", { class: "empty-side" },
      el("h3", { text: "Or start from a template" }),
      S.catalog.templates.map((t) => templateCard(t))) : null);
}
function templateCard(t, attrs = {}) {
  const def = normalizeDefinition(t.definition);
  const counts = new Map();
  for (const n of def.nodes) { const title = S.recipes.get(n.recipe)?.title || n.recipe; counts.set(title, (counts.get(title) || 0) + 1); }
  return el("button", { class: "tpl-card", onclick: () => { closePicker(); useTemplate(t); }, ...attrs },
    el("div", { class: "tpl-preview", html: topologyPreview(def) }),
    el("div", { class: "tpl-text" },
      el("div", { class: "t", text: t.title }),
      t.description ? el("div", { class: "d", text: t.description }) : null,
      el("div", { class: "m" }, [...counts].map(([title, n]) => el("span", { text: `${n}× ${title}` })))));
}
// Small static drawing of a definition: switches as bars, machines as tiles in their lineage colour.
function topologyPreview(def, w = 232, h = 104) {
  let pos = new Map(def.nodes.map((n) => [n.id, { x: n.x, y: n.y }]));
  const xs = [...pos.values()].map((p) => p.x), ys = [...pos.values()].map((p) => p.y);
  if (def.nodes.length > 1 && Math.max(...xs) - Math.min(...xs) < 20 && Math.max(...ys) - Math.min(...ys) < 20) pos = tidyPositions(def);
  const pts = [...pos.values()];
  if (!pts.length) return "";
  const x1 = Math.min(...pts.map((p) => p.x)), x2 = Math.max(...pts.map((p) => p.x));
  const y1 = Math.min(...pts.map((p) => p.y)), y2 = Math.max(...pts.map((p) => p.y));
  const bw = 40, bh = 18, pad = 8;
  const sx = x2 > x1 ? (w - pad * 2 - bw) / (x2 - x1) : 0, sy = y2 > y1 ? (h - pad * 2 - bh) / (y2 - y1) : 0;
  const at = (id) => { const p = pos.get(id); return p && { x: x2 > x1 ? pad + (p.x - x1) * sx : (w - bw) / 2, y: y2 > y1 ? pad + (p.y - y1) * sy : (h - bh) / 2 }; };
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  let out = `<svg class="preview" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" aria-hidden="true">`;
  for (const l of def.links) {
    const a = at(l.a.node), b = at(l.b.node);
    if (a && b) out += `<line x1="${a.x + bw / 2}" y1="${a.y + bh / 2}" x2="${b.x + bw / 2}" y2="${b.y + bh / 2}" class="pv-link"/>`;
  }
  for (const n of def.nodes) {
    const p = at(n.id), b = osBadge(S.recipes.get(n.recipe)), color = b.color;
    out += `<g><title>${esc(n.name)}</title><rect x="${p.x}" y="${p.y}" width="${bw}" height="${bh}" rx="2" class="pv-node" style="stroke:${color}"/>` +
      `<text x="${p.x + bw / 2}" y="${p.y + bh / 2 + 3.5}" class="pv-text" style="fill:${color}">${esc(b.code)}</text></g>`;
  }
  return out + "</svg>";
}
// Switches in a column, each with its machines in a row beneath; unlinked machines last.
function tidyPositions(def) {
  const pos = new Map();
  const GX = NODE_W + 28, GY = NODE_H + 64;
  let y = 0;
  const placed = new Set();
  for (const s of def.nodes.filter((n) => n.recipe === "switch")) {
    const members = def.links.filter((l) => l.a.node === s.id || l.b.node === s.id)
      .map((l) => (l.a.node === s.id ? { port: l.a.port, id: l.b.node } : { port: l.b.port, id: l.a.node }))
      .sort((a, b) => natural(a.port, b.port)).map((m) => m.id).filter((id) => !placed.has(id) && def.nodes.some((n) => n.id === id));
    const sw = Math.max(NODE_W, 26 * (members.length + 2));
    const row = Math.max(sw, members.length * GX - 28);
    pos.set(s.id, { x: Math.round((row - sw) / 2), y });
    placed.add(s.id);
    members.forEach((id, i) => { pos.set(id, { x: Math.round((row - (members.length * GX - 28)) / 2) + i * GX, y: y + GY }); placed.add(id); });
    y += members.length ? GY * 2 + 24 : GY;
  }
  def.nodes.filter((n) => !placed.has(n.id)).forEach((n, i) => pos.set(n.id, { x: (i % 5) * GX, y: y + Math.floor(i / 5) * (NODE_H + 28) }));
  return pos;
}
function tidy() {
  if (!S.draft.nodes.length) return;
  const pos = tidyPositions(S.draft);
  mutate((d) => { for (const n of d.nodes) { const p = pos.get(n.id); if (p) { n.x = p.x; n.y = p.y; } } });
  fitView();
}

function renderNodes() {
  const drift = computeDrift();
  const layer = $("#nodes");
  layer.replaceChildren();
  for (const n of S.draft.nodes) {
    const r = recipeOf(n);
    const st = machineState(n, drift);
    const net = networkOf(n);
    const system = r && r.title !== n.name ? r.title : r ? (r.group || "") : n.recipe;
    const sub = st.busy ? null : [n.recipe === "switch" ? `${net.members.length} linked` : system, st.rt?.address].filter(Boolean).join(" · ");
    const missing = missingMedia(n);
    const box = el("div", {
      class: `node tone-${st.tone} ${S.sel.nodes.has(n.id) ? "selected" : ""} ${S.applied && !st.live ? "draft-new" : ""} ${st.pending ? "draft-changed" : ""} ${isInfra(r) ? "infra" : ""}`,
      style: `left:${n.x}px;top:${n.y}px;width:${nodeWidth(n)}px;height:${NODE_H}px`,
      dataset: { id: n.id },
      title: [n.name, r?.title, st.phase === "stopped" ? "" : st.label, st.rt?.message, st.busy ? st.activity : "", st.pending ? "Draft differs from the running machine" : "",
        missing.length ? `Missing media: ${missing.map((m) => m.label || m.key).join(", ")}` : ""].filter(Boolean).join("\n"),
    },
      badgeEl(r),
      el("div", { class: "n-txt" }, el("div", { class: "n-name", text: n.name }),
        st.busy ? el("div", { class: "n-sub busy" }, st.label, " ", elapsedEl(st.since)) : sub ? el("div", { class: "n-sub", text: sub }) : null),
      st.busy ? stageTrack(n.id, st) : null,
      st.phase !== "stopped" ? el("span", { class: "n-state", title: st.label }) : missing.length ? el("span", { class: "n-warn", text: "!" }) : null);
    for (const p of portLayout(n)) {
      const used = linkFor(n.id, p.id) >= 0;
      const armed = S.connecting && S.connecting.node === n.id && S.connecting.port === p.id;
      const compatible = !armed && canConnect(S.connecting, { node: n.id, port: p.id });
      box.append(el("div", {
        class: `port ${used ? "used" : ""} ${armed ? "armed" : ""} ${compatible ? "compatible" : ""}`,
        style: `left:${p.dx}px;top:${p.dy}px`, dataset: { node: n.id, port: p.id },
        title: `${p.label || p.id}${used ? " · connected" : " · free"}`,
      }));
      if (used && n.recipe === "switch") box.append(el("div", { class: "port-num", style: `left:${p.dx}px;top:${p.dy}px`, text: portNumber(p.id) }));
    }
    layer.append(box);
  }
  const blank = $("#blank-hint");
  blank.hidden = S.draft.nodes.length > 0;
  if (!blank.hidden && !blank.childElementCount) blank.replaceChildren(emptyState());
  else if (blank.hidden) blank.replaceChildren();
}
function portSpec(ref) {
  const n = ref && nodeById(ref.node);
  return n && portLayout(n).find((p) => p.id === ref.port);
}
function canConnect(src, target) {
  if (!src || !target || src.node === target.node) return false;
  const a = portSpec(src), b = portSpec(target);
  const fromSwitch = nodeById(src.node)?.recipe === "switch", toSwitch = nodeById(target.node)?.recipe === "switch";
  if (!a || !b || a.kind !== b.kind || fromSwitch === toSwitch) return false;
  return linkFor(src.node, src.port) < 0 && linkFor(target.node, target.port) < 0;
}
function renderEdges() {
  const g = $("#edge-layer");
  g.replaceChildren();
  const ns = "http://www.w3.org/2000/svg";
  const ap = S.applied ? new Set(normalizeDefinition(S.applied).links.map(linkSig)) : null;
  S.draft.links.forEach((l, i) => {
    const a = portPos(l.a.node, l.a.port), b = portPos(l.b.node, l.b.port);
    if (!a || !b) return;
    const d = edgePath(a, b);
    const grp = document.createElementNS(ns, "g");
    grp.setAttribute("class", `edge-g ${S.sel.link === i ? "selected" : ""} ${ap && !ap.has(linkSig(l)) ? "pending" : ""}`);
    const hit = document.createElementNS(ns, "path");
    hit.setAttribute("class", "edge-hit"); hit.setAttribute("d", d); hit.dataset.link = i;
    const path = document.createElementNS(ns, "path");
    path.setAttribute("class", "edge"); path.setAttribute("d", d);
    const title = document.createElementNS(ns, "title");
    const label = (end) => `${nodeById(end.node)?.name || end.node} · ${portSpec(end)?.label || end.port}`;
    title.textContent = `${label(l.a)} ↔ ${label(l.b)}`;
    grp.append(title, hit, path);
    g.append(grp);
  });
}
function driftSummary(drift) {
  const kinds = [...drift.nodes.values()];
  const off = kinds.filter((v) => v === "new").length, changed = kinds.filter((v) => v === "changed").length;
  const parts = [];
  if (off) parts.push(`${off} off`);
  if (changed) parts.push(`${changed} changed`);
  if (drift.removed.length) parts.push(`${drift.removed.length} removed`);
  if (drift.links) parts.push(`${drift.links} link${drift.links === 1 ? "" : "s"}`);
  return parts.join(", ");
}
function renderChrome() {
  const dirty = isDirty();
  $("#dirty-mark").hidden = !dirty;
  const saveBtn = $("#save-btn");
  saveBtn.disabled = !dirty;
  saveBtn.title = dirty ? "Save the lab definition on the server (Ctrl+S)" : "The saved lab matches this draft";
  const name = $("#lab-name");
  if (document.activeElement !== name) name.value = S.draft.name;
  name.style.width = `${clamp(name.value.length + 3, 10, 48)}ch`;
  document.title = `${S.draft.name} — Virtual Lab Editor`;
  $("#undo-btn").disabled = !S.undo.length;
  $("#redo-btn").disabled = !S.redo.length;
  document.querySelectorAll(".view-tab").forEach((b) => {
    const on = b.dataset.view === S.ui.view;
    b.classList.toggle("active", on); b.setAttribute("aria-selected", String(on));
  });

  const st = S.view?.state || "idle";
  const busy = st === "applying" || st === "stopping";
  const hasApplied = !!S.applied;
  const drift = computeDrift();
  const total = S.draft.nodes.length;
  const up = S.draft.nodes.filter((n) => isLive(n.id) && S.view?.nodes?.[n.id]?.phase === "running").length;
  const failedNode = S.draft.nodes.find((node) => S.view?.nodes?.[node.id]?.phase === "failed");
  const chip = $("#lab-state");
  const ops = S.view?.operation || [];
  let text, tone = "off", title = "";
  // Machines still coming up, counted by phase in startup order.
  const coming = ["starting", "provisioning", "booting", "preparing"].map((p) => [p, S.draft.nodes.filter((n) => S.view?.nodes?.[n.id]?.phase === p).length]).filter(([, n]) => n)
    .map(([p, n]) => `${p} ${n}`).join(" · ");
  if (busy) {
    text = st === "applying" ? `${up}/${total} up${coming ? ` · ${coming}` : " · applying"}` : "stopping"; tone = "busy";
    title = [ops.map((o) => `${logNodeName(o.node)}: ${o.action}`).join("\n"),
      S.draft.nodes.map((n) => [n, S.view?.nodes?.[n.id]]).filter(([, rt]) => STARTUP.has(rt?.phase)).map(([n, rt]) => `${n.name}: ${rt.phase} — ${rt.message || ""}`).join("\n")].filter(Boolean).join("\n\n");
  }
  else if (st === "failed" || failedNode) { text = failedNode ? `failed · ${failedNode.name}` : "failed"; tone = "err"; title = S.view?.error || "Inspect the failure"; }
  else if (hasApplied) {
    const pending = driftSummary(drift);
    text = `running ${up}/${total}${coming ? ` · ${coming}` : pending ? ` · ${pending}` : ""}`; tone = coming ? "busy" : pending ? "warn" : "ok";
    title = pending ? "The draft differs from the running lab. Review the plan." : "The running lab matches the draft";
  } else { text = total ? "not running" : "empty"; title = total ? "Nothing is running. Start the lab or start single machines." : ""; }
  $("#lab-state-text").textContent = text;
  chip.className = `lab-state tone-${tone}`;
  chip.title = title;
  chip.onclick = failedNode ? () => inspectFailure(failedNode.id) : (hasApplied ? drift.any : total) ? planAndApply : null;
  chip.disabled = !chip.onclick;

  const failureButton = $("#failure-btn");
  failureButton.hidden = !failedNode;
  failureButton.onclick = failedNode ? () => inspectFailure(failedNode.id) : null;
  const applyBtn = $("#apply-btn");
  const label = !hasApplied ? "Start lab" : drift.any ? "Apply changes" : "In sync";
  applyBtn.querySelector("span").textContent = label;
  applyBtn.disabled = busy || !total && !hasApplied || (hasApplied && !drift.any);
  applyBtn.title = !hasApplied ? "Review the plan and start every machine (A)" : drift.any ? "Review the plan for the pending changes (A)" : "The running lab matches the draft";
  const stopBtn = $("#stop-btn");
  stopBtn.hidden = !(hasApplied || st === "running" || st === "applying" || st === "failed");
  stopBtn.disabled = st === "stopping";
  const comingUp = S.draft.nodes.map((n) => [n, S.view?.nodes?.[n.id]]).filter(([, rt]) => STARTUP.has(rt?.phase));
  if (comingUp.length) setStatus(comingUp.map(([n, rt]) => `${n.name}: ${rt.message || rt.phase}`).join(" · "));
  else if (busy && ops.length) setStatus(ops.map((o) => `${logNodeName(o.node)}: ${o.action}`).join(" · "));
  else if (failedNode) setStatus(`${failedNode.name} failed: ${S.view?.nodes?.[failedNode.id]?.message || ""}`);
  else if (S.view?.error) setStatus(`error: ${S.view.error}`);
  else {
    const machines = S.draft.nodes.filter((n) => !isInfra(recipeOf(n))).length;
    setStatus(`${machines} machine${machines === 1 ? "" : "s"} · ${total - machines} network/service · ${S.draft.links.length} link${S.draft.links.length === 1 ? "" : "s"}`);
  }
}
function setView(view) {
  if (view !== "machines" && view !== "topology" && view !== "console") return;
  if (S.ui.view === "console" && view !== "console") leaveConsole();
  S.ui.view = view;
  saveUI();
  $("#view-machines").hidden = view !== "machines";
  $("#view-topology").hidden = view !== "topology";
  $("#view-console").hidden = view !== "console";
  $("#work").classList.toggle("in-console", view === "console");
  if (view !== "topology") cancelConnect();
  else if (S.fitPending) { S.fitPending = false; fitView(); } else applyCam();
  if (view === "console") syncConsole();
  renderChrome();
}
function saveUI() { try { if (S.ui.view !== "console") localStorage.setItem(UI_KEY, JSON.stringify({ view: S.ui.view })); } catch (_) {} }
// Select one machine and bring it into view in whichever view is showing.
function focusMachine(id) {
  if (!nodeById(id)) return;
  S.sel.nodes = new Set([id]); S.sel.link = -1;
  renderAll();
  if (S.ui.view === "machines") document.querySelector(`#machines tr[data-id="${CSS.escape(id)}"]`)?.scrollIntoView({ block: "nearest" });
  else {
    const n = nodeById(id), r = stage.getBoundingClientRect();
    const cx = (n.x + nodeWidth(n) / 2) * S.cam.k + S.cam.x, cy = (n.y + NODE_H / 2) * S.cam.k + S.cam.y;
    if (cx < 40 || cy < 40 || cx > r.width - 40 || cy > r.height - 40) { S.cam.x += r.width / 2 - cx; S.cam.y += r.height / 2 - cy; applyCam(); }
  }
}
function inspectFailure(id) { openInspector(id, "Runtime"); }
// Double-click or O: use the machine if it is up, otherwise edit it.
function activateMachine(id) {
  const s = primarySurface(id);
  if (s) openSurface(id, s);
  else if (STARTUP.has(S.view?.nodes?.[id]?.phase)) watchMachine(id);
  else openInspector(id, null, { focusName: true });
}
// Follow a machine in the console view before it has a display or terminal.
function watchMachine(id) {
  CON.node = id; CON.surface = CON.last[id] || "";
  if (S.ui.view !== "console") setView("console"); else syncConsole();
}
function moveSelection(delta) {
  const rows = [...document.querySelectorAll("#machines tr[data-id]")].map((tr) => tr.dataset.id);
  if (!rows.length) return;
  const current = S.sel.nodes.size === 1 ? rows.indexOf([...S.sel.nodes][0]) : -1;
  const next = delta === "first" ? 0 : delta === "last" ? rows.length - 1 : current < 0 ? (delta > 0 ? 0 : rows.length - 1) : clamp(current + delta, 0, rows.length - 1);
  focusMachine(rows[next]);
}
$("#machines").addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-id]");
  if (!tr) { if (!e.target.closest("button, a, input")) { S.sel.nodes.clear(); renderAll(); } return; }
  const id = tr.dataset.id;
  if (e.ctrlKey || e.metaKey) { if (S.sel.nodes.has(id)) S.sel.nodes.delete(id); else S.sel.nodes.add(id); }
  else if (e.shiftKey && S.sel.nodes.size) {
    const rows = [...document.querySelectorAll("#machines tr[data-id]")].map((row) => row.dataset.id);
    const a = rows.indexOf([...S.sel.nodes].at(-1)), b = rows.indexOf(id);
    for (let i = Math.min(a, b); i <= Math.max(a, b); i++) if (i >= 0) S.sel.nodes.add(rows[i]);
  } else S.sel.nodes = new Set([id]);
  S.sel.link = -1;
  renderAll();
});
$("#machines").addEventListener("dblclick", (e) => {
  const tr = e.target.closest("tr[data-id]");
  if (tr && !e.target.closest("button")) activateMachine(tr.dataset.id);
});
$("#machines").addEventListener("contextmenu", (e) => {
  const tr = e.target.closest("tr[data-id]");
  if (!tr) return;
  e.preventDefault();
  openNodeMenu(tr.dataset.id, e.clientX, e.clientY);
});

// ---------------------------------------------------------------- canvas interaction
const ghost = $("#ghost-edge");
let drag = null;   // {kind:'nodes'|'pan'|'connect', ...}
let spaceDown = false;
let lastNodeDown = null; // {id, t, x, y}: pointerdown re-renders nodes, so native dblclick targets are unreliable.
const DBL_MS = 450, DBL_PX = 6;

function setTool(t) {
  S.tool = t;
  document.querySelectorAll(".tool[data-tool]").forEach((b) => b.classList.toggle("active", b.dataset.tool === t));
  stage.classList.toggle("tool-pan", t === "pan");
  stage.classList.toggle("tool-connect", t === "connect");
  if (t !== "connect") cancelConnect();
}
function cancelConnect() {
  if (!S.connecting) return;
  S.connecting = null; ghost.setAttribute("d", ""); stage.classList.remove("connecting"); renderNodes();
}
function tryConnect(target) {
  const src = S.connecting;
  cancelConnect();
  if (!src || !target) return;
  if (src.node === target.node) { toast("A node cannot be connected to itself.", "err"); return; }
  if (!canConnect(src, target)) { toast("Connect an unused guest Ethernet port to an isolated switch.", "err"); return; }
  mutate((d) => d.links.push({ a: { ...src }, b: { ...target } }));
  S.sel.link = S.draft.links.length - 1; S.sel.nodes.clear(); renderAll();
}

stage.addEventListener("pointerdown", (e) => {
  if (e.target.closest(".win, .blank") || e.button === 2) return;
  stage.focus({ preventScroll: true });
  const portEl = e.target.closest(".port");
  const nodeEl = e.target.closest(".node");
  const edgeEl = e.target.closest(".edge-hit");
  if (e.target.closest(".n-acts")) return;

  if (e.button === 1 || spaceDown || S.tool === "pan" || (!portEl && !nodeEl && !edgeEl)) {
    if (!portEl && !nodeEl && !edgeEl && S.tool !== "pan" && !spaceDown && e.button === 0) {
      S.sel.nodes.clear(); S.sel.link = -1; cancelConnect(); renderAll();
    }
    drag = { kind: "pan", sx: e.clientX, sy: e.clientY, cx: S.cam.x, cy: S.cam.y };
    stage.classList.add("panning");
    stage.setPointerCapture(e.pointerId);
    return;
  }
  if (portEl) {
    e.preventDefault();
    const ref = { node: portEl.dataset.node, port: portEl.dataset.port };
    if (S.connecting) { tryConnect(ref); return; }
    const existing = linkFor(ref.node, ref.port);
    if (existing >= 0) { S.sel.link = existing; S.sel.nodes.clear(); renderAll(); return; }
    S.connecting = ref; stage.classList.add("connecting");
    drag = { kind: "connect", sx: e.clientX, sy: e.clientY, moved: false };
    stage.setPointerCapture(e.pointerId);
    renderNodes();
    return;
  }
  if (edgeEl) {
    S.sel.link = +edgeEl.dataset.link; S.sel.nodes.clear(); renderAll(); return;
  }
  if (nodeEl) {
    const id = nodeEl.dataset.id;
    if (S.tool === "connect" || S.connecting) {
      const n = nodeById(id);
      const free = portLayout(n).find((p) => S.connecting
        ? canConnect(S.connecting, { node: id, port: p.id }) : linkFor(id, p.id) < 0);
      if (!free) { toast("All ports on this node are connected.", "err"); return; }
      if (S.connecting) tryConnect({ node: id, port: free.id });
      else { S.connecting = { node: id, port: free.id }; stage.classList.add("connecting"); renderNodes(); }
      return;
    }
    const modified = e.shiftKey || e.ctrlKey || e.metaKey;
    const now = performance.now(), prev = lastNodeDown;
    const dbl = !modified && e.button === 0 && !!prev && prev.id === id && now - prev.t < DBL_MS && Math.hypot(e.clientX - prev.x, e.clientY - prev.y) < DBL_PX;
    lastNodeDown = dbl || modified || e.button !== 0 ? null : { id, t: now, x: e.clientX, y: e.clientY };
    if (modified) {
      if (S.sel.nodes.has(id)) S.sel.nodes.delete(id); else S.sel.nodes.add(id);
    } else if (!S.sel.nodes.has(id)) S.sel.nodes = new Set([id]);
    S.sel.link = -1;
    const start = toWorld(e.clientX, e.clientY);
    drag = { kind: "nodes", id, dbl, start, orig: new Map([...S.sel.nodes].map((nid) => { const n = nodeById(nid); return [nid, { x: n.x, y: n.y }]; })), snapshot: JSON.stringify(S.draft), moved: false };
    stage.setPointerCapture(e.pointerId);
    renderAll();
  }
});
stage.addEventListener("pointermove", (e) => {
  if (S.connecting) {
    const a = portPos(S.connecting.node, S.connecting.port);
    const p = toWorld(e.clientX, e.clientY);
    if (a) ghost.setAttribute("d", edgePath(a, { x: p.x, y: p.y, side: p.y < a.y ? 1 : -1 }));
  }
  if (!drag) return;
  if (drag.kind === "pan") {
    S.cam.x = drag.cx + e.clientX - drag.sx; S.cam.y = drag.cy + e.clientY - drag.sy; applyCam();
  } else if (drag.kind === "connect") {
    if (Math.hypot(e.clientX - drag.sx, e.clientY - drag.sy) > 4) drag.moved = true;
  } else if (drag.kind === "nodes") {
    const p = toWorld(e.clientX, e.clientY);
    const dx = Math.round(p.x - drag.start.x), dy = Math.round(p.y - drag.start.y);
    if (!drag.moved && Math.hypot(dx, dy) < 3) return;
    drag.moved = true;
    for (const [id, o] of drag.orig) {
      const n = nodeById(id);
      if (!n) continue;
      n.x = o.x + dx; n.y = o.y + dy;
      const div = $(`.node[data-id="${CSS.escape(id)}"]`);
      if (div) { div.style.left = `${n.x}px`; div.style.top = `${n.y}px`; }
    }
    renderEdges();
  }
});
function endDrag(e) {
  if (!drag) return;
  const d = drag; drag = null;
  stage.classList.remove("panning");
  if (d.kind === "nodes" && d.moved) {
    S.undo.push(d.snapshot); S.redo.length = 0;
    draftChanged();
  } else if (d.kind === "nodes" && d.dbl && e.type === "pointerup") {
    activateMachine(d.id);
  } else if (d.kind === "connect" && d.moved) {
    const target = document.elementFromPoint(e.clientX, e.clientY)?.closest(".port");
    if (target) tryConnect({ node: target.dataset.node, port: target.dataset.port });
    else {
      const nodeEl = document.elementFromPoint(e.clientX, e.clientY)?.closest(".node");
      const n = nodeEl && nodeById(nodeEl.dataset.id);
      const free = n && n.id !== S.connecting?.node && portLayout(n).find((p) => canConnect(S.connecting, { node: n.id, port: p.id }));
      if (free) tryConnect({ node: n.id, port: free.id }); else cancelConnect();
    }
  }
}
stage.addEventListener("pointerup", endDrag);
stage.addEventListener("pointercancel", endDrag);
stage.addEventListener("dblclick", (e) => {
  // Fallback for synthetic or retained-target double-clicks; opening a surface twice only focuses it.
  const nodeEl = e.target.closest(".node");
  if (nodeEl && nodeEl.isConnected && !e.target.closest(".win, .port")) activateMachine(nodeEl.dataset.id);
});
stage.addEventListener("contextmenu", (e) => {
  if (e.target.closest(".win")) return;
  const nodeEl = e.target.closest(".node");
  if (!nodeEl) { closeNodeMenu(); return; }
  e.preventDefault();
  openNodeMenu(nodeEl.dataset.id, e.clientX, e.clientY);
});
stage.addEventListener("wheel", (e) => {
  if (e.target.closest(".win")) return;
  e.preventDefault();
  // Pinch (ctrlKey), line-mode wheels, and coarse pixel wheels zoom; fine trackpad scrolling pans.
  const wheelLike = e.deltaMode !== 0 || (e.deltaX === 0 && Math.abs(e.deltaY) >= 50);
  if (e.ctrlKey || (wheelLike && !e.shiftKey)) {
    zoomAt(S.cam.k * Math.exp(-e.deltaY * (e.deltaMode ? 0.05 : 0.0015)), e.clientX, e.clientY);
  } else {
    S.cam.x -= e.deltaX; S.cam.y -= e.deltaY; applyCam();
  }
}, { passive: false });

// ---------------------------------------------------------------- node context menu
const nodeMenu = $("#node-menu");
let nodeMenuReturn = null;
function duplicateNode(id) {
  const src = nodeById(id);
  if (!src) return;
  const r = recipeOf(src);
  if (r?.blocked) { toast(`${r.title} is blocked: ${typeof r.blocked === "string" ? r.blocked : "unavailable"}`, "err"); return; }
  const node = { ...clone(src), id: uniqueId(src.recipe), name: uniqueName(src.name), x: src.x + 32, y: src.y + 32 };
  mutate((d) => d.nodes.push(node));
  S.sel.nodes = new Set([node.id]); S.sel.link = -1;
  renderAll();
  toast(`Duplicated ${src.name}. Links are not copied.`);
}
function startConnectFrom(id) {
  const n = nodeById(id);
  const free = n && portLayout(n).find((p) => linkFor(id, p.id) < 0);
  if (!free) { toast("All ports on this machine are connected.", "err"); return; }
  setView("topology");
  S.connecting = { node: id, port: free.id }; stage.classList.add("connecting");
  renderNodes();
  setStatus(`Connecting ${n.name} · ${free.label || free.id}: click a compatible port or node, Esc to cancel.`);
}
function removeNodeById(id) {
  const n = nodeById(id);
  if (!n) return;
  S.sel.nodes = new Set([id]); S.sel.link = -1;
  removeSelection();
  toast(`Removed ${n.name}. Undo with Ctrl+Z.`);
}
function nodeMenuItems(id) {
  const n = nodeById(id);
  const r = recipeOf(n);
  const rt = S.view?.nodes?.[id];
  const live = isLive(id), busy = labBusy();
  const items = [{ label: "Edit details", key: "Enter", run: () => openInspector(id, null, { focusName: true }) }];
  if (rt?.phase === "failed") items.push({ label: "Inspect failure", danger: true, run: () => inspectFailure(id) });
  const surfaces = rt?.surfaces || [];
  if (surfaces.length) {
    items.push("-");
    for (const s of surfaces) items.push({ label: `Open ${surfaceLabel(s).toLowerCase()}${s.name ? ` · ${s.name}` : ""}`, icon: surfaceIcon(s), run: () => openSurface(id, s) });
  }
  for (const tool of toolsFor(n)) items.push({ label: `${tool.title}…`, run: () => openTool(tool) });
  items.push("-");
  if (!busy && !live && r && !r.blocked) items.push({ label: "Start", key: "P", run: () => power("start", [id]) });
  if (!busy && live) items.push({ label: "Stop", key: "P", run: () => power("stop", [id]) }, { label: "Rebuild", run: () => power("restart", [id]) });
  if (rt) items.push({ label: "View logs", icon: ICONS.log, run: () => openLogs(id) });
  items.push("-");
  if (r?.fields?.some((f) => f.key === "software")) items.push({ label: "Add software…", run: () => openLibrary(id) });
  if (portLayout(n).some((p) => linkFor(id, p.id) < 0)) items.push({ label: "Connect in topology…", run: () => startConnectFrom(id) });
  items.push({ label: "Duplicate", run: () => duplicateNode(id) });
  items.push("-", { label: "Delete machine", key: "Del", danger: true, run: () => removeNodeById(id) });
  return items.filter((it, i, a) => it !== "-" || (i > 0 && a[i - 1] !== "-" && i < a.length - 1));
}
function openNodeMenu(id, cx, cy) {
  const n = nodeById(id);
  if (!n) return;
  menu.hidden = true;
  cancelConnect();
  if (!S.sel.nodes.has(id) || S.sel.nodes.size !== 1 || S.sel.link >= 0) { S.sel.nodes = new Set([id]); S.sel.link = -1; renderAll(); }
  nodeMenuReturn = document.activeElement;
  nodeMenu.dataset.node = id;
  nodeMenu.setAttribute("aria-label", `${n.name} actions`);
  nodeMenu.replaceChildren(el("div", { class: "ctx-title", text: n.name }), ...nodeMenuItems(id).map((it) => it === "-"
    ? el("hr", { role: "separator" })
    : el("button", { role: "menuitem", tabindex: "-1", class: it.danger ? "danger" : "", onclick: () => { closeNodeMenu(false); it.run(); } },
      el("span", { class: "ctx-ico", html: it.icon || "" }), el("span", { class: "ctx-label", text: it.label }),
      it.key ? el("kbd", { text: it.key }) : null)));
  nodeMenu.hidden = false;
  nodeMenu.style.left = "0px"; nodeMenu.style.top = "0px";
  const m = 8, w = nodeMenu.offsetWidth, h = nodeMenu.offsetHeight;
  const vw = document.documentElement.clientWidth, vh = document.documentElement.clientHeight;
  const x = cx + w + m > vw ? Math.max(m, cx - w) : cx;
  const y = cy + h + m > vh ? Math.max(m, Math.min(cy - h, vh - h - m)) : cy;
  nodeMenu.style.left = `${x}px`; nodeMenu.style.top = `${y}px`;
  nodeMenu.querySelector("[role=menuitem]")?.focus({ preventScroll: true });
}
function openNodeMenuForSelection() {
  if (S.sel.nodes.size !== 1) return false;
  const id = [...S.sel.nodes][0];
  const box = (S.ui.view === "topology" ? $(`.node[data-id="${CSS.escape(id)}"]`) : $(`#machines tr[data-id="${CSS.escape(id)}"] .c-name`))?.getBoundingClientRect();
  if (!box) return false;
  openNodeMenu(id, box.left + Math.min(24, box.width / 2), box.bottom - 8);
  return true;
}
function closeNodeMenu(restoreFocus = true) {
  if (nodeMenu.hidden) return;
  nodeMenu.hidden = true;
  nodeMenu.replaceChildren();
  delete nodeMenu.dataset.node;
  const back = nodeMenuReturn; nodeMenuReturn = null;
  if (restoreFocus) (back?.isConnected ? back : S.ui.view === "topology" ? stage : $("#machines")).focus?.({ preventScroll: true });
}
document.addEventListener("keydown", (e) => {
  if (nodeMenu.hidden) return;
  const items = [...nodeMenu.querySelectorAll("[role=menuitem]")];
  const i = items.indexOf(document.activeElement);
  const go = (j) => { e.preventDefault(); e.stopPropagation(); items[(j + items.length) % items.length]?.focus(); };
  if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeNodeMenu(); }
  else if (e.key === "ArrowDown") go(i + 1);
  else if (e.key === "ArrowUp") go(i < 0 ? -1 : i - 1);
  else if (e.key === "Home") go(0);
  else if (e.key === "End") go(-1);
  else if (e.key === "Tab") go(i + (e.shiftKey ? -1 : 1));
  else if (e.key === "Enter" || e.key === " ") { if (i < 0) go(0); else e.stopPropagation(); }
  else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault(); e.stopPropagation();
    const k = e.key.toLowerCase();
    const hit = items.find((b, j) => j > i && b.textContent.trim().toLowerCase().startsWith(k)) || items.find((b) => b.textContent.trim().toLowerCase().startsWith(k));
    hit?.focus();
  } else e.stopPropagation();
}, true);
document.addEventListener("pointerdown", (e) => { if (!nodeMenu.hidden && !nodeMenu.contains(e.target)) closeNodeMenu(false); }, true);
document.addEventListener("contextmenu", (e) => { if (!nodeMenu.hidden && !nodeMenu.contains(e.target) && !e.target.closest?.(".node, tr[data-id]")) closeNodeMenu(false); }, true);
nodeMenu.addEventListener("contextmenu", (e) => e.preventDefault());
stage.addEventListener("wheel", () => closeNodeMenu(false), { passive: true });
window.addEventListener("resize", () => closeNodeMenu(false));
window.addEventListener("blur", () => closeNodeMenu(false));

// ---------------------------------------------------------------- console panes
// A machine's surfaces open in place in the console view, one pane per surface.
// Terminal and browser panes stay connected while another tab shows; a display
// stops streaming until it is shown again.
const CON = { node: "", surface: "", last: {}, sessions: new Map() };
const conBody = $("#console-body");
const sessionKey = (nodeId, surfaceId) => `surface:${nodeId}:${surfaceId}`;
function mountSurface(id, { build }) {
  const body = el("div", { class: "pane-body" });
  const pane = el("div", { class: "pane" }, body);
  conBody.append(pane);
  const w = { id, el: pane, body, shown: true, onClose: null, onShow: null, onHide: null, focus: null, fullscreen: null, dropChord: null };
  CON.sessions.set(id, w);
  build(w);
  return w;
}
function showSession(w) {
  if (w.shown) return;
  w.shown = true; w.el.hidden = false;
  try { w.onShow?.(); } catch (_) {}
}
function hideSession(w) {
  if (!w.shown) return;
  if (w.fullscreen?.active()) w.fullscreen.exit();
  w.shown = false; w.el.hidden = true;
  try { w.onHide?.(); } catch (_) {}
}
function disposeSession(id) {
  const w = CON.sessions.get(id);
  if (!w) return;
  CON.sessions.delete(id);
  try { w.onClose?.(); } catch (_) {}
  w.el.remove();
}
// Explicit "Full screen" for a surface pane. Uses the native Fullscreen API on the pane element and,
// where the API is unavailable or the request is refused (for example inside a frame without
// allowfullscreen), fills the browser viewport instead, leaving that mode with Escape. While active the
// window carries .is-fullscreen, which hides window-manager chrome and anything marked .fs-hide; the
// surface supplies its own minimal controls. Window maximise is separate and keeps its own geometry.
// keepEscape leaves Escape to the guest (a 3270 uses it as CLEAR): the browser then needs a held Escape,
// and the fallback mode is left with the pane's own control or Ctrl+Alt+F.
function surfaceFullscreen(w, { onChange, keepEscape = false } = {}) {
  let pseudo = false, busy = false;
  const native = () => !!document.fullscreenElement && document.fullscreenElement === w.el;
  const active = () => native() || pseudo;
  let last = false;
  const sync = () => {
    const on = active();
    w.el.classList.toggle("is-fullscreen", on);
    w.el.classList.toggle("pseudo-fullscreen", pseudo);
    if (on !== last) { last = on; onChange?.(on); }
  };
  const onKey = (e) => {
    if (!pseudo || keepEscape || e.key !== "Escape") return;
    e.preventDefault(); e.stopPropagation();
    leavePseudo();
  };
  const enterPseudo = () => { pseudo = true; document.addEventListener("keydown", onKey, true); sync(); };
  const leavePseudo = () => { pseudo = false; document.removeEventListener("keydown", onKey, true); sync(); };
  const enter = async () => {
    if (busy || active()) return;
    if (!document.fullscreenEnabled || typeof w.el.requestFullscreen !== "function") { enterPseudo(); return; }
    busy = true;
    try {
      await w.el.requestFullscreen({ navigationUI: "hide" });
      if (keepEscape) navigator.keyboard?.lock?.(["Escape"]).catch(() => {});
    }
    catch (_) { if (!native() && w.el.isConnected) enterPseudo(); }
    finally { busy = false; sync(); }
  };
  const exit = async () => {
    if (busy) return;
    if (pseudo) { leavePseudo(); return; }
    if (!native()) return;
    busy = true;
    try { await document.exitFullscreen(); }
    catch (err) { toast(`Couldn't leave full screen: ${err.message}`, "err"); }
    finally { busy = false; sync(); }
  };
  document.addEventListener("fullscreenchange", sync);
  return {
    enter, exit, active,
    toggle: () => (active() ? exit() : enter()),
    dispose() {
      document.removeEventListener("fullscreenchange", sync);
      document.removeEventListener("keydown", onKey, true);
      if (native()) document.exitFullscreen().catch(() => {});
    },
  };
}
// ---------------------------------------------------------------- detail panel
// Docked beside the active view. Every edit goes straight to the draft (undo
// with Ctrl+Z); the lab only changes when the plan is applied.
const detail = $("#detail");
const PANEL = { ids: "", sig: "", packageSearch: {}, win: { body: detail } };

function resetPackageSearch() {
  for (const search of Object.values(PANEL.packageSearch)) { clearTimeout(search.timer); search.ctrl?.abort(); search.seq++; }
  PANEL.packageSearch = {};
}
function closeDetail() {
  S.sel.nodes.clear(); S.sel.link = -1;
  renderAll();
}
function openInspector(nodeId, section, { focusName = false } = {}) {
  if (!nodeById(nodeId)) return;
  focusMachine(nodeId);
  renderDetail(true);
  if (section) {
    const target = [...detail.querySelectorAll("[data-sec]")].find((s) => s.dataset.sec === section);
    target?.scrollIntoView({ block: "start" });
    target?.classList.add("flash");
    setTimeout(() => target?.classList.remove("flash"), 1200);
  } else if (focusName) { const name = detail.querySelector('[data-key="name"]'); name?.focus(); name?.select(); }
}
function renderInspector() { renderDetail(true); }
function detailSig(ids) {
  // The console line changes constantly and is updated in place, so it is not a reason to rebuild the panel.
  return JSON.stringify([ids, ids.map((id) => [nodeById(id), { ...S.view?.nodes?.[id], activity: !!S.view?.nodes?.[id]?.activity }, isLive(id), S.applied?.nodes?.find((n) => n.id === id) || null]),
    S.view?.state, S.draft.links, S.draft.nodes.map((n) => [n.id, n.name, n.recipe, n.config?.role])]);
}
function renderDetail(force = false) {
  const ids = [...S.sel.nodes].filter((id) => nodeById(id));
  const key = ids.join("\n");
  if (!ids.length) {
    if (!detail.hidden) { detail.hidden = true; detail.replaceChildren(); PANEL.ids = ""; PANEL.sig = ""; resetPackageSearch(); }
    return;
  }
  const sig = detailSig(ids);
  if (!force && !detail.hidden && sig === PANEL.sig) return;
  if (key !== PANEL.ids) resetPackageSearch();
  const same = key === PANEL.ids;
  PANEL.ids = key; PANEL.sig = sig;
  const active = document.activeElement;
  const focusKey = same && active && detail.contains(active) ? active.dataset.key : null;
  const scroll = same ? detail.querySelector(".d-scroll")?.scrollTop : 0;
  detail.hidden = false;
  detail.replaceChildren(...(ids.length === 1 ? detailForNode(nodeById(ids[0])) : detailForMany(ids)));
  if (scroll) detail.querySelector(".d-scroll").scrollTop = scroll;
  if (focusKey) {
    const f = detail.querySelector(`[data-key="${CSS.escape(focusKey)}"]`);
    if (f) { f.focus(); if (f.setSelectionRange && /^(text|search|textarea)$/.test(f.type)) { const n = f.value.length; f.setSelectionRange(n, n); } }
  }
}
function editNode(id, fn) { mutate((d) => { const n = nodeById(id, d); if (n) fn(n); }); }
function detailForMany(ids) {
  const nodes = ids.map((id) => nodeById(id));
  const live = nodes.filter((n) => isLive(n.id)), off = nodes.filter((n) => !isLive(n.id));
  return [
    el("div", { class: "d-head" }, el("div", { class: "d-title" }, el("b", { text: `${nodes.length} machines selected` })),
      el("button", { class: "icon-btn small", title: "Clear selection (Esc)", text: "✕", onclick: closeDetail })),
    el("div", { class: "d-scroll" },
      el("div", { class: "d-acts" },
        el("button", { class: "btn small", disabled: !off.length || labBusy(), text: `Start ${off.length || ""}`.trim(), onclick: () => power("start", off.map((n) => n.id)) }),
        el("button", { class: "btn small", disabled: !live.length || labBusy(), text: `Stop ${live.length || ""}`.trim(), onclick: () => power("stop", live.map((n) => n.id)) }),
        el("button", { class: "btn small danger", text: "Delete", onclick: () => removeSelection() })),
      el("ul", { class: "d-list" }, nodes.map((n) => el("li", {}, badgeEl(recipeOf(n)), el("span", { text: n.name }),
        el("button", { class: "act", text: "Only", title: `Select only ${n.name}`, onclick: () => focusMachine(n.id) }))))),
  ];
}
function detailForNode(node) {
  const id = node.id;
  const r = recipeOf(node);
  const drift = computeDrift();
  const st = machineState(node, drift);
  const running = S.applied?.nodes?.find((n) => n.id === id) || null;
  const net = networkOf(node);
  const missing = missingMedia(node);

  const name = fieldInput("text", node.name, (v) => { const next = v.trim() || id; if (next !== node.name) editNode(id, (n) => { n.name = next; }); }, "name");
  name.classList.add("d-name");
  name.setAttribute("aria-label", "Machine name");
  const head = el("div", { class: "d-head" }, badgeEl(r, "big"),
    el("div", { class: "d-title" }, name,
      el("div", { class: "d-os" }, r ? r.title : `Unknown system “${node.recipe}”`, provenEl(r), releaseYear(r) !== null ? el("span", { class: "dim", text: ` · ${releaseYear(r)}` }) : null,
        r?.group && r.group !== r.title ? el("span", { class: "dim", text: ` · ${r.group}` }) : null)),
    el("button", { class: "icon-btn small", title: "Close (Esc)", "aria-label": "Close details", text: "✕", onclick: closeDetail }));

  const status = el("div", { class: `d-status tone-${st.tone}` },
    el("div", { class: "d-phase" }, el("span", { class: "dot" }), el("b", { text: st.label }), st.phase === "stopped" ? null : elapsedEl(st.since),
      st.rt?.address ? el("span", { class: "mono addr", title: st.rt.addressObserved ? "Observed on the switch" : "Configured", text: st.rt.address }) : null),
    st.busy || st.phase === "failed" ? stageTrack(id, st, { labels: true }) : null,
    st.rt?.message && st.phase !== "stopped" ? el("div", { class: "msg", text: st.rt.message }) : null,
    st.phase === "stopped" ? null : activityEl(id, st, "d-activity"),
    st.phase === "stopped" ? null : displayThumb(id));
  const acts = el("div", { class: "d-acts" }, surfaceButtons(node, st, "btn small"),
    powerButton(node, st, "btn small"),
    st.live ? el("button", { class: "btn small", disabled: labBusy(), title: "Stop this machine and build it again from the draft", text: "Rebuild", onclick: () => power("restart", [id]) }) : null,
    st.rt ? el("button", { class: "btn small", text: "Logs", title: `Open the log panel for ${node.name}`, onclick: () => openLogs(id) }) : null,
    toolsFor(node).map((tool) => el("button", { class: "btn small", text: `${tool.title}…`, onclick: () => openTool(tool) })),
    (r?.fields || []).some((f) => f.key === "software") ? el("button", { class: "btn small", text: "Add software…", onclick: () => openLibrary(id) }) : null);

  const notes = [];
  if (!r) notes.push(el("div", { class: "d-note err", text: "This system is not in the catalog on this host. The machine cannot start." }));
  else if (r.blocked) notes.push(el("div", { class: "d-note err", text: `Unavailable on this host: ${typeof r.blocked === "string" ? r.blocked : "blocked"}` }));
  if (st.phase === "failed") notes.push(el("div", { class: "d-note err" }, el("b", { text: "Start failed. " }), st.rt?.message || "",
    st.activity ? el("div", { class: "last-line" }, "Last console line: ", el("span", { class: "mono", text: st.activity })) : null));
  if (st.pending) notes.push(el("div", { class: "d-note warn" }, "The draft differs from the running machine. ", el("button", { class: "link", text: "Review plan", onclick: planAndApply })));
  if (missing.length) notes.push(el("div", { class: "d-note warn" }, `Media needed: ${missing.map((m) => m.label || m.key).join(", ")}. `,
    el("button", { class: "link", text: "Choose", onclick: () => openInspector(id, "Media") })));

  const body = el("div", { class: "d-scroll" }, status, acts, notes);
  const section = (title, rows, extra) => {
    const sec = el("section", { class: "d-sec", dataset: { sec: title } }, el("h3", {}, title, extra || null), rows);
    body.append(sec);
    return sec;
  };
  const row = (label, control, { help, wide, changed, impact } = {}) => el("div", { class: `d-row ${wide ? "wide" : ""} ${changed ? "changed" : ""}` },
    el("label", { class: "k", title: help || "" }, label, impact || null), el("div", { class: "v" }, control, help ? el("div", { class: "hint", text: help }) : null));

  // Configuration groups, in catalog order. "Network" always carries the Ethernet attachment.
  const groups = [];
  for (const f of r?.fields || []) { const g = f.group || "General"; if (!groups.includes(g)) groups.push(g); }
  const hasPorts = (r?.ports || []).length > 0;
  if (hasPorts && !groups.includes("Network")) groups.splice(groups.includes("General") ? 1 : 0, 0, "Network");
  for (const g of groups) {
    const rows = [];
    if (g === "Network" && hasPorts) rows.push(...networkRows(node, net, row));
    for (const f of (r?.fields || []).filter((x) => (x.group || "General") === g)) {
      if (node.recipe === "router" && f.key.startsWith("dhcp") && f.key !== "dhcp" && node.config.dhcp === false) continue;
      const cur = effective(f, node.config);
      const changed = !!running && JSON.stringify(cur) !== JSON.stringify(effective(f, running.config || {}));
      const set = (v) => editNode(id, (n) => {
        if (v === undefined || (v === "" && f.kind !== "string")) delete n.config[f.key]; else n.config[f.key] = v;
      });
      const wide = f.kind === "alpine-packages" || f.kind === "multiline" || f.kind === "packages";
      let ctl;
      if (f.kind === "alpine-packages") ctl = alpinePackagesControl(id, PANEL, f, cur, set, changed);
      else if (f.key === "domain" && f.kind === "string") {
        const opts = [{ value: "", label: "(none)" }, ...domainControllers(node).map((n) => ({ value: n.id, label: n.name }))];
        if (cur && !opts.some((o) => o.value === cur)) opts.push({ value: cur, label: `${cur} (missing machine)` });
        ctl = selectEl(opts, cur ?? "", (v) => set(v === "" ? undefined : v), f.key);
      } else if (f.kind === "boolean") {
        const inp = el("input", { type: "checkbox", "data-key": f.key });
        inp.checked = !!cur;
        inp.onchange = () => set(inp.checked);
        ctl = el("label", { class: "toggle" }, inp, el("span"));
      } else if (f.kind === "packages") {
        ctl = el("div", { class: "package-options" }, (f.options || []).map((option) => {
          const checkbox = el("input", { type: "checkbox", "data-key": `${f.key}:${option.value}` });
          checkbox.checked = softwareSelection(cur).includes(option.value);
          checkbox.onchange = () => {
            const selected = new Set(softwareSelection(node.config.software));
            if (checkbox.checked) selected.add(option.value); else selected.delete(option.value);
            set(selected.size ? [...selected].sort() : undefined);
          };
          return el("label", {}, checkbox, option.label);
        }), el("button", { class: "btn small", text: "Browse software…", onclick: () => openLibrary(id) }));
      } else if (f.kind === "select") {
        const opts = (f.options || []).map((o) => (typeof o === "object" ? o : { value: o, label: String(o) }));
        ctl = selectEl(opts, cur, (v) => set(v), f.key);
      } else if (f.kind === "number") {
        ctl = fieldInput("number", cur ?? "", (v) => set(v === "" ? undefined : Number(v)), f.key);
        if (f.min !== undefined) ctl.min = f.min;
        if (f.max !== undefined) ctl.max = f.max;
      } else if (f.kind === "multiline") {
        ctl = multilineEl(`field-${f.key}`, typeof cur === "string" ? cur : cur == null ? "" : JSON.stringify(cur, null, 2), (v) => set(v === "" ? undefined : v), f);
      } else if (f.kind === "password") {
        ctl = fieldInput("password", "", (v) => {
          ctl.value = "";
          if (v) set({ password: v });
        }, f.key);
        ctl.autocomplete = "new-password";
        ctl.placeholder = cur ? "Password set" : "Enter a password";
        ctl.setAttribute("aria-label", f.label);
        if (f.max !== undefined) ctl.maxLength = f.max;
      } else ctl = fieldInput("text", cur ?? "", (v) => set(v), f.key);
      rows.push(row(f.label || f.key, ctl, { help: f.help, wide, changed, impact: st.live ? impactBadge(f.impact) : null }));
    }
    if (rows.length) section(g === "General" ? "Configuration" : g, rows);
  }

  const slots = (r?.media || []).filter((m) => mediaVisible(m, r, node.config));
  if (slots.length) {
    section("Media", slots.map((m) => {
      const override = node.media?.[m.key];
      const ref = String(mediaReference(m, node.media));
      const changed = !!running && ref !== String(mediaReference(m, running.media));
      const setMedia = (v) => editNode(id, (n) => { n.media ??= {}; if (v === undefined) delete n.media[m.key]; else n.media[m.key] = v; });
      return el("div", { class: `d-media ${changed ? "changed" : ""} ${ref ? "" : "missing"}` },
        el("div", { class: "m-label", title: m.hint || "" }, m.key === "system" ? "Installation media" : (m.label || m.key),
          !override && m.default ? el("span", { class: "tag", title: "Bound by the media library manifest on this host", text: "default" }) : null),
        el("div", { class: "m-value" },
          el("span", { class: "mono m-file", title: ref, text: ref ? ref.split("/").at(-1) : "not bound" }),
          el("button", { class: "act", "data-key": `media:${m.key}`, text: ref ? "Change" : "Browse", onclick: async () => {
            const picked = await pickMedia(node.recipe, m, ref);
            if (picked !== undefined) setMedia(picked);
          } }),
          override ? el("button", { class: "act", text: m.default ? "Reset" : "Clear", title: m.default ? "Use the library default" : "Clear this selection", onclick: () => setMedia(undefined) }) : null));
    }), el("span", { class: "n", text: `${slots.length - missing.length}/${slots.length} bound` }));
  }

  const rt = st.rt;
  const runtime = [];
  if (r?.hint) runtime.push(el("div", { class: "d-hint", text: r.hint }));
  if (rt?.phase === "running" && net.kind === "linked") {
    runtime.push(row("IPv4", el("span", { class: "mono", text: rt.address ? `${rt.address} (${rt.addressObserved ? "observed" : "configured"})` : "none reported" })));
  }
  const steps = historyList(id);
  if (steps) runtime.push(steps);
  if (rt?.log?.length) {
    const lines = rt.log.join("\n");
    runtime.push(el("pre", { class: `d-log ${st.phase === "failed" ? "err" : ""}`, tabindex: "0", text: rt.log.slice(st.phase === "failed" ? -24 : -8).join("\n") }),
      el("div", { class: "d-acts" },
        el("button", { class: "btn small", text: "Open logs", onclick: () => openLogs(id) }),
        navigator.clipboard ? el("button", { class: "btn small", text: "Copy details", onclick: async () => {
          try { await navigator.clipboard.writeText(lines); toast("Copied startup details."); } catch (err) { toast(err.message, "err"); }
        } }) : null));
  } else runtime.push(el("div", { class: "dim small", text: rt ? "No log entries yet." : "Not started. Phases, login hints and failures appear here." }));
  section("Runtime", runtime);

  body.append(el("div", { class: "d-foot" },
    el("span", { class: "mono dim", title: "Machine ID · catalog system ID. The ID is also the DNS label on a router's lab.test domain.", text: `id ${id} · system ${node.recipe}` }),
    el("div", { class: "spacer" }),
    el("button", { class: "btn small", text: "Duplicate", onclick: () => duplicateNode(id) }),
    el("button", { class: "btn small danger", text: "Delete machine", title: "Remove this machine from the draft (Del). Undo with Ctrl+Z.", onclick: () => removeNodeById(id) })));
  return [head, body];
}
function switchNodes() { return S.draft.nodes.filter((n) => n.recipe === "switch"); }
function freeSwitchPort(sw, def = S.draft) {
  const used = new Set(def.links.flatMap((l) => [l.a, l.b]).filter((e) => e.node === sw.id).map((e) => e.port));
  return (S.recipes.get("switch")?.ports || []).find((p) => !used.has(p.id))?.id;
}
// Move a machine's Ethernet adapter: "" unplugs it, "+new" adds a switch first.
function attachTo(nodeId, target) {
  const node = nodeById(nodeId);
  const port = recipeOf(node)?.ports?.[0]?.id;
  if (!node || !port) return;
  mutate((d) => {
    d.links = d.links.filter((l) => l.a.node !== nodeId && l.b.node !== nodeId);
    if (!target) return;
    let sw = nodeById(target, d);
    if (target === "+new") {
      sw = makeNode("switch", {}, d);
      if (!sw) return;
      const at = nodeById(nodeId, d);
      sw.x = at.x; sw.y = at.y - NODE_H - 64;
      d.nodes.push(sw);
    }
    const free = sw && freeSwitchPort(sw, d);
    if (free) d.links.push({ a: { node: nodeId, port }, b: { node: sw.id, port: free } });
  });
}
function networkRows(node, net, row) {
  if (node.recipe === "switch") {
    const candidates = S.draft.nodes.filter((n) => n.recipe !== "switch" && networkOf(n).kind === "free");
    const add = selectEl([{ value: "", label: candidates.length ? "Attach a machine…" : "No unlinked machines" }, ...candidates.map((n) => ({ value: n.id, label: n.name }))], "", (v) => { if (v) attachTo(v, node.id); }, "attach");
    add.disabled = !candidates.length;
    return [
      net.members.length ? el("ul", { class: "d-list" }, net.members.map((m) => el("li", {},
        el("span", { class: "mono dim", text: `port ${portNumber(m.port)}` }), badgeEl(recipeOf(nodeById(m.other.node))),
        el("button", { class: "link", text: nodeById(m.other.node)?.name || m.other.node, onclick: () => focusMachine(m.other.node) }),
        el("button", { class: "act", text: "Unplug", onclick: () => attachTo(m.other.node, "") }))))
        : el("div", { class: "dim small", text: "No machines are linked to this switch." }),
      row("Attach", add),
    ];
  }
  const opts = [{ value: "", label: "Not connected" }, ...switchNodes().map((s) => ({ value: s.id, label: s.name })), { value: "+new", label: "New switch" }];
  const current = net.kind === "linked" ? net.far.node : "";
  const live = S.applied?.links?.find((l) => l.a.node === node.id || l.b.node === node.id);
  const liveSwitch = live ? (live.a.node === node.id ? live.b.node : live.a.node) : "";
  const ctl = selectEl(opts, current, (v) => attachTo(node.id, v), "ethernet");
  return [row("Ethernet", el("div", { class: "inline" }, ctl,
    net.kind === "linked" ? el("span", { class: "mono dim", text: `port ${portNumber(net.far.port)}` }) : null),
    { changed: isLive(node.id) && liveSwitch !== current, impact: isLive(node.id) ? impactBadge("rebuild") : null }),
    ...serviceRows(node, row)];
}
// ---------------------------------------------------------------- host access
// Guest TCP ports published on the lab host. The list lives in the definition; a running machine
// takes a change at once, with no rebuild.
const KNOWN_PORTS = [[22, "SSH"], [23, "Telnet"], [80, "HTTP"], [443, "HTTPS"], [21, "FTP"]];
const portName = (port) => KNOWN_PORTS.find(([p]) => p === port)?.[1] || "";
const servicesOf = (id) => S.view?.nodes?.[id]?.services || [];
// An address on the loopback interface is reachable from this computer only; any other host name is the tailnet's.
function serviceReach(address) {
  const host = String(address || "").replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  if (!host) return null;
  return /^(127\.|localhost$|::1$)/.test(host) ? { tag: "this host", title: "Listening on the lab host's loopback address: reachable from this computer only." }
    : { tag: "tailnet", title: "Reachable from other devices on your tailnet." };
}
async function setExposed(id, ports) {
  const list = exposedPorts(ports);
  editNode(id, (n) => { if (list.length) n.expose = list; else delete n.expose; });
  // The lab only knows machines of the saved definition; a new machine's ports go with the next save or apply.
  if (!S.saved?.nodes.some((n) => n.id === id)) return;
  try {
    const v = await api("PUT", `/api/nodes/${encodeURIComponent(id)}/expose`, { ports: list });
    if (v?.definition) S.saved = normalizeDefinition(v.definition);
    ingestView(v, { adopt: false });
  } catch (err) { toast(`Could not change the exposed ports: ${err.message}`, "err"); }
}
async function copyText(text, what) {
  try {
    if (!navigator.clipboard) throw new Error("Clipboard unavailable");
    await navigator.clipboard.writeText(text);
    toast(`Copied ${what}.`);
  } catch (err) { toast(err.message, "err"); }
}
function serviceRows(node, row) {
  const ports = exposedPorts(node.expose);
  const live = new Map(servicesOf(node.id).map((x) => [x.port, x]));
  const rows = ports.map((port) => {
    const svc = live.get(port);
    const state = svc?.state || (isLive(node.id) ? "waiting" : "off");
    const tone = state === "listening" ? "ok" : state === "waiting" || state === "off" ? "off" : "err";
    const reach = serviceReach(svc?.address);
    return el("div", { class: `svc tone-${tone}` },
      el("span", { class: "svc-port mono" }, String(port), portName(port) ? el("span", { class: "dim", text: ` ${portName(port)}` }) : null),
      el("span", { class: "svc-where" },
        svc?.address ? (svc.url ? el("a", { class: "mono", href: svc.url, target: "_blank", rel: "noopener noreferrer", title: `Open ${svc.url}`, text: svc.address }) : el("span", { class: "mono", text: svc.address }))
          : el("span", { class: "dim", title: state === "waiting" ? "The lab does not know the guest's address yet. It needs a switch, and to have sent traffic or taken a lease." : "", text: state === "off" ? "published when the machine runs" : state === "waiting" ? "waiting for the guest's address" : state }),
        reach ? el("span", { class: `tag ${reach.tag === "tailnet" ? "ok" : ""}`, title: reach.title, text: reach.tag }) : null,
        svc?.address && state !== "listening" ? el("span", { class: "tag err", title: state, text: state === "waiting" ? "waiting" : "error" }) : null),
      svc?.address ? el("button", { class: "act", title: `Copy ${svc.url || svc.address}`, text: "Copy", onclick: () => copyText(svc.url || svc.address, svc.url || svc.address) }) : null,
      el("button", { class: "act", title: `Stop publishing port ${port}`, "aria-label": `Remove port ${port}`, text: "✕", onclick: () => setExposed(node.id, ports.filter((p) => p !== port)) }));
  });
  const custom = el("input", { type: "number", min: "1", max: "65535", placeholder: "port", "data-key": "expose:custom", "aria-label": "Guest TCP port" });
  const add = () => { const p = Number(custom.value); if (Number.isInteger(p) && p > 0 && p < 65536) setExposed(node.id, [...ports, p]); else custom.focus(); };
  custom.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } });
  const adder = el("div", { class: "svc-add" },
    KNOWN_PORTS.filter(([p]) => !ports.includes(p)).map(([p, label]) => el("button", { class: "act", title: `Publish guest TCP port ${p}`, text: `+ ${label} ${p}`, onclick: () => setExposed(node.id, [...ports, p]) })),
    custom, el("button", { class: "act", text: "Add", onclick: add }));
  return [row("Host access", el("div", { class: "svc-list" }, rows.length ? rows : el("div", { class: "dim small", text: "No guest ports are published on the lab host." }), adder),
    { help: "Publishes guest TCP ports on the lab host. Changes apply to a running machine at once.", wide: true })];
}
function servicesTag(n) {
  const ports = exposedPorts(n.expose);
  if (!ports.length) return null;
  const live = servicesOf(n.id), up = live.filter((x) => x.state === "listening").length;
  const title = ports.map((p) => { const x = live.find((y) => y.port === p); return `${p}${portName(p) ? ` ${portName(p)}` : ""}: ${x?.address ? `${x.address} (${x.state})` : x?.state || "not published"}`; }).join("\n");
  return el("button", { class: `tag svc-tag ${up ? "ok" : ""}`, title: `Host access\n${title}`, text: `${ports.length} service${ports.length === 1 ? "" : "s"}`,
    onclick: (e) => { e.stopPropagation(); setView("machines"); openInspector(n.id, "Network"); } });
}

function domainControllers(node) {
  const server = recipeOf(node)?.domainController;
  return S.draft.nodes.filter((n) => n.id !== node.id && n.recipe === server && n.config.role === "domain-controller");
}
function mediaVisible(m, r, cfg) {
  if (!m.when) return true;
  const f = (r?.fields || []).find((x) => x.key === m.when);
  const v = cfg[m.when] !== undefined ? cfg[m.when] : f?.default;
  if (m.when === "software") return softwareSelection(v).includes(m.equals);
  return String(m.equals).split("|").includes(String(v));
}
function mediaReference(slot, media) { return media?.[slot.key] || slot.default || ""; }
function missingMedia(node) {
  const r = recipeOf(node);
  return (r?.media || []).filter((m) => mediaVisible(m, r, node.config || {}) && !mediaReference(m, node.media));
}
function effective(f, cfg) { return cfg[f.key] !== undefined ? cfg[f.key] : f.default; }

// What changing a field costs a machine that is already running.
function impactBadge(impact) {
  if (!impact) return null;
  const text = impact === "live" ? "live" : impact === "restart" ? "restart" : "rebuild";
  const title = impact === "live" ? "Applies to the running machine without a restart."
    : impact === "restart" ? "Applying this restarts the running machine."
    : "Applying this rebuilds the running machine and replaces its temporary disk.";
  return el("span", { class: `impact ${text}`, title, text });
}
// Text and number fields commit when the edit is finished, so each change is one undo step.
function fieldInput(type, value, onCommit, key) {
  const i = el("input", { type, "data-key": key, spellcheck: "false", autocomplete: "off" });
  i.value = value ?? "";
  let committed = i.value;
  i.addEventListener("change", () => { committed = i.value; onCommit(i.value); });
  i.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); i.blur(); }
    else if (e.key === "Escape" && i.value !== committed) { e.preventDefault(); e.stopPropagation(); i.value = committed; }
  });
  return i;
}
// Multi-line text (e.g. inline JSON). f.max is a UTF-8 byte limit, matching the backend.
function multilineEl(id, value, onCommit, f) {
  const t = el("textarea", { id, class: "multiline", "data-key": f.key, spellcheck: "false", autocapitalize: "off", autocomplete: "off", wrap: "off", rows: "10" });
  t.value = value ?? "";
  const check = () => {
    const bytes = new TextEncoder().encode(t.value).length;
    const over = f.max !== undefined && bytes > f.max;
    t.setCustomValidity(over ? `${bytes} bytes; limit is ${f.max}` : "");
    t.setAttribute("aria-invalid", over ? "true" : "false");
    t.title = over ? t.validationMessage : "";
  };
  if (f.max !== undefined) t.maxLength = f.max;
  check();
  t.addEventListener("input", check);
  t.addEventListener("change", () => onCommit(t.value));
  return t;
}
function selectEl(opts, value, onChange, key) {
  const s = el("select", { "data-key": key });
  let found = false;
  opts.forEach((o, idx) => {
    const op = el("option", { value: String(idx), text: o.label ?? String(o.value) });
    if (JSON.stringify(o.value) === JSON.stringify(value)) { op.selected = true; found = true; }
    s.append(op);
  });
  if (!found && value !== undefined && value !== "") s.prepend(el("option", { value: "-1", text: `${value} (current)`, selected: true }));
  else if (!found) s.prepend(el("option", { value: "-1", text: "(default)", selected: true }));
  s.addEventListener("change", () => { const i = +s.value; onChange(i < 0 ? value : opts[i].value); });
  return s;
}

// Alpine package picker: stages a sorted array of package IDs; no value means the base package set.
// Search state lives on the inspector so results survive re-renders; only the latest query may land.
function alpinePackagesControl(nodeId, st, f, cur, set, changed) {
  st.packageSearch ??= {};
  const p = st.packageSearch[f.key] ??= { q: "", searched: "", status: "idle", results: [], error: "", seq: 0, timer: 0, ctrl: null, known: new Map() };
  const selected = Array.isArray(cur) ? [...new Set(cur.map(String))].sort() : [];
  const update = (ids) => {
    set(ids.length ? [...new Set(ids)].sort() : undefined);
    renderInspector(nodeId, st);
    const box = st.win.body;
    if (!box.contains(document.activeElement)) box.querySelector(`[data-key="${CSS.escape(`${f.key}:search`)}"]`)?.focus();
  };
  const add = (id) => update([...selected, id]);
  const remove = (id) => update(selected.filter((x) => x !== id));

  const search = () => {
    clearTimeout(p.timer); p.ctrl?.abort(); p.ctrl = null;
    const q = p.q.trim();
    const seq = ++p.seq;
    if (!q) { Object.assign(p, { status: "idle", searched: "", results: [], error: "" }); p.draw(); return; }
    p.status = "pending"; p.error = ""; p.draw();
    const ctrl = new AbortController();
    p.ctrl = ctrl;
    fetch(`/api/alpine/packages?${new URLSearchParams({ q })}`, { cache: "no-store", signal: ctrl.signal })
      .then(async (res) => {
        if (!res.ok) throw new Error((await res.text().catch(() => "")).trim() || `Package search failed: ${res.status} ${res.statusText}`);
        return res.json();
      })
      .then((body) => {
        if (seq !== p.seq) return;
        const results = (Array.isArray(body?.packages) ? body.packages : []).filter((x) => x && x.id != null)
          .map((x) => ({ id: String(x.id), name: String(x.name ?? x.id), version: x.version ? String(x.version) : "", description: x.description ? String(x.description) : "", repository: x.repository ? String(x.repository) : "" }));
        for (const r of results) p.known.set(r.id, r);
        Object.assign(p, { status: "done", searched: q, results, ctrl: null });
        p.draw();
      })
      .catch((err) => {
        if (seq !== p.seq || err.name === "AbortError") return;
        Object.assign(p, { status: "error", searched: q, error: err.message || String(err), ctrl: null });
        p.draw();
      });
  };

  const input = el("input", { type: "search", "data-key": `${f.key}:search`, placeholder: "Search Alpine packages…", spellcheck: "false", autocomplete: "off", "aria-label": `Search ${f.label || f.key}` });
  input.value = p.q;
  input.addEventListener("input", () => {
    p.q = input.value;
    clearTimeout(p.timer);
    p.timer = setTimeout(search, 250);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); search(); }
    else if (e.key === "Escape" && input.value) { e.preventDefault(); e.stopPropagation(); input.value = p.q = ""; search(); }
  });

  const results = el("div", { class: "pkg-results", role: "list", "aria-label": "Package search results" });
  const state = el("div", { class: "pkg-state", role: "status", "aria-live": "polite" });
  function draw() {
    const pending = p.status === "pending";
    results.classList.toggle("stale", pending);
    results.setAttribute("aria-busy", pending ? "true" : "false");
    state.className = `pkg-state ${p.status === "error" ? "err" : ""}`;
    if (p.status === "idle") state.replaceChildren("Search the Alpine repositories by package name or description.");
    else if (pending) state.replaceChildren(`Searching for “${p.q.trim()}”…`);
    else if (p.status === "error") state.replaceChildren(el("span", { text: p.error }), " ", el("button", { class: "btn small", text: "Retry", onclick: search }));
    else if (!p.results.length) state.replaceChildren(`No packages match “${p.searched}”.`);
    else state.replaceChildren(`${p.results.length} package${p.results.length === 1 ? "" : "s"} for “${p.searched}”`);
    const shown = p.status === "idle" ? [] : p.status === "error" ? [] : p.results;
    fill(results, ...shown.slice(0, 200).map((r) => {
      const on = selected.includes(r.id);
      return el("div", { class: `pkg-row ${on ? "on" : ""}`, role: "listitem" },
        el("div", { class: "pkg-main" },
          el("div", { class: "pkg-name" }, el("b", { text: r.name }), r.version ? el("span", { class: "pkg-meta", text: r.version }) : null,
            r.repository ? el("span", { class: "pkg-meta", text: r.repository }) : null),
          r.description ? el("div", { class: "pkg-desc", text: r.description }) : null),
        el("button", { class: `btn small ${on ? "" : "primary"}`, "data-key": `${f.key}:pick:${r.id}`, "aria-pressed": on ? "true" : "false",
          "aria-label": `${on ? "Remove" : "Add"} ${r.name}`, text: on ? "Remove" : "Add", onclick: () => (on ? remove(r.id) : add(r.id)) }));
    }), p.results.length > 200 && shown.length ? el("div", { class: "pkg-state", text: `Showing the first 200 — refine the search to narrow ${p.results.length} matches.` }) : null);
  }

  const chips = selected.length
    ? el("div", { class: "pkg-chips", role: "list", "aria-label": "Selected packages" }, selected.map((id) => {
      const info = p.known.get(id);
      return el("span", { class: "pkg-chip", role: "listitem", title: info ? [info.version, info.description].filter(Boolean).join(" — ") : id },
        el("span", { text: id }),
        el("button", { class: "pkg-x", "data-key": `${f.key}:rm:${id}`, title: `Remove ${id}`, "aria-label": `Remove ${id}`, text: "✕", onclick: () => remove(id) }));
    }))
    : el("div", { class: "pkg-none", text: "No extra packages — the node uses the base package set." });
  const head = el("div", { class: "pkg-head" },
    el("span", { class: "pkg-count", text: selected.length ? `${selected.length} selected` : "Base packages only" }),
    selected.length ? el("button", { class: "btn small", text: "Clear all", title: "Remove every selected package", "data-key": `${f.key}:clear`, onclick: () => update([]) }) : null);
  const box = el("div", { class: `pkg-picker full ${changed ? "changed" : ""}` }, head, chips, input, state, results);
  p.draw = draw; // in-flight searches always update the newest render
  draw();
  return box;
}

// ---------------------------------------------------------------- media picker
async function pickMedia(recipe, slot, current) {
  let resp = null, chosen;
  const body = el("div");
  const load = async (d) => {
    body.replaceChildren(el("div", { class: "empty-note", text: "Loading…" }));
    const q = new URLSearchParams({ recipe, slot: slot.key });
    if (d) q.set("dir", d);
    try { resp = await api("GET", `/api/media?${q}`); }
    catch (err) {
      body.replaceChildren(el("div", { class: "toast err", text: err.message }),
        d ? el("button", { class: "btn small", text: "Browse all libraries", onclick: () => load(null) }) : el("button", { class: "btn small", text: "Retry", onclick: () => load(null) }));
      return;
    }
    draw();
  };
  const draw = () => {
    const list = el("div", { class: "choice-list" });
    if (resp.up) list.append(el("button", { class: "choice", onclick: () => load(resp.up) }, el("span", { html: ICONS.file }), el("div", { class: "c-main", text: ".. (up)" })));
    for (const it of resp.items || []) {
      const isDir = it.kind === "folder";
      list.append(el("button", {
        class: `choice ${resp.selected && resp.selected === it.ref ? "active" : ""}`,
        title: it.ref,
        onclick: () => { if (isDir) load(it.ref); else if (slot.kind !== "folder") { chosen = it.ref; closeModal("pick"); } },
        style: !isDir && slot.kind === "folder" ? "opacity:.5;cursor:default" : null,
      }, el("span", { html: isDir ? ICONS.file : ICONS.box }), el("div", { class: "c-main" }, el("div", { text: it.name }), el("div", { class: "c-sub", text: isDir ? "folder" : "file" }))));
    }
    if (!(resp.items || []).length) list.append(el("div", { class: "empty-note", text: "This folder is empty." }));
    body.replaceChildren(el("div", { class: "kv", style: "margin-bottom:10px;word-break:break-all", text: resp.path || "Media roots" }), list);
    if (slot.kind === "folder") {
      body.append(el("div", { style: "margin-top:12px;display:flex;justify-content:flex-end" },
        el("button", { class: "btn primary small", disabled: !resp.selected, title: resp.selected ? "" : "Open a folder to bind it",
          text: "Use this folder", onclick: () => { chosen = resp.selected; closeModal("pick"); } })));
    }
  };
  const p = modal({ title: `Select ${slot.label || slot.key}${slot.hint ? ` — ${slot.hint}` : ""}`, body, buttons: [{ label: "Cancel", value: undefined }] });
  const parent = current.slice(0, Math.max(0, current.lastIndexOf("/")));
  load(slot.kind === "folder" ? current : parent);
  const res = await p;
  return res === "pick" ? chosen : undefined;
}

// ---------------------------------------------------------------- surfaces
function isWeb(s) { return s.kind === "web"; }
function isStation(s) { return s.kind === "tn5250"; }
function isTerminal(s) { return !isWeb(s) && !isStation(s) && /term|serial|console|text|tty|3270|vt\d/i.test(s.kind || ""); }
function surfaceLabel(s) { return isWeb(s) ? "Browser" : isStation(s) ? "5250 display station" : isTerminal(s) ? "Terminal" : "Display"; }
function surfaceIcon(s) { return isWeb(s) ? ICONS.web : isTerminal(s) || isStation(s) ? ICONS.term : ICONS.screen; }
function surfacePath(nodeId, s) { return `/api/nodes/${encodeURIComponent(nodeId)}/surfaces/${encodeURIComponent(s.id)}`; }
function surfaceAvailable(nodeId, sid) { return !!(S.view?.nodes?.[nodeId]?.surfaces || []).some((s) => s.id === sid); }

function createSurface(nodeId, s) {
  const name = nodeById(nodeId)?.name || nodeId;
  if (isWeb(s)) openBrowser(nodeId, s, name);
  else if (isStation(s)) openStation(nodeId, s, name);
  else if (isTerminal(s)) openTerminal(nodeId, s, name);
  else openDisplay(nodeId, s, name);
}
const surfacesOf = (id) => S.view?.nodes?.[id]?.surfaces || [];
// Show one surface of one machine in the console view.
function openSurface(nodeId, s) {
  const guest = S.catalog.guestSite;
  if (isWeb(s) && guest?.node === nodeId && guest.surface === s.id) {
    window.open(guest.url, "_blank", "noopener,noreferrer");
    return;
  }
  CON.node = nodeId; CON.surface = s.id; CON.last[nodeId] = s.id;
  if (S.ui.view !== "console") setView("console"); else syncConsole();
  CON.sessions.get(sessionKey(nodeId, s.id))?.focus?.();
}
function consoleMachines() {
  return S.draft.nodes.filter((n) => surfacesOf(n.id).length || STARTUP.has(S.view?.nodes?.[n.id]?.phase) || n.id === CON.node);
}
// Reconcile the console with the lab: pick what to show, create or reveal its pane, and redraw the strips.
function syncConsole() {
  if (S.ui.view !== "console") return;
  if (!nodeById(CON.node)) {
    CON.node = [...S.sel.nodes].find((id) => surfacesOf(id).length) || consoleMachines()[0]?.id || "";
    CON.surface = "";
  }
  const node = nodeById(CON.node);
  const list = node ? surfacesOf(node.id) : [];
  if (list.length && !list.some((x) => x.id === CON.surface)) {
    CON.surface = (list.find((x) => x.id === CON.last[node.id]) || primarySurface(node.id)).id;
    CON.last[node.id] = CON.surface;
  }
  const key = node && CON.surface ? sessionKey(node.id, CON.surface) : "";
  const current = list.find((x) => x.id === CON.surface);
  for (const [id, w] of [...CON.sessions]) {
    if (id === key) continue;
    hideSession(w);
    const [, owner, surface] = /^surface:(.*):([^:]*)$/.exec(id) || [];
    if (!surfaceAvailable(owner, surface)) disposeSession(id);
  }
  let active = key ? CON.sessions.get(key) : null;
  if (!active && current) { createSurface(node.id, current); active = CON.sessions.get(key); }
  if (active) showSession(active);
  renderConsole(node, list, active);
}
function leaveConsole() { for (const w of CON.sessions.values()) hideSession(w); }
function renderConsole(node, list, active) {
  const drift = computeDrift();
  fill($("#con-rail"),
    el("button", { class: "con-back", title: "Back to the machine list (Ctrl+Alt+M)", onclick: () => setView("machines") }, "← Machines"),
    consoleMachines().map((n) => {
      const st = machineState(n, drift);
      return el("button", { class: `con-machine tone-${st.tone} ${n.id === CON.node ? "active" : ""}`, title: `${n.name} · ${recipeOf(n)?.title || n.recipe} · ${st.label}`,
        onclick: () => { CON.node = n.id; CON.surface = CON.last[n.id] || ""; S.sel.nodes = new Set([n.id]); syncConsole(); CON.sessions.get(sessionKey(n.id, CON.surface))?.focus?.(); } },
        badgeEl(recipeOf(n)),
        el("span", { class: "nm" }, n.name, st.busy ? el("span", { class: "sub" }, st.label, " ", elapsedEl(st.since)) : null,
          exposedPorts(n.expose).length ? el("span", { class: "sub host", text: `${exposedPorts(n.expose).length} service${exposedPorts(n.expose).length === 1 ? "" : "s"}` }) : null),
        el("span", { class: "dot" }));
    }),
    consoleMachines().length ? null : el("div", { class: "con-none", text: "No machine has a display or console yet." }));
  const bar = $("#con-bar"), empty = $("#con-empty");
  if (!node) {
    $("#con-banner").hidden = true;
    fill(bar, el("span", { class: "con-title dim", text: "Console" }));
    empty.hidden = false;
    fill(empty, el("div", { class: "big", text: "Nothing to show yet" }),
      el("div", { class: "small", text: "Displays, serial consoles, terminals and web surfaces of running machines open here. Start a machine from the list, then press O." }),
      el("button", { class: "btn small", text: "Go to machines", onclick: () => setView("machines") }));
    return;
  }
  const st = machineState(node, drift);
  // While the machine comes up, a strip above its surface says where it is; the surface itself is the live view.
  const banner = $("#con-banner");
  banner.hidden = !(st.busy && active);
  if (!banner.hidden) fill(banner, stageTrack(node.id, st, { labels: true }), el("span", { class: "msg", text: st.rt?.message || st.label }), elapsedEl(st.since), activityEl(node.id, st));
  else banner.replaceChildren();
  fill(bar,
    el("div", { class: "con-tabs", role: "tablist", "aria-label": `${node.name} surfaces` }, list.map((x, i) => el("button", {
      class: `con-tab ${x.id === CON.surface ? "active" : ""}`, role: "tab", "aria-selected": String(x.id === CON.surface),
      title: `${surfaceLabel(x)} · ${x.name || x.id}${i < 9 ? ` (Ctrl+Alt+${i + 1})` : ""}`,
      onclick: () => openSurface(node.id, x),
    }, el("span", { class: "ico", html: surfaceIcon(x) }), x.name || x.id))),
    el("div", { class: "con-acts" },
      el("span", { class: `con-state tone-${st.tone}` }, el("span", { class: "dot" }), st.label),
      servicesTag(node),
      st.rt ? el("button", { class: "act", text: "Logs", title: `Logs from ${node.name}`, onclick: () => openLogs(node.id) }) : null,
      el("button", { class: "act", text: "Details", title: "Edit this machine in the list", onclick: () => { setView("machines"); openInspector(node.id); } }),
      el("span", { class: "con-keys", title: "Ctrl+Alt+1…9 surface · Ctrl+Alt+←→ next surface · Ctrl+Alt+↑↓ next machine · Ctrl+Alt+F full screen · Ctrl+Alt+M machine list", text: "Ctrl+Alt ⌨" })));
  bar.querySelector(".con-tab.active")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  empty.hidden = !!active;
  empty.classList.toggle("startup", !active && (st.busy || st.phase === "failed"));
  if (active) empty.replaceChildren();
  else if (st.busy || st.phase === "failed") {
    // No display or terminal yet (or any more): show the progress itself.
    fill(empty,
      el("div", { class: `su-head tone-${st.tone}` }, badgeEl(recipeOf(node), "big"),
        el("div", {}, el("div", { class: "big" }, `${node.name} · ${st.label} `, elapsedEl(st.since)),
          el("div", { class: "small", text: st.rt?.message || "" }))),
      stageTrack(node.id, st, { labels: true }),
      el("div", { class: "su-activity" }, el("span", { class: "k", text: st.phase === "failed" ? "last console line" : "console" }), activityEl(node.id, st)),
      historyList(node.id, 16),
      st.phase === "failed" && st.rt?.log?.length ? el("pre", { class: "d-log err", tabindex: "0", text: st.rt.log.slice(-24).join("\n") }) : null,
      el("div", { class: "su-acts" },
        st.phase === "failed" && !labBusy() ? el("button", { class: "btn small", text: "Start again", onclick: () => power("start", [node.id]) }) : null,
        st.rt ? el("button", { class: "btn small", text: "Logs", onclick: () => openLogs(node.id) }) : null,
        el("div", { class: "dim small", text: st.busy ? "The display or terminal opens here as soon as the machine has one." : "" })));
  } else {
    fill(empty, el("div", { class: "big", text: `${node.name} is ${st.phase === "stopped" ? "off" : st.label}` }),
      el("div", { class: "small", text: st.rt?.message && st.phase !== "stopped" ? st.rt.message : "Its display and consoles appear here once it is running." }),
      st.live || labBusy() ? null : el("button", { class: "btn small", text: "Start", onclick: () => power("start", [node.id]) }));
  }
}
// Console chords use Ctrl+Alt so that plain keys, function keys and Escape all reach the guest.
document.addEventListener("keydown", (e) => {
  if (S.ui.view !== "console" || !e.ctrlKey || !e.altKey || e.metaKey || e.shiftKey) return;
  if (!$("#modal-back").hidden || !pickerBack.hidden || !libBack.hidden) return;
  const list = surfacesOf(CON.node), at = list.findIndex((x) => x.id === CON.surface);
  const machines = consoleMachines(), mi = machines.findIndex((n) => n.id === CON.node);
  const active = CON.sessions.get(sessionKey(CON.node, CON.surface));
  const machine = (n) => { if (n) { CON.node = n.id; CON.surface = CON.last[n.id] || ""; S.sel.nodes = new Set([n.id]); syncConsole(); CON.sessions.get(sessionKey(n.id, CON.surface))?.focus?.(); } };
  let run = null;
  if (/^Digit[1-9]$/.test(e.code)) run = () => { const x = list[+e.code.slice(5) - 1]; if (x) openSurface(CON.node, x); };
  else if (e.key === "ArrowRight" || e.key === "ArrowLeft") run = () => { if (list.length) openSurface(CON.node, list[(at + (e.key === "ArrowRight" ? 1 : -1) + list.length) % list.length]); };
  else if (e.key === "ArrowDown" || e.key === "ArrowUp") run = () => { if (machines.length) machine(machines[(mi + (e.key === "ArrowDown" ? 1 : -1) + machines.length) % machines.length]); };
  else if (e.code === "KeyF") run = () => active?.fullscreen?.toggle();
  else if (e.code === "KeyM") run = () => setView("machines");
  if (!run) return;
  e.preventDefault(); e.stopPropagation();
  active?.dropChord?.();
  run();
}, true);

// Guest-local location: "/path?query#hash" relative to the upstream root that a browse session maps.
// Returns the normalized form, or null for anything that is not a plain rooted path.
function browseLocalPath(path) {
  if (typeof path !== "string" || path.length > 8192 || !path.startsWith("/") || path.startsWith("//") || /[\\\u0000-\u001f\u007f]/.test(path)) return null;
  let u;
  try { u = new URL(path, "http://guest.invalid/"); } catch { return null; }
  if (u.origin !== "http://guest.invalid") return null;
  return u.pathname + u.search + u.hash;
}
// Editor-relative frame URL for a guest-local path, or null when it would leave the session's base.
function browseFrameURL(base, path) {
  const p = browseLocalPath(path);
  if (p === null) return null;
  let root, u;
  try { root = new URL(base, location.href); u = new URL(root.pathname + p.slice(1), location.origin); } catch { return null; }
  if (u.origin !== location.origin || !u.pathname.startsWith(root.pathname)) return null;
  return u.pathname + u.search + u.hash;
}
// Human-visible address for a guest-local path under the session's upstream address.
function browseDisplay(root, path) { return root.origin + root.pathname + path.slice(1); }
// Map typed text to a guest-local path. Only addresses on the session's upstream origin (and under its
// path) are accepted; a leading "/", "?" or "#" is taken relative to the upstream root.
function browseAddressToLocal(root, text) {
  text = text.trim();
  if (!text) return null;
  const parse = (t, b) => { try { return new URL(t, b); } catch { return null; } };
  const inScope = (u) => u && u.origin === root.origin && !u.username && !u.password && u.pathname.startsWith(root.pathname);
  let u;
  if (/^[a-z][a-z0-9+.-]*:/i.test(text) && !/^[^/:]+:\d+(?:[/?#]|$)/.test(text)) u = parse(text);
  else if (/^[/?#]/.test(text)) u = text.startsWith("//") ? parse(`${root.protocol}${text}`) : parse(text, root);
  else {
    u = parse(`${root.protocol}//${text}`);
    if (!inScope(u)) u = parse(text, root);
  }
  if (!inScope(u)) return null;
  return browseLocalPath("/" + (u.pathname + u.search + u.hash).slice(root.pathname.length));
}
// Per-window history of guest-local paths.
function browseHistory(limit = 200) {
  return {
    entries: [], index: -1,
    get current() { return this.entries[this.index] ?? null; },
    get canBack() { return this.index > 0; },
    get canForward() { return this.index < this.entries.length - 1; },
    push(p) {
      if (p === this.current) return;
      this.entries.splice(this.index + 1, Infinity, p);
      if (this.entries.length > limit) this.entries.splice(0, this.entries.length - limit);
      this.index = this.entries.length - 1;
    },
    replace(p) { if (this.index < 0) this.push(p); else this.entries[this.index] = p; },
    // Apply a toolbar navigation once its target document reports (or is assumed to be) at path p.
    commit(op, p) {
      if (op.kind === "go" && op.index >= 0 && op.index < this.entries.length) { this.index = op.index; this.entries[op.index] = p; }
      else if (op.kind === "reload") this.replace(p);
      else this.push(p);
    },
  };
}

// Guest web surface in a sandboxed frame. The frame gets an opaque origin (no allow-same-origin),
// so it cannot reach the editor's cookies, storage or API; it also may not navigate the top page or
// open popups. All frame URLs stay under the browse session's private base; the toolbar shows the
// upstream address instead. Injected guest script reports its location by postMessage, and this
// window keeps its own history so toolbar navigations never add entries to the editor's history
// (every toolbar navigation uses a fresh frame).
function openBrowser(nodeId, s, name) {
  const browsePrefix = `${surfacePath(nodeId, s)}/browse/`;
  mountSurface(sessionKey(nodeId, s.id), {
    build: (w) => {
      const view = el("div", { class: "browser-view" });
      const msg = el("div", { class: "browser-msg", role: "status", text: "Loading…" });
      const status = el("span", { class: "note", text: "Loading…" });
      const hist = browseHistory();
      let frame = null, alive = true, watch = 0;
      // session: { base, root } once fetched; private to this window and dropped when the surface stops.
      let session = null, sessionSeq = 0, sessionBusy = false, retryAt = 0;
      // pending: toolbar navigation awaiting its document; candidate: guest-announced link target that
      // may not be able to report itself (non-HTML); fallback: last commit made without a report.
      let pending = null, candidate = null, fallback = null, settle = 0;

      const setState = (text, overlay) => {
        status.textContent = text;
        msg.textContent = text;
        msg.hidden = !overlay;
        view.setAttribute("aria-busy", overlay && text.startsWith("Loading") ? "true" : "false");
      };
      const navBtn = (label, icon, onclick) => el("button", { type: "button", class: "icon-btn small", title: label, "aria-label": label, html: icon, onclick });
      const back = navBtn("Back", ICONS.back, () => go(-1));
      const fwd = navBtn("Forward", ICONS.forward, () => go(1));
      const reload = navBtn("Reload", ICONS.reload, () => reloadPage());
      const addr = el("input", {
        class: "browser-address", type: "text", spellcheck: "false", autocomplete: "off", autocapitalize: "off",
        "aria-label": "Address", placeholder: "Connecting…", enterkeyhint: "go",
        onfocus: () => addr.select(),
        oninput: () => addr.removeAttribute("aria-invalid"),
        onblur: () => syncBar(),
        onkeydown: (e) => { if (e.key === "Escape") { e.preventDefault(); addr.removeAttribute("aria-invalid"); addr.blur(); syncBar(); } },
      });
      const addrForm = el("form", { class: "browser-address-form", onsubmit: (e) => {
        e.preventDefault();
        if (!session) return;
        const p = browseAddressToLocal(session.root, addr.value);
        if (p === null) {
          addr.setAttribute("aria-invalid", "true");
          toast(`Only addresses under ${browseDisplay(session.root, "/")} can be opened in this window.`, "err");
          return;
        }
        addr.removeAttribute("aria-invalid");
        addr.blur();
        navigate({ kind: "push", path: p });
      } }, addr);
      const full = navBtn("Full screen (Ctrl+Alt+F)", ICONS.fullscreen, () => fs.toggle());
      // Full screen keeps only the navigation bar so the address, history and exit stay reachable.
      const fs = surfaceFullscreen(w, { onChange: (on) => {
        const label = on ? "Exit full screen (Esc)" : "Full screen";
        full.title = label; full.setAttribute("aria-label", label); full.innerHTML = on ? ICONS.exitFullscreen : ICONS.fullscreen;
        full.setAttribute("aria-pressed", String(on));
      } });
      full.setAttribute("aria-pressed", "false");
      const nav = el("div", { class: "browser-nav", role: "group", "aria-label": "Browser navigation" }, back, fwd, reload, addrForm, full);

      const syncBar = () => {
        back.disabled = !hist.canBack;
        fwd.disabled = !hist.canForward;
        if (document.activeElement === addr) return;
        const p = pending?.path ?? hist.current;
        addr.value = session && p ? browseDisplay(session.root, p) : "";
        addr.title = addr.value;
      };
      const unload = () => { clearTimeout(settle); frame?.remove(); frame = null; pending = null; candidate = null; fallback = null; };
      const dropSession = () => { sessionSeq++; sessionBusy = false; session = null; };

      const fetchSession = async () => {
        const seq = ++sessionSeq;
        sessionBusy = true;
        try {
          const r = await api("GET", `${surfacePath(nodeId, s)}/browse-session`);
          if (seq !== sessionSeq || !alive) return false;
          const base = typeof r?.base === "string" ? new URL(r.base, location.href) : null;
          const root = typeof r?.address === "string" ? new URL(r.address) : null;
          if (!base || base.origin !== location.origin || !base.pathname.startsWith(browsePrefix) || !base.pathname.endsWith("/") || base.search || base.hash) throw new Error("the lab returned an invalid browse base");
          if (!root || !/^https?:$/.test(root.protocol) || root.username || root.password) throw new Error("the lab returned an invalid upstream address");
          if (!root.pathname.endsWith("/")) root.pathname += "/";
          root.search = ""; root.hash = "";
          session = { base: base.pathname, root };
          return true;
        } catch (err) {
          if (seq !== sessionSeq || !alive) return false;
          retryAt = Date.now() + 3000;
          setState(`Couldn't open the web surface: ${err.message}`, true);
          return false;
        } finally {
          if (seq === sessionSeq) sessionBusy = false;
        }
      };

      // Load a guest-local path in a fresh frame and record how history should change once it lands.
      const navigate = async (op) => {
        if (!alive) return;
        if (!surfaceAvailable(nodeId, s.id)) { unload(); dropSession(); setState("Waiting for the guest web surface…", true); syncBar(); return; }
        if (!session) {
          unload();
          setState("Loading…", true);
          if (!(await fetchSession()) || !alive) return;
        }
        const url = browseFrameURL(session.base, op.path);
        if (url === null) { toast("That address is outside this web surface.", "err"); return; }
        unload();
        pending = op;
        const f = frame = el("iframe", {
          class: "browser-frame", title: `${name} — ${s.name || s.id}`,
          sandbox: "allow-scripts allow-forms", referrerpolicy: "no-referrer", allow: "",
        });
        f.addEventListener("load", () => onLoad(f));
        f.src = url;
        view.prepend(f);
        setState("Loading…", true);
        syncBar();
      };
      const go = (delta) => {
        const i = hist.index + delta;
        if (i < 0 || i >= hist.entries.length) return;
        navigate({ kind: "go", index: i, path: hist.entries[i] });
      };
      // Reload refetches the session too, so a guest restarted between polls recovers.
      const reloadPage = () => {
        dropSession();
        navigate(hist.current ? { kind: "reload", path: hist.current } : { kind: "push", path: "/" });
      };

      // Documents that can't report their location (images, text, downloads shown inline) settle on the
      // path we asked for, or on the link target the guest announced just before leaving.
      const onLoad = (f) => {
        if (!alive || f !== frame) return;
        setState(`Connected · ${s.name || s.id}`, false);
        clearTimeout(settle);
        const p = pending, c = candidate && Date.now() - candidate.at < 30000 ? candidate : null;
        candidate = null;
        if (!p && !c) return;
        settle = setTimeout(() => {
          if (!alive || f !== frame) return;
          if (p && pending === p) { pending = null; hist.commit(p, p.path); fallback = { path: p.path, at: Date.now() }; }
          else if (!p && c) { hist.push(c.path); fallback = { path: c.path, at: Date.now() }; }
          syncBar();
        }, 150);
      };
      const onMessage = (e) => {
        if (!frame || e.source !== frame.contentWindow || e.origin !== "null" || !session) return;
        const d = e.data;
        if (!d || typeof d !== "object" || typeof d.type !== "string") return;
        const p = browseLocalPath(d.path);
        if (p === null || browseFrameURL(session.base, p) === null) return;
        if (d.type === "lab-web-navigation") {
          if (!pending) candidate = { path: p, at: Date.now() };
          return;
        }
        if (d.type !== "lab-web-location") return;
        candidate = null;
        if (pending) { const op = pending; pending = null; hist.commit(op, p); }
        else if (fallback && Date.now() - fallback.at < 2000) hist.replace(p); // late report from the same document
        else hist.push(p);
        fallback = null;
        syncBar();
      };

      // Follow the lab: drop the frame and private session when the surface goes away, and reopen the
      // current entry with a fresh session once it returns.
      const check = () => {
        if (!alive) return;
        const up = surfaceAvailable(nodeId, s.id);
        if (!up && (frame || session || sessionBusy)) {
          unload(); dropSession(); syncBar();
          setState("Surface stopped — waiting for the node to run again…", true);
        } else if (up && !frame && !sessionBusy && Date.now() >= retryAt) {
          navigate(hist.current ? { kind: "reload", path: hist.current } : { kind: "push", path: "/" });
        }
        watch = setTimeout(check, 1000);
      };

      view.append(msg);
      w.body.classList.add("browser-body");
      w.body.append(nav, view, el("div", { class: "browser-status fs-hide" }, status));
      window.addEventListener("message", onMessage);
      w.fullscreen = fs;
      w.focus = () => addr.focus();
      w.onClose = () => {
        alive = false; clearTimeout(watch); unload(); dropSession(); fs.dispose();
        window.removeEventListener("message", onMessage);
      };
      syncBar();
      navigate({ kind: "push", path: "/" });
      watch = setTimeout(check, 1000);
    },
  });
}

const KEYMAP = (() => {
  const m = {
    Enter: "ret", Escape: "esc", Backspace: "backspace", Tab: "tab", Space: "spc", Minus: "minus", Equal: "equal",
    BracketLeft: "bracket_left", BracketRight: "bracket_right", Backslash: "backslash", Semicolon: "semicolon",
    Quote: "apostrophe", Backquote: "grave_accent", Comma: "comma", Period: "dot", Slash: "slash", CapsLock: "caps_lock",
    ShiftLeft: "shift", ShiftRight: "shift_r", ControlLeft: "ctrl", ControlRight: "ctrl_r", AltLeft: "alt", AltRight: "alt_r",
    MetaLeft: "meta_l", MetaRight: "meta_r", ContextMenu: "menu", Insert: "insert", Delete: "delete", Home: "home", End: "end",
    PageUp: "pgup", PageDown: "pgdn", ArrowUp: "up", ArrowDown: "down", ArrowLeft: "left", ArrowRight: "right",
    NumLock: "num_lock", NumpadDecimal: "kp_decimal", NumpadAdd: "kp_add", NumpadSubtract: "kp_subtract",
    NumpadMultiply: "kp_multiply", NumpadDivide: "kp_divide", NumpadEnter: "kp_enter", PrintScreen: "print",
    ScrollLock: "scroll_lock", Pause: "pause", IntlBackslash: "less",
  };
  for (let c = 65; c <= 90; c++) m[`Key${String.fromCharCode(c)}`] = String.fromCharCode(c + 32);
  for (let i = 0; i <= 9; i++) { m[`Digit${i}`] = String(i); m[`Numpad${i}`] = `kp_${i}`; }
  for (let i = 1; i <= 12; i++) m[`F${i}`] = `f${i}`;
  return m;
})();

function openDisplay(nodeId, s, name) {
  mountSurface(sessionKey(nodeId, s.id), {
    build: (w) => {
      const base = surfacePath(nodeId, s);
      const img = el("img", { alt: "", draggable: "false" });
      const msg = el("div", { class: "disp-msg", text: "Connecting to display…" });
      const disp = el("div", { class: "display", tabindex: "0" }, img, msg);
      const pointerInfo = el("span", { class: "pointer-hint kv", text: "" });
      const pressed = new Set();
      let absolute = false, alive = true, paused = false, lastURL = null, timer = 0, socket = null, heldButtons = false;
      const send = (event) => {
        if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify(event));
      };
      const releaseAll = () => {
        flush();
        for (const key of pressed) send({ kind: "key", key, down: false });
        if (heldButtons) send({ kind: "pointer", x: 0, y: 0, absolute: false, buttons: [] });
        pressed.clear();
        heldButtons = false;
      };
      const bar = el("div", { class: "win-foot display-tools fs-hide", style: "padding:8px 12px;border-top:1px solid var(--border)" },
        pointerInfo,
        el("button", { class: "btn small", text: "Full screen", title: "Show the display full screen (Ctrl+Alt+F)", onclick: () => fs.enter() }),
        el("button", { class: "btn small", text: "Ctrl+Alt+Del", onclick: () => send({ kind: "keys", keys: ["ctrl", "alt", "delete"] }) }),
        el("button", { class: "btn small", text: "Release keys", title: "Release all held keys and buttons", onclick: () => { releaseAll(); toast("Released keys and buttons."); } }),
        el("button", { class: "btn small", text: "Type text…", onclick: async () => {
          const ta = el("textarea", { style: "width:100%;height:120px;background:var(--panel-2);border:1px solid var(--border-strong);border-radius:7px;padding:8px;font-family:var(--mono)" });
          setTimeout(() => ta.focus(), 0);
          const ok = await modal({ title: `Type into ${name}`, body: ta, buttons: [{ label: "Cancel" }, { label: "Send", value: true, primary: true }] });
          if (ok && ta.value) send({ kind: "text", text: ta.value });
        } }),
        el("a", { class: "btn small", href: `${base}/frame?save`, download: `${nodeId}-${s.id}.png`, text: "Screenshot", style: "text-decoration:none" }));
      // Full screen shows only the guest display plus a small control strip that slides away while the
      // pointer is elsewhere; it returns when the pointer nears the top edge, on touch, or on focus.
      const fsExit = el("button", { type: "button", class: "btn small", text: "Exit full screen", title: "Exit full screen (Esc)", onclick: () => fs.exit() });
      const fsBar = el("div", { class: "fs-bar", role: "toolbar", "aria-label": "Full screen controls" },
        el("span", { class: "fs-title", text: name }),
        el("button", { type: "button", class: "btn small", text: "Ctrl+Alt+Del", onclick: () => { send({ kind: "keys", keys: ["ctrl", "alt", "delete"] }); disp.focus(); } }),
        fsExit);
      let fsIdle = 0;
      const revealBar = (ms = 2500) => {
        fsBar.classList.remove("idle");
        clearTimeout(fsIdle);
        fsIdle = setTimeout(() => { if (!fsBar.matches(":hover, :focus-within")) fsBar.classList.add("idle"); else revealBar(ms); }, ms);
      };
      const fs = surfaceFullscreen(w, { onChange: (on) => {
        clearTimeout(fsIdle);
        if (on) revealBar(3500);
        // Leaving full screen also releases the pointer; keep keyboard input on the display either way.
        setTimeout(() => { if (alive) disp.focus(); }, 0);
      } });
      w.el.addEventListener("pointermove", (e) => { if (fs.active() && e.clientY < 56) revealBar(); });
      w.el.addEventListener("pointerdown", (e) => { if (fs.active() && e.pointerType === "touch") revealBar(); });
      w.body.style.display = "flex"; w.body.style.flexDirection = "column"; w.body.style.overflow = "hidden";
      disp.style.flex = "1";
      w.el.append(fsBar);
      const hint = S.view?.nodes?.[nodeId]?.message || recipeOf(nodeById(nodeId) || {})?.hint;
      appendAll(w.body, hint && hint !== "Machine started" ? el("div", { class: "kv fs-hide", style: "padding:6px 12px;border-bottom:1px solid var(--border);font-family:var(--sans)", text: hint }) : null, disp, bar);

      const fitFrame = () => {
        if (!img.naturalWidth || !img.naturalHeight) return;
        const scale = Math.min(disp.clientWidth / img.naturalWidth, disp.clientHeight / img.naturalHeight);
        img.style.width = `${Math.round(img.naturalWidth * scale)}px`;
        img.style.height = `${Math.round(img.naturalHeight * scale)}px`;
      };
      const resize = new ResizeObserver(fitFrame);
      resize.observe(disp);
      const updatePointerHint = () => {
        pointerInfo.textContent = absolute ? "" : document.pointerLockElement === img ? "Esc releases pointer" : "Click to capture pointer";
      };
      const lockChange = () => {
        updatePointerHint();
        if (document.pointerLockElement !== img && !absolute) releaseAll();
      };
      let latest = null, decoding = false;
      const showFrame = () => {
        if (!alive || !latest || decoding) return;
        decoding = true;
        const packet = latest;
        latest = null;
        const next = URL.createObjectURL(new Blob([packet.subarray(1)], { type: "image/png" }));
        img.onload = img.onerror = () => {
          decoding = false;
          if (lastURL) URL.revokeObjectURL(lastURL);
          if (!alive) { URL.revokeObjectURL(next); return; }
          lastURL = next;
          fitFrame();
          msg.hidden = true;
          showFrame();
        };
        img.src = next;
      };
      const connect = () => {
        clearTimeout(timer);
        if (!alive || paused) return;
        if (!surfaceAvailable(nodeId, s.id)) {
          msg.textContent = "Waiting for guest display…";
          msg.hidden = false;
          timer = setTimeout(connect, 1000);
          return;
        }
        const url = new URL(`${base}/display`, location.href);
        url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
        const connection = new WebSocket(url);
        socket = connection;
        connection.binaryType = "arraybuffer";
        connection.onmessage = (event) => {
          if (!alive || !(event.data instanceof ArrayBuffer)) return;
          const packet = new Uint8Array(event.data);
          const mode = packet[0] === 1;
          if (mode !== absolute) {
            releaseAll();
            absolute = mode;
            if (absolute && document.pointerLockElement === img) document.exitPointerLock();
          }
          updatePointerHint();
          latest = packet;
          showFrame();
        };
        connection.onclose = () => {
          pressed.clear(); heldButtons = false;
          if (!alive || paused || socket !== connection) return;
          if (document.pointerLockElement === img) document.exitPointerLock();
          msg.textContent = "Reconnecting to display…";
          msg.hidden = false;
          timer = setTimeout(connect, 750);
        };
      };

      // keyboard
      disp.addEventListener("keydown", (e) => {
        const k = KEYMAP[e.code];
        if (!k) return;
        e.preventDefault(); e.stopPropagation();
        if (e.repeat && pressed.has(k)) { send({ kind: "key", key: k, down: true }); return; }
        pressed.add(k); send({ kind: "key", key: k, down: true });
      });
      disp.addEventListener("keyup", (e) => {
        const k = KEYMAP[e.code];
        if (!k) return;
        e.preventDefault(); e.stopPropagation();
        pressed.delete(k); send({ kind: "key", key: k, down: false });
      });
      disp.addEventListener("blur", releaseAll);

      // pointer
      const buttonsOf = (b) => [b & 1 && "left", b & 2 && "right", b & 4 && "middle"].filter(Boolean);
      let pending = null, animation = 0;
      const flush = () => {
        cancelAnimationFrame(animation);
        animation = 0;
        if (pending) send(pending);
        pending = null;
      };
      const absPos = (e) => {
        const r = img.getBoundingClientRect();
        if (!r.width || !r.height) return null;
        return { x: Math.round(clamp((e.clientX - r.left) / r.width, 0, 1) * 32767), y: Math.round(clamp((e.clientY - r.top) / r.height, 0, 1) * 32767) };
      };
      const onPointer = (e, wheel = 0) => {
        if (!absolute && document.pointerLockElement !== img) return;
        const moving = e.type === "mousemove";
        const point = absolute ? absPos(e) : { x: moving ? e.movementX || 0 : 0, y: moving ? e.movementY || 0 : 0 };
        if (!point) return;
        const buttons = buttonsOf(e.buttons);
        const event = { kind: "pointer", ...point, absolute, buttons, wheel };
        if (moving) {
          if (pending && !absolute) { event.x += pending.x; event.y += pending.y; }
          pending = event;
          if (!animation) animation = requestAnimationFrame(flush);
        } else {
          // Send transitions in order even when motion arrived in the same frame.
          flush();
          send(event);
        }
        heldButtons = buttons.length > 0;
      };
      img.addEventListener("mousemove", (e) => onPointer(e));
      img.addEventListener("mousedown", (e) => {
        disp.focus();
        if (!absolute && document.pointerLockElement !== img) { img.requestPointerLock?.(); e.preventDefault(); return; }
        e.preventDefault(); onPointer(e);
      });
      img.addEventListener("mouseup", (e) => { e.preventDefault(); onPointer(e); });
      const outsideUp = (e) => { if (heldButtons && e.target !== img) onPointer(e); };
      window.addEventListener("mouseup", outsideUp);
      img.addEventListener("contextmenu", (e) => e.preventDefault());
      img.addEventListener("wheel", (e) => { e.preventDefault(); onPointer(e, e.deltaY < 0 ? 1 : -1); }, { passive: false });
      document.addEventListener("pointerlockchange", lockChange);

      w.fullscreen = fs;
      w.focus = () => disp.focus();
      w.dropChord = () => releaseAll();
      // A hidden display stops streaming frames and reconnects when it is shown again.
      w.onHide = () => {
        paused = true; clearTimeout(timer);
        releaseAll();
        if (document.pointerLockElement === img) document.exitPointerLock();
        const open = socket; socket = null; open?.close();
      };
      w.onShow = () => { paused = false; msg.textContent = "Connecting to display…"; msg.hidden = !!lastURL; connect(); disp.focus(); };
      w.onClose = () => {
        alive = false; clearTimeout(timer); clearTimeout(fsIdle);
        fs.dispose();
        releaseAll();
        socket?.close();
        resize.disconnect();
        if (document.pointerLockElement === img) document.exitPointerLock();
        document.removeEventListener("pointerlockchange", lockChange);
        window.removeEventListener("mouseup", outsideUp);
        if (lastURL) URL.revokeObjectURL(lastURL);
      };
      connect();
      setTimeout(() => disp.focus(), 0);
    },
  });
}

function openTerminal(nodeId, s, name) {
  mountSurface(sessionKey(nodeId, s.id), {
    build: (w) => {
      const cols = s.columns || 96, rows = s.rows || 28;
      const station = /3270/.test(`${s.id} ${s.name || ""}`);
      const out = el("div", { class: "term" });
      const status = el("span", { class: "note", text: "Connecting…" });
      const terminal = new Terminal({ cols, rows, scrollback: station ? 0 : 2000, fontSize: 13,
        fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace", cursorBlink: true,
        theme: { background: "#0b0b10", foreground: "#e3e3ea", cursor: "#e3e3ea" } });
      let alive = true, socket, retry, fitFrame = 0;
      const encoder = new TextEncoder();
      const send = (text) => {
        if (socket?.readyState !== WebSocket.OPEN) return;
        const bytes = encoder.encode(text);
        for (let i = 0; i < bytes.length; i += 4096) socket.send(bytes.subarray(i, i + 4096));
      };
      const fs = surfaceFullscreen(w, { keepEscape: true, onChange: (on) => {
        fsButton.textContent = on ? "Exit full screen" : "Full screen";
        setTimeout(() => { if (alive) terminal.focus(); }, 0);
      } });
      const fsButton = el("button", { class: "btn small", text: "Full screen", title: "Full screen (Ctrl+Alt+F)", onclick: () => fs.toggle() });
      const toolbar = el("div", { class: "win-foot display-tools serial-tools" }, status,
        el("span", { class: "kv term-size", text: `${cols}×${rows}` }),
        station ? el("span", { class: "kv term-keys", text: "F1–F12 PF1–12 · Shift+F PF13–24 · Esc Clear · PgUp/PgDn PA1/PA2" }) : null,
        station ? null : el("button", { class: "btn small", text: "Ctrl+C", onclick: () => { send("\x03"); terminal.focus(); } }),
        el("button", { class: "btn small", text: "Paste…", onclick: async () => {
          const input = el("textarea", { class: "terminal-paste", "aria-label": "Text to send" });
          setTimeout(() => input.focus(), 0);
          const ok = await modal({ title: `Send text to ${name}`, body: input, buttons: [{ label: "Cancel" }, { label: "Send", value: true, primary: true }] });
          if (ok && input.value) terminal.paste(input.value);
          terminal.focus();
        } }), fsButton);
      w.body.classList.add("terminal-body");
      w.body.append(out, toolbar);
      terminal.open(out);
      terminal.onData(send);
      // The guest fixes the screen size, so the font scales to fill the pane instead.
      const fit = (size) => {
        const width = out.clientWidth - 12, height = out.clientHeight - 12;
        if (!alive || width <= 0 || height <= 0) return;
        if (size === undefined) size = clamp(Math.floor(Math.min(width / (cols * 0.6), height / (rows * 1.17))), 8, 24);
        if (terminal.options.fontSize !== size) terminal.options.fontSize = size;
        cancelAnimationFrame(fitFrame);
        fitFrame = requestAnimationFrame(() => {
          const screen = out.querySelector(".xterm-screen");
          if (screen && size > 8 && (screen.offsetWidth > width || screen.offsetHeight > height)) fit(size - 1);
        });
      };
      const resize = new ResizeObserver(() => fit());
      resize.observe(out);
      // Function keys, Tab and Escape belong to the guest, not to the browser or the editor.
      out.addEventListener("keydown", (e) => { if (/^F\d+$/.test(e.key) || e.key === "Tab" || e.key === "Escape") e.preventDefault(); });
      const connect = () => {
        if (!alive) return;
        if (!surfaceAvailable(nodeId, s.id)) {
          status.textContent = "Waiting for guest console…";
          retry = setTimeout(connect, 1000);
          return;
        }
        const url = new URL(`${surfacePath(nodeId, s)}/serial`, location.href);
        url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
        const connection = new WebSocket(url);
        socket = connection;
        connection.binaryType = "arraybuffer";
        connection.onopen = () => { terminal.reset(); status.textContent = "Connected"; };
        connection.onmessage = (event) => { if (alive) terminal.write(new Uint8Array(event.data)); };
        connection.onclose = () => {
          if (!alive) return;
          status.textContent = "Reconnecting…";
          retry = setTimeout(connect, 750);
        };
      };
      connect();
      terminal.focus();
      w.fullscreen = fs;
      w.focus = () => terminal.focus();
      w.onShow = () => { fit(); terminal.focus(); };
      w.onClose = () => { alive = false; clearTimeout(retry); cancelAnimationFrame(fitFrame); resize.disconnect(); fs.dispose(); socket?.close(); terminal.dispose(); };
    },
  });
}

// ---------------------------------------------------------------- 5250 display station
// A native IBM i display station. The lab publishes each screen (long poll) with its attribute bytes
// and input fields; typing edits the fields locally, as a real station buffers input, and an AID key
// sends the changed fields and the cursor back.
function openStation(nodeId, s, name) {
  mountSurface(sessionKey(nodeId, s.id), {
    build: (w) => {
      const ROWS = s.rows || 24, COLS = s.columns || 80, CELLS = ROWS * COLS;
      const base = `${surfacePath(nodeId, s)}/station`;
      const grid = el("div", { class: "stn-screen", tabindex: "0", role: "application", "aria-label": `${name} 5250 display station` });
      const spans = [];
      for (let r = 0; r < ROWS; r++) {
        const line = el("div", { class: "stn-row" });
        for (let c = 0; c < COLS; c++) { const cell = el("span", { dataset: { cell: String(r * COLS + c) } }, " "); spans.push(cell); line.append(cell); }
        grid.append(line);
      }
      // Operator information area: keyboard state, insert mode, host status and the cursor address.
      const oiaLock = el("span", { class: "stn-lock" }), oiaMode = el("span", { class: "stn-mode" });
      const oiaState = el("span", { class: "stn-state", text: "Connecting…" }), oiaPos = el("span", { class: "stn-pos" });
      const oia = el("div", { class: "stn-oia" }, oiaLock, oiaMode, oiaState, oiaPos);
      const frame = el("div", { class: "stn-frame" }, grid, oia);
      const notes = el("div", { class: "stn-notes", hidden: true });
      const stage = el("div", { class: "stn" }, frame);

      let screen = null, version = 0, alive = true, ctrl = null, retry = 0, fitFrame = 0;
      let fieldAt = new Int16Array(CELLS).fill(-1), buffers = [], dirty = new Set();
      let cursor = 0, insert = false, sentRecords = -1, error = "";
      let negative = new Set(); // numeric-only fields left with Field−: their last digit carries the sign
      const fieldStart = (f) => (f.row - 1) * COLS + (f.col - 1);
      const layout = (x) => x.fields.map((f) => [f.index, f.row, f.col, f.length].join(",")).join(";");
      const locked = () => !screen || screen.inhibited || sentRecords === screen.records;

      function load(next) {
        notes.hidden = !next.notes;
        if (next.notes && notes.textContent !== next.notes) notes.textContent = next.notes;
        next.fields = next.fields || [];
        const changed = !screen || next.records !== screen.records;
        // A host update that keeps the same input fields leaves typing and the cursor alone; new fields start afresh.
        const keep = changed && screen && dirty.size > 0 && layout(next) === layout(screen);
        const previous = buffers;
        screen = next;
        if (changed) {
          fieldAt.fill(-1);
          buffers = [];
          next.fields.forEach((f, i) => {
            const start = fieldStart(f);
            for (let k = 0; k < f.length && start + k < CELLS; k++) if (start + k >= 0) fieldAt[start + k] = i;
            const text = f.hidden ? "" : f.text || "";
            buffers.push(keep && dirty.has(i) ? previous[i] : Array.from({ length: f.length }, (_, k) => text[k] || " "));
          });
          if (!keep) { dirty = new Set(); negative = new Set(); cursor = clamp((next.row - 1) * COLS + (next.col - 1), 0, CELLS - 1); }
        }
        draw();
      }
      // 5250 display attributes 0x20–0x3F: colour group in bits 3–4, high intensity, underline, reverse; 0x_7 is non-display.
      function cellClass(a) {
        const group = (a >> 3) & 3;
        let cls = `c${group}${a & 2 ? "h" : ""}`;
        if ((a & 7) === 7) return `${cls} nd`;
        if (a & 1) cls += " rv";
        if (a & 4) cls += " u";
        if (group === 2) cls += " cs";
        return cls;
      }
      function draw() {
        if (!screen) return;
        const attrs = screen.attrs || "", marks = screen.cells || "";
        for (let i = 0; i < CELLS; i++) {
          const a = parseInt(attrs.substr(2 * i, 2), 16) || 0x20;
          const fi = fieldAt[i];
          let ch = (screen.rows[(i / COLS) | 0] || "")[i % COLS] || " ";
          let cls = cellClass(a);
          if (marks[i] === "1") { ch = " "; cls = "c0"; } // the attribute byte's own cell shows as a blank
          if (fi >= 0) {
            const f = screen.fields[fi];
            ch = f.hidden ? " " : buffers[fi][i - fieldStart(f)];
            if (!f.bypass) cls += " in";
            // The sign of such a field lives in its last digit, so it is drawn beside that digit, not typed into the field.
            if (negative.has(fi) && i - fieldStart(f) === buffers[fi].join("").trimEnd().length - 1) cls += " neg";
          }
          if (i === cursor) cls += " cur";
          const cell = spans[i];
          if (cell.className !== cls) cell.className = cls;
          if (cell.textContent !== ch) cell.textContent = ch;
        }
        const wait = sentRecords === screen.records;
        oiaLock.textContent = screen.inhibited ? "X SYSTEM" : wait ? "X WAIT" : "";
        oiaLock.title = screen.inhibited ? "The host has locked the keyboard" : wait ? "Waiting for the host to answer. Right Ctrl resets the keyboard." : "";
        oiaMode.textContent = insert ? "INSERT" : "";
        oiaState.textContent = error || screen.status || "Ready";
        oiaState.classList.toggle("err", !!error);
        oiaPos.textContent = `${String(((cursor / COLS) | 0) + 1).padStart(2, "0")}/${String((cursor % COLS) + 1).padStart(2, "0")}`;
      }
      const inputFields = () => (screen ? screen.fields.map((f, i) => [i, f]).filter(([, f]) => !f.bypass) : []);
      const moveTo = (cell) => { cursor = ((cell % CELLS) + CELLS) % CELLS; draw(); };
      const editable = () => { const fi = fieldAt[cursor]; return fi >= 0 && !screen.fields[fi].bypass ? fi : -1; };
      function nextField(back) {
        const starts = inputFields().map(([, f]) => fieldStart(f)).sort((a, b) => a - b);
        if (!starts.length) return;
        const cur = fieldAt[cursor];
        if (back) {
          const before = starts.filter((x) => x < cursor && !(cur >= 0 && x === fieldStart(screen.fields[cur])));
          moveTo(before.length ? before.at(-1) : starts.at(-1));
        } else moveTo(starts.find((x) => x > cursor) ?? starts[0]);
      }
      // Field format word: the shift/edit type in bits 8–10, the adjust/fill code in bits 0–2, and option bits.
      const kind = (f) => ((f.ffw || 0) >> 8) & 7;
      const SIGNED = 7;
      const fill = (f) => (f.ffw || 0) & 7;
      const exitRequired = (f) => !!((f.ffw || 0) & 0x0200);
      const autoEnter = (f) => !!((f.ffw || 0) & 0x0010);
      // Positions that take data: a signed numeric field keeps its last position for the sign.
      const dataLength = (f) => (kind(f) === SIGNED ? f.length - 1 : f.length);
      const ACCEPTS = { 1: [/^[A-Za-z,.\- ]$/, "Alphabetic characters only"], 3: [/^[0-9+\-,. ]$/, "Numeric characters only"], 5: [/^[0-9]$/, "Digits only"], 7: [/^[0-9]$/, "Digits only; use Field+ or Field− for the sign"] };
      // An operator error: the key is refused and the reason shows in the status line until the next key.
      const refuse = (reason) => { error = reason; draw(); };
      // Leaving a field by filling it or by a field exit key; an auto-enter field then sends Enter.
      function leave(f) {
        if (autoEnter(f)) sendKey("ENTER"); else nextField(false);
      }
      function type(ch) {
        if (locked()) return;
        const fi = editable();
        if (fi < 0) { refuse("The cursor is not in an input field"); return; }
        const f = screen.fields[fi], buf = buffers[fi], pos = cursor - fieldStart(f), size = dataLength(f);
        if (pos >= size) { refuse("The last position holds the sign: use Field+ or Field−"); return; }
        const rule = ACCEPTS[kind(f)];
        if (rule && !rule[0].test(ch)) { refuse(rule[1]); return; }
        if (f.monocase) ch = ch.toUpperCase();
        if (insert) {
          if (buf[size - 1] !== " ") { refuse("No room to insert in this field"); return; }
          buf.splice(pos, 0, ch); buf.splice(size, 1);
        } else buf[pos] = ch;
        dirty.add(fi);
        negative.delete(fi);
        error = "";
        if (pos + 1 < size) moveTo(cursor + 1);
        else if (exitRequired(f)) draw(); // the field is full and waits for a field exit key
        else leave(f);
      }
      function erase(back) {
        if (locked()) return;
        if (back) {
          if (cursor === 0 || fieldAt[cursor - 1] < 0 || (fieldAt[cursor - 1] !== fieldAt[cursor] && fieldAt[cursor] >= 0)) return;
          cursor -= 1;
        }
        const fi = editable();
        if (fi < 0) { draw(); return; }
        const f = screen.fields[fi], buf = buffers[fi], pos = cursor - fieldStart(f), size = dataLength(f);
        if (pos >= size) buf[pos] = " "; // the sign position
        else { buf.splice(pos, 1); buf.splice(size - 1, 0, " "); }
        dirty.add(fi);
        negative.delete(fi);
        draw();
      }
      // Field Exit blanks the field from the cursor and moves on, right-adjusting where the format word asks.
      // Field+ and Field− do the same and, in a signed numeric field, leave the sign in its last position.
      function fieldExit(sign) {
        const fi = editable();
        if (fi < 0 || locked()) return;
        const f = screen.fields[fi], buf = buffers[fi], signed = kind(f) === SIGNED, size = dataLength(f);
        const zoned = sign === "-" && kind(f) === 3; // numeric only: the last digit takes the negative zone
        if (sign === "-" && !signed && !zoned) { refuse("Field− applies to numeric fields"); return; }
        if (zoned && !/[0-9]$/.test(buf.slice(0, Math.min(cursor - fieldStart(f), size)).join("").trimEnd())) { refuse("Field− needs a field ending in a digit"); return; }
        if (sign === "+" && !signed && kind(f) !== 3 && kind(f) !== 5) { refuse("Field+ applies to numeric fields"); return; }
        for (let k = Math.min(cursor - fieldStart(f), size); k < size; k++) buf[k] = " ";
        const pad = fill(f) === 5 ? "0" : fill(f) === 6 || signed ? " " : "";
        if (pad) {
          const data = buf.slice(0, size).join("").trimEnd();
          if (data.length) buf.splice(0, size, ...data.padStart(size, pad));
        }
        if (signed) buf[f.length - 1] = sign === "-" ? "-" : " ";
        if (zoned) negative.add(fi); else negative.delete(fi);
        dirty.add(fi);
        error = "";
        leave(f);
      }
      function reset() { sentRecords = -1; insert = false; error = ""; draw(); }
      async function sendKey(key) {
        if (!screen) return;
        const always = key === "SYSREQ" || key === "ATTN";
        if (locked() && !always) return;
        const fields = {};
        for (const fi of dirty) fields[screen.fields[fi].index] = buffers[fi].join("").replace(/\s+$/, "");
        const body = { records: screen.records, fields, row: ((cursor / COLS) | 0) + 1, col: (cursor % COLS) + 1, key };
        if (negative.size) body.negative = [...negative].map((fi) => screen.fields[fi].index);
        if (!always) sentRecords = screen.records;
        error = "";
        draw();
        try { await api("POST", `${base}/input`, body); }
        catch (err) { sentRecords = -1; error = `Send failed: ${err.message}`; draw(); }
      }
      grid.addEventListener("keydown", (e) => {
        if (e.ctrlKey && e.altKey) return; // console chords
        const k = e.key;
        if (error && k !== "Shift" && k !== "Control" && k !== "Alt") error = "";
        let handled = true;
        if (/^F([1-9]|1[0-2])$/.test(k)) { if (e.altKey && k === "F1") sendKey("HELP"); else sendKey(`PF${Number(k.slice(1)) + (e.shiftKey ? 12 : 0)}`); }
        else if (e.code === "NumpadEnter" || (k === "Enter" && e.ctrlKey)) fieldExit("");
        else if (e.code === "NumpadAdd") fieldExit("+");
        else if (e.code === "NumpadSubtract") fieldExit("-");
        else if (k === "Enter") sendKey("ENTER");
        else if (k === "PageUp") sendKey("ROLLDOWN");
        else if (k === "PageDown") sendKey("ROLLUP");
        else if (k === "Escape") sendKey(e.shiftKey ? "SYSREQ" : "ATTN");
        else if (k === "Tab") nextField(e.shiftKey);
        else if (k === "ArrowLeft") moveTo(cursor - 1);
        else if (k === "ArrowRight") moveTo(cursor + 1);
        else if (k === "ArrowUp") moveTo(cursor - COLS);
        else if (k === "ArrowDown") moveTo(cursor + COLS);
        else if (k === "Home") { const first = inputFields().map(([, f]) => fieldStart(f)).sort((a, b) => a - b)[0]; if (first !== undefined) moveTo(first); }
        else if (k === "End") { const fi = editable(); if (fi >= 0) { const f = screen.fields[fi]; moveTo(fieldStart(f) + Math.min(f.length - 1, buffers[fi].join("").trimEnd().length)); } }
        else if (k === "Backspace") erase(true);
        else if (k === "Delete") erase(false);
        else if (k === "Insert") { insert = !insert; draw(); }
        else if (k === "Control" && e.location === 2) reset(); // right Ctrl, as on PC5250
        else if (k.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) type(k);
        else handled = false;
        if (handled) { e.preventDefault(); e.stopPropagation(); }
      });
      grid.addEventListener("paste", (e) => {
        for (const ch of (e.clipboardData?.getData("text") || "").replace(/[\r\n]+/g, " ")) type(ch);
        e.preventDefault();
      });
      grid.addEventListener("mousedown", (e) => {
        const cell = e.target?.dataset?.cell;
        if (cell !== undefined) moveTo(Number(cell));
        grid.focus();
        e.preventDefault();
      });

      const fs = surfaceFullscreen(w, { keepEscape: true, onChange: (on) => { fsButton.textContent = on ? "Exit full screen" : "Full screen"; setTimeout(() => { if (alive) grid.focus(); }, 0); } });
      const fsButton = el("button", { class: "btn small", text: "Full screen", title: "Full screen (Ctrl+Alt+F)", onclick: () => fs.toggle() });
      const keyButton = (label, key, title) => el("button", { class: "btn small", text: label, title, onclick: () => { if (key === "RESET") reset(); else sendKey(key); grid.focus(); } });
      const pfRow = el("div", { class: "stn-pf", hidden: true }, Array.from({ length: 24 }, (_, i) => keyButton(`F${i + 1}`, `PF${i + 1}`, `PF${i + 1}`)),
        keyButton("Roll ↑", "ROLLUP", "Roll Up (Page Down)"), keyButton("Roll ↓", "ROLLDOWN", "Roll Down (Page Up)"), keyButton("Help", "HELP", "Help (Alt+F1)"), keyButton("Print", "PRINT", "Print"), keyButton("Clear", "CLEAR", "Clear"));
      const toolbar = el("div", { class: "win-foot display-tools serial-tools" },
        el("span", { class: "kv term-keys", title: "Enter Enter · F1–F12 PF1–12 · Shift+F PF13–24 · PgUp Roll Down · PgDn Roll Up · Tab next field · Ctrl+Enter or numpad Enter Field Exit · numpad + − Field+ Field− · Ins insert · Esc Attn · Shift+Esc SysReq · right Ctrl Reset · Alt+F1 Help",
          text: "F1–F12 PF · Shift+F PF13–24 · PgDn Roll Up · Ctrl+Enter Field Exit · Esc Attn · right Ctrl Reset" }),
        keyButton("Attn", "ATTN", "Attention (Esc)"), keyButton("SysReq", "SYSREQ", "System Request (Shift+Esc)"), keyButton("Reset", "RESET", "Unlock the keyboard locally (right Ctrl)"),
        el("button", { class: "btn small", text: "Keys", title: "Show the PF and command keys", onclick: () => { pfRow.hidden = !pfRow.hidden; fit(); grid.focus(); } }), fsButton);
      w.body.classList.add("station-body");
      w.body.append(stage, notes, pfRow, toolbar);

      // The station is a fixed 24×80; its type scales to fill the pane.
      const fit = () => {
        cancelAnimationFrame(fitFrame);
        fitFrame = requestAnimationFrame(() => {
          const width = stage.clientWidth - 28, height = stage.clientHeight - 20;
          if (width <= 0 || height <= 0) return;
          grid.style.fontSize = `${clamp(Math.floor(Math.min(width / (COLS * 0.602), height / ((ROWS + 1.6) * 1.28)) * 10) / 10, 7, 30)}px`;
        });
      };
      const resize = new ResizeObserver(fit);
      resize.observe(stage);

      const pollScreen = async () => {
        while (alive) {
          if (!surfaceAvailable(nodeId, s.id)) {
            // A stopped machine's session is gone: the next one starts its screen versions again.
            version = 0; sentRecords = -1;
            error = ""; oiaState.textContent = "Waiting for the display station…";
            await new Promise((resolve) => { retry = setTimeout(resolve, 1000); });
            continue;
          }
          try {
            ctrl = new AbortController();
            const res = await fetch(`${base}/screen?after=${version}`, { cache: "no-store", signal: ctrl.signal });
            if (res.status === 200) {
              const next = await res.json();
              version = next.version;
              if (sentRecords !== -1 && next.records !== sentRecords) sentRecords = -1;
              error = "";
              load(next);
            } else if (res.status === 204) version = 0; // quiet for a while: re-read the current screen, in case the session restarted unseen
            else throw new Error((await res.text().catch(() => "")).trim() || `${res.status} ${res.statusText}`);
          } catch (err) {
            if (!alive) return;
            version = 0;
            oiaState.textContent = `Disconnected: ${err.message}. Retrying…`;
            await new Promise((resolve) => { retry = setTimeout(resolve, 2000); });
          }
        }
      };
      pollScreen();
      w.fullscreen = fs;
      w.focus = () => grid.focus();
      w.onShow = () => { fit(); grid.focus(); };
      w.onClose = () => { alive = false; clearTimeout(retry); ctrl?.abort(); cancelAnimationFrame(fitFrame); resize.disconnect(); fs.dispose(); };
      setTimeout(() => grid.focus(), 0);
    },
  });
}

// ---------------------------------------------------------------- runtime logs
// The lab view carries an ordered, bounded log per node but no timestamps that
// order entries across nodes, so the panel groups entries by node.
const LOGS = { filter: "", win: null, sig: "", pending: false, follow: true };
const LOGS_WID = "logs";

function logNodeName(id) {
  return nodeById(id)?.name || (S.applied?.nodes || []).find((n) => n.id === id)?.name || id;
}
function logNodeIds() {
  const ids = [];
  const add = (id) => { if (id && !ids.includes(id)) ids.push(id); };
  for (const n of S.draft.nodes) add(n.id);
  for (const n of S.applied?.nodes || []) add(n.id);
  for (const id of Object.keys(S.view?.nodes || {})) add(id);
  return ids;
}
function logGroups(filter) {
  const nodes = S.view?.nodes || {};
  return logNodeIds().filter((id) => !filter || id === filter).map((id) => {
    const rt = nodes[id];
    const inDraft = !!nodeById(id);
    return { id, name: logNodeName(id), phase: rt?.phase || "", entries: rt?.log || [], inDraft, running: !!rt };
  });
}
function logLabNotes(filter) {
  const notes = [];
  if (S.view?.error) notes.push(`error — ${S.view.error}`);
  for (const o of S.view?.operation || []) {
    if (filter && o.node !== filter) continue;
    notes.push(`${o.node ? `${logNodeName(o.node)}: ` : ""}${o.action}${o.detail ? ` (${o.detail})` : ""}`);
  }
  return notes;
}
function logPlainText(filter) {
  const out = [];
  const notes = logLabNotes(filter);
  if (notes.length) out.push(`== Lab (${S.view?.state || "idle"}) ==`, ...notes, "");
  for (const g of logGroups(filter)) {
    if (!g.entries.length && filter !== g.id) continue;
    out.push(`== ${g.name}${g.name !== g.id ? ` (${g.id})` : ""}${g.phase ? ` · ${g.phase}` : ""} ==`);
    out.push(...(g.entries.length ? g.entries : ["(no entries)"]), "");
  }
  return out.join("\n").trim();
}
function logsSig() {
  return JSON.stringify([LOGS.filter, S.view?.state, S.view?.error, S.view?.operation, logGroups("").map((g) => [g.id, g.name, g.phase, g.entries, g.inDraft])]);
}
function phaseClass(p) { return /^(failed|error)$/.test(p) ? "err" : p === "running" ? "ok" : p ? "busy" : ""; }

function openLogs(nodeId = "") {
  LOGS.filter = nodeId || "";
  const dock = $("#logs-dock");
  if (dock.hidden) {
    dock.hidden = false;
    LOGS.win = { body: $("#logs-body"), setTitle: (t) => { $("#logs-title").textContent = t; } };
    LOGS.follow = true;
    applyCam();
  }
  LOGS.sig = "";
  renderLogs({ jump: true });
}
function closeLogs() {
  const dock = $("#logs-dock");
  if (dock.hidden) return;
  dock.hidden = true;
  LOGS.win = null; LOGS.pending = false;
  $("#logs-body").replaceChildren();
}
function toggleLogs() { if ($("#logs-dock").hidden) openLogs(); else closeLogs(); }
function logsSelectionActive() {
  const sel = document.getSelection();
  if (!sel || sel.isCollapsed || !sel.rangeCount || !LOGS.win) return false;
  return LOGS.win.body.querySelector(".logs-list")?.contains(sel.getRangeAt(0).commonAncestorContainer) || false;
}
function refreshLogs() {
  renderLogsBadge();
  if (!LOGS.win) return;
  if (logsSig() === LOGS.sig) return;
  // Do not replace text the user is selecting; apply the update once the selection clears.
  if (logsSelectionActive()) { LOGS.pending = true; setLogsNote(); return; }
  renderLogs();
}
document.addEventListener("selectionchange", () => {
  if (LOGS.pending && !logsSelectionActive()) { LOGS.pending = false; renderLogs(); }
});
function renderLogsBadge() {
  const badge = $("#logs-count");
  const failed = logGroups("").filter((g) => phaseClass(g.phase) === "err").length;
  const problems = failed + (S.view?.error ? 1 : 0);
  badge.hidden = !problems;
  badge.textContent = problems ? String(problems) : "";
  const parts = [failed ? `${failed} node${failed === 1 ? "" : "s"} failed` : "", S.view?.error ? "lab error" : ""].filter(Boolean);
  $("#logs-btn").title = parts.length ? `Runtime logs (L): ${parts.join(", ")}` : "Runtime logs (L): startup diagnostics reported by each machine";
  $("#logs-btn").setAttribute("aria-label", parts.length ? `Logs, ${parts.join(", ")}` : "Logs");
}
function setLogsNote() {
  const note = LOGS.win?.body.querySelector(".logs-foot .note");
  if (!note) return;
  const groups = logGroups(LOGS.filter);
  const n = groups.reduce((t, g) => t + g.entries.length, 0);
  const shown = groups.filter((g) => g.entries.length).length;
  note.textContent = LOGS.pending ? "Updates paused while text is selected."
    : `${n} entr${n === 1 ? "y" : "ies"}${LOGS.filter ? "" : ` from ${shown} machine${shown === 1 ? "" : "s"}`} · each machine keeps its most recent entries`;
}
function renderLogs({ jump = false } = {}) {
  const w = LOGS.win;
  if (!w) return;
  LOGS.sig = logsSig();
  LOGS.pending = false;
  const prevList = w.body.querySelector(".logs-list");
  const prevScroll = prevList ? prevList.scrollTop : 0;
  const atBottom = prevList ? prevList.scrollHeight - prevList.scrollTop - prevList.clientHeight < 8 : true;
  const active = document.activeElement;
  const focusKey = active && w.body.contains(active) ? active.dataset.key : null;

  if (LOGS.filter && !logNodeIds().includes(LOGS.filter)) LOGS.filter = "";
  w.setTitle(LOGS.filter ? `Logs · ${logNodeName(LOGS.filter)}` : "Logs · all machines");
  const ids = logNodeIds();
  const nodes = S.view?.nodes || {};
  const select = el("select", { class: "field logs-filter", "aria-label": "Show logs from", "data-key": "filter",
    onchange: (e) => { LOGS.filter = e.target.value; renderLogs({ jump: true }); } },
    el("option", { value: "", text: "All machines" }),
    ids.map((id) => {
      const count = nodes[id]?.log?.length || 0;
      return el("option", { value: id, selected: id === LOGS.filter, text: `${logNodeName(id)}${count ? ` (${count})` : ""}${nodeById(id) ? "" : " (not in draft)"}` });
    }));
  const follow = el("label", { class: "logs-follow" },
    el("input", { type: "checkbox", checked: LOGS.follow, "data-key": "follow", onchange: (e) => { LOGS.follow = e.target.checked; if (LOGS.follow) { const l = w.body.querySelector(".logs-list"); l.scrollTop = l.scrollHeight; } } }),
    "Follow new entries");
  const copy = el("button", { class: "btn small", text: "Copy", "data-key": "copy", title: "Copy the shown entries as plain text", onclick: () => copyLogs() });
  const head = el("div", { class: "logs-head" }, el("label", { class: "logs-label", text: "Source" }), select, follow, copy);

  const list = el("div", { class: "logs-list", tabindex: "0", role: "region", "aria-label": LOGS.filter ? `Log entries from ${logNodeName(LOGS.filter)}` : "Log entries grouped by node" });
  const notes = logLabNotes(LOGS.filter);
  if (notes.length) {
    list.append(el("section", { class: `log-group lab ${S.view?.error ? "err" : ""}`, "aria-label": "Lab operation" },
      el("h3", { class: "log-src" }, el("span", { class: "log-name", text: "Lab" }), el("span", { class: `pill ${S.view?.error ? "error" : "busy"}`, text: S.view?.state || "idle" })),
      el("pre", { class: "log-lines", text: notes.join("\n") })));
  }
  const groups = logGroups(LOGS.filter);
  const withEntries = groups.filter((g) => g.entries.length);
  for (const g of LOGS.filter ? groups : withEntries) {
    const cls = phaseClass(g.phase);
    list.append(el("section", { class: `log-group ${cls}`, "aria-label": `${g.name} log` },
      el("h3", { class: "log-src" },
        el("span", { class: "log-name", text: g.name }),
        g.name !== g.id ? el("span", { class: "log-id", text: g.id }) : null,
        el("span", { class: `pill ${cls === "err" ? "error" : cls === "ok" ? "running" : cls}`, text: g.phase || "not running" }),
        !g.inDraft ? el("span", { class: "badge", text: "not in draft" }) : null,
        el("span", { class: "log-acts" },
          !LOGS.filter && ids.length > 1 ? el("button", { class: "btn small", text: "Only this", onclick: () => { LOGS.filter = g.id; renderLogs({ jump: true }); } }) : null,
          g.inDraft ? el("button", { class: "btn small", text: "Inspect", title: `Open ${g.name} runtime properties`, onclick: () => openInspector(g.id, "Runtime") }) : null)),
      g.entries.length
        ? el("pre", { class: "log-lines", text: g.entries.join("\n") })
        : el("div", { class: "log-empty", text: g.running ? "No entries reported yet." : "Not started. Entries appear once this machine starts." })));
  }
  if (!list.childElementCount || (!LOGS.filter && !withEntries.length && !notes.length)) {
    const st = S.view?.state || "idle";
    list.replaceChildren(el("div", { class: "lib-state logs-empty" },
      el("div", { class: "big", text: st === "idle" ? "No runtime logs yet" : "Waiting for diagnostics" }),
      el("div", { class: "small", text: !S.draft.nodes.length && !ids.length
        ? "Add a machine and start it. Each machine reports its startup phases and failures here."
        : st === "idle" ? "Start the lab or a single machine. Each machine reports its startup phases and failures here."
        : "No machine has reported an entry yet. This panel updates live." }),
      st === "idle" && S.draft.nodes.length ? el("button", { class: "btn small primary", text: "Start lab", onclick: planAndApply }) : null));
  }
  const foot = el("div", { class: "win-foot logs-foot" }, el("span", { class: "note", role: "status" }));
  w.body.replaceChildren(head, list, foot);
  setLogsNote();
  // A single node reads newest-last; the grouped view opens at the top so every source is visible in order.
  if (jump) list.scrollTop = LOGS.filter ? list.scrollHeight : 0;
  else if (LOGS.follow && atBottom && prevList) list.scrollTop = list.scrollHeight;
  else list.scrollTop = prevScroll;
  if (focusKey) w.body.querySelector(`[data-key="${CSS.escape(focusKey)}"]`)?.focus();
}
async function copyLogs() {
  const text = logPlainText(LOGS.filter);
  if (!text) { toast("Nothing to copy yet."); return; }
  try {
    if (!navigator.clipboard) throw new Error("Clipboard unavailable; select the text in the panel instead.");
    await navigator.clipboard.writeText(text);
    toast(LOGS.filter ? `Copied ${logNodeName(LOGS.filter)} log.` : "Copied runtime logs.");
  } catch (err) { toast(err.message, "err"); }
}

// ---------------------------------------------------------------- plan / apply / power / save
// Apply brings the whole draft up and saves it. Run starts or stops chosen
// machines and leaves the saved lab alone.
const ACTION_ORDER = { rebuild: 0, restart: 1, start: 2, stop: 3, live: 4, layout: 5 };
async function planAndApply() {
  if (labBusy()) { toast("Wait for the current lab operation to finish."); return; }
  const def = normalizeDefinition(S.draft);
  let plan;
  try { plan = await api("POST", "/api/plan", def); }
  catch (err) { toast(`Plan failed: ${err.message}`, "err"); return; }
  showPlan(def, plan, "apply");
}
async function showPlan(def, plan, mode) {
  const changes = plan.changes || [], issues = plan.issues || [];
  const applied = normalizeDefinition(S.applied || {});
  const nameOf = (id) => nodeById(id, def)?.name || nodeById(id)?.name || nodeById(id, applied)?.name || id || "Lab";
  const body = el("div", { class: "plan" });
  if (issues.length) {
    const byNode = new Map();
    for (const issue of issues) { if (!byNode.has(issue.node)) byNode.set(issue.node, []); byNode.get(issue.node).push(issue); }
    body.append(el("div", { class: "plan-h err", text: `${issues.length} issue${issues.length === 1 ? "" : "s"} to resolve first` }),
      el("div", { class: "plan-list" }, [...byNode].map(([id, entries]) => {
        const node = nodeById(id);
        const mediaIssue = node && entries.some((issue) => recipeOf(node)?.media.some((slot) => slot.key === issue.field));
        return el("div", { class: "plan-row issue" },
          el("span", { class: "plan-act err", text: "issue" }),
          el("div", { class: "what" }, el("b", { text: id ? nameOf(id) : "Lab" }), entries.map((issue) => el("div", { class: "why", text: issue.message }))),
          node ? el("button", { class: "btn small", text: mediaIssue ? "Choose media" : "Edit", onclick: () => { closeModal(); openInspector(id, mediaIssue ? "Media" : undefined); } }) : null);
      })));
  }
  const byNode = new Map();
  for (const c of changes) { if (!byNode.has(c.node)) byNode.set(c.node, []); byNode.get(c.node).push(c); }
  const groups = [...byNode].map(([id, list]) => {
    list.sort((a, b) => (ACTION_ORDER[a.action] ?? 9) - (ACTION_ORDER[b.action] ?? 9));
    return { id, action: list[0].action, list };
  }).sort((a, b) => (ACTION_ORDER[a.action] ?? 9) - (ACTION_ORDER[b.action] ?? 9));
  const real = groups.filter((g) => g.action !== "layout"), layout = groups.filter((g) => g.action === "layout");
  const counts = {};
  for (const g of real) counts[g.action] = (counts[g.action] || 0) + 1;
  if (real.length) {
    body.append(el("div", { class: "plan-h", text: Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(" · ") }),
      el("div", { class: "plan-list" }, real.map((g) => el("div", { class: "plan-row" },
        el("span", { class: `plan-act ${g.action}`, text: g.action }),
        el("div", { class: "what" }, el("b", { text: nameOf(g.id) }),
          g.list.filter((c) => c.action !== "layout").map((c) => el("div", { class: "why", text: c.detail })))))));
  } else if (!issues.length) body.append(el("div", { class: "plan-h", text: layout.length ? "No machine restarts" : "The running lab already matches this draft." }));
  if (layout.length) body.append(el("div", { class: "plan-note", text: `${layout.length} label or layout update${layout.length === 1 ? "" : "s"} with no effect on the guests.` }));
  if (real.some((g) => g.action === "rebuild")) body.append(el("div", { class: "plan-note", text: "A rebuild replaces the guest's temporary disk; changes made inside the guest are lost." }));
  body.append(el("div", { class: "plan-note", text: mode === "apply" ? (isDirty() ? "Applying also saves this draft as the lab definition." : "") : "The saved lab definition is not changed." }));
  const n = real.length + layout.length;
  const go = await modal({
    title: mode === "apply" ? (S.applied ? "Apply changes" : "Start lab") : "Review machine changes", body, wide: true,
    buttons: [{ label: "Cancel" }, { label: n ? `Apply ${n} change${n === 1 ? "" : "s"}` : "Nothing to apply", value: true, primary: true, disabled: issues.length > 0 || !n }],
  });
  if (!go) return;
  try {
    const v = await api("POST", mode === "apply" ? "/api/apply" : "/api/run", def);
    if (mode === "apply") adoptSaved(v);
    ingestView(v, { adopt: false });
    toast("Apply started.", "ok");
  } catch (err) { toast(`Apply failed: ${err.message}`, "err"); }
  schedulePoll(300);
}
// Machines a start needs first: its switch and its domain controller.
function startClosure(ids) {
  const out = new Set(ids), queue = [...ids];
  const want = (dep) => { if (dep && !out.has(dep) && !isLive(dep) && nodeById(dep)) { out.add(dep); queue.push(dep); } };
  while (queue.length) {
    const n = nodeById(queue.pop());
    if (!n) continue;
    if (n.recipe !== "switch") {
      for (const l of S.draft.links) {
        const far = l.a.node === n.id ? l.b.node : l.b.node === n.id ? l.a.node : null;
        if (far && nodeById(far)?.recipe === "switch") want(far);
      }
    }
    if (typeof n.config?.domain === "string") want(n.config.domain);
  }
  return out;
}
// The running lab with some machines stopped and others started from the draft.
// Machines left alone keep their running definition, so their draft edits wait for Apply.
function powerDefinition(start, stop) {
  const applied = S.applied ? normalizeDefinition(S.applied) : emptyDefinition();
  const def = { version: 1, name: S.draft.name, nodes: [], links: [] };
  for (const n of applied.nodes) if (!stop.has(n.id) && !start.has(n.id)) def.nodes.push(n);
  for (const id of start) { const n = nodeById(id); if (n) def.nodes.push(clone(n)); }
  const has = new Set(def.nodes.map((n) => n.id)), seen = new Set();
  const add = (l) => { if (has.has(l.a.node) && has.has(l.b.node) && !seen.has(linkSig(l))) { seen.add(linkSig(l)); def.links.push(clone(l)); } };
  for (const l of applied.links) if (!start.has(l.a.node) && !start.has(l.b.node)) add(l);
  for (const l of S.draft.links) if (start.has(l.a.node) || start.has(l.b.node)) add(l);
  return def;
}
async function runTarget(def, expect, verb) {
  let plan;
  try { plan = await api("POST", "/api/plan", def); }
  catch (err) { toast(`Plan failed: ${err.message}`, "err"); return false; }
  const real = (plan.changes || []).filter((c) => c.action !== "layout");
  if ((plan.issues || []).length || real.some((c) => expect.get(c.node) !== c.action)) { showPlan(def, plan, "run"); return false; }
  if (!real.length) { toast("Nothing to do."); return false; }
  try { ingestView(await api("POST", "/api/run", def), { adopt: false }); toast(verb); }
  catch (err) { toast(`${err.message}`, "err"); return false; }
  schedulePoll(300);
  return true;
}
async function power(action, ids) {
  if (labBusy()) { toast("Wait for the current lab operation to finish."); return; }
  const names = (list) => list.map((id) => nodeById(id)?.name || id).join(", ");
  if (action === "start") {
    const off = ids.filter((id) => nodeById(id) && !isLive(id));
    if (!off.length) return;
    const start = startClosure(off);
    const extra = [...start].filter((id) => !off.includes(id));
    await runTarget(powerDefinition(start, new Set()), new Map([...start].map((id) => [id, "start"])),
      `Starting ${names(off)}${extra.length ? ` with ${names(extra)}` : ""}.`);
    return;
  }
  const live = ids.filter(isLive);
  if (!live.length) return;
  const ok = await modal({ title: action === "restart" ? `Rebuild ${names(live)}` : `Stop ${names(live)}`,
    body: el("div", { text: action === "restart" ? "The machine stops and is built again from the draft. Its temporary disk is replaced." : "The machine stops and its temporary disk is discarded. Other machines keep running." }),
    buttons: [{ label: "Cancel" }, { label: action === "restart" ? "Rebuild" : "Stop", value: true, primary: true }] });
  if (!ok) return;
  const started = await runTarget(powerDefinition(new Set(), new Set(live)), new Map(live.map((id) => [id, "stop"])), `Stopping ${names(live)}.`);
  if (started && action === "restart") S.chain = { start: live };
}
// The server stores a normalized definition (it drops empty defaults), so the draft follows it after a save.
function adoptSaved(v) {
  if (!v?.definition) return;
  S.saved = normalizeDefinition(v.definition);
  S.draft = clone(S.saved);
  pruneSelection();
  storeDraft();
}
async function stopLab() {
  const ok = await modal({ title: "Stop lab", body: el("div", { text: "Stop every running machine in this lab? Guest disks are temporary, so changes inside the guests are lost." }),
    buttons: [{ label: "Cancel" }, { label: "Stop all", value: true, primary: true }] });
  if (!ok) return;
  S.chain = null;
  try { ingestView(await api("POST", "/api/stop", {})); toast("Stopping lab."); }
  catch (err) { toast(`Stop failed: ${err.message}`, "err"); }
  schedulePoll(300);
}
async function save() {
  try {
    const v = await api("PUT", "/api/lab", normalizeDefinition(S.draft));
    adoptSaved(v);
    ingestView(v, { adopt: false });
    toast("Lab saved.", "ok");
  } catch (err) { toast(`Save failed: ${err.message}`, "err"); }
  renderChrome();
}
function exportDefinition() {
  const def = normalizeDefinition(S.draft);
  for (const n of def.nodes) {
    n.media = {};
    for (const f of recipeOf(n)?.fields || []) if (f.kind === "password") delete n.config[f.key];
  }
  const blob = new Blob([JSON.stringify(def, null, 2) + "\n"], { type: "application/json" });
  const a = el("a", { href: URL.createObjectURL(blob), download: `${slug(def.name)}.lab.json` });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  toast("Exported without media bindings.");
}
async function importDefinition(file) {
  let parsed;
  try { parsed = JSON.parse(await file.text()); }
  catch (err) { toast(`Import failed: ${err.message}`, "err"); return; }
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.nodes)) { toast("Import failed: not a lab definition.", "err"); return; }
  const def = normalizeDefinition(parsed);
  const unknown = [...new Set(def.nodes.filter((n) => !S.recipes.has(n.recipe)).map((n) => n.recipe))];
  replaceDraft(def);
  S.sel.nodes.clear(); fitView();
  toast(`Imported “${def.name}” as draft.${unknown.length ? ` Unknown systems: ${unknown.join(", ")}` : ""}`, unknown.length ? "err" : "ok");
}

// ---------------------------------------------------------------- polling
// The view is fetched with its ETag, so an unchanged lab costs a 304. Nothing
// is polled while the tab is hidden, and an idle lab is checked rarely.
let lastViewKey = "", lastQuietKey = "", viewTag = "", pollTimer = 0;
function ingestView(v, { adopt = true } = {}) {
  if (!v || typeof v !== "object") return;
  const viewKey = JSON.stringify(v);
  const same = viewKey === lastViewKey;
  lastViewKey = viewKey;
  if (same && adopt) return;
  recordActivity(v);
  // A view that differs only in console lines updates those lines and leaves the rest of the page alone.
  const quietKey = JSON.stringify(v, (k, value) => (k === "activity" ? undefined : value));
  const quiet = quietKey === lastQuietKey && adopt && !!S.view;
  lastQuietKey = quietKey;
  if (quiet) { S.view = v; refreshActivity(); return; }
  const prevSaved = S.saved ? defKey(S.saved) : null;
  const wasDirty = S.saved ? isDirty() : true;
  S.view = v;
  S.applied = v.applied ?? null;
  if (v.definition) {
    const next = normalizeDefinition(v.definition);
    const changed = prevSaved !== JSON.stringify(next);
    S.saved = next;
    // Adopt server definition only when the user has no unsaved draft.
    if (adopt && changed && !wasDirty && prevSaved !== null) { S.draft = clone(next); pruneSelection(); }
  }
  renderAll();
  if (S.chain && !labBusy()) {
    const chain = S.chain; S.chain = null;
    if (v.state !== "failed") power("start", chain.start);
  }
}
function setConn(ok, detail = "") {
  $("#conn").className = `conn ${ok ? "ok" : "bad"}`;
  $("#conn-text").textContent = ok ? "connected" : "disconnected";
  $("#conn").title = detail;
}
function pollDelay() {
  const st = S.view?.state;
  if (st === "applying" || st === "stopping" || S.chain) return 700;
  if (Object.values(S.view?.nodes || {}).some((n) => STARTUP.has(n.phase))) return 1000;
  if (S.applied || st === "failed" || st === "running") return 2000;
  return 10000;
}
function schedulePoll(delay = pollDelay()) {
  clearTimeout(pollTimer);
  if (document.hidden) return;
  pollTimer = setTimeout(poll, delay);
}
async function poll() {
  if (S.polling) return;
  S.polling = true;
  clearTimeout(pollTimer);
  try {
    const res = await fetch("/api/lab", { cache: "no-store", headers: viewTag ? { "If-None-Match": viewTag } : {} });
    if (res.status !== 304) {
      if (!res.ok) throw new Error((await res.text().catch(() => "")).trim() || `${res.status} ${res.statusText}`);
      viewTag = res.headers.get("ETag") || "";
      ingestView(await res.json());
    }
    setConn(true);
  } catch (err) {
    viewTag = "";
    setConn(false, err.message);
  } finally {
    S.polling = false;
    schedulePoll();
  }
}
document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); else clearTimeout(pollTimer); });

// ---------------------------------------------------------------- commands
const COMMANDS = [
  { id: "new-machine", label: "New machine…", hint: "Add a machine by operating system", key: "N", run: () => openPicker("os") },
  { id: "templates", label: "Start from template…", key: "T", run: () => openPicker("templates") },
  { id: "software", label: "Software library…", hint: "Add applications to guests", key: "S", run: () => openLibrary() },
  { id: "apply", label: "Apply: review plan and start or update the lab", key: "A", run: () => planAndApply() },
  { id: "stop", label: "Stop all machines", when: () => !!S.applied || labBusy(), run: () => stopLab() },
  { id: "save", label: "Save lab", key: "Ctrl+S", run: () => save() },
  { id: "view-machines", label: "View: machines", key: "1", run: () => setView("machines") },
  { id: "view-topology", label: "View: topology", key: "2", run: () => setView("topology") },
  { id: "view-console", label: "View: console", hint: "Displays, terminals and web surfaces of running machines", key: "3", run: () => setView("console") },
  { id: "logs", label: "Toggle logs", key: "L", run: () => toggleLogs() },
  { id: "fit", label: "Topology: fit to view", key: "F", run: () => { setView("topology"); fitView(); } },
  { id: "tidy", label: "Topology: tidy layout", hint: "Arrange machines under their switches", run: () => { setView("topology"); tidy(); } },
  { id: "undo", label: "Undo", key: "Ctrl+Z", when: () => S.undo.length > 0, run: () => undo() },
  { id: "redo", label: "Redo", key: "Ctrl+Shift+Z", when: () => S.redo.length > 0, run: () => redo() },
  { id: "export", label: "Export definition", run: () => exportDefinition() },
  { id: "import", label: "Import definition…", run: () => $("#import-file").click() },
  { id: "new", label: "New blank lab", run: () => labAction("new") },
  { id: "reload", label: "Reset draft to saved lab", run: () => labAction("reload") },
  { id: "revert", label: "Reset draft to running lab", when: () => !!S.applied, run: () => labAction("revert") },
  { id: "keys", label: "Keyboard shortcuts", key: "?", run: () => showKeys() },
];
function runCommand(id) { COMMANDS.find((c) => c.id === id)?.run(); }
async function labAction(act) {
  if (act === "new") {
    if (S.draft.nodes.length && !(await modal({ title: "New blank lab", body: el("div", { text: "Clear every machine from the draft? The saved lab is unchanged until you save." }), buttons: [{ label: "Cancel" }, { label: "Clear draft", value: true, primary: true }] }))) return;
    replaceDraft(emptyDefinition()); S.sel.nodes.clear(); fitView();
  } else if (act === "reload") {
    if (S.saved) { replaceDraft(S.saved); fitView(); toast("Draft reset to the saved lab."); }
  } else if (act === "template") openPicker("templates");
  else if (act === "import") $("#import-file").click();
  else if (act === "export") exportDefinition();
  else if (act === "revert") {
    if (!S.applied) { toast("Nothing is running.", "err"); return; }
    replaceDraft(S.applied); toast("Draft reset to the running lab.");
  }
}
function showKeys() {
  const rows = [
    ["Ctrl K", "Search machines, systems and commands"], ["N", "New machine"], ["T", "Templates"], ["S", "Software library"],
    ["A", "Review plan and apply"], ["Ctrl S", "Save lab"], ["1 / 2 / 3", "Machines / topology / console"], ["L", "Logs"], ["/", "Filter machines"],
    ["↑ ↓  J K", "Select machine"], ["Enter", "Edit selected machine"], ["O", "Open its display, serial or browser"], ["P", "Start or stop it"],
    ["Del", "Delete selection"], ["Shift F10", "Machine menu"], ["Esc", "Close panel, clear selection"], ["Ctrl Z / Ctrl Shift Z", "Undo / redo"],
    ["V  H  C  F", "Topology: select, pan, connect, fit"], ["Space drag", "Topology: pan"],
    ["Ctrl Alt 1…9", "Console: surface by position"], ["Ctrl Alt ← →", "Console: previous / next surface"], ["Ctrl Alt ↑ ↓", "Console: previous / next machine"],
    ["Ctrl Alt F", "Console: full screen"], ["Ctrl Alt M", "Console: back to machines"],
  ];
  modal({ title: "Keyboard shortcuts", wide: true, buttons: [{ label: "Close", primary: true }],
    body: el("div", { class: "keys" }, rows.map(([k, d]) => [el("kbd", { text: k }), el("span", { text: d })])) });
}

// ---------------------------------------------------------------- pickers: systems, templates, command palette
const pickerBack = $("#picker-back"), picker = $("#picker");
const PICK = { mode: "", q: "", index: 0, group: "", attach: undefined, proven: false, rows: [], opener: null };
function closePicker() {
  if (pickerBack.hidden) return;
  pickerBack.hidden = true;
  picker.replaceChildren();
  PICK.mode = "";
  const back = PICK.opener; PICK.opener = null;
  if (back?.isConnected) back.focus?.({ preventScroll: true });
}
function openPicker(mode, { group = "" } = {}) {
  if (!$("#modal-back").hidden || !libBack.hidden) return;
  closeNodeMenu(false);
  menu.hidden = true;
  if (pickerBack.hidden) PICK.opener = document.activeElement;
  Object.assign(PICK, { mode, q: "", index: 0, group });
  pickerBack.hidden = false;
  picker.className = `picker mode-${mode}`;
  picker.setAttribute("aria-label", mode === "os" ? "New machine" : mode === "templates" ? "Templates" : "Command palette");
  const input = el("input", { id: "pk-q", type: "text", spellcheck: "false", autocomplete: "off",
    placeholder: mode === "os" ? "New machine: search systems, e.g. “nt 4”, “dos 6”, “linux”" : mode === "templates" ? "Search templates" : "Go to machine, add a system, run a command",
    oninput: () => { PICK.q = input.value; PICK.index = 0; drawPicker(); } });
  picker.replaceChildren(el("div", { class: "pk-head" }, el("span", { class: "pk-mode", text: mode === "os" ? "new machine" : mode === "templates" ? "template" : ">" }), input, el("kbd", { text: "esc" })),
    el("div", { class: "pk-body" }), el("div", { class: "pk-foot" }));
  drawPicker();
  input.focus();
}
function matchWords(hay, words) { return words.every((w) => hay.includes(w)); }
function drawPicker() {
  const words = PICK.q.toLowerCase().split(/\s+/).filter(Boolean);
  const body = picker.querySelector(".pk-body"), foot = picker.querySelector(".pk-foot");
  const scroll = body.querySelector(".pk-list")?.scrollTop || 0;
  PICK.rows = [];
  if (PICK.mode === "os") drawSystems(body, foot, words);
  else if (PICK.mode === "templates") drawTemplates(body, foot, words);
  else drawPalette(body, foot, words);
  PICK.index = clamp(PICK.index, 0, Math.max(0, PICK.rows.length - 1));
  const list = body.querySelector(".pk-list");
  if (list) list.scrollTop = scroll;
  markPicked();
}
function markPicked() {
  picker.querySelectorAll(".pk-row").forEach((row) => row.classList.toggle("active", +row.dataset.i === PICK.index));
  picker.querySelector(".pk-row.active")?.scrollIntoView({ block: "nearest" });
  PICK.rows[PICK.index]?.info?.();
}
function pickerRow(i, attrs, ...kids) {
  return el("div", { class: "pk-row", role: "option", dataset: { i }, ...attrs,
    onmousemove: () => { if (PICK.index !== i) { PICK.index = i; markPicked(); } },
    onclick: (e) => { PICK.index = i; PICK.rows[i]?.run(e.shiftKey); } }, ...kids);
}
function attachChoice() {
  const switches = switchNodes();
  if (PICK.attach !== undefined && (PICK.attach === "" || PICK.attach === "+new" || switches.some((s) => s.id === PICK.attach))) return PICK.attach;
  return switches.length === 1 ? switches[0].id : "";
}
function drawSystems(body, foot, words) {
  const all = catalogGroups();
  // Each word must start a word in the title, ID, family, group or section ("nt" finds NT, not Ubuntu);
  // a four-digit word may also match the release year.
  const starts = words.map((w) => new RegExp(`(^|[^a-z0-9])${w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`));
  const proven = S.catalog.recipes.filter((r) => r.verified).length;
  if (!proven) PICK.proven = false;
  const groups = catalogGroups((r) => {
    if (PICK.proven && !r.verified) return false;
    const hay = `${r.title} ${r.id} ${r.family} ${r.group} ${lineage(r).section}`.toLowerCase(), year = String(releaseYear(r) ?? "");
    return starts.every((re, i) => re.test(hay) || (/^\d{4}$/.test(words[i]) && words[i] === year));
  });
  if (PICK.group && !groups.some((g) => g.name === PICK.group)) PICK.group = "";
  const total = groups.reduce((n, g) => n + g.items.length, 0);
  const pick = (name) => { PICK.group = PICK.group === name ? "" : name; PICK.index = 0; drawPicker(); picker.querySelector("#pk-q").focus(); };
  const railButton = (g, label) => {
    const hit = groups.find((x) => x.name === g.name);
    return el("button", { class: PICK.group === g.name ? "active" : "", disabled: !hit, title: g.name, dataset: { group: g.name }, onclick: () => pick(g.name) },
      el("span", { class: "os-badge mini", style: `--tone:${g.color}` }), el("span", { class: "g", text: label }), el("span", { class: "n", text: String(hit?.items.length || 0) }));
  };
  // Families sit under their vendor or lineage; a section with one family is just that family.
  const rail = el("nav", { class: "pk-rail", "aria-label": "System families" },
    el("button", { class: `all ${PICK.group ? "" : "active"}`, onclick: () => pick("") }, el("span", { class: "g", text: PICK.proven ? "All proven" : "All systems" }), el("span", { class: "n", text: String(total) })),
    proven ? el("button", { class: `proven-only ${PICK.proven ? "on" : ""}`, "aria-pressed": String(!!PICK.proven), title: "Show only systems with recorded evidence of working in the lab (Alt+P)",
      onclick: () => { PICK.proven = !PICK.proven; PICK.index = 0; drawPicker(); picker.querySelector("#pk-q").focus(); } },
      el("span", { class: "proven", html: PROVEN_ICON }), el("span", { class: "g", text: "Proven only" }), el("span", { class: "n", text: String(proven) })) : null,
    catalogSections(all).flatMap((sec, i, list) => {
      if (sec.groups.length > 1) return [el("div", { class: "pk-sec", text: sec.name }), ...sec.groups.map((g) => railButton(g, shortGroupName(g)))];
      const solo = railButton(sec.groups[0], sec.groups[0].name);
      if (i > 0 && list[i - 1].groups.length > 1) solo.classList.add("after-section");
      return [solo];
    }));
  const list = el("div", { class: "pk-list", role: "listbox" });
  const info = el("div", { class: "pk-info" });
  for (const g of groups) {
    if (PICK.group && g.name !== PICK.group) continue;
    list.append(el("div", { class: "pk-group" }, g.name));
    for (const r of g.items) {
      const f = recipeFacts(r);
      const i = PICK.rows.length;
      PICK.rows.push({
        run: (keep) => {
          if (f.blocked) { toast(`${r.title} is unavailable: ${f.blocked}`, "err"); return; }
          const node = addMachine(r.id, { attach: f.net && r.id !== "switch" ? attachChoice() : "" });
          if (!node) return;
          if (keep) { foot.querySelector(".pk-added").textContent = `Added ${node.name}.`; drawPicker(); }
          else { closePicker(); if (missingMedia(node).length) openInspector(node.id, "Media"); }
        },
        info: () => fill(info,
          el("div", { class: "i-title" }, el("b", { text: r.title }), r.description ? el("span", { text: ` ${r.description}` }) : null),
          f.blocked ? el("div", { class: "i-line err", text: `Unavailable: ${f.blocked}` }) : null,
          f.slots.length ? el("div", { class: "i-line" }, el("span", { class: "k", text: "media" }),
            f.slots.map((m) => el("span", { class: `tag ${m.default ? "" : "warn"}`, title: m.default ? `Bound to ${m.default}` : (m.hint || "Choose a file after adding"), text: m.label || m.key }))) : el("div", { class: "i-line" }, el("span", { class: "k", text: "media" }), "none needed"),
          r.hint ? el("div", { class: "i-line" }, el("span", { class: "k", text: "login" }), r.hint) : null,
          r.verified ? el("div", { class: "i-line" }, el("span", { class: "k", text: "proven" }), el("span", { class: "proven", html: PROVEN_ICON }), r.verified) : null),
      });
      const unbound = f.slots.length - f.bound;
      list.append(pickerRow(i, { class: `pk-row ${f.blocked ? "blocked" : ""}` },
        badgeEl(r), el("span", { class: "c-title", text: r.title }), provenEl(r),
        el("span", { class: "c-extra" },
          f.net && !isInfra(r) ? el("span", { class: "tag net", title: "Has an Ethernet adapter", text: "net" }) : null,
          f.controller ? el("span", { class: "tag", title: "Can act as a domain controller", text: "DC" }) : null,
          f.member ? el("span", { class: "tag", title: "Can join a domain", text: "domain" }) : null,
          f.apps ? el("span", { class: "tag", title: "Applications that can be preinstalled", text: `${f.apps} app${f.apps === 1 ? "" : "s"}` }) : null,
          f.packages ? el("span", { class: "tag", text: "packages" }) : null,
          unbound ? el("span", { class: "tag warn", title: `${unbound} of ${f.slots.length} media files are not bound by this host's library. Choose them after adding.`, text: `${unbound} media to bind` }) : null,
          f.blocked ? el("span", { class: "tag err", text: "unavailable" }) : null),
        el("span", { class: "c-ram mono", title: "Default memory", text: f.ram }),
        el("span", { class: "c-yr mono", title: releaseYear(r) !== null ? `Released ${releaseYear(r)}` : "", text: releaseYear(r) ?? "" })));
    }
  }
  if (!PICK.rows.length) list.append(el("div", { class: "empty-note", text: S.catalog.recipes.length ? "No systems match." : "The catalog is empty." }));
  body.replaceChildren(rail, el("div", { class: "pk-main" }, list, info));
  const attach = selectEl([{ value: "", label: "not connected" }, ...switchNodes().map((s) => ({ value: s.id, label: s.name })), { value: "+new", label: "a new switch" }], attachChoice(), (v) => { PICK.attach = v; picker.querySelector("#pk-q").focus(); }, "attach");
  const added = foot.querySelector(".pk-added")?.textContent || "";
  foot.replaceChildren(el("label", { class: "pk-attach" }, "Ethernet", attach), el("span", { class: "pk-added", text: added }), el("span", { class: "spacer" }),
    el("span", { class: "pk-keys" }, el("kbd", { text: "↑↓" }), "select", el("kbd", { text: "↵" }), "add", el("kbd", { text: "⇧↵" }), "add another", el("kbd", { text: "PgUp/PgDn" }), "family", proven ? [el("kbd", { text: "Alt P" }), "proven"] : null));
}
function drawTemplates(body, foot, words) {
  const list = el("div", { class: "pk-list tpl-grid", role: "listbox" });
  for (const t of S.catalog.templates) {
    if (!matchWords(`${t.title} ${t.description || ""} ${(t.definition?.nodes || []).map((n) => `${n.name} ${S.recipes.get(n.recipe)?.title || n.recipe}`).join(" ")}`.toLowerCase(), words)) continue;
    const i = PICK.rows.length;
    PICK.rows.push({ run: () => { closePicker(); useTemplate(t); } });
    const card = templateCard(t, { dataset: { i }, onmousemove: () => { if (PICK.index !== i) { PICK.index = i; markPicked(); } } });
    card.classList.add("pk-row");
    list.append(card);
  }
  if (!PICK.rows.length) list.append(el("div", { class: "empty-note", text: S.catalog.templates.length ? "No templates match." : "No templates are available." }));
  body.replaceChildren(list);
  foot.replaceChildren(el("span", { text: S.draft.nodes.length ? "A template can replace the draft or be added beside it." : "The template becomes the draft; nothing starts until you apply." }),
    el("span", { class: "spacer" }), el("span", { class: "pk-keys" }, el("kbd", { text: "↑↓" }), "select", el("kbd", { text: "↵" }), "use"));
}
function paletteItems() {
  const items = [];
  const drift = computeDrift();
  for (const n of S.draft.nodes) {
    const r = recipeOf(n), st = machineState(n, drift);
    const sub = `${r?.title || n.recipe} · ${st.label}`;
    items.push({ kind: "machine", label: n.name, sub, recipe: r, run: () => openInspector(n.id) });
    for (const s of st.rt?.surfaces || []) items.push({ kind: "machine", label: `${n.name}: open ${surfaceShort(s).toLowerCase()}`, sub, recipe: r, run: () => openSurface(n.id, s) });
    if (!labBusy()) items.push({ kind: "machine", label: `${n.name}: ${st.live ? "stop" : "start"}`, sub, recipe: r, run: () => power(st.live ? "stop" : "start", [n.id]) });
    if (st.rt?.log?.length) items.push({ kind: "machine", label: `${n.name}: logs`, sub, recipe: r, run: () => openLogs(n.id) });
  }
  for (const c of COMMANDS) if (!c.when || c.when()) items.push({ kind: "command", label: c.label, sub: c.hint || "", key: c.key, run: c.run });
  for (const g of catalogGroups()) for (const r of g.items) {
    if (!r.blocked) items.push({ kind: "new", label: `New ${r.title}`, sub: g.name, recipe: r, run: () => { const node = addMachine(r.id, { attach: (r.ports || []).length && r.id !== "switch" ? attachChoice() : "" }); if (node && missingMedia(node).length) openInspector(node.id, "Media"); } });
  }
  for (const t of S.catalog.templates) items.push({ kind: "template", label: `Template: ${t.title}`, sub: t.description || "", run: () => useTemplate(t) });
  return items;
}
function drawPalette(body, foot, words) {
  const order = { machine: 0, command: 1, new: 2, template: 3 };
  let items = paletteItems();
  if (words.length) {
    const phrase = words.join(" ");
    items = items.map((it) => {
      const label = it.label.toLowerCase(), hay = `${label} ${it.sub.toLowerCase()} ${it.kind}`;
      if (!matchWords(hay, words)) return null;
      return { it, rank: label.startsWith(phrase) ? 0 : label.includes(phrase) ? 1 : matchWords(label, words) ? 2 : 3 };
    }).filter(Boolean).sort((a, b) => a.rank - b.rank || order[a.it.kind] - order[b.it.kind]).map((x) => x.it).slice(0, 60);
  } else items = items.filter((it) => it.kind === "command" || (it.kind === "machine" && !it.label.includes(": ")));
  const list = el("div", { class: "pk-list", role: "listbox" });
  let last = "";
  for (const it of items) {
    if (!words.length && it.kind !== last) { last = it.kind; list.append(el("div", { class: "pk-group" }, it.kind === "machine" ? "Machines" : "Commands")); }
    const i = PICK.rows.length;
    PICK.rows.push({ run: () => { closePicker(); it.run(); } });
    list.append(pickerRow(i, {},
      it.recipe ? badgeEl(it.recipe) : el("span", { class: "os-badge", style: "--tone:var(--accent)", text: it.kind === "template" ? "TPL" : "›" }),
      el("span", { class: "c-title" }, highlight(it.label, words)), it.kind === "new" ? provenEl(it.recipe) : null, el("span", { class: "c-sub", text: it.sub }),
      it.key ? el("kbd", { text: it.key }) : null));
  }
  if (!items.length) list.append(el("div", { class: "empty-note", text: "Nothing matches." }));
  body.replaceChildren(list);
  foot.replaceChildren(el("span", { text: "Type a machine name, a system to add, or a command." }), el("span", { class: "spacer" }),
    el("span", { class: "pk-keys" }, el("kbd", { text: "↑↓" }), "select", el("kbd", { text: "↵" }), "run"));
}
pickerBack.addEventListener("pointerdown", (e) => { if (e.target === pickerBack) closePicker(); });
picker.addEventListener("keydown", (e) => {
  const move = (i) => { PICK.index = clamp(i, 0, Math.max(0, PICK.rows.length - 1)); markPicked(); };
  if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closePicker(); }
  else if (e.target.tagName === "SELECT") return;
  else if (e.key === "ArrowDown") { e.preventDefault(); move(PICK.index + 1); }
  else if (e.key === "ArrowUp") { e.preventDefault(); move(PICK.index - 1); }
  else if (e.key === "Home" && !PICK.q) { e.preventDefault(); move(0); }
  else if (e.key === "End" && !PICK.q) { e.preventDefault(); move(PICK.rows.length - 1); }
  else if (e.key === "Enter") { e.preventDefault(); PICK.rows[PICK.index]?.run(e.shiftKey); }
  else if (e.altKey && e.code === "KeyP" && PICK.mode === "os") { e.preventDefault(); PICK.proven = !PICK.proven; PICK.index = 0; drawPicker(); }
  else if ((e.key === "PageDown" || e.key === "PageUp") && PICK.mode === "os") {
    e.preventDefault();
    const names = ["", ...[...picker.querySelectorAll(".pk-rail button[data-group]:not(:disabled)")].map((b) => b.dataset.group)];
    PICK.group = names[(names.indexOf(PICK.group) + (e.key === "PageDown" ? 1 : -1) + names.length) % names.length];
    PICK.index = 0; drawPicker();
  } else if (e.key === "Tab") {
    // Keep focus inside the dialog.
    const focusables = [...picker.querySelectorAll("input, select")];
    e.preventDefault();
    focusables[(focusables.indexOf(document.activeElement) + (e.shiftKey ? -1 : 1) + focusables.length) % focusables.length]?.focus();
  }
});

// ---------------------------------------------------------------- keyboard
function typingTarget(t) { return t.closest("input, textarea, select, [contenteditable], .term, .display, .stn-screen") != null; }
document.addEventListener("keydown", (e) => {
  const mod = e.ctrlKey || e.metaKey;
  const target = e.target instanceof Element ? e.target : document.body;
  if (mod && e.key.toLowerCase() === "k" && !target.closest(".term, .display, .stn-screen")) {
    e.preventDefault();
    if (PICK.mode === "palette") closePicker(); else if ($("#modal-back").hidden && libBack.hidden) openPicker("palette");
    return;
  }
  if (!pickerBack.hidden) return;
  if (!libBack.hidden) { if (e.key === "Escape") closeLibrary(); return; }
  if (!$("#modal-back").hidden) return;
  if (mod && e.key.toLowerCase() === "s") { e.preventDefault(); save(); return; }
  if (typingTarget(target)) {
    if (e.key === "Escape" && target.closest("#detail, .toolbar") && !e.defaultPrevented) { target.blur(); (S.ui.view === "topology" ? stage : $("#machines")).focus({ preventScroll: true }); }
    return;
  }
  if (mod && e.key.toLowerCase() === "z") { e.preventDefault(); e.shiftKey ? redo() : undo(); return; }
  if (mod && e.key.toLowerCase() === "y") { e.preventDefault(); redo(); return; }
  if (mod && e.key.toLowerCase() === "a") { e.preventDefault(); S.sel.nodes = new Set(S.draft.nodes.map((n) => n.id)); renderAll(); return; }
  if (mod || e.altKey) return;
  const one = S.sel.nodes.size === 1 ? [...S.sel.nodes][0] : null;
  const topo = S.ui.view === "topology";
  if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) { if (openNodeMenuForSelection()) e.preventDefault(); return; }
  if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); removeSelection(); return; }
  if (e.key === "Escape") { cancelConnect(); S.sel.nodes.clear(); S.sel.link = -1; renderAll(); return; }
  if (e.key === " " && topo && !target.closest("button") && !spaceDown) { spaceDown = true; stage.classList.add("tool-pan"); e.preventDefault(); return; }
  if (e.key === "?") { showKeys(); return; }
  if (e.key === "/") { e.preventDefault(); setView("machines"); $("#machine-filter").focus(); $("#machine-filter").select(); return; }
  if (target.closest("button") && (e.key === "Enter" || e.key === " ")) return;
  if (!topo) {
    if (e.key === "ArrowDown" || e.key === "j") { e.preventDefault(); moveSelection(1); return; }
    if (e.key === "ArrowUp" || e.key === "k") { e.preventDefault(); moveSelection(-1); return; }
    if (e.key === "Home") { e.preventDefault(); moveSelection("first"); return; }
    if (e.key === "End") { e.preventDefault(); moveSelection("last"); return; }
  }
  const k = e.key.toLowerCase();
  if (k === "enter" || k === "e" || k === "f2") { if (one) { e.preventDefault(); openInspector(one, null, { focusName: true }); } }
  else if (k === "o") { if (one) activateMachine(one); }
  else if (k === "p") { if (one) power(isLive(one) ? "stop" : "start", [one]); }
  else if (k === "n") { e.preventDefault(); openPicker("os"); }
  else if (k === "t") { e.preventDefault(); openPicker("templates"); }
  else if (k === "s") { e.preventDefault(); openLibrary(); }
  else if (k === "a") planAndApply();
  else if (k === "l") toggleLogs();
  else if (k === "1") setView("machines");
  else if (k === "2") setView("topology");
  else if (k === "3") setView("console");
  else if (topo && k === "v") setTool("select");
  else if (topo && k === "h") setTool("pan");
  else if (topo && k === "c") setTool("connect");
  else if (topo && k === "f") fitView();
});
document.addEventListener("keyup", (e) => {
  if (e.key === " ") { spaceDown = false; stage.classList.toggle("tool-pan", S.tool === "pan"); }
});

// ---------------------------------------------------------------- chrome wiring
document.querySelectorAll(".tool[data-tool]").forEach((b) => b.addEventListener("click", () => setTool(b.dataset.tool)));
document.querySelectorAll("[data-cmd]").forEach((b) => b.addEventListener("click", () => runCommand(b.dataset.cmd)));
document.querySelectorAll(".view-tab").forEach((b) => b.addEventListener("click", () => setView(b.dataset.view)));
const stageCenter = () => { const r = stage.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; };
$("#fit-btn").onclick = fitView;
$("#tidy-btn").onclick = tidy;
$("#zoom-in").onclick = () => zoomAt(S.cam.k * 1.2, ...stageCenter());
$("#zoom-out").onclick = () => zoomAt(S.cam.k / 1.2, ...stageCenter());
$("#zoom-val").onclick = () => zoomAt(1, ...stageCenter());
$("#undo-btn").onclick = undo;
$("#redo-btn").onclick = redo;
$("#save-btn").onclick = save;
$("#apply-btn").onclick = planAndApply;
$("#stop-btn").onclick = stopLab;
$("#palette-btn").onclick = () => openPicker("palette");
$("#keys-btn").onclick = showKeys;
$("#logs-btn").onclick = () => toggleLogs();
$("#logs-close").onclick = () => closeLogs();
const machineFilter = $("#machine-filter");
machineFilter.addEventListener("input", () => { S.ui.filter = machineFilter.value; renderMachines(); });
machineFilter.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && machineFilter.value) { e.preventDefault(); e.stopPropagation(); machineFilter.value = S.ui.filter = ""; renderMachines(); }
  else if (e.key === "Enter" || e.key === "ArrowDown") { e.preventDefault(); machineFilter.blur(); $("#machines").focus(); moveSelection("first"); }
});
const labName = $("#lab-name");
labName.addEventListener("input", () => { labName.style.width = `${clamp(labName.value.length + 3, 10, 48)}ch`; });
labName.addEventListener("change", () => {
  const v = labName.value.trim() || "Untitled lab";
  if (v !== S.draft.name) mutate((d) => { d.name = v; });
});
labName.addEventListener("keydown", (e) => { if (e.key === "Enter") labName.blur(); if (e.key === "Escape") { labName.value = S.draft.name; labName.blur(); } });

const menu = $("#main-menu");
$("#menu-btn").onclick = (e) => { e.stopPropagation(); menu.hidden = !menu.hidden; };
document.addEventListener("click", (e) => { if (!e.target.closest(".menu-wrap")) menu.hidden = true; });
menu.addEventListener("click", (e) => {
  const act = e.target.closest("[data-act]")?.dataset.act;
  if (!act) return;
  menu.hidden = true;
  labAction(act);
});
$("#import-file").addEventListener("change", (e) => { const f = e.target.files[0]; e.target.value = ""; if (f) importDefinition(f); });
window.addEventListener("resize", () => applyCam());
window.addEventListener("beforeunload", (e) => { if (isDirty()) { e.preventDefault(); e.returnValue = ""; } });

// ---------------------------------------------------------------- software library
const LIB = { items: null, error: null, loading: null, filter: "lab", opener: null, node: null, choice: null };
const libBack = $("#library-back"), libBox = $("#library"), libQ = $("#lib-q"), libList = $("#lib-results");
const SW_ICON = '<svg viewBox="0 0 24 24"><path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z"/><path d="M4 7.5l8 4.5 8-4.5M12 12v9"/></svg>';
const natural = (a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });

function normalizeSoftware(resp) {
  const list = Array.isArray(resp?.software) ? resp.software : [];
  return list.filter((s) => s && (s.title || s.id)).map((s) => {
    const title = String(s.title || s.id);
    const byOS = new Map();
    for (const t of Array.isArray(s.targets) ? s.targets : []) {
      const os = String(t?.os ?? "").trim();
      if (!os) continue;
      const lab = t.availability === "lab" && Boolean(t.recipe && t.package);
      const via = typeof t.via === "string" ? t.via.trim() : "";
      const prev = byOS.get(os.toLowerCase());
      if (!prev || (lab && !prev.lab)) byOS.set(os.toLowerCase(), { os, lab, via, recipe: t.recipe, package: t.package, hay: `${os} ${via}`.toLowerCase() });
    }
    const targets = [...byOS.values()].sort((a, b) => natural(a.os, b.os));
    return { id: String(s.id ?? title), title, targets };
  }).sort((a, b) => natural(a.title, b.title));
}
function loadSoftware() {
  if (LIB.items || LIB.loading) return LIB.loading;
  LIB.error = null;
  LIB.loading = api("GET", "/api/software")
    .then((r) => { LIB.items = normalizeSoftware(r); })
    .catch((err) => { LIB.error = err; })
    .finally(() => { LIB.loading = null; if (!libBack.hidden) renderLibrary(); });
  return LIB.loading;
}

// Every query word must appear in the title or in one of the shown systems.
// Words not found in the title select which systems are highlighted.
function matchSoftware(item, words, filter) {
  const node = LIB.node && nodeById(LIB.node);
  const targets = filter === "lab" ? item.targets.filter((t) => t.lab && (!node || node.recipe === t.recipe)) : item.targets;
  if (filter === "lab" && !targets.length) return null;
  if (!words.length) return { item, targets, rank: 0, hits: new Set() };
  const title = item.title.toLowerCase();
  const rest = words.filter((w) => !title.includes(w));
  if (rest.some((w) => !targets.some((t) => t.hay.includes(w)))) return null;
  const phrase = words.join(" ");
  const rank = title.startsWith(phrase) ? 0 : title.includes(phrase) ? 1 : !rest.length ? 2 : 3;
  const hits = new Set(rest.length ? targets.filter((t) => rest.every((w) => t.hay.includes(w))) : []);
  // Words split across several systems ("windows 95 98"): highlight any system that contains one.
  if (rest.length && !hits.size) for (const t of targets) if (rest.some((w) => t.hay.includes(w))) hits.add(t);
  return { item, targets, rank, hits };
}
function highlight(text, words) {
  if (!words.length) return [text];
  const lower = text.toLowerCase(), marks = new Array(text.length).fill(false);
  for (const w of words) for (let i = lower.indexOf(w); i >= 0; i = lower.indexOf(w, i + 1)) marks.fill(true, i, i + w.length);
  const out = [];
  for (let i = 0; i < text.length;) {
    let j = i; while (j < text.length && marks[j] === marks[i]) j++;
    out.push(marks[i] ? el("mark", { text: text.slice(i, j) }) : text.slice(i, j));
    i = j;
  }
  return out;
}
function libState(kind, big, small, button) {
  libList.setAttribute("role", "group");
  return el("div", { class: `lib-state ${kind}`, role: "status" }, el("div", { class: "big", text: big }), small ? el("div", { class: "small", text: small }) : null, button);
}
function renderLibrary() {
  const count = $("#lib-count");
  if (LIB.choice) { renderSoftwareDestination(); return; }
  if (!LIB.items) {
    if (LIB.error) {
      count.textContent = "";
      libList.replaceChildren(libState("err", "Couldn't load the software library", LIB.error.message,
        el("button", { class: "btn small", text: "Try again", onclick: () => { loadSoftware(); renderLibrary(); libQ.focus(); } })));
    } else {
      count.textContent = "Loading…";
      libList.replaceChildren(...Array.from({ length: 5 }, () => el("div", { class: "lib-skel", "aria-hidden": "true" }, el("i"), el("i"), el("i"))));
      libList.setAttribute("aria-busy", "true");
    }
    return;
  }
  libList.removeAttribute("aria-busy");
  const words = libQ.value.toLowerCase().split(/\s+/).filter(Boolean);
  const results = LIB.items.map((it) => matchSoftware(it, words, LIB.filter)).filter(Boolean)
    .sort((a, b) => a.rank - b.rank || natural(a.item.title, b.item.title));
  const total = LIB.items.length;
  count.textContent = results.length ? `${results.length} ${results.length === 1 ? "application" : "applications"}` : "";
  if (!total) { libList.replaceChildren(libState("", "No software is listed yet", "Titles appear here once the repository has software recipes.")); return; }
  if (!results.length) {
    const hidden = LIB.filter === "lab" ? LIB.items.filter((it) => matchSoftware(it, words, "all")).length : 0;
    const q = libQ.value.trim();
    libList.replaceChildren(libState("", q ? `No matches for “${q}”` : "No applications available for this guest",
      hidden ? "The compatibility list includes more titles." : q ? "Try part of a title or operating system." : null,
      el("div", { style: "display:flex;gap:8px" },
        hidden ? el("button", { class: "btn small", text: "View compatibility", onclick: () => setLibFilter("all", true) }) : null,
        q ? el("button", { class: "btn small", text: "Clear search", onclick: () => { libQ.value = ""; renderLibrary(); libQ.focus(); } }) : null)));
    return;
  }
  libList.setAttribute("role", "list");
  libList.replaceChildren(...results.map(({ item, targets, hits }) => {
    const lab = targets.filter((t) => t.lab), smoke = targets.filter((t) => !t.lab);
    const chip = (t) => el("span", {
      class: `tgt ${t.lab ? "lab" : "smoke"}`,
    }, el("span", { html: iconFor({ id: t.os, title: t.os, family: "" }) }), el("span", {}, hits.has(t) ? highlight(t.os, words) : t.os),
      t.via ? el("span", { class: "tgt-via" }, "via ", hits.has(t) ? highlight(t.via, words) : t.via) : null);
    const name = (t) => (t.via ? `${t.os} via ${t.via}` : t.os);
    const label = [item.title, ...targets.map(name)].join(". ");
    return el("div", { class: "sw", role: "listitem", tabindex: "-1", "aria-label": label, dataset: { id: item.id } },
      el("span", { class: "sw-ico", html: SW_ICON }),
      el("div", { class: "sw-title" }, el("span", { class: "t" }, highlight(item.title, words)),
        lab.length ? el("button", { class: "btn small sw-add", text: "Add to guest…", onclick: () => {
          LIB.choice = { title: item.title, targets: lab };
          renderLibrary();
          $("#lib-destination")?.focus();
        } }) : null),
      el("div", { class: "sw-targets" },
        targets.length ? null : el("span", { class: "sw-none", text: "No supported systems listed." }),
        lab.length ? el("span", { class: "tgt-group" }, lab.map(chip)) : null,
        smoke.length ? el("span", { class: "tgt-group" }, el("span", { class: "tgt-label", text: "Tested separately" }), smoke.map(chip)) : null));
  }));
}
function renderSoftwareDestination() {
  const { title, targets } = LIB.choice;
  $("#lib-count").textContent = "";
  libList.setAttribute("role", "group");
  const choices = [];
  for (const target of targets) {
    const recipe = S.recipes.get(target.recipe);
    if (!recipe || recipe.blocked) continue;
    for (const node of S.draft.nodes.filter((n) => n.recipe === recipe.id)) {
      const installed = softwareSelection(node.config.software).includes(target.package);
      choices.push({ target, node, label: `${node.name}${installed ? " · Already selected" : ""}`, installed });
    }
    choices.push({ target, label: `New ${recipe.title} guest` });
  }
  const preferred = choices.findIndex((c) => !c.installed && c.node && (c.node.id === LIB.node || S.sel.nodes.has(c.node.id)));
  const fallback = choices.findIndex((c) => !c.installed);
  const select = el("select", { id: "lib-destination", class: "f-input" }, choices.map((choice, i) =>
    el("option", { value: i, text: choice.label, disabled: choice.installed })));
  if (fallback >= 0) select.value = String(preferred >= 0 ? preferred : fallback);
  const add = el("button", { class: "btn small primary", disabled: fallback < 0 });
  const info = el("div", { class: "hint" });
  const update = () => {
    const choice = choices[select.value];
    add.textContent = choice?.node ? "Add to guest" : "Create guest";
    const parts = [];
    if (choice?.target.via) parts.push(`Included with ${choice.target.via}.`);
    if (choice?.node && S.view?.nodes?.[choice.node.id]?.phase === "running") parts.push("Applying the change rebuilds this guest and replaces its temporary disk.");
    info.textContent = parts.join(" ");
  };
  add.onclick = () => {
    const choice = choices[select.value];
    if (!choice || choice.installed) return;
    const id = choice.target.package;
    let node = choice.node && nodeById(choice.node.id);
    if (choice.node && !node) { renderSoftwareDestination(); return; }
    if (node) {
      const packages = softwareSelection([...softwareSelection(node.config.software), id]);
      mutate(() => { node.config.software = packages; });
    } else {
      node = addNodeAtCenter(choice.target.recipe, { software: [id] });
    }
    if (!node) return;
    closeLibrary();
    if (missingMedia(node).length) openInspector(node.id, "Media"); else focusMachine(node.id);
    toast(`${title} added to ${node.name}. Apply the lab to install it.`, "ok");
  };
  select.onchange = update;
  update();
  libList.replaceChildren(el("div", { class: "lib-destination" },
    el("button", { class: "btn small", text: "Back to applications", onclick: () => { LIB.choice = null; renderLibrary(); libQ.focus(); } }),
    el("h3", { text: title }),
    choices.length ? el("label", { for: "lib-destination", text: "Guest" }) : null,
    choices.length ? select : el("p", { text: "No compatible guests are available on this lab host." }),
    info, choices.length ? add : null));
}
function setLibFilter(f, focus) {
  LIB.filter = f;
  LIB.choice = null;
  libBox.querySelectorAll(".seg-btn").forEach((b) => { const on = b.dataset.filter === f; b.classList.toggle("active", on); b.setAttribute("aria-checked", String(on)); b.tabIndex = on ? 0 : -1; });
  renderLibrary();
  if (focus) libQ.focus();
}
function openLibrary(node = null) {
  if (!libBack.hidden) { libQ.focus(); libQ.select(); return; }
  if (!$("#modal-back").hidden) return;
  closePicker();
  menu.hidden = true;
  LIB.opener = document.activeElement;
  LIB.node = node;
  LIB.choice = null;
  $("#lib-sub").textContent = node ? `Choose an application for ${nodeById(node)?.name}.` : "Choose an application for a guest in this lab.";
  libBack.hidden = false;
  $("#library-btn").setAttribute("aria-expanded", "true");
  if (!LIB.items) loadSoftware();
  setLibFilter("lab", false);
  libQ.focus(); libQ.select();
}
function closeLibrary() {
  if (libBack.hidden) return;
  libBack.hidden = true;
  LIB.node = null;
  LIB.choice = null;
  $("#library-btn").setAttribute("aria-expanded", "false");
  const back = LIB.opener && LIB.opener.isConnected ? LIB.opener : $("#library-btn");
  LIB.opener = null;
  back.focus?.();
}
$("#lib-close").onclick = closeLibrary;
libBack.addEventListener("pointerdown", (e) => { if (e.target === libBack) closeLibrary(); });
libQ.addEventListener("input", () => { LIB.choice = null; renderLibrary(); libList.scrollTop = 0; });
libBox.querySelectorAll(".seg-btn").forEach((b) => b.addEventListener("click", () => setLibFilter(b.dataset.filter)));
libBox.addEventListener("keydown", (e) => {
  const rows = [...libList.querySelectorAll(".sw")];
  const at = rows.indexOf(document.activeElement);
  const go = (i) => { const r = rows[clamp(i, 0, rows.length - 1)]; if (r) { r.focus(); r.scrollIntoView({ block: "nearest" }); } };
  if (e.key === "Escape") {
    e.preventDefault(); e.stopPropagation();
    if (e.target === libQ && libQ.value) { libQ.value = ""; renderLibrary(); } else closeLibrary();
    return;
  }
  if (e.key === "Tab") {
    const focusables = [...libBox.querySelectorAll("button:not([disabled]), input, select")].filter((n) => n.offsetParent !== null && n.tabIndex >= 0);
    if (!focusables.length) return;
    const first = focusables[0], last = focusables[focusables.length - 1];
    if (at >= 0) { e.preventDefault(); (e.shiftKey ? libQ : first).focus(); return; }
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    return;
  }
  if (e.target.classList?.contains("seg-btn") && (e.key === "ArrowLeft" || e.key === "ArrowRight")) {
    e.preventDefault(); setLibFilter(LIB.filter === "all" ? "lab" : "all");
    libBox.querySelector(".seg-btn.active").focus();
    return;
  }
  if (e.target === libQ) {
    if ((e.key === "ArrowDown" || e.key === "Enter") && rows.length) { e.preventDefault(); go(0); }
    return;
  }
  if (at < 0) return;
  if (e.key === "ArrowDown") { e.preventDefault(); go(at + 1); }
  else if (e.key === "ArrowUp") { e.preventDefault(); at === 0 ? libQ.focus() : go(at - 1); }
  else if (e.key === "Home") { e.preventDefault(); go(0); }
  else if (e.key === "End") { e.preventDefault(); go(rows.length - 1); }
  else if (e.key === "PageDown") { e.preventDefault(); go(at + 8); }
  else if (e.key === "PageUp") { e.preventDefault(); go(at - 8); }
  else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) libQ.focus(); // keep typing into search
  else if (e.key === "Backspace") { libQ.focus(); }
});

// ---------------------------------------------------------------- machine tools
// A tool is a form the host declared for one recipe; it is offered on the
// machines built from that recipe. Its values live only in the open dialog:
// they go to the lab in one request and are never stored here.
let TOOLS = [], toolLoads = 0;
async function loadTools() {
  toolLoads++;
  try {
    const list = (await api("GET", "/api/tools")).tools;
    TOOLS = (Array.isArray(list) ? list : []).filter((t) => t && t.id && t.title);
  } catch (_) {
    TOOLS = [];
    if (toolLoads < 4) setTimeout(loadTools, 15000);
    return;
  }
  if (TOOLS.length) renderAll();
}
const toolsFor = (node) => (node ? TOOLS.filter((t) => t.recipe === node.recipe) : []);
// The form itself, with its buttons, is rendered, checked and sent by
// forms.js; the dialog only frames it.
function openTool(tool) {
  let shown = true;
  // Only the dialog this form is in may be closed by it.
  const form = LabForms.createForm(tool, { onClose: () => { if (shown) closeModal(); } });
  // Closing the dialog abandons a request still in flight.
  modal({ title: tool.title, body: form.node, sticky: true, closeButton: true,
    wide: form.form.response === "text" || form.form.fields.some((f) => f.kind === "multiline") })
    .then(() => { shown = false; form.close(); });
  form.focus();
}

// ---------------------------------------------------------------- boot
async function boot() {
  try { const ui = JSON.parse(localStorage.getItem(UI_KEY) || "null"); if (ui?.view === "topology") S.ui.view = "topology"; } catch (_) {}
  applyCam();
  try {
    const cat = await api("GET", "/api/catalog");
    S.catalog = { recipes: cat.recipes || [], templates: cat.templates || [], guestSite: cat.guestSite };
    S.recipes = new Map(S.catalog.recipes.map((r) => [r.id, r]));
  } catch (err) {
    toast(`Catalog unavailable: ${err.message}`, "err");
  }
  try {
    const v = await api("GET", "/api/lab");
    S.saved = normalizeDefinition(v.definition || emptyDefinition());
    S.draft = clone(S.saved);
    let stored = null;
    try { stored = JSON.parse(localStorage.getItem(DRAFT_KEY) || "null"); } catch (_) {}
    if (stored && defKey(stored) !== defKey(S.saved)) {
      S.draft = normalizeDefinition(stored);
      toast("Restored your unsaved draft. Use Lab ▾ → Reset draft to saved lab to discard it.");
    }
    ingestView(v, { adopt: false });
    setConn(true);
  } catch (err) {
    setConn(false, err.message);
    toast(`Lab state unavailable: ${err.message}`, "err");
    renderAll();
  }
  S.fitPending = true;
  setView(S.ui.view);
  schedulePoll();
  loadTools();
}
boot();
})();
