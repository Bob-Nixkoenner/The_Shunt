"use strict";
// DNS filter tab: blocklists per level, allowlists, what got blocked.
// Edits the same config model as the Configure page (same save bar).

// HaGeZi's lists (https://github.com/hagezi/dns-blocklists, GPL-3.0, "hagezi:<file>"):
// Light to Ultimate build on each other (the defaults still put a bigger one into
// each higher level, so the lower levels stay small);
// approximate size in MB (adblock format).
const HAGEZI_GROUPS = [
  ["HaGeZi – all-round (each contains the one before: a bigger one makes the smaller ones unnecessary)", [
    ["hagezi:light", "Multi LIGHT: basic protection, hardly ever breaks anything", 1.6],
    ["hagezi:multi", "Multi NORMAL: all-round protection", 3.9],
    ["hagezi:pro", "Multi PRO: extended protection (recommended)", 4.5],
    ["hagezi:pro.plus", "Multi PRO++: more aggressive", 4.9],
    ["hagezi:ultimate", "Multi ULTIMATE: maximum, breaks sites", 5.4],
  ]],
  ["HaGeZi – threats, scams and pop-ups", [
    ["hagezi:tif.mini", "threat intelligence (mini): malware, phishing, C2", 4.4],
    ["hagezi:tif.medium", "threat intelligence (medium)", 14.5],
    ["hagezi:fake", "scams, fake shops and fake sites", 0.4],
    ["hagezi:popupads", "pop-up ads", 1],
  ]],
  ["HaGeZi – Windows", [
    ["hagezi:native.winoffice", "Windows, Office and MSN telemetry", 0],
  ]],
];

// RPiList lists (https://github.com/RPiList/specials/blob/master/Blocklisten.md),
// grouped like on the RPiList page; approximate size in MB.
const RPILIST_GROUPS = [
  ["Ads", [
    ["easylist", "ads and tracking – the starter list", 3.8],
    ["spam.mails", "spam senders", 4.4],
  ]],
  ["Malware", [
    ["malware", "malware", 14.9],
  ]],
  ["Phishing and scam", [
    ["Phishing-Angriffe", "phishing", 4.2],
    ["crypto", "crypto scams and mining", 2.7],
    ["Fake-Science", "fake science", 0],
    ["Corona-Blocklist", "corona fakes", 7.5],
  ]],
  ["Fake shops and subscription traps", [
    ["notserious", "dubious shops and sites", 2.2],
    ["Streaming", "streaming sites", 0.5],
  ]],
  ["Domain squatting", [
    ["DomainSquatting1", "domain squatting 1", 32.9],
    ["DomainSquatting2", "domain squatting 2", 18.8],
  ]],
  ["Tracking and telemetry", [
    ["Win10Telemetry", "Windows telemetry", 0],
    ["MS-Office-Telemetry", "MS Office telemetry", 0],
  ]],
  ["Youth protection", [
    ["child-protection", "child protection", 5.9],
    ["gambling", "gambling", 40],
    ["DatingSites", "dating sites", 7.3],
    ["proxies", "proxy and anonymiser services", 3.6],
    ...[1, 2, 3, 4, 5, 6].map((i) => ["pornblock" + i, T("adult content {n}", { n: i }), i === 6 ? 7.2 : 33]),
  ]],
  ["Other", [
    ["SupportingRussia", "companies supporting Russia", 0],
    ["Overblock", "aggressive, breaks sites", 0],
  ]],
];
// Offered lists: Windows' own telemetry lists only on Windows. (The RPiList phone and TV lists –
// Samsung, LG – are not offered at all: nothing on a PC asks for them. A list that is in the
// config but not offered shows up under "Other" and can be removed there.)
const WIN_ONLY = new Set(["Win10Telemetry", "MS-Office-Telemetry", "hagezi:native.winoffice"]);
function offeredGroups() {
  const win = !!status && status.platform === "windows";
  return [...HAGEZI_GROUPS, ...RPILIST_GROUPS].map(([cat, list]) => [cat, list.filter(([n]) => win || !WIN_ONLY.has(n))]).filter(([, list]) => list.length);
}
const LEVELS = ["low", "normal", "paranoid"];

// the working copy's [dns_filter], created from the settings in effect
function fm() {
  if (!model.dns_filter) model.dns_filter = structuredClone(cfgView.dns_filter);
  for (const l of LEVELS) model.dns_filter[l] = model.dns_filter[l] || [];
  return model.dns_filter;
}
// read-only view (does not create the section)
const fview = () => model.dns_filter || cfgView.dns_filter || {};

function usedLevels() {
  const used = new Set([fview().default || "normal"]);
  for (const t of Object.values(model.tunnel || {})) used.add(t.dns_filter);
  for (const n of model.network || []) used.add(n.dns_filter);
  for (const r of model.rule || []) used.add(r.dns_filter);
  return used;
}

function renderFilter() {
  if (!model || !cfgView) return;
  const f = fview();
  const used = usedLevels();
  fill("#f-default", [["off", "off"], ...LEVELS.map((l) => [l, T(l) + (used.has(l) || l === (f.default || "normal") ? "" : T(" (unused)"))])], f.default || "normal");

  const offered = offeredGroups();
  const known = new Set(offered.flatMap(([, l]) => l).map((x) => x[0]));
  const custom = [...new Set(LEVELS.flatMap((l) => f[l] || []))].filter((n) => !known.has(n));
  const groups = offered.map(([cat, list]) => cat === "Other" ? [cat, [...list, ...custom.map((u) => [u, "other list", null])]] : [cat, list]);
  const rows = groups.flatMap(([cat, list]) => [cat, ...list]);
  $("#f-lists").replaceChildren(...rows.map((row) => {
    if (typeof row === "string") return el("tr", { class: "grouprow" }, el("th", { colspan: 6, style: "text-align:left;padding-top:14px" }, row));
    const [name, desc, mb] = row;
    const cells = LEVELS.map((l, i) => el("td", {}, el("input", {
      type: "checkbox", title: T(l) + (used.has(l) ? "" : T(" – level not in use, nothing is downloaded")),
      // a level has the lists of the levels below it
      checked: LEVELS.slice(0, i + 1).some((k) => (f[k] || []).includes(name)) ? "" : null,
      onchange: (e) => {
        const m = fm();
        // a level includes the ones below it, so the list is stored once, in the lowest level
        // that has it; unticking a level takes it out of this one and the lower ones
        for (const [j, k] of LEVELS.entries()) {
          if (e.target.checked && j !== i) m[k] = m[k].filter((x) => x !== name);
          if (!e.target.checked && j <= i) m[k] = m[k].filter((x) => x !== name);
        }
        if (e.target.checked) m[LEVELS[i]] = [...m[LEVELS[i]], name];
        markDirty();
        renderFilter();
      },
    })));
    return el("tr", {},
      el("td", { class: name.startsWith("https://") ? "mono" : "" }, el("b", {}, name)),
      el("td", { class: "muted" }, T(desc) + (mb ? " · " + mb + " MB" : ""), mb >= 30 ? el("span", { style: "color:var(--warn)" }, " – big") : ""),
      ...cells,
      el("td", {}, mb === null ? el("button", { class: "iconbtn", title: "remove", onclick: () => {
        const m = fm();
        for (const l of LEVELS) m[l] = m[l].filter((x) => x !== name);
        markDirty();
        renderFilter();
      } }, "✕") : ""));
  }));
  if (document.activeElement !== $("#f-allow")) $("#f-allow").value = (f.allow || []).join("\n");
  if (document.activeElement !== $("#f-alists")) $("#f-alists").value = (f.allow_lists || []).join("\n");
  renderFilterStatus();
}

function ago(t) {
  if (!t || String(t).startsWith("0001")) return T("never"); // Go's zero time
  const s = (Date.now() - new Date(t)) / 1000;
  if (s < 10) return T("just now");
  if (s < 90) return T("{n} s ago", { n: Math.round(s) });
  if (s < 5400) return T("{n} min ago", { n: Math.round(s / 60) });
  if (s < 129600) return T("{n} h ago", { n: Math.round(s / 3600) });
  return T("{n} days ago", { n: Math.round(s / 86400) });
}

// the parts that come from the daemon's status
function renderFilterStatus() {
  const fs = status && status.dns_filter;
  if (!fs) {
    $("#f-now").replaceChildren(el("span", { class: "muted" }, status ? "DNS routing is off – the filter needs it." : "Daemon not reachable."));
    $("#f-stats").textContent = "";
    $("#f-loaded").replaceChildren();
    $("#f-recent").replaceChildren();
    return;
  }
  const lvl = (l) => el("span", { class: "chip" }, l || "off");
  $("#f-now").replaceChildren(el("div", { class: "muted", style: "margin-bottom:4px" }, status.network ? T("In effect now (network “{name}”):", { name: status.network }) : T("In effect now:")),
    el("table", {}, el("tbody", {},
      ...Object.entries(fs.routes).filter(([r]) => !(status.routes_down || []).includes(r)).map(([r, l]) => el("tr", {}, el("td", {}, routeTag(r)), el("td", {}, lvl(l)))),
      ...Object.entries(fs.rules || {}).map(([r, l]) => el("tr", {}, el("td", {}, "rule ", el("b", {}, r)), el("td", {}, lvl(l)))))));
  const st = fs.stats || {};
  const by = Object.entries(st.by_level || {}).map(([l, n]) => l + " " + n).join(" · ");
  $("#f-stats").textContent = T("{n} queries blocked since the service started", { n: st.blocked || 0 }) + (by ? " (" + by + ")" : "");
  const lists = fs.lists || [];
  $("#f-loaded").replaceChildren(...(lists.length ? lists.map((l) => el("tr", {},
    el("td", {}, el("b", {}, l.name.replace(/^https:\/\//, "")), el("div", { class: "muted" }, (l.levels || []).join(", "))),
    el("td", {}, l.entries ? T("{n} names", { n: l.entries.toLocaleString() }) : el("span", { class: "muted" }, l.error ? "not loaded" : "loading…")),
    el("td", { class: "muted" }, T("updated {ago}", { ago: ago(l.updated) })),
    el("td", { style: "color:var(--bad)" }, l.error || (l.truncated ? T("Truncated: the list is too big (over 256 MiB or 20 million names), the names after the cut are missing") : "")))) :
    [el("tr", {}, el("td", { class: "muted" }, "No list in use."))]));
  const recent = st.recent || [];
  $("#f-recent").replaceChildren(...(recent.length ? recent.map((b) => el("tr", {},
    el("td", {}, el("div", { class: "mono" }, b.name),
      el("div", { class: "muted", title: b.list }, [b.app, b.level, listLabel(b.list), b.route, ago(b.time)].filter(Boolean).join(" · "))),
    el("td", { class: "act" }, el("button", { title: "never block this name", onclick: () => allow(b.name) }, "Allow")))) :
    [el("tr", {}, el("td", { class: "muted" }, "Nothing blocked yet."))]));
}

// listLabel: a short name for a list URL (full URL in the tooltip):
// raw.githubusercontent.com/<owner>/… /<file>.txt -> "<owner>:<file>",
// other URLs -> host + file; names that are no URL stay as they are
function listLabel(u) {
  if (!/^https?:\/\//.test(u || "")) return u;
  try {
    const x = new URL(u);
    const parts = x.pathname.split("/").filter(Boolean);
    const file = (parts.pop() || "").replace(/\.(txt|list|hosts)$/i, "");
    if (x.hostname === "raw.githubusercontent.com" && parts.length) return parts[0].toLowerCase() + ":" + (file || parts[1] || "");
    return x.hostname + (file ? "/" + file : "");
  } catch { return u; }
}

function allow(name) {
  const m = fm();
  m.allow = m.allow || [];
  if (!m.allow.includes(name)) m.allow.push(name);
  markDirty();
  renderFilter();
  toast(T("{name} allowed – press “Save & apply”", { name }));
}

$("#f-default").addEventListener("change", (e) => { fm().default = e.target.value; markDirty(); renderFilter(); });
$("#f-allow").addEventListener("input", (e) => {
  const m = fm();
  m.allow = e.target.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  if (!m.allow.length) delete m.allow;
  markDirty();
});
// Paths the service cannot read: shuntd runs with ProtectHome=yes, so home
// folders (and ~, which the service would not expand anyway) are invisible.
const HOME_PATH = /^(?:file:)?(?:~|\/home\/|\/root\/|\/run\/user\/)/;
// every https:// URL in a pasted text (Pi-hole adlist export, Markdown, a
// copied block); returns the URLs, how many other lines were left out and
// the paths in a home folder (refused with a hint, not dropped silently)
function pickUrls(text) {
  const urls = [], home = [];
  let skipped = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    if (!line || line.startsWith("#")) continue;
    if (HOME_PATH.test(line)) { home.push(line); continue; }
    // a file on this machine: file:/path, /path or C:\path
    const local = line.match(/^(?:file:)?((?:\/|[A-Za-z]:[\\/])\S.*)$/);
    if (local && !line.startsWith("//")) { urls.push("file:" + local[1].trim()); continue; }
    const m = line.match(/https:\/\/[^\s<>"'`,)\]]+/);
    if (m && /^https:\/\/[^\s/]+\/\S*$/.test(m[0])) urls.push(m[0]);
    else skipped++;
  }
  return { urls: [...new Set(urls)], skipped, home };
}
const HOME_HINT = "The service cannot read files in a home folder (~, /home, /root). Copy the list to /etc/shunt/ (e.g. sudo cp list.txt /etc/shunt/) and add /etc/shunt/list.txt.";
$("#f-add").addEventListener("click", () => {
  const { urls, skipped, home } = pickUrls($("#f-paste").value);
  const info = $("#f-paste-info");
  if (!urls.length) {
    const msg = home.length ? T(HOME_HINT) : T("No https:// URL or file path found");
    info.textContent = msg; // stays next to the field; the toast is easy to miss
    return toast(msg);
  }
  const lvl = $("#f-paste-level").value;
  const m = fm();
  const have = new Set(LEVELS.flatMap((l) => m[l]));
  let added = 0;
  const to = LEVELS.indexOf(lvl);
  for (const u of urls) {
    // stored once; a list that a lower level has already needs nothing
    if (LEVELS.slice(0, to + 1).some((k) => m[k].includes(u))) continue;
    for (const k of LEVELS.slice(to + 1)) m[k] = m[k].filter((x) => x !== u);
    m[lvl].push(u);
    if (!have.has(u)) added++;
  }
  $("#f-paste").value = home.join("\n"); // the refused paths stay to be fixed
  info.textContent = T("{n} lists read, {added} new", { n: urls.length, added }) + (skipped ? T(", {n} lines ignored (not https://)", { n: skipped }) : "") + T(" – put into “{level}” (the levels above include it)", { level: lvl }) + (home.length ? " " + T(HOME_HINT) : "");
  markDirty();
  renderFilter();
});
// the same list under its short name and its full URL counts once
const FILTER_SRC = "https://raw.githubusercontent.com/RPiList/specials/master/Blocklisten/";
const HAGEZI_SRC = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/";
const listKey = (n) => ((n.startsWith("https://") ? n : n.startsWith("hagezi:") ? HAGEZI_SRC + n.slice(7) + ".txt" : (fview().source || FILTER_SRC).replace(/\/$/, "") + "/" + encodeURIComponent(n)).replace(/\/$/, "")).toLowerCase();
$("#f-tidy").addEventListener("click", () => {
  const m = fm();
  const seen = new Set();
  let removed = 0;
  for (const l of LEVELS) {
    m[l] = m[l].filter((n) => { const k = listKey(n); if (seen.has(k)) { removed++; return false; } seen.add(k); return true; });
  }
  $("#f-paste-info").textContent = removed ? T("{n} redundant entries removed", { n: removed }) : T("nothing to tidy");
  if (removed) { markDirty(); renderFilter(); }
});
$("#f-alists").addEventListener("input", (e) => {
  const m = fm();
  m.allow_lists = pickUrls(e.target.value).urls;
  if (!m.allow_lists.length) delete m.allow_lists;
  markDirty();
});
$("#f-refresh").addEventListener("click", async () => {
  try { await api("POST", "/api/dnsfilter/refresh"); toast("Downloading the lists again…"); } catch (e) { toast(e.message); }
});
setInterval(() => { if (curTab === "dns" && model) renderFilterStatus(); }, 3000);
