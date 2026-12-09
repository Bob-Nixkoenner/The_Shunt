"use strict";
// DNS filter tab: blocklists per level, allowlists, what got blocked.
// Edits the same config model as the Configure page (same save bar).

// The lists offered, grouped by what they are for (the same groups as
// dnslists/defaults.toml), the most useful first in each group; approximate
// size in MB. HaGeZi's lists (https://github.com/hagezi/dns-blocklists,
// GPL-3.0, "hagezi:<file>", adblock format): Light to Ultimate build on each
// other (the defaults still put a bigger one into each higher level, so the
// lower levels stay small). RPiList's lists
// (https://github.com/RPiList/specials/blob/master/Blocklisten.md) go by
// their file name. The Shunt's own lists go by URL; the 4th field is the
// short name shown for them.
const SHUNT_LISTS = "https://raw.githubusercontent.com/Bob-Nixkoenner/The_Shunt/main/dnslists/";
const LIST_GROUPS = [
  ["ads", "Ads and tracking (HaGeZi Light to Ultimate build on each other: one is enough)", [
    ["hagezi:light", "Multi LIGHT: basic protection, hardly ever breaks anything", 2.3],
    ["hagezi:multi", "Multi NORMAL: all-round protection", 4.2],
    ["hagezi:pro", "Multi PRO: extended protection (recommended)", 5.4],
    ["hagezi:pro.plus", "Multi PRO++: more aggressive", 5.7],
    ["hagezi:ultimate", "Multi ULTIMATE: maximum, breaks sites", 6.4],
    [SHUNT_LISTS + "shunt-extra.txt", "The Shunt's own list: Apple telemetry, Google video ad insertion", 0, "shunt-extra"],
    ["https://hostfiles.frogeye.fr/firstparty-trackers.txt", "Frogeye: trackers hidden under a site's own subdomain (CNAME cloaking)", 0.4, "frogeye-firstparty"],
    ["https://big.oisd.nl/", "OISD big: ads, tracking, malware – \"block, don't break\"", 4.9, "oisd-big"],
    [SHUNT_LISTS + "shunt-strict.txt", "The Shunt's strict list: cookie consent services – sites that wait for consent may stay empty", 0, "shunt-strict"],
    ["hagezi:popupads", "pop-up ads", 1.5],
    ["easylist", "ads and tracking – the starter list", 4.2],
    [SHUNT_LISTS + "superadblocktest.txt", "hosts of superadblocktest.com – breaks YouTube, Instagram, VK", 0, "superadblocktest"],
  ]],
  ["threats", "Malware and phishing", [
    ["hagezi:tif.mini", "threat intelligence (mini): malware, phishing, C2", 2.8],
    ["hagezi:tif.medium", "threat intelligence (medium)", 7.7],
    ["hagezi:tif", "threat intelligence (full)", 18.3],
    ["malware", "malware", 20.4],
    ["Phishing-Angriffe", "phishing", 3.6],
  ]],
  ["scams", "Scams, fake shops, spam and domain squatting", [
    ["hagezi:fake", "scams, fake shops and fake sites", 0.2],
    ["notserious", "dubious shops and sites", 5.8],
    ["Corona-Blocklist", "corona fakes", 7.6],
    ["crypto", "crypto scams and mining", 2.7],
    ["spam.mails", "spam senders", 4.5],
    ["Fake-Science", "fake science", 0],
    ["DomainSquatting1", "domain squatting 1", 33],
    ["DomainSquatting2", "domain squatting 2", 19.6],
  ]],
  ["telemetry", "Device and vendor telemetry", [
    ["hagezi:native.winoffice", "Windows, Office and MSN telemetry", 0],
    ["Win10Telemetry", "Windows telemetry", 0],
    ["MS-Office-Telemetry", "MS Office telemetry", 0],
  ]],
  ["adult", "Adult content, gambling and youth protection", [
    ["child-protection", "child protection", 5.9],
    ["DatingSites", "dating sites", 7.7],
    ["gambling", "gambling", 46.7],
    ...[1, 2, 3, 4, 5, 6].map((i) => ["pornblock" + i, T("adult content {n}", { n: i }), i === 6 ? 12 : 33]),
  ]],
  ["other", "Other", [
    ["SupportingRussia", "companies supporting Russia", 0],
    ["proxies", "proxy and anonymiser services", 3.6],
    ["Overblock", "aggressive, breaks sites", 0],
    ["Streaming", "streaming sites", 0.5],
  ]],
];
// Offered lists: Windows' own telemetry lists only on Windows. (The RPiList phone and TV lists –
// Samsung, LG – are not offered at all: nothing on a PC asks for them. A list that is in the
// config but not offered shows up under "Own lists" and can be removed there.)
const WIN_ONLY = new Set(["Win10Telemetry", "MS-Office-Telemetry", "hagezi:native.winoffice"]);
function offeredGroups() {
  const win = !!status && status.platform === "windows";
  return LIST_GROUPS.map(([key, cat, list]) => [key, cat, list.filter(([n]) => win || !WIN_ONLY.has(n))]).filter(([, , list]) => list.length);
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

// Switches a list on or off at level i. A level includes the ones below it, so the list is
// stored once, in the lowest level that has it; switching off at a level takes it out of this
// one and the lower ones.
function setList(name, i, on) {
  const m = fm();
  for (const [j, k] of LEVELS.entries()) {
    if (on && j !== i) m[k] = m[k].filter((x) => x !== name);
    if (!on && j <= i) m[k] = m[k].filter((x) => x !== name);
  }
  if (on) m[LEVELS[i]] = [...m[LEVELS[i]], name];
}

// Groups of the list table fold like the sections (fold.js); the state is kept per browser.
// Unfolded at first: the main groups and your own lists.
const GROUP_KEY = (key) => "shunt-fold:page-dns:lists:" + key;
function groupOpen(key) {
  const saved = foldGet(GROUP_KEY(key));
  return saved === null ? ["ads", "threats", "custom"].includes(key) : saved === "0";
}
function setGroupOpen(key, open) { foldSet(GROUP_KEY(key), open ? "0" : "1"); }

function renderFilter() {
  if (!model || !cfgView) return;
  const f = fview();
  const used = usedLevels();
  fill("#f-default", [["off", "off"], ...LEVELS.map((l) => [l, T(l) + (used.has(l) || l === (f.default || "normal") ? "" : T(" (unused)"))])], f.default || "normal");

  const offered = offeredGroups();
  const known = new Set(offered.flatMap(([, , l]) => l).map((x) => x[0]));
  const custom = [...new Set(LEVELS.flatMap((l) => f[l] || []))].filter((n) => !known.has(n));
  const groups = custom.length ? [...offered, ["custom", "Own lists", custom.map((u) => [u, "other list", null])]] : offered;
  // at level i a list is on when it is in that level or one below it
  const isOn = (name, i) => LEVELS.slice(0, i + 1).some((k) => (f[k] || []).includes(name));
  $("#f-lists").replaceChildren(...groups.flatMap(([key, cat, list]) => {
    const open = groupOpen(key);
    const head = el("tr", { class: "grouprow" + (open ? "" : " folded"), onclick: (e) => {
      if (e.target.closest("input")) return;
      setGroupOpen(key, !open);
      renderFilter();
    } },
      el("th", { colspan: 2, style: "text-align:left;padding-top:14px;cursor:pointer;user-select:none" },
        el("button", { type: "button", class: "fold", title: open ? "Fold" : "Unfold", "aria-expanded": String(open) }),
        T(cat), " ", el("span", { class: "muted", style: "text-transform:none;letter-spacing:0;font-weight:400" }, Tn(list.length, "{n} list", "{n} lists"))),
      // one box per level for the whole group: on when all lists are, a dash when some are
      ...LEVELS.map((l, i) => {
        const n = list.filter(([name]) => isOn(name, i)).length;
        const box = el("input", {
          type: "checkbox", title: T("all lists of this group – {level}", { level: T(l) }),
          checked: n === list.length ? "" : null,
          onchange: (e) => {
            const on = e.target.checked;
            // switching on leaves the lists that are on already alone (they may sit in a lower level)
            for (const [name] of list) if (isOn(name, i) !== on) setList(name, i, on);
            markDirty();
            renderFilter();
          },
        });
        box.indeterminate = n > 0 && n < list.length;
        return el("td", { style: "padding-top:14px" }, box);
      }),
      el("td", {}));
    if (!open) return [head];
    return [head, ...list.map(([name, desc, mb, label]) => {
      const cells = LEVELS.map((l, i) => el("td", {}, el("input", {
        type: "checkbox", title: T(l) + (used.has(l) ? "" : T(" – level not in use, nothing is downloaded")),
        // a level has the lists of the levels below it
        checked: isOn(name, i) ? "" : null,
        onchange: (e) => { setList(name, i, e.target.checked); markDirty(); renderFilter(); },
      })));
      return el("tr", {},
        el("td", { class: name.startsWith("https://") && !label ? "mono" : "", title: label ? name : null }, el("b", {}, label || name)),
        el("td", { class: "muted" }, T(desc) + (mb ? " · " + mb + " MB" : ""), mb >= 30 ? el("span", { style: "color:var(--warn)" }, " – big") : ""),
        ...cells,
        el("td", {}, mb === null ? el("button", { class: "iconbtn", title: "remove", onclick: () => {
          const m = fm();
          for (const l of LEVELS) m[l] = m[l].filter((x) => x !== name);
          markDirty();
          renderFilter();
        } }, "✕") : ""));
    })];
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
    $("#f-unique").replaceChildren();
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
  // how many different names each level in use blocks (lists overlap: a
  // name in several lists counts once)
  const counts = fs.levels || {};
  $("#f-unique").replaceChildren(...["low", "normal", "paranoid"].filter((l) => counts[l] && counts[l].unique).map((l) =>
    el("div", { title: T("{k} lists loaded. A name that is in several lists counts once.", { k: counts[l].lists }) },
      T("{u} different names in “{level}”, from {n} entries", { u: counts[l].unique.toLocaleString(), level: l, n: counts[l].entries.toLocaleString() }))));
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
