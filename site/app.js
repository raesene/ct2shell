// Progressive enhancement only: the page is complete without this script.
(() => {
  "use strict";
  document.documentElement.classList.add("js");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

  // The lamp: a hard-edged circle that follows the pointer over the plate.
  const scene = document.querySelector(".scene");
  const plate = document.querySelector(".plate");
  if (scene && plate && !reduced) {
    scene.addEventListener("pointermove", (e) => {
      const r = plate.getBoundingClientRect();
      if (e.clientY > r.bottom) return;
      scene.style.setProperty("--lx", ((e.clientX - r.left) / r.width * 100).toFixed(1) + "%");
      scene.style.setProperty("--ly", ((e.clientY - r.top) / r.height * 100).toFixed(1) + "%");
    });
  }

  // Relative ages.
  const ago = (iso) => {
    const s = (Date.now() - Date.parse(iso)) / 1000;
    if (!isFinite(s)) return null;
    if (s < 90) return "just now";
    if (s < 5400) return Math.round(s / 60) + " min ago";
    if (s < 172800) return Math.round(s / 3600) + "h ago";
    return Math.round(s / 86400) + " days ago";
  };
  const paintAges = () => document.querySelectorAll("[data-ago]").forEach((el) => {
    const a = ago(el.dataset.ago);
    if (a) el.textContent = a;
  });

  // Monitor health. The publisher checks in every 15 minutes, so a check
  // older than 45 minutes means it is late and older than 2 hours means it
  // has stopped. A page rendered with health "down" (monitor not reading
  // logs) already says so and is left alone.
  const generated = document.querySelector('meta[name="ct2-generated"]')?.content;
  const health = document.querySelector('meta[name="ct2-health"]')?.content;
  const paintStatus = () => {
    if (!generated || health === "down") return;
    const mins = (Date.now() - Date.parse(generated)) / 6e4;
    const age = mins < 120 ? `${Math.round(mins)} min` : `${Math.round(mins / 60)}h`;
    let word = "[OK]", cls = "ok", text = null;
    if (mins > 120) { word = "[ERR]"; cls = "err"; text = `No check-in for ${age}. The monitor or publisher may be down.`; }
    else if (mins > 45) { word = "[WARN]"; cls = "warn"; text = `Last check-in ${age} ago, later than the usual 15 minutes.`; }
    document.querySelectorAll("[data-status-marker]").forEach((el) => {
      el.textContent = word; el.className = "m " + cls;
    });
    document.querySelectorAll("[data-status-sq]").forEach((el) => { el.className = "sq " + cls; });
    if (text) document.querySelectorAll("[data-status-text]").forEach((el) => { el.textContent = text; });
  };
  paintAges(); paintStatus();
  setInterval(() => { paintAges(); paintStatus(); }, 60000);

  // Table pagination. Without JS every row is shown; with it, tables marked
  // data-paginate show PAGE rows at a time with a pager underneath. Page and
  // filter state survive the automatic reload via sessionStorage.
  const PAGE = 25, KEY = "ct2-view";
  let saved = {};
  try { saved = JSON.parse(sessionStorage.getItem(KEY) || "{}"); sessionStorage.removeItem(KEY); } catch (_) { /* storage blocked */ }

  const pagers = [...document.querySelectorAll("table[data-paginate]")].map((table) => {
    const rows = [...table.querySelectorAll("tbody tr[data-v]")];
    const p = { id: table.id, rows, match: rows, page: saved.pages?.[table.id] || 1 };
    if (rows.length <= PAGE) { p.render = () => {}; return p; }

    const nav = document.createElement("nav");
    nav.className = "pager";
    nav.setAttribute("aria-label", "Pages");
    const btn = (label, title) => {
      const b = document.createElement("button");
      b.type = "button"; b.textContent = label; b.title = title; nav.append(b); return b;
    };
    const first = btn("|<", "First page"), prev = btn("< Prev", "Previous page");
    const info = document.createElement("span");
    info.className = "pager-info"; info.setAttribute("aria-live", "polite"); nav.append(info);
    const next = btn("Next >", "Next page"), last = btn(">|", "Last page");
    (table.closest(".scroll") || table).after(nav);

    const pages = () => Math.max(1, Math.ceil(p.match.length / PAGE));
    p.render = () => {
      p.page = Math.min(Math.max(1, p.page), pages());
      const lo = (p.page - 1) * PAGE, hi = lo + PAGE;
      for (const r of rows) r.hidden = true;
      p.match.slice(lo, hi).forEach((r) => { r.hidden = false; });
      const n = p.match.length;
      info.textContent = n ? `page ${p.page} of ${pages()}, rows ${lo + 1}-${Math.min(hi, n)} of ${n}` : "no rows";
      first.disabled = prev.disabled = p.page <= 1;
      next.disabled = last.disabled = p.page >= pages();
      nav.hidden = n <= PAGE;
    };
    const go = (page) => {
      p.page = page; p.render();
      const top = table.closest("section") || table;
      if (top.getBoundingClientRect().top < 0) top.scrollIntoView({ behavior: reduced ? "auto" : "smooth" });
    };
    first.addEventListener("click", () => go(1));
    prev.addEventListener("click", () => go(p.page - 1));
    next.addEventListener("click", () => go(p.page + 1));
    last.addEventListener("click", () => go(pages()));
    return p;
  });

  // Filter for the All domains table: narrows the rows the pager pages over.
  const q = document.getElementById("q"), v = document.getElementById("v"), shown = document.getElementById("shown");
  const all = pagers.find((p) => p.id === "all-table");
  if (q && saved.q) q.value = saved.q;
  if (v && saved.v) v.value = saved.v;
  const filter = (reset) => {
    if (!all) return;
    const needle = (q?.value || "").trim().toLowerCase(), want = v?.value || "";
    all.match = all.rows.filter((r) => (!want || r.dataset.v === want) && (!needle || r.dataset.q.toLowerCase().includes(needle)));
    if (reset) all.page = 1;
    if (all.rows.length <= PAGE) for (const r of all.rows) r.hidden = !all.match.includes(r);
    all.render();
    if (shown) shown.textContent = `${all.match.length} of ${all.rows.length} match`;
  };
  q?.addEventListener("input", () => filter(true));
  v?.addEventListener("change", () => filter(true));
  for (const p of pagers) p.render();
  filter(false);

  // Reload when newer data has been published, keeping the reader's place.
  const check = async () => {
    try {
      const res = await fetch("data.json?t=" + Date.now(), { cache: "no-store" });
      if (!res.ok) return;
      const d = await res.json();
      if (generated && d.generated_at && Date.parse(d.generated_at) > Date.parse(generated)) {
        try {
          sessionStorage.setItem(KEY, JSON.stringify({
            q: q?.value || "", v: v?.value || "",
            pages: Object.fromEntries(pagers.map((p) => [p.id, p.page])),
          }));
        } catch (_) { /* storage blocked: reload from page 1 */ }
        location.reload();
      }
    } catch (_) { /* offline: try again later */ }
  };
  setInterval(check, 120000);
})();
