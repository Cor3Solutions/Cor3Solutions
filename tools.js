/* ════════════════════════════════════════════════════════════
   "Tools we use" constellation (homepage #tools)

   TO ADD / REMOVE A TOOL: edit the TOOLS list below — that's all.
   Each line is: [ 'Tool name', 'category key', 'Badge letters' ]
   The layout, lines, counts and legend update themselves.
════════════════════════════════════════════════════════════ */
(() => {
  'use strict';

  const CATEGORIES = {
    ai:   { label: 'AI tools',      color: '#A78BFA', icon: 'M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z' },
    crm:  { label: 'CRMs & sales',          color: '#60A5FA', icon: 'M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M9.5 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6M21 19v-1a4 4 0 0 0-3-3.9M15 4.1a3 3 0 0 1 0 5.8' },
    web:  { label: 'Web dev',      color: '#22D3EE', icon: 'M8 7l-5 5 5 5M16 7l5 5-5 5M13.5 4l-3 16' },
    mkt:  { label: 'Marketing & social',   color: '#F472B6', icon: 'M3 11v2a1 1 0 0 0 1 1h2l5 4V6L6 10H4a1 1 0 0 0-1 1zM15 9a3 3 0 0 1 0 6M18 6a7 7 0 0 1 0 12' },
    book: { label: 'Bookkeeping',          color: '#34D399', icon: 'M6 3h12v18l-3-2-3 2-3-2-3 2zM9 8h6M9 12h6M9 16h4' },
    work: { label: 'Workspace', color: '#FBBF24', icon: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z' },
  };

  const TOOLS = [
    ['ChatGPT', 'ai', 'GP'], ['Claude', 'ai', 'Cl'], ['Gemini', 'ai', 'Ge'], ['Higgsfield', 'ai', 'Hf'],
    ['GoHighLevel', 'crm', 'GH'], ['LinkedIn', 'crm', 'in'],
    ['WordPress', 'web', 'WP'], ['React', 'web', 'Re'], ['Next.js', 'web', 'Nx'],
    ['GitHub', 'web', 'GH'], ['VS Code', 'web', 'VS'], ['Vercel', 'web', 'Vc'],
    ['Canva', 'mkt', 'Ca'], ['CapCut', 'mkt', 'CC'], ['Meta Business Suite', 'mkt', 'Me'], ['Kajabi', 'mkt', 'Kj'],
    ['QuickBooks', 'book', 'QB'],
    ['Google Workspace', 'work', 'G'], ['Microsoft 365', 'work', 'MS'], ['Slack', 'work', 'Sl'], ['Zoom', 'work', 'Zm'],
    ['Notion', 'work', 'N'], ['Airtable', 'work', 'At'],
  ];

  const stage = document.getElementById('toolsStage');
  const list = document.getElementById('toolsList');
  const svg = document.getElementById('toolsLines');
  const legend = document.getElementById('toolsLegend');
  if (!stage || !list || !svg || !legend) return;

  const NS = 'http://www.w3.org/2000/svg';
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const catKeys = Object.keys(CATEGORIES);

  /* ── Build tiles ─────────────────────────────────────────── */
  const tiles = TOOLS.map(([name, cat, badge], i) => {
    const c = CATEGORIES[cat];
    const li = document.createElement('li');
    li.className = 'tool-tile';
    li.dataset.cat = cat;
    li.style.setProperty('--c', c.color);
    li.style.setProperty('--d', `${(i * 0.37) % 4}s`);
    const b = document.createElement('span'); b.className = 'tool-badge'; b.textContent = badge; b.setAttribute('aria-hidden', 'true');
    const n = document.createElement('span'); n.className = 'tool-name'; n.textContent = name;
    const sr = document.createElement('span'); sr.className = 'sr-only'; sr.textContent = ` (${c.label})`;
    li.append(b, n, sr);
    // Official logo, if you've added one to the logos/ folder (e.g. logos/github.svg or logos/github.png).
    // If no file is there, the coloured letter badge stays.
    const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const exts = ['svg', 'png', 'webp'];
    const tryLogo = k => {
      if (k >= exts.length) return;
      const img = new Image();
      img.alt = ''; img.className = 'tool-logo'; img.decoding = 'async';
      img.addEventListener('load', () => { b.replaceWith(img); li.classList.add('has-logo'); });
      img.addEventListener('error', () => tryLogo(k + 1));
      img.src = `logos/${slug}.${exts[k]}`;
    };
    tryLogo(0);
    list.append(li);
    return { el: li, name, cat };
  });

  /* ── Group headings (shown only in the phone layout) ───── */
  catKeys.forEach((k, ci) => {
    const c = CATEGORIES[k];
    const head = document.createElement('li');
    head.className = 'tools-group-head';
    head.setAttribute('aria-hidden', 'true');
    head.style.setProperty('--c', c.color);
    head.style.setProperty('order', String(ci * 100));
    const dot = document.createElement('i');
    const lab = document.createElement('span'); lab.textContent = c.label;
    const num = document.createElement('b'); num.textContent = tiles.filter(t => t.cat === k).length;
    head.append(dot, lab, num);
    list.append(head);
    tiles.filter(t => t.cat === k).forEach((t, i) => t.el.style.setProperty('order', String(ci * 100 + 1 + i)));
  });

  /* ── Legend / filter chips ───────────────────────────────── */
  let active = null;
  const setActive = cat => {
    active = cat;
    stage.dataset.active = cat || '';
    legend.querySelectorAll('.tools-chip').forEach(ch => ch.setAttribute('aria-pressed', String(ch.dataset.cat === cat)));
  };
  catKeys.forEach(cat => {
    const c = CATEGORIES[cat];
    const count = TOOLS.filter(t => t[1] === cat).length;
    if (!count) return;
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'tools-chip'; btn.dataset.cat = cat;
    btn.style.setProperty('--c', c.color);
    btn.setAttribute('aria-pressed', 'false');
    const svgIcon = document.createElementNS(NS, 'svg');
    svgIcon.setAttribute('viewBox', '0 0 24 24'); svgIcon.setAttribute('aria-hidden', 'true');
    const p = document.createElementNS(NS, 'path'); p.setAttribute('d', c.icon); svgIcon.append(p);
    const lab = document.createElement('span'); lab.textContent = c.label;
    const num = document.createElement('b'); num.textContent = count;
    btn.append(svgIcon, lab, num);
    btn.addEventListener('click', () => setActive(active === cat ? null : cat));
    btn.addEventListener('mouseenter', () => { if (!active) stage.dataset.active = cat; });
    btn.addEventListener('mouseleave', () => { if (!active) stage.dataset.active = ''; });
    legend.append(btn);
  });
  tiles.forEach(t => {
    t.el.addEventListener('mouseenter', () => { if (!active) stage.dataset.active = t.cat; });
    t.el.addEventListener('mouseleave', () => { if (!active) stage.dataset.active = ''; });
  });

  /* ── Layout: categories in wedges, tools on three rings ──── */
  function layout() {
    svg.textContent = '';
    const W = stage.clientWidth;
    const compact = W < 820;
    stage.classList.toggle('is-list', compact);
    tiles.forEach(t => { t.el.style.left = ''; t.el.style.top = ''; });
    if (compact) { if (active) setActive(null); return; }

    const H = stage.clientHeight;
    const cx = W / 2, cy = H / 2;
    const RX = [0.19, 0.325, 0.445].map(f => f * W);
    const RY = [0.22, 0.345, 0.445].map(f => f * H);

    // Decorative rings
    RX.forEach((rx, i) => {
      const e = document.createElementNS(NS, 'ellipse');
      e.setAttribute('cx', cx); e.setAttribute('cy', cy); e.setAttribute('rx', rx); e.setAttribute('ry', RY[i]);
      e.setAttribute('class', 'ring');
      svg.append(e);
    });

    // Wedge per category, sized by how many tools it has
    const groups = catKeys.map(cat => tiles.filter(t => t.cat === cat)).filter(g => g.length);
    const total = tiles.length;
    let start = -Math.PI / 2 - (groups[0].length / total) * Math.PI;   // first group centred at the top
    const placed = [];
    groups.forEach(g => {
      const span = (g.length / total) * Math.PI * 2;
      const mid = start + span / 2;
      const rest = g.length - 1;
      const perRing = [1, Math.floor(rest / 2), rest - Math.floor(rest / 2)];
      if (perRing[1] === 0 && perRing[2] > 0) { perRing[1] = perRing[2]; perRing[2] = 0; }
      let k = 0;
      perRing.forEach((n, ring) => {
        for (let j = 0; j < n; j++) {
          const spread = span * (ring === 0 ? 0 : 0.78);
          const a = n === 1 ? mid : mid - spread / 2 + (spread * j) / (n - 1);
          placed.push({ t: g[k++], ring, a });
        }
      });
      start += span;
    });

    // Measure tiles, then gently push apart any that overlap (along their ring)
    placed.forEach(p => { p.w = p.t.el.offsetWidth; p.h = p.t.el.offsetHeight; });
    const pos = p => ({ x: cx + Math.cos(p.a) * RX[p.ring], y: cy + Math.sin(p.a) * RY[p.ring] });
    for (let it = 0; it < 220; it++) {
      let moved = false;
      for (let i = 0; i < placed.length; i++) for (let j = i + 1; j < placed.length; j++) {
        const A = placed[i], B = placed[j];
        const pa = pos(A), pb = pos(B);
        const ox = (A.w + B.w) / 2 + 10 - Math.abs(pa.x - pb.x);
        const oy = (A.h + B.h) / 2 + 10 - Math.abs(pa.y - pb.y);
        if (ox > 0 && oy > 0) {
          let d = Math.atan2(Math.sin(B.a - A.a), Math.cos(B.a - A.a));
          const step = 0.012 * (d >= 0 ? 1 : -1);
          if (A.ring === B.ring) { A.a -= step; B.a += step; }
          else if (A.ring < B.ring) { B.a += step * 1.5; } else { A.a -= step * 1.5; }
          moved = true;
        }
      }
      if (!moved) break;
    }

    // Position tiles + draw branch lines (hub → inner → middle → outer, same category)
    placed.forEach(p => {
      const { x, y } = pos(p);
      p.x = x; p.y = y;
      p.t.el.style.left = `${x - p.w / 2}px`;
      p.t.el.style.top = `${y - p.h / 2}px`;
    });
    placed.forEach(p => {
      let from;
      if (p.ring === 0) from = { x: cx, y: cy };
      else {
        const parents = placed.filter(q => q.t.cat === p.t.cat && q.ring < p.ring);
        parents.sort((u, v) => (u.ring === p.ring - 1 ? 0 : 1) - (v.ring === p.ring - 1 ? 0 : 1) ||
          Math.hypot(u.x - p.x, u.y - p.y) - Math.hypot(v.x - p.x, v.y - p.y));
        from = parents[0] || { x: cx, y: cy };
      }
      const l = document.createElementNS(NS, 'line');
      l.setAttribute('x1', from.x); l.setAttribute('y1', from.y); l.setAttribute('x2', p.x); l.setAttribute('y2', p.y);
      l.setAttribute('class', 'branch'); l.dataset.cat = p.t.cat;
      l.style.setProperty('--c', CATEGORIES[p.t.cat].color);
      svg.append(l);
    });
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  }

  let timer;
  const relayout = () => { clearTimeout(timer); timer = setTimeout(layout, 120); };
  window.addEventListener('resize', relayout);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(layout); else layout();
  layout();
  if (reduceMotion) stage.classList.add('no-motion');

  // Hub: pixel mark assembles when the section comes into view, then shimmers
  const hub = stage.querySelector('.tools-hub');
  if (hub) {
    hub.querySelectorAll('rect').forEach((r, i) => {
      r.style.setProperty('--d', r.dataset.d + 's');
      r.style.setProperty('--sx', r.dataset.sx + 'px');
      r.style.setProperty('--sy', r.dataset.sy + 'px');
      r.style.setProperty('--in', (i * 0.025).toFixed(3) + 's');
    });
    if (!reduceMotion && 'IntersectionObserver' in window) {
      const io = new IntersectionObserver((en) => {
        if (en[0].isIntersecting) { hub.classList.add('is-on'); io.disconnect(); }
      }, { threshold: 0.4 });
      io.observe(hub);
    }
  }
})();
