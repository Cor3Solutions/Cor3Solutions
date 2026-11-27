/* ════════════════════════════════════════════════════════════
   GLOBAL COR3 SOLUTIONS — work.js
   Portfolio page: filters, alternating layout, 3D tilt,
   live site preview with device sizes.
════════════════════════════════════════════════════════════ */
(() => {
  'use strict';

  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const items = Array.from(document.querySelectorAll('.sc'));
  const chips = Array.from(document.querySelectorAll('.wk-chip'));
  const empty = document.querySelector('.wk-empty');

  /* ── 1. Alternate left/right on the visible rows ───────── */
  const relayout = () => {
    let i = 0;
    items.forEach(el => {
      if (el.classList.contains('is-hidden')) return;
      el.classList.toggle('is-flip', i % 2 === 1);
      i++;
    });
    if (empty) empty.hidden = i > 0;
  };
  relayout();

  /* ── 2. Category filter ────────────────────────────────── */
  chips.forEach(chip => {
    chip.addEventListener('click', () => {
      const f = chip.dataset.filter;
      chips.forEach(c => {
        const on = c === chip;
        c.classList.toggle('is-active', on);
        c.setAttribute('aria-pressed', String(on));
      });
      items.forEach(el => {
        const show = f === 'all' || el.dataset.cat === f;
        const wasHidden = el.classList.contains('is-hidden');
        el.classList.toggle('is-hidden', !show);
        if (show) {
          el.classList.add('visible');            // skip the scroll-reveal wait
          if (wasHidden && !reduceMotion) {
            el.classList.remove('is-entering');
            void el.offsetWidth;                  // restart animation
            el.classList.add('is-entering');
          }
        }
      });
      relayout();
    });
  });

  /* ── 3. Mouse-follow 3D tilt on the browser frames ─────── */
  const fine = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
  if (!reduceMotion && fine) {
    document.querySelectorAll('.sc-visual').forEach(v => {
      const frame = v.querySelector('.sc-frame');
      v.addEventListener('pointermove', e => {
        if (window.innerWidth <= 992) return;
        const r = v.getBoundingClientRect();
        const x = (e.clientX - r.left) / r.width - 0.5;
        const y = (e.clientY - r.top) / r.height - 0.5;
        v.classList.add('is-tilting');
        frame.style.setProperty('--ry', (x * 10).toFixed(2) + 'deg');
        frame.style.setProperty('--rx', (-y * 8).toFixed(2) + 'deg');
      });
      v.addEventListener('pointerleave', () => {
        v.classList.remove('is-tilting');
        frame.style.removeProperty('--ry');
        frame.style.removeProperty('--rx');
      });
    });
  }

  /* ── 4. Live preview dialog ────────────────────────────── */
  const dlg = document.getElementById('previewDialog');
  if (!dlg || typeof dlg.showModal !== 'function') {
    // Very old browsers: fall back to opening the site in a new tab.
    document.querySelectorAll('[data-preview]').forEach(b =>
      b.addEventListener('click', () => window.open(b.dataset.preview, '_blank', 'noopener')));
    return;
  }

  const frame = document.getElementById('pvFrame');
  const title = document.getElementById('pvTitle');
  const urlEl = document.getElementById('pvUrl');
  const open = document.getElementById('pvOpen');
  const device = dlg.querySelector('.pv-device');
  const devBtns = Array.from(dlg.querySelectorAll('.pv-devices button'));
  let lastTrigger = null;

  const setDevice = d => {
    device.dataset.device = d;
    devBtns.forEach(b => {
      const on = b.dataset.device === d;
      b.classList.toggle('is-active', on);
      b.setAttribute('aria-pressed', String(on));
    });
  };
  devBtns.forEach(b => b.addEventListener('click', () => setDevice(b.dataset.device)));

  document.querySelectorAll('[data-preview]').forEach(btn => {
    btn.addEventListener('click', () => {
      const url = btn.dataset.preview;
      lastTrigger = btn;
      title.textContent = btn.dataset.title || 'Preview';
      urlEl.textContent = url.replace(/^https?:\/\//, '').replace(/\/$/, '');
      open.href = url;
      setDevice(window.innerWidth <= 720 ? 'mobile' : 'desktop');
      frame.src = url;
      dlg.showModal();
      document.documentElement.style.overflow = 'hidden';
    });
  });

  const close = () => dlg.close();
  dlg.querySelector('.pv-close').addEventListener('click', close);
  dlg.addEventListener('click', e => { if (e.target === dlg) close(); }); // backdrop click
  dlg.addEventListener('close', () => {
    frame.src = 'about:blank';
    document.documentElement.style.overflow = '';
    lastTrigger?.focus();
  });
})();
