/* ════════════════════════════════════════════════════════════
   GLOBAL COR3 SOLUTIONS — script.js
   · URL allowlist (all external navigations validated)
   · Mobile nav toggle
   · Scroll reveal (respects prefers-reduced-motion)
   · Live timezone clocks (hero coverage card)
   · Contact form — validation + FormSubmit AJAX
════════════════════════════════════════════════════════════ */

/* ── SECURITY LAYER 1 — URL ALLOWLIST ─────────────────────── */

/** Same-site pages. Add new pages here as you create them. */
const ALLOWED_PATHS = new Set([
  '/',
  '/index.html',
  '/work.html',
  '/privacy-policy.html',
]);

/** Exact external URLs (e.g. your social profiles — fill in when ready). */
const ALLOWED_EXTERNAL = new Set([
  'https://locv2.vercel.app/',
  'https://goducate.vercel.app/',
  'https://mbk-sigma.vercel.app/',
  // 'https://www.linkedin.com/company/cor3solutions',
  // 'https://www.facebook.com/cor3solutions',
]);

/** Trusted external domains (share links, client sites). */
const ALLOWED_EXTERNAL_DOMAINS = new Set([
  'www.facebook.com',
  'facebook.com',
  'www.batangas1pmfc.com',
  'batangas1pmfc.com',
  'www.jadesalvador.com',
  'jadesalvador.com',
  'locv2.vercel.app',
  'goducate.vercel.app',
  'mbk-sigma.vercel.app',   // linked from work.html — was previously blocked
  'www.privacy.gov.ph',
  'privacy.gov.ph',
  'formsubmit.co',
]);

/**
 * safeRedirect(rawUrl) → boolean
 * true  = navigation permitted; false = blocked and logged.
 */
function safeRedirect(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const url = rawUrl.trim();

  if (url.startsWith('#')) return true;                          // same-page anchor
  const lower = url.toLowerCase();
  if (lower.startsWith('mailto:')) return true;                  // mailto
  if (lower.startsWith('tel:')) return true;                     // click-to-call

  // Relative path (no protocol, no protocol-relative //)
  if (!url.startsWith('http') && !url.startsWith('//')) {
    const path = url.split('?')[0].split('#')[0];
    const normalised = path.startsWith('/') ? path : '/' + path;
    if (!ALLOWED_PATHS.has(normalised)) {
      console.warn('[Cor3 Security] Blocked unlisted relative path:', url);
      return false;
    }
    return true;
  }

  let parsed;
  try {
    parsed = new URL(url, window.location.href);
  } catch {
    console.warn('[Cor3 Security] Blocked malformed URL:', url);
    return false;
  }

  if (!['https:', 'http:'].includes(parsed.protocol)) {
    console.warn('[Cor3 Security] Blocked non-HTTP protocol:', parsed.protocol, url);
    return false;
  }

  if (parsed.origin === window.location.origin) return true;

  const normalised = parsed.origin + parsed.pathname;
  const exactMatch = [...ALLOWED_EXTERNAL].some(a => {
    try {
      const ap = new URL(a);
      return (ap.origin + ap.pathname) === normalised;
    } catch { return false; }
  });
  if (exactMatch) return true;

  if (ALLOWED_EXTERNAL_DOMAINS.has(parsed.hostname)) return true;

  console.warn('[Cor3 Security] Blocked external URL not in allowlist:', url);
  return false;
}

/* ── SECURITY LAYER 2 — GLOBAL CLICK INTERCEPTOR ──────────── */
document.addEventListener('click', (e) => {
  const anchor = e.target.closest('a[href]');
  if (!anchor) return;
  const href = anchor.getAttribute('href');
  if (!href) return;
  const lowerHref = href.toLowerCase();
  if (href.startsWith('#') || lowerHref.startsWith('mailto:') || lowerHref.startsWith('tel:')) return;
  if (!href.startsWith('http') && !href.startsWith('//')) return;

  if (!safeRedirect(href)) {
    e.preventDefault();
    e.stopImmediatePropagation();
    console.warn('[Cor3 Security] Click navigation blocked:', href);
  }
}, true);

/* ══ DOM READY ═════════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {

  /* ── 1. Mobile nav toggle ─────────────────────────────── */
  const toggle = document.querySelector('.nav-toggle');
  const menu = document.getElementById('navMenu');
  if (toggle && menu) {
    toggle.addEventListener('click', () => {
      const open = menu.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(open));
    });
    // Close menu when a link is tapped
    menu.addEventListener('click', (e) => {
      if (e.target.closest('a')) {
        menu.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
  }

  /* ── 2. Scroll reveal ─────────────────────────────────── */
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const revealEls = document.querySelectorAll('.reveal');
  if (reduceMotion || !('IntersectionObserver' in window)) {
    revealEls.forEach(el => el.classList.add('visible'));
  } else {
    const obs = new IntersectionObserver((entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.classList.add('visible');
          obs.unobserve(entry.target);
        }
      });
    }, { threshold: 0.1, rootMargin: '0px 0px -40px 0px' });
    revealEls.forEach(el => obs.observe(el));
  }

  /* ── 3. Live timezone clocks + now-marker (coverage card) ─ */
  const clocks = document.querySelectorAll('.tz-clock[data-tz]');
  const bars = document.querySelectorAll('.tz-bar[data-tz]');

  /** Minutes past local midnight in the given IANA timezone. */
  function minutesInZone(tz, now) {
    const parts = new Intl.DateTimeFormat('en-GB', {
      timeZone: tz, hour: '2-digit', minute: '2-digit', hour12: false,
    }).formatToParts(now);
    const get = t => Number(parts.find(p => p.type === t)?.value);
    const h = get('hour') % 24;
    const m = get('minute');
    return h * 60 + m;
  }

  if (clocks.length || bars.length) {
    const tick = () => {
      const now = new Date();

      clocks.forEach(el => {
        try {
          el.textContent = new Intl.DateTimeFormat('en-GB', {
            timeZone: el.dataset.tz,
            hour: '2-digit',
            minute: '2-digit',
            hour12: false,
          }).format(now);
        } catch { /* unsupported timezone — leave placeholder */ }
      });

      bars.forEach(bar => {
        const marker = bar.querySelector('.tz-now');
        if (!marker) return;
        try {
          const pct = (minutesInZone(bar.dataset.tz, now) / 1440) * 100;
          marker.style.left = pct.toFixed(2) + '%';
          marker.classList.add('set');
          const inHours = pct >= 37.5 && pct <= 70.9;
          bar.setAttribute('title', inHours ? 'Inside your business window' : 'Outside your business window');
        } catch { /* unsupported timezone — leave marker hidden */ }
      });
    };
    tick();
    setInterval(tick, 30000);
  }

  /* ── 3b. Mark the current nav item ────────────────────── */
  const here = window.location.pathname.split('/').pop() || 'index.html';
  document.querySelectorAll('.nav-links a[href]').forEach(a => {
    const target = a.getAttribute('href').split('#')[0];
    if (target && target === here) a.setAttribute('aria-current', 'page');
  });

  /* ── 3c. Fallback imagery for missing screenshots ─────── */
  /* If a real screenshot 404s, swap in the matching branded
     landscape placeholder. If that fails too, the CSS
     .img-missing panel is the last resort. Drop a real
     assets/work-*.jpg in and it takes over automatically.   */
  document.querySelectorAll('img[data-fallback]').forEach(img => {
    const onFail = () => {
      const fallback = img.dataset.fallback;
      if (fallback && img.dataset.fallbackUsed !== '1') {
        img.dataset.fallbackUsed = '1';
        img.closest('.browser-screen, .team-figure')?.classList.add('img-placeholder');
        img.src = fallback;               // may itself fail — handled below
        return;
      }
      img.closest('.browser-screen, .team-figure')?.classList.add('img-missing');
    };
    if (img.complete && img.naturalWidth === 0) onFail();
    img.addEventListener('error', onFail);
  });

  /* ── 4. Contact form ──────────────────────────────────── */
  const form = document.getElementById('contactForm');
  const status = document.getElementById('formStatus');
  if (form) {
    const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

    function setError(input, msg) {
      const field = input.closest('.form-field');
      field.classList.add('has-error');
      let err = field.querySelector('.field-error');
      if (!err) {
        err = document.createElement('small');
        err.className = 'field-error';
        field.appendChild(err);
      }
      err.textContent = msg;
    }

    function clearError(input) {
      const field = input.closest('.form-field');
      if (!field) return;
      field.classList.remove('has-error');
      const err = field.querySelector('.field-error');
      if (err) err.remove();
    }

    function validate() {
      const name = form.elements.name;
      const email = form.elements.email;
      const service = form.elements.service;
      const message = form.elements.message;
      [name, email, service, message].forEach(clearError);
      let ok = true;

      if (name.value.trim().length < 2) { setError(name, 'Please enter your name.'); ok = false; }
      if (!EMAIL_RE.test(email.value.trim())) { setError(email, 'Please enter a valid email address.'); ok = false; }
      if (!service.value) { setError(service, 'Please choose a service.'); ok = false; }
      if (message.value.trim().length < 10) { setError(message, 'Please tell us a little more (at least 10 characters).'); ok = false; }
      return ok;
    }

    form.querySelectorAll('input, select, textarea').forEach(el => {
      el.addEventListener('input', () => clearError(el));
      el.addEventListener('change', () => clearError(el));
    });

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      status.className = 'form-status';
      status.textContent = '';

      // Honeypot: only a bot fills this. Pretend success, send nothing.
      const trap = form.elements._honey;
      if (trap && trap.value.trim() !== '') {
        form.reset();
        status.classList.add('ok');
        status.textContent = "Message sent — we'll reply within one business day.";
        return;
      }

      if (!validate()) return;

      const btn = form.querySelector('[type="submit"]');
      const origText = btn.textContent;
      btn.textContent = 'Sending…';
      btn.disabled = true;

      try {
        const data = new FormData(form);
        data.append('_subject', 'New enquiry — Global Cor3 Solutions website');
        data.append('_captcha', 'false');
        const res = await fetch('https://formsubmit.co/ajax/Cor3Solutions@gmail.com', {
          method: 'POST',
          headers: { Accept: 'application/json' },
          body: data,
        });
        if (!res.ok) throw new Error('Network error');

        form.reset();
        status.classList.add('ok');
        status.textContent = "Message sent — we'll reply within one business day.";
      } catch {
        status.classList.add('err');
        status.textContent = 'Something went wrong. Please email us directly at Cor3Solutions@gmail.com.';
      } finally {
        btn.textContent = origText;
        btn.disabled = false;
      }
    });
  }
});