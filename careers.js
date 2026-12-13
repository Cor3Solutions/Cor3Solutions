/* ════════════════════════════════════════════════════════════
   Careers page — sends applications to the Cor3 backend
   (separate PHP project: C:\xampp\htdocs\cor3-backend)
════════════════════════════════════════════════════════════ */
(() => {
  'use strict';

  /* Where the backend lives.
     • On your computer: XAMPP, at http://localhost/cor3-backend
       (start Apache + MySQL in the XAMPP Control Panel).
     • On the live site: change LIVE_API to wherever you upload cor3-backend,
       and put the same address in the "connect-src" line at the top of careers.html. */
  const LOCAL_API = 'http://localhost/cor3-backend';
  const LIVE_API = 'https://api.globalcor3solutions.com';
  const IS_LOCAL = ['localhost', '127.0.0.1', ''].includes(location.hostname) || location.protocol === 'file:';
  const API_BASE = IS_LOCAL ? LOCAL_API : LIVE_API;

  const form = document.getElementById('applyForm');
  const statusEl = document.getElementById('applyStatus');
  const unavailable = document.getElementById('applyUnavailable');
  if (!form) return;

  const label = s => String(s).replace(/_/g, ' ').replace(/^\w/, c => c.toUpperCase());
  const fill = (id, list) => {
    const sel = document.getElementById(id);
    list.forEach(v => sel.append(new Option(label(v), v)));
  };

  // "Apply for this role" buttons pre-select the role.
  let wantedRole = null;
  document.querySelectorAll('.role-apply[data-role]').forEach(a => {
    a.addEventListener('click', () => {
      wantedRole = a.dataset.role;
      const sel = document.getElementById('ap-role');
      if ([...sel.options].some(o => o.value === wantedRole)) sel.value = wantedRole;
    });
  });

  /* Load the form's option lists from the backend (one source of truth).
     If the backend can't be reached, show the email fallback instead of a broken form. */
  async function init() {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 6000);
      const res = await fetch(`${API_BASE}/api/options.php`, { signal: ctrl.signal });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const opt = await res.json();

      fill('ap-role', opt.roles);
      fill('ap-english', opt.englishLevels);
      fill('ap-avail', opt.availability);
      fill('ap-shift', opt.shifts);
      (opt.heardFrom || []).forEach(v => document.getElementById('ap-heard').append(new Option(v, v)));
      document.getElementById('ap-maxmb').textContent = opt.maxCvMb;
      const box = document.getElementById('ap-skills');
      opt.skills.forEach(s => {
        const l = document.createElement('label'); l.className = 'skill-chip';
        const i = document.createElement('input'); i.type = 'checkbox'; i.name = 'skills[]'; i.value = s;
        const t = document.createElement('span'); t.textContent = s;
        l.append(i, t); box.append(l);
      });
      if (wantedRole) document.getElementById('ap-role').value = wantedRole;
    } catch (err) {
      console.warn('[Cor3] Careers backend unavailable:', err.message);
      form.hidden = true;
      unavailable.hidden = false;
    }
  }
  init();

  function clearErrors() {
    form.querySelectorAll('.field-error').forEach(e => e.remove());
    form.querySelectorAll('.has-error').forEach(e => e.classList.remove('has-error'));
  }
  function showError(name, msg) {
    const input = form.elements[name];
    const el = input instanceof RadioNodeList ? input[0] : input;
    const wrap = el && (el.closest('.form-field') || el.closest('.check-line'));
    if (!wrap) return;
    wrap.classList.add('has-error');
    const s = document.createElement('span'); s.className = 'field-error'; s.textContent = msg;
    wrap.append(s);
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    clearErrors();
    statusEl.className = 'form-status';
    statusEl.textContent = '';

    // Quick checks before uploading
    const cv = form.elements.cv.files[0];
    const maxMb = Number(document.getElementById('ap-maxmb').textContent) || 5;
    let bad = false;
    if (!form.elements.full_name.value.trim()) { showError('full_name', 'Please enter your full name.'); bad = true; }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(form.elements.email.value.trim())) { showError('email', 'Please enter a valid email address.'); bad = true; }
    if (!form.elements.role_applied.value) { showError('role_applied', 'Please choose a role.'); bad = true; }
    if (form.elements.years_experience.value === '') { showError('years_experience', 'Please enter your years of experience.'); bad = true; }
    if (!cv) { showError('cv', 'Please attach your CV.'); bad = true; }
    else if (!/\.(pdf|docx)$/i.test(cv.name)) { showError('cv', 'Your CV must be a PDF or Word (.docx) file.'); bad = true; }
    else if (cv.size > maxMb * 1048576) { showError('cv', `Your CV must be under ${maxMb} MB.`); bad = true; }
    if (!form.elements.consent.checked) { showError('consent', 'Please agree so we can process your application.'); bad = true; }
    if (bad) {
      statusEl.className = 'form-status err';
      statusEl.textContent = 'Please fix the highlighted fields.';
      form.querySelector('.has-error')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      return;
    }

    const btn = form.querySelector('[type=submit]');
    const btnHtml = btn.innerHTML;
    btn.disabled = true; btn.textContent = 'Uploading your application…';
    try {
      const res = await fetch(`${API_BASE}/api/apply.php`, { method: 'POST', body: new FormData(form) });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        Object.entries(json.fields || {}).forEach(([k, v]) => showError(k, v));
        throw new Error(json.error || 'Something went wrong. Please try again.');
      }
      form.reset();
      statusEl.className = 'form-status ok';
      statusEl.textContent = "Application received — thank you! We'll contact you by email if your profile matches an open client role.";
    } catch (err) {
      statusEl.className = 'form-status err';
      statusEl.textContent = err.name === 'TypeError'
        ? "We couldn't reach our server. Please try again in a moment, or email your CV to Cor3Solutions@gmail.com."
        : err.message;
    } finally {
      btn.disabled = false; btn.innerHTML = btnHtml;
    }
  });
})();
