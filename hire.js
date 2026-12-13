/* ════════════════════════════════════════════════════════════
   "Hire a VA" page
   • Sends requests to the Cor3 backend CRM (C:\xampp\htdocs\cor3-backend)
   • If the backend can't be reached (e.g. not hosted yet), the same form
     emails the request to CONTACT_EMAIL instead, so no lead is lost.
════════════════════════════════════════════════════════════ */
(() => {
  'use strict';

  const LOCAL_API = 'http://localhost/cor3-backend';
  const LIVE_API = 'https://api.globalcor3solutions.com';   // change when the backend is online (and in hire.html's connect-src)
  const IS_LOCAL = ['localhost', '127.0.0.1', ''].includes(location.hostname) || location.protocol === 'file:';
  const API_BASE = IS_LOCAL ? LOCAL_API : LIVE_API;
  const CONTACT_EMAIL = 'Cor3Solutions@gmail.com';

  // Used when the backend is unreachable — keep in step with app/options.php
  const FALLBACK = {
    roles: ['Executive Assistant', 'Virtual Assistant', 'Social Media Manager', 'Bookkeeper', 'Lead Generation Specialist', 'Web Developer'],
    engagements: ['full_time', 'part_time', 'project_based'],
    timezones: ['US Eastern (ET)', 'US Central (CT)', 'US Mountain (MT)', 'US Pacific (PT)', 'UK (GMT/BST)', 'Europe (CET)',
      'Australia Eastern (AET)', 'Australia Western (AWST)', 'New Zealand (NZT)', 'Philippines (PHT)', 'Other'],
    startWhen: ['As soon as possible', 'Within 2 weeks', 'Within a month', 'Just exploring'],
    budgets: ['Under $800 / month', '$800–$1,200 / month', '$1,200–$2,000 / month', '$2,000+ / month', 'Not sure yet'],
    heardFrom: ['Google search', 'Facebook', 'LinkedIn', 'Referral from a friend or client', 'Job board', 'Other'],
  };

  const form = document.getElementById('hireForm');
  const statusEl = document.getElementById('hireStatus');
  if (!form) return;
  let backendUp = false;

  const label = s => String(s).replace(/_/g, '-').replace(/^\w/, c => c.toUpperCase());
  const fill = (id, list, nice) => {
    const sel = document.getElementById(id);
    list.forEach(v => sel.append(new Option(nice ? label(v) : v, v)));
  };

  async function init() {
    let opt = FALLBACK;
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5000);
      const res = await fetch(`${API_BASE}/api/options.php`, { signal: ctrl.signal });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const o = await res.json();
      if (o.timezones) { opt = { ...FALLBACK, ...o }; backendUp = true; }
    } catch (err) {
      console.info('[Cor3] Backend not reachable, requests will be emailed instead:', err.message);
    }
    fill('hr-role', opt.roles);
    fill('hr-eng', opt.engagements, true);
    fill('hr-tz', opt.timezones);
    fill('hr-start', opt.startWhen);
    fill('hr-budget', opt.budgets);
    fill('hr-heard', opt.heardFrom);
    // ?role=Bookkeeper in the link pre-selects a role
    const want = new URLSearchParams(location.search).get('role');
    if (want) document.getElementById('hr-role').value = want;
  }
  init();

  function clearErrors() {
    form.querySelectorAll('.field-error').forEach(e => e.remove());
    form.querySelectorAll('.has-error').forEach(e => e.classList.remove('has-error'));
  }
  function showError(name, msg) {
    const el = form.elements[name];
    const wrap = el && (el.closest('.form-field') || el.closest('.check-line'));
    if (!wrap) return;
    wrap.classList.add('has-error');
    const s = document.createElement('span'); s.className = 'field-error'; s.textContent = msg; wrap.append(s);
  }

  /** Fallback: email the request via FormSubmit (same service as the homepage contact form). */
  async function emailRequest(fd) {
    const v = k => (fd.get(k) || '').toString().trim();
    const data = new FormData();
    data.append('Name', v('full_name'));
    data.append('Email', v('email'));
    data.append('Company', v('company'));
    data.append('Website', v('company_website'));
    data.append('Country / time zone', `${v('country')} · ${v('timezone')}`);
    data.append('Phone / WhatsApp', v('phone'));
    data.append('Role needed', `${v('headcount') || 1} × ${v('role_needed')} (${label(v('engagement'))})`);
    data.append('Working hours', v('working_hours'));
    data.append('Start', v('start_when'));
    data.append('Budget', v('budget'));
    data.append('Tools', v('tools'));
    data.append('Tasks', v('tasks'));
    data.append('Heard about us', v('heard_from'));
    data.append('_subject', `🔔 Hire a VA request: ${v('role_needed')} — ${v('company')}`);
    data.append('_replyto', v('email'));
    data.append('_template', 'table');
    data.append('_captcha', 'false');
    data.append('_autoresponse', `Thanks ${v('full_name').split(' ')[0]} — we've received your request for a ${v('role_needed')} and will reply within one business day. — Global Cor3 Solutions`);
    const res = await fetch(`https://formsubmit.co/ajax/${CONTACT_EMAIL}`, { method: 'POST', headers: { Accept: 'application/json' }, body: data });
    const json = await res.json().catch(() => ({}));
    if (!(res.ok && String(json.success) === 'true')) throw new Error(json.message || 'Email delivery failed');
  }

  form.addEventListener('submit', async e => {
    e.preventDefault();
    clearErrors();
    statusEl.className = 'form-status'; statusEl.textContent = '';
    if (form.elements.website_hp.value) return;   // spam trap

    const val = n => form.elements[n].value.trim();
    let bad = false;
    const need = (n, msg) => { if (!val(n)) { showError(n, msg); bad = true; } };
    need('full_name', 'Please enter your name.');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(val('email'))) { showError('email', 'Please enter a valid email address.'); bad = true; }
    need('company', 'Please enter your company name.');
    need('country', 'Please enter your country.');
    need('timezone', 'Please choose your time zone.');
    need('role_needed', 'Please choose the role you need.');
    need('engagement', 'Please choose the hours.');
    need('start_when', 'Please choose when to start.');
    if (val('tasks').length < 10) { showError('tasks', 'Tell us a little about the tasks (a sentence or two).'); bad = true; }
    if (!form.elements.consent.checked) { showError('consent', 'Please agree so we can contact you.'); bad = true; }
    if (bad) {
      statusEl.className = 'form-status err'; statusEl.textContent = 'Please fix the highlighted fields.';
      form.querySelector('.has-error')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      return;
    }

    const btn = form.querySelector('[type=submit]');
    const btnHtml = btn.innerHTML;
    btn.disabled = true; btn.textContent = 'Sending…';
    const fd = new FormData(form);
    try {
      let sent = false;
      if (backendUp) {
        try {
          const res = await fetch(`${API_BASE}/api/hire.php`, { method: 'POST', body: fd });
          const json = await res.json().catch(() => ({}));
          if (!res.ok) {
            if (res.status === 400) { Object.entries(json.fields || {}).forEach(([k, v]) => showError(k, v)); throw new Error(json.error); }
            throw new Error(json.error || 'Server error');
          }
          sent = true;
        } catch (err) {
          if (form.querySelector('.has-error')) throw err;   // a field problem: show it, don't email
          console.warn('[Cor3] Backend failed, emailing instead:', err.message);
        }
      }
      if (!sent) await emailRequest(fd);
      form.reset();
      statusEl.className = 'form-status ok';
      statusEl.textContent = "Request received — thank you! We'll reply within one business day.";
    } catch (err) {
      statusEl.className = 'form-status err';
      statusEl.textContent = err.message && err.message !== 'Email delivery failed' && err.name !== 'TypeError'
        ? err.message
        : `We couldn't send that just now. Please email us at ${CONTACT_EMAIL} or WhatsApp +63 995 660 5675.`;
    } finally {
      btn.disabled = false; btn.innerHTML = btnHtml;
    }
  });
})();
