/* REFRESH — small touches for the homepage: scrolling client strip and count-up numbers. */
(function () {
  'use strict';
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /* Client names scroll sideways in a loop */
  var strip = document.querySelector('#clients .client-strip');
  if (strip) {
    var names = Array.prototype.slice.call(strip.querySelectorAll('.client-name'));
    if (names.length) {
      var box = document.createElement('div');
      box.className = 'client-marquee';
      var track = document.createElement('div');
      track.className = 'client-track';
      names.forEach(function (n) { track.appendChild(n); });
      if (!reduce) {
        names.forEach(function (n) {           // second copy makes the loop seamless
          var c = n.cloneNode(true);
          c.setAttribute('aria-hidden', 'true');
          if (c.tagName === 'A') c.setAttribute('tabindex', '-1');
          track.appendChild(c);
        });
      }
      box.appendChild(track);
      strip.appendChild(box);
    }
  }


  /* Website showcase: switch sites, auto-advance, scroll the screens */
  var sx = document.querySelector('[data-showcase]');
  if (sx) {
    var tabs = Array.prototype.slice.call(sx.querySelectorAll('.sx-tab'));
    var panels = Array.prototype.slice.call(sx.querySelectorAll('.sx-panel'));
    var current = 0;

    function setDistances() {
      panels.forEach(function (p) {
        Array.prototype.forEach.call(p.querySelectorAll('.sx-screen img'), function (img) {
          var screen = img.parentNode;
          var dist = img.offsetHeight - screen.clientHeight;
          if (dist > 0) {
            img.style.setProperty('--sx-dist', (-dist) + 'px');
            var secs = Math.max(8, Math.min(22, dist / 60));
            var isPhone = !!screen.closest('.sx-phone');
            img.style.setProperty(isPhone ? '--sx-scroll-m' : '--sx-scroll', secs.toFixed(1) + 's');
          }
        });
      });
    }

    var dots = document.createElement('div');
    dots.className = 'sx-dots';
    dots.setAttribute('aria-hidden', 'true');
    tabs.forEach(function () { dots.appendChild(document.createElement('i')); });
    var hint = document.createElement('span'); hint.textContent = 'Swipe';
    dots.appendChild(hint);
    sx.querySelector('.sx-stage').insertAdjacentElement('afterend', dots);

    function activate(i, focus, dir) {
      var next = (i + tabs.length) % tabs.length;
      var prev = current;
      if (next !== prev && panels[prev]) {
        sx.setAttribute('data-dir', dir || (next > prev ? 'next' : 'prev'));
        void sx.offsetWidth;                       // place the incoming panel on the right side first
        var leaving = panels[prev];
        leaving.classList.add('is-leaving');
        setTimeout(function () { leaving.classList.remove('is-leaving'); }, 550);
      }
      current = next;
      Array.prototype.forEach.call(dots.querySelectorAll('i'), function (d, n) { d.classList.toggle('on', n === current); });
      tabs.forEach(function (t, n) {
        var on = n === current;
        t.classList.toggle('is-active', on);
        t.setAttribute('aria-selected', on ? 'true' : 'false');
        t.setAttribute('tabindex', on ? '0' : '-1');
      });
      panels.forEach(function (p, n) {
        var on = n === current;
        p.classList.toggle('is-active', on);
        if (on) p.removeAttribute('hidden'); else p.setAttribute('hidden', '');
      });
      sx.setAttribute('data-active', tabs[current].getAttribute('data-site'));
      if (focus) tabs[current].focus();
      // keep the active chip visible in the sideways list on phones
      var list = tabs[current].parentNode;
      if (list.scrollWidth > list.clientWidth) {
        list.scrollTo({ left: tabs[current].offsetLeft - 16, behavior: reduce ? 'auto' : 'smooth' });
      }
    }

    tabs.forEach(function (t, n) {
      t.addEventListener('click', function () { activate(n); });
      t.addEventListener('keydown', function (e) {
        var k = e.key;
        if (k === 'ArrowDown' || k === 'ArrowRight') { e.preventDefault(); activate(current + 1, true, 'next'); }
        else if (k === 'ArrowUp' || k === 'ArrowLeft') { e.preventDefault(); activate(current - 1, true, 'prev'); }
        else if (k === 'Home') { e.preventDefault(); activate(0, true); }
        else if (k === 'End') { e.preventDefault(); activate(tabs.length - 1, true); }
      });
      var bar = t.querySelector('.sx-progress i');
      if (bar) bar.addEventListener('animationend', function () {
        if (t.classList.contains('is-active')) activate(current + 1, false, 'next');
      });
    });

    activate(0);

    // Swipe left / right on the stage (phones and tablets)
    var stage = sx.querySelector('.sx-stage'), sx0 = null, sy0 = 0;
    stage.addEventListener('touchstart', function (e) {
      sx0 = e.touches[0].clientX; sy0 = e.touches[0].clientY;
    }, { passive: true });
    stage.addEventListener('touchend', function (e) {
      if (sx0 === null) return;
      var dx = e.changedTouches[0].clientX - sx0, dy = e.changedTouches[0].clientY - sy0;
      sx0 = null;
      if (Math.abs(dx) > 45 && Math.abs(dx) > Math.abs(dy) * 1.3) {
        activate(current + (dx < 0 ? 1 : -1), false, dx < 0 ? 'next' : 'prev');
      }
    }, { passive: true });

    // Gentle 3D tilt that follows the mouse (desktop)
    if (!reduce && window.matchMedia('(hover: hover)').matches) {
      stage.addEventListener('mousemove', function (e) {
        var r = stage.getBoundingClientRect();
        var x = (e.clientX - r.left) / r.width - 0.5, y = (e.clientY - r.top) / r.height - 0.5;
        panels[current].querySelector('.sx-devices').style.setProperty('--ry', (x * 6).toFixed(2) + 'deg');
        panels[current].querySelector('.sx-devices').style.setProperty('--rx', (-y * 5).toFixed(2) + 'deg');
      });
      stage.addEventListener('mouseleave', function () {
        panels.forEach(function (p) {
          var d = p.querySelector('.sx-devices');
          d.style.setProperty('--ry', '0deg'); d.style.setProperty('--rx', '0deg');
        });
      });
    }
    panels.forEach(function (p) {
      Array.prototype.forEach.call(p.querySelectorAll('img'), function (img) {
        if (img.complete) setDistances(); else img.addEventListener('load', setDistances);
      });
    });
    var rt;
    window.addEventListener('resize', function () { clearTimeout(rt); rt = setTimeout(setDistances, 150); });

    if (!reduce) {
      sx.classList.add('is-playing');
      var hovering = false, visible = false;
      function sync() { sx.classList.toggle('is-paused', hovering || !visible); }
      sx.addEventListener('mouseenter', function () { hovering = true; sync(); });
      sx.addEventListener('mouseleave', function () { hovering = false; sync(); });
      sx.addEventListener('focusin', function () { hovering = true; sync(); });
      sx.addEventListener('focusout', function () { hovering = false; sync(); });
      if ('IntersectionObserver' in window) {
        new IntersectionObserver(function (en) { visible = en[0].isIntersecting; sync(); }, { threshold: 0.25 }).observe(sx);
      } else { visible = true; }
      sync();
    }
  }

  /* Hero numbers count up when they come into view */
  var nums = document.querySelectorAll('[data-count]');
  if (!nums.length || reduce || !('IntersectionObserver' in window)) return;
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (!e.isIntersecting) return;
      io.unobserve(e.target);
      var el = e.target, end = parseInt(el.getAttribute('data-count'), 10), suf = el.getAttribute('data-suffix') || '', t0 = null;
      function step(t) {
        if (!t0) t0 = t;
        var p = Math.min((t - t0) / 1600, 1);
        el.textContent = Math.round(end * (1 - Math.pow(1 - p, 3))) + (p < 1 ? '' : suf);
        if (p < 1) requestAnimationFrame(step);
      }
      el.textContent = '0';
      requestAnimationFrame(step);
    });
  }, { threshold: 0.6 });
  Array.prototype.forEach.call(nums, function (n) { io.observe(n); });
})();
