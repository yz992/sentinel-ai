(() => {
  'use strict';

  document.documentElement.classList.add('motion-ready');

  const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  const finePointer = window.matchMedia('(hover: hover) and (pointer: fine)');

  /* ── Mobile navigation ─────────────────────────────────────────────── */

  const menuToggle = document.querySelector('.menu-toggle');
  const siteNav = document.getElementById('site-nav');

  if (menuToggle && siteNav) {
    const setMenu = (open) => {
      document.body.classList.toggle('menu-open', open);
      menuToggle.setAttribute('aria-expanded', String(open));
      menuToggle.setAttribute('aria-label', open ? 'Close navigation' : 'Open navigation');
      if (open) {
        const firstLink = siteNav.querySelector('a');
        if (firstLink) firstLink.focus();
      }
    };

    menuToggle.addEventListener('click', () => {
      setMenu(!document.body.classList.contains('menu-open'));
    });

    siteNav.addEventListener('click', (event) => {
      if (event.target.closest('a')) setMenu(false);
    });

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && document.body.classList.contains('menu-open')) {
        setMenu(false);
        menuToggle.focus();
      }
    });

    window.addEventListener('resize', () => {
      if (window.innerWidth > 900) setMenu(false);
    });
  }

  /* ── Active section link ───────────────────────────────────────────── */

  const sectionLinks = Array.from(document.querySelectorAll('.site-nav a[href^="#"]'));
  const sections = sectionLinks
    .map((link) => document.querySelector(link.getAttribute('href')))
    .filter(Boolean);

  if (sections.length && 'IntersectionObserver' in window) {
    const linkForSection = new Map();
    sections.forEach((section, index) => linkForSection.set(section, sectionLinks[index]));

    const sectionObserver = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          sectionLinks.forEach((link) => {
            link.classList.remove('is-active');
            link.removeAttribute('aria-current');
          });
          const link = linkForSection.get(entry.target);
          if (link) {
            link.classList.add('is-active');
            link.setAttribute('aria-current', 'location');
          }
        });
      },
      { rootMargin: '-42% 0px -52% 0px', threshold: 0 }
    );

    sections.forEach((section) => sectionObserver.observe(section));
  }

  /* ── Portrait fallback ─────────────────────────────────────────────── */

  document.querySelectorAll('.portrait img').forEach((image) => {
    const portrait = image.closest('.portrait');
    if (!portrait) return;

    const showFallback = () => portrait.classList.add('is-missing');
    const showImage = () => portrait.classList.remove('is-missing');

    if (image.complete && image.naturalWidth === 0) showFallback();
    image.addEventListener('error', showFallback);
    image.addEventListener('load', showImage);
  });

  /* ── Footer year ───────────────────────────────────────────────────── */

  document.querySelectorAll('[data-year]').forEach((node) => {
    node.textContent = String(new Date().getFullYear());
  });

  /* ── Scroll progress ───────────────────────────────────────────────── */

  const progressBar = document.querySelector('.scroll-progress');
  if (progressBar) {
    let progressFrame = 0;

    const updateProgress = () => {
      progressFrame = 0;
      const max = document.documentElement.scrollHeight - window.innerHeight;
      const ratio = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
      progressBar.style.transform = `scaleX(${ratio})`;
    };

    const queueProgress = () => {
      if (!progressFrame) progressFrame = window.requestAnimationFrame(updateProgress);
    };

    window.addEventListener('scroll', queueProgress, { passive: true });
    window.addEventListener('resize', queueProgress);
    updateProgress();
  }

  /* ── Scroll reveals ────────────────────────────────────────────────── */

  const revealElements = [];

  const markReveal = (element, index = 0) => {
    if (!element || revealElements.includes(element)) return;
    element.setAttribute('data-reveal', '');
    element.style.setProperty('--reveal-delay', String(index));
    revealElements.push(element);
  };

  const revealGroup = (selector, step = 1) => {
    document.querySelectorAll(selector).forEach((element, index) => {
      markReveal(element, index * step);
    });
  };

  document.querySelectorAll('.section-head').forEach((head) => {
    head.querySelectorAll('.section-kicker, .section-title, .section-intro').forEach((element, index) => {
      markReveal(element, index);
    });
  });

  revealGroup('.project-row', 1);
  revealGroup('.work-footnote');
  revealGroup('.about-copy > p', 1);
  revealGroup('.fact-list > div', 0.6);
  revealGroup('.skill-group', 0.8);

  const contactItems = document.querySelectorAll('.contact .section-kicker, .contact-title, .contact-lede, .contact-email, .contact-links');
  contactItems.forEach((element, index) => markReveal(element, index));

  document.querySelectorAll('.case-hero').forEach((hero) => {
    hero.querySelectorAll('.back-link, .eyebrow, .case-title, .case-lede, .case-meta, .case-links').forEach((element, index) => {
      markReveal(element, index);
    });
  });

  revealGroup('.case-visual');
  revealGroup('.case-section', 0.5);
  revealGroup('.case-footer');

  if (revealElements.length) {
    if (prefersReducedMotion.matches || !('IntersectionObserver' in window)) {
      revealElements.forEach((element) => element.classList.add('is-visible'));
    } else {
      const revealObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (!entry.isIntersecting) return;
            entry.target.classList.add('is-visible');
            revealObserver.unobserve(entry.target);
          });
        },
        { rootMargin: '0px 0px -8% 0px', threshold: 0.08 }
      );

      revealElements.forEach((element) => revealObserver.observe(element));

      if (prefersReducedMotion.addEventListener) {
        prefersReducedMotion.addEventListener('change', () => {
          if (!prefersReducedMotion.matches) return;
          revealElements.forEach((element) => {
            element.classList.add('is-visible');
            revealObserver.unobserve(element);
          });
        });
      }
    }
  }

  /* ── Count-up figures ──────────────────────────────────────────────── */

  const counters = Array.from(document.querySelectorAll('[data-count]'));

  if (counters.length) {
    const setFinalValue = (element) => {
      const decimals = Number(element.dataset.decimals || 0);
      element.textContent = `${Number(element.dataset.count).toFixed(decimals)}${element.dataset.suffix || ''}`;
    };

    const animateCounter = (element) => {
      const target = Number(element.dataset.count);
      const decimals = Number(element.dataset.decimals || 0);
      const suffix = element.dataset.suffix || '';
      const duration = 1100;
      const start = performance.now();

      const tick = (now) => {
        const progress = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - progress, 3);
        element.textContent = `${(target * eased).toFixed(decimals)}${suffix}`;
        if (progress < 1) window.requestAnimationFrame(tick);
        else setFinalValue(element);
      };

      window.requestAnimationFrame(tick);
    };

    if (prefersReducedMotion.matches) {
      counters.forEach(setFinalValue);
    } else if ('IntersectionObserver' in window) {
      const counterObserver = new IntersectionObserver(
        (entries) => {
          entries.forEach((entry) => {
            if (!entry.isIntersecting) return;
            animateCounter(entry.target);
            counterObserver.unobserve(entry.target);
          });
        },
        { threshold: 0.6 }
      );

      counters.forEach((element) => counterObserver.observe(element));
    } else {
      counters.forEach(setFinalValue);
    }
  }

  /* ── Pointer response ──────────────────────────────────────────────── */

  const heroSection = document.querySelector('.hero');

  if (heroSection && finePointer.matches && !prefersReducedMotion.matches) {
    let pointerFrame = 0;
    let pointerX = 50;
    let pointerY = 42;

    const applyPointer = () => {
      pointerFrame = 0;
      heroSection.style.setProperty('--mx', `${pointerX}%`);
      heroSection.style.setProperty('--my', `${pointerY}%`);
      heroSection.style.setProperty('--par-x', `${(pointerX - 50) * 0.16}px`);
      heroSection.style.setProperty('--par-y', `${(pointerY - 50) * 0.12}px`);
      heroSection.style.setProperty('--sky-x', `${(pointerX - 50) * -0.08}px`);
      heroSection.style.setProperty('--sky-y', `${(pointerY - 50) * -0.06}px`);
    };

    const queuePointer = () => {
      if (!pointerFrame) pointerFrame = window.requestAnimationFrame(applyPointer);
    };

    heroSection.addEventListener(
      'pointermove',
      (event) => {
        const rect = heroSection.getBoundingClientRect();
        pointerX = ((event.clientX - rect.left) / rect.width) * 100;
        pointerY = ((event.clientY - rect.top) / rect.height) * 100;
        queuePointer();
      },
      { passive: true }
    );

    heroSection.addEventListener(
      'pointerleave',
      () => {
        pointerX = 50;
        pointerY = 42;
        queuePointer();
      },
      { passive: true }
    );
  }

  if (finePointer.matches && !prefersReducedMotion.matches) {
    document.querySelectorAll('.button').forEach((button) => {
      const reset = () => {
        button.style.setProperty('--mag-x', '0px');
        button.style.setProperty('--mag-y', '0px');
      };

      button.addEventListener(
        'pointermove',
        (event) => {
          const rect = button.getBoundingClientRect();
          const x = (event.clientX - (rect.left + rect.width / 2)) / (rect.width / 2);
          const y = (event.clientY - (rect.top + rect.height / 2)) / (rect.height / 2);
          button.style.setProperty('--mag-x', `${(x * 4).toFixed(2)}px`);
          button.style.setProperty('--mag-y', `${(y * 3).toFixed(2)}px`);
        },
        { passive: true }
      );

      button.addEventListener('pointerleave', reset);
      button.addEventListener('blur', reset);
    });
  }

  /* ── Project hover preview ─────────────────────────────────────────── */

  const projectLinks = Array.from(document.querySelectorAll('.project-link[data-preview]'));

  if (projectLinks.length && finePointer.matches && !prefersReducedMotion.matches) {
    const preview = document.createElement('div');
    preview.className = 'project-preview';
    preview.setAttribute('aria-hidden', 'true');

    const previewImage = document.createElement('img');
    previewImage.alt = '';
    previewImage.width = 640;
    previewImage.height = 400;
    previewImage.loading = 'lazy';
    previewImage.decoding = 'async';

    const previewLabel = document.createElement('span');
    previewLabel.className = 'project-preview-label';

    preview.append(previewImage, previewLabel);
    document.body.appendChild(preview);

    let currentX = 0;
    let currentY = 0;
    let targetX = 0;
    let targetY = 0;
    let previewFrame = 0;
    let previewActive = false;

    const clampToViewport = (value, size, axis) => {
      const limit = axis === 'x' ? window.innerWidth : window.innerHeight;
      const half = size / 2;
      return Math.max(half + 12, Math.min(limit - half - 12, value));
    };

    const renderPreview = () => {
      previewFrame = 0;
      currentX += (targetX - currentX) * 0.18;
      currentY += (targetY - currentY) * 0.18;

      const tilt = Math.max(-7, Math.min(7, (targetX - currentX) * 0.08));
      preview.style.transform = `translate3d(${currentX.toFixed(2)}px, ${currentY.toFixed(2)}px, 0) translate(-50%, -50%) rotate(${tilt.toFixed(2)}deg)`;

      if (Math.abs(targetX - currentX) > 0.5 || Math.abs(targetY - currentY) > 0.5) {
        previewFrame = window.requestAnimationFrame(renderPreview);
      }
    };

    const queuePreview = () => {
      if (!previewFrame) previewFrame = window.requestAnimationFrame(renderPreview);
    };

    const movePreview = (event) => {
      const rect = preview.getBoundingClientRect();
      targetX = clampToViewport(event.clientX, rect.width || 300, 'x');
      targetY = clampToViewport(event.clientY, rect.height || 188, 'y');
    };

    previewImage.addEventListener('error', () => preview.classList.remove('is-visible'));

    projectLinks.forEach((link) => {
      link.addEventListener('pointerenter', (event) => {
        previewImage.src = link.dataset.preview;
        previewLabel.textContent = link.dataset.previewLabel || '';
        previewActive = true;
        movePreview(event);
        currentX = targetX;
        currentY = targetY;
        preview.style.transform = `translate3d(${currentX}px, ${currentY}px, 0) translate(-50%, -50%) rotate(0deg)`;
        preview.classList.add('is-visible');
        queuePreview();
      });

      link.addEventListener(
        'pointermove',
        (event) => {
          movePreview(event);
          queuePreview();
        },
        { passive: true }
      );

      link.addEventListener('pointerleave', () => {
        previewActive = false;
        preview.classList.remove('is-visible');
        queuePreview();
      });
    });

    window.addEventListener(
      'scroll',
      () => {
        if (!previewActive) return;
        previewActive = false;
        preview.classList.remove('is-visible');
      },
      { passive: true }
    );
  }

  /* ── Hero constellation ────────────────────────────────────────────── */

  const canvas = document.getElementById('constellation');
  if (!canvas) return;

  const context = canvas.getContext('2d', { alpha: true });
  if (!context) return;

  const palette = ['#8052ff', '#ffb829', '#7d9cff', '#f5f5f7'];
  const state = {
    width: 0,
    height: 0,
    dpr: 1,
    particles: [],
    frame: 0,
    running: false,
    visible: true,
    resizeFrame: 0,
  };

  const randomBetween = (min, max) => min + Math.random() * (max - min);

  function makeParticles() {
    const area = state.width * state.height;
    const baseCount = state.width < 640 ? 24 : state.width < 1024 ? 36 : 52;
    const count = Math.max(18, Math.min(baseCount, Math.round(area / 22000)));
    state.particles = Array.from({ length: count }, (_, index) => {
      const size = randomBetween(0.7, 1.8);
      return {
        x: Math.random() * state.width,
        y: Math.random() * state.height,
        vx: randomBetween(-0.09, 0.09),
        vy: randomBetween(-0.07, 0.07),
        radius: size,
        color: palette[index % palette.length],
        shape: index % 5 === 0 ? 'triangle' : 'dot',
        rotation: Math.random() * Math.PI * 2,
        spin: randomBetween(-0.002, 0.002),
      };
    });
  }

  function resize() {
    const rect = canvas.getBoundingClientRect();
    state.width = Math.max(1, Math.round(rect.width));
    state.height = Math.max(1, Math.round(rect.height));
    state.dpr = Math.min(window.devicePixelRatio || 1, 1.5);

    canvas.width = Math.round(state.width * state.dpr);
    canvas.height = Math.round(state.height * state.dpr);
    context.setTransform(state.dpr, 0, 0, state.dpr, 0, 0);

    makeParticles();
    draw();
  }

  function drawParticle(particle) {
    context.save();
    context.translate(particle.x, particle.y);
    context.rotate(particle.rotation);
    context.fillStyle = particle.color;
    context.globalAlpha = 0.78;

    if (particle.shape === 'triangle') {
      const size = particle.radius * 2.8;
      context.beginPath();
      context.moveTo(0, -size);
      context.lineTo(size * 0.86, size * 0.55);
      context.lineTo(-size * 0.86, size * 0.55);
      context.closePath();
      context.fill();
    } else {
      context.beginPath();
      context.arc(0, 0, particle.radius, 0, Math.PI * 2);
      context.fill();
    }

    context.restore();
  }

  function draw() {
    context.clearRect(0, 0, state.width, state.height);

    const maxDistance = state.width < 640 ? 92 : 118;

    for (let i = 0; i < state.particles.length; i += 1) {
      const a = state.particles[i];

      for (let j = i + 1; j < state.particles.length; j += 1) {
        const b = state.particles[j];
        const dx = a.x - b.x;
        const dy = a.y - b.y;
        const distance = Math.hypot(dx, dy);

        if (distance > maxDistance) continue;

        const strength = 1 - distance / maxDistance;
        context.beginPath();
        context.moveTo(a.x, a.y);
        context.lineTo(b.x, b.y);
        context.strokeStyle = i % 4 === 0 ? '#8052ff' : '#9a9aa8';
        context.globalAlpha = strength * (i % 4 === 0 ? 0.16 : 0.08);
        context.lineWidth = 0.6;
        context.stroke();
      }
    }

    state.particles.forEach(drawParticle);
    context.globalAlpha = 1;
  }

  function step() {
    if (!state.running) return;

    state.particles.forEach((particle) => {
      particle.x += particle.vx;
      particle.y += particle.vy;
      particle.rotation += particle.spin;

      if (particle.x < -12) particle.x = state.width + 12;
      if (particle.x > state.width + 12) particle.x = -12;
      if (particle.y < -12) particle.y = state.height + 12;
      if (particle.y > state.height + 12) particle.y = -12;
    });

    draw();
    state.frame = window.requestAnimationFrame(step);
  }

  function start() {
    if (state.running || prefersReducedMotion.matches || !state.visible) return;
    state.running = true;
    state.frame = window.requestAnimationFrame(step);
  }

  function stop() {
    state.running = false;
    if (state.frame) window.cancelAnimationFrame(state.frame);
    state.frame = 0;
  }

  function refresh() {
    if (prefersReducedMotion.matches) {
      stop();
      draw();
      return;
    }

    if (state.visible) start();
    else stop();
  }

  resize();

  const hero = canvas.closest('.hero');
  if (hero && 'IntersectionObserver' in window) {
    const heroObserver = new IntersectionObserver(
      (entries) => {
        state.visible = entries[0] ? entries[0].isIntersecting : true;
        refresh();
      },
      { threshold: 0 }
    );
    heroObserver.observe(hero);
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) stop();
    else refresh();
  });

  window.addEventListener('resize', () => {
    if (state.resizeFrame) window.cancelAnimationFrame(state.resizeFrame);
    state.resizeFrame = window.requestAnimationFrame(() => {
      state.resizeFrame = 0;
      resize();
      refresh();
    });
  });

  if (prefersReducedMotion.addEventListener) {
    prefersReducedMotion.addEventListener('change', refresh);
  } else if (prefersReducedMotion.addListener) {
    prefersReducedMotion.addListener(refresh);
  }

  refresh();
})();
