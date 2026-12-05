/* PQCC — interaction layer */
(() => {
  "use strict";

  const doc = document;
  const root = doc.documentElement;
  const body = doc.body;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---------- Header ---------- */
  const header = doc.querySelector("[data-header]");
  const onScrollHeader = () => {
    if (!header) return;
    header.classList.toggle("is-solid", window.scrollY > 48);
  };
  onScrollHeader();
  window.addEventListener("scroll", onScrollHeader, { passive: true });

  /* ---------- Hero entrance + pointer glow ---------- */
  const hero = doc.querySelector(".hero");
  if (hero) {
    requestAnimationFrame(() => {
      window.setTimeout(() => hero.classList.add("is-ready"), 80);
    });

    const glow = doc.querySelector("[data-hero-glow]");
    if (glow && !reduceMotion && window.matchMedia("(pointer: fine)").matches) {
      hero.addEventListener("pointermove", (event) => {
        const rect = hero.getBoundingClientRect();
        glow.style.setProperty("--mx", `${event.clientX - rect.left}px`);
        glow.style.setProperty("--my", `${event.clientY - rect.top}px`);
      }, { passive: true });
    }
  }

  /* ---------- Reveal on scroll ---------- */
  const revealItems = [...doc.querySelectorAll("[data-reveal]")];
  if (reduceMotion || !("IntersectionObserver" in window)) {
    revealItems.forEach((item) => item.classList.add("is-in"));
  } else {
    revealItems.forEach((item) => {
      const parent = item.parentElement;
      if (!parent) return;
      const siblings = [...parent.children].filter((child) => child.hasAttribute("data-reveal"));
      const index = siblings.indexOf(item);
      if (index > 0 && index < 5) item.style.setProperty("--delay", `${index * 65}ms`);
    });

    const revealObserver = new IntersectionObserver((entries, observer) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        entry.target.classList.add("is-in");
        observer.unobserve(entry.target);
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });

    revealItems.forEach((item) => revealObserver.observe(item));
  }

  /* ---------- Mobile menu ---------- */
  const menu = doc.querySelector("[data-mobile-menu]");
  const menuToggle = doc.querySelector("[data-menu-toggle]");
  const menuClose = doc.querySelector("[data-menu-close]");
  let lastFocused = null;

  const setMenu = (open) => {
    if (!menu || !menuToggle) return;
    menu.classList.toggle("is-open", open);
    menu.setAttribute("aria-hidden", String(!open));
    menuToggle.setAttribute("aria-expanded", String(open));
    body.classList.toggle("is-locked", open);
    if (open) {
      lastFocused = doc.activeElement;
      const firstLink = menu.querySelector("a");
      if (firstLink) window.setTimeout(() => firstLink.focus(), 300);
    } else if (lastFocused) {
      lastFocused.focus();
    }
  };

  menuToggle?.addEventListener("click", () => setMenu(true));
  menuClose?.addEventListener("click", () => setMenu(false));
  menu?.querySelectorAll("a").forEach((link) => link.addEventListener("click", () => setMenu(false)));

  /* ---------- Product features ---------- */
  doc.querySelectorAll(".feature").forEach((feature, index) => {
    const trigger = feature.querySelector(".feature__top");
    if (!trigger) return;
    if (index === 0) {
      feature.classList.add("is-open");
      trigger.setAttribute("aria-expanded", "true");
    }
    trigger.addEventListener("click", () => {
      const isOpen = feature.classList.contains("is-open");
      if (!isOpen) {
        doc.querySelectorAll(".feature.is-open").forEach((other) => {
          other.classList.remove("is-open");
          other.querySelector(".feature__top")?.setAttribute("aria-expanded", "false");
        });
      }
      feature.classList.toggle("is-open", !isOpen);
      trigger.setAttribute("aria-expanded", String(!isOpen));
    });
  });

  /* ---------- FAQ ---------- */
  doc.querySelectorAll(".faq-item").forEach((item) => {
    const trigger = item.querySelector(".faq-item__trigger");
    if (!trigger) return;
    trigger.addEventListener("click", () => {
      const open = !item.classList.contains("is-open");
      if (open) {
        doc.querySelectorAll(".faq-item.is-open").forEach((other) => {
          other.classList.remove("is-open");
          other.querySelector(".faq-item__trigger")?.setAttribute("aria-expanded", "false");
        });
      }
      item.classList.toggle("is-open", open);
      trigger.setAttribute("aria-expanded", String(open));
    });
  });

  /* ---------- Parallax ---------- */
  const parallaxItems = [...doc.querySelectorAll("[data-parallax]")];
  if (parallaxItems.length && !reduceMotion) {
    let scheduled = false;
    const updateParallax = () => {
      scheduled = false;
      parallaxItems.forEach((item) => {
        const rect = item.parentElement.getBoundingClientRect();
        if (rect.bottom < 0 || rect.top > window.innerHeight) return;
        const progress = (rect.top + rect.height / 2 - window.innerHeight / 2) / window.innerHeight;
        item.style.setProperty("--parallax", `${progress * 36}px`);
      });
    };
    window.addEventListener("scroll", () => {
      if (scheduled) return;
      scheduled = true;
      requestAnimationFrame(updateParallax);
    }, { passive: true });
    updateParallax();
  }

  doc.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menu?.classList.contains("is-open")) setMenu(false);
  });

  /* ---------- Access form (demo) ---------- */
  const form = doc.querySelector("[data-access-form]");
  const success = doc.querySelector("[data-form-success]");
  form?.addEventListener("submit", (event) => {
    event.preventDefault();
    const input = form.querySelector("input[type='email']");
    if (!input) return;
    const valid = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(input.value.trim());
    form.classList.toggle("has-error", !valid);
    if (!valid) {
      input.focus();
      if (success) {
        success.textContent = "Check the email address — there may be a typo.";
        success.classList.add("is-visible");
      }
      return;
    }
    if (success) {
      success.textContent = "Thank you. This is a demo form: nothing was sent. The production version will connect to a CRM.";
      success.classList.add("is-visible");
    }
    form.classList.remove("has-error");
    input.value = "";
  });

  /* ---------- Anchor scrolling: header bottom meets container top ---------- */
  doc.querySelectorAll('a[href^="#"]').forEach((link) => {
    link.addEventListener("click", (event) => {
      const id = link.getAttribute("href");
      if (!id || id === "#") return;
      const section = doc.querySelector(id);
      if (!section) return;
      event.preventDefault();

      const target = id === "#top" ? null : (section.querySelector(".container") || section);
      const headerOffset = header ? header.offsetHeight : 0;
      const top = target
        ? Math.max(0, target.getBoundingClientRect().top + window.scrollY - headerOffset)
        : 0;

      window.scrollTo({ top, behavior: reduceMotion ? "auto" : "smooth" });
      if (history.pushState) history.pushState(null, "", id);
    });
  });

  /* ---------- SVG fallback for broken images ---------- */
  doc.querySelectorAll("img").forEach((img) => {
    img.addEventListener("error", () => {
      img.style.opacity = "0";
      const parent = img.parentElement;
      if (parent) {
        parent.style.background = "linear-gradient(145deg,#d9c6a5,#3d4238)";
      }
    });
  });
})();
