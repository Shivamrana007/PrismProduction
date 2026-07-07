// Prism Production — GSAP + Portfolio Filtering

gsap.registerPlugin(ScrollTrigger);

document.addEventListener("DOMContentLoaded", () => {
  const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  if (!prefersReducedMotion) {
    const heroTl = gsap.timeline({ defaults: { ease: "power3.out" } });
    heroTl.from(".gsap-hero", {
      y: 40,
      opacity: 0,
      duration: 1,
      stagger: 0.16,
      delay: 0.12
    });

    gsap.utils.toArray(".gsap-fade-up").forEach((element) => {
      gsap.from(element, {
        scrollTrigger: {
          trigger: element,
          start: "top 85%",
          toggleActions: "play none none reverse"
        },
        y: 34,
        opacity: 0,
        duration: 0.85,
        ease: "power2.out"
      });
    });
  }

  const serviceCards = document.querySelectorAll(".service-card");
  serviceCards.forEach((card) => {
    card.addEventListener("mouseenter", () => {
      gsap.to(card, {
        y: -8,
        scale: 1.01,
        boxShadow: "0 16px 36px rgba(76, 124, 255, 0.16)",
        duration: 0.35,
        ease: "power2.out"
      });
    });

    card.addEventListener("mouseleave", () => {
      gsap.to(card, {
        y: 0,
        scale: 1,
        boxShadow: "0 18px 40px rgba(0, 0, 0, 0.28)",
        duration: 0.35,
        ease: "power2.out"
      });
    });
  });

  const filterButtons = document.querySelectorAll(".filter-btn");
  const projectCards = document.querySelectorAll(".project-card");

  filterButtons.forEach((button) => {
    button.addEventListener("click", () => {
      filterButtons.forEach((btn) => btn.classList.remove("active"));
      button.classList.add("active");

      const filterValue = button.getAttribute("data-filter");

      projectCards.forEach((card, index) => {
        const category = card.getAttribute("data-category");
        const matches = filterValue === "all" || filterValue === category;

        if (matches) {
          card.classList.remove("is-hidden");
          gsap.fromTo(
            card,
            { opacity: 0, y: 16, scale: 0.98 },
            {
              opacity: 1,
              y: 0,
              scale: 1,
              duration: 0.4,
              delay: index * 0.03,
              ease: "power2.out"
            }
          );
        } else {
          card.classList.add("is-hidden");
          gsap.to(card, {
            opacity: 0,
            duration: 0.2,
            ease: "power2.out"
          });
        }
      });
    });
  });
});