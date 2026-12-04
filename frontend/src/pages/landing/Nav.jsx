import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { ShieldCheck } from "@phosphor-icons/react";
import { EASE } from "./motion";

export const NAV_SECTIONS = [
  { id: "benefits", label: "Benefits" },
  { id: "how-it-works", label: "How it works" },
  { id: "proof", label: "Technology" },
  { id: "faq", label: "FAQ" },
];

// Marks the section currently under the nav, for aria-current (skill B9: current page indicated).
function useActiveSection(ids) {
  const [active, setActive] = useState(null);
  useEffect(() => {
    const els = ids.map((id) => document.getElementById(id)).filter(Boolean);
    if (!els.length || typeof IntersectionObserver === "undefined") return undefined;
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((e) => {
          if (e.isIntersecting) setActive(e.target.id);
        });
      },
      { rootMargin: "-45% 0px -50% 0px" },
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, [ids]);
  return active;
}

export function Brand({ className = "" }) {
  return (
    <span className={`inline-flex items-center gap-2 ${className}`}>
      <ShieldCheck size={22} weight="duotone" className="lp-accent" aria-hidden="true" />
      <span className="title-3">CloudSentinel</span>
    </span>
  );
}

// Two lines that rotate into an X (skill B7: the toggle transforms, it does not swap).
function MenuIcon({ open }) {
  const line = "absolute left-0 block h-0.5 w-4 rounded-full bg-white transition-transform duration-500 ease-[cubic-bezier(0.22,1,0.36,1)]";
  return (
    <span className="relative block h-4 w-4" aria-hidden="true">
      <span className={`${line} top-1 ${open ? "translate-y-1 rotate-45" : ""}`} />
      <span className={`${line} top-3 ${open ? "-translate-y-1 -rotate-45" : ""}`} />
    </span>
  );
}

const sectionIds = NAV_SECTIONS.map((s) => s.id);

export default function Nav() {
  const [open, setOpen] = useState(false);
  const active = useActiveSection(sectionIds);
  const reduce = useReducedMotion();

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => e.key === "Escape" && setOpen(false);
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prev;
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  useEffect(() => {
    const mq = window.matchMedia("(min-width: 768px)");
    const close = () => mq.matches && setOpen(false);
    mq.addEventListener("change", close);
    return () => mq.removeEventListener("change", close);
  }, []);

  const mobileItems = [
    ...NAV_SECTIONS.map((s) => ({ key: s.id, node: <a href={`#${s.id}`} className="heading-5 lp-link block py-3" aria-current={active === s.id ? "true" : undefined} onClick={() => setOpen(false)}>{s.label}</a> })),
    { key: "login", node: <Link to="/login" className="heading-5 lp-link block py-3" onClick={() => setOpen(false)}>Log in</Link> },
    { key: "register", node: <Link to="/register" className="lp-btn lp-btn-primary lp-btn-lg button-md mt-6 w-full" onClick={() => setOpen(false)}>Create your account</Link> },
  ];

  return (
    <>
      <header className="fixed inset-x-0 z-50 flex justify-center px-4" style={{ top: "calc(env(safe-area-inset-top, 0px) + 16px)" }}>
        <nav
          aria-label="Main"
          className="flex w-full max-w-max items-center gap-6 rounded-full border border-[var(--border-subtle)] bg-[color-mix(in_srgb,var(--bg-secondary)_70%,transparent)] py-2 pl-4 pr-2 backdrop-blur-md max-md:w-full max-md:max-w-none max-md:justify-between"
        >
          <Link to="/" className="lp-link rounded-full text-white" aria-label="CloudSentinel home">
            <Brand />
          </Link>
          <ul className="hidden items-center gap-6 md:flex">
            {NAV_SECTIONS.map((s) => (
              <li key={s.id}>
                <a href={`#${s.id}`} className="title-4 lp-link" aria-current={active === s.id ? "true" : undefined}>
                  {s.label}
                </a>
              </li>
            ))}
          </ul>
          <div className="hidden items-center gap-2 md:flex">
            <Link to="/login" className="lp-btn lp-btn-secondary button-sm">Log in</Link>
            <Link to="/register" className="lp-btn lp-btn-primary button-sm">Create account</Link>
          </div>
          <div className="md:hidden">
            <button
              type="button"
              className="lp-btn lp-btn-secondary h-10 w-10 !p-0"
              aria-label={open ? "Close menu" : "Open menu"}
              aria-expanded={open}
              aria-controls="lp-mobile-menu"
              onClick={() => setOpen((v) => !v)}
            >
              <MenuIcon open={open} />
            </button>
          </div>
        </nav>
      </header>

      <AnimatePresence>
        {open && (
          <motion.div
            id="lp-mobile-menu"
            className="fixed inset-0 z-40 flex flex-col bg-black/90 px-6 backdrop-blur-2xl md:hidden"
            style={{ paddingTop: "calc(env(safe-area-inset-top, 0px) + 96px)", paddingBottom: "calc(env(safe-area-inset-bottom, 0px) + 32px)" }}
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.3, ease: EASE }}
          >
            <ul className="flex flex-col">
              {mobileItems.map((item, i) => (
                <motion.li
                  key={item.key}
                  initial={{ opacity: 0, y: reduce ? 0 : 24 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.5, ease: EASE, delay: reduce ? 0 : Math.min(i * 0.06, 0.4) }}
                >
                  {item.node}
                </motion.li>
              ))}
            </ul>
          </motion.div>
        )}
      </AnimatePresence>
    </>
  );
}
