import { useEffect, useRef, useState } from "react";
import { useReducedMotion } from "motion/react";

// Tagline reveal (skill B11). Words go from 30% to full opacity one at a time, in reading order, as the section
// scrolls past a trigger line. Words on one line cross the line together, so progress is taken from the section's
// scroll position instead: one rAF-throttled scroll listener, attached only while the section is near the viewport.
const LINES = ["You write the code.", "Every push gets checked", "before it reaches your users."];
const WORDS = LINES.map((l) => l.split(" "));
const TOTAL = WORDS.flat().length;

export default function Tagline() {
  const reduce = useReducedMotion();
  const ref = useRef(null);
  const [lit, setLit] = useState(0);

  useEffect(() => {
    if (reduce) {
      setLit(TOTAL);
      return undefined;
    }
    const el = ref.current;
    if (!el || typeof IntersectionObserver === "undefined") {
      setLit(TOTAL);
      return undefined;
    }
    let frame = 0;
    const update = () => {
      frame = 0;
      const r = el.getBoundingClientRect();
      const vh = window.innerHeight;
      // 0 when the text top reaches 85% of the viewport, 1 when the text bottom reaches 45%.
      const start = vh * 0.85;
      const end = vh * 0.45;
      const progress = (start - r.top) / (start - end + r.height);
      const atBottom = window.scrollY + vh >= document.documentElement.scrollHeight - 2;
      const n = atBottom ? TOTAL : Math.max(0, Math.min(TOTAL, Math.round(progress * TOTAL)));
      setLit((prev) => Math.max(prev, n)); // reveal once, never replay backwards
    };
    const onScroll = () => {
      if (!frame) frame = requestAnimationFrame(update);
    };
    const io = new IntersectionObserver(([e]) => {
      if (e.isIntersecting) {
        window.addEventListener("scroll", onScroll, { passive: true });
        window.addEventListener("resize", onScroll, { passive: true });
        onScroll();
      } else {
        window.removeEventListener("scroll", onScroll);
        window.removeEventListener("resize", onScroll);
      }
    });
    io.observe(el);
    return () => {
      io.disconnect();
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onScroll);
      if (frame) cancelAnimationFrame(frame);
    };
  }, [reduce]);

  let index = 0;
  return (
    <section aria-label="What CloudSentinel does" className="px-4 py-24 sm:px-6">
      <h2 ref={ref} className="heading-2 mx-auto max-w-[680px] text-center">
        {WORDS.map((line, li) => (
          <span key={li} className="block">
            {line.map((word, wi) => {
              const on = index++ < lit;
              return (
                <span key={wi}>
                  <span
                    className={`transition-opacity duration-500 ease-[cubic-bezier(0.22,1,0.36,1)] ${on ? "opacity-100" : "opacity-30"}`}
                  >
                    {word}
                  </span>
                  {wi < line.length - 1 ? " " : ""}
                </span>
              );
            })}
          </span>
        ))}
      </h2>
    </section>
  );
}
