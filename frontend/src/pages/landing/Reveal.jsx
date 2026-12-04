import { motion, useReducedMotion } from "motion/react";
import { EASE } from "./motion";

// Scroll reveal (skill B7): rises 32px and fades in over 700ms, once. Reduced motion: opacity only.
export default function Reveal({ as = "div", delay = 0, className, children, ...rest }) {
  const reduce = useReducedMotion();
  const Tag = motion[as] || motion.div;
  return (
    <Tag
      className={className}
      initial={{ opacity: 0, y: reduce ? 0 : 32 }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, margin: "0px 0px -10% 0px" }}
      transition={{ duration: reduce ? 0.3 : 0.7, ease: EASE, delay: reduce ? 0 : delay }}
      {...rest}
    >
      {children}
    </Tag>
  );
}
