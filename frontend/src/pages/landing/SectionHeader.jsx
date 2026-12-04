import Reveal from "./Reveal";

export default function SectionHeader({ id, eyebrow, title, children, align = "center" }) {
  const center = align === "center";
  return (
    <Reveal className={`flex flex-col gap-4 ${center ? "mx-auto items-center text-center" : "items-start"} max-w-[680px]`}>
      <p className="caption-3 uppercase tracking-wide lp-accent">{eyebrow}</p>
      <h2 id={id} className="heading-2">{title}</h2>
      {children && <p className="body-7 lp-muted">{children}</p>}
    </Reveal>
  );
}
