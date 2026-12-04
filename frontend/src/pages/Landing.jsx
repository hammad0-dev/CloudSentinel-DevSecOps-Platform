import { useEffect } from "react";
import "@fontsource-variable/geist";
import "./landing/landing.css";
import Nav from "./landing/Nav";
import Hero from "./landing/Hero";
import Benefits from "./landing/Benefits";
import Tagline from "./landing/Tagline";
import HowItWorks from "./landing/HowItWorks";
import Proof from "./landing/Proof";
import Faq from "./landing/Faq";
import FinalCta from "./landing/FinalCta";
import Footer from "./landing/Footer";

// Public landing page, served at "/" and "/landing". Built with the landing-page-design skill; all styles are
// scoped under .lp (landing/landing.css), so the logged-in app keeps its own font and theme.
export default function Landing() {
  // The app's navy body background would show on overscroll; use the landing black while this page is mounted.
  useEffect(() => {
    const root = document.documentElement;
    const prev = root.style.backgroundColor;
    root.style.backgroundColor = "var(--bg-primary)";
    return () => {
      root.style.backgroundColor = prev;
    };
  }, []);

  return (
    <div className="lp">
      <a href="#main" className="lp-skip lp-btn lp-btn-primary button-sm">Skip to content</a>
      <Nav />
      <main id="main" tabIndex={-1} className="outline-none">
        <Hero />
        <Benefits />
        <Tagline />
        <HowItWorks />
        <Proof />
        <Faq />
        <FinalCta />
      </main>
      <Footer />
    </div>
  );
}
