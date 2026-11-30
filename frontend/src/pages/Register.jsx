import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { CheckCircle2, Circle, Eye, EyeOff, Lock, Mail, Shield, User } from "lucide-react";
import toast from "react-hot-toast";
import api from "../utils/api";
import { GMAIL_ONLY_MESSAGE, isGmailAddress } from "../utils/emailAllowedDomain";
import { PRIVACY_URL, TERMS_URL } from "./landing/links";

// Same rule as the landing footer: a legal link without a page is shown disabled, never as a dead link.
function LegalLink({ href, children }) {
  if (href) return <a href={href} target="_blank" rel="noreferrer" className="text-[var(--accent)] underline underline-offset-2">{children}</a>;
  return <span className="text-[var(--text-disabled)] cursor-not-allowed" aria-disabled="true" title="Coming soon">{children} (coming soon)</span>;
}

const PASSWORD_RULES = [
  { id: "len", label: "At least 8 characters", test: (p) => p.length >= 8 },
  { id: "lower", label: "One lowercase letter (a–z)", test: (p) => /[a-z]/.test(p) },
  { id: "upper", label: "One uppercase letter (A–Z)", test: (p) => /[A-Z]/.test(p) },
  { id: "num", label: "One number (0–9)", test: (p) => /[0-9]/.test(p) },
  { id: "special", label: "One special character", test: (p) => /[^a-zA-Z0-9]/.test(p) },
];

export default function Register() {
  const navigate = useNavigate();
  const [form, setForm] = useState({ fullName: "", email: "", password: "", confirm: "", agree: false });
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const passwordRuleStatus = useMemo(
    () => PASSWORD_RULES.map((r) => ({ ...r, met: r.test(form.password) })),
    [form.password]
  );
  const passwordIsValid = useMemo(() => passwordRuleStatus.every((r) => r.met), [passwordRuleStatus]);

  const submit = async (e) => {
    e.preventDefault();
    if (!form.fullName || !form.email || !form.password || !form.confirm) return toast.error("Please fill all fields");
    if (!isGmailAddress(form.email)) return toast.error(GMAIL_ONLY_MESSAGE);
    if (!passwordIsValid) return toast.error("Password must meet every requirement below.");
    if (form.password !== form.confirm) return toast.error("Passwords do not match");
    if (!form.agree) return toast.error("Please accept terms");
    try {
      await api.post("/auth/register", { fullName: form.fullName, email: form.email, password: form.password });
      toast.success("Account created. Sign in with your email and password.");
      navigate("/login", { replace: true, state: { email: form.email } });
    } catch (error) {
      toast.error(error.response?.data?.error || "Registration failed");
    }
  };

  return (
    <div className="min-h-screen bg-[var(--bg-primary)] text-[var(--text-primary)]">
      <div className="h-12 px-4 md:px-6 border-b border-[var(--border-subtle)] flex items-center justify-between">
        <div className="flex items-center gap-2 font-semibold text-sm">
          <Shield size={16} className="text-[var(--accent-blue)]" />
          <span className="text-[var(--accent-blue)]">CloudSentinel</span>
        </div>
        <Link to="/landing" className="text-xs text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
          &lt; Back to Landing Page
        </Link>
      </div>
      <div className="grid lg:grid-cols-[420px_1fr] min-h-[calc(100vh-48px)]">
        <div className="border-r border-[var(--border-subtle)] p-6 md:p-10 flex items-start justify-center">
          <form onSubmit={submit} className="w-full max-w-sm bg-[var(--bg-secondary)] border border-[var(--border-subtle)] rounded-xl p-6 space-y-3">
            <h2 className="text-4xl font-bold leading-none">Create account</h2>
            <p className="text-sm text-[var(--text-secondary)] mb-4">Create your account to start scanning your repositories.</p>

            <label htmlFor="register-name" className="text-xs text-[var(--text-secondary)]">Full name</label>
            <div className="relative"><User size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]" /><input id="register-name" name="name" autoComplete="name" className="input input-with-icon-left w-full" placeholder="Ayesha Khan" value={form.fullName} onChange={(e) => setForm({ ...form, fullName: e.target.value })} /></div>
            <label htmlFor="register-email" className="text-xs text-[var(--text-secondary)]">Email address</label>
            <div className="relative"><Mail size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]" /><input id="register-email" name="email" type="email" autoComplete="email" className="input input-with-icon-left w-full" placeholder="name@gmail.com" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></div>
            <label htmlFor="register-password" className="text-xs text-[var(--text-secondary)]">Password</label>
            <div className="relative"><Lock size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]" /><input id="register-password" name="new-password" autoComplete="new-password" type={showPassword ? "text" : "password"} className="input input-with-icon-both w-full" placeholder="••••••••" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /><button type="button" className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]" onClick={() => setShowPassword((v) => !v)}>{showPassword ? <EyeOff size={15} /> : <Eye size={15} />}</button></div>
            <div className="grid grid-cols-5 gap-1">
              {passwordRuleStatus.map((r) => (
                <div key={r.id} className={`h-1.5 rounded ${r.met ? "bg-[var(--accent-green)]" : "bg-[var(--bg-tertiary)]"}`} />
              ))}
            </div>
            <ul className="space-y-1.5 text-[11px] pt-0.5">
              {passwordRuleStatus.map((r) => (
                <li
                  key={r.id}
                  className={`flex items-center gap-2 ${r.met ? "text-[var(--accent-green)]" : "text-[var(--text-secondary)]"}`}
                >
                  {r.met ? <CheckCircle2 size={14} className="shrink-0" /> : <Circle size={14} className="shrink-0 opacity-45" />}
                  {r.label}
                </li>
              ))}
            </ul>
            <label htmlFor="register-confirm" className="text-xs text-[var(--text-secondary)]">Confirm password</label>
            <div className="relative"><input id="register-confirm" name="confirm-password" autoComplete="new-password" type={showConfirm ? "text" : "password"} className="input w-full pr-10" placeholder="••••••••" value={form.confirm} onChange={(e) => setForm({ ...form, confirm: e.target.value })} /><button type="button" className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]" onClick={() => setShowConfirm((v) => !v)}>{showConfirm ? <EyeOff size={15} /> : <Eye size={15} />}</button></div>
            {form.confirm && form.password !== form.confirm ? <p className="text-[var(--accent-red)] text-xs">Passwords do not match</p> : null}

            <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)] mt-1">
              <input type="checkbox" name="agree" required checked={form.agree} onChange={(e) => setForm({ ...form, agree: e.target.checked })} />
              <span>I agree to the <LegalLink href={TERMS_URL}>terms of service</LegalLink> and <LegalLink href={PRIVACY_URL}>privacy policy</LegalLink>.</span>
            </label>
            <button type="submit" className="primary-btn w-full mt-2">Create account</button>
            <p className="text-xs text-center text-[var(--text-secondary)]">
              Already have an account? <Link className="text-[var(--accent-blue)]" to="/login">Log in</Link>
            </p>
          </form>
        </div>

        <div className="hidden lg:flex flex-col justify-center p-12 bg-[var(--bg-secondary)] border-l border-[var(--border-subtle)]">
          <div className="max-w-xl mx-auto">
            <div className="relative w-64 h-64 mx-auto mb-8">
              <div className="absolute inset-0 rounded-full border border-[var(--border)]" />
              <div className="absolute inset-6 rounded-full border border-[var(--border-subtle)]" />
              <div className="absolute inset-12 rounded-full border border-[var(--border-subtle)]" />
              <div className="absolute inset-[78px] rounded-2xl bg-[var(--bg-secondary)] border border-[var(--border)] flex items-center justify-center">
                <Shield size={42} className="text-[var(--accent-blue)]" />
              </div>
            </div>
          <div className="inline-flex rounded-full border border-[var(--border)] bg-[var(--bg-tertiary)] px-3 py-1 text-xs text-[var(--text-secondary)] mb-4">
            For Python and Node.js apps on GitHub
          </div>
          <h1 className="text-5xl font-bold leading-tight">
            Start securing your{" "}
            <span className="bg-gradient-to-r from-[var(--text-primary)] to-[#9b9b9b] bg-clip-text text-transparent">
              applications
            </span>{" "}
            today
          </h1>
          <p className="text-[var(--text-secondary)] mt-4 text-lg">
            Join CloudSentinel and integrate security into every stage of your development lifecycle.
          </p>
          <div className="grid grid-cols-2 gap-3 mt-8">
            {[
              "Scans on every push",
              "ML SAST with CodeBERT",
              "Trivy dependency, image and IaC scans",
              "ML DAST on a staging cluster",
              "Kyverno policy checks",
              "OWASP Top 10 mapping",
            ].map((item) => (
              <p key={item} className="flex items-center gap-2 text-sm text-[var(--text-primary)]">
                <CheckCircle2 size={14} className="text-[var(--accent-blue)]" />
                {item}
              </p>
            ))}
          </div>
          <div className="flex gap-6 mt-10 text-[11px] text-[var(--text-secondary)]">
            <span>Mapped to OWASP Top 10, CIS Docker Benchmark and CIS Controls v8</span>
          </div>
        </div>
      </div>
      {/* The footer sits inside the two-column grid; span both columns so it runs full width. */}
      <div className="lg:col-span-2 min-h-10 py-2 border-t border-[var(--border-subtle)] px-4 md:px-6 flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-[11px] text-[var(--text-secondary)]">
        <p>© {new Date().getFullYear()} CloudSentinel</p>
        <div className="flex gap-4">
          <LegalLink href={PRIVACY_URL}>Privacy policy</LegalLink>
          <LegalLink href={TERMS_URL}>Terms of service</LegalLink>
        </div>
      </div>
    </div>
    </div>
  );
}
