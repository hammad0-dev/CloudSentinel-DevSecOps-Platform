import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import toast from "react-hot-toast";
import { CheckCircle2, Circle } from "lucide-react";
import api from "../utils/api";
import { passwordRuleStatus } from "../utils/passwordRules";

// Same password rules as Register and Account settings; the server enforces them too.
export default function ResetPassword() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState(false);
  const [serverError, setServerError] = useState("");
  const rules = passwordRuleStatus(password);
  const rulesMet = rules.every((r) => r.met);
  const mismatch = Boolean(confirm) && password !== confirm;
  const ready = Boolean(token) && rulesMet && Boolean(confirm) && !mismatch;

  const submit = async (e) => {
    e.preventDefault();
    if (!token) return toast.error("This reset link is missing its token. Request a new one.");
    if (!ready) return;
    setServerError("");
    try {
      setLoading(true);
      await api.post("/auth/reset-password", { token, password });
      setDone(true);
      toast.success("Password updated");
    } catch (error) {
      const data = error.response?.data || {};
      setServerError(data.problems?.length ? `${data.error}: ${data.problems.join(", ")}.` : data.error || "Failed to reset password");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen grid place-items-center bg-[var(--bg-primary)] px-4">
      <div className="w-full max-w-md p-8 rounded-xl border border-[var(--border)] bg-[var(--bg-secondary)]">
        <p className="text-sm text-[var(--accent-blue)] mb-2 font-semibold">CloudSentinel</p>
        <h1 className="text-2xl font-bold mb-2">Set a new password</h1>
        {!done ? (
          <form onSubmit={submit} className="grid gap-3" aria-label="Set a new password">
            <p className="text-[var(--text-secondary)] mb-1">Enter your new password.</p>
            {!token ? <p role="alert" className="text-sm text-[var(--bad-text)]">This reset link is missing its token. Request a new one from Forgot password.</p> : null}
            <label htmlFor="reset-password" className="text-sm text-[var(--text-secondary)]">New password</label>
            <input id="reset-password" className="input w-full" type="password" name="new-password" autoComplete="new-password" value={password} onChange={(e) => { setPassword(e.target.value); setServerError(""); }} aria-describedby="reset-password-rules" />
            <ul id="reset-password-rules" className="grid gap-1.5 text-xs" aria-label="Password requirements">
              {rules.map((r) => (
                <li key={r.id} className={`flex items-center gap-2 ${r.met ? "text-[var(--ok)]" : "text-[var(--text-secondary)]"}`}>
                  {r.met ? <CheckCircle2 size={14} className="shrink-0" aria-hidden /> : <Circle size={14} className="shrink-0 opacity-50" aria-hidden />}
                  <span>{r.label}<span className="sr-only">{r.met ? " (met)" : " (not met)"}</span></span>
                </li>
              ))}
            </ul>
            <label htmlFor="reset-confirm" className="text-sm text-[var(--text-secondary)]">Confirm password</label>
            <input id="reset-confirm" className="input w-full" type="password" name="confirm-password" autoComplete="new-password" value={confirm} onChange={(e) => { setConfirm(e.target.value); setServerError(""); }} aria-invalid={mismatch ? "true" : undefined} />
            {mismatch ? <p className="text-xs text-[var(--bad-text)]">Passwords do not match</p> : null}
            {serverError ? <p role="alert" className="text-sm text-[var(--bad-text)]">{serverError}</p> : null}
            <button type="submit" className="primary-btn w-full mt-1" disabled={!ready || loading}>
              {loading ? "Updating…" : "Reset password"}
            </button>
          </form>
        ) : (
          <div className="space-y-3">
            <p className="text-[var(--ok)]">Password reset successful.</p>
            <Link to="/login" className="text-[var(--accent-blue)]">Go to log in</Link>
          </div>
        )}
      </div>
    </div>
  );
}
