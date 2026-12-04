import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import toast from "react-hot-toast";
import { CheckCircle2, Circle, Eye, EyeOff, LogOut } from "lucide-react";
import { Card, ErrorState, Loading, PageHeader, StatusPill, errorText } from "../components/ui";
import { useAuth } from "../context/AuthContext";
import { passwordRuleStatus } from "../utils/passwordRules";
import api from "../utils/api";

// Account settings for the single account holder: profile, password and the emails CloudSentinel sends.
// Every control here is backed by /api/auth (profile, change-password, notifications).
const TABS = [
  { id: "profile", label: "Profile" },
  { id: "security", label: "Security" },
  { id: "notifications", label: "Notifications" },
];

const browserTimezone = () => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
};
const TIMEZONES = (() => {
  let zones = [];
  try {
    zones = Intl.supportedValuesOf("timeZone");
  } catch {
    zones = [];
  }
  return Array.from(new Set(["UTC", ...zones, browserTimezone()])).sort();
})();

const SIGN_IN_METHOD = {
  password: "Created with email and password.",
  google: "Created with Google sign-in.",
};

function Field({ id, label, hint, error, children }) {
  return (
    <div className="grid content-start gap-1.5">
      <label htmlFor={id} className="text-sm text-[var(--text-secondary)]">{label}</label>
      {children}
      {error ? <p id={`${id}-error`} className="text-xs text-[var(--bad-text)]">{error}</p> : hint ? <p className="text-xs text-[var(--text-tertiary)]">{hint}</p> : null}
    </div>
  );
}

function ProfileTab({ user, updateUser }) {
  const initial = useMemo(
    () => ({
      fullName: user?.fullName || "",
      jobTitle: user?.jobTitle || "",
      company: user?.company || "",
      location: user?.location || "",
      timezone: user?.timezone || browserTimezone(),
    }),
    [user]
  );
  const [form, setForm] = useState(initial);
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);
  useEffect(() => setForm(initial), [initial]);

  const saved = {
    fullName: user?.fullName || "",
    jobTitle: user?.jobTitle || "",
    company: user?.company || "",
    location: user?.location || "",
    timezone: user?.timezone || "",
  };
  const changed = Object.keys(saved).filter((k) => form[k].trim() !== saved[k]);
  const timezoneUnsaved = !user?.timezone;
  const valid = form.fullName.trim().length > 0;

  const set = (key) => (e) => {
    setForm({ ...form, [key]: e.target.value });
    setErrors({ ...errors, [key]: undefined });
  };

  const save = async (e) => {
    e.preventDefault();
    if (!changed.length || !valid) return;
    setSaving(true);
    try {
      const body = Object.fromEntries(changed.map((k) => [k, form[k].trim()]));
      const { data } = await api.patch("/auth/profile", body);
      updateUser(data.user);
      setErrors({});
      toast.success("Profile saved");
    } catch (error) {
      setErrors(error.response?.data?.fields || {});
      toast.error(errorText(error, "Profile could not be saved. Try again."));
    } finally {
      setSaving(false);
    }
  };

  const method = SIGN_IN_METHOD[user?.authProvider] || "Sign-in method not recorded: this account was created before CloudSentinel tracked it.";

  return (
    <form onSubmit={save} className="grid gap-4 max-w-2xl" aria-label="Profile">
      <Field id="settings-name" label="Full name" error={errors.fullName || (!valid ? "Required" : null)}>
        <input id="settings-name" className="input" autoComplete="name" value={form.fullName} onChange={set("fullName")} maxLength={100} required />
      </Field>
      <Field id="settings-email" label="Email" hint={`${method} Your email is your login, so it cannot be changed here.`}>
        <input id="settings-email" className="input opacity-80" value={user?.email || ""} readOnly aria-readonly="true" />
      </Field>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="settings-job" label="Job title" error={errors.jobTitle}>
          <input id="settings-job" className="input" autoComplete="organization-title" value={form.jobTitle} onChange={set("jobTitle")} maxLength={100} />
        </Field>
        <Field id="settings-company" label="Company" error={errors.company}>
          <input id="settings-company" className="input" autoComplete="organization" value={form.company} onChange={set("company")} maxLength={100} />
        </Field>
        <Field id="settings-location" label="Location" error={errors.location}>
          <input id="settings-location" className="input" placeholder="Islamabad, Pakistan" value={form.location} onChange={set("location")} maxLength={100} />
        </Field>
        <Field
          id="settings-timezone"
          label="Timezone"
          error={errors.timezone}
          hint={timezoneUnsaved && form.timezone === initial.timezone ? "Detected from your browser. Save to use it for times in your emails." : "Used for times in your deployment emails."}
        >
          <select id="settings-timezone" className="input" value={form.timezone} onChange={set("timezone")}>
            {TIMEZONES.map((tz) => <option key={tz} value={tz}>{tz.replace(/_/g, " ")}</option>)}
          </select>
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button type="submit" className="primary-btn" disabled={!changed.length || !valid || saving}>
          {saving ? "Saving…" : "Save changes"}
        </button>
        {changed.length ? <span className="text-xs text-[var(--text-tertiary)]">Unsaved changes</span> : null}
      </div>
    </form>
  );
}

function PasswordInput({ id, value, onChange, autoComplete, invalid, describedBy }) {
  const [show, setShow] = useState(false);
  return (
    <div className="relative">
      <input
        id={id}
        type={show ? "text" : "password"}
        className="input w-full pr-10"
        autoComplete={autoComplete}
        value={value}
        onChange={onChange}
        aria-invalid={invalid ? "true" : undefined}
        aria-describedby={describedBy}
      />
      <button type="button" className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--text-secondary)]" onClick={() => setShow((v) => !v)} aria-label={show ? "Hide password" : "Show password"}>
        {show ? <EyeOff size={15} /> : <Eye size={15} />}
      </button>
    </div>
  );
}

function SecurityTab({ user, logout }) {
  const navigate = useNavigate();
  const [form, setForm] = useState({ current: "", next: "", confirm: "" });
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);
  const rules = passwordRuleStatus(form.next);
  const rulesMet = rules.every((r) => r.met);
  const mismatch = form.confirm && form.next !== form.confirm;
  const ready = form.current && rulesMet && form.confirm && !mismatch;

  const set = (key) => (e) => {
    setForm({ ...form, [key]: e.target.value });
    setErrors({});
  };

  const submit = async (e) => {
    e.preventDefault();
    if (!ready) return;
    setSaving(true);
    try {
      await api.post("/auth/change-password", { currentPassword: form.current, newPassword: form.next });
      setForm({ current: "", next: "", confirm: "" });
      setErrors({});
      toast.success("Password changed");
    } catch (error) {
      const data = error.response?.data || {};
      const message = data.problems?.length ? `${data.error}: ${data.problems.join(", ")}.` : errorText(error, "Password could not be changed. Try again.");
      setErrors({ [data.field || "form"]: message });
    } finally {
      setSaving(false);
    }
  };

  const signOut = () => {
    logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="grid gap-6 max-w-2xl">
      <section aria-labelledby="change-password-title" className="grid gap-4">
        <div>
          <h2 id="change-password-title" className="card-title">Change password</h2>
          <p className="text-sm text-[var(--text-secondary)] mt-1">Use a password you do not use anywhere else.</p>
        </div>
        {user?.passwordLogin === false ? (
          <div className="card p-4 text-sm grid gap-2" data-testid="google-only">
            <p>You sign in with Google, so this account has no password yet.</p>
            <p className="text-[var(--text-secondary)]">
              To also sign in with a password, use <Link className="text-[var(--accent)] underline underline-offset-2" to="/forgot-password">Forgot password</Link>: CloudSentinel emails a link to {user.email} where you can set one.
            </p>
          </div>
        ) : (
          <form onSubmit={submit} className="grid gap-4" aria-label="Change password">
            <Field id="current-password" label="Current password" error={errors.currentPassword}>
              <PasswordInput id="current-password" autoComplete="current-password" value={form.current} onChange={set("current")} invalid={Boolean(errors.currentPassword)} describedBy={errors.currentPassword ? "current-password-error" : undefined} />
            </Field>
            <Field id="new-password" label="New password" error={errors.newPassword}>
              <PasswordInput id="new-password" autoComplete="new-password" value={form.next} onChange={set("next")} invalid={Boolean(errors.newPassword)} describedBy="new-password-rules" />
            </Field>
            <ul id="new-password-rules" className="grid gap-1.5 text-xs sm:grid-cols-2" aria-label="Password requirements">
              {rules.map((r) => (
                <li key={r.id} className={`flex items-center gap-2 ${r.met ? "text-[var(--ok)]" : "text-[var(--text-secondary)]"}`}>
                  {r.met ? <CheckCircle2 size={14} className="shrink-0" aria-hidden /> : <Circle size={14} className="shrink-0 opacity-50" aria-hidden />}
                  <span>{r.label}<span className="sr-only">{r.met ? " (met)" : " (not met)"}</span></span>
                </li>
              ))}
            </ul>
            <Field id="confirm-password" label="Confirm new password" error={mismatch ? "Passwords do not match" : null}>
              <PasswordInput id="confirm-password" autoComplete="new-password" value={form.confirm} onChange={set("confirm")} invalid={Boolean(mismatch)} describedBy={mismatch ? "confirm-password-error" : undefined} />
            </Field>
            {errors.form ? <p role="alert" className="text-sm text-[var(--bad-text)]">{errors.form}</p> : null}
            <div className="flex flex-wrap items-center gap-3">
              <button type="submit" className="primary-btn" disabled={!ready || saving}>{saving ? "Changing…" : "Change password"}</button>
              <span className="text-xs text-[var(--text-tertiary)]">Other devices stay signed in until their session ends (at most 7 days).</span>
            </div>
          </form>
        )}
      </section>

      <section aria-labelledby="sign-out-title" className="grid gap-3 border-t border-[var(--border-subtle)] pt-6">
        <div>
          <h2 id="sign-out-title" className="card-title">Log out</h2>
          <p className="text-sm text-[var(--text-secondary)] mt-1">Signs you out of CloudSentinel in this browser.</p>
        </div>
        <button type="button" className="secondary-btn w-fit inline-flex items-center gap-2" onClick={signOut}>
          <LogOut size={14} aria-hidden /> Log out
        </button>
      </section>
    </div>
  );
}

function NotificationsTab({ updateUser }) {
  const [info, setInfo] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(null);

  const load = useCallback(async () => {
    setError("");
    try {
      const { data } = await api.get("/auth/notifications");
      setInfo(data);
    } catch (e) {
      setError(errorText(e, "Email settings could not be loaded."));
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const toggle = async (item) => {
    const next = !item.enabled;
    setBusy(item.id);
    setInfo((cur) => ({ ...cur, optional: cur.optional.map((o) => (o.id === item.id ? { ...o, enabled: next } : o)) }));
    try {
      const { data } = await api.patch("/auth/profile", { [item.id]: next });
      updateUser(data.user);
      toast.success(next ? `${item.label}: on` : `${item.label}: off`);
    } catch (e) {
      setInfo((cur) => ({ ...cur, optional: cur.optional.map((o) => (o.id === item.id ? { ...o, enabled: !next } : o)) }));
      toast.error(errorText(e, "The setting could not be saved. Try again."));
    } finally {
      setBusy(null);
    }
  };

  if (error) return <ErrorState message={error} onRetry={load} />;
  if (!info) return <Loading label="Loading email settings…" rows={3} />;

  return (
    <div className="grid gap-6 max-w-2xl">
      <div className="text-sm grid gap-1">
        <p>Emails go to <span className="font-medium">{info.recipient}</span>.</p>
        <p className="text-[var(--text-secondary)]">
          {info.delivery === "smtp"
            ? "They are sent by email."
            : "This server has no SMTP settings, so emails are saved to its outbox folder instead of being sent."}
        </p>
      </div>

      <section aria-labelledby="optional-title" className="grid gap-3">
        <h2 id="optional-title" className="card-title">You choose</h2>
        {info.optional.map((item) => (
          <label key={item.id} className="card p-4 flex items-start justify-between gap-4 cursor-pointer">
            <span className="grid gap-1">
              <span className="font-medium">{item.label}</span>
              <span className="text-sm text-[var(--text-secondary)]">{item.description}</span>
            </span>
            <input
              type="checkbox"
              role="switch"
              className="mt-1 h-5 w-5 shrink-0 accent-[var(--accent)] [color-scheme:dark]"
              checked={item.enabled}
              disabled={busy === item.id}
              onChange={() => toggle(item)}
              aria-label={item.label}
            />
          </label>
        ))}
      </section>

      <section aria-labelledby="always-title" className="grid gap-3">
        <div>
          <h2 id="always-title" className="card-title">Always sent</h2>
          <p className="text-sm text-[var(--text-secondary)] mt-1">These concern your account, your cloud resources or their cost, so they cannot be turned off.</p>
        </div>
        <ul className="grid gap-2">
          {info.always.map((item) => (
            <li key={item.label} className="card p-4 flex items-start justify-between gap-4">
              <span className="grid gap-1">
                <span className="font-medium">{item.label}</span>
                <span className="text-sm text-[var(--text-secondary)]">{item.description}</span>
              </span>
              <StatusPill tone="muted">Always on</StatusPill>
            </li>
          ))}
        </ul>
        {!info.autoDeployEnabled ? <p className="text-xs text-[var(--text-tertiary)]">Auto deploy is turned off on this server, so no deployment emails are sent.</p> : null}
      </section>
    </div>
  );
}

export default function ProfileSettings() {
  const { user, logout, updateUser } = useAuth();
  const [params, setParams] = useSearchParams();
  const tab = TABS.some((t) => t.id === params.get("tab")) ? params.get("tab") : "profile";
  const select = (id) => setParams(id === "profile" ? {} : { tab: id }, { replace: true });

  return (
    <div className="space-y-6">
      <PageHeader title="Account settings" subtitle="Your profile, your password and the emails CloudSentinel sends you." />
      <div className="grid lg:grid-cols-[220px_minmax(0,1fr)] gap-4">
        <div role="tablist" aria-label="Settings sections" className="card p-2 h-fit flex lg:flex-col gap-1 overflow-x-auto">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              id={`tab-${t.id}`}
              aria-selected={tab === t.id}
              aria-controls={`panel-${t.id}`}
              onClick={() => select(t.id)}
              className={`shrink-0 text-left px-3 py-2 rounded-md text-sm whitespace-nowrap ${tab === t.id ? "bg-[var(--accent-soft)] text-[var(--accent)]" : "text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"}`}
            >
              {t.label}
            </button>
          ))}
        </div>
        <Card>
          <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
            {tab === "profile" ? <ProfileTab user={user} updateUser={updateUser} /> : null}
            {tab === "security" ? <SecurityTab user={user} logout={logout} /> : null}
            {tab === "notifications" ? <NotificationsTab updateUser={updateUser} /> : null}
          </div>
        </Card>
      </div>
    </div>
  );
}
