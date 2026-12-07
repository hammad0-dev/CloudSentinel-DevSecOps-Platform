import { deploymentView, runStatus } from "../utils/views";
import { useEffect, useState } from 'react';
import api from '../lib/api';
import DeployProgress from './DeployProgress';
import { countdown, bothZones, linkFromSearch, withoutLink, safeLiveUrl, linkRefusal, sharedEnvironmentText, liveUrlView, healthText } from '../utils/autoDeploy';

// Auto deploy (docs/auto-deploy.md): confirm the architecture once, then every push that passes the gates deploys
// automatically; shows the live load-balancer URL; destroy at any time. Renders nothing when the backend has auto
// deploy disabled (every /auto-deploy route answers 404).
// Also handles emailed links (/cloud?project=<id>&link=<token>): opening one only shows what it would do; the action
// runs after the signed-in owner presses the button (POST).
const btn = 'border border-[var(--border)] rounded p-2 disabled:opacity-50';
const OPEN = ['DEPLOYING', 'ACTIVE', 'DESTROYING', 'DESTROY_FAILED'];
const errorOf = (e, fallback) => e.response?.data?.error || fallback;

function Dialog({ title, children, confirmLabel, danger, busy, onConfirm, onCancel }) {
  return <div role="dialog" aria-modal="true" aria-label={title} className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
    <div className="card p-5 max-w-lg w-full space-y-3 bg-[var(--bg-elevated)] border border-[var(--border)]">
      <h4 className="font-bold">{title}</h4>
      <div className="text-sm space-y-2">{children}</div>
      <div className="flex gap-3 justify-end">
        <button className={btn} disabled={busy} onClick={onCancel}>Cancel</button>
        <button className={`${btn} ${danger ? 'border-[var(--bad)] text-[var(--bad-text)]' : 'border-[var(--ok)] text-[var(--ok)]'}`} disabled={busy} onClick={onConfirm}>{busy ? 'Working…' : confirmLabel}</button>
      </div>
    </div>
  </div>;
}

// Dialog for an emailed link. result: null (not used yet), { ok: true } or { ok: false, message }. After a result the
// dialog stays open with only a Close button, so the outcome cannot be missed.
export function LinkDialog({ link, busy, result, onConfirm, onClose }) {
  const destroy = link.action === 'destroy';
  const title = destroy ? `Destroy the deployment of project #${link.projectId}?` : `Confirm the architecture of project #${link.projectId}?`;
  return <div role="dialog" aria-modal="true" aria-label={title} className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
    <div className="card p-5 max-w-lg w-full space-y-3 bg-[var(--bg-elevated)] border border-[var(--border)]">
      <h4 className="font-bold">{title}</h4>
      <div className="text-sm space-y-2">
        <p>{destroy ? 'The app, its load balancer and the project infrastructure (registry, IAM role, log group, secret) are removed. The shared cluster is not affected.' : 'CloudSentinel will plan, check and apply the project infrastructure and deploy the app automatically, then destroy it when the timer expires.'}</p>
        {!result && <p className="text-[var(--text-secondary)]">This link works once and expires {bothZones(link.expiresAt)}.</p>}
        {result?.ok && <p role="status" className="text-[var(--ok)] font-semibold">{destroy ? 'Deployment destroyed' : 'Deployment started'}</p>}
        {result?.ok && !destroy && <p className="text-[var(--text-secondary)]">Progress and the live URL appear on this page; you also get an email when it is ready.</p>}
        {result && !result.ok && <p role="alert" className="text-[var(--bad-text)]">{result.message}</p>}
      </div>
      <div className="flex gap-3 justify-end">
        {result ? <button className={btn} onClick={onClose}>Close</button> : <>
          <button className={btn} disabled={busy} onClick={onClose}>Cancel</button>
          <button className={`${btn} ${destroy ? 'border-[var(--bad)] text-[var(--bad-text)]' : 'border-[var(--ok)] text-[var(--ok)]'}`} disabled={busy} onClick={onConfirm}>{busy ? 'Working…' : destroy ? 'Destroy my deployment' : 'Confirm and deploy'}</button>
        </>}
      </div>
    </div>
  </div>;
}

// onLinkProject(id): called with the project of an emailed link, so the page can load that project behind the dialog.
export default function AutoDeployPanel({ projectId, onLinkProject, onStatus }) {
  const [state, setState] = useState(null), [error, setError] = useState(''), [busy, setBusy] = useState(false);
  const [dialog, setDialog] = useState(null), [link, setLink] = useState(null), [linkResult, setLinkResult] = useState(null), [now, setNow] = useState(Date.now());

  // Emailed link: read once, remove the token from the address bar, describe it (no action).
  useEffect(() => {
    const found = linkFromSearch(window.location.search);
    if (!found) return;
    window.history.replaceState(null, '', `${window.location.pathname}${withoutLink(window.location.search)}`);
    api.post('/auto-deploy/links/describe', { token: found.token })
      .then(r => { setLink({ token: found.token, ...r.data }); if (r.data?.projectId) onLinkProject?.(String(r.data.projectId)); })
      .catch(e => { if (e.response?.status !== 404 || e.response?.data?.error !== 'Auto deploy is disabled') setError(errorOf(e, 'This link cannot be used')); });
  }, []);

  const load = () => {
    if (!projectId) { setState(null); onStatus?.(null); return Promise.resolve(); }
    return api.get(`/auto-deploy/${projectId}/status`).then(r => { setState(r.data); onStatus?.(r.data); }).catch(e => { setState(e.response?.status === 404 ? { hidden: true } : { failed: errorOf(e, 'Auto deploy status unavailable') }); onStatus?.(null); });
  };
  useEffect(() => { setState(null); setError(''); load(); }, [projectId]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), 30000); return () => clearInterval(t); }, []);
  useEffect(() => { // refresh while something is in progress
    const s = state?.deployment;
    const busyShared = ['creating', 'destroying'].includes(state?.sharedEnvironment?.status);
    if (!(busyShared || ['DEPLOYING', 'DESTROYING'].includes(s?.status) || (s?.status === 'ACTIVE' && (!s.liveUrl || s.health?.status === 'pending')))) return undefined;
    const t = setInterval(load, 10000); return () => clearInterval(t);
  }, [state?.deployment?.status, state?.deployment?.liveUrl, state?.deployment?.health?.status, state?.sharedEnvironment?.status, projectId]); // eslint-disable-line react-hooks/exhaustive-deps

  async function run(request, done) {
    setBusy(true); setError('');
    try { await request(); setDialog(null); done?.(); await load(); }
    catch (e) { setError(errorOf(e, 'Operation unavailable; nothing was changed')); }
    finally { setBusy(false); }
  }
  const confirm = () => run(() => api.post(`/auto-deploy/${projectId}/confirm`, {}, { timeout: 120000 }));
  const destroy = () => run(() => api.post(`/auto-deploy/${projectId}/destroy`, {}, { timeout: 1800000 }));
  // Every non-2xx answer is shown in the dialog (it stays open); success shows "Deployment started".
  async function useLink() {
    setBusy(true);
    try { await api.post('/auto-deploy/links/use', { token: link.token }, { timeout: 1800000 }); setLinkResult({ ok: true }); }
    catch (e) { setLinkResult({ ok: false, message: linkRefusal(e.response?.status, e.response?.data) }); }
    finally { setBusy(false); }
    await load();
  }
  const closeLink = () => { setLink(null); setLinkResult(null); };
  const linkDialog = link && <LinkDialog link={link} busy={busy} result={linkResult} onConfirm={useLink} onClose={closeLink}/>;

  if (!projectId || !state || state.hidden) return linkDialog || null;
  if (state.failed) return <section className="card p-5"><h3 className="font-bold">Auto deploy</h3><p role="alert">{state.failed}</p>{linkDialog}</section>;

  const d = state.deployment, open = d && OPEN.includes(d.status), run_ = state.latestRun;
  const canConfirm = state.autoMode && run_?.gatesPassed && !open && state.operatorReady && state.costCapSet;
  return <section className="card p-5 space-y-3">
    <h3 className="card-title">EKS deployment</h3>
    {!state.autoMode && <p className="text-sm text-[var(--text-secondary)]">Off for this project. It needs Promote target "eks" with approval "auto_after_gates".</p>}
    <p>Latest pipeline run: {run_ ? `#${run_.id} ${runStatus(run_.status).label} • ${run_.gatesPassed ? 'all gates passed' : `not deployable: ${run_.reason}`}` : 'none yet'}</p>
    {!state.operatorReady && <p className="text-[var(--warn)] text-sm">Automatic deployment is disabled by the operator.</p>}
    {sharedEnvironmentText(state) && <p className={`text-sm ${state.sharedEnvironment?.status === 'failed' ? 'text-[var(--warn)]' : 'text-[var(--text-secondary)]'}`}>{sharedEnvironmentText(state)}</p>}
    <DeployProgress status={state} />
    {!state.costCapSet && <p className="text-[var(--warn)] text-sm">INFRA_MAX_HOURLY_COST is invalid; automatic deployment is refused.</p>}
    {state.confirmation && <p className="text-sm text-[var(--text-secondary)]">Architecture confirmed ({state.confirmation.architecture}) {bothZones(state.confirmation.confirmedAt)}: pushes that pass every gate deploy automatically.</p>}
    {d && <div className="space-y-1">
      {open && safeLiveUrl(d.liveUrl) && <p>Live URL: <a className="text-[var(--ok)] underline break-all" href={safeLiveUrl(d.liveUrl)} target="_blank" rel="noopener noreferrer">{safeLiveUrl(d.liveUrl)}</a></p>}
      {liveUrlView(d).status === 'pending' && <p className="text-sm text-[var(--text-secondary)]">{liveUrlView(d).text}</p>}
      {d.status === 'ACTIVE' && healthText(d.health) && <p className={`text-sm ${d.health.status === 'healthy' ? 'text-[var(--ok)]' : 'text-[var(--warn)]'}`}>{healthText(d.health)}</p>}
      <p>Deployment: <span className={`pill pill-${deploymentView(state).tone}`}>{deploymentView(state).label}</span>{d.architecture ? ` • ${d.architecture}` : ''}{Number.isFinite(d.estimatedHourlyCost) ? ` • about USD ${d.estimatedHourlyCost.toFixed(3)} per hour` : ''}</p>
      {open && d.expiresAt && <p>Auto-destroy: {bothZones(d.expiresAt)} ({countdown(d.expiresAt, now)})</p>}
      {d.destroyedAt && <p className="text-sm text-[var(--text-secondary)]">Destroyed {bothZones(d.destroyedAt)}</p>}
      {d.error && <p className="text-[var(--warn)] text-sm">{d.error}</p>}
    </div>}
    {error && <p role="alert">{error}</p>}
    <div className="flex flex-wrap gap-3">
      {canConfirm && <button className={btn} disabled={busy} onClick={() => setDialog('confirm')}>Confirm architecture and deploy</button>}
      {open && d.status !== 'DEPLOYING' && <button className={`${btn} border-[var(--bad)] text-[var(--bad-text)]`} disabled={busy || d.status === 'DESTROYING'} onClick={() => setDialog('destroy')}>Destroy my deployment</button>}
    </div>
    <p className="text-sm text-[var(--text-secondary)]">Deployments are destroyed automatically after {state.ttlHours} hours. You get an email 30 minutes before.</p>
    {dialog === 'confirm' && <Dialog title="Confirm the architecture and deploy?" confirmLabel="Confirm and deploy" busy={busy} onConfirm={confirm} onCancel={() => setDialog(null)}>
      <p>The detected architecture is confirmed and the deployment starts automatically: plan, checks, apply, then the app is rolled out from the latest passing run and gets a public load-balancer URL.</p>
      <p>You confirm once: later pushes that pass every gate are deployed automatically while the architecture stays the same.</p>
      <p>It is destroyed automatically after {state.ttlHours} hours; you can destroy it earlier at any time.</p>
    </Dialog>}
    {dialog === 'destroy' && <Dialog title="Destroy my deployment?" confirmLabel="Destroy my deployment" danger busy={busy} onConfirm={destroy} onCancel={() => setDialog(null)}>
      <p>The app, its load balancer and the project infrastructure are removed. The shared cluster is not affected. This cannot be undone; you can deploy again later.</p>
    </Dialog>}
    {linkDialog}
  </section>;
}
