import {useEffect,useState} from 'react';
import api from '../lib/api';

// AWS deployment eligibility in plain language (GET /infrastructure/:id/deployment-eligibility). Self-contained
// (only ../lib/api) because backend tests render it with that single stub. The backend's decision code stays in a
// data attribute for tests and support, never as visible text.
const DECISION={ELIGIBLE:['Eligible for AWS deployment','ok'],BLOCKED:['Not eligible yet','bad'],PENDING_EVIDENCE:['Waiting for pipeline results','muted']};
export function plainReason(reason){const s=String(reason||'');return /^[A-Z0-9_]+$/.test(s)?s.replace(/_/g,' ').toLowerCase().replace(/^./,c=>c.toUpperCase()):s;}
export function eligibilityView(result){const [label,tone]=DECISION[result?.decision]||['Not supported','muted'];return {label,tone,reasons:(result?.reasons||[]).map(plainReason)};}
export function EligibilityStatus({result}){
 const v=eligibilityView(result);
 return <section className="card p-5 space-y-2" data-decision={result.decision}><h3 className="card-title">AWS deployment eligibility</h3><p role="status"><span className={`pill pill-${v.tone}`}>{v.label}</span></p>{result.executionId&&<p className="text-sm">Pipeline run #{result.executionId}</p>}<ul className="text-sm list-disc pl-5">{v.reasons.map(reason=><li key={reason}>{reason}</li>)}</ul>{result.expiresAt?<p className="text-sm">Evidence expires: {new Date(result.expiresAt).toLocaleString()}{result.evidenceWindow?.seconds?` (window ${Math.round(result.evidenceWindow.seconds/60)} min, from the ${result.evidenceWindow.source})`:''}</p>:result.evidenceWindow&&<p className="text-sm text-[var(--text-secondary)]">Evidence expiry: not applicable. {result.evidenceWindow.source}</p>}<p className="text-xs text-[var(--text-tertiary)]">Eligibility is a security decision. AWS deployment has not started; automatic apply is disabled.</p></section>;
}
export default function DeploymentEligibility({projectId}){
 const loading={decision:'PENDING_EVIDENCE',reasons:['Loading pipeline results']};
 const [result,setResult]=useState(loading);
 useEffect(()=>{let active=true;setResult(loading);api.get(`/infrastructure/${projectId}/deployment-eligibility`).then(r=>{if(active)setResult(r.data)}).catch(()=>{if(active)setResult({decision:'BLOCKED',reasons:['Eligibility could not be checked (server unavailable)']})});return()=>{active=false}},[projectId]);
 return <EligibilityStatus result={result}/>;
}
