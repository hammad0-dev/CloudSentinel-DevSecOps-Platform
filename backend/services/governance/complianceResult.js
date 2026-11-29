'use strict';
const {metrics}=require('./configuration');
// Cross-scanner collapse requires an exact vulnerability identity AND exact resource.
// A shared CWE or scanner rule is never sufficient evidence of the same vulnerability.
function uniqueFindings(rows){
 const groups=new Map();
 for(const row of rows){
  const key=/^CVE-\d{4}-\d+$/i.test(row.identity||'')&&row.location?JSON.stringify([String(row.project_id),row.identity.toUpperCase(),row.location]):JSON.stringify([String(row.project_id),row.source,row.fingerprint||row.id||[row.identity,row.location]]);
  if(!groups.has(key))groups.set(key,{...row,mappings:[],observations:[],memberIds:[]});
  const group=groups.get(key);group.memberIds.push(...(row.memberIds||[String(row.id)]));if(row.observations)group.observations.push(...row.observations);else group.observations.push({findingId:String(row.id),projectId:String(row.project_id),source:row.source,scanId:row.scan_id,observedAt:row.observed_at,status:row.status,location:row.location});
  for(const m of row.mappings||[])if(!group.mappings.some(x=>x.frameworkId===m.frameworkId&&x.id===m.id))group.mappings.push(m);
  if(['OPEN','ACCEPTED_RISK'].includes(row.status))group.status=row.status;
  const ranks=['CRITICAL','HIGH','MEDIUM','LOW','INFO','UNKNOWN'];if(ranks.indexOf(row.severity)<ranks.indexOf(group.severity))group.severity=row.severity;
 }
 return [...groups.values()];
}
const unresolved=f=>['OPEN','ACCEPTED_RISK'].includes(f.status)&&!['HOTSPOT_REVIEW','UNCLASSIFIED_REVIEW'].includes(f.classification);
// Which scanners can detect each OWASP category (by category name, so 2021 and 2025 share it). A category with no
// covering scanner is never assessed; it stays NOT_ASSESSED with that reason.
const COVERAGE=[
 [/Broken Access Control/i,['SAST','DAST']],[/Cryptographic Failures/i,['SAST','IAC']],[/^Injection$/i,['SAST','DAST']],
 [/Security Misconfiguration/i,['IAC','DAST','IMAGE']],[/Vulnerable and Outdated Components|Software Supply Chain Failures/i,['DEPENDENCY','IMAGE']],
 [/Authentication Failures/i,['SAST','DAST']],[/Integrity Failures/i,['SAST','DEPENDENCY']],[/Server-Side Request Forgery/i,['SAST','DAST']],
 [/Insecure Design|Logging and (Monitoring|Alerting) Failures|Mishandling of Exceptional Conditions/i,[]],
];
const coveringSources=c=>(COVERAGE.find(([re])=>re.test(c.name||''))||[null,[]])[1];
// scans: latest scan per project/source with details_complete. PASS = a complete scan from a covering scanner and no
// unresolved mapped violation (the scanners that can detect the category found nothing); FAIL = an unresolved
// violation; otherwise NOT_ASSESSED with the reason. Without scans (older callers) clean slots stay NOT_ASSESSED.
function result(findings,projects,owasp,projectControls,scans=null){
 const unique=uniqueFindings(findings);
 const owaspSlots=projects.flatMap(p=>owasp.map(c=>{
  const violations=unique.filter(f=>String(f.project_id)===String(p.id)&&unresolved(f)&&f.mappings.some(m=>m.framework===c.framework&&m.id===c.id));
  const sources=coveringSources(c);
  const complete=scans?sources.filter(src=>scans.some(sc=>String(sc.project_id)===String(p.id)&&sc.source===src&&sc.details_complete)):[];
  const status=violations.length?'FAIL':complete.length?'PASS':'NOT_ASSESSED';
  const reason=status!=='NOT_ASSESSED'?null:!sources.length?'No scanner in this pipeline can detect this category':scans?`No complete ${sources.join(' or ')} scan for this project`:'Scanner coverage not loaded';
  return {project_id:p.id,project_name:p.name,id:c.id,status,coveringSources:sources,assessedBy:complete,reason,findingIds:violations.flatMap(f=>f.memberIds)};
 }));
 const benchmark=projectControls.map(c=>{
  const violations=unique.filter(f=>String(f.project_id)===String(c.project_id)&&f.source==='IAC'&&Boolean(f.location)&&unresolved(f)&&f.mappings.some(m=>m.frameworkId===c.frameworkId&&m.id===c.id));
  const status=violations.length?'FAIL':c.status;
  return {...c,status,assessment:status==='FAIL'?'FAILED':status==='PASS'?'PASSED':status,violationFindingIds:violations.flatMap(f=>f.memberIds)};
 });
 // OWASP category violations and Docker checks are incompatible assessment units.
 // Keep framework metrics separate and use only explicit Docker requirement slots
 // for the overall supported-check pass rate; never count the same evidence twice.
 const overall={...metrics(benchmark),assessmentBasis:'CIS Docker Benchmark 1.6.0 registered project-control slots'};
 overall.methodology='Supported assessment pass rate = Docker PASS / (PASS + FAIL). Coverage = assessed Docker project-control slots / applicable registered Docker slots. OWASP category matching and category assessments are reported separately, not added to Docker checks. Null means no assessed requirements. Pipeline success and missing findings do not create PASS. Unresolved exact violations override positive checks; accepted risk remains unresolved. This registered subset is not certification.';

 const owaspMetrics=metrics(owaspSlots);owaspMetrics.methodology='OWASP pass rate = passed project-category slots / (passed + failed slots). A slot FAILS with an unresolved mapped violation and PASSES when the project has a complete scan from a scanner that can detect the category (for example SAST or DAST for Injection) and that scan found no unresolved violation. Categories no scanner covers (Insecure Design, Logging and Monitoring Failures, Mishandling of Exceptional Conditions) stay Not assessed. Coverage = assessed / applicable project-category slots.';
 return {unique,owaspSlots,benchmark,owaspMetrics,benchmarkMetrics:metrics(benchmark),overall};
}
// Pass rate of one control or category over its project slots: passed / (passed + failed); null when none assessed.
function passRate(slots){
 const passed=slots.filter(x=>x.status==='PASS').length,failed=slots.filter(x=>x.status==='FAIL').length,assessed=passed+failed;
 const reasons=[...new Set(slots.filter(x=>x.status==='NOT_ASSESSED').map(x=>x.reason).filter(Boolean))];
 return {passed,failed,assessed,notAssessed:slots.length-assessed,passRate:assessed?Math.round(passed*10000/assessed)/100:null,notAssessedReason:reasons[0]||null};
}
module.exports={uniqueFindings,unresolved,result,passRate,coveringSources,COVERAGE};
