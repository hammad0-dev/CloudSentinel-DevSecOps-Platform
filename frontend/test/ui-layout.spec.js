import {test,expect} from '@playwright/test';
import {mkdirSync} from 'node:fs';
const fixture={id:'1',project_id:1,project_name:'TEST FIXTURE Alpha',source:'SAST',identity:'CWE-89',title:'TEST FIXTURE Injection',severity:'HIGH',status:'OPEN',classification:'VULNERABILITY',location:'app.js:12',description:'Fixture evidence',remediation:'Use parameterized queries',references_json:['CWE-89'],mappings:[{framework:'OWASP Top 10:2021',id:'A03:2021',name:'Injection',basis:'Explicit CWE-89',reference:'https://top10.owasp.org/2021/'}],first_seen:'2026-01-01T12:00:00Z',last_seen:'2026-01-02T12:00:00Z',scan_id:'1',observed_at:'2026-01-02T12:00:00Z'};
const summary={total:26,bySeverity:[{name:'HIGH',value:26}],byStatus:[{name:'OPEN',value:26},{name:'RESOLVED',value:0}],byProject:[{name:'TEST FIXTURE Alpha',value:26}],bySource:[{name:'SAST',value:26}],score:{value:12,assessedSlots:1,totalSlots:5,methodology:'TEST FIXTURE deterministic score'},trend:[{day:'2026-01-01',value:1},{day:'2026-01-02',value:2}],trendLabel:'Unique findings observed per UTC day',recentScans:[],priority:[fixture],compliance:{version:'OWASP Top 10:2021',owasp:[{id:'A03:2021',name:'Injection',findings:26}],cis:[{id:'4.1',name:'Non-root user',assessment:'NOT_ASSESSED',findings:0,remediation:'Set USER'}],cisSummary:{FAILED:0,NOT_ASSESSED:1,PASSED:0,NOT_APPLICABLE:0},unmapped:0,limitations:'Registered subset; no certification.'}};
// Enrich the existing browser fixture with the canonical FE-3 API contract.
Object.assign(summary.compliance,{
 matching:{owasp:{matched:1,total:10,percentage:10},cisControls:{matched:1,total:18,percentage:5.56}},overall:{PASS:1,FAIL:1,assessed:2,applicable:12,passRate:50,coverage:16.67,methodology:'TEST FIXTURE combined registered slot calculation'},owaspMetrics:{PASS:0,FAIL:2,NOT_ASSESSED:8,passRate:0,coverage:20},cisControls:[{id:'CIS-16',name:'Application Software Security',findings:26,bySeverity:{HIGH:26},unresolved:26,status:'CONTROL_GAP'}],availableOwaspVersions:['2021','2025'],metrics:{PASS:1,FAIL:1,NOT_ASSESSED:10,NOT_APPLICABLE:0,ERROR:0,assessed:2,applicable:12,total:12,passRate:50,coverage:16.67,methodology:'Pass rate and coverage use separate denominators; internal subset metrics.'},
 benchmarks:[{id:'docker-cis-1.6.0',name:'CIS Docker Benchmark',version:'1.6.0',supportedControls:4,registeredControls:12,scope:'Static Dockerfile checks only.',reference:'https://github.com/aquasecurity/trivy-checks/'}],
 byProject:[{id:1,name:'TEST FIXTURE Alpha',FAIL:1}],gaps:[],
});
Object.assign(summary.compliance.cis[0],{status:'PASS',supportStatus:'SUPPORTED_STATIC_CHECK',summary:'Check declared user',assessedAt:fixture.observed_at,projects:[{id:1,name:'TEST FIXTURE Alpha',status:'PASS'}]});
Object.assign(summary.compliance.owasp[0],{bySeverity:{HIGH:26},projects:[{id:1,name:'TEST FIXTURE Alpha'}]});

// Layout checks for the KPI cards and the Cloud pills (fixtures only; the screenshots go to test-results/ui-layout).
const widths=[1280,1440,1920];
async function mock(page,{scoreValue=23,deployment=null}={}){
 await page.addInitScript(()=>localStorage.setItem('cloudsentinel_token','browser-fixture-only'));
 await page.route('**/api/**',async route=>{
  const url=new URL(route.request().url()),p=url.pathname,json=b=>route.fulfill({json:b});
  if(p==='/api/auth/me')return json({user:{id:1,fullName:'Fixture user'}});
  if(p==='/api/projects')return json({projects:[{id:1,name:'TEST FIXTURE Alpha'}]});
  if(p.endsWith('/sync'))return json({sources:[]});
  if(p.endsWith('/summary'))return json({...structuredClone(summary),score:{...summary.score,value:scoreValue}});
  if(p==='/api/auto-deploy/1/status')return deployment?json({enabled:true,autoMode:true,ttlHours:8,operatorReady:true,costCapSet:true,latestRun:null,deployment}):route.fulfill({status:404,json:{error:'not found'}});
  if(p==='/api/cloud/projects/1/network')return json({status:'not_connected',reason:'Credentials unavailable'});
  if(p==='/api/cluster/projects/1/kubernetes')return json({status:'not_deployed'});
  return json({});
 });
}
for(const width of widths)for(const scoreValue of [23,100])test(`Compliance KPI values stay inside their cards at ${width}px (score ${scoreValue})`,async({page})=>{
 await page.setViewportSize({width,height:900});await mock(page,{scoreValue});await page.goto('/compliance');
 await expect(page.getByText('Security score')).toBeVisible();
 const score=page.locator('.kpi',{hasText:'Security score'}).locator('.kpi-value');
 await expect(score).toContainText(`${scoreValue}/100`);
 const bad=await page.$$eval('.kpi',cards=>cards.map(c=>{const v=c.querySelector('.kpi-value');if(!v)return null;const a=c.getBoundingClientRect(),b=v.getBoundingClientRect(),r=document.createRange();r.selectNodeContents(v);const t=r.getBoundingClientRect();return t.right>a.right-16||t.left<a.left?{label:c.querySelector('.kpi-label')?.textContent,card:[a.left,a.right],text:[t.left,t.right]}:null}).filter(Boolean));
 expect(bad).toEqual([]);
 mkdirSync('test-results/ui-layout',{recursive:true});await page.screenshot({path:`test-results/ui-layout/compliance-${width}-score${scoreValue}.png`,fullPage:false});
});
test('Cloud page: no GCP/Azure pills; AWS pill follows the EKS deployment',async({page})=>{
 await page.setViewportSize({width:1280,height:800});await mock(page,{deployment:{id:2,status:'DEPLOYING',liveUrl:null,health:{status:'pending'}}});await page.goto('/cloud?project=1');
 await expect(page.getByText('AWS: Connected',{exact:true})).toBeVisible();
 await expect(page.locator('[title="Live EKS deployment for this project"]')).toBeVisible();
 await expect(page.getByText(/GCP|Azure/)).toHaveCount(0);
 mkdirSync('test-results/ui-layout',{recursive:true});await page.screenshot({path:'test-results/ui-layout/cloud-1280.png'});
});
test('Cloud page: a destroyed deployment falls back to the network status',async({page})=>{
 await mock(page,{deployment:{id:2,status:'DESTROYED'}});await page.goto('/cloud?project=1');
 await expect(page.getByText('AWS: Not connected',{exact:true})).toBeVisible();
});
