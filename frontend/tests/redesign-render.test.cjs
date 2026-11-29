// Redesigned pages: navigation order, the design kit's honest states, and each page's components rendered from
// API-shaped fixtures (static render: no browser, no backend). Values the API does not report must render as
// "Not reported" / "Not assessed", never as a number.
const test=require('node:test'),assert=require('node:assert/strict'),path=require('node:path');
const {buildSync}=require('esbuild'),Module=require('node:module'),React=require('react'),{renderToStaticMarkup}=require('react-dom/server');
const {MemoryRouter}=require('react-router-dom');
function load(file){const b=buildSync({entryPoints:[path.join(__dirname,file)],bundle:true,platform:'node',format:'cjs',jsx:'automatic',packages:'external',write:false,logLevel:'silent',define:{'import.meta.env.VITE_API_BASE_URL':'"http://localhost:3000/api"'}});const name=path.join(__dirname,path.basename(file)+'.cjs');const m=new Module(name,module);m.filename=name;m.paths=module.paths;m._compile(b.outputFiles[0].text,name);return m.exports;}
const html=(el)=>renderToStaticMarkup(React.createElement(MemoryRouter,null,el));
const h=React.createElement;
const text=(s)=>s.replace(/<[^>]+>/g,' ').replace(/\s+/g,' ');

const ui=load('../src/components/ui.jsx');
const nav=load('../src/components/Sidebar.jsx');
const dash=load('../src/pages/Dashboard.jsx');
const cicd=load('../src/pages/CICDPipeline.jsx');
const mon=load('../src/pages/MonitoringAlerts.jsx');
const sec=load('../src/pages/SecretsManagement.jsx');
const comp=load('../src/pages/ComplianceDashboard.jsx');
const kube=load('../src/pages/KubernetesSecurity.jsx');
const elig=load('../src/components/DeploymentEligibility.jsx');
const sel=load('../src/lib/projectSelection.js');

test('navigation order: Dashboard, Projects, CI/CD, Security Results (SAST, Dependency/SBOM, IaC, DAST), Kubernetes, Cloud, Monitoring, Secrets, Compliance',()=>{
  const flat=nav.NAV.flatMap(n=>n.group?[n.group,...n.items.map(i=>i.label)]:[n.label]);
  assert.deepEqual(flat,['Dashboard','Projects','CI/CD','Security Results','SAST','Dependency / SBOM','IaC','DAST','Kubernetes','Cloud','Monitoring','Secrets','Compliance']);
  assert.equal(nav.activeSection('/projects/4/sast'),'/results/sast');
  assert.equal(nav.activeSection('/projects/4/dast'),'/results/dast');
  assert.equal(nav.activeSection('/dependencies'),'/results/dependencies');
  assert.equal(nav.activeSection('/projects/4/executions/9/report'),'/cicd');
  assert.equal(nav.activeSection('/findings'),'/dashboard');
});

test('project selection: URL, then remembered choice, then first project; ids outside the user\'s list are ignored; remembered per user',()=>{
  const mine=[{id:3},{id:7}];
  assert.equal(sel.resolveSelection({projects:mine,fromUrl:'7',stored:'3'}),'7');
  assert.equal(sel.resolveSelection({projects:mine,fromUrl:'99',stored:'3'}),'3');
  assert.equal(sel.resolveSelection({projects:mine,fromUrl:'99',stored:'42'}),'3','another user\'s project id is never selected');
  assert.equal(sel.resolveSelection({projects:mine,fromUrl:'',stored:'',allowAll:true}),'');
  assert.equal(sel.resolveSelection({projects:[],fromUrl:'7',stored:'7'}),'');
  const store=new Map();const storage={getItem:k=>store.get(k)??null,setItem:(k,v)=>store.set(k,v),removeItem:k=>store.delete(k)};
  sel.writeStored(1,'7',storage);sel.writeStored(2,'3',storage);
  assert.equal(sel.readStored(1,storage),'7');assert.equal(sel.readStored(2,storage),'3');
  sel.writeStored(1,'',storage);assert.equal(sel.readStored(1,storage),'');
  assert.equal(sel.readStored(1,{getItem(){throw new Error('blocked');}}),'','storage errors do not break the page');
});

test('design kit: missing values say so; loading, empty and error states are accessible',()=>{
  assert.match(html(h(ui.Kpi,{label:'Score',value:null})),/Not reported/);
  assert.match(html(h(ui.PercentBar,{label:'Coverage',value:null})),/Not assessed/);
  assert.match(html(h(ui.PercentBar,{label:'Coverage',value:42.25})),/42\.3%/);
  assert.match(html(h(ui.SeverityBadge,{severity:'MAJOR'})),/data-severity="HIGH"[^>]*>High/);
  assert.match(html(h(ui.ErrorState,{message:'Database down',onRetry(){}})),/role="alert"[\s\S]*Database down[\s\S]*Retry/);
  assert.match(html(h(ui.Loading,{label:'Loading x'})),/role="status"[\s\S]*Loading x/);
  assert.match(html(h(ui.SelectionGate,{selection:{loading:false,error:'',projects:[],projectId:''}},'content')),/No projects yet/);
  assert.match(html(h(ui.SelectionGate,{selection:{loading:false,error:'Unable to load your projects.',projects:[],projectId:'',reload(){}}},'content')),/role="alert"/);
  assert.equal(text(html(h(ui.SeverityStrip,{counts:{CRITICAL:0}}))).trim(),'No open findings');
});

const summary={total:9,bySeverity:[{name:'CRITICAL',value:2},{name:'HIGH',value:3},{name:'MEDIUM',value:4}],bySource:[{name:'SAST',value:5},{name:'DEPENDENCY',value:4}],score:{value:64,assessedSlots:3,totalSlots:5}};
const rows=[
  {project:{id:1,name:'shop'},pipelines:[{id:20,status:'COMPLETED',started_at:'2026-11-29T10:00:00Z'}],deploy:{label:'Running on EKS',tone:'ok',status:'ACTIVE',liveUrl:'http://shop.elb.example.com',liveText:null}},
  {project:{id:2,name:'blog'},pipelines:[{id:21,status:'NEEDS_FIX',started_at:'2026-11-29T11:00:00Z'}],deploy:{label:'Running on EKS',tone:'ok',status:'ACTIVE',liveUrl:null,liveText:'Live URL pending (waiting for the load balancer)'}},
];
test('dashboard: score, open findings by severity, per-project status, latest runs and live URL; results one click away',()=>{
  const out=html(h(dash.DashboardView,{summary,rows,runs:[{project:rows[1].project,run:rows[1].pipelines[0]},{project:rows[0].project,run:rows[0].pipelines[0]}]}));
  const t=text(out);
  assert.match(t,/Security score 64\/100/);assert.match(t,/Open findings 9/);assert.match(t,/Critical 2/);assert.match(t,/High 3/);
  assert.match(t,/Runs needing attention 1/);assert.match(t,/Deployed on EKS 2/);
  assert.match(out,/href="http:\/\/shop\.elb\.example\.com"/);assert.match(t,/Live URL pending/);
  assert.match(t,/Needs fix/);assert.match(t,/Passed/);
  for(const to of ['/projects/1/sast','/results/dependencies?project=1','/results/iac?project=1','/projects/1/dast','/projects/2/executions/21/report'])assert.ok(out.includes(`href="${to}"`),to);
  // no summary from the API: no invented numbers
  const empty=text(html(h(dash.DashboardView,{summary:null,rows:[],runs:[]})));
  assert.match(empty,/Security score Not reported/);assert.match(empty,/Open findings Not reported/);assert.doesNotMatch(empty,/\b\d+\/100\b/);
});

test('CI/CD: timeline with status, duration and finding counts per stage, test environment in DAST, Promote; NEEDS FIX shown',()=>{
  const pipeline={id:30,status:'COMPLETED',stages_completed:'SAST,Dependency,IaC,Deploy,DAST',promote_result:{status:'PROMOTED',reason:'rolled out',tag:'abc1234'}};
  const report={stages:[{stage:'SAST',result:'PASSED',durationMs:42000},{stage:'Dependency',result:'PASSED',durationMs:95000},{stage:'IaC',result:'PASSED',durationMs:8000},{stage:'DAST',result:'PASSED',durationMs:310000}],
    scans:{sast:{total_issues:4,critical:1},dependency:{critical:0,high:2,medium:1,low:0,unknown:0},iac:{total_findings:0},dast:{total_findings:2}}};
  const stages=cicd.timelineStages({pipeline,report,deployment:{status:'SUCCESS',pipeline_execution_id:30,staging_url:'http://cs-p-1.local'},projectId:1});
  const out=html(h(ui.StageTimeline,{stages}));const t=text(out);
  assert.deepEqual(stages.map(s=>s.name),['SAST','Dependency','IaC','DAST','Promote']);
  assert.match(t,/SAST Passed Duration 42s Findings 4 \(1 critical\)/);
  assert.match(t,/Dependency Passed Duration 1m 35s Findings 3/);
  assert.match(t,/DAST Passed Duration 5m 10s Findings 2 Test environment: ready Staging URL: http:\/\/cs-p-1\.local/);
  assert.match(t,/Promote Passed Duration — Findings —/);
  assert.doesNotMatch(out,/>Deploy</);
  assert.ok(out.includes('href="/projects/1/sast?projectId=1&amp;executionId=30"'),'stage links to its results');
  const fix=cicd.timelineStages({pipeline:{id:31,status:'NEEDS_FIX',stages_completed:'SAST,Dependency,IaC'},report:{stages:[{stage:'DAST',result:'NOT_RUN'}],scans:{}},deployment:null,projectId:1});
  assert.equal(fix.find(s=>s.name==='DAST').status,'Needs fix');
  const live=text(html(h(cicd.LiveUrlCard,{status:{deployment:{status:'ACTIVE',liveUrl:null,liveUrlStatus:'pending',health:{status:'pending'}}}})));
  assert.match(live,/Live URL pending/);assert.match(live,/Health: pending/);
});

const alerts=[
  {id:1,rule:'k8s_pod_restart_loop',severity:'CRITICAL',status:'OPEN',source:'k8s',created_at:'2026-11-29T10:00:00Z',project_id:1,details:{namespace:'cs-p-1',pod:'app-1',container:'web',restarts:9,description:'Pod restarted 9 times'}},
  {id:2,rule:'failed_login_burst',severity:'HIGH',status:'ACKNOWLEDGED',source:'backend',created_at:'2026-11-29T09:00:00Z',details:{count:12,ip:'10.0.0.5'},note:'Checking the source IP'},
];
test('monitoring: Critical highlighted, details with timestamp and affected component, acknowledge / resolve and acknowledged state, related logs',()=>{
  const list=html(h(mon.AlertList,{alerts,selectedId:1,onOpen(){}}));
  assert.match(list,/class="card w-full text-left p-3 row-critical[^"]*" data-severity="CRITICAL"/);
  assert.doesNotMatch(list,/row-critical[^"]*" data-severity="HIGH"/);
  assert.match(text(list),/Pod restart loop/);assert.match(text(list),/Acknowledged/);
  const open=text(html(h(mon.AlertDetail,{alert:alerts[0],context:{execution:null,logs:{lines:[{ts:'2026-11-29T10:00:01Z',line:'Back-off restarting failed container',labels:{source:'k8s',namespace:'cs-p-1'}}]}},note:'',setNote(){},busy:false,onTransition(){}})));
  assert.match(open,/Description Pod restarted 9 times/);assert.match(open,/Affected component Pod cs-p-1\/app-1 \(container web\)/);
  assert.match(open,/Acknowledge/);assert.match(open,/Resolve/);assert.match(open,/Back-off restarting failed container/);
  const acked=html(h(mon.AlertDetail,{alert:alerts[1],context:null,note:'',setNote(){},busy:false,onTransition(){}}));
  assert.doesNotMatch(acked,/<button[^>]*>Acknowledge<\/button>/,'already acknowledged: no Acknowledge button');
  assert.match(text(acked),/Acknowledged/);assert.match(text(acked),/Checking the source IP/);
  assert.match(text(html(h(mon.MetricsPanel,{data:null}))),/Select one project/);
  const metrics=text(html(h(mon.MetricsPanel,{data:{status:'observed',clusterType:'AWS EKS',namespace:'p1',observedAt:'2026-11-29T10:00:00Z',metrics:{status:'observed',nodes:[{name:'ip-1',cpuPercent:40,memoryPercent:90}],pods:[{name:'app-1',cpuMillicores:12,memoryMiB:80}]},alerts:{prometheus:{status:'observed',project:[],cluster:[]}},events:{app:[]},logs:{source:'Loki'}}})));
  assert.match(metrics,/CPU · ip-1 40%/);assert.match(metrics,/Memory · ip-1 90%/);assert.match(metrics,/Prometheus: 0 firing for this project/);
});

const secret=(o)=>({namespace:'cs-p-1',name:'db-creds',type:'Opaque',source:'kubectl',keysCount:2,value:'••••••••',ageDays:40,lastChangedAt:'2026-10-20T00:00:00Z',rotation:{status:'OVERDUE',text:'Rotation overdue by 10 days'},expiry:{status:'EXPIRING_SOON',text:'Expires in 3 days'},policy:{rotationDays:30,expiresAt:'2026-12-02',inherited:false},
  usedBy:[{deployment:'app',via:'envFrom',container:'web'}],lastRotation:{at:'2026-11-20T00:00:00Z',by:'owner@example.test'},role:'owner',canEditPolicies:true,canRotate:true,rotateBlockedReason:null,...o});
test('secrets: masked values, rotation / expiry / injection per row; buttons follow the role and permissions the API returns',()=>{
  assert.deepEqual(sec.secretPermissions({role:'member',canEditPolicies:false,canRotate:false,canManageMembers:false}),{role:'member',canEditPolicies:false,canRotate:false,canManageMembers:false});
  assert.deepEqual(sec.secretPermissions(null),{role:null,canEditPolicies:false,canRotate:false,canManageMembers:false},'nothing is allowed until the API says so');
  const full=html(h(sec.SecretsTable,{data:{secrets:[secret(),secret({name:'tls-cert',type:'kubernetes.io/tls',canRotate:false,rotateBlockedReason:'TLS certificates are renewed by their issuer',policy:{rotationDays:90,inherited:true,fromType:'kubernetes.io/tls'},usedBy:[]})],namespace:'cs-p-1'},projectId:1,editing:null,setEditing(){},onSaved(){},onRotate(){}}));
  const t=text(full);
  assert.match(full,/aria-label="masked value"/);assert.match(t,/••••••••/);
  assert.match(t,/Rotation overdue by 10 days/);assert.match(t,/Expires in 3 days/);assert.match(t,/rotated by owner@example\.test/);
  assert.match(t,/app ?\/web: all keys as environment variables/);assert.match(t,/Not used by a deployment/);
  assert.match(t,/from type kubernetes\.io\/tls/);assert.match(t,/Rotate: TLS certificates are renewed by their issuer/);
  assert.equal((full.match(/>Rotate<\/button>/g)||[]).length,1,'Rotate only where the API allows it');
  const member=text(html(h(sec.SecretsTable,{data:{secrets:[secret({role:'member',canEditPolicies:false,canRotate:false,rotateBlockedReason:'Read-only access'})]},projectId:1,editing:null,setEditing(){},onSaved(){},onRotate(){}})));
  assert.doesNotMatch(member,/Edit policy|Set policy|Rotate/);assert.match(member,/View only/);
  const types=text(html(h(sec.TypePolicies,{secrets:[secret(),secret({name:'tls',type:'kubernetes.io/tls'})],typePolicies:[{type:'Opaque',rotationDays:45}],projectId:1,canEdit:false,onSaved(){}})));
  assert.match(types,/Opaque 1 45 days/);assert.match(types,/kubernetes\.io\/tls 1 No policy/);assert.doesNotMatch(types,/Save/,'read-only: no Save');
  const dialog=text(html(h(sec.RotateDialog,{secret:secret({externalSecret:{synced:true}}),projectId:1,onClose(){}})));
  assert.match(dialog,/Rotate db-creds\?/);assert.match(dialog,/AWS Secrets Manager/);assert.match(dialog,/used by app/);assert.match(dialog,/Rotate now/);
});

test('compliance: per-category pass rate (passed / assessed), unassessed categories say why instead of a percentage',()=>{
  const t=text(html(h(comp.CategoryBars,{title:'OWASP',rows:[{id:'A03:2021',name:'Injection',passed:3,failed:1,assessed:4,notAssessed:1,passRate:75},{id:'A04:2021',name:'Insecure Design',passed:0,failed:0,assessed:0,notAssessed:5,passRate:null,notAssessedReason:'No scanner in this pipeline can detect this category'}]})));
  assert.match(t,/A03:2021 Injection 75%/);assert.match(t,/3 passed, 1 failed of 4 assessed · 1 unassessed/);
  assert.match(t,/A04:2021 Insecure Design No assessed controls/);assert.match(t,/Unassessed: No scanner in this pipeline can detect this category/);
  assert.doesNotMatch(t,/Not assessed/,'never the bare jargon');
});

test('security score: one "How this is calculated" note with the formula and coverage',()=>{
  const t=text(html(h(ui.ScoreInfo,{score:{value:95,assessedSlots:3,totalSlots:10,partialCoverage:true,perProject:[{value:100},{value:90},{value:null}]}})));
  assert.match(t,/How this is calculated/);assert.match(t,/minus 25 per open Critical, 10 per High, 2 per Medium \(at most 20\)/);
  assert.match(t,/at least 75/);assert.match(t,/3\/10 scanner results complete \(partial/);assert.match(t,/Projects: 100, 90/);
});

test('monitoring: new real-event alerts have titles; affected component and event time come from the alert',()=>{
  for(const rule of ['pipeline_blocked','pipeline_needs_fix','hardcoded_secret','kyverno_admission_denied','cloudtrail_suspicious_api'])assert.ok(mon.RULE_TITLES[rule],rule);
  const t=text(html(h(mon.AlertDetail,{alert:{id:3,rule:'pipeline_blocked',severity:'HIGH',status:'OPEN',source:'backend',created_at:'2026-11-30T09:01:00Z',details:{component:'Pipeline run #40 of shop (Dependency)',eventAt:'2026-11-30T09:00:00Z',description:'Run #40 was blocked by the Dependency gate'}},context:{execution:null,logs:{lines:[]}},note:'',setNote(){},busy:false,onTransition(){}})));
  assert.match(t,/Pipeline blocked by a security gate/);assert.match(t,/Affected component Pipeline run #40 of shop \(Dependency\)/);assert.match(t,/Event time/);
});

test('secrets: Add secret dialog lists only the targets the API offers and states their encryption',()=>{
  const out=html(h(sec.AddSecretDialog,{projectId:1,create:{targets:['kubernetes'],encryption:{kubernetes:'Kubernetes Secret on Minikube: stored base64-encoded in etcd, not encrypted at rest; choose AWS Secrets Manager for encryption'}},onClose(){}}));
  const t=text(out);
  assert.match(t,/Add a secret/);assert.match(out,/type="password"/);assert.match(t,/not encrypted at rest/);
  assert.doesNotMatch(out,/<option value="aws-secrets-manager"/,'Secrets Manager not offered when the API does not allow it');
  const eks=html(h(sec.AddSecretDialog,{projectId:1,create:{targets:['kubernetes','aws-secrets-manager','both'],encryption:{'aws-secrets-manager':'AWS Secrets Manager: encrypted with KMS'}},onClose(){}}));
  assert.match(eks,/<option value="aws-secrets-manager" selected="">/);assert.match(text(eks),/encrypted with KMS/);
});

test('SAST: completed scan with 0 findings reads "Scan clean, no findings"; dates in local time',()=>{
  const sast=load('../src/pages/SASTResults.jsx');
  assert.equal(sast.sastEmptyText({lastScanStatus:'COMPLETED',lastScan:'2026-11-30T09:00:00Z'},0),'Scan clean, no findings.');
  assert.match(sast.sastEmptyText({lastScanStatus:'FAILED'},0),/failed/);
  assert.match(sast.sastEmptyText({},0),/Not scanned yet/);
  assert.equal(sast.sastEmptyText({lastScanStatus:'COMPLETED'},3),'No findings match the current filter.');
  assert.equal(sast.localTime('2026-11-30T09:00:00Z'),new Date('2026-11-30T09:00:00Z').toLocaleString(undefined,{dateStyle:'medium',timeStyle:'short'}));
  assert.equal(sast.localTime(null),null);
});

test('no AWS account ID reaches the screen: API strings are masked (ECR prefix, ARN, bare 12 digits); hosts and emails stay',()=>{
  const red=load('../src/lib/redact.js');
  const acct=['1','2','3','4','5','6','7','8','9','0','1','2'].join('');
  const data=red.maskDeep({image:`${acct}.dkr.ecr.ap-south-1.amazonaws.com/cloudsentinel/p-1-app:abc`,role:`arn:aws:iam::${acct}:role/x`,note:`account ${acct} must match`,url:'http://abc.elb.amazonaws.com',email:'a@b.test',n:123456789012,list:[`x ${acct}`]});
  assert.ok(!JSON.stringify({...data,n:0}).includes(acct));
  assert.equal(data.url,'http://abc.elb.amazonaws.com');assert.equal(data.email,'a@b.test');assert.equal(data.n,123456789012,'numbers are not strings: untouched');
  assert.match(data.image,/^<account>\.dkr\.ecr/);
});

test('kubernetes: EKS pods, load balancer pending, Kyverno results; Minikube fallback says it is not on EKS; plain status, no codes',()=>{
  const eks={status:'observed',cluster:'eks',clusterType:'AWS EKS',namespace:'p29',observedAt:'2026-11-29T10:00:00Z',counts:{pods:2,running:2,ready:1,desiredReplicas:2,readyReplicas:1},
    deployments:[{name:'p29-app',desired:2,ready:1,available:1}],pods:[{name:'p29-app-1',phase:'Running',ready:true,restarts:0,images:['ecr/p29:abc']},{name:'p29-app-2',phase:'Pending',ready:false,restarts:0,images:['ecr/p29:abc']}],
    services:[{name:'p29-app',type:'LoadBalancer',ports:[80],loadBalancer:'pending'}],issues:[],policies:{status:'observed',policies:[{name:'require-non-root',action:'Enforce',ready:true}],results:[{policy:'require-non-root',pass:3,fail:1,warn:0,error:0,failures:[{resource:'Pod/p29-app-2',message:'runAsNonRoot must be true'}]}],compliance:{score:75,pass:3,fail:1,warn:0,error:0,skip:0}}};
  const t=text(html(h(kube.EksPanel,{data:eks})));
  assert.match(t,/Cluster AWS EKS/);assert.match(t,/Load balancer Pending/);assert.match(t,/Pods ready 1\/2/);assert.match(t,/p29-app-2 Pending/);assert.match(t,/Kyverno score 75%/);
  const pol=text(html(h(kube.PolicyPanel,{data:eks.policies})));
  assert.match(pol,/Kubernetes compliance score 75%/);assert.match(pol,/runAsNonRoot must be true/);
  assert.match(text(html(h(kube.EksPanel,{data:{status:'not_deployed'}}))),/Not deployed/);
  assert.match(text(html(h(kube.KubernetesPanel,{data:{status:'not_connected',reason:'kubectl failed'}}))),/Not deployed to EKS/);
  assert.match(text(html(h(kube.PolicyPanel,{data:{status:'kyverno_not_installed'}}))),/Kyverno is not installed/);
  const e=text(html(h(elig.EligibilityStatus,{result:{decision:'PENDING_EVIDENCE',reasons:['EXECUTION_IDENTITY_MISSING']}})));
  assert.match(e,/Waiting for pipeline results/);assert.match(e,/Execution identity missing/);assert.doesNotMatch(e,/PENDING_EVIDENCE|EXECUTION_IDENTITY_MISSING/);
});

test('no SonarQube / ZAP wording and no fabricated "files scanned" anywhere in the app',()=>{
  const b=buildSync({entryPoints:[path.join(__dirname,'../src/App.jsx')],bundle:true,platform:'node',format:'cjs',jsx:'automatic',packages:'external',write:false,logLevel:'silent',minify:true,define:{'import.meta.env.VITE_API_BASE_URL':'"x"'},loader:{'.css':'empty'}});
  const code=b.outputFiles[0].text;
  assert.doesNotMatch(code,/SonarQube|Sonar metrics|OWASP ZAP|ZAP scan|\bZAP\b|sonarMetrics/);
  assert.doesNotMatch(code,/Files Scanned|\*1\.8/);
});
