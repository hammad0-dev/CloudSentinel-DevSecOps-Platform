// Deployment steps on the Cloud page (AutoDeployPanel) and the CI/CD page (LiveUrlCard): Plan -> Checks -> Apply ->
// Platform install -> Deploy the app -> Waiting for load balancer, current step marked. Static render (no browser).
const test=require('node:test'),assert=require('node:assert/strict'),path=require('node:path');
const {buildSync}=require('esbuild'),Module=require('node:module'),React=require('react'),{renderToStaticMarkup}=require('react-dom/server');
const load=(file,name)=>{const b=buildSync({entryPoints:[path.join(__dirname,file)],bundle:true,platform:'node',format:'cjs',jsx:'automatic',packages:'external',write:false,logLevel:'silent',define:{'import.meta.env.VITE_API_BASE_URL':'"http://localhost:3000/api"'}});const m=new Module(path.join(__dirname,name),module);m.filename=path.join(__dirname,name);m.paths=module.paths;m._compile(b.outputFiles[0].text,m.filename);return m.exports;};
const DeployProgress=load('../src/components/DeployProgress.jsx','dp.cjs').default;
const {LiveUrlCard}=load('../src/pages/CICDPipeline.jsx','cicd-dp.cjs');
const step=(key,state)=>({key,state});
const creating={enabled:true,deployment:{status:'DEPLOYING',sharedEnv:'creating'},sharedEnvironment:{status:'creating',state:'CREATING',phase:'platform'},
  progress:{current:'platform',failed:false,steps:[step('plan','done'),step('checks','done'),step('apply','done'),step('platform','current'),step('deploy','pending'),step('load_balancer','pending')]}};

test('the progress list shows every step, the current one marked',()=>{
 const html=renderToStaticMarkup(React.createElement(DeployProgress,{status:creating}));
 assert.match(html,/Now: Platform install \(step 4 of 6\)/);
 for(const label of ['Plan','Checks \\(Trivy, plan policy, cost cap\\)','Apply','Platform install','Deploy the app','Waiting for load balancer']) assert.match(html,new RegExp(`<span>${label}</span>`));
 assert.equal((html.match(/aria-current="step"/g)||[]).length,1);
 assert.match(html,/aria-current="step"[^>]*><svg[^]*?<span>Platform install<\/span>/);
});
test('a failed step shows where it stopped and the reason (sign-in, unreachable cluster)',()=>{
 const html=renderToStaticMarkup(React.createElement(DeployProgress,{status:{progress:{failed:true,detail:'the shared EKS cluster exists but its API does not answer from this machine: your public IP has probably changed.',steps:[step('plan','failed'),step('checks','pending'),step('apply','pending'),step('platform','pending'),step('deploy','pending'),step('load_balancer','pending')]}}}));
 assert.match(html,/Stopped at: Plan/); assert.match(html,/role="alert"/); assert.match(html,/public IP has probably changed/);
});
test('nothing is rendered without progress',()=>{
 assert.equal(renderToStaticMarkup(React.createElement(DeployProgress,{status:{enabled:true,progress:null}})),'');
});
test('CI/CD live URL card includes the steps while the deployment is being created',()=>{
 const html=renderToStaticMarkup(React.createElement(require('react-router-dom').MemoryRouter,null,React.createElement(LiveUrlCard,{status:creating})));
 assert.match(html,/Live URL/); assert.match(html,/data-testid="deploy-progress"/); assert.match(html,/Now: Platform install/);
 const hidden=renderToStaticMarkup(React.createElement(require('react-router-dom').MemoryRouter,null,React.createElement(LiveUrlCard,{status:{hidden:true}})));
 assert.doesNotMatch(hidden,/deploy-progress/);
});
