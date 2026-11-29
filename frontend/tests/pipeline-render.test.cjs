// CI/CD page: the visible flow has no Deploy stage, NEEDS FIX shows file, line, error, hint and the push-again
// instruction, and the files used are labelled existing / generated. Static render (no browser, no backend).
const test=require('node:test'),assert=require('node:assert/strict'),path=require('node:path');
const {buildSync}=require('esbuild'),Module=require('node:module'),React=require('react'),{renderToStaticMarkup}=require('react-dom/server');
const b=buildSync({entryPoints:[path.join(__dirname,'../src/pages/CICDPipeline.jsx')],bundle:true,platform:'node',format:'cjs',jsx:'automatic',packages:'external',write:false,logLevel:'silent',define:{'import.meta.env.VITE_API_BASE_URL':'"http://localhost:3000/api"'}});
const m=new Module(path.join(__dirname,'cicd.cjs'),module);m.filename=path.join(__dirname,'cicd.cjs');m.paths=module.paths;m._compile(b.outputFiles[0].text,m.filename);
const {NeedsFixPanel,FileSources}=m.exports;
const utils=(()=>{const u=buildSync({entryPoints:[path.join(__dirname,'../src/utils/pipelineStages.js')],bundle:true,platform:'node',format:'cjs',write:false});const x=new Module('ps',module);x._compile(u.outputFiles[0].text,'ps');return x.exports;})();

test('the page shows SAST -> Dependency -> IaC -> DAST -> Promote and no Deploy stage',()=>{
 const html=renderToStaticMarkup(React.createElement(require('react-router-dom').MemoryRouter,null,React.createElement(m.exports.default)));
 assert.match(html,/SAST → Dependency → IaC → DAST → Promote/);
 assert.doesNotMatch(html,/>Deploy</); assert.doesNotMatch(html,/Deploy \(K8s\)/);
});
test('NEEDS FIX panel: every problem with file and line, the exact error, how to fix it, and push again',()=>{
 const view=utils.needsFixView({status:'NEEDS_FIX',failure_reason:'Needs fix: 2 problems',needs_fix:{problems:[{file:'Dockerfile',line:1,error:'unknown instruction: FORM (did you mean FROM?)',hint:'"FORM" is not a Dockerfile instruction.'},{file:'k8s/deployment.yaml',line:17,error:"yaml: line 17: did not find expected '-' indicator",hint:'Check the indentation.'}]}});
 const html=renderToStaticMarkup(React.createElement(NeedsFixPanel,{view}));
 assert.match(html,/role="alert"/); assert.match(html,/NEEDS FIX/);
 assert.match(html,/Dockerfile line 1<\/span>: <span class="text-red-300">unknown instruction: FORM \(did you mean FROM\?\)/);
 assert.match(html,/How to fix: &quot;FORM&quot; is not a Dockerfile instruction\./);
 assert.match(html,/k8s\/deployment\.yaml line 17/);
 assert.match(html,/Fix the file and push again\./);
 assert.equal(renderToStaticMarkup(React.createElement(NeedsFixPanel,{view:null})),'');
});
test('files used: existing (your file) vs generated',()=>{
 const html=renderToStaticMarkup(React.createElement(FileSources,{rows:utils.fileSourcesView({file_sources:{dockerfile:'existing',manifests:'generated',terraform:'none'}},null)}));
 assert.match(html,/Dockerfile: existing \(your file\)/); assert.match(html,/Kubernetes manifests: generated/); assert.match(html,/Terraform: none/);
});
