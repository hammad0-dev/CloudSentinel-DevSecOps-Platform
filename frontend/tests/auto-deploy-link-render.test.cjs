// Signed-link confirmation dialog on the Cloud page: idle, refused (every known reason, red, Close only), success,
// and the link's project loaded behind the dialog. Static render (no browser, no backend).
const test=require('node:test'),assert=require('node:assert/strict'),path=require('node:path');
const {buildSync}=require('esbuild'),Module=require('node:module'),React=require('react'),{renderToStaticMarkup}=require('react-dom/server');
function load(file,name){const b=buildSync({entryPoints:[path.join(__dirname,file)],bundle:true,platform:'node',format:'cjs',jsx:'automatic',packages:'external',write:false,logLevel:'silent',define:{'import.meta.env.VITE_API_BASE_URL':'"http://localhost:3000/api"'}});const m=new Module(path.join(__dirname,name),module);m.filename=path.join(__dirname,name);m.paths=module.paths;m._compile(b.outputFiles[0].text,m.filename);return m.exports;}
const panel=load('../src/components/AutoDeployPanel.jsx','link-panel.cjs');
const utils=load('../src/utils/autoDeploy.js','link-utils.cjs');
const link={token:'t',action:'confirm',projectId:29,expiresAt:'2026-11-30T00:00:00Z'};
const render=props=>renderToStaticMarkup(React.createElement(panel.LinkDialog,{link,busy:false,onConfirm(){},onClose(){},...props}));
const refused=(status,body)=>render({result:{ok:false,message:utils.linkRefusal(status,body)}});
const alertOf=html=>/<p role="alert" class="text-red-400">([^<]*)<\/p>/.exec(html)?.[1];

test('before use: Cancel and Confirm, no error',()=>{const h=render({result:null});assert.match(h,/Confirm the architecture of project #29/);assert.match(h,/Confirm and deploy/);assert.match(h,/Cancel/);assert.doesNotMatch(h,/role="alert"/);});

for(const [name,status,body,expected] of [
  ['shared environment not running',409,{error:'shared EKS environment not running',code:'SHARED_ENV_DOWN'},/shared deployment environment is not running.*waits until the environment is up/],
  ['latest run not eligible',409,{error:'Cannot confirm: the latest pipeline run (#130) ended with FAILED',code:'RUN_NOT_ELIGIBLE'},/latest pipeline run of this project is not eligible/],
  ['link already used or expired',410,{error:'This link was already used',code:'LINK_UNUSABLE'},/already used or has expired/],
  ['cost cap',409,{error:'INFRA_MAX_HOURLY_COST is invalid; automatic deployment is refused',code:'COST_CAP'},/refused by the cost cap/],
  ['not the project owner',403,{error:'This link belongs to another user',code:'NOT_OWNER'},/Only the owner of this project/],
  ['any other refusal shows the server message',409,{error:'This project already has a deployment (ACTIVE); destroy it first'},/already has a deployment \(ACTIVE\)/],
]) test(`refused (${name}): red plain-language error, dialog stays open with Close only`,()=>{
  const h=refused(status,body);
  assert.match(alertOf(h)||'',expected);
  assert.match(h,/role="dialog"/);assert.match(h,/>Close<\/button>/);
  assert.doesNotMatch(h,/Confirm and deploy|>Cancel<|Deployment started/);
});

test('success: "Deployment started" with Close',()=>{const h=render({result:{ok:true}});assert.match(h,/role="status"[^>]*>Deployment started</);assert.match(h,/>Close<\/button>/);assert.doesNotMatch(h,/role="alert"|Confirm and deploy/);});

test('the link project (29) is selected from the link URL when it is one of the user\'s projects; another user\'s id is ignored',()=>{
  const sel=load('../src/lib/projectSelection.js','link-selection.cjs');
  const mine=[{id:12,name:'A'},{id:29,name:'B'}];
  assert.equal(sel.resolveSelection({projects:mine,fromUrl:'29',stored:'12',allowAll:false}),'29');
  assert.equal(sel.resolveSelection({projects:mine,fromUrl:'31',stored:'',allowAll:false}),'12','an id outside the user\'s own list is never used');
  const old=global.window;global.window={location:{search:'?project=29&link=ad1.x',pathname:'/cloud',href:'http://x/cloud?project=29&link=ad1.x'},history:{replaceState(){}}};
  try{
    const page=load('../src/pages/CloudDeployment.jsx','link-cloud.cjs');
    const h=renderToStaticMarkup(React.createElement(require('react-router-dom').MemoryRouter,null,React.createElement(page.default)));
    assert.doesNotMatch(h,/Select a project to read/);
    assert.match(h,/Loading your projects/);
  }finally{global.window=old;}
});
