"use strict";
const fs=require("fs/promises");
const path=require("path");
const os=require("os");
const crypto=require("crypto");
const IMAGE="nginx:1.27.5-alpine@sha256:62223d644fa234c3a1cc785ee14242ec47a77364226f1c811d2f669f96dc2ac8";
const ID=/^[a-f0-9]{12,64}$/i;
function fail(code,msg){const e=new Error(msg);e.code=code;throw e;}
function validate(o={}){if(!/^[a-z0-9.-]+$/i.test(String(o.host||""))||!Number.isInteger(o.port)||o.port<1||o.port>65535)fail("INVALID_CONFIG","invalid fixture host/port");if(!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(String(o.unauthorizedIp||"")))fail("INVALID_CONFIG","invalid unauthorized IP");return {host:String(o.host).toLowerCase(),port:o.port,unauthorizedHost:String(o.unauthorizedHost||"unauthorized.test"),unauthorizedIp:o.unauthorizedIp,metadataIp:"169.254.169.254",unauthorizedPort:Number(o.unauthorizedPort||portPlus(o.port))};}
function portPlus(p){return p===65535?1:p+1;}
function nginxConfig(o){const t=validate(o);return [
"worker_processes 1;","events { worker_connections 32; }","http {","  server {","    listen "+t.port+";","    location = /health { return 200 'ok'; }","    location = /redirect/same { return 302 http://"+t.host+":"+t.port+"/health; }","    location = /redirect/host { return 302 http://"+t.unauthorizedHost+":"+t.port+"/health; }","    location = /redirect/ip { return 302 http://"+t.unauthorizedIp+":"+t.port+"/health; }","    location = /redirect/port { return 302 http://"+t.host+":"+t.unauthorizedPort+"/health; }","    location = /redirect/metadata { return 302 http://"+t.metadataIp+"/; }","  }","}",""
].join("\n");}
function stage(o){const t=validate(o);const bytes=nginxConfig(t);const digest="sha256:"+crypto.createHash("sha256").update(bytes).digest("hex");return Object.freeze({target:t,bytes,digest,containerPath:"/etc/nginx/nginx.conf",mount:{readOnly:true},ownership:{owned:true,scanId:String(o.scanId)}});}
async function stageOwned(o) {
  const base=path.resolve(String(o && o.baseDir || os.tmpdir()));
  const t=validate(o);
  const bytes=nginxConfig(t);
  const digest="sha256:"+crypto.createHash("sha256").update(bytes).digest("hex");
  const directory=await fs.mkdtemp(path.join(base,"cloudsentinel-nginx-"+String(o.scanId)+"-"));
  try {
    await fs.chmod(directory,0o700);
    const filePath=path.join(directory,"nginx.conf");
    await fs.writeFile(filePath,bytes,{encoding:"utf8",flag:"wx",mode:0o600});
    await fs.chmod(filePath,0o600);
    const artifact=Object.freeze({scanId:String(o.scanId),directory,filePath,bytes,digest,containerPath:"/etc/nginx/nginx.conf",mount:"type=bind,src="+filePath+",dst=/etc/nginx/nginx.conf,readonly",ownership:{owned:true,scanId:String(o.scanId)}});
    return artifact;
  } catch(e) { await fs.rm(directory,{recursive:true,force:true}); throw e; }
}
async function verifyArtifact(a) {
  if (!a || a.ownership?.owned!==true || !path.isAbsolute(a.filePath) || !path.isAbsolute(a.directory) || !a.filePath.startsWith(a.directory+path.sep)) fail("ARTIFACT_INVALID","invalid owned fixture artifact");
  const st=await fs.lstat(a.filePath); if (!st.isFile() || st.isSymbolicLink()) fail("ARTIFACT_INVALID","fixture artifact must be a regular file");
  const bytes=await fs.readFile(a.filePath,"utf8"); const d="sha256:"+crypto.createHash("sha256").update(bytes).digest("hex");
  if (bytes!==a.bytes || d!==a.digest) fail("ARTIFACT_TAMPERED","fixture artifact digest mismatch");
  return a;
}
async function cleanupArtifact(a) {
  if (!a?.ownership?.owned || !a.directory || !a.filePath) fail("CLEANUP_UNOWNED","refusing unowned fixture artifact");
  await fs.rm(a.directory,{recursive:true,force:true});
  return {cleaned:true,residual:[]};
}
async function provision(adapter,o){if(!adapter||typeof adapter.run!=="function")fail("INVALID_ADAPTER","adapter required");const s=await stageOwned(o),owner="cloudsentinel-"+String(o.scanId);await verifyArtifact(s); const args=["run","-d","--name","cs-fixture-"+o.scanId,"--network",String(o.networkId),"--label","cloudsentinel.owner="+owner,"--label","cloudsentinel.role=fixture","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges:true","--mount","type=bind,src="+String(o.filePath||"STAGED_POLICY"),"dst="+s.containerPath+",readonly",IMAGE,"nginx","-g","daemon off;"];const r=await adapter.run(args);const id=r.objectId||String(r.stdout||"").trim();if(!ID.test(id))fail("IDENTITY_MISSING","fixture container ID missing");if(typeof adapter.inspect!=="function")fail("INSPECT_REQUIRED","adapter.inspect required");const obs=await adapter.inspect([id],"container");const n=obs.normalized||obs;if(n.objectId!==id||n.imageDigest!==IMAGE||n.labels?.["cloudsentinel.owner"]!==owner||n.labels?.["cloudsentinel.role"]!=="fixture")fail("IDENTITY_MISMATCH","fixture identity evidence mismatch");return {id,staged:s,owner,networkId:String(o.networkId)};}
async function cleanup(adapter,r){if(!r)return {cleaned:true,residual:[]};const cur=await adapter.inspect([r.id],"container").catch(e=>{if(e.code==="MISSING_RESOURCE")return null;throw e;});if(!cur)return {cleaned:true,residual:[]};const n=cur.normalized||cur;if(n.objectId!==r.id||n.labels?.["cloudsentinel.owner"]!==r.owner||n.labels?.["cloudsentinel.role"]!=="fixture")fail("OWNERSHIP_MISMATCH","refusing unowned cleanup");const residual=[];for(const a of [["stop",r.id],["rm",r.id]]){try{await adapter.run(a);}catch(e){residual.push({id:r.id,operation:a[0],error:e.code||e.message});}}if (!residual.length && r.staged) { try { await cleanupArtifact(r.staged); } catch (e) { residual.push({type:"policy",error:e.code||e.message}); } } return {cleaned:residual.length===0,residual};}
module.exports={IMAGE,validate,nginxConfig,stage,stageOwned,verifyArtifact,cleanupArtifact,provision,cleanup};