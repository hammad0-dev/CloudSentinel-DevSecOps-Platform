const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { createRequire } = require('node:module');
const { removeFailedDastDeployment } = require('../services/deployment');
const identity = { safeAppName: 'demo', imageTag: 'demo:run-50', stagingUrl: 'http://staging.test' };

function cleanupHarness({ newer = false, image = identity.imageTag, deleteFails = false } = {}) {
  const commands = [], queries = [];
  return { commands, queries, options: {
    pool: { async query(sql) { queries.push(sql); return { rows: [{pipeline_execution_id: newer ? 51 : 50, image_tag: identity.imageTag}] }; } },
    async runCmd(label, cmd, args) {
      commands.push({label,args});
      if (label === 'verify cleanup namespace') return JSON.stringify({metadata:{name:'cloudsentinel-p-20',labels:{'app.kubernetes.io/managed-by':'cloudsentinel','cloudsentinel.io/project-id':'20'}}});
      if (label === 'verify cleanup deployment') return JSON.stringify({spec:{template:{spec:{containers:[{name:'demo',image}]}}}});
      if (deleteFails) throw Error('cluster unreachable');
      return '';
    }
  }};
}
test('deletes only execution-owned Deployment and Service and records removal', async () => {
  const h = cleanupHarness();
  await removeFailedDastDeployment(20, 7, 50, identity, h.options);
  assert.deepEqual(h.commands.at(-1).args, ['delete','deployment/demo','service/demo','--namespace','cloudsentinel-p-20','--ignore-not-found','--wait=true','--timeout=60s']);
  assert.match(h.queries.at(-1), /status='REMOVED'/);
});
for (const scenario of [{newer:true}, {image:'demo:new-run'}]) test(`refuses newer deployment ${JSON.stringify(scenario)}`, async () => {
  const h=cleanupHarness(scenario);
  await assert.rejects(removeFailedDastDeployment(20,7,50,identity,h.options));
  assert.ok(!h.commands.some(c=>c.args[0]==='delete'));
});
test('failed deletion does not record successful removal', async () => {
  const h=cleanupHarness({deleteFails:true});
  await assert.rejects(removeFailedDastDeployment(20,7,50,identity,h.options), /cluster unreachable/);
  assert.equal(h.queries.length,1);
});

function pipeline({fail=true,cleanupFails=false}={}) {
  const file=require.resolve('../services/orchestrator'), local=createRequire(file), queries=[], calls=[];
  let attempts=0;
  const pool={async query(sql,args){queries.push({sql,args});if(sql.includes('FROM scan_history sh'))return {rows:[Object.fromEntries(['critical','high','medium','low','total_issues','persisted_total','distinct_total','security_critical','security_high','hotspots_pending','unknown_types','persisted_critical','persisted_high','persisted_medium','persisted_low'].map(k=>[k,0]))]};if(sql.startsWith('SELECT critical'))return {rows:[{critical:0}]};return {rows:[]};}};
  const stubs={ '../db':pool, axios:{async post(url){if(url.includes('/dast/')){attempts++;if(fail)throw Error('ZAP unavailable');}return {data:{}};}}, jsonwebtoken:{sign(){return 'test';}}, './pipelineProvenance':{enabled(){return false;}}, './activeDastCommissioning':{selection(){return null;}}, './commissioningFixtureStage':{has(){return false;}}, './activeOperatorEnrollment':{scopeFor(){return null;}}, './deploymentEligibility':{async record(){}}, './deployment':{async deployProject(){return identity;},async removeFailedDastDeployment(...args){calls.push(args);if(cleanupFails)throw Error('cleanup unavailable');}} };
  const module={exports:{}};
  vm.runInNewContext(fs.readFileSync(file,'utf8'),{module,require:id=>Object.hasOwn(stubs,id)?stubs[id]:local(id),process:{env:{DAST_ACTIVE_ENABLED:'false'}},console:{log(){},warn(){},error(){}},setTimeout(fn){fn();}});
  return {run:()=>module.exports.runPipeline(50,20,7),queries,calls,attempts:()=>attempts};
}
test('terminal DAST error retries twice then removes staging and reports failure',async()=>{
  const h=pipeline();await h.run();assert.equal(h.attempts(),2);assert.equal(h.calls.length,1);assert.equal(h.calls[0][2],50);assert.ok(h.queries.some(q=>q.sql.includes("status = 'ERROR'")&&q.args[0].includes('Service removed')));
});
test('successful DAST leaves staging running',async()=>{const h=pipeline({fail:false});await h.run();assert.equal(h.calls.length,0);assert.ok(h.queries.some(q=>q.sql.includes("status = 'COMPLETED'")));});
test('cleanup error remains visible alongside original DAST failure',async()=>{const h=pipeline({cleanupFails:true});await h.run();assert.ok(h.queries.some(q=>q.sql.includes("status = 'ERROR'")&&q.args[0].includes('ZAP unavailable')&&q.args[0].includes('cleanup unavailable')));});
