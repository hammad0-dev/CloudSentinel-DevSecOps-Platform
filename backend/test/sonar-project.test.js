const { test } = require('node:test');
const assert = require('node:assert/strict');
const { ensureSonarProject } = require('../services/sonarProject');
process.env.SONAR_HOST = 'https://sonarcloud.io';
process.env.SONAR_ORGANIZATION = 'example';
process.env.SONAR_PROJECT_KEYS = '{}';
test('creates a missing public project with the generated key', async () => {
  let created;
  const key = await ensureSonarProject({id:6,name:'repo',is_private:false}, {
    get: async () => { throw {response:{status:404}}; },
    post: async (_,body) => { created = new URLSearchParams(body); },
  });
  assert.equal(key,'example_cloudsentinel_6');
  assert.equal(created.get('project'), key);
  assert.equal(created.get('visibility'),'public');
});
test('reuses an existing project without creating another', async () => {
  await ensureSonarProject({id:6,is_private:false}, {
    get: async () => ({data:{component:{organization:'example',visibility:'public'}}}),
    post: async () => assert.fail('must not create'),
  });
});
test('does not upload private repositories to public projects', async () => {
  await assert.rejects(ensureSonarProject({id:6,is_private:true}, {
    get: async () => ({data:{component:{organization:'example',visibility:'public'}}}),
  }), /Private repository/);
});
test('reports missing creation permissions clearly', async () => {
  await assert.rejects(ensureSonarProject({id:6,is_private:true}, {
    get: async () => {throw {response:{status:404}};},
    post: async () => {throw {response:{status:403}};},
  }), /Create Projects/);
});
