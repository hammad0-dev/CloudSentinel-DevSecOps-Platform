'use strict';
// Explicit opt-in (ACCOUNT_DB_TEST=1). Runs the real routes/auth.js, bcrypt and migration 032 against a temporary
// PostgreSQL schema that is dropped afterwards; never touches the public tables.
process.env.APP_LOG_FILE = 'off';
process.env.APP_LOG_STDOUT = 'off';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '../.env') });

test('account settings against PostgreSQL: migration 032, profile, notifications and change password', { skip: process.env.ACCOUNT_DB_TEST !== '1' }, async (t) => {
  const { Pool } = require('pg');
  const base = require('../db');
  const schema = `account_test_${process.pid}_${Date.now()}`;
  const admin = await base.connect();
  let db;
  let server;
  try {
    await admin.query(`CREATE SCHEMA ${schema}`);
    db = new Pool({ ...base.options, password: base.options.password, connectionTimeoutMillis: 3000, options: `-c search_path=${schema}` });
    await db.query(fs.readFileSync(path.join(__dirname, '../../schema.sql'), 'utf8'));

    // Accounts that exist before the migration: one Google sign-up (it stored avatar_url), one email/password.
    await db.query("INSERT INTO users (id, full_name, email, password_hash, avatar_url) VALUES (900, 'Legacy Google', 'legacy.google@example.test', 'x', 'https://example.test/a.png'), (901, 'Legacy Password', 'legacy.password@example.test', 'x', NULL)");
    const migration = fs.readFileSync(path.join(__dirname, '../migrations/032_account_settings.sql'), 'utf8');
    await db.query(migration);
    await db.query(migration); // idempotent
    const legacy = (await db.query('SELECT id, auth_provider, password_login, notify_pipeline_status FROM users WHERE id IN (900, 901) ORDER BY id')).rows;
    assert.deepEqual(legacy, [
      { id: 900, auth_provider: 'google', password_login: false, notify_pipeline_status: true },
      { id: 901, auth_provider: null, password_login: true, notify_pipeline_status: true },
    ]);

    // Real route module with the isolated pool injected.
    const dbPath = require.resolve('../db');
    const cached = require.cache[dbPath].exports;
    require.cache[dbPath].exports = db;
    delete require.cache[require.resolve('../routes/auth')];
    const express = require('express');
    const app = express().use(express.json()).use('/api/auth', require('../routes/auth'));
    require.cache[dbPath].exports = cached;
    server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
    const url = `http://127.0.0.1:${server.address().port}/api/auth`;
    const post = (p, body, token) => fetch(url + p, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) });
    const patch = (p, body, token) => fetch(url + p, { method: 'PATCH', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: JSON.stringify(body) });
    const get = (p, token) => fetch(url + p, { headers: { Authorization: `Bearer ${token}` } });

    // Registration records the sign-in method.
    let r = await post('/register', { fullName: 'Ayesha Khan', email: 'ayesha.account@example.test', password: 'Start#Pass1' });
    assert.equal(r.status, 201);
    const { token, user } = await r.json();
    assert.equal(user.authProvider, 'password');
    assert.equal(user.passwordLogin, true);
    assert.equal(user.notifyPipelineStatus, true);

    await t.test('profile: saves name, job title, company, location and timezone; values persist', async () => {
      r = await patch('/profile', { fullName: '  Ayesha K. Khan ', jobTitle: 'Developer', company: 'COMSATS', location: 'Islamabad', timezone: 'asia/karachi' }, token);
      assert.equal(r.status, 200);
      const saved = (await r.json()).user;
      assert.equal(saved.fullName, 'Ayesha K. Khan');
      assert.equal(saved.timezone, 'Asia/Karachi', 'timezone stored in its canonical spelling');
      const me = (await (await get('/me', token)).json()).user;
      assert.deepEqual([me.fullName, me.jobTitle, me.company, me.location, me.timezone], ['Ayesha K. Khan', 'Developer', 'COMSATS', 'Islamabad', 'Asia/Karachi']);
      assert.equal(me.email, 'ayesha.account@example.test');
    });

    await t.test('profile: only sent fields change, empty optional fields are cleared, email cannot be changed', async () => {
      r = await patch('/profile', { jobTitle: '', email: 'hijack@example.test' }, token);
      const me = (await r.json()).user;
      assert.equal(me.jobTitle, null);
      assert.equal(me.company, 'COMSATS');
      assert.equal(me.email, 'ayesha.account@example.test');
    });

    await t.test('profile: invalid values are refused with the field that is wrong', async () => {
      for (const [body, field] of [[{ fullName: '  ' }, 'fullName'], [{ company: 'x'.repeat(101) }, 'company'], [{ timezone: 'Mars/Olympus_Mons' }, 'timezone'], [{ notifyPipelineStatus: 'no' }, 'notifyPipelineStatus'], [{ location: 5 }, 'location']]) {
        r = await patch('/profile', body, token);
        assert.equal(r.status, 400, JSON.stringify(body));
        assert.ok((await r.json()).fields[field], field);
      }
      assert.equal((await fetch(`${url}/profile`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: '{}' })).status, 401);
    });

    await t.test('notifications: the preference is saved and reported with the recipient', async () => {
      r = await patch('/profile', { notifyPipelineStatus: false }, token);
      assert.equal((await r.json()).user.notifyPipelineStatus, false);
      const info = await (await get('/notifications', token)).json();
      assert.equal(info.recipient, 'ayesha.account@example.test');
      assert.ok(['smtp', 'outbox'].includes(info.delivery));
      assert.equal(info.optional.find((o) => o.id === 'notifyPipelineStatus').enabled, false);
      assert.ok(info.always.some((a) => a.label === 'Password reset links'));
      assert.equal((await db.query('SELECT notify_pipeline_status FROM users WHERE email = $1', ['ayesha.account@example.test'])).rows[0].notify_pipeline_status, false);
    });

    await t.test('change password: wrong current, weak new and unchanged passwords are refused', async () => {
      assert.equal((await post('/change-password', { currentPassword: 'Start#Pass1', newPassword: 'Next#Pass2' })).status, 401, 'requires sign-in');
      r = await post('/change-password', { currentPassword: 'Wrong#Pass9', newPassword: 'Next#Pass2' }, token);
      assert.equal(r.status, 400, 'a wrong current password is 400, not 401, so the client does not log out');
      assert.equal((await r.json()).field, 'currentPassword');
      r = await post('/change-password', { currentPassword: 'Start#Pass1', newPassword: 'weakpass' }, token);
      assert.equal(r.status, 400);
      assert.deepEqual((await r.json()).problems, ['One uppercase letter (A-Z)', 'One number (0-9)', 'One special character']);
      r = await post('/change-password', { currentPassword: 'Start#Pass1', newPassword: 'Start#Pass1' }, token);
      assert.equal(r.status, 400);
      assert.match((await r.json()).error, /different/);
    });

    await t.test('change password: success; the old password stops working and the new one signs in', async () => {
      r = await post('/change-password', { currentPassword: 'Start#Pass1', newPassword: 'Next#Pass2' }, token);
      assert.equal(r.status, 200);
      assert.equal((await post('/login', { email: 'ayesha.account@example.test', password: 'Start#Pass1' })).status, 401);
      r = await post('/login', { email: 'ayesha.account@example.test', password: 'Next#Pass2' });
      assert.equal(r.status, 200);
      assert.equal((await r.json()).user.fullName, 'Ayesha K. Khan');
    });

    await t.test('change password: 5 wrong current passwords per 15 minutes, then 429', async () => {
      const reg = await (await post('/register', { fullName: 'Rate Limit', email: 'rate.limit@example.test', password: 'Start#Pass1' })).json();
      for (let i = 0; i < 5; i++) assert.equal((await post('/change-password', { currentPassword: `Wrong#Pass${i}`, newPassword: 'Next#Pass2' }, reg.token)).status, 400);
      r = await post('/change-password', { currentPassword: 'Start#Pass1', newPassword: 'Next#Pass2' }, reg.token);
      assert.equal(r.status, 429, 'blocked even with the right password until the window passes');
    });

    await t.test('register: the server refuses a password that breaks the rules', async () => {
      r = await post('/register', { fullName: 'Weak Pass', email: 'weak.pass@example.test', password: 'weakpass' });
      assert.equal(r.status, 400);
      const body = await r.json();
      assert.equal(body.field, 'password');
      assert.deepEqual(body.problems, ['One uppercase letter (A-Z)', 'One number (0-9)', 'One special character']);
      assert.equal((await db.query("SELECT count(*)::int AS n FROM users WHERE email = 'weak.pass@example.test'")).rows[0].n, 0, 'no account was created');
    });

    await t.test('reset password: weak passwords are refused and the token stays usable; a strong one works', async () => {
      const id = (await db.query("SELECT id FROM users WHERE email = 'ayesha.account@example.test'")).rows[0].id;
      await db.query("INSERT INTO password_resets (user_id, token, expires_at) VALUES ($1, 'fixture-reset-token', NOW() + interval '1 hour')", [id]);
      r = await post('/reset-password', { token: 'fixture-reset-token', password: 'short1' });
      assert.equal(r.status, 400);
      assert.ok((await r.json()).problems.includes('At least 8 characters'));
      assert.equal((await db.query("SELECT used FROM password_resets WHERE token = 'fixture-reset-token'")).rows[0].used, false);
      r = await post('/reset-password', { token: 'fixture-reset-token', password: 'Reset#Pass3' });
      assert.equal(r.status, 200);
      assert.equal((await post('/login', { email: 'ayesha.account@example.test', password: 'Next#Pass2' })).status, 401);
      assert.equal((await post('/login', { email: 'ayesha.account@example.test', password: 'Reset#Pass3' })).status, 200);
      assert.equal((await post('/reset-password', { token: 'fixture-reset-token', password: 'Again#Pass4' })).status, 400, 'a token works once');
    });

    await t.test('change password: a Google account without a password is told to use Forgot password', async () => {
      const jwt = require('jsonwebtoken');
      const googleToken = jwt.sign({ id: 900, email: 'legacy.google@example.test' }, process.env.JWT_SECRET);
      r = await post('/change-password', { currentPassword: 'anything', newPassword: 'Next#Pass2' }, googleToken);
      assert.equal(r.status, 409);
      assert.match((await r.json()).error, /Forgot password/);
      const me = (await (await get('/me', googleToken)).json()).user;
      assert.equal(me.authProvider, 'google');
      assert.equal(me.passwordLogin, false);
    });
  } finally {
    if (server) server.close();
    if (db) await db.end();
    await admin.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`).catch(() => {});
    admin.release();
    await base.end();
  }
});
