'use strict';
const express = require('express');
const { Pool } = require('pg');

const pool = new Pool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 5432),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
});
const app = express();

app.get('/health', (_req, res) => res.json({ status: 'ok' }));
app.get('/items', async (_req, res) => {
  try {
    const { rows } = await pool.query('SELECT $1::text AS name', ['first']);
    res.json(rows);
  } catch {
    res.status(500).json({ error: 'database unavailable' });
  }
});

app.listen(process.env.PORT || 3000, () => console.log('backend listening'));
