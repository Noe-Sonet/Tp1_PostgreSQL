const { Pool } = require('pg');
require('dotenv').config();

const pool = new Pool({
  user: process.env.PGUSER || process.env.DB_USER || 'postgres',
  host: process.env.PGHOST || process.env.DB_HOST || 'localhost',
  database: process.env.PGDATABASE || process.env.DB_NAME || 'postgres',
  password: process.env.PGPASSWORD || process.env.DB_PASSWORD || '',
  port: parseInt(process.env.PGPORT || process.env.DB_PORT || '5432', 10),
});

pool.on('connect', () => {
  console.log('✅ Connecté à PostgreSQL');
});
pool.on('error', (err) => {
  console.error('❌ Erreur PostgreSQL:', err);
});

module.exports = pool;

