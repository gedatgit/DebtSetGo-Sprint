import mysql from "mysql2/promise";
import "dotenv/config";

// Single source of truth for DB settings (also used by scripts/dbtest.js).
export const dbConfig = {
  host: process.env.MYSQL_HOST || "mysql",
  port: Number(process.env.MYSQL_PORT) || 3306,
  user: process.env.MYSQL_USER || "debtuser",
  password: process.env.MYSQL_PASSWORD,
  database: process.env.MYSQL_DB || "debtsetgo",
  // Set MYSQL_SSL=true for managed databases (e.g. AWS RDS)
  ...(process.env.MYSQL_SSL === "true" ? { ssl: { rejectUnauthorized: false } } : {}),
};

// createPool does not open a connection; connections are made lazily on first query.
export const db = mysql.createPool({
  ...dbConfig,
  waitForConnections: true,
  connectionLimit: 10,
});

/**
 * Actually talk to MySQL. Retries because on `docker compose up` the server
 * can start before MySQL is ready to accept connections.
 */
export async function checkDbConnection({ retries = 10, delayMs = 3000 } = {}) {
  for (let attempt = 1; ; attempt++) {
    try {
      const [rows] = await db.query("SELECT DATABASE() AS db");
      console.log(`Connected to MySQL (${dbConfig.host}:${dbConfig.port}/${rows[0].db})`);
      return;
    } catch (err) {
      if (attempt >= retries) {
        throw new Error(`Could not connect to MySQL after ${attempt} attempts: ${err.message}`);
      }
      console.warn(`MySQL not ready (attempt ${attempt}/${retries}): ${err.code || err.message}. Retrying...`);
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
}
