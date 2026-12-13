// Quick manual check: `npm run dbtest`
// Uses the same MYSQL_* settings as the server (see db.js / .env.example).
import { db, dbConfig } from "../db.js";

try {
  const [rows] = await db.query("SELECT DATABASE() AS db, NOW() AS time_now");
  console.log(`Connected successfully to ${dbConfig.host}:${dbConfig.port}`);
  console.table(rows);
} catch (err) {
  console.error("Database connection failed:");
  console.error(err.message);
  process.exitCode = 1;
} finally {
  await db.end();
}
