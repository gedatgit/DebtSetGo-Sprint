// Starts the server: checks the database connection, then listens (the app itself is in app.js).
import "dotenv/config";
import { createApp } from "./app.js";
import { checkDbConnection } from "./db.js";

if (!process.env.JWT_SECRET) {
  console.error("JWT_SECRET is not set. Copy server/.env.example to server/.env and fill it in.");
  process.exit(1);
}

const PORT = process.env.PORT || 8080;

try {
  await checkDbConnection();
} catch (err) {
  console.error(err.message);
  process.exit(1);
}

createApp().listen(PORT, () => {
  console.log("Server running on port", PORT);
});
