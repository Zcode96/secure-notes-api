import { createApp } from "./app.js";
import { openDb } from "./db.js";

const secret = process.env.JWT_SECRET;
if (!secret || secret.length < 32) {
  console.error("Set JWT_SECRET to a random string of at least 32 characters (see .env.example).");
  process.exit(1);
}

const db = openDb(process.env.DB_FILE ?? "notes.db");
const port = Number(process.env.PORT ?? 3000);

createApp({ db, jwtSecret: secret }).listen(port, () => {
  console.log(`secure-notes-api listening on http://localhost:${port}`);
});
