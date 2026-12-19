import bcrypt from "bcryptjs";
import express, { type NextFunction, type Request, type Response } from "express";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import { z } from "zod";
import { requireAuth, signToken, type AuthedRequest } from "./auth.js";
import type { Db } from "./db.js";
import { credentialsSchema, loginSchema, notePatchSchema, noteSchema } from "./schemas.js";

export interface AppOptions {
  db: Db;
  jwtSecret: string;
  /** Max auth attempts per IP per 15 minutes. */
  authRateLimit?: number;
  bcryptRounds?: number;
}

interface NoteRow {
  id: number;
  title: string;
  body: string;
  created_at: string;
  updated_at: string;
}

// A real hash of a random string, compared against when the email does not exist,
// so a login for an unknown email takes about as long as one with a wrong password.
const DUMMY_HASH = bcrypt.hashSync("not-a-real-password-" + Math.random(), 10);

function parse<T>(schema: z.ZodType<T>, data: unknown, res: Response): T | undefined {
  const result = schema.safeParse(data);
  if (!result.success) {
    res.status(400).json({
      error: "Validation failed",
      details: result.error.issues.map((i) => ({ path: i.path.join("."), message: i.message })),
    });
    return undefined;
  }
  return result.data;
}

export function createApp(opts: AppOptions) {
  const { db, jwtSecret } = opts;
  const rounds = opts.bcryptRounds ?? 12;
  const app = express();

  app.disable("x-powered-by");
  app.use(helmet());
  app.use(express.json({ limit: "20kb" }));

  const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: opts.authRateLimit ?? 20,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: { error: "Too many attempts, try again later" },
  });

  app.get("/health", (_req, res) => res.json({ status: "ok" }));

  app.post("/auth/register", authLimiter, async (req, res) => {
    const data = parse(credentialsSchema, req.body, res);
    if (!data) return;
    const exists = db.prepare("SELECT id FROM users WHERE email = ?").get(data.email);
    if (exists) return res.status(409).json({ error: "Email already registered" });
    const hash = await bcrypt.hash(data.password, rounds);
    const info = db
      .prepare("INSERT INTO users (email, password_hash) VALUES (?, ?)")
      .run(data.email, hash);
    res.status(201).json({ id: Number(info.lastInsertRowid), email: data.email });
  });

  app.post("/auth/login", authLimiter, async (req, res) => {
    const data = parse(loginSchema, req.body, res);
    if (!data) return;
    const user = db
      .prepare("SELECT id, password_hash FROM users WHERE email = ?")
      .get(data.email) as { id: number; password_hash: string } | undefined;
    const ok = await bcrypt.compare(data.password, user?.password_hash ?? DUMMY_HASH);
    // Same message for "no such user" and "wrong password" so emails can't be enumerated.
    if (!user || !ok) return res.status(401).json({ error: "Invalid email or password" });
    res.json({ token: signToken(user.id, jwtSecret), expiresIn: 900 });
  });

  const notes = express.Router();
  notes.use(requireAuth(jwtSecret));

  notes.get("/", (req: AuthedRequest, res) => {
    const rows = db
      .prepare(
        "SELECT id, title, body, created_at, updated_at FROM notes WHERE user_id = ? ORDER BY id DESC",
      )
      .all(req.userId!);
    res.json(rows);
  });

  notes.post("/", (req: AuthedRequest, res) => {
    const data = parse(noteSchema, req.body, res);
    if (!data) return;
    const info = db
      .prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)")
      .run(req.userId!, data.title, data.body);
    const row = findNote(Number(info.lastInsertRowid), req.userId!);
    res.status(201).json(row);
  });

  // Every lookup filters by user_id too, so one user can never read or change
  // another user's note by guessing its id (an IDOR bug). A note that belongs
  // to someone else gets the same 404 as one that doesn't exist.
  function findNote(id: number, userId: number): NoteRow | undefined {
    return db
      .prepare(
        "SELECT id, title, body, created_at, updated_at FROM notes WHERE id = ? AND user_id = ?",
      )
      .get(id, userId) as NoteRow | undefined;
  }

  function noteId(req: Request): number | undefined {
    const id = Number(req.params.id);
    return Number.isInteger(id) && id > 0 ? id : undefined;
  }

  notes.get("/:id", (req: AuthedRequest, res) => {
    const id = noteId(req);
    const row = id && findNote(id, req.userId!);
    if (!row) return res.status(404).json({ error: "Note not found" });
    res.json(row);
  });

  notes.patch("/:id", (req: AuthedRequest, res) => {
    const id = noteId(req);
    const existing = id && findNote(id, req.userId!);
    if (!existing) return res.status(404).json({ error: "Note not found" });
    const data = parse(notePatchSchema, req.body, res);
    if (!data) return;
    db.prepare(
      "UPDATE notes SET title = ?, body = ?, updated_at = datetime('now') WHERE id = ? AND user_id = ?",
    ).run(data.title ?? existing.title, data.body ?? existing.body, existing.id, req.userId!);
    res.json(findNote(existing.id, req.userId!));
  });

  notes.delete("/:id", (req: AuthedRequest, res) => {
    const id = noteId(req);
    if (!id) return res.status(404).json({ error: "Note not found" });
    const info = db.prepare("DELETE FROM notes WHERE id = ? AND user_id = ?").run(id, req.userId!);
    if (info.changes === 0) return res.status(404).json({ error: "Note not found" });
    res.status(204).end();
  });

  app.use("/notes", notes);

  app.use((_req, res) => res.status(404).json({ error: "Not found" }));

  // Never send stack traces to the client.
  app.use((err: Error & { status?: number; type?: string }, _req: Request, res: Response, _next: NextFunction) => {
    if (err.type === "entity.parse.failed") return res.status(400).json({ error: "Invalid JSON" });
    if (err.type === "entity.too.large") return res.status(413).json({ error: "Body too large" });
    console.error(err);
    res.status(500).json({ error: "Internal server error" });
  });

  return app;
}
