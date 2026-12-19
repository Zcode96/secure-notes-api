import request from "supertest";
import jwt from "jsonwebtoken";
import { beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/app.js";
import { openDb } from "../src/db.js";

const SECRET = "test-secret-that-is-long-enough-for-hs256-0123456789";
const PASSWORD = "Str0ngPassword!";

let app: ReturnType<typeof createApp>;

beforeEach(() => {
  app = createApp({ db: openDb(":memory:"), jwtSecret: SECRET, bcryptRounds: 4, authRateLimit: 1000 });
});

async function registerAndLogin(email: string) {
  await request(app).post("/auth/register").send({ email, password: PASSWORD }).expect(201);
  const res = await request(app).post("/auth/login").send({ email, password: PASSWORD }).expect(200);
  return res.body.token as string;
}

describe("auth", () => {
  it("registers and logs in, never returning the password hash", async () => {
    const reg = await request(app)
      .post("/auth/register")
      .send({ email: "Ana@Example.com", password: PASSWORD })
      .expect(201);
    expect(reg.body).toEqual({ id: 1, email: "ana@example.com" });
    const login = await request(app)
      .post("/auth/login")
      .send({ email: "ana@example.com", password: PASSWORD })
      .expect(200);
    expect(typeof login.body.token).toBe("string");
  });

  it("rejects weak passwords", async () => {
    const res = await request(app)
      .post("/auth/register")
      .send({ email: "a@b.com", password: "short" })
      .expect(400);
    expect(res.body.error).toBe("Validation failed");
  });

  it("rejects duplicate emails", async () => {
    await request(app).post("/auth/register").send({ email: "a@b.com", password: PASSWORD }).expect(201);
    await request(app).post("/auth/register").send({ email: "a@b.com", password: PASSWORD }).expect(409);
  });

  it("gives the same error for unknown email and wrong password", async () => {
    await request(app).post("/auth/register").send({ email: "a@b.com", password: PASSWORD });
    const wrong = await request(app).post("/auth/login").send({ email: "a@b.com", password: "Nope12345678" });
    const unknown = await request(app).post("/auth/login").send({ email: "x@b.com", password: PASSWORD });
    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body).toEqual(unknown.body);
  });

  it("rate limits login attempts", async () => {
    const limited = createApp({ db: openDb(":memory:"), jwtSecret: SECRET, bcryptRounds: 4, authRateLimit: 3 });
    for (let i = 0; i < 3; i++) {
      await request(limited).post("/auth/login").send({ email: "a@b.com", password: "x" }).expect(401);
    }
    await request(limited).post("/auth/login").send({ email: "a@b.com", password: "x" }).expect(429);
  });
});

describe("notes", () => {
  it("requires a token", async () => {
    await request(app).get("/notes").expect(401);
    await request(app).get("/notes").set("Authorization", "Bearer garbage").expect(401);
  });

  it("refuses a token signed with the 'none' algorithm", async () => {
    const forged = jwt.sign({ sub: "1" }, "", { algorithm: "none" });
    await request(app).get("/notes").set("Authorization", `Bearer ${forged}`).expect(401);
  });

  it("supports create, read, update and delete", async () => {
    const token = await registerAndLogin("a@b.com");
    const auth = { Authorization: `Bearer ${token}` };
    const created = await request(app).post("/notes").set(auth).send({ title: "Groceries", body: "milk" }).expect(201);
    const id = created.body.id;
    await request(app).get(`/notes/${id}`).set(auth).expect(200);
    const patched = await request(app).patch(`/notes/${id}`).set(auth).send({ body: "milk, eggs" }).expect(200);
    expect(patched.body).toMatchObject({ title: "Groceries", body: "milk, eggs" });
    const list = await request(app).get("/notes").set(auth).expect(200);
    expect(list.body).toHaveLength(1);
    await request(app).delete(`/notes/${id}`).set(auth).expect(204);
    await request(app).get(`/notes/${id}`).set(auth).expect(404);
  });

  it("stops one user from reading or changing another user's note", async () => {
    const alice = { Authorization: `Bearer ${await registerAndLogin("alice@b.com")}` };
    const bob = { Authorization: `Bearer ${await registerAndLogin("bob@b.com")}` };
    const note = await request(app).post("/notes").set(alice).send({ title: "secret" }).expect(201);
    await request(app).get(`/notes/${note.body.id}`).set(bob).expect(404);
    await request(app).patch(`/notes/${note.body.id}`).set(bob).send({ title: "hacked" }).expect(404);
    await request(app).delete(`/notes/${note.body.id}`).set(bob).expect(404);
    const stillThere = await request(app).get(`/notes/${note.body.id}`).set(alice).expect(200);
    expect(stillThere.body.title).toBe("secret");
  });

  it("stores SQL-looking input as plain text", async () => {
    const auth = { Authorization: `Bearer ${await registerAndLogin("a@b.com")}` };
    const title = "x'); DROP TABLE notes; --";
    await request(app).post("/notes").set(auth).send({ title }).expect(201);
    const list = await request(app).get("/notes").set(auth).expect(200);
    expect(list.body[0].title).toBe(title);
  });

  it("validates note input and handles bad JSON", async () => {
    const auth = { Authorization: `Bearer ${await registerAndLogin("a@b.com")}` };
    await request(app).post("/notes").set(auth).send({ title: "" }).expect(400);
    await request(app)
      .post("/notes")
      .set(auth)
      .set("Content-Type", "application/json")
      .send("{not json")
      .expect(400);
  });

  it("sets security headers and hides the framework", async () => {
    const res = await request(app).get("/health").expect(200);
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
  });
});
