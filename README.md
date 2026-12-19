# secure-notes-api

A small REST API for personal notes, written in TypeScript with Express. The features are simple on purpose; the point of the project is to show how a backend handles the common security problems from the OWASP Top 10.

## What it does

- Users register and log in with email and password.
- Logged-in users create, list, read, update and delete their own notes.
- Data is stored in SQLite through Node's built-in `node:sqlite` module, so there are no native packages to compile.

## Security measures

| Problem | How this API handles it |
| --- | --- |
| Stolen password database | Passwords are hashed with bcrypt (12 rounds by default), never stored or returned in plain text |
| Weak passwords | Registration requires 10+ characters with lowercase, uppercase and a number |
| Brute-force logins | `/auth/*` routes are rate limited per IP (20 tries per 15 minutes) |
| Email enumeration | Login returns the same error for "no such user" and "wrong password", and compares against a dummy hash so both take similar time |
| Forged tokens | JWTs are verified with the algorithm pinned to HS256, so `alg: none` tokens are refused; tokens expire after 15 minutes |
| IDOR (reading someone else's data by changing an id) | Every note query filters by both note id and the logged-in user's id; someone else's note returns 404 |
| SQL injection | All queries use prepared statements with bound parameters |
| Bad input | Request bodies are validated with zod; JSON bodies are capped at 20 KB |
| Information leaks | Helmet sets security headers, `X-Powered-By` is removed, and errors never include stack traces |

Each of these has a test in `test/api.test.ts`.

## Tech stack

TypeScript, Node.js 22.13+, Express 4, node:sqlite, bcryptjs, jsonwebtoken, zod, helmet, express-rate-limit, Vitest and Supertest.

## How to run

```bash
npm install
cp .env.example .env        # then put a long random value in JWT_SECRET
export $(cat .env | xargs)  # or set the variables another way
npm run dev                 # starts on http://localhost:3000
```

Node prints an "SQLite is an experimental feature" warning on start. That's expected for `node:sqlite` on Node 22.

Run the tests:

```bash
npm test
```

## API

| Method | Path | Auth | Body |
| --- | --- | --- | --- |
| GET | `/health` | no | |
| POST | `/auth/register` | no | `{ "email", "password" }` |
| POST | `/auth/login` | no | `{ "email", "password" }` returns `{ "token" }` |
| GET | `/notes` | yes | |
| POST | `/notes` | yes | `{ "title", "body" }` |
| GET | `/notes/:id` | yes | |
| PATCH | `/notes/:id` | yes | `{ "title"?, "body"? }` |
| DELETE | `/notes/:id` | yes | |

Send the token as `Authorization: Bearer <token>`.

Example:

```bash
curl -X POST localhost:3000/auth/register -H "Content-Type: application/json" \
  -d '{"email":"me@example.com","password":"Str0ngPassword"}'
TOKEN=$(curl -s -X POST localhost:3000/auth/login -H "Content-Type: application/json" \
  -d '{"email":"me@example.com","password":"Str0ngPassword"}' | node -pe "JSON.parse(require('fs').readFileSync(0)).token")
curl -X POST localhost:3000/notes -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"title":"First note","body":"Hello"}'
```

## Screenshots

_Add screenshots here (for example, the test run and a request in Postman or curl)._

## Possible next steps

- Refresh tokens with rotation and a logout endpoint
- Account lockout after repeated failures, on top of the IP rate limit
- A small React frontend

## License

MIT
