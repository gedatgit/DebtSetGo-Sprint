// HTTP tests that run without a database: they cover everything the server
// decides before it queries MySQL (auth checks, input validation, errors).
// Run with: npm test
import { test, before, after } from "node:test";
import assert from "node:assert/strict";

process.env.JWT_SECRET = "test-secret-not-used-anywhere-else";
// Point at a port nothing listens on, so an accidental DB call fails fast.
process.env.MYSQL_HOST = "127.0.0.1";
process.env.MYSQL_PORT = "1";

const { createApp } = await import("../app.js");
const { signToken } = await import("../lib/jwt.js");
const { db } = await import("../db.js");

let server;
let base;
const tokenFor = (id) => `Bearer ${signToken(id)}`;

before(async () => {
  server = createApp().listen(0);
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${server.address().port}/api`;
});

after(async () => {
  await new Promise((r) => server.close(r));
  await db.end();
});

async function call(method, path, { body, auth, rawBody } = {}) {
  const headers = {};
  if (body !== undefined || rawBody !== undefined) headers["Content-Type"] = "application/json";
  if (auth) headers.Authorization = auth;
  const res = await fetch(base + path, {
    method,
    headers,
    body: rawBody ?? (body !== undefined ? JSON.stringify(body) : undefined),
  });
  return { status: res.status, body: await res.json() };
}

// ---- Public routes ----

test("GET /health is public", async () => {
  const r = await call("GET", "/health");
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { status: "ok" });
});

test("library list and article are public", async () => {
  const list = await call("GET", "/library");
  assert.equal(list.status, 200);
  assert.ok(list.body.length > 0);
  const article = await call("GET", `/library/${list.body[0].id}`);
  assert.equal(article.status, 200);
  assert.ok(article.body.content);
});

test("unknown library article is 404", async () => {
  const r = await call("GET", "/library/does-not-exist");
  assert.equal(r.status, 404);
});

test("unknown API route returns JSON 404", async () => {
  const r = await call("GET", "/nope");
  assert.equal(r.status, 404);
  assert.equal(r.body.error, "Not found");
});

// ---- Authentication (issue #2) ----

const protectedRoutes = [
  ["GET", "/profile/1"],
  ["PUT", "/profile/1"],
  ["GET", "/goals/1"],
  ["POST", "/goals"],
  ["POST", "/budget/expense"],
  ["GET", "/budget/1/transactions"],
  ["GET", "/budget/1/suggestions"],
  ["POST", "/tax/estimate"],
  ["POST", "/investments/recommend"],
  ["POST", "/credit/coach"],
  ["GET", "/forum/messages"],
  ["POST", "/forum/messages"],
  ["POST", "/whatif/compare"],
  ["GET", "/membership/status/1"],
  ["POST", "/membership/purchase"],
  ["GET", "/income"],
  ["PUT", "/income"],
  ["POST", "/ai/credit-coach"],
  ["GET", "/budget/transactions"],
  ["GET", "/category-budgets"],
  ["PUT", "/category-budgets"],
  ["DELETE", "/category-budgets/1"],
];

for (const [method, path] of protectedRoutes) {
  test(`${method} ${path} without a token is 401`, async () => {
    const r = await call(method, path, { body: method === "GET" ? undefined : {} });
    assert.equal(r.status, 401);
  });
}

test("a forged token (wrong secret) is rejected", async () => {
  const jwt = (await import("jsonwebtoken")).default;
  const forged = jwt.sign({ userId: 1 }, "your_jwt_secret");
  const r = await call("GET", "/profile/1", { auth: `Bearer ${forged}` });
  assert.equal(r.status, 401);
});

test("an expired token is rejected", async () => {
  const jwt = (await import("jsonwebtoken")).default;
  const expired = jwt.sign({ userId: 1, exp: Math.floor(Date.now() / 1000) - 60 }, process.env.JWT_SECRET);
  const r = await call("GET", "/profile/1", { auth: `Bearer ${expired}` });
  assert.equal(r.status, 401);
});

test("a user cannot read another user's profile", async () => {
  const r = await call("GET", "/profile/2", { auth: tokenFor(1) });
  assert.equal(r.status, 403);
});

test("a user cannot update another user's profile", async () => {
  const r = await call("PUT", "/profile/2", { auth: tokenFor(1), body: { fullName: "x", email: "x@y.z" } });
  assert.equal(r.status, 403);
});

test("a user cannot read another user's membership", async () => {
  const r = await call("GET", "/membership/status/2", { auth: tokenFor(1) });
  assert.equal(r.status, 403);
});

// ---- Validation and error handling (issue #14) ----

const invalidRequests = [
  [
    "register with bad email",
    "POST",
    "/auth/register",
    { email: "nope", fullName: "A", password: "longenough" },
    false,
  ],
  [
    "register with short password",
    "POST",
    "/auth/register",
    { email: "a@b.co", fullName: "A", password: "short" },
    false,
  ],
  ["register without name", "POST", "/auth/register", { email: "a@b.co", password: "longenough" }, false],
  ["login without password", "POST", "/auth/login", { email: "a@b.co" }, false],
  ["expense with negative amount", "POST", "/budget/expense", { amount: -5, category: "Food" }, true],
  ["expense with text amount", "POST", "/budget/expense", { amount: "abc", category: "Food" }, true],
  ["expense without category", "POST", "/budget/expense", { amount: 5 }, true],
  ["goal with bad date", "POST", "/goals", { name: "Car", targetAmount: 100, targetDate: "2026-02-30" }, true],
  ["goal with zero amount", "POST", "/goals", { name: "Car", targetAmount: 0, targetDate: "2027-01-01" }, true],
  ["goal id not a number", "GET", "/goals/abc", undefined, true],
  ["budget id not a number", "GET", "/budget/abc/transactions", undefined, true],
  ["budget without a category", "PUT", "/category-budgets", { amount: 100 }, true],
  ["budget with a negative amount", "PUT", "/category-budgets", { category: "Food", amount: -5 }, true],
  ["budget with a bad month", "PUT", "/category-budgets", { category: "Food", amount: 100, month: "2026-13" }, true],
  ["budget too far ahead", "PUT", "/category-budgets", { category: "Food", amount: 100, month: "2099-01" }, true],
  ["budget id not a number", "DELETE", "/category-budgets/abc", undefined, true],
  ["transactions with a bad month", "GET", "/budget/transactions?from=2026-13", undefined, true],
  ["transactions range backwards", "GET", "/budget/transactions?from=2026-06&to=2026-01", undefined, true],
  ["transactions range too long", "GET", "/budget/transactions?from=2020-01&to=2026-01", undefined, true],
  ["profile update with bad email", "PUT", "/profile/1", { fullName: "A", email: "bad" }, true],
  ["profile update with bad age", "PUT", "/profile/1", { fullName: "A", email: "a@b.co", age: 500 }, true],
  ["credit coach with unknown option", "POST", "/credit/coach", { paysOnTime: "never" }, true],
  [
    "AI credit coach with unknown option",
    "POST",
    "/ai/credit-coach",
    { hasCard: true, paysOnTime: "never", utilization: "low", numCards: "one" },
    true,
  ],
  ["investments without risk profile", "POST", "/investments/recommend", {}, true],
  ["tax with negative income", "POST", "/tax/estimate", { annualIncome: -1 }, true],
  ["what-if with 1000 years", "POST", "/whatif/compare", { years: 1000 }, true],
  ["empty forum message", "POST", "/forum/messages", { content: "   " }, true],
  ["forum message too long", "POST", "/forum/messages", { content: "x".repeat(1001) }, true],
  ["income below zero", "PUT", "/income", { amount: -100 }, true],
  ["income as text", "PUT", "/income", { amount: "lots" }, true],
  ["income missing", "PUT", "/income", {}, true],
  ["membership with unknown plan", "POST", "/membership/purchase", { plan: "forever" }, true],
];

for (const [name, method, path, body, needsAuth] of invalidRequests) {
  test(`400: ${name}`, async () => {
    const r = await call(method, path, { body, auth: needsAuth ? tokenFor(1) : undefined });
    assert.equal(r.status, 400, JSON.stringify(r.body));
    assert.equal(typeof r.body.error, "string");
  });
}

test("malformed JSON body is a 400, not a crash", async () => {
  const r = await call("POST", "/auth/login", { rawBody: "{not json" });
  assert.equal(r.status, 400);
});

test("database errors become a JSON 500 instead of hanging", async () => {
  // Valid input, so the route reaches MySQL, which is unreachable in tests.
  const r = await call("GET", "/forum/messages", { auth: tokenFor(1) });
  assert.equal(r.status, 500);
  assert.equal(r.body.error, "Internal server error");
});
