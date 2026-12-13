// Tests for ai/llm.js. They use a fake client, so they never call a real AI.
import { test } from "node:test";
import assert from "node:assert/strict";
import { askAI, cleanReply, loadProviders, parseReply } from "../ai/llm.js";

const P = (name, extra = {}) => ({
  name,
  baseURL: "http://x",
  apiKey: "k",
  model: `${name}-model`,
  jsonMode: true,
  ...extra,
});
const silent = () => {};

/**
 * A fake client factory. `script` maps a provider name to a list of steps, one per
 * request: a string (the reply text), an Error (thrown), or "hang" (never answers).
 * Every request body is recorded in `calls`.
 */
function fakeClients(script) {
  const calls = [];
  const createClient = (provider) => ({
    chat: {
      completions: {
        create: async (body, opts) => {
          calls.push({ provider: provider.name, body: structuredClone(body) });
          const step = script[provider.name].shift();
          if (step === "hang") {
            return new Promise((_, reject) =>
              opts.signal.addEventListener("abort", () => reject(new Error("aborted")))
            );
          }
          if (step instanceof Error) throw step;
          return { choices: [{ message: { content: step } }], usage: { total_tokens: 42 } };
        },
      },
    },
  });
  return { createClient, calls };
}

const httpError = (status) => Object.assign(new Error(`HTTP ${status}`), { status });

test("cleanReply removes think blocks, fences and surrounding text", () => {
  assert.equal(cleanReply('<think>hmm {no}</think>\n```json\n{"a":1}\n```'), '{"a":1}');
  assert.equal(cleanReply('Sure! Here it is: {"a":{"b":2}} Hope that helps.'), '{"a":{"b":2}}');
  assert.equal(cleanReply('cut off reasoning</think>{"a":1}'), '{"a":1}');
});

test("parseReply rejects non-objects with a readable reason", () => {
  assert.deepEqual(parseReply('{"a":1}'), { a: 1 });
  assert.throws(() => parseReply(""), /empty/);
  assert.throws(() => parseReply("{not json}"), /not valid JSON/);
  assert.throws(() => parseReply("[1,2]"), /JSON/);
});

test("loadProviders keeps order, skips incomplete providers, reads JSON_MODE", () => {
  const env = {
    AI_PROVIDERS: "Groq, missing ,ollama",
    GROQ_BASE_URL: "https://g",
    GROQ_API_KEY: "k1",
    GROQ_MODEL: "m1",
    GROQ_JSON_MODE: "false",
    MISSING_BASE_URL: "https://m",
    MISSING_MODEL: "m2", // no key → skipped
    OLLAMA_BASE_URL: "http://localhost:11434/v1",
    OLLAMA_API_KEY: "ollama",
    OLLAMA_MODEL: "qwen2.5:3b",
    OLLAMA_TIMEOUT_MS: "25000",
    GROQ_TIMEOUT_MS: "abc", // not a number → ignored
  };
  assert.deepEqual(loadProviders(env), [
    { name: "groq", baseURL: "https://g", apiKey: "k1", model: "m1", jsonMode: false },
    {
      name: "ollama",
      baseURL: "http://localhost:11434/v1",
      apiKey: "ollama",
      model: "qwen2.5:3b",
      jsonMode: true,
      timeoutMs: 25000,
    },
  ]);
  assert.deepEqual(loadProviders({}), []);
});

test("returns the first provider's answer and sends DATA as JSON", async () => {
  const { createClient, calls } = fakeClients({ a: ['{"tip":"pay on time"}'] });
  const res = await askAI({ system: "S", user: { x: 1 }, providers: [P("a")], createClient, log: silent });
  assert.equal(res.ok, true);
  assert.deepEqual(res.data, { tip: "pay on time" });
  assert.equal(res.provider, "a");
  assert.equal(calls[0].body.messages[1].content, 'DATA:\n{"x":1}');
  assert.deepEqual(calls[0].body.response_format, { type: "json_object" });
  assert.equal(calls[0].body.max_tokens, 1000);
});

test("leaves out response_format when JSON mode is off", async () => {
  const { createClient, calls } = fakeClients({ a: ['{"ok":1}'] });
  await askAI({ system: "S", user: "U", providers: [P("a", { jsonMode: false })], createClient, log: silent });
  assert.equal("response_format" in calls[0].body, false);
});

test("moves to the next provider on a rate limit or server error", async () => {
  const { createClient } = fakeClients({ a: [httpError(429)], b: [httpError(503)], c: ['{"ok":true}'] });
  const logs = [];
  const res = await askAI({
    system: "S",
    user: "U",
    providers: [P("a"), P("b"), P("c")],
    createClient,
    log: (e) => logs.push(e),
  });
  assert.equal(res.provider, "c");
  assert.deepEqual(
    logs.map((l) => l.reason),
    ["rate_limited", "http_503", undefined]
  );
});

test("asks the same provider once to fix an invalid answer", async () => {
  const { createClient, calls } = fakeClients({ a: ["not json at all", '{"ok":true}'] });
  const res = await askAI({ system: "S", user: "U", providers: [P("a")], createClient, log: silent });
  assert.equal(res.ok, true);
  assert.equal(calls.length, 2);
  const followUp = calls[1].body.messages.at(-1).content;
  assert.match(followUp, /That JSON was invalid: the reply was not valid JSON/);
});

test("the validator's reason is sent back, and two bad answers move on", async () => {
  const validate = (d) => {
    if (!Array.isArray(d.items)) throw new Error("items must be a list");
    return d;
  };
  const { createClient, calls } = fakeClients({ a: ['{"items":1}', '{"items":2}'], b: ['{"items":[]}'] });
  const res = await askAI({ system: "S", user: "U", validate, providers: [P("a"), P("b")], createClient, log: silent });
  assert.equal(res.provider, "b");
  assert.match(calls[1].body.messages.at(-1).content, /items must be a list/);
  assert.equal(calls[2].body.messages.length, 2, "the next provider starts a fresh conversation");
});

test("a provider that hangs is cut off by the timeout", async () => {
  const { createClient } = fakeClients({ a: ["hang"], b: ['{"ok":true}'] });
  const logs = [];
  const res = await askAI({
    system: "S",
    user: "U",
    providers: [P("a"), P("b")],
    createClient,
    log: (e) => logs.push(e),
    perCallTimeoutMs: 30,
  });
  assert.equal(res.provider, "b");
  assert.equal(logs[0].reason, "timeout");
});

test("a provider's own timeout replaces the default", async () => {
  const { createClient } = fakeClients({ a: ["hang"], b: ['{"ok":true}'] });
  const logs = [];
  const res = await askAI({
    system: "S",
    user: "U",
    providers: [P("a", { timeoutMs: 30 }), P("b")],
    createClient,
    log: (e) => logs.push(e),
    perCallTimeoutMs: 5000,
  });
  assert.equal(res.provider, "b");
  assert.ok(logs[0].ms < 1000, "cut off by the provider's 30 ms, not the 5 s default");
});

test("stops when the total time runs out", async () => {
  const { createClient } = fakeClients({ a: ["hang"], b: ['{"ok":true}'] });
  const res = await askAI({
    system: "S",
    user: "U",
    providers: [P("a"), P("b")],
    createClient,
    log: silent,
    perCallTimeoutMs: 1000,
    totalTimeoutMs: 30,
  });
  assert.deepEqual(res, { ok: false, reason: "out_of_time" });
});

test("AI_TOTAL_TIMEOUT_MS sets the total time limit", async () => {
  const { createClient } = fakeClients({ a: ["hang"] });
  const t0 = Date.now();
  const res = await askAI({
    system: "S",
    user: "U",
    providers: [P("a", { timeoutMs: 5000 })],
    createClient,
    log: silent,
    env: { AI_TOTAL_TIMEOUT_MS: "40" },
  });
  assert.equal(res.ok, false);
  assert.ok(Date.now() - t0 < 1000);
});

test("reports why there is no AI answer", async () => {
  const { createClient } = fakeClients({ a: [httpError(500)] });
  assert.deepEqual(await askAI({ system: "S", user: "U", providers: [P("a")], createClient, log: silent }), {
    ok: false,
    reason: "all_failed",
  });
  assert.deepEqual(await askAI({ system: "S", user: "U", env: { AI_ENABLED: "false" } }), {
    ok: false,
    reason: "disabled",
  });
  assert.deepEqual(await askAI({ system: "S", user: "U", env: {} }), { ok: false, reason: "no_providers" });
});

test("logs never contain the prompt or the data", async () => {
  const { createClient } = fakeClients({ a: ['{"ok":true}'] });
  const logs = [];
  await askAI({
    system: "SECRET-PROMPT",
    user: { income: 1234 },
    providers: [P("a")],
    createClient,
    log: (e) => logs.push(e),
  });
  const text = JSON.stringify(logs);
  assert.equal(text.includes("SECRET-PROMPT"), false);
  assert.equal(text.includes("1234"), false);
});

test("NAME_MODEL can list models in order; the next is asked only if the first fails", async () => {
  const providers = loadProviders({
    AI_PROVIDERS: "ollama",
    OLLAMA_BASE_URL: "http://x",
    OLLAMA_API_KEY: "k",
    OLLAMA_MODEL: "qwen2.5:3b, llama3.2",
    OLLAMA_TIMEOUT_MS: "5000",
  });
  assert.deepEqual(
    providers.map((p) => [p.model, p.timeoutMs]),
    [
      ["qwen2.5:3b", 5000],
      ["llama3.2", 5000],
    ]
  );

  const attempts = [];
  const onAttempt = (a) => attempts.push([a.model, a.index, a.previous]);
  // First model answers: the second is never asked.
  const one = fakeClients({ a: ['{"ok":true}'], b: ['{"ok":true}'] });
  const r1 = await askAI({
    system: "s",
    user: "u",
    providers: [P("a"), P("b")],
    createClient: one.createClient,
    log: silent,
    onAttempt,
  });
  assert.equal(r1.model, "a-model");
  assert.deepEqual(attempts, [["a-model", 0, null]]);
  // First model fails: the second is asked, and onAttempt says which one came before.
  attempts.length = 0;
  const two = fakeClients({ a: [httpError(500)], b: ['{"ok":true}'] });
  const r2 = await askAI({
    system: "s",
    user: "u",
    providers: [P("a"), P("b")],
    createClient: two.createClient,
    log: silent,
    onAttempt,
  });
  assert.equal(r2.model, "b-model");
  assert.deepEqual(attempts, [
    ["a-model", 0, null],
    ["b-model", 1, "a-model"],
  ]);
});

test("loadProviders: NAME_MAX_TOKENS sets a per-provider answer limit", () => {
  const [p] = loadProviders({
    AI_PROVIDERS: "gemini",
    GEMINI_BASE_URL: "https://x",
    GEMINI_API_KEY: "k",
    GEMINI_MODEL: "m",
    GEMINI_MAX_TOKENS: "4000",
  });
  assert.equal(p.maxTokens, 4000);
  const [q] = loadProviders({
    AI_PROVIDERS: "ollama",
    OLLAMA_BASE_URL: "http://x",
    OLLAMA_API_KEY: "k",
    OLLAMA_MODEL: "m",
  });
  assert.equal(q.maxTokens, undefined);
});
