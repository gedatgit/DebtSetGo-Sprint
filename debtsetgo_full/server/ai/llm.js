// askAI(): sends one request to the AI providers listed in .env, in order,
// and returns the first answer that parses as JSON and passes the caller's checks.
//
// Every provider we use (Gemini, Groq, OpenRouter, GitHub Models, Ollama) speaks
// the OpenAI "chat completions" format, so one client works for all of them;
// only the base URL, key and model change.
import OpenAI from "openai";

const DEFAULTS = {
  perCallTimeoutMs: 12_000, // one provider gets at most this long per request
  totalTimeoutMs: 25_000, // the whole askAI() call, so Express can answer within 30 s
  temperature: 0.2, // low: we want steady, careful answers, not creative ones
  // Cap on the answer length. Also stops small models that, in JSON mode,
  // sometimes keep writing whitespace until they time out.
  maxTokens: 1000,
};

/**
 * Reads the provider list from env. AI_PROVIDERS is a comma-separated list in
 * order of preference, e.g. "gemini,groq,ollama". For each name NAME it reads
 * NAME_BASE_URL, NAME_API_KEY, NAME_MODEL, NAME_JSON_MODE (default true) and
 * NAME_TIMEOUT_MS (optional; default 12 s, never more than the total limit,
 * AI_TOTAL_TIMEOUT_MS, default 25 s) and NAME_MAX_TOKENS (optional answer limit;
 * models that "think" first, like Gemini, need more than the default 1000).
 * A provider missing any of the first three is skipped.
 *
 * NAME_MODEL may list several models, in order of preference, e.g.
 * OLLAMA_MODEL=qwen2.5:3b,llama3.2 — each becomes its own entry, so the second
 * model is only asked when the first one fails.
 */
export function loadProviders(env = process.env) {
  const names = (env.AI_PROVIDERS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  const providers = [];
  for (const name of names) {
    const key = name.toUpperCase();
    const baseURL = env[`${key}_BASE_URL`];
    const apiKey = env[`${key}_API_KEY`];
    const models = (env[`${key}_MODEL`] || "")
      .split(",")
      .map((m) => m.trim())
      .filter(Boolean);
    if (!baseURL || !apiKey || models.length === 0) continue;
    const jsonMode = (env[`${key}_JSON_MODE`] ?? "true").toLowerCase() !== "false";
    // Optional: a slower provider (a local model loading onto the GPU) can get more time.
    const timeoutMs = Number(env[`${key}_TIMEOUT_MS`]);
    const maxTokens = Number(env[`${key}_MAX_TOKENS`]);
    for (const model of models) {
      const provider = { name, baseURL, apiKey, model, jsonMode };
      if (Number.isFinite(timeoutMs) && timeoutMs > 0) provider.timeoutMs = timeoutMs;
      if (Number.isInteger(maxTokens) && maxTokens > 0) provider.maxTokens = maxTokens;
      providers.push(provider);
    }
  }
  return providers;
}

/** AI is on unless AI_ENABLED is set to "false". */
export function aiEnabled(env = process.env) {
  return (env.AI_ENABLED ?? "true").toLowerCase() !== "false";
}

/**
 * Cleans a model reply so it can be parsed: removes <think>…</think> blocks
 * (reasoning models), ``` fences, and any text around the outermost {…}.
 */
export function cleanReply(text) {
  let s = String(text ?? "");
  s = s.replace(/<think>[\s\S]*?<\/think>/gi, "");
  s = s.replace(/^[\s\S]*<\/think>/i, ""); // a closing tag whose opening was cut off
  s = s.replace(/```(?:json)?/gi, "");
  const start = s.indexOf("{");
  const end = s.lastIndexOf("}");
  if (start !== -1 && end > start) s = s.slice(start, end + 1);
  return s.trim();
}

/** cleanReply + JSON.parse; throws an Error with a short, model-readable reason. */
export function parseReply(text) {
  const cleaned = cleanReply(text);
  if (!cleaned) throw new Error("the reply was empty");
  let data;
  try {
    data = JSON.parse(cleaned);
  } catch {
    throw new Error("the reply was not valid JSON");
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new Error("the reply must be a JSON object");
  }
  return data;
}

/** Short reason for a failed request, for logs. Never includes the prompt. */
function failureReason(err) {
  if (err?.name === "AbortError" || err?.code === "ai_timeout") return "timeout";
  if (typeof err?.status === "number") return err.status === 429 ? "rate_limited" : `http_${err.status}`;
  return err?.name || "error";
}

function defaultCreateClient(provider) {
  return new OpenAI({ baseURL: provider.baseURL, apiKey: provider.apiKey, maxRetries: 0 });
}

// Successful answers are logged by the caller (with the model that gave them), so
// only failures are logged here: one line each, never with the prompt or reply.
function defaultLog(entry) {
  if (!entry.ok) console.info("[ai]", JSON.stringify(entry));
}

/** Runs one chat request with our own timeout, so it works the same for any client. */
async function chat(client, provider, messages, { timeoutMs, temperature, maxTokens }) {
  const controller = new AbortController();
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(Object.assign(new Error("timed out"), { code: "ai_timeout" }));
    }, timeoutMs);
  });

  const body = { model: provider.model, messages, temperature, max_tokens: provider.maxTokens ?? maxTokens };
  if (provider.jsonMode) body.response_format = { type: "json_object" };

  try {
    const res = await Promise.race([
      client.chat.completions.create(body, { signal: controller.signal, timeout: timeoutMs, maxRetries: 0 }),
      timeout,
    ]);
    return { text: res?.choices?.[0]?.message?.content ?? "", usage: res?.usage };
  } catch (err) {
    // When our timer cancels the request, the client may fail with its own "aborted"
    // error before ours arrives: report it as a timeout either way.
    if (controller.signal.aborted) throw Object.assign(new Error("timed out"), { code: "ai_timeout" });
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Asks the AI and returns a checked answer.
 *
 * @param {object}   opts
 * @param {string}   opts.system    the tool's instructions (its prompt file)
 * @param {string|object} opts.user the data; an object is sent as "DATA:\n<json>"
 * @param {function} [opts.validate] (data) => cleaned data; throw an Error to reject
 *                                  (its message is sent back to the model once)
 * @param {string}   [opts.tool]    name for the logs, e.g. "credit-coach"
 * @param {Array}    [opts.providers]    default: loadProviders()
 * @param {function} [opts.createClient] default: an OpenAI client per provider (tests pass a fake)
 * @param {function} [opts.log]          default: console.info (failures only)
 * @param {function} [opts.onAttempt]    called before each model is asked:
 *                                  ({ provider, model, index, previous }); index > 0
 *                                  means the earlier model(s) failed (a fallback)
 * @param {function} [opts.onCorrection] called with the message sent back to a model
 *                                  whose first answer failed the checks
 * @returns {Promise<{ok: true, data, provider, model, ms} | {ok: false, reason}>}
 *          reason: "disabled" | "no_providers" | "all_failed" | "out_of_time"
 */
export async function askAI({
  system,
  user,
  validate = (d) => d,
  tool = "unknown",
  providers,
  createClient = defaultCreateClient,
  log = defaultLog,
  onAttempt = () => {},
  onCorrection = () => {},
  env = process.env,
  perCallTimeoutMs = DEFAULTS.perCallTimeoutMs,
  // AI_TOTAL_TIMEOUT_MS: raise it for a slow local model; keep the default for deployed servers.
  totalTimeoutMs = Number(env.AI_TOTAL_TIMEOUT_MS) > 0 ? Number(env.AI_TOTAL_TIMEOUT_MS) : DEFAULTS.totalTimeoutMs,
  temperature = DEFAULTS.temperature,
  maxTokens = DEFAULTS.maxTokens,
}) {
  if (!aiEnabled(env)) return { ok: false, reason: "disabled" };
  const list = providers ?? loadProviders(env);
  if (list.length === 0) return { ok: false, reason: "no_providers" };

  const userContent = typeof user === "string" ? user : `DATA:\n${JSON.stringify(user)}`;
  const startedAt = Date.now();
  const timeLeft = () => totalTimeoutMs - (Date.now() - startedAt);

  // Set when a call was cut short because the total time ran out. The timer and
  // Date.now() can disagree by a millisecond, so timeLeft() alone may still say 1.
  let outOfTime = false;

  for (const [index, provider] of list.entries()) {
    if (outOfTime || timeLeft() <= 0) return { ok: false, reason: "out_of_time" };
    onAttempt({ provider: provider.name, model: provider.model, index, previous: list[index - 1]?.model ?? null });

    const client = createClient(provider);
    const messages = [
      { role: "system", content: system },
      { role: "user", content: userContent },
    ];
    const t0 = Date.now();
    const entry = { tool, provider: provider.name, model: provider.model };

    try {
      // Up to two tries per provider: the first answer, then one correction.
      for (let attempt = 1; attempt <= 2; attempt++) {
        const ownTimeoutMs = provider.timeoutMs ?? perCallTimeoutMs;
        const timeoutMs = Math.min(ownTimeoutMs, timeLeft());
        if (timeoutMs <= 0) {
          outOfTime = true;
          throw Object.assign(new Error("timed out"), { code: "ai_timeout" });
        }

        let reply;
        try {
          reply = await chat(client, provider, messages, { timeoutMs, temperature, maxTokens });
        } catch (callErr) {
          // A timeout shorter than the provider's own means the total time ran out.
          if (callErr?.code === "ai_timeout" && timeoutMs < ownTimeoutMs) outOfTime = true;
          throw callErr;
        }
        const { text, usage } = reply;
        try {
          const data = validate(parseReply(text));
          log({ ...entry, ok: true, attempt, ms: Date.now() - t0, tokens: usage?.total_tokens });
          return { ok: true, data, provider: provider.name, model: provider.model, ms: Date.now() - startedAt };
        } catch (checkErr) {
          if (attempt === 2) {
            log({
              ...entry,
              ok: false,
              attempt,
              ms: Date.now() - t0,
              reason: "invalid_answer",
              detail: checkErr.message,
            });
            break;
          }
          const correction = `That JSON was invalid: ${checkErr.message}. Reply with corrected JSON only.`;
          onCorrection({ provider: provider.name, model: provider.model, message: correction });
          messages.push({ role: "assistant", content: text }, { role: "user", content: correction });
        }
      }
    } catch (err) {
      log({ ...entry, ok: false, ms: Date.now() - t0, reason: failureReason(err) });
    }
  }
  return { ok: false, reason: outOfTime || timeLeft() <= 0 ? "out_of_time" : "all_failed" };
}
