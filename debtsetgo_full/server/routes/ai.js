// AI versions of the tools. Each route: check the input, load the user's data,
// compute everything in code, ask the AI to explain, check its answer, and fall
// back to a code-only answer if the AI isn't available. The page always works.
//
// Every response has: source ("ai" | "rules"), reason (why it fell back, or null),
// provider, cached, plus the tool's own fields.
import express from "express";
import { readFileSync } from "node:fs";
import { asyncHandler } from "../lib/errors.js";
import { oneOf } from "../lib/validate.js";
import { askAI } from "../ai/llm.js";
import { loadUserContext } from "../ai/context.js";
import { buildCreditPlan } from "./credit.js";
import * as coach from "../ai/tools/creditCoach.js";
import * as rounds from "../ai/tools/coachRounds.js";

const prompt = (name) => readFileSync(new URL(`../ai/prompts/${name}.md`, import.meta.url), "utf8");
const CREDIT_COACH_PROMPT = prompt("credit-coach");
const ROUND_PROMPT = prompt("credit-coach-round");
const FINAL_PROMPT = prompt("credit-coach-final");

export const DISCLAIMER =
  "Educational only, not financial advice. The credit health scale is an illustration, not your credit score.";

/** Reads and checks the Credit Coach form. Exported for tests. */
export function readCreditAnswers(body) {
  const hasCard = body.hasCard === true || body.hasCard === "yes";
  const answers = {
    hasCard,
    paysOnTime: oneOf(body.paysOnTime, "paysOnTime", ["always", "sometimes", "rarely"]),
    utilization: oneOf(body.utilization, "utilization", ["low", "medium", "high", "unknown"]),
    numCards: oneOf(body.numCards, "numCards", ["none", "one", "few", "many"]),
  };
  // Without a card, the card questions don't apply.
  if (!hasCard) Object.assign(answers, { paysOnTime: "always", utilization: "unknown", numCards: "none" });
  else if (answers.numCards === "none") answers.numCards = "one";
  return answers;
}

// Server logs for the AI (terminal / `docker compose logs server`). Quiet during `npm test`.
const aiLog = (...args) => {
  if (!process.env.NODE_TEST_CONTEXT) console.log(...args);
};

/**
 * askAI with the server logs every Credit Coach step shares: the prompt once,
 * any correction sent back, and the answer with the one model that gave it.
 */
async function askLogged(ask, { tool, system, input, validate, onProgress }) {
  let promptLogged = false;
  const ai = await ask({
    tool,
    system,
    user: input,
    validate,
    onAttempt: ({ model, index, previous }) => {
      // The prompt is the same for every model: log it once, before the first one.
      if (!promptLogged) {
        promptLogged = true;
        aiLog(
          `[${tool}] prompt sent to the AI:\n--- system ---\n${system}\n--- user ---\nDATA:\n${JSON.stringify(input, null, 2)}`
        );
      }
      onProgress({ type: "model", model, fallback: index > 0, previous });
    },
    onCorrection: ({ message }) => aiLog(`[${tool}] answer failed the checks, asked again: ${message}`),
  });
  if (ai.ok) aiLog(`[${tool}] AI answer from ${ai.model} (${ai.ms} ms):\n${JSON.stringify(ai.data, null, 2)}`);
  else aiLog(`[${tool}] no AI answer (${ai.reason}), using code instead`);
  return ai;
}

const aiFields = (ai) => ({
  source: ai.ok ? "ai" : "rules",
  reason: ai.ok ? null : ai.reason,
  provider: ai.ok ? ai.provider : null,
  model: ai.ok ? ai.model : null,
});

/**
 * Builds the Credit Coach answer. `deps` lets tests swap the database and the AI.
 * onProgress({ type: "model", model, fallback, previous }) is called before each
 * model is asked; fallback is true when an earlier model failed.
 */
export async function creditCoach(
  userId,
  answers,
  { loadContext = loadUserContext, ask = askAI, onProgress = () => {} } = {}
) {
  const ctx = await loadContext(userId);
  const signals = coach.buildSignals(answers, ctx);
  const charts = coach.buildCharts(answers, signals, ctx);
  const rulePlan = buildCreditPlan(answers);
  const parts = { signals, charts, ctx, rulePlan };

  const input = coach.buildInput(answers, signals, charts, ctx, rulePlan.tips);
  const ai = await askLogged(ask, {
    tool: "credit-coach",
    system: CREDIT_COACH_PROMPT,
    input,
    validate: (answer) => coach.validateAnswer(answer, input),
    onProgress,
  });

  const body = ai.ok ? coach.finalize(ai.data, parts) : coach.ruleAnswer(parts);
  return {
    ...aiFields(ai),
    cached: false,
    ...body,
    // "All tips" (decision C4): from the user's spending first, then from their answers.
    // [{ id, text, critical }] - the user marks each one "can" / "can't" (coachRounds.js).
    tips: coach.tipList(signals, ctx, rulePlan),
    // What the advice was based on, so the page can show where the numbers come from.
    basedOn: {
      ...input.money,
      months: ctx.spending.months
        .filter((m) => !m.partial)
        .map((m) => m.month)
        .reverse(), // oldest first
    },
    disclaimer: DISCLAIMER,
  };
}

/**
 * One step after the tips: more suggestions for what the user can't do, or (after
 * MAX_ROUNDS, when nothing is left, or when asked) the final plan.
 * Returns { step: "round", round, roundsLeft, message, criticalNote, suggestions }
 *      or { step: "final", summary, steps: [{ from, text, how, critical }], blockers: [{ chain, about, critical, outcome, said, text }] },
 *      plus source/reason/model.
 */
export async function creditCoachRound(
  userId,
  answers,
  history,
  { wantsFinal = false, coachSaid = [], loadContext = loadUserContext, ask = askAI, onProgress = () => {} } = {}
) {
  const ctx = await loadContext(userId);
  const signals = coach.buildSignals(answers, ctx);
  const profile = rounds.buildProfile(answers, signals, ctx);

  if (rounds.isFinalStep(history, wantsFinal)) {
    const input = rounds.buildFinalInput(profile, history, coachSaid);
    const ai = await askLogged(ask, {
      tool: "credit-coach-final",
      system: FINAL_PROMPT,
      input,
      validate: (answer) => rounds.validateFinal(answer, input),
      onProgress,
    });
    return { step: "final", ...aiFields(ai), ...(ai.ok ? ai.data : rounds.ruleFinal(input)), disclaimer: DISCLAIMER };
  }

  const input = rounds.buildRoundInput(profile, history, coachSaid);
  const ai = await askLogged(ask, {
    tool: "credit-coach-round",
    system: ROUND_PROMPT,
    input,
    validate: (answer) => rounds.validateRound(answer, input),
    onProgress,
  });
  const answer = ai.ok
    ? { ...ai.data, suggestions: rounds.fillMissing(ai.data.suggestions, input) }
    : rounds.ruleRound(input);
  return {
    step: "round",
    ...aiFields(ai),
    round: input.round,
    roundsLeft: input.roundsLeftAfterThis,
    message: answer.message,
    criticalNote: answer.criticalNote,
    suggestions: rounds.withIds(answer.suggestions, input.round),
  };
}

/**
 * Sends work(onProgress)'s result as plain JSON, or - with
 * "Accept: application/x-ndjson" - as a stream of JSON lines:
 *   {"type":"model","model":"qwen2.5:3b","fallback":false,"previous":null}
 *   {"type":"model","model":"llama3.2","fallback":true,"previous":"qwen2.5:3b"}
 *   {"type":"ping"}                         every 10 s, keeps proxies from timing out
 *   {"type":"result","data":{...}}          the same object the plain JSON route returns
 *   {"type":"error","error":"..."}          something broke after streaming started
 */
async function sendMaybeStreamed(req, res, tool, work) {
  if (!String(req.headers.accept || "").includes("application/x-ndjson")) {
    res.json(await work(() => {}));
    return;
  }
  res.status(200).set({
    "Content-Type": "application/x-ndjson; charset=utf-8",
    "Cache-Control": "no-cache",
    "X-Accel-Buffering": "no", // nginx: pass each line on at once
  });
  res.flushHeaders();
  const send = (obj) => res.write(JSON.stringify(obj) + "\n");
  const ping = setInterval(() => send({ type: "ping" }), 10_000);
  try {
    send({ type: "result", data: await work(send) });
  } catch (err) {
    console.error(`${tool} stream failed:`, err);
    send({ type: "error", error: "Something went wrong. Please try again." });
  } finally {
    clearInterval(ping);
    res.end();
  }
}

const router = express.Router();

// POST /api/ai/credit-coach   body: { hasCard, paysOnTime, utilization, numCards }
// Streams with "Accept: application/x-ndjson" (see sendMaybeStreamed).
router.post(
  "/credit-coach",
  asyncHandler(async (req, res) => {
    const answers = readCreditAnswers(req.body); // a bad form is still a normal 400
    await sendMaybeStreamed(req, res, "credit-coach", (onProgress) => creditCoach(req.userId, answers, { onProgress }));
  })
);

// POST /api/ai/credit-coach/round
// body: { hasCard, paysOnTime, utilization, numCards,
//         history: [{ id, text, critical, choice: "can" | "cant", round }], final?: true,
//         coachSaid?: [what the coach said in earlier rounds] }
// The browser keeps the history; see ai/tools/coachRounds.js.
router.post(
  "/credit-coach/round",
  asyncHandler(async (req, res) => {
    const answers = readCreditAnswers(req.body);
    const history = rounds.readHistory(req.body.history);
    const wantsFinal = req.body.final === true;
    const coachSaid = rounds.readCoachSaid(req.body.coachSaid);
    await sendMaybeStreamed(req, res, "credit-coach-round", (onProgress) =>
      creditCoachRound(req.userId, answers, history, { wantsFinal, coachSaid, onProgress })
    );
  })
);

export default router;
