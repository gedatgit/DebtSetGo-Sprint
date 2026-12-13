// Shows exactly what the AI Credit Coach sends to the AI for one user, and
// optionally asks the AI and shows its checked answer. Nothing is saved.
//
// Run from debtsetgo_full/server. Against the Docker MySQL (published on 3307):
//   $env:MYSQL_HOST="127.0.0.1"; $env:MYSQL_PORT="3307"; npm run ai:show-input -- demo-overspender@debtsetgo.test
// (the "--" passes the email and options through npm to this script)
//
// Options (the 4 form answers; defaults in brackets):
//   --card=yes|no [yes]   --pays=always|sometimes|rarely [sometimes]
//   --usage=low|medium|high|unknown [high]   --cards=none|one|few|many [one]
//   --prompt   also print the instructions (ai/prompts/credit-coach.md)
//   --ask      also send it to the AI and print the result. Uses the providers in
//              server/.env; if AI_PROVIDERS isn't set, a local Ollama with qwen2.5:3b.
import "dotenv/config";
import { readFileSync } from "node:fs";
import { db } from "../db.js";
import { loadUserContext } from "../ai/context.js";
import { askAI, loadProviders } from "../ai/llm.js";
import * as coach from "../ai/tools/creditCoach.js";
import { readCreditAnswers } from "../routes/ai.js";
import { buildCreditPlan } from "../routes/credit.js";

const args = process.argv.slice(2);
const email = args.find((a) => !a.startsWith("--"));
const opt = (name, fallback) => args.find((a) => a.startsWith(`--${name}=`))?.split("=")[1] ?? fallback;

async function main() {
  if (!email) {
    console.error(
      "Usage: node scripts/ai-show-input.js <email> [--card=yes] [--pays=sometimes] [--usage=high] [--cards=one] [--prompt] [--ask]"
    );
    process.exitCode = 1;
    return;
  }
  const [rows] = await db.execute("SELECT user_id FROM users WHERE email = ?", [email]);
  if (!rows.length) {
    console.error(`No user with email ${email}`);
    process.exitCode = 1;
    return;
  }

  // Same steps as POST /api/ai/credit-coach (routes/ai.js).
  const answers = readCreditAnswers({
    hasCard: opt("card", "yes") === "yes",
    paysOnTime: opt("pays", "sometimes"),
    utilization: opt("usage", "high"),
    numCards: opt("cards", "one"),
  });
  const ctx = await loadUserContext(rows[0].user_id);
  const signals = coach.buildSignals(answers, ctx);
  const charts = coach.buildCharts(answers, signals, ctx);
  const input = coach.buildInput(answers, signals, charts, ctx, buildCreditPlan(answers).tips);
  const system = readFileSync(new URL("../ai/prompts/credit-coach.md", import.meta.url), "utf8");

  if (args.includes("--prompt")) {
    console.log("=== INSTRUCTIONS (system message: ai/prompts/credit-coach.md) ===\n");
    console.log(system);
  }
  console.log("=== DATA (user message, built for this user) ===\n");
  console.log(`DATA:\n${JSON.stringify(input, null, 2)}`);

  if (args.includes("--ask")) {
    const configured = loadProviders();
    const providers = configured.length
      ? configured
      : [
          {
            name: "ollama",
            baseURL: "http://localhost:11434/v1",
            apiKey: "ollama",
            model: "qwen2.5:3b",
            jsonMode: true,
            timeoutMs: 120_000,
          },
        ];
    console.log(`\n=== AI ANSWER (${providers.map((p) => `${p.name}: ${p.model}`).join(", ")}) ===\n`);
    const result = await askAI({
      tool: "ai-show-input",
      system,
      user: input,
      validate: (answer) => coach.validateAnswer(answer, input),
      providers,
      totalTimeoutMs: 240_000, // generous: this is a test, not a page waiting
    });
    console.log(JSON.stringify(result, null, 2));
  }
}

try {
  await main();
} catch (err) {
  console.error("Failed:", err.message);
  process.exitCode = 1;
} finally {
  await db.end();
}
