// Tests for the AI Credit Coach: context building, signals, charts, answer
// checks and the route logic. No database and no real AI.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildContext } from "../ai/context.js";
import * as coach from "../ai/tools/creditCoach.js";
import { buildCreditPlan } from "../routes/credit.js";

process.env.JWT_SECRET ??= "test-secret";
const { creditCoach, readCreditAnswers } = await import("../routes/ai.js");

const NOW = new Date(2026, 11, 9); // 9 Dec 2026: Dec is partial, Sep–Nov are full

/** Spending rows for the given months: { "2026-11": { Food: 800, Rent: 900 }, ... } */
function spendingRows(byMonth) {
  return Object.entries(byMonth).flatMap(([key, cats]) => {
    const [year, month] = key.split("-").map(Number);
    return Object.entries(cats).map(([category, total]) => ({ year, month, category, total }));
  });
}

const overspender = () =>
  buildContext(
    {
      profile: { age: 20, state: "Georgia", credit_card_owned: 1 },
      income: [{ month: "2026-01", amount: 1800 }],
      spending: spendingRows({
        "2026-12": { Food: 200 },
        "2026-11": { Food: 900, Rent: 1100 },
        "2026-10": { Food: 800, Rent: 1100 },
        "2026-09": { Food: 500, Rent: 1100 },
        "2026-08": { Food: 9999 }, // too old, ignored
      }),
      goals: [],
    },
    NOW
  );

const saver = () =>
  buildContext(
    {
      profile: null,
      income: [{ month: "2026-01", amount: 2200 }],
      spending: spendingRows({ "2026-11": { Food: 600 }, "2026-10": { Food: 700 } }),
      goals: [],
    },
    NOW
  );

const answers = (over = {}) => ({ hasCard: true, paysOnTime: "always", utilization: "low", numCards: "one", ...over });

// ---- context ----

test("buildContext: full months, partial month, averages and top category", () => {
  const ctx = overspender();
  assert.deepEqual(
    ctx.spending.months.map((m) => [m.month, m.partial, m.total]),
    [
      ["2026-12", true, 200],
      ["2026-11", false, 2000],
      ["2026-10", false, 1900],
      ["2026-09", false, 1600],
    ]
  );
  assert.equal(ctx.spending.avgMonthly, 1830); // (2000+1900+1600)/3 = 1833 → 1830
  assert.equal(ctx.leftoverMonthly, -30);
  // Rent is bigger, but it's a fixed bill, so the place to cut is Food.
  assert.deepEqual(ctx.spending.topCategory, { name: "Food", avgMonthly: 730, share: 40 });
  assert.equal(ctx.profile.ageBand, "18-24");
  assert.equal("name" in ctx.profile || "email" in ctx.profile, false);
});

test("buildContext: no data at all", () => {
  const ctx = buildContext({ profile: null, income: [], spending: [], goals: [] }, NOW);
  assert.equal(ctx.income.current, null);
  assert.equal(ctx.spending.avgMonthly, null);
  assert.equal(ctx.leftoverMonthly, null);
  assert.equal(ctx.spending.topCategory, null);
});

// ---- signals ----

test("signals: late payments come first, then overspending and high usage", () => {
  const ids = coach
    .buildSignals(answers({ paysOnTime: "sometimes", utilization: "high" }), overspender())
    .map((s) => s.id);
  assert.deepEqual(ids.slice(0, 3), ["late_sometimes", "overspending", "util_high"]);
});

test("signals: paying late most months is severity 3", () => {
  const [first] = coach.buildSignals(answers({ paysOnTime: "rarely" }), saver());
  assert.deepEqual([first.id, first.severity], ["late_often", 3]);
});

test("signals: overspending carries the cut amount computed in code", () => {
  const s = coach.buildSignals(answers(), overspender()).find((x) => x.id === "overspending");
  assert.match(s.fact, /2 of the last 3 full months/);
  assert.equal(coach.cutPerMonth(overspender()), 30);
});

test("signals: someone doing well gets doing_well and context only", () => {
  const ids = coach.buildSignals(answers(), saver()).map((s) => s.id);
  assert.deepEqual(ids, ["doing_well", "top_category", "has_leftover"]);
});

test("signals: no card skips card questions", () => {
  const a = readCreditAnswers({ hasCard: false, paysOnTime: "rarely", utilization: "high", numCards: "many" });
  const ids = coach.buildSignals(a, saver()).map((s) => s.id);
  assert.equal(ids[0], "no_card");
  assert.equal(ids.includes("late_often") || ids.includes("util_high"), false);
});

// ---- charts ----

test("charts: one per priority signal, improved path ends higher", () => {
  const a = answers({ paysOnTime: "sometimes", utilization: "high", numCards: "many" });
  const signals = coach.buildSignals(a, overspender());
  const charts = coach.buildCharts(a, signals, overspender());
  assert.deepEqual(
    charts.map((c) => c.signalId),
    ["late_sometimes", "overspending", "util_high", coach.ALL_CHANGES]
  );
  for (const c of charts) {
    assert.equal(c.points.length, 13);
    assert.ok(c.gain > 0, `${c.signalId} should improve`);
    assert.ok(c.points.every((p) => p.current >= 0 && p.improved <= 100));
  }
  assert.match(charts[1].title, /\$30 a month/);
});

test("charts: no overspending chart without a card, starter-card chart instead", () => {
  const a = readCreditAnswers({ hasCard: false, paysOnTime: "always", utilization: "low", numCards: "none" });
  const charts = coach.buildCharts(a, coach.buildSignals(a, overspender()), overspender());
  assert.deepEqual(
    charts.map((c) => c.signalId),
    ["no_card"]
  );
});

// ---- answer checks ----

function setup(a = answers({ paysOnTime: "sometimes" }), ctx = overspender()) {
  const signals = coach.buildSignals(a, ctx);
  const charts = coach.buildCharts(a, signals, ctx);
  const rulePlan = buildCreditPlan(a);
  const input = coach.buildInput(a, signals, charts, ctx, rulePlan.tips);
  return { input, parts: { signals, charts, ctx, rulePlan } };
}

const good = () => ({
  summary: "You sometimes pay late and spent more than you earned in 2 of the last 3 months, mostly on Food.",
  priorities: [
    { signalId: "late_sometimes", action: "Turn on autopay for the minimum.", why: "On-time payments matter most." },
    { signalId: "overspending", action: "Cut about $30 a month from Food.", why: "It keeps balances off your card." },
  ],
  reminders: [{ text: "Check your balance mid-cycle.", frequency: "once_per_cycle" }],
  charts: [{ signalId: "overspending", caption: "Spending less keeps your card use from creeping up." }],
});

test("buildInput sends a shortfall as a positive number, never a negative one", () => {
  const { input } = setup();
  assert.equal(input.money.shortEachMonth, 30);
  assert.equal(input.money.leftOverEachMonth, null);
  assert.equal(/[:[,]-\d/.test(JSON.stringify(input)), false, "no negative values");
  // The user's own spending and income are sent month by month and by category.
  assert.deepEqual(
    input.spendingByMonth.map((m) => m.month),
    ["2026-09", "2026-10", "2026-11"]
  );
  assert.deepEqual(input.spendingByCategory[0], { name: "Rent", avgMonthly: 1100, kind: "bill" });
});

test("validateAnswer accepts a good answer", () => {
  const { input } = setup();
  const out = coach.validateAnswer(good(), input);
  assert.equal(out.priorities.length, 2);
});

test("validateAnswer rejects ids that were not sent", () => {
  const { input } = setup();
  const a = good();
  a.priorities[0].signalId = "bankruptcy";
  assert.throws(() => coach.validateAnswer(a, input), /not allowed; use only: late_sometimes, overspending/);
});

test("validateAnswer rejects invented numbers but allows ones from DATA", () => {
  const { input } = setup();
  const a = good();
  a.priorities[1].action = "Save $5,000 this year.";
  assert.throws(() => coach.validateAnswer(a, input), /5,000/);
  a.priorities[1].action = "Your spending averages $1,830 against $1,800 of income.";
  assert.doesNotThrow(() => coach.validateAnswer(a, input));
});

test("validateAnswer rejects brands, promises and bad frequencies", () => {
  const { input } = setup();
  const brand = good();
  brand.priorities[0].action = "Get a Capital One student card.";
  assert.throws(() => coach.validateAnswer(brand, input), /brand/);
  const freq = good();
  freq.reminders[0].frequency = "daily";
  assert.throws(() => coach.validateAnswer(freq, input), /frequency/);
  const dup = good();
  dup.priorities[1].signalId = "late_sometimes";
  assert.throws(() => coach.validateAnswer(dup, input), /twice/);
});

test("finalize fills a skipped priority and caption from code, in severity order", () => {
  const { input, parts } = setup();
  const a = good();
  a.priorities = [a.priorities[1]]; // only overspending
  a.charts = [];
  const out = coach.finalize(coach.validateAnswer(a, input), parts);
  assert.deepEqual(
    out.priorities.map((p) => [p.signalId, p.byAI]),
    [
      ["late_sometimes", false],
      ["overspending", true],
    ]
  );
  assert.equal(out.charts.length, parts.charts.length);
  assert.ok(out.charts.every((c) => c.caption));
});

// ---- the route logic ----

test("creditCoach returns the AI answer when the AI succeeds", async () => {
  let sent;
  const ask = async ({ user, validate }) => {
    sent = user;
    return { ok: true, provider: "fake", data: validate(good()) };
  };
  const res = await creditCoach(1, answers({ paysOnTime: "sometimes" }), {
    loadContext: async () => overspender(),
    ask,
  });
  assert.equal(res.source, "ai");
  assert.equal(res.provider, "fake");
  assert.equal(res.priorities[0].signalId, "late_sometimes");
  assert.ok(res.tips.length > 0);
  assert.deepEqual(res.basedOn.months, ["2026-09", "2026-10", "2026-11"]);
  assert.equal(res.basedOn.avgSpendingMonthly, 1830);
  // What the AI saw has no personal details.
  assert.equal(/Georgia|"age"|email|fullName/.test(JSON.stringify(sent)), false);
});

test("creditCoach falls back to rules with the reason when the AI fails", async () => {
  const ask = async () => ({ ok: false, reason: "all_failed" });
  const res = await creditCoach(1, answers({ paysOnTime: "rarely" }), { loadContext: async () => saver(), ask });
  assert.equal(res.source, "rules");
  assert.equal(res.reason, "all_failed");
  assert.equal(res.priorities[0].signalId, "late_often");
  assert.ok(res.summary.length > 0);
  assert.ok(res.charts.length > 0 && res.charts.every((c) => c.caption));
});

// ---- tips and reminders that fit the user ----

test("signals: overspending every month says 'all of the last 3', not '3 of the last 3'", () => {
  const some = coach.buildSignals(answers(), overspender()).find((x) => x.id === "overspending");
  assert.match(some.fact, /in 2 of the last 3 full months/);
  const always = buildContext(
    {
      profile: null,
      income: [{ month: "2026-01", amount: 1000 }],
      spending: spendingRows({ "2026-11": { Food: 1200 }, "2026-10": { Food: 1300 }, "2026-09": { Food: 1100 } }),
      goals: [],
    },
    NOW
  );
  const all = coach.buildSignals(answers(), always).find((x) => x.id === "overspending");
  assert.match(all.fact, /in all of the last 3 full months/);
});

test("spendingTips: overspender gets the shortfall and top category, saver gets the leftover", () => {
  const ctx = overspender();
  const tips = coach.spendingTips(coach.buildSignals(answers(), ctx), ctx).map((t) => t.text);
  assert.match(tips[0], /more than your income in 2 of the last 3 full months/);
  assert.ok(tips.some((t) => /Food/.test(t)));
  const sctx = saver();
  const stips = coach.spendingTips(coach.buildSignals(answers(), sctx), sctx).map((t) => t.text);
  assert.ok(stips.some((t) => /left over each month/.test(t)));
  assert.equal(
    stips.some((t) => /more than your income/.test(t)),
    false
  );
});

test("buildCreditPlan: tips follow the answers", () => {
  const onTime = buildCreditPlan(answers()).tips.join(" ");
  assert.doesNotMatch(onTime, /at least the minimum payment before/); // always pays on time
  assert.doesNotMatch(onTime, /full statement balance/); // utilization already low
  const late = buildCreditPlan(answers({ paysOnTime: "sometimes", utilization: "high" })).tips.join(" ");
  assert.match(late, /at least the minimum payment/);
  assert.match(late, /full statement balance/);
  const noCard = buildCreditPlan({
    hasCard: false,
    paysOnTime: "always",
    utilization: "unknown",
    numCards: "none",
  }).tips.join(" ");
  assert.doesNotMatch(noCard, /minimum payment|statement balance/);
});

test("validateAnswer sends back reminders about problems the user doesn't have", () => {
  const ctx = overspender();
  const signals = coach.buildSignals(answers(), ctx);
  const input = coach.buildInput(answers(), signals, coach.buildCharts(answers(), signals, ctx), ctx, []);
  const base = {
    summary: "You spend more than you earn each month, so cutting back is the first step.",
    priorities: [],
    charts: [],
  };
  const withReminder = (text) => ({ ...base, reminders: [{ text, frequency: "monthly" }] });
  assert.throws(
    () => coach.validateAnswer(withReminder("Pay the full balance early to avoid late fees."), input),
    /always pays on time/
  );
  assert.throws(
    () => coach.validateAnswer(withReminder("Keep your utilization low."), input),
    /utilization is already low/
  );
  assert.doesNotThrow(() => coach.validateAnswer(withReminder("Track your spending against your budget."), input));
  // The same late-payment reminder is fine for someone who sometimes pays late.
  const late = answers({ paysOnTime: "sometimes" });
  const lsig = coach.buildSignals(late, ctx);
  const linput = coach.buildInput(late, lsig, coach.buildCharts(late, lsig, ctx), ctx, []);
  assert.doesNotThrow(() => coach.validateAnswer(withReminder("Set a reminder so you never pay late."), linput));
});

test("creditCoach reports each model it tries and puts spending tips first", async () => {
  const events = [];
  const ask = async ({ onAttempt, validate }) => {
    onAttempt({ provider: "ollama", model: "qwen", index: 0, previous: null });
    onAttempt({ provider: "ollama", model: "llama", index: 1, previous: "qwen" });
    return {
      ok: true,
      provider: "ollama",
      model: "llama",
      data: validate({
        summary: "You spend more than you earn each month, so start there.",
        priorities: [],
        reminders: [],
        charts: [],
      }),
    };
  };
  const res = await creditCoach(1, answers(), {
    loadContext: async () => overspender(),
    ask,
    onProgress: (e) => events.push(e),
  });
  assert.deepEqual(
    events.map((e) => [e.model, e.fallback]),
    [
      ["qwen", false],
      ["llama", true],
    ]
  );
  assert.equal(res.model, "llama");
  assert.match(res.tips[0].text, /more than your income/);
  assert.equal(res.tips[0].critical, true);
  assert.equal(res.tips[0].id, "t1");
});

test("fitSentences cuts a long summary back to whole sentences", () => {
  const long = "First sentence here. " + "Second one is a little longer than that. ".repeat(12);
  const out = coach.fitSentences(long, 100);
  assert.ok(out.length <= 100 && out.endsWith("."));
  assert.equal(coach.fitSentences("short.", 100), "short.");
  assert.equal(coach.fitSentences("x".repeat(150), 100), "x".repeat(150)); // nothing fits: left for the check to reject
});

test("charts: with two or more fixes, a last 'all changes' chart beats every single fix", () => {
  const a = answers({ paysOnTime: "sometimes", utilization: "high" });
  const ctx = overspender();
  const charts = coach.buildCharts(a, coach.buildSignals(a, ctx), ctx);
  const all = charts.at(-1);
  assert.equal(all.signalId, coach.ALL_CHANGES);
  assert.equal(all.now, charts[0].now);
  for (const c of charts.slice(0, -1)) assert.ok(all.improvedEnd >= c.improvedEnd, `${c.signalId}`);
  // Only one fix: no combined chart (it would be the same as that one).
  const one = coach.buildCharts(
    answers({ paysOnTime: "sometimes" }),
    coach.buildSignals(answers({ paysOnTime: "sometimes" }), saver()),
    saver()
  );
  assert.equal(
    one.some((c) => c.signalId === coach.ALL_CHANGES),
    false
  );
});

test("finalize keeps the 'all changes' chart last and captions it", () => {
  const a = answers({ paysOnTime: "sometimes" });
  const ctx = overspender();
  const signals = coach.buildSignals(a, ctx);
  const charts = coach.buildCharts(a, signals, ctx);
  const out = coach.finalize(
    {
      summary: "x".repeat(30),
      priorities: [],
      reminders: [],
      charts: [{ signalId: coach.ALL_CHANGES, caption: "All together." }],
    },
    { signals, charts, ctx, rulePlan: buildCreditPlan(a) }
  );
  assert.equal(out.charts.at(-1).signalId, coach.ALL_CHANGES);
  assert.equal(out.charts.at(-1).caption, "All together.");
});

test("only one tip per serious problem is critical", async () => {
  const plan = buildCreditPlan({ hasCard: true, paysOnTime: "sometimes", utilization: "high", numCards: "one" });
  assert.deepEqual(plan.critical, [
    "Set up automatic payments for at least the minimum amount to avoid late fees.",
    "Your credit utilization seems high. Aim to use less than 30% of your total limit.",
  ]);
  assert.equal(
    buildCreditPlan({ hasCard: true, paysOnTime: "rarely", utilization: "low", numCards: "one" }).critical.length,
    1
  );
  assert.equal(
    buildCreditPlan({ hasCard: true, paysOnTime: "always", utilization: "low", numCards: "one" }).critical.length,
    0
  );
});

// ---- tool buttons on priorities (ai/tools/appTools.js) ----

test("tools: the AI gets the tool list; its picks are checked and become buttons", async () => {
  const { APP_TOOLS } = await import("../ai/tools/appTools.js");
  const { input, parts } = setup();
  assert.deepEqual(
    input.tools.map((t) => t.id),
    APP_TOOLS.map((t) => t.id)
  );
  assert.equal("path" in input.tools[0], false, "the AI doesn't need paths");

  const a = good();
  a.priorities[0].tools = ["library"];
  a.priorities[1].tools = ["budget", "budget", "made_up", "transactions", "goals"]; // repeat, unknown, too many
  const checked = coach.validateAnswer(a, input);
  assert.deepEqual(checked.priorities[0].tools, ["library"]);
  assert.deepEqual(checked.priorities[1].tools, ["budget", "transactions"]);

  const out = coach.finalize(checked, parts);
  const over = out.priorities.find((p) => p.signalId === "overspending");
  assert.deepEqual(over.tools[0], { id: "budget", label: "Set a budget", path: "/budget", demo: false });
});

test("tools: none when the AI picks none, skips a priority, or is off", () => {
  const { input, parts } = setup();
  const a = good();
  a.priorities = [a.priorities[0]]; // no tools field, and overspending skipped
  const out = coach.finalize(coach.validateAnswer(a, input), parts);
  assert.ok(out.priorities.every((p) => p.tools.length === 0));
  assert.ok(coach.ruleAnswer(parts).priorities.every((p) => p.tools.length === 0));
});
