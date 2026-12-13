// Credit Coach: code finds the signals and computes every number (including the
// "credit health" charts); the AI only picks wording, priorities' text, reminders
// and chart captions. If the AI is unavailable, ruleAnswer() gives a full answer
// from code alone, so the page always works.

import { readToolIds, toolButtons, toolsForAI } from "./appTools.js";

export const FREQUENCIES = {
  weekly: "Weekly",
  monthly: "Monthly",
  before_due_date: "Before each due date",
  once_per_cycle: "Once per billing cycle",
};

// Ties in severity are broken by this order (decision C2: late payments first,
// then overspending and high utilization, then the rest).
const SIGNAL_ORDER = [
  "late_often",
  "late_sometimes",
  "overspending",
  "util_high",
  "no_card",
  "many_cards",
  "doing_well",
  "top_category",
  "has_leftover",
  "no_income_data",
];

const ceil10 = (n) => Math.ceil(n / 10) * 10;
const money = (n) => `$${Math.round(n).toLocaleString("en-US")}`;

// ---------------------------------------------------------------------------
// Signals: facts about this user, each with a severity
//   3 = urgent, 2 = important, 1 = good to know, 0 = context only
// ---------------------------------------------------------------------------

/** Amount to cut per month to stop spending more than income, or null. */
export function cutPerMonth(ctx) {
  const income = ctx.income.current;
  const avg = ctx.spending.avgMonthly;
  if (income == null || avg == null || avg <= income) return null;
  return ceil10(avg - income);
}

/** Full months (not the current one) with income, and how many of them were over it. */
function overspentMonths(ctx) {
  const full = ctx.spending.months.filter((m) => !m.partial && m.income != null);
  return { full: full.length, over: full.filter((m) => m.total > m.income).length };
}

/** "in 2 of the last 3 full months" / "in all of the last 3 full months" */
const overText = ({ full, over }) =>
  over === full ? `in all of the last ${full} full months` : `in ${over} of the last ${full} full months`;

/**
 * @param {object} answers { hasCard, paysOnTime, utilization, numCards } from the form
 * @param {object} ctx     loadUserContext() result
 */
export function buildSignals(answers, ctx) {
  const s = [];
  const add = (id, severity, fact) => s.push({ id, severity, fact });

  if (answers.hasCard && answers.paysOnTime === "rarely") add("late_often", 3, "Pays the card late most months");
  if (answers.hasCard && answers.paysOnTime === "sometimes") add("late_sometimes", 2, "Sometimes pays the card late");
  if (answers.hasCard && answers.utilization === "high") add("util_high", 2, "Uses most of the card limit");
  if (!answers.hasCard) add("no_card", 1, "Has no credit card yet");
  if (answers.hasCard && answers.numCards === "many") add("many_cards", 1, "Has 4 or more cards");

  // Overspending: full months (not the current one) where spending was above that month's income.
  const months = overspentMonths(ctx);
  if (months.full && months.over >= Math.min(2, months.full)) {
    const cut = cutPerMonth(ctx);
    add(
      "overspending",
      2,
      `Spent more than income ${overText(months)}` +
        (cut ? `; cutting about ${money(cut)} a month would stop that` : "")
    );
  }

  if (!s.some((x) => x.severity > 0))
    add("doing_well", 1, "Pays on time, keeps card use low, and spends within income");

  // Context the AI can use to personalize the advice (decision "Additionally": spending habits).
  const top = ctx.spending.topCategory;
  if (top)
    add(
      "top_category",
      0,
      `Biggest spending category: ${top.name}, about ${money(top.avgMonthly)} a month (${top.share}% of spending)`
    );
  if (ctx.leftoverMonthly > 0)
    add("has_leftover", 0, `About ${money(ctx.leftoverMonthly)} left over per month on average`);
  if (ctx.income.current == null) add("no_income_data", 0, "Monthly income not entered");

  return sortSignals(s);
}

export function sortSignals(signals) {
  return [...signals].sort(
    (a, b) => b.severity - a.severity || SIGNAL_ORDER.indexOf(a.id) - SIGNAL_ORDER.indexOf(b.id)
  );
}

/** The signals the user should act on: severity 1+, at most 3, most important first. */
export const prioritySignals = (signals) => signals.filter((x) => x.severity > 0).slice(0, 3);

// ---------------------------------------------------------------------------
// "Credit health" index (illustrative, 0–100). NOT a credit score: we don't
// know the user's score. It uses the published weights of the factors behind
// common scores, and simple, fixed assumptions for how each factor changes.
// ---------------------------------------------------------------------------

export const WEIGHTS = { payment: 0.35, usage: 0.3, history: 0.15, newCredit: 0.1, mix: 0.1 };
const MONTHS = 12;

function startFactors(a) {
  if (!a.hasCard) return { payment: 0.5, usage: 0.5, history: 0, newCredit: 1, mix: 0.2 };
  return {
    payment: { always: 1, sometimes: 0.6, rarely: 0.25 }[a.paysOnTime] ?? 0.6,
    usage: { low: 1, medium: 0.6, high: 0.25, unknown: 0.6 }[a.utilization] ?? 0.6,
    history: 0.3,
    newCredit: { none: 1, one: 1, few: 0.8, many: 0.5 }[a.numCards] ?? 1,
    mix: { none: 0.5, one: 0.5, few: 0.6, many: 0.6 }[a.numCards] ?? 0.5,
  };
}

const lerp = (from, to, m, over) => from + (to - from) * Math.min(1, m / over);

/**
 * Factor values at month m for one path. `changes` is a Set of the habits fixed on
 * this path: empty for "if nothing changes", one id for a single fix, or every
 * priority's id for the "all changes" path.
 */
function factorsAt(m, start, { hasCard, overspending }, changes) {
  const f = { ...start };
  const fixes = (id) => changes.has(id);
  const opensCard = fixes("no_card");
  const ownsCard = hasCard || (opensCard && m >= 1);

  if (ownsCard) f.history = Math.min(1, start.history + 0.02 * (opensCard ? m - 1 : m));

  // Overspending with a card: the gap tends to land on the card, so usage slowly
  // worsens, down to a maxed-out card (0.1), even when it is already high.
  if (hasCard && overspending && !fixes("overspending")) f.usage = Math.max(0.1, start.usage - 0.03 * m);

  if (fixes("late_often") || fixes("late_sometimes")) f.payment = lerp(start.payment, 1, m, MONTHS); // late marks fade slowly
  if (fixes("util_high")) f.usage = lerp(start.usage, 1, m, 3); // usage recovers as soon as balances drop
  if (fixes("many_cards")) f.newCredit = lerp(start.newCredit, 1, m, MONTHS);
  if (opensCard && m >= 1) {
    f.payment = lerp(0.5, 1, m - 1, MONTHS);
    f.usage = 1;
    f.mix = 0.5;
  }
  return f;
}

const indexOf = (f) => Math.round(100 * Object.entries(WEIGHTS).reduce((sum, [k, w]) => sum + w * f[k], 0));

const CHART_TITLES = {
  late_often: () => "If you paid on time every month",
  late_sometimes: () => "If you paid on time every month",
  util_high: () => "If you kept card use under 30% of your limit",
  overspending: (cut) =>
    cut ? `If you cut spending by about ${money(cut)} a month` : "If you kept spending under your income",
  no_card: () => "If you opened a starter card and paid it on time",
  many_cards: () => "If you stopped opening new cards",
};

/** signalId of the extra chart that applies every change at once. */
export const ALL_CHANGES = "all_changes";

/**
 * One chart per priority signal that has a fix we can model: the current path
 * vs. the path with that one habit fixed, over 12 months. With two or more such
 * charts, a last one (ALL_CHANGES) shows every fix made together.
 */
export function buildCharts(answers, signals, ctx) {
  const start = startFactors(answers);
  const opts = { hasCard: answers.hasCard, overspending: signals.some((s) => s.id === "overspending") };
  const cut = cutPerMonth(ctx);
  const none = new Set();

  const chart = (signalId, title, changes) => {
    const points = [];
    for (let m = 0; m <= MONTHS; m++) {
      points.push({
        label: m === 0 ? "Now" : `${m} mo`,
        current: indexOf(factorsAt(m, start, opts, none)),
        improved: indexOf(factorsAt(m, start, opts, changes)),
      });
    }
    const last = points[MONTHS];
    return {
      signalId,
      title,
      points,
      now: points[0].current,
      currentEnd: last.current,
      improvedEnd: last.improved,
      gain: last.improved - last.current,
    };
  };

  const fixable = prioritySignals(signals).filter(
    (s) => CHART_TITLES[s.id] && !(s.id === "overspending" && !answers.hasCard)
  );
  const charts = fixable.map((s) => chart(s.id, CHART_TITLES[s.id](cut), new Set([s.id])));
  if (fixable.length >= 2) {
    charts.push(chart(ALL_CHANGES, "If you made all of these changes", new Set(fixable.map((s) => s.id))));
  }
  return charts;
}

// ---------------------------------------------------------------------------
// Code-written text: used when the AI is unavailable, and to fill any gap in
// the AI's answer.
// ---------------------------------------------------------------------------

function defaultPriority(id, ctx) {
  const cut = cutPerMonth(ctx);
  const top = ctx.spending.topCategory?.name;
  const texts = {
    late_often: [
      "Set up autopay for at least the minimum payment on every card.",
      "Late payments hurt a credit history more than anything else, and autopay means you can't forget.",
    ],
    late_sometimes: [
      "Set up autopay for at least the minimum payment, plus a reminder before each due date.",
      "Even an occasional late payment stays on your report, so making every payment on time matters most.",
    ],
    overspending: [
      cut
        ? `Cut about ${money(cut)} a month${top ? `, starting with ${top}` : ""}.`
        : "Keep your monthly spending below your income.",
      "Spending more than you earn is how card balances start to build up.",
    ],
    util_high: [
      "Pay your balance down so you use less than 30% of your limit.",
      "Using most of your limit makes lenders see you as stretched thin.",
    ],
    no_card: [
      "Consider a student or secured card for one small monthly bill that you pay in full.",
      "Lenders need some credit history before they can judge you, and this builds it safely.",
    ],
    many_cards: [
      "Avoid opening new cards for a while.",
      "Each new application shows up on your report, and new accounts lower the average age of your credit.",
    ],
    doing_well: [
      "Keep paying on time and keeping your balance low.",
      "These are the two habits that matter most, and you already have them.",
    ],
  };
  const [action, why] = texts[id] ?? ["Keep building good habits.", "Small steady habits add up."];
  return { action, why };
}

function defaultCaption(chart) {
  if (chart.signalId === ALL_CHANGES) {
    return chart.gain > 0
      ? `Making all of these changes together could put you about ${chart.gain} points higher after 12 months than if nothing changes.`
      : "Making all of these changes keeps your credit health steady on this illustrative scale.";
  }
  return chart.gain > 0
    ? `After 12 months, this change could put you about ${chart.gain} points higher on this illustrative scale.`
    : "This change keeps your credit health steady on this illustrative scale.";
}

function templateSummary(signals, ctx) {
  const ids = new Set(signals.map((s) => s.id));
  const parts = [];
  if (ids.has("late_often") || ids.has("late_sometimes"))
    parts.push("Paying on time every month is the first thing to fix.");
  if (ids.has("overspending"))
    parts.push("You've been spending more than you earn, which can push balances onto your card.");
  if (ids.has("util_high")) parts.push("Your card balance is high compared with your limit.");
  if (ids.has("no_card")) parts.push("You don't have a credit history yet, so the goal is to start one safely.");
  if (ids.has("doing_well")) parts.push("You're already doing the things that matter most.");
  if (ctx.income.current == null) parts.push("Add your monthly income on the dashboard for more personal tips.");
  return parts.slice(0, 3).join(" ") || "Here are your next steps for building credit.";
}

// ---------------------------------------------------------------------------
// AI input and answer checks
// ---------------------------------------------------------------------------

/** What the AI receives (as DATA). Small, rounded, no personal details. */
export function buildInput(answers, signals, charts, ctx, baselineTips) {
  const top = ctx.spending.topCategory;
  return {
    answers,
    prioritySignals: prioritySignals(signals).map(({ id, severity, fact }) => ({ id, severity, fact })),
    context: signals.filter((s) => s.severity === 0).map(({ id, fact }) => ({ id, fact })),
    // Small models misread negative numbers ("-200" became "$200 left over"),
    // so a shortfall is sent as its own positive number.
    money: {
      incomeMonthly: ctx.income.current,
      avgSpendingMonthly: ctx.spending.avgMonthly,
      leftOverEachMonth: ctx.leftoverMonthly > 0 ? ctx.leftoverMonthly : null,
      shortEachMonth: ctx.leftoverMonthly < 0 ? -ctx.leftoverMonthly : null,
      cutPerMonth: cutPerMonth(ctx),
      topCategory: top ? { name: top.name, avgMonthly: top.avgMonthly, sharePercent: top.share } : null,
    },
    // The user's own transactions and income, month by month (full months only, oldest first).
    spendingByMonth: ctx.spending.months
      .filter((m) => !m.partial)
      .reverse()
      .map((m) => ({ month: m.month, spent: m.total, income: m.income })),
    // Average spending per category per month, biggest first. "bill" = hard to cut (e.g. Utilities).
    spendingByCategory: ctx.spending.categoryAvg
      .slice(0, 6)
      .map((c) => ({ name: c.name, avgMonthly: c.avgMonthly, kind: c.fixed ? "bill" : "flexible" })),
    charts: charts.map((c) => ({
      id: c.signalId,
      title: c.title,
      pointsNow: c.now,
      pointsIn12MonthsIfNothingChanges: c.currentEnd,
      pointsIn12MonthsWithChange: c.improvedEnd,
      gain: c.gain,
    })),
    baselineTips,
    // The app's tools; each priority may link to 1-2 of them (appTools.js).
    tools: toolsForAI(),
  };
}

/**
 * Tips from the user's own spending (not from the form), shown first in "All tips".
 * Only for signals this user actually has. Each: { text, critical }; overspending
 * is critical (it is how card debt starts).
 */
export function spendingTips(signals, ctx) {
  const has = (id) => signals.some((s) => s.id === id);
  const tips = [];
  if (has("overspending")) {
    const cut = cutPerMonth(ctx);
    tips.push({
      text:
        `You spent more than your income ${overText(overspentMonths(ctx))}.` +
        (cut ? ` Cutting about ${money(cut)} a month would stop that.` : "") +
        " Spending more than you earn is how card balances build up.",
      critical: true,
    });
  }
  const top = ctx.spending.topCategory;
  if (top && (has("overspending") || top.share >= 30)) {
    tips.push({
      text:
        `Your biggest flexible spending is ${top.name}, about ${money(top.avgMonthly)} a month (${top.share}% of spending). ` +
        "A budget for it on the Budget page is the easiest place to start cutting.",
      critical: false,
    });
  }
  if (has("has_leftover")) {
    tips.push({
      text: `You have about ${money(ctx.leftoverMonthly)} left over each month. Setting part of it aside builds an emergency fund, so you never need the card for surprises.`,
      critical: false,
    });
  }
  if (has("no_income_data")) {
    tips.push({
      text: "Add your monthly income on the dashboard so the coach can compare it with your spending.",
      critical: false,
    });
  }
  return tips;
}

/**
 * The "All tips" list the user marks as "I can do this" / "I can't do this":
 * spending tips first, then the ones from the form answers. Ids are t1, t2, …
 */
export function tipList(signals, ctx, rulePlan) {
  const critical = new Set(rulePlan.critical ?? []);
  return [...spendingTips(signals, ctx), ...rulePlan.tips.map((text) => ({ text, critical: critical.has(text) }))].map(
    (t, i) => ({ id: `t${i + 1}`, ...t })
  );
}

// Reminder topics that only fit users with a matching problem. A reminder about a
// problem the user doesn't have (e.g. late fees for someone who always pays on
// time) is sent back to the model to fix.
const REMINDER_TOPICS = [
  {
    re: /\blate\b|\bon time\b/i,
    fits: (a) => a.hasCard && a.paysOnTime !== "always",
    why: "talks about paying late or on time, but this student always pays on time",
  },
  {
    re: /utili[sz]ation|credit limit|\bof (your|the) limit\b/i,
    fits: (a) => a.hasCard && a.utilization !== "low",
    why: "talks about card utilization, but this student's utilization is already low",
  },
];

function checkReminderTopic(value, answers, where) {
  for (const t of REMINDER_TOPICS) {
    if (t.re.test(value) && !t.fits(answers)) {
      throw new Error(`${where} ${t.why}. Remind them about something from DATA.prioritySignals instead`);
    }
  }
}

const BANNED = [
  /\bvisa\b/i,
  /\bmaster ?card\b/i,
  /\bamerican express\b/i,
  /\bamex\b/i,
  /\bdiscover (it|card)\b/i,
  /\bchase\b/i,
  /\bcapital one\b/i,
  /\bciti(bank)?\b/i,
  /\bwells fargo\b/i,
  /\bbank of america\b/i,
  /\bsynchrony\b/i,
  /\bbarclays\b/i,
  /\bguarantee/i,
  /\bcredit score of\b/i,
];

/** Every number in the text must come from DATA (small counts like "3 months" are fine). */
function checkNumbers(text, allowed, where) {
  for (const match of text.matchAll(/\d[\d,]*(?:\.\d+)?/g)) {
    const n = Number(match[0].replace(/,/g, ""));
    if (n <= 12 || allowed.has(n) || allowed.has(Math.round(n / 10) * 10)) continue;
    throw new Error(`${where} uses the number ${match[0]}, which is not in DATA. Use only numbers from DATA`);
  }
}

/**
 * A text that is too long is cut back to its first whole sentences that fit,
 * instead of being rejected (a retry costs a slow local model another minute).
 * Text with no sentence that fits is left as it is, so the length check rejects it.
 */
export function fitSentences(value, max) {
  if (typeof value !== "string" || value.length <= max) return value;
  const sentences = value.trim().split(/(?<=[.!?])\s+/);
  let out = "";
  for (const s of sentences) {
    const next = out ? `${out} ${s}` : s;
    if (next.length > max) break;
    out = next;
  }
  return out || value;
}

function checkText(value, where, { min = 1, max }) {
  if (typeof value !== "string" || value.trim().length < min) throw new Error(`${where} must be a non-empty string`);
  if (value.length > max) throw new Error(`${where} must be at most ${max} characters`);
  for (const re of BANNED) if (re.test(value)) throw new Error(`${where} names a brand or makes a promise; remove it`);
}

/**
 * Text checker for one AI answer: length, no brands or promises, and only numbers
 * that appear in `input` (what the AI was sent). Used by every Credit Coach step.
 */
export function textChecker(input) {
  const allowed = new Set([...JSON.stringify(input).matchAll(/\d+(?:\.\d+)?/g)].map((m) => Number(m[0])));
  return (v, where, opts) => {
    checkText(v, where, opts);
    checkNumbers(v, allowed, where);
    return v.trim();
  };
}

/**
 * Checks the AI's JSON. Throws with a reason the model can act on, or returns
 * the answer trimmed to the expected fields. Missing priorities or captions
 * are not errors: finalize() fills them from code.
 */
export function validateAnswer(answer, input) {
  const priorityIds = input.prioritySignals.map((s) => s.id);
  const chartIds = input.charts.map((c) => c.id);
  const text = textChecker(input);

  const summary = text(fitSentences(answer.summary, 400), "summary", { min: 20, max: 400 });

  if (!Array.isArray(answer.priorities)) throw new Error("priorities must be a list");
  const seen = new Set();
  const priorities = answer.priorities.slice(0, 3).map((p, i) => {
    if (!priorityIds.includes(p?.signalId)) {
      throw new Error(`priorities[${i}].signalId "${p?.signalId}" is not allowed; use only: ${priorityIds.join(", ")}`);
    }
    if (seen.has(p.signalId)) throw new Error(`priorities has "${p.signalId}" twice`);
    seen.add(p.signalId);
    return {
      signalId: p.signalId,
      action: text(p.action, `priorities[${i}].action`, { max: 160 }),
      why: text(p.why, `priorities[${i}].why`, { max: 220 }),
      tools: readToolIds(p.tools),
    };
  });

  const reminders = (Array.isArray(answer.reminders) ? answer.reminders : []).slice(0, 3).map((r, i) => {
    if (!(r?.frequency in FREQUENCIES)) {
      throw new Error(`reminders[${i}].frequency must be one of: ${Object.keys(FREQUENCIES).join(", ")}`);
    }
    const value = text(r.text, `reminders[${i}].text`, { max: 160 });
    checkReminderTopic(value, input.answers, `reminders[${i}].text`);
    return { text: value, frequency: r.frequency };
  });

  const charts = (Array.isArray(answer.charts) ? answer.charts : []).map((c, i) => {
    if (!chartIds.includes(c?.signalId)) {
      throw new Error(
        `charts[${i}].signalId "${c?.signalId}" is not allowed; use only: ${chartIds.join(", ") || "(none)"}`
      );
    }
    return { signalId: c.signalId, caption: text(c.caption, `charts[${i}].caption`, { max: 220 }) };
  });

  return { summary, priorities, reminders, charts };
}

// ---------------------------------------------------------------------------
// The final answer the route returns
// ---------------------------------------------------------------------------

function ruleReminders(rulePlan) {
  return rulePlan.reminders.map((r) => ({ text: r.text, frequencyLabel: r.suggestedFrequency }));
}

/** Answer built from code only (AI off, out of quota, or every provider failed). */
export function ruleAnswer({ signals, charts, ctx, rulePlan }) {
  return {
    summary: templateSummary(signals, ctx),
    // No AI, no tool buttons: only the AI decides which tools help.
    priorities: prioritySignals(signals).map((s) => ({
      signalId: s.id,
      severity: s.severity,
      ...defaultPriority(s.id, ctx),
      tools: [],
      byAI: false,
    })),
    reminders: ruleReminders(rulePlan),
    charts: charts.map((c) => ({ ...c, caption: defaultCaption(c) })),
  };
}

/**
 * Merges a checked AI answer with code: priorities in severity order, any
 * priority or caption the AI skipped filled from code, every chart shown.
 */
export function finalize(aiAnswer, { signals, charts, ctx, rulePlan }) {
  const byId = new Map(aiAnswer.priorities.map((p) => [p.signalId, p]));
  const captions = new Map(aiAnswer.charts.map((c) => [c.signalId, c.caption]));

  // Charts: in the AI's order first, then any it left out.
  const order = [...aiAnswer.charts.map((c) => c.signalId), ...charts.map((c) => c.signalId)];
  const chartsOut = [...new Set(order)]
    .filter((id) => id !== ALL_CHANGES)
    .concat(charts.some((c) => c.signalId === ALL_CHANGES) ? [ALL_CHANGES] : []) // "all changes" always last
    .map((id) => charts.find((c) => c.signalId === id))
    .filter(Boolean)
    .map((c) => ({ ...c, caption: captions.get(c.signalId) ?? defaultCaption(c) }));

  return {
    summary: aiAnswer.summary,
    priorities: prioritySignals(signals).map((s) => {
      const p = byId.get(s.id);
      return p
        ? {
            signalId: s.id,
            severity: s.severity,
            action: p.action,
            why: p.why,
            tools: toolButtons(p.tools),
            byAI: true,
          }
        : { signalId: s.id, severity: s.severity, ...defaultPriority(s.id, ctx), tools: [], byAI: false };
    }),
    reminders: aiAnswer.reminders.length
      ? aiAnswer.reminders.map((r) => ({ text: r.text, frequencyLabel: FREQUENCIES[r.frequency] }))
      : ruleReminders(rulePlan),
    charts: chartsOut,
  };
}
