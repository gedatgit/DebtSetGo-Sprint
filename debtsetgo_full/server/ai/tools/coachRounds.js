// Credit Coach rounds: the user marks each tip "I can do this" / "I can't do this".
// The "can't" ones go to the AI, which suggests 1–3 easier alternatives; this
// repeats for up to MAX_ROUNDS rounds, then the AI writes a final plan.
//
// Every round is its own small AI call (a local 3B model has a 4,096-token
// context): a short prompt, a compact profile made by code, and the history as
// one-liners. The AI never sees earlier chat turns. The browser keeps the history
// and sends it each time; the server keeps nothing between rounds.
import { HttpError } from "../../lib/errors.js";
import { cutPerMonth, prioritySignals, textChecker } from "./creditCoach.js";

/** Suggestion rounds after the first list of tips; then the final plan. */
export const MAX_ROUNDS = 3;
const MAX_ITEMS = 40;

// ---------------------------------------------------------------------------
// Input from the browser
// ---------------------------------------------------------------------------

/**
 * Checks the history the browser sends:
 * [{ id, text, critical, choice: "can" | "cant", round, replaces? }] (round 0 = the
 * first tips; replaces = the id of the tip a suggestion was offered instead of).
 */
export function readHistory(value) {
  if (!Array.isArray(value) || value.length === 0) throw new HttpError(400, "history must be a non-empty list");
  if (value.length > MAX_ITEMS) throw new HttpError(400, `history can have at most ${MAX_ITEMS} items`);
  return value.map((item, i) => {
    const text = typeof item?.text === "string" ? item.text.trim() : "";
    if (!text || text.length > 300) throw new HttpError(400, `history[${i}].text must be 1–300 characters`);
    if (item.choice !== "can" && item.choice !== "cant")
      throw new HttpError(400, `history[${i}].choice must be "can" or "cant"`);
    const round = Number(item.round);
    if (!Number.isInteger(round) || round < 0 || round > MAX_ROUNDS)
      throw new HttpError(400, `history[${i}].round must be 0–${MAX_ROUNDS}`);
    const id = String(item.id ?? "").slice(0, 12) || `h${i + 1}`;
    const replaces = typeof item.replaces === "string" && item.replaces ? item.replaces.slice(0, 12) : null;
    return { id, text, critical: item.critical === true, choice: item.choice, round, replaces };
  });
}

/** The round just answered (the highest one in the history). */
export const lastRound = (history) => Math.max(...history.map((h) => h.round));

/** True when the next step is the final plan, not more suggestions. */
export function isFinalStep(history, wantsFinal) {
  const round = lastRound(history);
  const cantNow = history.some((h) => h.round === round && h.choice === "cant");
  return wantsFinal || round >= MAX_ROUNDS || !cantNow;
}

// ---------------------------------------------------------------------------
// What the AI receives (small on purpose)
// ---------------------------------------------------------------------------

/**
 * What the coach said in earlier rounds (the browser sends it back), so the AI
 * doesn't repeat itself. One string per round, at most MAX_ROUNDS; anything else is dropped.
 */
export function readCoachSaid(value) {
  if (!Array.isArray(value)) return [];
  return value
    .filter((v) => typeof v === "string" && v.trim())
    .slice(0, MAX_ROUNDS)
    .map((v) => v.trim().slice(0, 700)); // one round: message (≤300) + criticalNote (≤300)
}

/** "rising" / "falling" / "steady" from the first to the last full month. */
export function trendOf(first, last) {
  if (first == null || last == null) return null;
  const diff = last - first;
  const step = Math.max(20, Math.abs(first) * 0.1);
  return diff >= step ? "rising" : diff <= -step ? "falling" : "steady";
}

/**
 * The picture of the student the AI gets for rounds and the final plan, made by
 * code: money per month, every category with its budget and trend, and goals.
 * No age, state, name or email.
 */
export function buildProfile(answers, signals, ctx) {
  const top = ctx.spending.topCategory;
  const full = ctx.spending.months
    .filter((m) => !m.partial)
    .slice()
    .reverse(); // oldest first
  const now = ctx.spending.months.find((m) => m.partial);
  const first = full[0],
    last = full[full.length - 1];
  const budget = new Map((ctx.budgets ?? []).map((b) => [b.category, b.monthly]));
  return {
    hasCard: answers.hasCard,
    paysOnTime: answers.hasCard ? answers.paysOnTime : null,
    cardUse: answers.hasCard ? answers.utilization : null,
    incomeMonthly: ctx.income.current,
    avgSpendingMonthly: ctx.spending.avgMonthly,
    shortEachMonth: ctx.leftoverMonthly < 0 ? -ctx.leftoverMonthly : null,
    leftOverEachMonth: ctx.leftoverMonthly > 0 ? ctx.leftoverMonthly : null,
    cutPerMonth: cutPerMonth(ctx),
    biggestFlexibleCategory: top ? { name: top.name, avgMonthly: top.avgMonthly } : null,
    problems: prioritySignals(signals).map((s) => s.fact),
    // Full months, oldest first.
    months: full.map((m) => ({ month: m.month, income: m.income, spent: m.total, byCategory: m.byCategory })),
    thisMonthSoFar: now ? { month: now.month, spent: now.total, byCategory: now.byCategory } : null,
    // Every category, biggest first. fixed = a bill that is hard to cut (rent, utilities).
    categories: ctx.spending.categoryAvg.map((c) => {
      const from = first?.byCategory[c.name] ?? 0,
        to = last?.byCategory[c.name] ?? 0;
      return {
        name: c.name,
        avgMonthly: c.avgMonthly,
        fixed: c.fixed,
        budget: budget.get(c.name) ?? null,
        overBudget: budget.has(c.name) ? c.avgMonthly > budget.get(c.name) : null,
        trend: full.length >= 2 ? trendOf(from, to) : null,
      };
    }),
    goals: (ctx.goals ?? []).map((g) => ({
      name: g.name,
      target: g.target,
      monthsLeft: g.monthsLeft,
      neededPerMonth: g.neededPerMonth,
    })),
  };
}

// What a tip is about, so a small model knows what its alternative must fix.
const TOPICS = [
  [/more than your income|spent more|spending more|write down every purchase/i, "spending more than they earn"],
  [/late|minimum|due date|on time|autopay|automatic payments|reminder/i, "paying the card on time"],
  [/utili[sz]ation|limit|statement|extra payment|balance|debit/i, "using too much of the card limit"],
  [/biggest|budget|category|food/i, "cutting their biggest spending category"],
  [/left over|emergency|aside|sav/i, "saving money"],
  [/secured card|first card|no credit card/i, "getting a first card"],
];
export const topicOf = (text) => (TOPICS.find(([re]) => re.test(text)) ?? [null, "building good credit habits"])[1];

const short = (h) => ({ id: h.id, about: topicOf(h.text), text: h.text, critical: h.critical });

/** DATA for a suggestion round. */
export function buildRoundInput(profile, history, coachSaid = []) {
  const round = lastRound(history);
  return {
    student: profile,
    yourEarlierMessages: coachSaid,
    cantDoNow: history.filter((h) => h.round === round && h.choice === "cant").map(short),
    canDo: history.filter((h) => h.choice === "can").map((h) => h.text),
    alreadyRejected: history.filter((h) => h.round < round && h.choice === "cant").map((h) => h.text),
    round: round + 1,
    roundsLeftAfterThis: MAX_ROUNDS - (round + 1),
  };
}

/**
 * Groups the history into chains: one per original tip, with every option
 * offered in its place, in order, and how it ended:
 *   "original"    they can do the original tip
 *   "alternative" they said no to it but yes to a later option
 *   "none"        they said no to every option
 * Items whose replaces is missing or unknown (older saved plans) start their own chain.
 */
export function buildChains(history) {
  const byId = new Map(history.map((h) => [h.id, h]));
  const rootOf = (h) => {
    const seen = new Set();
    while (h.replaces && byId.has(h.replaces) && !seen.has(h.id)) {
      seen.add(h.id);
      h = byId.get(h.replaces);
    }
    return h;
  };
  const groups = new Map();
  for (const h of history) {
    const root = rootOf(h);
    if (!groups.has(root.id)) groups.set(root.id, { root, items: [] });
    groups.get(root.id).items.push(h);
  }
  return [...groups.values()].map(({ root, items }, i) => {
    items.sort((a, b) => a.round - b.round);
    const outcome = root.choice === "can" ? "original" : items.some((x) => x.choice === "can") ? "alternative" : "none";
    return {
      id: `c${i + 1}`,
      about: topicOf(root.text),
      critical: root.critical,
      tried: items.map((x) => ({ id: x.id, round: x.round, text: x.text, answer: x.choice })),
      outcome,
      // Code decides which chains the plan must address in "blockers".
      needsBlocker: outcome === "none" || (root.critical && outcome === "alternative"),
    };
  });
}

/** DATA for the final plan. */
export function buildFinalInput(profile, history, coachSaid = []) {
  const chains = buildChains(history);
  return {
    student: profile,
    yourEarlierMessages: coachSaid,
    chains,
    canDo: history
      .filter((h) => h.choice === "can")
      .map((h) => ({ id: h.id, about: topicOf(h.text), text: h.text, critical: h.critical })),
    mustAddress: chains.filter((c) => c.needsBlocker).map((c) => c.id),
  };
}

// ---------------------------------------------------------------------------
// Checks on the AI's answers
// ---------------------------------------------------------------------------

const hasCriticalCant = (items) => items.some((i) => i.critical);

// Placeholder text from the format example in credit-coach-round.md (a small model may copy it).
const isPlaceholder = (v) => typeof v === "string" && /^<.*>$/.test(v.trim());

const words = (t) => new Set(t.toLowerCase().match(/[a-z]{4,}/g) ?? []);

/** Share of the shorter text's words (4+ letters) that the other text also has. */
export function overlap(a, b) {
  const x = words(a),
    y = words(b);
  const small = x.size <= y.size ? x : y,
    big = small === x ? y : x;
  if (small.size === 0) return 0;
  let same = 0;
  for (const w of small) if (big.has(w)) same++;
  return same / small.size;
}

/**
 * Round answer: { message, criticalNote, suggestions: [{ replaces, text }] } with
 * 1–3 suggestions, each replacing a tip from cantDoNow. Code decides which
 * suggestions are critical (the ones replacing a critical tip) and their ids.
 */
export function validateRound(answer, input) {
  const text = textChecker(input);
  const message = text(answer.message, "message", { min: 10, max: 300 });
  for (const [field, v] of [
    ["message", answer.message],
    ["criticalNote", answer.criticalNote],
  ]) {
    if (isPlaceholder(v)) throw new Error(`${field} copies the example; write your own words for this student`);
  }

  const needNote = hasCriticalCant(input.cantDoNow);
  const note = typeof answer.criticalNote === "string" ? answer.criticalNote.trim() : "";
  if (needNote && note.length < 10) {
    throw new Error(
      "criticalNote is required: a tip in cantDoNow is critical. Say plainly that it matters for their credit"
    );
  }
  const criticalNote = needNote ? text(note, "criticalNote", { max: 300 }) : "";

  if (!Array.isArray(answer.suggestions) || answer.suggestions.length === 0) {
    throw new Error("suggestions must be a list of 1 to 3 items");
  }
  const byId = new Map(input.cantDoNow.map((c) => [c.id, c]));
  const seen = new Set(
    [...input.canDo, ...input.alreadyRejected, ...input.cantDoNow.map((c) => c.text)].map((t) => t.toLowerCase())
  );
  const earlier = [...input.alreadyRejected, ...input.canDo];
  // A bad suggestion is dropped (code fills the gap, see fillMissing); the AI is
  // only asked again when none of its suggestions pass.
  const suggestions = [];
  const problems = [];
  answer.suggestions.slice(0, 3).forEach((s, i) => {
    try {
      const replaced = byId.get(s?.replaces);
      if (!replaced) {
        throw new Error(
          `suggestions[${i}].replaces "${s?.replaces}" is not allowed; use one of: ${[...byId.keys()].join(", ")}`
        );
      }
      if (suggestions.some((x) => x.replaces === replaced.id))
        throw new Error("give at most one suggestion per tip in cantDoNow");
      const value = text(s.text, `suggestions[${i}].text`, { max: 200 });
      if (seen.has(value.toLowerCase()))
        throw new Error(`suggestions[${i}] repeats a tip they already saw; suggest something new`);
      // Rewording the tip they just said they can't do is not a new option.
      if (overlap(value, replaced.text) >= 0.6 || earlier.some((t) => overlap(value, t) >= 0.75)) {
        throw new Error(
          `suggestions[${i}] is almost the same as a tip they already saw; suggest a different, smaller action`
        );
      }
      seen.add(value.toLowerCase());
      suggestions.push({ replaces: replaced.id, text: value, critical: replaced.critical });
    } catch (err) {
      problems.push(err.message);
    }
  });
  if (suggestions.length === 0) throw new Error(problems[0] ?? "suggestions must be a list of 1 to 3 items");
  return { message, criticalNote, suggestions };
}

/** Final answer: { summary, steps: 1–4 strings, criticalNote }. */
// Topics with nothing in the spending data to point to (a due date isn't in it),
// so their "how" doesn't have to name an amount, category or goal.
const NO_DATA_TOPICS = new Set(["paying the card on time", "getting a first card"]);

/** Things a "how" can point to so it is about this student, not generic. */
function specificsOf(student) {
  return [...(student?.categories ?? []).map((c) => c.name), ...(student?.goals ?? []).map((g) => g.name)]
    .filter((n) => typeof n === "string" && n.length >= 3)
    .map((n) => n.toLowerCase());
}

/**
 * Final answer: { summary, steps: [{ from, text, how }], blockers: [{ chain, text }] }.
 * - steps come only from what they can do (from = a canDo id), each with a "how"
 *   that names a number, category or goal from their data (no generic advice);
 * - blockers: one for every chain in mustAddress, not repeating an option they
 *   already said no to.
 * Like the rounds, one bad piece doesn't sink the plan: a bad step is dropped, a
 * generic or wrong "how" is left out, and a bad or missing blocker gets code's
 * text (fromCode). The AI is asked again only when the summary is bad, no step
 * is usable, or every "how" that needed data was generic.
 */
export function validateFinal(answer, input) {
  const text = textChecker(input);
  if (isPlaceholder(answer.summary))
    throw new Error("summary copies the example; write your own words for this student");
  const summary = text(answer.summary, "summary", { min: 20, max: 800 });

  const canIds = new Map(input.canDo.map((c) => [c.id, c]));
  const specifics = specificsOf(input.student);
  const rawSteps = Array.isArray(answer.steps) ? answer.steps : [];
  if (input.canDo.length > 0 && rawSteps.length === 0)
    throw new Error("steps must be a list of 1 to 5 items from DATA.canDo");
  const used = new Set();
  const steps = [];
  const problems = [];
  let needData = 0,
    generic = 0;
  (input.canDo.length ? rawSteps : []).slice(0, 5).forEach((st, i) => {
    const from = canIds.get(st?.from);
    if (!from)
      return problems.push(
        `steps[${i}].from "${st?.from}" is not an id from DATA.canDo (${[...canIds.keys()].join(", ")})`
      );
    if (used.has(from.id)) return;
    let stepText;
    try {
      if (isPlaceholder(st.text)) throw new Error(`steps[${i}] copies the example`);
      stepText = text(st.text, `steps[${i}].text`, { max: 200 });
    } catch (err) {
      return problems.push(err.message);
    }
    used.add(from.id);
    let how = null;
    try {
      if (isPlaceholder(st.how)) throw new Error(`steps[${i}].how copies the example`);
      how = text(st.how, `steps[${i}].how`, { min: 10, max: 260 });
    } catch (err) {
      problems.push(err.message);
    }
    if (!NO_DATA_TOPICS.has(from.about)) {
      needData++;
      const lower = (how ?? "").toLowerCase();
      if (how && !/\d/.test(how) && !specifics.some((n) => lower.includes(n))) how = null;
      if (!how) generic++;
    }
    steps.push({ from: from.id, text: stepText, how, critical: from.critical });
  });
  if (input.canDo.length > 0 && steps.length === 0) throw new Error(`no usable steps: ${problems.join("; ")}`);
  if (needData > 0 && generic === needData) {
    throw new Error(
      `every steps[].how is too general. Tie each to this student: an amount from DATA.student, or one of: ${specifics.slice(0, 8).join(", ") || "their monthly numbers"}`
    );
  }
  // Critical steps first, as the prompt asks; code makes sure.
  steps.sort((a, b) => Number(b.critical) - Number(a.critical));

  // Everything they said no to, in any chain: a blocker must not offer it again.
  const allRejected = input.chains.flatMap((c) => c.tried.filter((t) => t.answer === "cant"));
  const fromAI = new Map();
  for (const b of Array.isArray(answer.blockers) ? answer.blockers : []) {
    const chain = input.chains.find((c) => c.id === b?.chain);
    if (!chain?.needsBlocker || fromAI.has(chain.id)) continue; // unknown, not needed or repeated: dropped
    try {
      if (isPlaceholder(b.text)) throw new Error("copies the example");
      const value = text(b.text, "blocker", { min: 20, max: 320 });
      if (allRejected.some((t) => overlap(value, t.text) > 0.6)) throw new Error("repeats something they said no to");
      fromAI.set(chain.id, value);
    } catch {
      // code's text below
    }
  }
  const blockers = input.chains
    .filter((c) => c.needsBlocker)
    .map((c) => ({
      chain: c.id,
      about: c.about,
      critical: c.critical,
      outcome: c.outcome,
      said: c.tried.filter((t) => t.answer === "cant").length,
      text: fromAI.get(c.id) ?? ruleBlocker(c),
      ...(fromAI.has(c.id) ? {} : { fromCode: true }),
    }))
    .sort((a, b) => Number(b.critical) - Number(a.critical));

  return { summary, steps, blockers };
}

/** Gives the suggestions ids (r1-1, r1-2, …) for the next round. */
export const withIds = (suggestions, round) => suggestions.map((s, i) => ({ id: `r${round}-${i + 1}`, ...s }));

// ---------------------------------------------------------------------------
// Code-only answers (AI off or failed)
// ---------------------------------------------------------------------------

// A smaller, different step for a tip, by topic. First match wins, so the more
// specific topics come first.
const ALTERNATIVES = [
  [/automatic payments|autopay/i, "Set a phone reminder three days before each card due date."],
  [
    /more than your income|spent more|spending more/i,
    "Write down every purchase for one week to see where the money really goes.",
  ],
  [/extra payments?|statement date/i, "Pay for one category, like food, with debit or cash instead of the card."],
  [/full statement balance/i, "Pay a fixed amount above the minimum each month, even a small one."],
  [/late|minimum|due date|on time/i, "Turn on autopay for just the minimum payment, so a payment can never be missed."],
  [/utili[sz]ation|limit/i, "Leave the card at home for one week and use debit instead."],
  [/biggest|budget|category/i, "Set a budget for just one category on the Budget page and check it once a week."],
  [/left over|emergency|aside|sav/i, "Move a small fixed amount to savings each payday, before you spend anything."],
  [
    /no credit card|student or secured card|first card/i,
    "Ask your bank whether you could open a secured card with a small deposit.",
  ],
  [/income/i, "Add your income on the dashboard, even a rough number is better than none."],
];
const GENERIC = "Try a smaller version of this for one month, then build up from there.";

export function ruleRound(input) {
  const used = new Set();
  const suggestions = [];
  for (const c of input.cantDoNow) {
    if (suggestions.length === 3) break;
    let alt = (ALTERNATIVES.find(([re, text]) => re.test(c.text) && !used.has(text) && overlap(text, c.text) < 0.6) ?? [
      null,
      GENERIC,
    ])[1];
    if (used.has(alt) || input.alreadyRejected.includes(alt) || input.canDo.includes(alt)) alt = GENERIC;
    if (used.has(alt)) continue;
    used.add(alt);
    suggestions.push({ replaces: c.id, text: alt, critical: c.critical });
  }
  const critical = input.cantDoNow.filter((c) => c.critical);
  return {
    message: "Here are smaller steps you could try instead. Mark each one, and we'll keep going.",
    criticalNote: critical.length
      ? "Some of what you can't do is critical for your credit. Skipping it will keep costing you, so do at least the smaller version."
      : "",
    suggestions,
  };
}

/**
 * Code options for the can't-dos the AI did not answer (up to 3 suggestions in
 * all), marked fromCode so the page can label them "Not AI".
 */
export function fillMissing(suggestions, input) {
  const covered = new Set(suggestions.map((s) => s.replaces));
  const missing = input.cantDoNow.filter((c) => !covered.has(c.id)).slice(0, 3 - suggestions.length);
  if (missing.length === 0) return suggestions;
  const taken = suggestions.map((s) => s.text);
  const extra = ruleRound({ ...input, cantDoNow: missing, alreadyRejected: [...input.alreadyRejected, ...taken] })
    .suggestions.filter((s) => !taken.includes(s.text))
    .map((s) => ({ ...s, fromCode: true }));
  return [...suggestions, ...extra];
}

// Topics are written about the student ("their"); the plan talks to them ("your").
const toYou = (about) => about.replace(/\btheir\b/g, "your").replace(/\bthey\b/g, "you");

function ruleBlocker(chain) {
  const about = toYou(chain.about);
  if (chain.outcome === "alternative") {
    return `You chose a smaller step for ${about}. That's a real start, but this one is critical for your credit: build up to the full version as soon as you can.`;
  }
  return chain.critical
    ? `You said no to every option for ${about}. This one is critical for your credit and it won't fix itself, so come back to it soon, even with the smallest first step.`
    : `You said no to every option for ${about}. That's okay for now; when things change, start with the smallest version of it.`;
}

export function ruleFinal(input) {
  const steps = input.canDo
    .slice()
    .sort((a, b) => Number(b.critical) - Number(a.critical))
    .slice(0, 5)
    .map((c) => ({ from: c.id, text: c.text, how: null, critical: c.critical }));
  const blockers = input.chains
    .filter((c) => c.needsBlocker)
    .map((c) => ({
      chain: c.id,
      about: c.about,
      critical: c.critical,
      outcome: c.outcome,
      said: c.tried.filter((t) => t.answer === "cant").length,
      text: ruleBlocker(c),
      fromCode: true,
    }))
    // Two chains on the same topic would read the same: keep one.
    .filter((b, i, all) => all.findIndex((x) => x.text === b.text) === i)
    .sort((a, b) => Number(b.critical) - Number(a.critical));
  return {
    summary: steps.length
      ? "Here is your plan, built only from what you said you can do. Start with the first step and add the next once it is a habit."
      : "You didn't mark anything you can do yet. Pick the smallest step from the tips above and start there.",
    steps,
    blockers,
  };
}
