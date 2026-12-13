// loadUserContext(): one small, privacy-safe summary of a user's money data
// that every AI tool can use. Code computes every derived number here, so the
// AI never has to do math.
//
// Privacy: no name, email, address, user id or exact age. Amounts are rounded
// to the nearest $10 before they leave this file.
import { db as defaultDb } from "../db.js";

/** How many full months of spending to look back, besides the current one. */
export const FULL_MONTHS = 3;

/** Bills that are hard to cut month to month; never suggested as "the place to cut". */
const FIXED_CATEGORIES = new Set(["utilities", "rent", "housing", "insurance", "tuition"]);
export const isFixedCategory = (name) => FIXED_CATEGORIES.has(String(name).toLowerCase());

export const round10 = (n) => (n == null ? null : Math.round(n / 10) * 10);

/** "YYYY-MM" for a year and a 1-based month. */
export const monthKey = (year, month) => `${year}-${String(month).padStart(2, "0")}`;

/** The month key `back` months before (year, month). */
function monthsBefore(year, month, back) {
  const index = year * 12 + (month - 1) - back;
  return monthKey(Math.floor(index / 12), (index % 12) + 1);
}

/** Income in effect during `month`: the latest change in or before it, or null. */
export function incomeForMonth(history, month) {
  let amount = null;
  for (const entry of history) {
    if (entry.month <= month) amount = entry.amount;
    else break;
  }
  return amount;
}

export function ageBand(age) {
  if (!Number.isFinite(age) || age <= 0) return null;
  if (age < 18) return "under-18";
  if (age <= 24) return "18-24";
  if (age <= 34) return "25-34";
  if (age <= 49) return "35-49";
  return "50+";
}

/**
 * Pure part: turns database rows into the context object. Kept separate from
 * the queries so it can be tested without MySQL.
 *
 * @param {object} rows
 * @param {object|null} rows.profile   { age, state, credit_card_owned }
 * @param {Array} rows.income          [{ month: "YYYY-MM", amount }] oldest first
 * @param {Array} rows.spending        [{ year, month, category, total }]
 * @param {Array} rows.goals           [{ name, target_amount, target_date }]
 * @param {Date}  now
 */
export function buildContext({ profile, income, spending, goals, categoryBudgets = [] }, now = new Date()) {
  const year = now.getFullYear();
  const month = now.getMonth() + 1;
  const thisMonth = monthKey(year, month);

  const history = income.map((r) => ({ month: r.month, amount: Number(r.amount) }));
  const currentIncome = history.length ? history[history.length - 1].amount : null;

  // Spending per month and category, for the current month and the FULL_MONTHS before it.
  const wanted = new Set(Array.from({ length: FULL_MONTHS + 1 }, (_, i) => monthsBefore(year, month, i)));
  const byMonth = new Map();
  for (const r of spending) {
    const key = monthKey(Number(r.year), Number(r.month));
    if (!wanted.has(key)) continue;
    const entry = byMonth.get(key) ?? { month: key, total: 0, byCategory: {} };
    const amount = Number(r.total);
    const category = r.category || "Other";
    entry.total += amount;
    entry.byCategory[category] = (entry.byCategory[category] ?? 0) + amount;
    byMonth.set(key, entry);
  }

  const months = [...byMonth.values()]
    .sort((a, b) => (a.month < b.month ? 1 : -1)) // newest first
    .map((m) => ({
      month: m.month,
      partial: m.month === thisMonth, // the current month isn't over yet
      total: round10(m.total),
      income: round10(incomeForMonth(history, m.month)),
      byCategory: Object.fromEntries(Object.entries(m.byCategory).map(([k, v]) => [k, round10(v)])),
      raw: m, // unrounded, used below and removed before returning
    }));

  // Averages use full months only; a half-finished month would pull them down.
  const full = months.filter((m) => !m.partial);
  const avgMonthly = full.length ? full.reduce((s, m) => s + m.raw.total, 0) / full.length : null;

  const categoryTotals = {};
  for (const m of full) {
    for (const [cat, v] of Object.entries(m.raw.byCategory)) categoryTotals[cat] = (categoryTotals[cat] ?? 0) + v;
  }
  // The biggest category the user can actually cut (bills like Utilities don't count).
  const ranked = Object.entries(categoryTotals).sort((a, b) => b[1] - a[1]);
  const top = ranked.find(([cat]) => !isFixedCategory(cat)) ?? ranked[0];
  // Average per month for every category, biggest first.
  const categoryAvg = ranked.map(([name, total]) => ({
    name,
    avgMonthly: round10(total / full.length),
    fixed: isFixedCategory(name),
  }));
  const topCategory = top
    ? {
        name: top[0],
        avgMonthly: round10(top[1] / full.length),
        share: Math.round((top[1] / (avgMonthly * full.length)) * 100),
      }
    : null;

  const goalList = (goals ?? []).map((g) => {
    const target = new Date(g.target_date);
    const monthsLeft = Math.max(1, (target.getFullYear() - year) * 12 + (target.getMonth() + 1 - month));
    return {
      name: String(g.name).slice(0, 40),
      target: round10(Number(g.target_amount)),
      targetDate: monthKey(target.getFullYear(), target.getMonth() + 1),
      monthsLeft,
      neededPerMonth: round10(Number(g.target_amount) / monthsLeft),
    };
  });

  // The monthly limit per category in force this month (Budget page). A row with
  // amount 0 ends a budget; rows come oldest first, so later ones win.
  const limits = new Map();
  for (const b of categoryBudgets) {
    if (b.month > thisMonth) continue;
    limits.set(b.category, Number(b.amount));
  }
  const budgets = [...limits]
    .filter(([, amount]) => amount > 0)
    .map(([category, amount]) => ({ category, monthly: round10(amount) }));

  return {
    profile: {
      ageBand: ageBand(Number(profile?.age)),
      state: profile?.state || null,
      hasCardOnProfile: Boolean(profile?.credit_card_owned),
    },
    income: {
      current: round10(currentIncome),
      history: history.map((h) => ({ month: h.month, amount: round10(h.amount) })),
    },
    spending: {
      months: months.map(({ raw, ...m }) => m),
      fullMonths: full.length,
      avgMonthly: round10(avgMonthly),
      topCategory,
      categoryAvg,
    },
    leftoverMonthly: currentIncome != null && avgMonthly != null ? round10(currentIncome - avgMonthly) : null,
    goals: goalList,
    budgets,
    debts: null, // until the debts table exists
  };
}

/** Runs the queries for one user and returns buildContext(). */
export async function loadUserContext(userId, { db = defaultDb, now = new Date() } = {}) {
  const from = now.getFullYear() * 12 + now.getMonth() - FULL_MONTHS; // months since year 0, 0-based

  const [[profileRows], [income], [spending], [goals]] = await Promise.all([
    db.execute("SELECT age, state, credit_card_owned FROM profiles WHERE user_id = ?", [userId]),
    db.execute(
      `SELECT DATE_FORMAT(effective_month, '%Y-%m') AS month, amount
       FROM income_history WHERE user_id = ? ORDER BY effective_month ASC`,
      [userId]
    ),
    db.execute(
      `SELECT b.year, b.month, t.category, SUM(t.amount) AS total
       FROM budgets b JOIN transactions t ON t.budget_id = b.budget_id
       WHERE b.user_id = ? AND b.year * 12 + b.month - 1 >= ?
       GROUP BY b.year, b.month, t.category`,
      [userId, from]
    ),
    db.execute("SELECT name, target_amount, target_date FROM goals WHERE user_id = ? AND status = 'ACTIVE'", [userId]),
  ]);

  // Category budgets need migration 002; without the table the coach just has none.
  const categoryBudgets = await db
    .execute(
      `SELECT category, DATE_FORMAT(effective_month, '%Y-%m') AS month, amount
       FROM category_budgets WHERE user_id = ? ORDER BY effective_month ASC`,
      [userId]
    )
    .then(([rows]) => rows)
    .catch(() => []);

  return buildContext({ profile: profileRows[0] ?? null, income, spending, goals, categoryBudgets }, now);
}
