// Spending categories and category budgets, shared by the Transactions page,
// the Budget page, Quick Add and the dashboard charts.
import { getCategoryBudgets, setCategoryBudget, deleteCategoryBudget } from "./api";

// Food stays first (the default in every form) and Miscellaneous last. The server
// accepts any name; Rent, Utilities and Insurance count as fixed bills for the AI
// coach (server/lib/ai/context.js FIXED_CATEGORIES).
export const CATEGORIES = [
  "Food",
  "Groceries",
  "Rent",
  "Utilities",
  "Transport",
  "Entertainment",
  "Shopping",
  "Subscriptions",
  "Health",
  "Education",
  "Personal Care",
  "Insurance",
  "Travel",
  "Gifts & Donations",
  "Miscellaneous",
];

/** One fixed color per category, so a category looks the same in every chart. */
export const CATEGORY_COLORS = {
  Food: "#f97316",
  Groceries: "#84cc16",
  Rent: "#7c2d12",
  Utilities: "#0ea5e9",
  Transport: "#3b82f6",
  Entertainment: "#8b5cf6",
  Shopping: "#ec4899",
  Subscriptions: "#6366f1",
  Health: "#10b981",
  Education: "#ca8a04",
  "Personal Care": "#f472b6",
  Insurance: "#475569",
  Travel: "#06b6d4",
  "Gifts & Donations": "#d946ef",
  Miscellaneous: "#64748b",
};
const EXTRA_COLORS = ["#ec4899", "#14b8a6", "#eab308", "#a855f7"];
export const colorFor = (category, index = 0) => CATEGORY_COLORS[category] ?? EXTRA_COLORS[index % EXTRA_COLORS.length];

/** Color of the "spending with no budget" line on the dashboard. */
export const UNBUDGETED_COLOR = "#be123c";

/** Fired on window after a budget changes; event.detail = { history }. */
export const BUDGETS_UPDATED = "budgetsUpdated";

/** History of budget changes: [{ id, category, month: "YYYY-MM", amount }], oldest first. */
export const loadBudgets = () => getCategoryBudgets().then((d) => d.history);

export async function saveBudget({ category, amount, month }) {
  const data = await setCategoryBudget({ category, amount, month });
  window.dispatchEvent(new CustomEvent(BUDGETS_UPDATED, { detail: data }));
  return data.history;
}

export async function removeBudget(id) {
  const data = await deleteCategoryBudget(id);
  window.dispatchEvent(new CustomEvent(BUDGETS_UPDATED, { detail: data }));
  return data.history;
}

/** Budget for one category in `month` ("YYYY-MM"): the latest change in or before it; null if none or 0. */
export function budgetFor(history, category, month) {
  let amount = null;
  for (const entry of history) {
    if (entry.category === category && entry.month <= month) amount = entry.amount;
  }
  return amount > 0 ? amount : null;
}

/** { category: amount } for every category with a budget in `month`. */
export function budgetsForMonth(history, month) {
  const out = {};
  for (const category of new Set(history.map((h) => h.category))) {
    const amount = budgetFor(history, category, month);
    if (amount != null) out[category] = amount;
  }
  return out;
}

/** { category: total spent } for one month, from transactions that carry `month`. */
export function spentByCategory(transactions, month) {
  const out = {};
  for (const t of transactions) {
    if (t.month !== month) continue;
    const category = t.category || "Miscellaneous";
    out[category] = (out[category] || 0) + Number(t.amount);
  }
  return out;
}

/** Spending with no budget, in charts and summaries. */
export const UNBUDGETED_LABEL = "Unbudgeted spending";

/** "YYYY-MM" for a Date (local time). */
export const monthOf = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;

/** Number of days in a "YYYY-MM" month. */
export const daysIn = (month) => new Date(Number(month.slice(0, 4)), Number(month.slice(5)), 0).getDate();

/** Local calendar day of a transaction (Date at midnight). */
export function txnDay(t) {
  const d = new Date(t.txn_date);
  return new Date(d.getFullYear(), d.getMonth(), d.getDate());
}
