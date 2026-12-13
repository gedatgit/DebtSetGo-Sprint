// Monthly income helpers shared by the Dashboard, QuickAdd and Goals page.
// Income is stored on the server as a history of changes (see server/routes/income.js).
import { getIncome, setIncome } from "../api";

/** Fired on window after income changes; event.detail = { current, history }. */
export const INCOME_UPDATED = "incomeUpdated";

/**
 * Loads the income history. Income used to live only in this browser under
 * `monthlyIncome_<userId>`; if the server has nothing yet, that old value is
 * saved once as this month's income and the browser copy is removed.
 */
export async function loadIncome(userId) {
  const legacyKey = `monthlyIncome_${userId}`;
  const legacy = Number(localStorage.getItem(legacyKey));
  let data = await getIncome();
  if (!data.history.length && legacy > 0) {
    data = await setIncome(legacy);
  }
  localStorage.removeItem(legacyKey);
  return data;
}

/** Saves a new monthly income (from this month on) and notifies listeners. */
export async function saveIncome(amount) {
  const data = await setIncome(amount);
  window.dispatchEvent(new CustomEvent(INCOME_UPDATED, { detail: data }));
  return data;
}

/** "YYYY-MM" for a Date (local time). */
export const monthKey = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;

/**
 * Income in effect during `month` ("YYYY-MM"): the latest change made in or
 * before that month. null if no income had been set yet by then.
 */
export function incomeForMonth(history, month) {
  let amount = null;
  for (const entry of history) {
    if (entry.month <= month) amount = entry.amount;
    else break;
  }
  return amount;
}
