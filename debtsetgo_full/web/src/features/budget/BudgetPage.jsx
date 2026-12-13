// Page /budget: set a monthly limit per category and see how much is used (server: routes/categoryBudgets.js).
import { useState, useEffect, useMemo } from "react";
import { getMyTransactions } from "../../api";
import { monthKey } from "../../shared/income";
import {
  CATEGORIES,
  colorFor,
  loadBudgets,
  saveBudget,
  removeBudget,
  budgetsForMonth,
  spentByCategory,
  BUDGETS_UPDATED,
} from "../../shared/budget";

const HISTORY_MONTHS = 12;

/** "2026-11" → "November 2026" */
const monthLabel = (key) =>
  new Date(Number(key.slice(0, 4)), Number(key.slice(5)) - 1, 1).toLocaleString("en-US", {
    month: "long",
    year: "numeric",
  });
const money = (n) => `$${Number(n).toFixed(2)}`;

/** The last 12 months and next month, newest first, as "YYYY-MM". */
function monthOptions() {
  const now = new Date();
  return Array.from({ length: HISTORY_MONTHS + 1 }, (_, i) =>
    monthKey(new Date(now.getFullYear(), now.getMonth() + 1 - i, 1))
  );
}

export default function BudgetPage({ userId }) {
  const thisMonth = monthKey(new Date());
  const [category, setCategory] = useState("Food");
  const [amount, setAmount] = useState("");
  const [startMonth, setStartMonth] = useState(thisMonth);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState(null);

  const [history, setHistory] = useState([]); // budget changes, oldest first
  const [transactions, setTransactions] = useState([]);
  const [selectedMonth, setSelectedMonth] = useState(thisMonth);

  useEffect(() => {
    if (!userId) return;
    loadBudgets()
      .then(setHistory)
      .catch((e) => console.error("Failed to load budgets:", e));
    const now = new Date();
    const from = monthKey(new Date(now.getFullYear(), now.getMonth() - (HISTORY_MONTHS - 1), 1));
    getMyTransactions({ from, to: thisMonth })
      .then(setTransactions)
      .catch((e) => console.error("Failed to load transactions:", e));
    const onUpdate = (e) => e.detail && setHistory(e.detail.history);
    window.addEventListener(BUDGETS_UPDATED, onUpdate);
    return () => window.removeEventListener(BUDGETS_UPDATED, onUpdate);
  }, [userId, thisMonth]);

  // Budget vs spent for the selected month: one row per category with a budget or spending.
  const rows = useMemo(() => {
    const budgets = budgetsForMonth(history, selectedMonth);
    const spent = spentByCategory(transactions, selectedMonth);
    const cats = [...new Set([...CATEGORIES, ...Object.keys(budgets), ...Object.keys(spent)])].filter(
      (c) => budgets[c] != null || spent[c]
    );
    return cats.map((c, i) => ({
      category: c,
      color: colorFor(c, i),
      budget: budgets[c] ?? null,
      spent: spent[c] ?? 0,
    }));
  }, [history, transactions, selectedMonth]);

  const totals = rows.reduce(
    (t, r) => ({
      budget: t.budget + (r.budget ?? 0),
      spentBudgeted: t.spentBudgeted + (r.budget != null ? r.spent : 0),
      unbudgeted: t.unbudgeted + (r.budget == null ? r.spent : 0),
    }),
    { budget: 0, spentBudgeted: 0, unbudgeted: 0 }
  );

  const handleSave = async (e) => {
    e.preventDefault();
    setMessage(null);
    const value = Number(amount);
    if (amount === "" || !(value >= 0)) {
      setMessage({ ok: false, text: "Enter a monthly amount (0 removes the budget)." });
      return;
    }
    setSaving(true);
    try {
      setHistory(await saveBudget({ category, amount: value, month: startMonth }));
      setAmount("");
      setSelectedMonth(startMonth <= thisMonth ? thisMonth : startMonth);
      setMessage({
        ok: true,
        text:
          value === 0
            ? `${category} has no budget from ${monthLabel(startMonth)} on.`
            : `${category}: ${money(value)} a month from ${monthLabel(startMonth)} on.`,
      });
    } catch (err) {
      setMessage({ ok: false, text: err.response?.data?.error || "Could not save the budget. Please try again." });
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async (id) => {
    try {
      setHistory(await removeBudget(id));
    } catch (err) {
      setMessage({ ok: false, text: err.response?.data?.error || "Could not remove it. Please try again." });
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold text-slate-900">Budget</h1>
        <p className="text-slate-600 mt-1">
          Set a monthly limit per category and compare it with what you actually spent
        </p>
      </div>

      {/* Set a budget */}
      <div className="bg-white rounded-xl p-6 shadow-sm border border-slate-200">
        <h2 className="text-xl font-semibold text-slate-900 mb-1">Set a Budget</h2>
        <p className="text-sm text-slate-500 mb-4">
          A budget applies from its starting month until you change it, so earlier months keep the budget they had.
        </p>
        <form onSubmit={handleSave} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-sm font-medium text-slate-700 mb-1">Category *</label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="w-full px-4 py-2 border border-slate-300 rounded-lg focus:ring-2 focus:ring-green-500 focus:border-green-500"
              >
                {CATEGORIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-sm font-medium text-slate-700 mb-1">Monthly amount *</label>
              <input
                type="number"
                step="0.01"
                min="0"
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
                placeholder="0.00"
                className="w-full px-4 py-2 border border-slate-300 rounded-lg focus:ring-2 focus:ring-green-500 focus:border-green-500"
                required
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-slate-700 mb-1">Starting month</label>
              <select
                value={startMonth}
                onChange={(e) => setStartMonth(e.target.value)}
                className="w-full px-4 py-2 border border-slate-300 rounded-lg focus:ring-2 focus:ring-green-500 focus:border-green-500"
              >
                {monthOptions().map((m) => (
                  <option key={m} value={m}>
                    {monthLabel(m)}
                    {m === thisMonth ? " (this month)" : ""}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="submit"
              disabled={saving}
              className="w-auto px-6 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed font-semibold"
            >
              {saving ? "Saving..." : "Save Budget"}
            </button>
            {message && (
              <span className={`text-sm ${message.ok ? "text-green-700" : "text-red-600"}`}>{message.text}</span>
            )}
          </div>
        </form>
      </div>

      {/* Budget vs spending for one month */}
      <div className="bg-white rounded-xl p-6 shadow-sm border border-slate-200">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <h2 className="text-xl font-semibold text-slate-900">Budget vs Spending</h2>
          <select
            value={selectedMonth}
            onChange={(e) => setSelectedMonth(e.target.value)}
            className="px-3 py-1.5 border border-slate-300 rounded-lg text-sm"
            aria-label="Month"
          >
            {monthOptions().map((m) => (
              <option key={m} value={m}>
                {monthLabel(m)}
              </option>
            ))}
          </select>
        </div>

        {rows.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-slate-200">
                  <th className="text-left py-3 px-4 text-sm font-semibold text-slate-700">Category</th>
                  <th className="text-right py-3 px-4 text-sm font-semibold text-slate-700">Budget</th>
                  <th className="text-right py-3 px-4 text-sm font-semibold text-slate-700">Spent</th>
                  <th className="text-left py-3 px-4 text-sm font-semibold text-slate-700 w-1/3">Progress</th>
                  <th className="text-right py-3 px-4 text-sm font-semibold text-slate-700">Left</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => {
                  const pct = r.budget ? Math.min(100, (r.spent / r.budget) * 100) : 0;
                  const over = r.budget != null && r.spent > r.budget;
                  return (
                    <tr key={r.category} className="border-b border-slate-100">
                      <td className="py-3 px-4 text-sm text-slate-900">
                        <span className="inline-flex items-center gap-2">
                          <span className="w-3 h-3 rounded-full" style={{ backgroundColor: r.color }} />
                          {r.category}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-sm text-right text-slate-700">
                        {r.budget != null ? money(r.budget) : <span className="text-slate-400">No budget</span>}
                      </td>
                      <td className="py-3 px-4 text-sm text-right font-semibold text-slate-900">{money(r.spent)}</td>
                      <td className="py-3 px-4">
                        {r.budget != null ? (
                          <div className="h-2.5 w-full rounded-full bg-slate-100">
                            <div
                              className="h-2.5 rounded-full"
                              style={{ width: `${pct}%`, backgroundColor: over ? "#dc2626" : r.color }}
                            />
                          </div>
                        ) : (
                          <span className="text-xs text-slate-400">Not budgeted</span>
                        )}
                      </td>
                      <td
                        className={`py-3 px-4 text-sm text-right font-medium ${over ? "text-red-600" : "text-green-700"}`}
                      >
                        {r.budget == null
                          ? "–"
                          : over
                            ? `${money(r.spent - r.budget)} over`
                            : money(r.budget - r.spent)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
              <tfoot>
                <tr>
                  <td className="py-3 px-4 text-sm font-semibold text-slate-900">Total budgeted</td>
                  <td className="py-3 px-4 text-sm text-right font-semibold">{money(totals.budget)}</td>
                  <td className="py-3 px-4 text-sm text-right font-semibold">{money(totals.spentBudgeted)}</td>
                  <td colSpan={2} className="py-3 px-4 text-xs text-slate-500 text-right">
                    {totals.unbudgeted > 0 && <>Plus {money(totals.unbudgeted)} spent in categories with no budget</>}
                  </td>
                </tr>
              </tfoot>
            </table>
            {selectedMonth === thisMonth && (
              <p className="mt-2 text-xs text-slate-500">This month isn't over yet, so spending is still going up.</p>
            )}
          </div>
        ) : (
          <div className="text-center py-12">
            <p className="text-lg text-slate-400 mb-2">No budget or spending for {monthLabel(selectedMonth)}</p>
            <p className="text-sm text-slate-500">Set a budget above to get started</p>
          </div>
        )}
      </div>

      {/* Budget changes */}
      <div className="bg-white rounded-xl p-6 shadow-sm border border-slate-200">
        <h2 className="text-xl font-semibold text-slate-900 mb-4">Budget Changes</h2>
        {history.length > 0 ? (
          <ul className="divide-y divide-slate-100">
            {[...history].reverse().map((h) => (
              <li key={h.id} className="flex items-center justify-between py-2 text-sm">
                <span className="text-slate-700">
                  From <strong>{monthLabel(h.month)}</strong>: {h.category}{" "}
                  {h.amount > 0 ? <strong>{money(h.amount)} a month</strong> : <em>no budget</em>}
                </span>
                <button
                  onClick={() => handleRemove(h.id)}
                  className="w-auto p-0 bg-transparent hover:bg-transparent text-red-600 hover:text-red-700 text-xs font-medium"
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-slate-500">No budgets yet.</p>
        )}
      </div>
    </div>
  );
}
