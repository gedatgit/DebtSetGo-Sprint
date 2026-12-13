// Dashboard forms: add an expense and set monthly income.
import { useState } from "react";
import { addExpense } from "../../api";
import { saveIncome } from "../../shared/income";
import { PlusCircle, Wallet } from "lucide-react";
import { CATEGORIES } from "../../shared/budget";

// Every field and button in both forms has the same height, and both forms use
// the same 3-column grid, so the fields and buttons line up.
const inputClass =
  "w-full h-11 px-3 py-0 border border-slate-300 rounded-lg focus:ring-2 focus:ring-green-500 focus:border-green-500";
// mt-0: the global button style (styles.css) adds a top margin that would push
// the buttons below the fields next to them.
const buttonClass =
  "w-full h-11 mt-0 px-5 py-0 text-white rounded-lg transition-colors disabled:opacity-50 font-semibold whitespace-nowrap";
const rowClass = "grid grid-cols-1 sm:grid-cols-3 gap-3";

/**
 * Dashboard panel to add an expense or set monthly income without leaving the page.
 * Uses the same storage and events as the Transactions and Goals pages, so the
 * dashboard charts update right away ("budgetUpdated" / "incomeUpdated").
 */
export default function QuickAdd({ userId, monthlyIncome }) {
  // Expense form
  const [amount, setAmount] = useState("");
  const [category, setCategory] = useState(CATEGORIES[0]);
  const [savingExpense, setSavingExpense] = useState(false);
  const [expenseMsg, setExpenseMsg] = useState(null); // { ok, text }

  // Income form
  const [income, setIncome] = useState("");
  const [savingIncome, setSavingIncome] = useState(false);
  const [incomeMsg, setIncomeMsg] = useState(null);

  const handleAddExpense = async (e) => {
    e.preventDefault();
    setExpenseMsg(null);
    const value = Number(amount);
    if (!amount || !(value > 0)) {
      setExpenseMsg({ ok: false, text: "Enter an amount greater than 0." });
      return;
    }

    setSavingExpense(true);
    try {
      await addExpense({ amount: value, category });
      window.dispatchEvent(new Event("budgetUpdated"));
      setAmount("");
      setExpenseMsg({ ok: true, text: `Added $${value.toFixed(2)} to ${category}.` });
    } catch (err) {
      setExpenseMsg({
        ok: false,
        text: err.response?.data?.error || "Could not add the expense. Please try again.",
      });
    } finally {
      setSavingExpense(false);
    }
  };

  const handleSetIncome = async (e) => {
    e.preventDefault();
    setIncomeMsg(null);
    const value = Number(income);
    if (income === "" || !(value >= 0)) {
      setIncomeMsg({ ok: false, text: "Enter an income of 0 or more." });
      return;
    }

    setSavingIncome(true);
    try {
      // Saved as a change from this month on; earlier months keep their income.
      await saveIncome(value);
      setIncome("");
      const month = new Date().toLocaleString("default", { month: "long", year: "numeric" });
      setIncomeMsg({
        ok: true,
        text: `Income is $${value.toFixed(2)}/month from ${month} on. Earlier months are unchanged.`,
      });
    } catch (err) {
      setIncomeMsg({
        ok: false,
        text: err.response?.data?.error || "Could not save your income. Please try again.",
      });
    } finally {
      setSavingIncome(false);
    }
  };

  const message = (msg) =>
    msg && (
      <p className={`text-sm mt-2 ${msg.ok ? "text-green-700" : "text-red-600"}`} role="status">
        {msg.text}
      </p>
    );

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      {/* Add expense */}
      <form
        onSubmit={handleAddExpense}
        className="bg-white rounded-xl p-6 shadow-sm border border-slate-200"
        aria-label="Add expense"
      >
        <div className="flex items-center gap-2 mb-4">
          <PlusCircle className="w-5 h-5 text-red-500" />
          <h3 className="text-lg font-semibold text-slate-900">Add expense</h3>
        </div>
        <div className={rowClass}>
          <input
            type="number"
            step="0.01"
            min="0.01"
            inputMode="decimal"
            value={amount}
            onChange={(e) => setAmount(e.target.value)}
            placeholder="Amount ($)"
            aria-label="Expense amount"
            className={inputClass}
          />
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            aria-label="Expense category"
            className={inputClass}
          >
            {CATEGORIES.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
          <button
            type="submit"
            disabled={savingExpense}
            className={`${buttonClass} bg-blue-600 hover:bg-blue-700`}
          >
            {savingExpense ? "Adding..." : "Add"}
          </button>
        </div>
        {message(expenseMsg)}
      </form>

      {/* Monthly income */}
      <form
        onSubmit={handleSetIncome}
        className="bg-white rounded-xl p-6 shadow-sm border border-slate-200"
        aria-label="Set monthly income"
      >
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <Wallet className="w-5 h-5 text-blue-500" />
            <h3 className="text-lg font-semibold text-slate-900">Monthly income</h3>
          </div>
          <span className="text-sm text-slate-500">
            Current:{" "}
            <strong className="text-slate-900">
              {monthlyIncome === null || monthlyIncome === undefined
                ? "not set"
                : `$${Number(monthlyIncome).toFixed(2)}`}
            </strong>
          </span>
        </div>
        <div className={rowClass}>
          <input
            type="number"
            step="0.01"
            min="0"
            inputMode="decimal"
            value={income}
            onChange={(e) => setIncome(e.target.value)}
            placeholder="New monthly income ($)"
            aria-label="Monthly income"
            className={`${inputClass} sm:col-span-2`}
          />
          <button
            type="submit"
            disabled={savingIncome}
            className={`${buttonClass} bg-green-600 hover:bg-green-700`}
          >
            {savingIncome ? "Saving..." : "Save"}
          </button>
        </div>
        {message(incomeMsg)}
      </form>
    </div>
  );
}
