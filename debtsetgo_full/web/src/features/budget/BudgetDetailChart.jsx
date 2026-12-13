// Detailed view on the dashboard. It takes the place of the Income vs Expenses
// chart (in the same card) until Back is pressed. Budget (dashed) vs actual
// spending (solid) per category, each category in its own color; spending in
// categories with no budget gets its own line. Two ranges:
//   One month - running total through the month vs the month's budget (default)
//   6 months  - monthly spending vs the monthly budget
// `focus` (shared with the budget pie) narrows it to one category.
import { useMemo, useState } from "react";
import { LineChart, Line, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";
import { MONTH_AXIS_ID, monthBandAxes, withBandX } from "../../shared/monthAxes";
import {
  budgetsForMonth,
  spentByCategory,
  colorFor,
  daysIn,
  monthOf,
  txnDay,
  UNBUDGETED_COLOR,
  UNBUDGETED_LABEL,
} from "../../shared/budget";

const RANGES = [
  { id: "month", label: "One month" },
  { id: "months", label: "6 months" },
];

// Budget lines: long dashes, so they read clearly as "broken" next to solid actual lines.
const BUDGET_DASH = "7 5";

/** A short sample of a line, for the legend: solid (actual) or dashed (budget). */
function LineSample({ color, dashed }) {
  return (
    <svg width="30" height="10" aria-hidden="true" className="shrink-0">
      <line
        x1="1"
        y1="5"
        x2="29"
        y2="5"
        stroke={color}
        strokeWidth="3"
        strokeDasharray={dashed ? BUDGET_DASH : undefined}
        strokeLinecap="butt"
      />
    </svg>
  );
}

/**
 * Legend under the chart: a table-like grid, one row per category, with the same
 * three columns in every row: name | solid "actual" sample | dashed "budget" sample.
 */
function ChartLegend({ categories, allCategories, showUnbudgeted }) {
  const cell = "flex items-center gap-1.5 whitespace-nowrap text-slate-600";
  return (
    // "!" because an old .grid { gap: 24px } rule in styles.css would otherwise win.
    <div className="mt-3 grid grid-cols-[minmax(0,1fr)_auto_auto] items-center !gap-x-6 !gap-y-1 text-sm">
      {categories.map((c) => {
        const color = colorFor(c, allCategories.indexOf(c));
        return [
          <span key={`${c}-name`} className="truncate font-medium text-slate-800">
            {c}
          </span>,
          <span key={`${c}-actual`} className={cell}>
            <LineSample color={color} />
            actual
          </span>,
          <span key={`${c}-budget`} className={cell}>
            <LineSample color={color} dashed />
            budget
          </span>,
        ];
      })}
      {showUnbudgeted && [
        <span key="nb-name" className="truncate font-medium text-slate-800">
          No budget
        </span>,
        <span key="nb-actual" className={cell}>
          <LineSample color={UNBUDGETED_COLOR} />
          actual
        </span>,
        <span key="nb-note" className="text-xs text-slate-500">
          categories without a budget
        </span>,
      ]}
    </div>
  );
}

const round = (n) => Math.round(n * 100) / 100;
const short = (d) => d.toLocaleDateString("en-US", { month: "short", day: "numeric" });
const monthDate = (m) => new Date(Number(m.slice(0, 4)), Number(m.slice(5)) - 1, 1);
const monthName = (m, opts = { month: "long", year: "numeric" }) => monthDate(m).toLocaleString("en-US", opts);

/** Categories budgeted in any of `months`, in a stable order. */
const budgetedIn = (history, months) => [...new Set(months.flatMap((m) => Object.keys(budgetsForMonth(history, m))))];

// ---------- rows for each range: { label, tip, [cat], [`${cat} budget`], [UNBUDGETED_LABEL] } ----------

function monthlyRows(transactions, history, months, categories) {
  return months.map((m) => {
    const budgets = budgetsForMonth(history, m);
    const spent = spentByCategory(transactions, m);
    const row = { label: monthName(m, { month: "short" }), tip: monthName(m) };
    for (const c of categories) {
      row[`${c} budget`] = budgets[c] ?? null;
      row[c] = budgets[c] != null ? round(spent[c] ?? 0) : null; // only in months it's budgeted
    }
    row[UNBUDGETED_LABEL] = round(Object.entries(spent).reduce((s, [c, v]) => (budgets[c] == null ? s + v : s), 0));
    return row;
  });
}

function oneMonthRows(transactions, history, month, categories) {
  const budgets = budgetsForMonth(history, month);
  const n = daysIn(month);
  const today = new Date();
  const lastDay = monthOf(today) === month ? today.getDate() : n; // no line into the future
  const perDay = Array.from({ length: n + 1 }, () => ({}));
  for (const t of transactions) {
    if (t.month !== month) continue;
    const d = txnDay(t);
    const day = monthOf(d) === month ? d.getDate() : d < monthDate(month) ? 1 : n;
    const c = budgets[t.category || "Miscellaneous"] != null ? t.category || "Miscellaneous" : UNBUDGETED_LABEL;
    perDay[day][c] = (perDay[day][c] || 0) + Number(t.amount);
  }
  const running = {};
  return Array.from({ length: n }, (_, i) => {
    const day = i + 1;
    for (const [c, v] of Object.entries(perDay[day])) running[c] = (running[c] || 0) + v;
    const row = {
      label: day === 1 || day % 5 === 0 ? String(day) : "",
      tip: short(new Date(monthDate(month).getFullYear(), monthDate(month).getMonth(), day)),
    };
    for (const c of categories) {
      row[`${c} budget`] = budgets[c] ?? null;
      row[c] = budgets[c] != null && day <= lastDay ? round(running[c] ?? 0) : null;
    }
    row[UNBUDGETED_LABEL] = day <= lastDay ? round(running[UNBUDGETED_LABEL] ?? 0) : null;
    return row;
  });
}

// const EXPLAIN = {
//   months: "Each point is one month's spending, against that month's budget.",
//   month: "The solid line is the running total through the month; once it crosses the dashed budget line, the budget is used up.",
// };

export default function BudgetDetailChart({
  transactions,
  budgetHistory,
  months,
  focus,
  onFocus,
  onEditBudgets,
  onBack,
}) {
  const [range, setRange] = useState("month");
  const [month, setMonth] = useState(months[months.length - 1]);

  const allCategories = useMemo(
    () => budgetedIn(budgetHistory, range === "month" ? [month] : months),
    [budgetHistory, months, month, range]
  );
  const categories = focus ? allCategories.filter((c) => c === focus) : allCategories;
  const showUnbudgeted = !focus;

  const rows = useMemo(
    () =>
      range === "month"
        ? oneMonthRows(transactions, budgetHistory, month, allCategories)
        : monthlyRows(transactions, budgetHistory, months, allCategories),
    [range, transactions, budgetHistory, months, month, allCategories]
  );

  const data = withBandX(rows);
  const labels = rows.map((r) => r.label);
  const tipAt = (x) => rows[Math.floor(x)]?.tip ?? "";
  const dense = rows.length > 8; // one-month view: no dots on 30 points

  const outline = "w-auto px-3 py-1.5 text-sm font-medium rounded-md border border-solid";
  // The four controls (two ranges, month, category) are equal boxes in a 2 x 2 grid
  // (the card is half the page wide). mt-0: the global button style adds a top margin.
  const box = "w-full h-10 mt-0 px-3 py-0 text-sm rounded-md border border-solid";
  const tab = (active) =>
    `${box} font-medium ${
      active
        ? "bg-blue-600 hover:bg-blue-700 text-white border-blue-600"
        : "bg-white hover:bg-slate-100 text-slate-700 border-slate-300"
    }`;
  const select = `${box} border-slate-300 bg-white disabled:bg-slate-100 disabled:text-slate-400`;

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <div className="flex items-center gap-3">
          <button onClick={onBack} className={`${outline} bg-white hover:bg-slate-100 text-slate-700 border-slate-300`}>
            ← Back
          </button>
          <h3 className="text-lg font-semibold text-slate-900">
            Budget vs Actual {focus ? `· ${focus}` : "by Category"}
          </h3>
        </div>
        <button
          onClick={onEditBudgets}
          className="w-auto p-0 bg-transparent hover:bg-transparent text-sm font-medium text-blue-600 hover:text-blue-700"
        >
          Edit budgets →
        </button>
      </div>

      <div className="grid grid-cols-2 gap-2 mb-3">
        {RANGES.map((r) => (
          <button
            key={r.id}
            onClick={() => setRange(r.id)}
            className={tab(range === r.id)}
            aria-pressed={range === r.id}
          >
            {r.label}
          </button>
        ))}
        {/* Always shown, so nothing moves when the range changes; only used in One month. */}
        <select
          value={month}
          onChange={(e) => setMonth(e.target.value)}
          className={select}
          aria-label="Month"
          disabled={range !== "month"}
          title={range !== "month" ? "Pick a month in the One month view" : undefined}
        >
          {[...months].reverse().map((m) => (
            <option key={m} value={m}>
              {monthName(m)}
            </option>
          ))}
        </select>
        <select
          value={focus ?? ""}
          onChange={(e) => onFocus(e.target.value || null)}
          className={select}
          aria-label="Category"
        >
          <option value="">All categories</option>
          {allCategories.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>

      {/* <p className="text-sm text-slate-500 mb-4">
        {EXPLAIN[range]} Each category has one color: <strong>dashed = budget</strong>,{" "}
        <strong>solid = actual spending</strong>; solid above dashed means over budget.
        {showUnbudgeted && (
          <>
            {" "}The <span style={{ color: UNBUDGETED_COLOR }} className="font-semibold">{UNBUDGETED_LABEL}</span> line is
            spending in categories with no budget.
          </>
        )}
      </p> */}

      {categories.length > 0 ? (
        <ResponsiveContainer width="100%" height={380}>
          <LineChart data={data}>
            <CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" xAxisId={MONTH_AXIS_ID} />
            {monthBandAxes(labels)}
            <YAxis stroke="#64748b" tickFormatter={(v) => `$${v}`} />
            <Tooltip labelFormatter={tipAt} formatter={(v) => (v == null ? "–" : `$${Number(v).toFixed(2)}`)} />
            {categories.flatMap((c) => {
              const color = colorFor(c, allCategories.indexOf(c));
              return [
                <Line
                  key={c}
                  xAxisId={MONTH_AXIS_ID}
                  type="linear"
                  dataKey={c}
                  name={`${c} (actual)`}
                  stroke={color}
                  strokeWidth={2.5}
                  dot={dense ? false : { r: 3 }}
                  isAnimationActive={false}
                />,
                <Line
                  key={`${c} budget`}
                  xAxisId={MONTH_AXIS_ID}
                  type="linear"
                  dataKey={`${c} budget`}
                  name={`${c} (budget)`}
                  stroke={color}
                  strokeWidth={2}
                  strokeDasharray={BUDGET_DASH}
                  dot={false}
                  isAnimationActive={false}
                />,
              ];
            })}
            {showUnbudgeted && (
              <Line
                xAxisId={MONTH_AXIS_ID}
                type="linear"
                dataKey={UNBUDGETED_LABEL}
                stroke={UNBUDGETED_COLOR}
                strokeWidth={2.5}
                dot={dense ? false : { r: 3 }}
                isAnimationActive={false}
              />
            )}
          </LineChart>
        </ResponsiveContainer>
      ) : null}
      {categories.length > 0 ? (
        <ChartLegend categories={categories} allCategories={allCategories} showUnbudgeted={showUnbudgeted} />
      ) : (
        <div className="py-10 text-center text-slate-500">
          <p className="mb-2">
            {focus ? `${focus} has no budget in this period.` : "You haven't set any budgets for this period yet."}
          </p>
          <button
            onClick={onEditBudgets}
            className="w-auto px-4 py-2 bg-blue-600 text-white text-sm font-semibold rounded-lg hover:bg-blue-700"
          >
            Set a budget
          </button>
        </div>
      )}
    </>
  );
}
