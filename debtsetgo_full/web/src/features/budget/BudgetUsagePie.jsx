// Dashboard pies. SpendingPie (the default) splits this month's spending by
// category. BudgetUsagePie, shown while the detailed view is open, shows how much
// of this month's budget has been used.
//
// Overall view: one slice per budgeted category (what was spent in it) plus a grey
// "Left" slice for the rest of the total budget. Click a category (slice or row)
// to switch to that category's own pie: spent vs left of its budget, or the budget
// plus the amount over it. Without any budget it falls back to plain spending by
// category.
import { useMemo } from "react";
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } from "recharts";
import { budgetsForMonth, spentByCategory, colorFor, UNBUDGETED_COLOR, UNBUDGETED_LABEL } from "../../shared/budget";
import Card from "../../components/Card";
import Button from "../../components/Button";

const LEFT_COLOR = "#e2e8f0";
const OVER_COLOR = "#dc2626";
const money = (n) => `$${Number(n).toFixed(2)}`;
const pct = (part, whole) => (whole > 0 ? Math.round((part / whole) * 100) : 0);

export default function BudgetUsagePie({ transactions, budgetHistory, month, focus, onFocus, onSetBudget }) {
  const { budgets, spent, categories, totalBudget, totalSpent, unbudgeted } = useMemo(() => {
    const budgets = budgetsForMonth(budgetHistory, month);
    const spent = spentByCategory(transactions, month);
    const categories = Object.keys(budgets);
    return {
      budgets,
      spent,
      categories,
      totalBudget: categories.reduce((s, c) => s + budgets[c], 0),
      totalSpent: categories.reduce((s, c) => s + (spent[c] || 0), 0),
      unbudgeted: Object.entries(spent).reduce((s, [c, v]) => (budgets[c] == null ? s + v : s), 0),
    };
  }, [transactions, budgetHistory, month]);

  const monthName = new Date(Number(month.slice(0, 4)), Number(month.slice(5)) - 1, 1).toLocaleString("en-US", {
    month: "long",
  });

  // No budget this month: plain spending by category, plus a nudge to set one.
  if (categories.length === 0) {
    return (
      <SpendingPie transactions={transactions} month={month}>
        <p className="mt-4 text-sm text-slate-500">
          Set a budget to see how much of it you've used. <LinkButton onClick={onSetBudget}>Set a budget →</LinkButton>
        </p>
      </SpendingPie>
    );
  }

  // One category's budget
  if (focus && budgets[focus] != null) {
    const budget = budgets[focus];
    const used = spent[focus] || 0;
    const over = used > budget;
    const color = colorFor(focus, categories.indexOf(focus));
    const slices = over
      ? [
          { name: "Budget", value: budget, fill: color },
          { name: "Over budget", value: used - budget, fill: OVER_COLOR },
        ]
      : [
          { name: "Spent", value: used, fill: color },
          { name: "Left", value: budget - used, fill: LEFT_COLOR },
        ];
    return (
      <TitledCard
        title={`${focus} Budget`}
        subtitle={`(${monthName})`}
        action={<LinkButton onClick={() => onFocus(null)}>← All budgets</LinkButton>}
      >
        <Donut slices={slices} centre={`${pct(used, budget)}%`} centreSub="used" />
        <p className={`text-center text-sm font-medium ${over ? "text-red-600" : "text-slate-700"}`}>
          {money(used)} of {money(budget)} · {over ? `${money(used - budget)} over` : `${money(budget - used)} left`}
        </p>
        <Rows
          items={slices.map((s) => ({
            key: s.name,
            color: s.fill,
            name: s.name,
            value: `${money(s.value)} (${pct(s.value, Math.max(budget, used))}%)`,
          }))}
        />
      </TitledCard>
    );
  }

  // All budgets together
  const left = Math.max(0, totalBudget - totalSpent);
  const slices = [
    ...categories.map((c, i) => ({ name: c, value: spent[c] || 0, fill: colorFor(c, i), category: c })),
    ...(left > 0 ? [{ name: "Left", value: left, fill: LEFT_COLOR }] : []),
  ];
  const over = totalSpent > totalBudget;
  return (
    <TitledCard title="Budget Used" subtitle={`(${monthName})`}>
      <Donut
        slices={slices}
        centre={`${pct(totalSpent, totalBudget)}%`}
        centreSub="of budget"
        onSliceClick={(s) => s.category && onFocus(s.category)}
      />
      <p className={`text-center text-sm font-medium ${over ? "text-red-600" : "text-slate-700"}`}>
        {money(totalSpent)} of {money(totalBudget)} ·{" "}
        {over ? `${money(totalSpent - totalBudget)} over` : `${money(left)} left`}
      </p>
      <p className="text-center text-xs text-slate-500 mb-2">Click a category to see its own budget.</p>
      <Rows
        items={[
          ...categories.map((c, i) => {
            const used = spent[c] || 0;
            return {
              key: c,
              color: colorFor(c, i),
              name: c,
              value: `${money(used)} / ${money(budgets[c])}`,
              alert: used > budgets[c],
              onClick: () => onFocus(c),
            };
          }),
          ...(left > 0 ? [{ key: "left", color: LEFT_COLOR, name: "Left", value: money(left) }] : []),
        ]}
      />
      {unbudgeted > 0 && (
        <p className="mt-3 text-xs text-slate-500">
          <span className="font-semibold" style={{ color: UNBUDGETED_COLOR }}>
            {UNBUDGETED_LABEL}:
          </span>{" "}
          {money(unbudgeted)} in categories without a budget (not part of this pie).
        </p>
      )}
    </TitledCard>
  );
}

/** The dashboard's normal pie: this month's spending split by category. */
export function SpendingPie({ transactions, month, children }) {
  const data = useMemo(
    () =>
      Object.entries(spentByCategory(transactions, month)).map(([name, value]) => ({
        name,
        value: Number(value.toFixed(2)),
      })),
    [transactions, month]
  );
  return (
    <TitledCard title="Spending by Category" subtitle="(this month)">
      {data.length > 0 ? (
        <>
          <ResponsiveContainer width="100%" height={260}>
            <PieChart>
              <Pie
                data={data}
                dataKey="value"
                outerRadius={85}
                labelLine={false}
                label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
              >
                {data.map((d, i) => (
                  <Cell key={d.name} fill={colorFor(d.name, i)} />
                ))}
              </Pie>
              <Tooltip formatter={(v) => money(v)} />
            </PieChart>
          </ResponsiveContainer>
          <Rows
            items={data.map((d, i) => ({
              key: d.name,
              color: colorFor(d.name, i),
              name: d.name,
              value: money(d.value),
            }))}
          />
        </>
      ) : (
        <div className="h-[260px] flex items-center justify-center text-slate-400 text-center">
          <div>
            <p className="text-lg mb-2">No spending data yet</p>
            <p className="text-sm">Add transactions to see category breakdown</p>
          </div>
        </div>
      )}
      {children}
    </TitledCard>
  );
}

/** A Card with a title row (title, gray subtitle, optional action on the right). */
function TitledCard({ title, subtitle, action, children }) {
  return (
    <Card>
      <div className="flex items-center justify-between gap-2 mb-2">
        <h3 className="text-lg font-semibold text-slate-900">
          {title} <span className="text-sm font-normal text-slate-500">{subtitle}</span>
        </h3>
        {action}
      </div>
      {children}
    </Card>
  );
}

function LinkButton({ onClick, children }) {
  return (
    <Button variant="link" onClick={onClick} className="mt-3">
      {children}
    </Button>
  );
}

/** Donut with a big number in the middle. */
function Donut({ slices, centre, centreSub, onSliceClick }) {
  return (
    <div className="relative h-[220px]">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={slices}
            dataKey="value"
            nameKey="name"
            innerRadius={62}
            outerRadius={92}
            startAngle={90}
            endAngle={-270}
            stroke="#fff"
            onClick={onSliceClick ? (_, i) => onSliceClick(slices[i]) : undefined}
            isAnimationActive={false}
          >
            {slices.map((s) => (
              <Cell key={s.name} fill={s.fill} style={{ cursor: onSliceClick && s.category ? "pointer" : "default" }} />
            ))}
          </Pie>
          <Tooltip formatter={(v) => money(v)} />
        </PieChart>
      </ResponsiveContainer>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-bold text-slate-900">{centre}</span>
        <span className="text-xs text-slate-500">{centreSub}</span>
      </div>
    </div>
  );
}

/** Legend rows; rows with onClick are buttons. */
function Rows({ items }) {
  return (
    <div className="mt-3 space-y-1">
      {items.map((it) => {
        const content = (
          <>
            <span className="flex items-center gap-2">
              <span className="w-3 h-3 rounded-full" style={{ backgroundColor: it.color }} />
              <span className="text-slate-700">{it.name}</span>
            </span>
            <span className={`font-medium ${it.alert ? "text-red-600" : "text-slate-900"}`}>{it.value}</span>
          </>
        );
        return it.onClick ? (
          <button
            key={it.key}
            onClick={it.onClick}
            className="w-full flex items-center justify-between text-sm px-2 py-1 rounded-md hover:bg-slate-100 font-normal"
          >
            {content}
          </button>
        ) : (
          <div key={it.key} className="flex items-center justify-between text-sm px-2 py-1">
            {content}
          </div>
        );
      })}
    </div>
  );
}
