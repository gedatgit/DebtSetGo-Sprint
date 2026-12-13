// Page /app: the dashboard (quick add, budget charts, income and spending overview).
import { useState, useEffect, useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { getMyTransactions, getMembershipStatus } from "../../api";
import { LineChart, Line, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from "recharts";
import { MONTH_AXIS_ID, monthBandAxes, withBandX, labelAt } from "../../shared/monthAxes";
import { Crown, Sparkles, Calculator, TrendingUp, Brain } from "lucide-react";
import QuickAdd from "./QuickAdd";
import DemoBadge from "../../components/DemoBadge";
import { loadIncome, incomeForMonth, monthKey, INCOME_UPDATED } from "../../shared/income";
import { loadBudgets, BUDGETS_UPDATED } from "../../shared/budget";
import BudgetUsagePie, { SpendingPie } from "../budget/BudgetUsagePie";
import BudgetDetailChart from "../budget/BudgetDetailChart";

const CHART_MONTHS = 6;
const RECENT_COUNT = 5;

export default function DashboardOverview({ userId, userName }) {
  const navigate = useNavigate();
  // The last CHART_MONTHS months of transactions, newest first, each with `month` ("YYYY-MM")
  const [transactions, setTransactions] = useState([]);
  // Income changes over time: [{ month: "YYYY-MM", amount }], oldest first
  const [incomeHistory, setIncomeHistory] = useState([]);
  const [monthlyIncome, setMonthlyIncome] = useState(null);
  const [isMember, setIsMember] = useState(false);
  // Category budget changes, oldest first (Budget page)
  const [budgetHistory, setBudgetHistory] = useState([]);
  const [showDetail, setShowDetail] = useState(false);
  // Category picked in the budget pie or the detailed chart (null = all)
  const [focus, setFocus] = useState(null);
  // Back from the detailed view: the trend chart and spending pie come back as they were
  const closeDetail = () => {
    setShowDetail(false);
    setFocus(null);
  };

  // Straight from the server, so it works on any browser (not only where expenses were added).
  const loadTransactions = async () => {
    const now = new Date();
    const from = monthKey(new Date(now.getFullYear(), now.getMonth() - (CHART_MONTHS - 1), 1));
    try {
      setTransactions(await getMyTransactions({ from, to: monthKey(now) }));
    } catch (error) {
      console.error("Failed to load transactions:", error);
    }
  };

  const applyIncome = (data) => {
    setIncomeHistory(data.history);
    setMonthlyIncome(data.current);
  };

  useEffect(() => {
    if (!userId) return;

    loadTransactions();

    loadBudgets()
      .then(setBudgetHistory)
      .catch((error) => console.error("Failed to load budgets:", error));

    loadIncome(userId)
      .then(applyIncome)
      .catch((error) => console.error("Failed to load income:", error));

    getMembershipStatus(userId)
      .then((status) => setIsMember(status.isMember || false))
      .catch((error) => console.error("Failed to check membership:", error));

    // Transactions added on this page (QuickAdd) or the Transactions page
    const handleBudgetUpdate = () => loadTransactions();
    // Income saved on this page (QuickAdd) or the Goals page
    const handleIncomeUpdate = (e) => {
      if (e.detail) applyIncome(e.detail);
    };

    // Budgets changed on the Budget page
    const handleBudgetsUpdate = (e) => {
      if (e.detail) setBudgetHistory(e.detail.history);
    };

    window.addEventListener("budgetUpdated", handleBudgetUpdate);
    window.addEventListener(INCOME_UPDATED, handleIncomeUpdate);
    window.addEventListener(BUDGETS_UPDATED, handleBudgetsUpdate);
    return () => {
      window.removeEventListener("budgetUpdated", handleBudgetUpdate);
      window.removeEventListener(INCOME_UPDATED, handleIncomeUpdate);
      window.removeEventListener(BUDGETS_UPDATED, handleBudgetsUpdate);
    };
  }, [userId]);

  // Last 6 months, oldest first. Each month uses the income that was in effect
  // then, so a later change never rewrites earlier months.
  const chartData = useMemo(() => {
    const now = new Date();
    return withBandX(
      Array.from({ length: CHART_MONTHS }, (_, i) => {
        const d = new Date(now.getFullYear(), now.getMonth() - (CHART_MONTHS - 1 - i), 1);
        const key = monthKey(d);
        const expenses = transactions.filter((t) => t.month === key).reduce((sum, t) => sum + Number(t.amount), 0);
        const income = incomeForMonth(incomeHistory, key);
        return {
          month: d.toLocaleString("default", { month: "short" }),
          Income: income,
          Expenses: Number(expenses.toFixed(2)),
          // No savings figure for months before any income was set
          Savings: income === null ? null : Number((income - expenses).toFixed(2)),
        };
      })
    );
  }, [transactions, incomeHistory]);

  const monthLabels = chartData.map((d) => d.month);

  // The chart months as "YYYY-MM", oldest first
  const months = useMemo(() => {
    const now = new Date();
    return Array.from({ length: CHART_MONTHS }, (_, i) =>
      monthKey(new Date(now.getFullYear(), now.getMonth() - (CHART_MONTHS - 1 - i), 1))
    );
  }, []);

  const hasChartData = transactions.length > 0 || incomeHistory.length > 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <h1 className="text-3xl font-bold text-slate-900 whitespace-nowrap">
            Welcome back, <span className="whitespace-nowrap">{userName || "User"}</span>
          </h1>
          {!isMember && (
            <button
              onClick={() => navigate("/membership")}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-green-600 text-white text-xs font-medium rounded-lg hover:bg-green-700 transition-colors whitespace-nowrap"
            >
              <Crown className="w-3.5 h-3.5" />
              <span>Join Membership</span>
            </button>
          )}
          {!isMember && <DemoBadge variant="frontend" size="sm" compact />}
        </div>
        <p className="text-slate-600 hidden md:block">
          {new Date().toLocaleString("default", { month: "long", year: "numeric" })}
        </p>
      </div>
      <p className="text-slate-600 md:hidden">
        Here's your financial overview for {new Date().toLocaleString("default", { month: "long", year: "numeric" })}
      </p>

      {/* Quick add: expense + monthly income without leaving the dashboard */}
      <QuickAdd userId={userId} monthlyIncome={monthlyIncome} />

      {/* Charts - Only Expense Graphs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Income vs Expenses Trend, or (after "Detailed view") budget vs actual in its place */}
        <div className="bg-white rounded-xl p-6 shadow-sm border border-slate-200">
          {showDetail ? (
            <BudgetDetailChart
              transactions={transactions}
              budgetHistory={budgetHistory}
              months={months}
              focus={focus}
              onFocus={setFocus}
              onEditBudgets={() => navigate("/budget")}
              onBack={closeDetail}
            />
          ) : (
            <>
              <h3 className="text-lg font-semibold text-slate-900 mb-4">Income vs Expenses Trend</h3>
              {hasChartData ? (
                <ResponsiveContainer width="100%" height={300}>
                  <LineChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" xAxisId={MONTH_AXIS_ID} />
                    {monthBandAxes(monthLabels)}
                    <YAxis stroke="#64748b" />
                    <Tooltip labelFormatter={labelAt(monthLabels)} formatter={(v) => `$${Number(v).toFixed(2)}`} />
                    <Legend />
                    <Line
                      xAxisId={MONTH_AXIS_ID}
                      type="monotone"
                      dataKey="Income"
                      stroke="#3b82f6"
                      strokeWidth={2}
                      dot={{ r: 4 }}
                    />
                    <Line
                      xAxisId={MONTH_AXIS_ID}
                      type="monotone"
                      dataKey="Expenses"
                      stroke="#ef4444"
                      strokeWidth={2}
                      dot={{ r: 4 }}
                    />
                    <Line
                      xAxisId={MONTH_AXIS_ID}
                      type="monotone"
                      dataKey="Savings"
                      stroke="#10b981"
                      strokeWidth={2}
                      dot={{ r: 4 }}
                    />
                  </LineChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-[300px] flex items-center justify-center text-slate-400">
                  <div className="text-center">
                    <p className="text-lg mb-2">No data yet</p>
                    <p className="text-sm">Add expenses and income to see your trends</p>
                  </div>
                </div>
              )}
              <button
                onClick={() => setShowDetail(true)}
                className="mt-4 w-auto px-4 py-2 text-sm font-semibold rounded-lg border border-solid border-blue-600 bg-white hover:bg-blue-50 text-blue-700"
              >
                Detailed view: budget vs actual
              </button>
            </>
          )}
        </div>

        {/* Spending by category; in the detailed view, how much of the budget is used
            (click a category for its own pie) */}
        {showDetail ? (
          <BudgetUsagePie
            transactions={transactions}
            budgetHistory={budgetHistory}
            month={months[months.length - 1]}
            focus={focus}
            onFocus={setFocus}
            onSetBudget={() => navigate("/budget")}
          />
        ) : (
          <SpendingPie transactions={transactions} month={months[months.length - 1]} />
        )}
      </div>

      {/* Recent transactions (the same ones the chart above is built from) */}
      <div className="bg-white rounded-xl p-6 shadow-sm border border-slate-200">
        <div className="flex items-center justify-between mb-3">
          <h3 className="text-lg font-semibold text-slate-900">Recent Transactions</h3>
          <button
            onClick={() => navigate("/transactions")}
            className="w-auto px-3 py-1.5 text-sm font-medium rounded-lg bg-blue-600 hover:bg-blue-700 text-white"
          >
            View all →
          </button>
        </div>
        {transactions.length > 0 ? (
          <ul className="divide-y divide-slate-100">
            {transactions.slice(0, RECENT_COUNT).map((t) => (
              <li key={t.txn_id} className="flex items-center justify-between py-2 text-sm">
                <div className="flex items-center gap-3">
                  <span className="text-slate-500 w-14">
                    {new Date(t.txn_date).toLocaleDateString("en-US", { month: "short", day: "numeric" })}
                  </span>
                  <span className="inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-800">
                    {t.category}
                  </span>
                </div>
                <span className="font-semibold text-slate-900">${Number(t.amount).toFixed(2)}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-slate-500">No transactions in the last {CHART_MONTHS} months yet.</p>
        )}
      </div>

      {/* AI Tools Section */}
      <div className="mt-8">
        <div className="flex items-center gap-4 mb-4">
          <h2 className="text-2xl font-bold text-slate-900 whitespace-nowrap">AI Tools</h2>
          <button
            onClick={() => navigate("/ai-tools")}
            className="w-auto px-4 py-2 bg-blue-600 text-white text-sm font-semibold rounded-lg hover:bg-blue-700 transition-colors whitespace-nowrap"
          >
            Explore more tools
          </button>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            {
              id: "credit-coach",
              title: "AI Credit Coach",
              icon: Sparkles,
              color: "blue",
              route: "/credit-coach",
              ai: true,
            },
            { id: "what-if", title: "What-If Simulator", icon: Brain, color: "orange", route: "/what-if" },
            { id: "tax-advisor", title: "Tax Advisor", icon: Calculator, color: "purple", route: "/tax-advisor" },
            { id: "investments", title: "Investments", icon: TrendingUp, color: "green", route: "/investments" },
          ].map((tool) => {
            const Icon = tool.icon;
            const colorClasses = {
              blue: "bg-blue-100 text-blue-600",
              purple: "bg-purple-100 text-purple-600",
              green: "bg-green-100 text-green-600",
              orange: "bg-orange-100 text-orange-600",
            };
            return (
              <div
                key={tool.id}
                onClick={() => navigate(tool.route)}
                className="bg-white rounded-xl p-4 shadow-sm border border-slate-200 hover:shadow-md hover:border-green-300 transition-all cursor-pointer"
              >
                <div
                  className={`w-10 h-10 ${colorClasses[tool.color]} rounded-lg flex items-center justify-center mb-3`}
                >
                  <Icon className="w-5 h-5" />
                </div>
                <h3 className="font-semibold text-slate-900 flex items-center gap-2">
                  {tool.title} {!tool.ai && <DemoBadge variant="work" size="sm" compact />}
                </h3>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
