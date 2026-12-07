import { useState, useEffect, useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { getTransactions, getMembershipStatus } from "../api";
import { LineChart, Line, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer } from "recharts";
import { Crown, Sparkles, Calculator, TrendingUp, Brain } from "lucide-react";
import QuickAdd from "./QuickAdd";
import DemoBadge from "./DemoBadge";
import { loadIncome, incomeForMonth, monthKey, INCOME_UPDATED } from "../income";

const COLORS = ['#8b5cf6', '#ef4444', '#3b82f6', '#64748b', '#f97316', '#10b981'];
const CHART_MONTHS = 6;

export default function DashboardOverview({ userId, userName }) {
  const navigate = useNavigate();
  const [budgetId, setBudgetId] = useState(null);
  const [transactions, setTransactions] = useState([]);
  // Income changes over time: [{ month: "YYYY-MM", amount }], oldest first
  const [incomeHistory, setIncomeHistory] = useState([]);
  const [monthlyIncome, setMonthlyIncome] = useState(null);
  const [isMember, setIsMember] = useState(false);

  const loadTransactions = async (bid) => {
    try {
      setTransactions(await getTransactions(bid));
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

    const storedBudgetId = localStorage.getItem(`budgetId_${userId}`);
    if (storedBudgetId) setBudgetId(storedBudgetId);

    loadIncome(userId)
      .then(applyIncome)
      .catch((error) => console.error("Failed to load income:", error));

    getMembershipStatus(userId)
      .then((status) => setIsMember(status.isMember || false))
      .catch((error) => console.error("Failed to check membership:", error));

    // Transactions added on this page (QuickAdd) or the Transactions page
    const handleBudgetUpdate = () => {
      const currentBudgetId = localStorage.getItem(`budgetId_${userId}`);
      if (currentBudgetId) {
        setBudgetId(currentBudgetId);
        loadTransactions(currentBudgetId);
      }
    };
    // Income saved on this page (QuickAdd) or the Goals page
    const handleIncomeUpdate = (e) => {
      if (e.detail) applyIncome(e.detail);
    };

    window.addEventListener('budgetUpdated', handleBudgetUpdate);
    window.addEventListener(INCOME_UPDATED, handleIncomeUpdate);
    return () => {
      window.removeEventListener('budgetUpdated', handleBudgetUpdate);
      window.removeEventListener(INCOME_UPDATED, handleIncomeUpdate);
    };
  }, [userId]);

  // Load, then refresh periodically to catch new transactions
  useEffect(() => {
    if (!budgetId) return;
    loadTransactions(budgetId);
    const interval = setInterval(() => loadTransactions(budgetId), 3000);
    return () => clearInterval(interval);
  }, [budgetId]);

  // Last 6 months, oldest first. Each month uses the income that was in effect
  // then, so a later change never rewrites earlier months.
  const chartData = useMemo(() => {
    const now = new Date();
    return Array.from({ length: CHART_MONTHS }, (_, i) => {
      const d = new Date(now.getFullYear(), now.getMonth() - (CHART_MONTHS - 1 - i), 1);
      const key = monthKey(d);
      const expenses = transactions
        .filter((t) => monthKey(new Date(t.txn_date)) === key)
        .reduce((sum, t) => sum + Number(t.amount), 0);
      const income = incomeForMonth(incomeHistory, key);
      return {
        month: d.toLocaleString('default', { month: 'short' }),
        Income: income,
        Expenses: Number(expenses.toFixed(2)),
        // No savings figure for months before any income was set
        Savings: income === null ? null : Number((income - expenses).toFixed(2)),
      };
    });
  }, [transactions, incomeHistory]);

  const hasChartData = transactions.length > 0 || incomeHistory.length > 0;

  // Spending by category, current month only
  const categoryData = useMemo(() => {
    const thisMonth = monthKey(new Date());
    const totals = {};
    transactions
      .filter((t) => monthKey(new Date(t.txn_date)) === thisMonth)
      .forEach((t) => {
        const cat = t.category || 'Miscellaneous';
        totals[cat] = (totals[cat] || 0) + Number(t.amount);
      });
    return Object.entries(totals).map(([name, value]) => ({ name, value: Number(value.toFixed(2)) }));
  }, [transactions]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <h1 className="text-3xl font-bold text-slate-900 whitespace-nowrap">
            Welcome back, <span className="whitespace-nowrap">{userName || 'User'}</span>
          </h1>
          {!isMember && (
            <button
              onClick={() => navigate('/membership')}
              className="flex items-center gap-1.5 px-3 py-1.5 bg-green-600 text-white text-xs font-medium rounded-lg hover:bg-green-700 transition-colors whitespace-nowrap"
            >
              <Crown className="w-3.5 h-3.5" />
              <span>Join Membership</span>
            </button>
          )}
          {!isMember && <DemoBadge variant="frontend" size="sm" compact />}
        </div>
        <p className="text-slate-600 hidden md:block">
          {new Date().toLocaleString('default', { month: 'long', year: 'numeric' })}
        </p>
      </div>
      <p className="text-slate-600 md:hidden">
        Here's your financial overview for {new Date().toLocaleString('default', { month: 'long', year: 'numeric' })}
      </p>

      {/* Quick add: expense + monthly income without leaving the dashboard */}
      <QuickAdd userId={userId} monthlyIncome={monthlyIncome} />

      {/* Charts - Only Expense Graphs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Income vs Expenses Trend */}
        <div className="bg-white rounded-xl p-6 shadow-sm border border-slate-200">
          <h3 className="text-lg font-semibold text-slate-900 mb-4">Income vs Expenses Trend</h3>
          {hasChartData ? (
            <ResponsiveContainer width="100%" height={300}>
              <LineChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" />
                <XAxis dataKey="month" stroke="#64748b" />
                <YAxis stroke="#64748b" />
                <Tooltip />
                <Legend />
                <Line type="monotone" dataKey="Income" stroke="#3b82f6" strokeWidth={2} dot={{ r: 4 }} />
                <Line type="monotone" dataKey="Expenses" stroke="#ef4444" strokeWidth={2} dot={{ r: 4 }} />
                <Line type="monotone" dataKey="Savings" stroke="#10b981" strokeWidth={2} dot={{ r: 4 }} />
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
        </div>

        {/* Spending by Category */}
        <div className="bg-white rounded-xl p-6 shadow-sm border border-slate-200">
          <h3 className="text-lg font-semibold text-slate-900 mb-4">Spending by Category</h3>
          {categoryData.length > 0 ? (
            <>
              <ResponsiveContainer width="100%" height={300}>
                <PieChart>
                  <Pie
                    data={categoryData}
                    cx="50%"
                    cy="50%"
                    labelLine={false}
                    label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                    outerRadius={80}
                    fill="#8884d8"
                    dataKey="value"
                  >
                    {categoryData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
              <div className="mt-4 space-y-2">
                {categoryData.map((item, index) => (
                  <div key={item.name} className="flex items-center justify-between text-sm">
                    <div className="flex items-center gap-2">
                      <div 
                        className="w-3 h-3 rounded-full" 
                        style={{ backgroundColor: COLORS[index % COLORS.length] }}
                      ></div>
                      <span className="text-slate-700">{item.name}</span>
                    </div>
                    <span className="font-medium text-slate-900">${item.value.toFixed(2)}</span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="h-[300px] flex items-center justify-center text-slate-400">
              <div className="text-center">
                <p className="text-lg mb-2">No spending data yet</p>
                <p className="text-sm">Add transactions to see category breakdown</p>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* AI Tools Section */}
      <div className="mt-8">
        <div className="flex items-center gap-4 mb-4">
          <h2 className="text-2xl font-bold text-slate-900 whitespace-nowrap">AI Tools</h2>
          <DemoBadge variant="work" />
          <button
            onClick={() => navigate('/ai-tools')}
            className="px-4 py-2 bg-blue-600 text-white text-sm font-semibold rounded-lg hover:bg-blue-700 transition-colors whitespace-nowrap"
          >
            Explore more tools
          </button>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { id: 'credit-coach', title: 'AI Credit Coach', icon: Sparkles, color: 'blue', route: '/credit-coach' },
            { id: 'tax-advisor', title: 'Tax Advisor', icon: Calculator, color: 'purple', route: '/tax-advisor' },
            { id: 'investments', title: 'Investments', icon: TrendingUp, color: 'green', route: '/investments' },
            { id: 'what-if', title: 'What-If Simulator', icon: Brain, color: 'orange', route: '/what-if' }
          ].map((tool) => {
            const Icon = tool.icon;
            const colorClasses = {
              blue: 'bg-blue-100 text-blue-600',
              purple: 'bg-purple-100 text-purple-600',
              green: 'bg-green-100 text-green-600',
              orange: 'bg-orange-100 text-orange-600'
            };
            return (
              <div
                key={tool.id}
                onClick={() => navigate(tool.route)}
                className="bg-white rounded-xl p-4 shadow-sm border border-slate-200 hover:shadow-md hover:border-green-300 transition-all cursor-pointer"
              >
                <div className={`w-10 h-10 ${colorClasses[tool.color]} rounded-lg flex items-center justify-center mb-3`}>
                  <Icon className="w-5 h-5" />
                </div>
                <h3 className="font-semibold text-slate-900 flex items-center gap-2">
                  {tool.title} <DemoBadge variant="work" size="sm" compact />
                </h3>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
