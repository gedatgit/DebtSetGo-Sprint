// Page /goals: savings goals with a target and date, and monthly income (server: routes/goals.js, routes/income.js).
import { useState, useEffect } from "react";
import { createGoal, getGoal } from "../../api";
import { loadIncome, saveIncome, INCOME_UPDATED } from "../../shared/income";
import Card from "../../components/Card";
import Button from "../../components/Button";
import { Label, Input } from "../../components/Field";

export default function GoalsPage({ userId }) {
  const [goals, setGoals] = useState([]);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [formData, setFormData] = useState({
    name: "",
    targetAmount: "",
    targetDate: new Date(new Date().setFullYear(new Date().getFullYear() + 1)).toISOString().split("T")[0],
  });
  const [monthlyIncome, setMonthlyIncome] = useState("");
  // Income currently in effect (from the server's income history)
  const [currentIncome, setCurrentIncome] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!userId) return;
    loadIncome(userId)
      .then((data) => setCurrentIncome(data.current))
      .catch((error) => console.error("Failed to load income:", error));
    const onIncome = (e) => e.detail && setCurrentIncome(e.detail.current);
    window.addEventListener(INCOME_UPDATED, onIncome);
    return () => window.removeEventListener(INCOME_UPDATED, onIncome);
  }, [userId]);

  const handleSetIncome = async () => {
    const value = Number(monthlyIncome);
    if (monthlyIncome === "" || !(value >= 0)) {
      alert("Please enter a valid monthly income");
      return;
    }
    try {
      // Applies from this month on; earlier months keep their income
      await saveIncome(value);
      setMonthlyIncome("");
      alert("Monthly income updated from this month on. Earlier months are unchanged.");
    } catch (error) {
      console.error("Failed to save income:", error);
      alert(error.response?.data?.error || "Failed to save income. Please try again.");
    }
  };

  const handleCreateGoal = async (e) => {
    e.preventDefault();
    if (!formData.name || !formData.targetAmount || !formData.targetDate) {
      alert("Please fill in all fields");
      return;
    }

    setLoading(true);
    try {
      const data = await createGoal({
        userId,
        name: formData.name,
        targetAmount: Number(formData.targetAmount),
        targetDate: formData.targetDate,
      });

      const goalDetails = await getGoal(data.goalId);
      setGoals([...goals, goalDetails]);
      setShowCreateForm(false);
      setFormData({
        name: "",
        targetAmount: "",
        targetDate: new Date(new Date().setFullYear(new Date().getFullYear() + 1)).toISOString().split("T")[0],
      });
    } catch (error) {
      console.error("Failed to create goal:", error);
      alert("Failed to create goal. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  const calculateProgress = (goal) => {
    if (!goal || !goal.goal) return 0;
    return (goal.completion * 100).toFixed(0);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold text-slate-900">Goals</h1>
        <p className="text-slate-600 mt-1">Manage and plan savings goals.</p>
      </div>

      {/* Monthly Income Input */}
      <div className="bg-white rounded-xl p-8 shadow-md border border-slate-200">
        <h2 className="text-2xl font-bold text-slate-900 mb-6">Monthly Income</h2>
        <div className="space-y-4">
          <div>
            <label className="block text-base font-semibold text-slate-700 mb-3">Your Monthly Income</label>
            <input
              type="number"
              value={monthlyIncome}
              onChange={(e) => setMonthlyIncome(e.target.value)}
              placeholder={currentIncome !== null ? `Current: $${currentIncome}` : "Enter your monthly income"}
              className="w-full px-4 py-2 border-2 border-slate-300 rounded-lg focus:ring-2 focus:ring-green-500 focus:border-green-500 transition-all"
            />
          </div>
          <Button onClick={handleSetIncome} className="w-full px-6 py-2.5">
            Set Income
          </Button>
          {currentIncome !== null && (
            <div className="mt-4 p-4 bg-green-50 border-2 border-green-200 rounded-xl">
              <p className="text-base font-medium text-green-700 flex items-center gap-2">
                <span className="text-xl">✓</span>
                <span>Income set to ${Number(currentIncome).toLocaleString()}/month</span>
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Create Goal */}
      <Card>
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-xl font-semibold text-slate-900">Create Goal</h2>
          <Button onClick={() => setShowCreateForm(!showCreateForm)} className="mt-3 w-full px-4 py-2">
            {showCreateForm ? "Cancel" : "New Goal"}
          </Button>
        </div>

        {showCreateForm && (
          <form onSubmit={handleCreateGoal} className="space-y-4 mt-4">
            <div>
              <Label>Goal Name</Label>
              <Input
                type="text"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="e.g., Emergency Fund"

                required
              />
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <Label>Target Amount</Label>
                <Input
                  type="number"
                  value={formData.targetAmount}
                  onChange={(e) => setFormData({ ...formData, targetAmount: e.target.value })}
                  placeholder="0.00"

                  required
                />
              </div>
              <div>
                <Label>Target Date</Label>
                <Input
                  type="date"
                  value={formData.targetDate}
                  onChange={(e) => setFormData({ ...formData, targetDate: e.target.value })}

                  required
                />
              </div>
            </div>
            <Button type="submit" disabled={loading} className="w-full px-6 py-2.5">
              {loading ? "Creating..." : "Create Goal"}
            </Button>
          </form>
        )}
      </Card>

      {/* Active Goals */}
      {goals.length > 0 && (
        <Card>
          <h2 className="text-xl font-semibold text-slate-900 mb-4">Active Goals</h2>
          <div className="space-y-4">
            {goals.map((goal, index) => (
              <div key={index} className="border border-slate-200 rounded-lg p-4">
                <div className="flex items-center justify-between mb-2">
                  <h3 className="font-semibold text-slate-900">{goal.goal?.name || "Goal"}</h3>
                  <span className="text-sm font-medium text-green-600">{calculateProgress(goal)}% Complete</span>
                </div>
                <div className="w-full bg-slate-200 rounded-full h-2 mb-2">
                  <div
                    className="bg-green-600 h-2 rounded-full transition-all"
                    style={{ width: `${calculateProgress(goal)}%` }}
                  ></div>
                </div>
                <div className="text-sm text-slate-600">
                  Target: ${goal.goal?.targetAmount?.toLocaleString() || 0} • Due:{" "}
                  {goal.goal?.targetDate ? new Date(goal.goal.targetDate).toLocaleDateString() : "N/A"}
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
