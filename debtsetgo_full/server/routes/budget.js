import express from "express";
import { db } from "../db.js";
import { asyncHandler, HttpError } from "../lib/errors.js";
import { idParam, positiveAmount, requiredString } from "../lib/validate.js";

const router = express.Router();

/** 404 unless the budget exists and belongs to the logged-in user. */
async function assertOwnBudget(budgetId, userId) {
  const [rows] = await db.execute(
    "SELECT budget_id FROM budgets WHERE budget_id = ? AND user_id = ?",
    [budgetId, userId]
  );
  if (!rows.length) throw new HttpError(404, "Budget not found");
}

// POST /api/budget/expense  body: { amount, category }
router.post(
  "/expense",
  asyncHandler(async (req, res) => {
    const userId = req.userId;
    const amount = positiveAmount(req.body.amount, "amount");
    const category = requiredString(req.body.category, "category", { max: 100 });
    const now = new Date();
    const month = now.getMonth() + 1;
    const year = now.getFullYear();

    // Find the current month's budget (create it if missing).
    // INSERT IGNORE + unique key avoids duplicates from two requests at once.
    await db.execute("INSERT IGNORE INTO budgets (user_id, month, year) VALUES (?, ?, ?)", [
      userId,
      month,
      year,
    ]);
    const [budgetRows] = await db.execute(
      "SELECT budget_id FROM budgets WHERE user_id = ? AND month = ? AND year = ?",
      [userId, month, year]
    );
    const budgetId = budgetRows[0].budget_id;

    await db.execute("INSERT INTO transactions (budget_id, category, amount) VALUES (?, ?, ?)", [
      budgetId,
      category,
      amount,
    ]);

    const [sumRows] = await db.execute(
      "SELECT COALESCE(SUM(amount), 0) AS total FROM transactions WHERE budget_id = ?",
      [budgetId]
    );
    const monthlyTotal = sumRows[0].total;

    // Simple smart suggestion
    if (category.toLowerCase().includes("grocery") && amount > 50) {
      await db.execute("INSERT INTO smart_suggestions (budget_id, message) VALUES (?, ?)", [
        budgetId,
        "Try Student Rewards Card for 3% grocery cashback!",
      ]);
    }

    res.json({ budgetId, monthlyTotal, message: "Expense added successfully" });
  })
);

// GET /api/budget/:budgetId/suggestions
router.get(
  "/:budgetId/suggestions",
  asyncHandler(async (req, res) => {
    const budgetId = idParam(req.params.budgetId, "budgetId");
    await assertOwnBudget(budgetId, req.userId);
    const [rows] = await db.execute(
      "SELECT * FROM smart_suggestions WHERE budget_id = ? ORDER BY created_at DESC",
      [budgetId]
    );
    res.json(rows);
  })
);

// GET /api/budget/:budgetId/transactions
router.get(
  "/:budgetId/transactions",
  asyncHandler(async (req, res) => {
    const budgetId = idParam(req.params.budgetId, "budgetId");
    await assertOwnBudget(budgetId, req.userId);
    const [rows] = await db.execute(
      "SELECT txn_id, category, amount, txn_date FROM transactions WHERE budget_id = ? ORDER BY txn_date DESC",
      [budgetId]
    );
    res.json(rows);
  })
);

export default router;
