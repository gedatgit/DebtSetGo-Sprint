// /api/budget: expenses (transactions) by category.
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

/** "YYYY-MM" → months since year 0 (0-based), or a 400. */
function monthIndex(value, field) {
  const m = /^(\d{4})-(\d{2})$/.exec(String(value ?? ""));
  if (!m || Number(m[2]) < 1 || Number(m[2]) > 12) throw new HttpError(400, `${field} must be YYYY-MM`);
  return Number(m[1]) * 12 + Number(m[2]) - 1;
}

const MAX_MONTHS = 24;

/**
 * GET /api/budget/transactions?from=YYYY-MM&to=YYYY-MM
 * All of the logged-in user's transactions in those months (by budget month),
 * newest first. Default: the last 6 months including this one. Pages use this
 * instead of a budget id saved in the browser, so they work on any device.
 * -> [{ txn_id, category, amount, txn_date, month: "YYYY-MM" }]
 */
router.get(
  "/transactions",
  asyncHandler(async (req, res) => {
    const now = new Date();
    const thisMonth = now.getFullYear() * 12 + now.getMonth();
    const to = req.query.to ? monthIndex(req.query.to, "to") : thisMonth;
    const from = req.query.from ? monthIndex(req.query.from, "from") : to - 5;
    if (from > to) throw new HttpError(400, "from must not be after to");
    if (to - from + 1 > MAX_MONTHS) throw new HttpError(400, `At most ${MAX_MONTHS} months at a time`);

    const [rows] = await db.execute(
      `SELECT t.txn_id, t.category, t.amount, t.txn_date,
              CONCAT(b.year, '-', LPAD(b.month, 2, '0')) AS month
       FROM transactions t
       JOIN budgets b ON b.budget_id = t.budget_id
       WHERE b.user_id = ? AND b.year * 12 + b.month - 1 BETWEEN ? AND ?
       ORDER BY t.txn_date DESC, t.txn_id DESC`,
      [req.userId, from, to]
    );
    res.json(rows.map((r) => ({ ...r, amount: Number(r.amount) })));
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
