// Budgets per spending category (Budget page, dashboard "budget vs actual" chart).
//
// Stored as a history of changes, like income: a category's budget for a month
// is the latest change made in or before that month. So setting a new Food
// budget in December doesn't rewrite September, and past months stay
// comparable with what was actually spent. An amount of 0 means "no budget for
// this category from this month on".
import express from "express";
import { db } from "../db.js";
import { asyncHandler, HttpError } from "../lib/errors.js";
import { idParam, number, requiredString } from "../lib/validate.js";

const router = express.Router();

/** Months ahead a budget may start (e.g. planning next month). */
const MAX_MONTHS_AHEAD = 12;

/** "YYYY-MM" → "YYYY-MM-01"; defaults to the current month. 400 if invalid. */
export function readMonth(value, now = new Date()) {
  const current = now.getFullYear() * 12 + now.getMonth();
  if (value == null || value === "") {
    return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-01`;
  }
  const m = /^(\d{4})-(\d{2})$/.exec(String(value));
  if (!m || Number(m[2]) < 1 || Number(m[2]) > 12) throw new HttpError(400, "month must be YYYY-MM");
  const index = Number(m[1]) * 12 + Number(m[2]) - 1;
  if (index > current + MAX_MONTHS_AHEAD)
    throw new HttpError(400, `month can be at most ${MAX_MONTHS_AHEAD} months ahead`);
  if (index < current - 120) throw new HttpError(400, "month is too far in the past");
  return `${m[1]}-${m[2]}-01`;
}

async function loadHistory(userId) {
  const [rows] = await db.execute(
    `SELECT category_budget_id AS id, category, DATE_FORMAT(effective_month, '%Y-%m') AS month, amount
     FROM category_budgets
     WHERE user_id = ?
     ORDER BY effective_month ASC, category ASC`,
    [userId]
  );
  return rows.map((r) => ({ ...r, amount: Number(r.amount) }));
}

/**
 * GET /api/category-budgets
 * -> { history: [{ id, category, month: "YYYY-MM", amount }] }, oldest first.
 * The budget for (category, month) = the latest entry for that category with
 * entry.month <= month; amount 0 means no budget.
 */
router.get(
  "/",
  asyncHandler(async (req, res) => {
    res.json({ history: await loadHistory(req.userId) });
  })
);

/**
 * PUT /api/category-budgets   body: { category, amount, month? ("YYYY-MM", default this month) }
 * Sets the category's monthly budget from that month on. Setting it again for
 * the same month replaces that month's value. amount 0 stops the budget.
 */
router.put(
  "/",
  asyncHandler(async (req, res) => {
    const category = requiredString(req.body.category, "category", { max: 100 });
    const raw = number(req.body.amount, "amount", { min: 0, max: 1e7 });
    const amount = Math.round(raw * 100) / 100;
    const month = readMonth(req.body.month);

    await db.execute(
      `INSERT INTO category_budgets (user_id, category, effective_month, amount)
       VALUES (?, ?, ?, ?) AS new
       ON DUPLICATE KEY UPDATE amount = new.amount`,
      [req.userId, category, month, amount]
    );
    res.json({ history: await loadHistory(req.userId) });
  })
);

/** DELETE /api/category-budgets/:id  removes one change (e.g. a mistake). */
router.delete(
  "/:id",
  asyncHandler(async (req, res) => {
    const id = idParam(req.params.id, "id");
    const [result] = await db.execute("DELETE FROM category_budgets WHERE category_budget_id = ? AND user_id = ?", [
      id,
      req.userId,
    ]);
    if (!result.affectedRows) throw new HttpError(404, "Budget not found");
    res.json({ history: await loadHistory(req.userId) });
  })
);

export default router;
