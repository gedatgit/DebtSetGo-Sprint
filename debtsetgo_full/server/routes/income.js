// /api/income: monthly income history.
import express from "express";
import { db } from "../db.js";
import { asyncHandler } from "../lib/errors.js";
import { number } from "../lib/validate.js";

const router = express.Router();

/** "YYYY-MM-01" for the current month (server time). */
function currentMonthStart() {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-01`;
}

async function loadIncome(userId) {
  const [rows] = await db.execute(
    `SELECT DATE_FORMAT(effective_month, '%Y-%m') AS month, amount
     FROM income_history
     WHERE user_id = ?
     ORDER BY effective_month ASC`,
    [userId]
  );
  const history = rows.map((r) => ({ month: r.month, amount: Number(r.amount) }));
  return { current: history.length ? history[history.length - 1].amount : null, history };
}

/**
 * GET /api/income
 * -> { current: number|null, history: [{ month: "YYYY-MM", amount }] } (oldest first)
 * Income for a month = the latest history entry whose month is <= that month.
 */
router.get(
  "/",
  asyncHandler(async (req, res) => {
    res.json(await loadIncome(req.userId));
  })
);

/**
 * PUT /api/income  body: { amount }
 * Sets the monthly income from the current month onward. Earlier months keep
 * their own values; setting it again in the same month replaces that month's value.
 */
router.put(
  "/",
  asyncHandler(async (req, res) => {
    const raw = number(req.body.amount, "amount", { min: 0, max: 1e8 });
    const amount = Math.round(raw * 100) / 100;

    await db.execute(
      `INSERT INTO income_history (user_id, effective_month, amount)
       VALUES (?, ?, ?) AS new
       ON DUPLICATE KEY UPDATE amount = new.amount`,
      [req.userId, currentMonthStart(), amount]
    );
    // Keep the profile's "current income" in sync; tax, investments and
    // what-if read profiles.income_monthly.
    await db.execute("UPDATE profiles SET income_monthly = ? WHERE user_id = ?", [amount, req.userId]);

    res.json(await loadIncome(req.userId));
  })
);

export default router;
