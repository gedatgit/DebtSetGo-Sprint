// /api/whatif: What-If simulators: save vs. invest (/compare) and pay off credit (/card-payoff, math in lib/cardPayoff.js).
import express from "express";
import { db } from "../db.js";
import { asyncHandler } from "../lib/errors.js";
import { number } from "../lib/validate.js";
import { HttpError } from "../lib/errors.js";
import { cardPayoffPlan, minimumPayment } from "../lib/cardPayoff.js";

const router = express.Router();

/**
 * 简单复利模拟：
 *  初始本金 initial
 *  每月定投 monthly
 *  投资年数 years
 *  年化收益 annualRate（小数，例如 0.05 表示 5%）
 */
function simulateScenario({ initial, monthly, years, annualRate }) {
  const months = years * 12;
  const r = annualRate / 12; // 月利率
  let balance = initial;
  let totalContribution = initial;

  for (let m = 1; m <= months; m++) {
    balance += monthly;
    totalContribution += monthly;
    balance *= 1 + r;
  }

  return {
    finalBalance: Number(balance.toFixed(2)),
    totalContribution: Number(totalContribution.toFixed(2)),
  };
}

// POST /api/whatif/compare
// body: { userId, initialAmount, monthlyContribution, years, savingsRate?, investRate? }
// savingsRate / investRate 为小数（0.02 表示 2%），可选
// (user comes from the login token, not the body)
router.post(
  "/compare",
  asyncHandler(async (req, res) => {
    const userId = req.userId;
    const init = number(req.body.initialAmount, "initialAmount", { min: 0, max: 1e9, required: false }) ?? 0;
    const monthly = number(req.body.monthlyContribution, "monthlyContribution", { min: 0, max: 1e7, required: false }) ?? 0;
    // Capped so the month-by-month loop stays cheap
    const yrs = number(req.body.years, "years", { min: 1, max: 60, integer: true, required: false }) ?? 3;
    const savingsRate = number(req.body.savingsRate, "savingsRate", { min: 0, max: 1, required: false }) ?? undefined;
    const investRate = number(req.body.investRate, "investRate", { min: 0, max: 1, required: false }) ?? undefined;

    // 存钱利率：如果前端没传或 NaN，则用默认 2%
    const saveRate =
      typeof savingsRate === "number" && !Number.isNaN(savingsRate)
        ? savingsRate
        : 0.02; // 2%

    // 投资利率区间：
    // - 如果前端没传 investRate，则使用 [0%, 20%]
    // - 如果传了 investRate（例如 0.10），则区间为 [0%, investRate]
    let investMinRate = 0.0;
    let investMaxRate = 0.2; // 默认 20%
    if (typeof investRate === "number" && !Number.isNaN(investRate)) {
      investMaxRate = investRate;
      if (investMaxRate < investMinRate) {
        investMaxRate = investMinRate;
      }
    }

    // 读一点用户信息用于显示（可选）
    let profile = null;
    try {
      const [rows] = await db.execute(
        `SELECT u.full_name AS fullName, p.state
         FROM users u
         LEFT JOIN profiles p ON u.user_id = p.user_id
         WHERE u.user_id = ?`,
        [userId]
      );
      if (rows.length) {
        profile = rows[0];
      }
    } catch (e) {
      console.warn("Failed to load profile for what-if simulator:", e);
    }

    // 场景 A：全部存入高息储蓄账户
    const savingScenario = simulateScenario({
      initial: init,
      monthly,
      years: yrs,
      annualRate: saveRate,
    });

    // 场景 B：投资的收益区间：最低 0%，最高 investMaxRate
    const investingMinScenario = simulateScenario({
      initial: init,
      monthly,
      years: yrs,
      annualRate: investMinRate,
    });

    const investingMaxScenario = simulateScenario({
      initial: init,
      monthly,
      years: yrs,
      annualRate: investMaxRate,
    });

    res.json({
      profile,
      input: {
        initialAmount: init,
        monthlyContribution: monthly,
        years: yrs,
        savingsRate: saveRate,      // 小数
        investMinRate: investMinRate,
        investMaxRate: investMaxRate,
      },
      saving: savingScenario,
      investingMin: investingMinScenario,
      investingMax: investingMaxScenario,
      note: "This is a simplified comparison for educational purposes only, not real financial advice.",
    });
  })
);

// POST /api/whatif/card-payoff
// body: { balance, apr (percent, e.g. 24.99), payment, newCharges?, creditLimit? }
// Your fixed monthly payment vs paying only the minimum (lib/cardPayoff.js).
router.post(
  "/card-payoff",
  asyncHandler(async (req, res) => {
    const balance = number(req.body.balance, "balance", { min: 1, max: 1e6 });
    const aprPercent = number(req.body.apr, "apr", { min: 0, max: 60 });
    const payment = number(req.body.payment, "payment", { min: 1, max: 1e6 });
    const newCharges = number(req.body.newCharges, "newCharges", { min: 0, max: 1e5, required: false }) ?? 0;
    const creditLimit = number(req.body.creditLimit, "creditLimit", { min: 1, max: 1e7, required: false });
    const apr = aprPercent / 100;
    if (creditLimit != null && balance > creditLimit) {
      throw new HttpError(400, "The balance can't be more than the credit limit.");
    }

    const minimum = minimumPayment(balance, apr);
    if (payment < minimum) {
      throw new HttpError(400, `The payment must be at least the minimum, about ${minimum.toFixed(2)} this month.`);
    }
    res.json({
      ...cardPayoffPlan({ balance, apr, payment, newCharges, creditLimit }),
      note: "Simplified: interest is charged monthly at APR / 12, and the minimum is 1% of the balance plus interest (at least $25). Real cards differ a little. Educational only.",
    });
  })
);

export default router;
