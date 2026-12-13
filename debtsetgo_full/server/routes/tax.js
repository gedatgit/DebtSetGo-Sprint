// /api/tax: state tax rules and refund estimates (demo).
import express from "express";
import { db } from "../db.js";
import { asyncHandler, HttpError } from "../lib/errors.js";
import { number, oneOf } from "../lib/validate.js";

const router = express.Router();

// 简化版州税率表（示例）
const STATE_TAX_CONFIG = {
  "California": { rate: 0.06 },
  "Texas":      { rate: 0.00 },
  "New York":   { rate: 0.058 },
  "Georgia":    { rate: 0.05 },
  "Default":    { rate: 0.05 }
};

// 工具函数：根据州名拿税率
function getStateRate(stateName) {
  if (!stateName) return STATE_TAX_CONFIG["Default"].rate;
  const config = STATE_TAX_CONFIG[stateName] || STATE_TAX_CONFIG["Default"];
  return config.rate;
}

// POST /api/tax/estimate
// body: { userId, annualIncome?, filingStatus, withheld }
// 返回：{ state, annualIncome, stateTax, refund, effectiveRate }
// (user comes from the login token, not the body)
router.post(
  "/estimate",
  asyncHandler(async (req, res) => {
    const userId = req.userId;
    const annualIncome = number(req.body.annualIncome, "annualIncome", { min: 0, max: 1e9, required: false });
    const withheld = number(req.body.withheld, "withheld", { min: 0, max: 1e9, required: false });
    const filingStatus = oneOf(req.body.filingStatus, "filingStatus", ["Single", "Married", "HeadOfHousehold"]);

    // 1️⃣ 从 profiles / users 里拿州信息 & 默认收入
    const [rows] = await db.execute(
      `SELECT 
         u.full_name AS fullName,
         p.state,
         p.income_monthly
       FROM users u
       LEFT JOIN profiles p ON u.user_id = p.user_id
       WHERE u.user_id = ?`,
      [userId]
    );

    if (!rows.length) throw new HttpError(404, "User not found");

    const profile = rows[0];

    // 年收入：优先用前端传来的 annualIncome，否则用 income_monthly * 12
    const incomeYear =
      annualIncome && annualIncome > 0
        ? Number(annualIncome)
        : profile.income_monthly
        ? Number(profile.income_monthly) * 12
        : 0;

    const stateName = profile.state;
    const rate = getStateRate(stateName);

    const stateTax = incomeYear * rate;

    const withheldNum = withheld ? Number(withheld) : 0;
    const refund = withheldNum - stateTax;
    const effectiveRate = incomeYear > 0 ? stateTax / incomeYear : 0;

    res.json({
      fullName: profile.fullName,
      state: stateName,
      filingStatus: filingStatus || "Single",
      annualIncome: incomeYear,
      stateTax: Number(stateTax.toFixed(2)),
      withheld: Number(withheldNum.toFixed(2)),
      refund: Number(refund.toFixed(2)),        // 正数 = 预计退税；负数 = 预计补税
      effectiveRate: Number((effectiveRate * 100).toFixed(2)) // %
    });
  })
);

export default router;
