// /api/membership: membership plans (demo).
import express from "express";
import { db } from "../db.js";
import { asyncHandler, HttpError } from "../lib/errors.js";
import { assertSelf } from "../middleware/auth.js";
import { oneOf, requiredString } from "../lib/validate.js";

const router = express.Router();

const PLANS = ["1_month", "3_months", "1_year", "lifetime"];

// GET /api/membership/status/:userId
router.get(
  "/status/:userId",
  asyncHandler(async (req, res) => {
    assertSelf(req, req.params.userId);
    const [rows] = await db.execute("SELECT is_member, membership_plan FROM users WHERE user_id = ?", [
      req.userId,
    ]);
    if (!rows.length) throw new HttpError(404, "User not found");
    res.json({
      isMember: rows[0].is_member == 1,
      membershipPlan: rows[0].membership_plan || null,
    });
  })
);

/**
 * POST /api/membership/purchase
 * body: { plan, cardNumber, cvv, name, address }
 * Demo only: payment fields are checked for presence, never stored or charged.
 */
router.post(
  "/purchase",
  asyncHandler(async (req, res) => {
    const plan = oneOf(req.body.plan, "plan", PLANS, { required: true });
    for (const field of ["cardNumber", "cvv", "name", "address"]) {
      requiredString(String(req.body[field] ?? ""), field);
    }

    await db.execute("UPDATE users SET is_member = 1, membership_plan = ? WHERE user_id = ?", [
      plan,
      req.userId,
    ]);

    res.json({ success: true, message: "Membership activated successfully.", plan });
  })
);

export default router;
