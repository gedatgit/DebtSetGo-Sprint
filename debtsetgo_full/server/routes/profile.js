// /api/profile: read and update the user's profile.
import express from "express";
import { db } from "../db.js";
import { asyncHandler, HttpError } from "../lib/errors.js";
import { assertSelf } from "../middleware/auth.js";
import { email as validEmail, number, optionalString, requiredString } from "../lib/validate.js";

const router = express.Router();

// GET /api/profile/:userId
router.get(
  "/:userId",
  asyncHandler(async (req, res) => {
    assertSelf(req, req.params.userId);

    const [rows] = await db.execute(
      `SELECT u.full_name AS fullName, u.email, p.age, p.address, p.state
       FROM users u
       LEFT JOIN profiles p ON u.user_id = p.user_id
       WHERE u.user_id = ?`,
      [req.userId]
    );
    if (!rows.length) throw new HttpError(404, "User not found");
    res.json(rows[0]);
  })
);

// PUT /api/profile/:userId  body: { fullName, email, age?, address?, state? }
router.put(
  "/:userId",
  asyncHandler(async (req, res) => {
    assertSelf(req, req.params.userId);
    const userId = req.userId;

    const fullName = requiredString(req.body.fullName, "fullName", { max: 100 });
    const email = validEmail(req.body.email);
    const age = number(req.body.age, "age", { min: 0, max: 130, integer: true, required: false });
    const address = optionalString(req.body.address, "address", { max: 255 });
    const state = optionalString(req.body.state, "state", { max: 50 });

    const [taken] = await db.execute("SELECT user_id FROM users WHERE email = ? AND user_id <> ?", [
      email,
      userId,
    ]);
    if (taken.length) throw new HttpError(400, "Email is already used by another account");

    await db.execute("UPDATE users SET full_name = ?, email = ? WHERE user_id = ?", [
      fullName,
      email,
      userId,
    ]);

    const [result] = await db.execute(
      "UPDATE profiles SET age = ?, address = ?, state = ? WHERE user_id = ?",
      [age, address, state, userId]
    );
    if (result.affectedRows === 0) {
      await db.execute(
        "INSERT INTO profiles (user_id, age, address, state, income_monthly, credit_card_owned) VALUES (?, ?, ?, ?, 0, FALSE)",
        [userId, age, address, state]
      );
    }

    res.json({ success: true, message: "Profile updated" });
  })
);

export default router;
