// /api/auth: register and log in.
import express from "express";
import bcrypt from "bcrypt";
import { db } from "../db.js";
import { signToken } from "../lib/jwt.js";
import { asyncHandler, HttpError } from "../lib/errors.js";
import { email as validEmail, requiredString } from "../lib/validate.js";

const router = express.Router();

// POST /api/auth/register  body: { email, fullName, password }
router.post(
  "/register",
  asyncHandler(async (req, res) => {
    const email = validEmail(req.body.email);
    const fullName = requiredString(req.body.fullName, "fullName", { max: 100 });
    const password = requiredString(req.body.password, "password", { max: 200 });
    if (password.length < 8) throw new HttpError(400, "password must be at least 8 characters");

    const [exist] = await db.execute("SELECT user_id FROM users WHERE email = ?", [email]);
    if (exist.length > 0) throw new HttpError(400, "Email is already registered");

    const hashed = await bcrypt.hash(password, 10);
    const [result] = await db.execute(
      "INSERT INTO users (email, full_name, password_hash) VALUES (?, ?, ?)",
      [email, fullName, hashed]
    );
    const userId = result.insertId;

    await db.execute(
      "INSERT INTO profiles (user_id, state, income_monthly, credit_card_owned) VALUES (?, NULL, 0, FALSE)",
      [userId]
    );

    res.json({ userId, fullName, message: "User registered" });
  })
);

// POST /api/auth/login  body: { email, password } -> { token, userId, fullName }
router.post(
  "/login",
  asyncHandler(async (req, res) => {
    const email = requiredString(req.body.email, "email", { max: 100 });
    const password = requiredString(req.body.password, "password", { max: 200 });

    const [users] = await db.execute(
      "SELECT user_id, full_name, password_hash FROM users WHERE email = ?",
      [email]
    );
    const user = users[0];
    // Same message for unknown email / no password / wrong password
    const ok = user?.password_hash && (await bcrypt.compare(password, user.password_hash));
    if (!ok) throw new HttpError(401, "Invalid email or password");

    res.json({
      token: signToken(user.user_id),
      userId: user.user_id,
      fullName: user.full_name,
      message: "Login success",
    });
  })
);

export default router;
