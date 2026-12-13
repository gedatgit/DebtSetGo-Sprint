// /api/goals: savings goals.
import express from "express";
import { db } from "../db.js";
import { asyncHandler, HttpError } from "../lib/errors.js";
import { idParam, isoDate, positiveAmount, requiredString } from "../lib/validate.js";

const router = express.Router();

// POST /api/goals  body: { name, targetAmount, targetDate: "YYYY-MM-DD" }
router.post(
  "/",
  asyncHandler(async (req, res) => {
    const userId = req.userId;
    const name = requiredString(req.body.name, "name", { max: 100 });
    const targetAmount = positiveAmount(req.body.targetAmount, "targetAmount");
    const targetDate = isoDate(req.body.targetDate, "targetDate");

    const [result] = await db.execute(
      "INSERT INTO goals (user_id, name, target_amount, target_date) VALUES (?, ?, ?, ?)",
      [userId, name, targetAmount, targetDate]
    );
    const goalId = result.insertId;

    // Create 3 default steps
    const steps = [
      ["Open savings account", 3],
      ["Automate transfers", 7],
      ["Review progress", 30],
    ];
    for (const [desc, days] of steps) {
      await db.execute("INSERT INTO goal_steps (goal_id, description, due_date) VALUES (?, ?, ?)", [
        goalId,
        desc,
        new Date(Date.now() + days * 86400000),
      ]);
    }

    res.json({ goalId });
  })
);

// GET /api/goals/:id -> { goal, steps, completion }
router.get(
  "/:id",
  asyncHandler(async (req, res) => {
    const goalId = idParam(req.params.id);
    const [goalRows] = await db.execute("SELECT * FROM goals WHERE goal_id = ? AND user_id = ?", [
      goalId,
      req.userId,
    ]);
    if (!goalRows.length) throw new HttpError(404, "Goal not found");

    const [steps] = await db.execute("SELECT * FROM goal_steps WHERE goal_id = ?", [goalId]);
    const completed = steps.filter((s) => s.completed_at != null).length;
    const completion = steps.length ? completed / steps.length : 0;
    res.json({ goal: goalRows[0], steps, completion });
  })
);

export default router;
