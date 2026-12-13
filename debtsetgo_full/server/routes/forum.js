// /api/forum: peer forum posts and replies.
import express from "express";
import { db } from "../db.js";
import { asyncHandler } from "../lib/errors.js";
import { requiredString } from "../lib/validate.js";

const router = express.Router();

const SELECT_MESSAGE = `
  SELECT m.id, m.content, m.created_at, u.user_id, u.full_name AS userName
  FROM forum_messages m
  JOIN users u ON m.user_id = u.user_id`;

// GET /api/forum/messages -> latest 200 messages, oldest first
router.get(
  "/messages",
  asyncHandler(async (req, res) => {
    const [rows] = await db.execute(
      `SELECT * FROM (${SELECT_MESSAGE} ORDER BY m.created_at DESC, m.id DESC LIMIT 200) recent
       ORDER BY created_at ASC, id ASC`
    );
    res.json(rows);
  })
);

// POST /api/forum/messages  body: { content }  (author comes from the login token)
router.post(
  "/messages",
  asyncHandler(async (req, res) => {
    const text = requiredString(req.body.content, "content", { max: 1000 });

    const [result] = await db.execute("INSERT INTO forum_messages (user_id, content) VALUES (?, ?)", [
      req.userId,
      text,
    ]);
    const [rows] = await db.execute(`${SELECT_MESSAGE} WHERE m.id = ?`, [result.insertId]);
    res.json(rows[0]);
  })
);

export default router;
