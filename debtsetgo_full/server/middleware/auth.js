import { verifyToken } from "../lib/jwt.js";
import { HttpError } from "../lib/errors.js";

/**
 * Requires `Authorization: Bearer <token>` from POST /api/auth/login.
 * Sets req.userId from the token. Routes must use req.userId, never a
 * userId sent by the client in the body or URL.
 */
export function requireAuth(req, res, next) {
  const header = req.get("Authorization") || "";
  const [scheme, token] = header.split(" ");
  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ error: "Login required" });
  }
  try {
    req.userId = verifyToken(token);
    next();
  } catch {
    res.status(401).json({ error: "Session expired or invalid, please log in again" });
  }
}

/**
 * For routes that still carry a userId in the URL (e.g. /api/profile/:userId):
 * only allow it when it is the logged-in user.
 */
export function assertSelf(req, userIdFromUrl) {
  if (Number(userIdFromUrl) !== req.userId) {
    throw new HttpError(403, "You can only access your own account");
  }
}
