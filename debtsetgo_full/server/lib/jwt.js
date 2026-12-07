import jwt from "jsonwebtoken";

const TOKEN_TTL = "7d";

// Read at call time: ES module imports are evaluated before dotenv has loaded
// in some entry points, so a top-level read could see undefined.
function getJwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (!secret) {
    throw new Error("JWT_SECRET is not set (see server/.env.example)");
  }
  return secret;
}

export function signToken(userId) {
  return jwt.sign({ userId }, getJwtSecret(), { expiresIn: TOKEN_TTL });
}

/** Returns the userId in the token, or throws if invalid/expired. */
export function verifyToken(token) {
  const payload = jwt.verify(token, getJwtSecret());
  const userId = Number(payload.userId);
  if (!Number.isInteger(userId) || userId < 1) {
    throw new Error("Token has no valid userId");
  }
  return userId;
}
