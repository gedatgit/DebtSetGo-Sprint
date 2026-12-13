// Builds the Express app without starting it, so tests can run it on any port.
import express from "express";
import cors from "cors";
import { requireAuth } from "./middleware/auth.js";
import { notFound, errorHandler } from "./lib/errors.js";

import authRoutes from "./routes/auth.js";
import libraryRoutes from "./routes/library.js";
import goals from "./routes/goals.js";
import budget from "./routes/budget.js";
import profileRoutes from "./routes/profile.js";
import taxRoutes from "./routes/tax.js";
import investmentRoutes from "./routes/investments.js";
import creditRoutes from "./routes/credit.js";
import forumRoutes from "./routes/forum.js";
import whatIfRoutes from "./routes/whatif.js";
import membershipRoutes from "./routes/membership.js";
import incomeRoutes from "./routes/income.js";
import aiRoutes from "./routes/ai.js";
import categoryBudgetRoutes from "./routes/categoryBudgets.js";

export function createApp() {
  const app = express();

  // CORS is only needed when the frontend is served from another origin.
  // In Docker, nginx serves the frontend and proxies /api, so it is same-origin.
  const corsOrigins = process.env.CORS_ORIGINS?.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  app.use(cors(corsOrigins?.length ? { origin: corsOrigins } : undefined));
  app.use(express.json({ limit: "100kb" }));

  // Public routes
  app.get("/api/health", (req, res) => res.json({ status: "ok" }));
  app.use("/api/auth", authRoutes);
  app.use("/api/library", libraryRoutes);

  // Everything below requires a valid login token
  app.use("/api/goals", requireAuth, goals);
  app.use("/api/budget", requireAuth, budget);
  app.use("/api/profile", requireAuth, profileRoutes);
  app.use("/api/tax", requireAuth, taxRoutes);
  app.use("/api/investments", requireAuth, investmentRoutes);
  app.use("/api/credit", requireAuth, creditRoutes);
  app.use("/api/forum", requireAuth, forumRoutes);
  app.use("/api/whatif", requireAuth, whatIfRoutes);
  app.use("/api/membership", requireAuth, membershipRoutes);
  app.use("/api/income", requireAuth, incomeRoutes);
  app.use("/api/ai", requireAuth, aiRoutes);
  app.use("/api/category-budgets", requireAuth, categoryBudgetRoutes);

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
