// Fills a LOCAL database with demo users, so the AI tools can be tried in the
// browser with realistic income and spending.
//
// Run from debtsetgo_full/server:      npm run seed:demo
// Or against the Docker stack:          docker compose exec server node scripts/seed-demo.js
//
// Safe to run again: each demo user is deleted (with all their data) and
// recreated. Only users with the emails below are touched.
//
// Every demo user logs in with DEMO_PASSWORD. These are test accounts for a local
// database only: the script refuses to run against a managed database
// (MYSQL_SSL=true) unless you pass --force.
import bcrypt from "bcrypt";
import { db, dbConfig } from "../db.js";

export const DEMO_PASSWORD = "DemoPass123!";

const now = new Date();
/** { year, month } `back` months before now (month is 1–12). */
function monthsAgo(back) {
  const d = new Date(now.getFullYear(), now.getMonth() - back, 1);
  return { year: d.getFullYear(), month: d.getMonth() + 1 };
}
const firstOf = ({ year, month }) => `${year}-${String(month).padStart(2, "0")}-01`;

// Spending per month, oldest (5 months ago) to newest (this month, partial).
// Each entry: category → amount for that month.
const USERS = [
  {
    email: "demo-overspender@debtsetgo.test",
    fullName: "Demo Overspender",
    profile: { age: 20, state: "Georgia", hasCard: true },
    // Income changes: [months ago, amount]
    income: [
      [5, 1500],
      [2, 1800],
    ],
    spending: [
      { Utilities: 700, Food: 420, Transport: 120, Entertainment: 160, Miscellaneous: 90 },
      { Utilities: 700, Food: 480, Transport: 130, Entertainment: 200, Miscellaneous: 140 },
      { Utilities: 700, Food: 640, Transport: 140, Entertainment: 330, Miscellaneous: 180 },
      { Utilities: 700, Food: 690, Transport: 150, Entertainment: 310, Miscellaneous: 120 },
      { Utilities: 700, Food: 660, Transport: 130, Entertainment: 380, Miscellaneous: 160 },
      { Utilities: 700, Food: 210, Transport: 60, Entertainment: 90 },
    ],
    // Budget changes: [months ago, { category: monthly limit }]. Miscellaneous is left unbudgeted.
    budgets: [
      [5, { Food: 500, Entertainment: 200, Transport: 150, Utilities: 700 }],
      [2, { Food: 550 }],
    ],
    goal: { name: "Emergency fund", target: 1500, monthsAhead: 10 },
  },
  {
    email: "demo-saver@debtsetgo.test",
    fullName: "Demo Saver",
    profile: { age: 22, state: "California", hasCard: true },
    income: [[5, 2400]],
    spending: [
      { Utilities: 650, Food: 350, Transport: 100, Entertainment: 80 },
      { Utilities: 650, Food: 320, Transport: 110, Entertainment: 120 },
      { Utilities: 650, Food: 380, Transport: 90, Entertainment: 60 },
      { Utilities: 650, Food: 340, Transport: 100, Entertainment: 100 },
      { Utilities: 650, Food: 360, Transport: 120, Entertainment: 90 },
      { Utilities: 650, Food: 150, Transport: 40 },
    ],
    budgets: [[5, { Food: 400, Transport: 120, Entertainment: 120, Utilities: 650 }]],
    goal: { name: "Car", target: 6000, monthsAhead: 18 },
  },
  {
    email: "demo-newstudent@debtsetgo.test",
    fullName: "Demo New Student",
    profile: { age: 18, state: "New York", hasCard: false },
    income: [[3, 900]],
    spending: [
      {},
      {},
      { Food: 300, Transport: 80, Miscellaneous: 250, Entertainment: 60 },
      { Food: 320, Transport: 90, Entertainment: 120, Miscellaneous: 200 },
      { Food: 340, Transport: 80, Entertainment: 140, Miscellaneous: 260 },
      { Food: 120, Transport: 30 },
    ],
    budgets: [[3, { Food: 300, Transport: 100 }]],
    goal: { name: "Laptop", target: 900, monthsAhead: 6 },
  },
  {
    email: "demo-noincome@debtsetgo.test",
    fullName: "Demo No Income",
    profile: { age: 19, state: "Texas", hasCard: true },
    income: [],
    spending: [
      { Food: 250, Transport: 60 },
      { Food: 280, Transport: 70, Entertainment: 50 },
      { Food: 260, Transport: 60, Entertainment: 80 },
      { Food: 300, Transport: 70, Entertainment: 40 },
      { Food: 270, Transport: 65, Entertainment: 90 },
      { Food: 90, Transport: 20 },
    ],
    budgets: [
      [5, { Food: 250 }],
      [1, { Food: 280 }],
    ],
    goal: null,
  },
];

/** Splits a month's category total into 2–3 transactions on different days. */
function transactionsFor(amount, { year, month }, isCurrent) {
  const lastDay = isCurrent ? Math.max(1, now.getDate()) : new Date(year, month, 0).getDate();
  const parts = amount >= 300 ? [0.5, 0.3, 0.2] : amount >= 100 ? [0.6, 0.4] : [1];
  return parts.map((share, i) => {
    const day = Math.max(1, Math.round(((i + 1) / (parts.length + 1)) * lastDay));
    return {
      amount: Math.round(amount * share * 100) / 100,
      date: `${year}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")} 12:00:00`,
    };
  });
}

async function seedUser(u, passwordHash) {
  await db.execute("DELETE FROM users WHERE email = ?", [u.email]); // cascades to all their data
  const [res] = await db.execute("INSERT INTO users (email, full_name, password_hash) VALUES (?, ?, ?)", [
    u.email,
    u.fullName,
    passwordHash,
  ]);
  const userId = res.insertId;

  const currentIncome = u.income.length ? u.income[u.income.length - 1][1] : 0;
  await db.execute(
    "INSERT INTO profiles (user_id, age, state, income_monthly, credit_card_owned) VALUES (?, ?, ?, ?, ?)",
    [userId, u.profile.age, u.profile.state, currentIncome, u.profile.hasCard]
  );

  for (const [back, amount] of u.income) {
    await db.execute("INSERT INTO income_history (user_id, effective_month, amount) VALUES (?, ?, ?)", [
      userId,
      firstOf(monthsAgo(back)),
      amount,
    ]);
  }

  const months = u.spending.length;
  for (let i = 0; i < months; i++) {
    const cats = Object.entries(u.spending[i]);
    if (!cats.length) continue;
    const back = months - 1 - i;
    const ym = monthsAgo(back);
    const [b] = await db.execute("INSERT INTO budgets (user_id, month, year) VALUES (?, ?, ?)", [
      userId,
      ym.month,
      ym.year,
    ]);
    let total = 0;
    for (const [category, amount] of cats) {
      for (const t of transactionsFor(amount, ym, back === 0)) {
        await db.execute("INSERT INTO transactions (budget_id, category, amount, txn_date) VALUES (?, ?, ?, ?)", [
          b.insertId,
          category,
          t.amount,
          t.date,
        ]);
        total += t.amount;
      }
    }
    await db.execute("UPDATE budgets SET total_spent = ? WHERE budget_id = ?", [total, b.insertId]);
  }

  for (const [back, limits] of u.budgets ?? []) {
    for (const [category, amount] of Object.entries(limits)) {
      await db.execute(
        "INSERT INTO category_budgets (user_id, category, effective_month, amount) VALUES (?, ?, ?, ?)",
        [userId, category, firstOf(monthsAgo(back)), amount]
      );
    }
  }

  if (u.goal) {
    const d = new Date(now.getFullYear(), now.getMonth() + u.goal.monthsAhead, 1);
    await db.execute("INSERT INTO goals (user_id, name, target_amount, target_date) VALUES (?, ?, ?, ?)", [
      userId,
      u.goal.name,
      u.goal.target,
      firstOf({ year: d.getFullYear(), month: d.getMonth() + 1 }),
    ]);
  }
  return userId;
}

async function main() {
  if (process.env.MYSQL_SSL === "true" && !process.argv.includes("--force")) {
    console.error("MYSQL_SSL=true looks like a managed (deployed) database. Demo users are for local databases only.");
    console.error("Pass --force if you really mean it.");
    process.exitCode = 1;
    return;
  }
  console.log(`Seeding demo users into ${dbConfig.host}:${dbConfig.port}/${dbConfig.database}\n`);
  const hash = await bcrypt.hash(DEMO_PASSWORD, 10);
  for (const u of USERS) {
    const id = await seedUser(u, hash);
    console.log(`  ${u.email.padEnd(34)} user ${id}`);
  }
  console.log("\nDone. Each demo user's password is DEMO_PASSWORD in server/scripts/seed-demo.js.");
}

try {
  await main();
} catch (err) {
  console.error("Seeding failed:", err.message);
  process.exitCode = 1;
} finally {
  await db.end();
}
