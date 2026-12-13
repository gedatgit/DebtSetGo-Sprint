// The app's tools the Credit Coach AI may link to from "Your top priorities".
// For each priority the AI picks 0, 1 or 2 of these by id, only when the tool
// really helps with that priority; the page shows one button per pick.
//
// path must match a route in web/src/App.jsx. demo = the tool is not finished yet
// (same set as DEMO_TOOLS in web/src/features/ai-tools/AIToolsPage.jsx).
// Left out on purpose: the Credit Coach itself (the user is on it) and Smart
// Payments (an empty placeholder page).
export const APP_TOOLS = [
  {
    id: "budget",
    label: "Set a budget",
    path: "/budget",
    demo: false,
    does: "Set a monthly spending limit per category and see how much of it is used.",
  },
  {
    id: "transactions",
    label: "Add a transaction",
    path: "/transactions",
    demo: false,
    does: "Record expenses by category and review past spending.",
  },
  {
    id: "goals",
    label: "Create a goal",
    path: "/goals",
    demo: false,
    does: "Create a savings goal with a target amount and date, and set monthly income.",
  },
  {
    id: "library",
    label: "Learn more",
    path: "/library",
    demo: false,
    does: "Short plain-English guides on credit, budgeting, saving and taxes.",
  },
  {
    id: "forum",
    label: "Ask the forum",
    path: "/forum",
    demo: false,
    does: "Ask other students questions and share what worked.",
  },
  // What-If has two modes; the AI picks the one that fits and the button opens it.
  {
    id: "what_if_card",
    label: "Pay off credit",
    path: "/what-if?mode=card",
    demo: false,
    does: "Payoff calculator for a credit card or loan: enter balance, APR and a monthly payment to see months to debt-free and interest, compared with paying only the minimum.",
  },
  {
    id: "what_if_save",
    label: "Compare saving vs investing",
    path: "/what-if?mode=save",
    demo: true,
    does: "Compare keeping money in savings versus investing it over a few years.",
  },
  {
    id: "investments",
    label: "See investments",
    path: "/investments",
    demo: true,
    does: "Student-friendly investment ideas for money left over.",
  },
  {
    id: "tax_advisor",
    label: "Tax Advisor",
    path: "/tax-advisor",
    demo: true,
    does: "State tax rules and refund estimates.",
  },
  {
    id: "mistakes",
    label: "Mistake-Learner",
    path: "/ai-mistakes",
    demo: true,
    does: "Spot repeated money mistakes in spending patterns.",
  },
];

const BY_ID = new Map(APP_TOOLS.map((t) => [t.id, t]));

/** What the AI sees: id and what the tool does (labels and paths stay in code). */
export const toolsForAI = () => APP_TOOLS.map(({ id, does }) => ({ id, does }));

/**
 * The AI's tool picks for one priority: known ids only, no repeats, at most 2.
 * Anything else is dropped quietly (a bad pick never fails the whole answer).
 */
export function readToolIds(value) {
  if (!Array.isArray(value)) return [];
  return [...new Set(value.filter((id) => typeof id === "string" && BY_ID.has(id)))].slice(0, 2);
}

/** Ids to buttons for the page: { id, label, path, demo }. */
export const toolButtons = (ids = []) =>
  ids
    .map((id) => BY_ID.get(id))
    .filter(Boolean)
    .map(({ id, label, path, demo }) => ({ id, label, path, demo }));
