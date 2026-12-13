import axios from "axios";

// Relative by default: in dev, Vite proxies /api to the server (vite.config.js);
// in Docker, nginx does (nginx.conf). Override with VITE_API_BASE if the API
// lives on a different host.
const API_BASE = import.meta.env.VITE_API_BASE || "/api";
const API = axios.create({ baseURL: API_BASE });

// ---- Session (login token) ----
const SESSION_KEYS = ["token", "userId", "userName"];

export const getToken = () => localStorage.getItem("token");

export function saveSession({ token, userId, fullName }) {
  localStorage.setItem("token", token);
  localStorage.setItem("userId", String(userId));
  if (fullName) localStorage.setItem("userName", fullName);
}

export function clearSession() {
  SESSION_KEYS.forEach((k) => localStorage.removeItem(k));
  // Saved Credit Coach plans (AICreditCoach.jsx): personal, so they go on logout too.
  Object.keys(localStorage)
    .filter((k) => k.startsWith("creditCoach:"))
    .forEach((k) => localStorage.removeItem(k));
}

// Send the token with every request
API.interceptors.request.use((config) => {
  const token = getToken();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// Expired/invalid token -> tell the app to log out (App.jsx listens for this)
API.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401) {
      window.dispatchEvent(new Event("auth:expired"));
    }
    return Promise.reject(err);
  }
);

// Goals
export const createGoal = (data) => API.post("/goals", data).then(r => r.data);
export const getGoal = (id) => API.get(`/goals/${id}`).then(r => r.data);

// Income history: { current, history: [{ month: "YYYY-MM", amount }] }
export const getIncome = () => API.get("/income").then(r => r.data);
export const setIncome = (amount) => API.put("/income", { amount }).then(r => r.data);

// Budget
export const addExpense = (data) => API.post("/budget/expense", data).then(r => r.data);
export const getSuggestions = (id) => API.get(`/budget/${id}/suggestions`).then(r => r.data);
export const getTransactions = (budgetId) => API.get(`/budget/${budgetId}/transactions`).then(r => r.data);
// All of the logged-in user's transactions for a range of months ("YYYY-MM"), newest first.
// Default (no range): the last 6 months. Each has `month` ("YYYY-MM").
export const getMyTransactions = ({ from, to } = {}) =>
  API.get("/budget/transactions", { params: { from, to } }).then(r => r.data);

// Category budgets (Budget page). Each returns { history: [{ id, category, month, amount }] }.
export const getCategoryBudgets = () => API.get("/category-budgets").then(r => r.data);
export const setCategoryBudget = ({ category, amount, month }) =>
  API.put("/category-budgets", { category, amount, month }).then(r => r.data);
export const deleteCategoryBudget = (id) => API.delete(`/category-budgets/${id}`).then(r => r.data);

// Register and login: return the JSON body even on 4xx so the forms can show
// the server's error message.
const postJson = async (path, data) => {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  return res.json();
};

export const register = (data) => postJson("/auth/register", data);
export const login = (data) => postJson("/auth/login", data);

// Profile
export const getProfile = (userId) =>
  API.get(`/profile/${userId}`).then((r) => r.data);

export const updateProfile = (userId, data) =>
  API.put(`/profile/${userId}`, data).then((r) => r.data);

export const estimateStateTax = (payload) =>
  API.post("/tax/estimate", payload).then((r) => r.data);

export const recommendInvestments = (payload) =>
  API.post("/investments/recommend", payload).then((r) => r.data);

export const getLibraryTopics = () =>
  API.get("/library").then((r) => r.data);

export const getLibraryArticle = (id) =>
  API.get(`/library/${id}`).then((r) => r.data);

export const getCreditCoachingPlan = (payload) =>
  API.post("/credit/coach", payload).then((r) => r.data);

// AI version: { source: "ai"|"rules", reason, summary, priorities, reminders, charts, tips, money, disclaimer }
export const getAICreditCoach = (payload) =>
  API.post("/ai/credit-coach", payload).then((r) => r.data);

/**
 * Same as getAICreditCoach, but streamed: onProgress({ model, fallback, previous })
 * is called each time the server starts asking a model (fallback = an earlier one
 * failed). Resolves with the final answer. Uses fetch, since axios can't read a
 * response while it is still arriving.
 */
export const streamAICreditCoach = (payload, onProgress) => streamNdjson("/ai/credit-coach", payload, onProgress);

// One "I can / can't do this" round, or the final plan (server: routes/ai.js).
// payload: { ...form answers, history: [{ id, text, critical, choice, round }], final? }
export const streamCreditCoachRound = (payload, onProgress) =>
  streamNdjson("/ai/credit-coach/round", payload, onProgress);

// POSTs and reads the server's JSON-lines stream: "model" lines go to onProgress,
// "result" is returned, "error" is thrown.
async function streamNdjson(path, payload, onProgress = () => {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/x-ndjson",
      ...(getToken() ? { Authorization: `Bearer ${getToken()}` } : {}),
    },
    body: JSON.stringify(payload),
  });
  if (res.status === 401) window.dispatchEvent(new Event("auth:expired"));
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `Request failed (${res.status})`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  for (;;) {
    const { done, value } = await reader.read();
    buffer += decoder.decode(value, { stream: !done });
    const lines = buffer.split("\n");
    buffer = lines.pop(); // the last piece may be an unfinished line
    for (const line of lines) {
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.type === "model") onProgress(msg);
      else if (msg.type === "result") return msg.data;
      else if (msg.type === "error") throw new Error(msg.error);
    }
    if (done) throw new Error("The answer was cut off. Please try again.");
  }
}

export const getForumMessages = () =>
  API.get("/forum/messages").then((r) => r.data);

export const sendForumMessage = (payload) =>
  API.post("/forum/messages", payload).then((r) => r.data);

export const cardPayoffWhatIf = (payload) =>
  API.post("/whatif/card-payoff", payload).then((r) => r.data);

export const compareWhatIf = (payload) =>
  API.post("/whatif/compare", payload).then((r) => r.data);

export const getMembershipStatus = (userId) =>
  API.get(`/membership/status/${userId}`).then((r) => r.data);

export const purchaseMembership = (payload) =>
  API.post("/membership/purchase", payload).then((r) => r.data);
