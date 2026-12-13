// Page /credit-coach: the AI Credit Coach (questions, top priorities, charts, tips). Server: routes/ai.js, ai/tools/creditCoach.js.
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  ReferenceArea,
} from "recharts";
import { streamAICreditCoach } from "../../api";
import CoachRounds from "./CoachRounds";

// Why the page shows rule-based tips instead of AI ones (server: routes/ai.js → reason).
// Always shown, so nobody mistakes the basic tips for AI advice.
const OFFLINE_TEXT = "Not AI: the AI is offline at the moment, so these are basic rule-based tips.";
const FALLBACK_TEXT = {
  disabled: OFFLINE_TEXT, // AI turned off on the server
  no_providers: OFFLINE_TEXT, // no AI service set up
  daily_limit: "Not AI: you've used today's AI requests, so these are basic rule-based tips.",
  default: "Not AI: the AI couldn't answer this time, so these are basic rule-based tips. Try again in a minute.",
};

const SEVERITY_STYLE = {
  3: "border-red-300 bg-red-50",
  2: "border-amber-300 bg-amber-50",
  1: "border-blue-200 bg-blue-50",
};

// Buttons the AI chose for one priority (server: ai/tools/appTools.js). Each one
// opens that tool's page; unfinished tools say "(demo)".
function ToolButtons({ tools }) {
  if (!tools?.length) return null;
  return (
    <div className="flex shrink-0 flex-wrap gap-2 sm:flex-col sm:items-stretch">
      {tools.map((t) => (
        <Link
          key={t.id}
          to={t.path}
          className="whitespace-nowrap rounded-lg border border-solid border-slate-300 bg-white px-3 py-1.5 text-center text-sm font-semibold text-blue-700 no-underline hover:bg-blue-50"
        >
          {t.label}
          {t.demo && <span className="ml-1 text-xs font-normal text-slate-500">(demo)</span>} →
        </Link>
      ))}
    </div>
  );
}

function SourceLabel({ source, reason }) {
  if (source === "ai") {
    return (
      <span className="inline-block rounded-full bg-violet-100 px-3 py-1 text-xs font-medium text-violet-700">
        AI-generated · checked by code · educational only
      </span>
    );
  }
  return (
    <span className="inline-block rounded-full bg-amber-100 px-3 py-1 text-xs font-medium text-amber-800">
      {FALLBACK_TEXT[reason] || FALLBACK_TEXT.default}
    </span>
  );
}

// The bands drawn behind every chart, so the 0–100 numbers mean something at a glance.
const BANDS = [
  { from: 0, to: 40, label: "Needs work", fill: "#fef2f2", text: "#b91c1c" },
  { from: 40, to: 60, label: "Fair", fill: "#fffbeb", text: "#b45309" },
  { from: 60, to: 80, label: "Good", fill: "#f0fdf4", text: "#15803d" },
  { from: 80, to: 100, label: "Strong", fill: "#ecfdf5", text: "#047857" },
];
const bandOf = (v) => BANDS.find((b) => v < b.to) ?? BANDS[BANDS.length - 1];

const money = (n) => `$${Math.round(n).toLocaleString("en-US")}`;
const monthName = (key) =>
  new Date(Number(key.slice(0, 4)), Number(key.slice(5)) - 1, 1).toLocaleString("en-US", {
    month: "short",
    year: "numeric",
  });

/** "Based on: …" so the user can see which of their data the advice used. */
function BasedOn({ data }) {
  if (!data) return null;
  const { months = [] } = data;
  const period =
    months.length === 0
      ? null
      : months.length === 1
        ? monthName(months[0])
        : `${monthName(months[0])} – ${monthName(months[months.length - 1])}`;
  const items = [];
  items.push(
    data.incomeMonthly != null
      ? `Income: ${money(data.incomeMonthly)} a month`
      : "Income: not entered yet (add it on the dashboard)"
  );
  items.push(
    data.avgSpendingMonthly != null
      ? `Average spending: ${money(data.avgSpendingMonthly)} a month (${period})`
      : "Spending: no full months recorded yet"
  );
  if (data.shortEachMonth) items.push(`You spend about ${money(data.shortEachMonth)} more than you earn each month`);
  if (data.leftOverEachMonth) items.push(`About ${money(data.leftOverEachMonth)} left over each month`);
  if (data.topCategory) {
    items.push(
      `Biggest category you can cut: ${data.topCategory.name}, about ${money(data.topCategory.avgMonthly)} a month`
    );
  }
  return (
    <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700">
      <div className="mb-1 font-medium text-slate-800">Based on your answers and your data in DebtSetGo:</div>
      <ul className="m-0 list-disc space-y-0.5 pl-5">
        {items.map((t) => (
          <li key={t}>{t}</li>
        ))}
      </ul>
      <div className="mt-1 text-xs text-slate-500">
        Spending is the average of your last full months of transactions (rounded to $10). The current month isn't
        counted because it isn't over yet.
      </div>
    </div>
  );
}

// The extra chart that applies every change at once (server: ALL_CHANGES)
const ALL_CHANGES = "all_changes";

function HealthChart({ chart }) {
  const today = bandOf(chart.now);
  const later = bandOf(chart.improvedEnd);
  const all = chart.signalId === ALL_CHANGES;
  const changeName = all ? "With all changes" : "With this change";
  return (
    <div
      className={`rounded-xl border bg-white p-4 ${all ? "border-emerald-400 ring-1 ring-emerald-200" : "border-slate-200"}`}
    >
      <h4 className="m-0 text-base font-semibold text-slate-800">{chart.title}</h4>
      <p className="mt-1 mb-3 text-sm text-slate-600">{chart.caption}</p>
      <div className="h-[240px]">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={chart.points} margin={{ top: 5, right: 24, left: 4, bottom: 14 }}>
            {BANDS.map((b) => (
              <ReferenceArea
                key={b.label}
                y1={b.from}
                y2={b.to}
                fill={b.fill}
                fillOpacity={1}
                ifOverflow="hidden"
                label={{ value: b.label, position: "insideTopLeft", fill: b.text, fontSize: 10 }}
              />
            ))}
            <CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" vertical={false} />
            <XAxis
              dataKey="label"
              stroke="#64748b"
              fontSize={12}
              interval={2}
              label={{ value: "Months from now", position: "insideBottom", offset: -10, fontSize: 11, fill: "#64748b" }}
            />
            <YAxis
              domain={[0, 100]}
              ticks={[0, 40, 60, 80, 100]}
              stroke="#64748b"
              fontSize={12}
              width={44}
              label={{
                value: "Credit health",
                angle: -90,
                position: "insideLeft",
                offset: 12,
                fontSize: 11,
                fill: "#64748b",
              }}
            />
            <Tooltip formatter={(v, name) => [`${v} / 100 (${bandOf(v).label})`, name]} />
            <Legend verticalAlign="top" height={28} wrapperStyle={{ fontSize: 12 }} />
            <Line
              type="monotone"
              dataKey="current"
              name="If nothing changes"
              stroke="#94a3b8"
              strokeWidth={2}
              strokeDasharray="5 4"
              dot={false}
            />
            <Line type="monotone" dataKey="improved" name={changeName} stroke="#10b981" strokeWidth={2.5} dot={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
      <p className="mt-2 mb-0 text-xs text-slate-500">
        Today:{" "}
        <strong style={{ color: today.text }}>
          {chart.now} ({today.label})
        </strong>{" "}
        · in 12 months: {chart.currentEnd} if nothing changes,{" "}
        <strong style={{ color: later.text }}>
          {chart.improvedEnd} ({later.label})
        </strong>{" "}
        {changeName.toLowerCase()}
        {chart.gain > 0 && <strong className="text-emerald-700"> (+{chart.gain})</strong>}
      </p>
    </div>
  );
}

// The last answer is saved in this browser (per user) with the form answers, so
// leaving the page or reloading keeps it. Only Reset (or logging out) removes it.
const DEFAULT_FORM = { hasCard: "yes", paysOnTime: "always", utilization: "low", numCards: "one" };
export const COACH_SAVE_PREFIX = "creditCoach:";
const saveKey = (userId) => `${COACH_SAVE_PREFIX}${userId}`;

function loadSaved(userId) {
  try {
    const saved = JSON.parse(localStorage.getItem(saveKey(userId)));
    // Plans saved before tips had ids (plain strings) cannot be marked: drop them.
    if (!saved || typeof saved.result?.tips?.[0] !== "object") return null;
    return saved;
  } catch {
    return null;
  }
}

export default function AICreditCoach({ userId }) {
  const [saved] = useState(() => (userId ? loadSaved(userId) : null));
  const form = saved?.form ?? DEFAULT_FORM;
  const [hasCard, setHasCard] = useState(form.hasCard);
  const [paysOnTime, setPaysOnTime] = useState(form.paysOnTime);
  const [utilization, setUtilization] = useState(form.utilization);
  const [numCards, setNumCards] = useState(form.numCards);

  const [result, setResult] = useState(saved?.result ?? null);
  const [savedAt, setSavedAt] = useState(saved?.savedAt ?? null);
  // The form answers the plan was made from (the selects can change afterwards).
  const [resultForm, setResultForm] = useState(saved?.form ?? null);
  const [loading, setLoading] = useState(false);
  // Set when the first AI model failed and the server is asking the next one
  const [fallback, setFallback] = useState(null); // { model, previous }
  const [error, setError] = useState("");

  const handleAnalyze = async () => {
    setError(""); // the saved plan stays on screen until the new one arrives

    if (!userId) {
      setError("You must be logged in to use the credit coach.");
      return;
    }

    setLoading(true);
    setFallback(null);
    try {
      const data = await streamAICreditCoach(
        { hasCard: hasCard === "yes", paysOnTime, utilization, numCards },
        (p) => p.fallback && setFallback({ model: p.model, previous: p.previous })
      );
      // Saved even if the user left the page while waiting.
      const at = new Date().toISOString();
      localStorage.setItem(
        saveKey(userId),
        JSON.stringify({
          form: { hasCard, paysOnTime, utilization, numCards },
          result: data,
          savedAt: at,
          rounds: null,
        })
      );
      setResult(data);
      setSavedAt(at);
      setResultForm({ hasCard, paysOnTime, utilization, numCards });
    } catch (err) {
      console.error(err);
      setError("Failed to generate credit tips. Please try again later.");
    } finally {
      setLoading(false);
    }
  };

  // The "can / can't do" rounds are saved with the plan.
  const saveRounds = (rounds) => {
    const current = loadSaved(userId);
    if (current) localStorage.setItem(saveKey(userId), JSON.stringify({ ...current, rounds }));
  };

  const handleReset = () => {
    localStorage.removeItem(saveKey(userId));
    setResult(null);
    setSavedAt(null);
    setResultForm(null);
    setError("");
    setHasCard(DEFAULT_FORM.hasCard);
    setPaysOnTime(DEFAULT_FORM.paysOnTime);
    setUtilization(DEFAULT_FORM.utilization);
    setNumCards(DEFAULT_FORM.numCards);
  };

  const noCard = hasCard === "no";

  return (
    <div>
      <h2>AI Credit Coach</h2>
      <p className="mt-2 mb-4 rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 text-sm text-blue-900" role="note">
        An AI writes the advice from your answers and your income and spending; code checks it and computes every
        number. Educational only.
      </p>
      <p className="section-subtitle">
        Get your top priorities for building credit, and see how each change could help over the next year.
      </p>

      <div className="tax-form">
        <label>
          Do you currently have at least one credit card?
          <select value={hasCard} onChange={(e) => setHasCard(e.target.value)}>
            <option value="yes">Yes, I have a credit card</option>
            <option value="no">No, I do not have a card yet</option>
          </select>
        </label>

        <label>
          How often do you pay on time?
          <select value={paysOnTime} onChange={(e) => setPaysOnTime(e.target.value)} disabled={noCard}>
            <option value="always">Almost always on time</option>
            <option value="sometimes">Sometimes late</option>
            <option value="rarely">Often late</option>
          </select>
        </label>

        <label>
          How much of your total credit limit do you usually use?
          <select value={utilization} onChange={(e) => setUtilization(e.target.value)} disabled={noCard}>
            <option value="low">Less than 30%</option>
            <option value="medium">Around 30–80%</option>
            <option value="high">More than 80% or close to the limit</option>
            <option value="unknown">I’m not sure</option>
          </select>
        </label>

        <label>
          How many credit cards do you have?
          <select value={numCards} onChange={(e) => setNumCards(e.target.value)} disabled={noCard}>
            <option value="none">0 cards</option>
            <option value="one">1 card</option>
            <option value="few">2–3 cards</option>
            <option value="many">4+ cards</option>
          </select>
        </label>

        <div className="flex gap-2">
          <button className="primary-btn flex-1" disabled={loading} onClick={handleAnalyze}>
            {!loading
              ? result
                ? "Get a New Plan"
                : "Get My Credit Plan"
              : fallback
                ? "Trying another AI model… (this might take a few seconds)"
                : "Thinking… (this might take a few seconds)"}
          </button>
          {result && !loading && (
            <button
              onClick={handleReset}
              className="w-auto px-4 py-2 rounded-lg border border-solid border-slate-300 bg-white hover:bg-slate-100 text-slate-700 font-semibold"
            >
              Reset
            </button>
          )}
        </div>
        {result && savedAt && !loading && (
          <p className="mt-2 text-xs text-slate-500">
            Saved plan from{" "}
            {new Date(savedAt).toLocaleString("en-US", {
              month: "short",
              day: "numeric",
              hour: "numeric",
              minute: "2-digit",
            })}
            . It stays here until you press Reset.
          </p>
        )}
        {loading && fallback && (
          <p className="mt-2 text-sm text-amber-800" role="status">
            The first AI model ({fallback.previous}) didn't answer, so another one ({fallback.model}) is trying now.
          </p>
        )}

        {error && <p className="error-message">{error}</p>}
      </div>

      {result && (
        <div className="tax-result space-y-6">
          <div>
            <SourceLabel source={result.source} reason={result.reason} />
            <p className="mt-3 mb-3 text-base leading-relaxed text-slate-800">{result.summary}</p>
            <BasedOn data={result.basedOn} />
          </div>

          <section>
            <h3>Your top priorities</h3>
            <ol className="m-0 list-none space-y-2 p-0">
              {result.priorities.map((p, idx) => (
                <li
                  key={p.signalId}
                  className={`flex flex-col gap-3 rounded-lg border p-3 sm:flex-row sm:items-center ${SEVERITY_STYLE[p.severity] || SEVERITY_STYLE[1]}`}
                >
                  <div className="flex-1">
                    <div className="font-semibold text-slate-900">
                      {idx + 1}. {p.action}
                    </div>
                    <div className="mt-1 text-sm text-slate-600">{p.why}</div>
                  </div>
                  <ToolButtons tools={p.tools} />
                </li>
              ))}
            </ol>
          </section>

          {result.charts.length > 0 && (
            <section>
              <h3>How each change could help</h3>
              <div className="mb-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-600">
                <p className="m-0">
                  <strong className="text-slate-800">How to read these charts.</strong> “Credit health” is a 0–100 scale
                  we use to illustrate how habits add up. <strong>It is not your credit score</strong> (that is a
                  different number, usually 300–850, which only credit bureaus can calculate).
                </p>
                <ul className="mb-0 mt-2 list-disc space-y-0.5 pl-5">
                  <li>
                    It combines the factors credit scores weigh most: paying on time (35%), how much of your limit you
                    use (30%), how long you've had credit (15%), new accounts (10%) and types of credit (10%).
                  </li>
                  <li>
                    <strong>100</strong> means always on time, low card use and a long history. <strong>0</strong> means
                    missed payments and maxed-out cards. The colored bands show Needs work, Fair, Good and Strong.
                  </li>
                  <li>
                    Your starting point comes from your four answers. The dashed line is where you'd be in 12 months if
                    nothing changes; the green line is with that one change.
                  </li>
                </ul>
              </div>
              <div className="grid gap-4 md:grid-cols-2">
                {result.charts.map((c) => (
                  <HealthChart key={c.signalId} chart={c} />
                ))}
              </div>
            </section>
          )}

          {result.reminders.length > 0 && (
            <section>
              <h3>Suggested reminders</h3>
              <ul className="credit-reminder-list">
                {result.reminders.map((r, idx) => (
                  <li key={idx} className="credit-reminder-item">
                    <div className="reminder-text">{r.text}</div>
                    <div className="reminder-meta">
                      Frequency: <strong>{r.frequencyLabel}</strong>
                    </div>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <CoachRounds
            key={savedAt}
            answers={{ ...resultForm, hasCard: resultForm?.hasCard === "yes" }}
            tips={result.tips}
            initial={saved?.savedAt === savedAt ? saved.rounds : null}
            onChange={saveRounds}
          />

          <p className="tax-note">{result.disclaimer}</p>
        </div>
      )}
    </div>
  );
}
