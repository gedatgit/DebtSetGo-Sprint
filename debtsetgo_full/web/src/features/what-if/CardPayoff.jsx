// What-If "Pay off credit" (a card or a loan): a fixed monthly payment vs paying only the minimum.
// The math runs on the server (server/lib/cardPayoff.js); the two helpers below
// only power the hint inside the payment box before anything is submitted.
import { useState } from "react";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  ReferenceLine,
} from "recharts";
import { cardPayoffWhatIf } from "../../api";

// Same rule as minimumPayment() in server/lib/cardPayoff.js.
function minimumPayment(balance, apr) {
  if (balance <= 0) return 0;
  const interest = (balance * apr) / 12;
  return Math.min(balance + interest, Math.max(25, balance * 0.01 + interest));
}

// Payment that clears the card in `months` months (same as the server's formula).
function paymentFor(balance, apr, months) {
  const r = apr / 12;
  return r === 0 ? balance / months : (balance * r) / (1 - Math.pow(1 + r, -months));
}

const money = (n) => `$${Number(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const roundUp5 = (n) => Math.ceil(n / 5) * 5;

function duration(months) {
  if (months == null) return "Never (50+ years)";
  const y = Math.floor(months / 12),
    m = months % 12;
  const parts = [];
  if (y) parts.push(`${y} year${y > 1 ? "s" : ""}`);
  if (m || !y) parts.push(`${m} month${m === 1 ? "" : "s"}`);
  return parts.join(" ");
}

function debtFreeDate(months) {
  if (months == null) return null;
  const d = new Date();
  d.setMonth(d.getMonth() + months);
  return d.toLocaleString("en-US", { month: "long", year: "numeric" });
}

// One result card. A plan either pays the card off, maxes it out (balance reaches
// the credit limit, so new charges get declined), or runs past 50 years.
function PlanCard({ title, plan, limit }) {
  const until = plan.maxedOutMonth != null ? " until then" : !plan.paidOff ? " over 50 years" : "";
  return (
    <div className="whatif-card">
      <h3>{title}</h3>
      {plan.maxedOutMonth != null ? (
        <p className="font-semibold text-red-700">
          Card maxed out in {duration(plan.maxedOutMonth)}: the balance reaches the {money(limit)} limit.
        </p>
      ) : (
        <p>
          <strong>Paid off in:</strong> {duration(plan.months)}
        </p>
      )}
      {plan.paidOff && (
        <p>
          <strong>Debt-free by:</strong> {debtFreeDate(plan.months)}
        </p>
      )}
      <p>
        <strong>Total interest:</strong> {money(plan.totalInterest)}
        {until}
      </p>
      <p>
        <strong>Total paid:</strong> {money(plan.totalPaid)}
        {until}
      </p>
    </div>
  );
}

export default function CardPayoff({ userId }) {
  const [balance, setBalance] = useState("");
  const [apr, setApr] = useState("");
  const [payment, setPayment] = useState("");
  const [newCharges, setNewCharges] = useState("");
  const [creditLimit, setCreditLimit] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const b = Number(balance),
    a = Number(apr) / 100;
  const ready = b > 0 && apr !== "" && a >= 0;
  const minimum = ready ? minimumPayment(b, a) : null;
  // Suggestion: what clears the card in 2 years, and always above the minimum.
  const suggested = ready ? roundUp5(Math.max(paymentFor(b, a, 24) + Number(newCharges || 0), minimum * 1.5)) : null;
  const paymentHint = ready
    ? `Minimum is about ${money(minimum)}; pay more, e.g. ${money(suggested)}`
    : "Pay more than the minimum (enter balance and APR first)";

  const run = async (paymentOverride) => {
    setError("");
    if (!userId) return setError("You must be logged in to use the What-If Simulator.");
    const pay = paymentOverride ?? payment;
    if (!(b > 0)) return setError("Enter the balance you owe.");
    if (apr === "" || !(a >= 0)) return setError("Enter the APR (for example 24.99).");
    if (!(Number(pay) > 0)) return setError("Enter how much you would pay each month.");
    if (Number(pay) < minimum) return setError(`Pay at least the minimum, about ${money(minimum)} this month.`);
    setLoading(true);
    try {
      setResult(
        await cardPayoffWhatIf({
          balance: b,
          apr: Number(apr),
          payment: Number(pay),
          newCharges: newCharges === "" ? undefined : Number(newCharges),
          creditLimit: creditLimit === "" ? undefined : Number(creditLimit),
        })
      );
    } catch (err) {
      setError(err?.response?.data?.error || "Failed to run the payoff plan. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  const pickPayment = (p) => {
    setPayment(String(p));
    run(p);
  };

  // Chart: both balances month by month, up to when your plan ends (or 10 years).
  let chart = null;
  if (result) {
    const yours = result.yours.balances,
      min = result.minimumOnly.balances;
    const months = Math.min(Math.max(yours.length, Math.min(min.length, 120)), 601) - 1;
    chart = Array.from({ length: months + 1 }, (_, m) => ({
      month: m,
      yours: m < yours.length ? yours[m] : result.yours.paidOff ? 0 : null,
      minimum: m < min.length ? min[m] : result.minimumOnly.paidOff ? 0 : null,
    }));
  }
  const lowUse = result?.input.creditLimit ? result.input.creditLimit * 0.3 : null;

  return (
    <>
      <p className="section-subtitle">
        See how long a credit card or loan takes to pay off and how much interest it costs, with your payment and with
        only the minimum.
      </p>

      <div className="stacked-form">
        <label>
          Balance owed ($)
          <input
            type="number"
            min="1"
            step="0.01"
            placeholder="e.g., 2500"
            value={balance}
            onChange={(e) => setBalance(e.target.value)}
          />
        </label>
        <label>
          APR (%)
          <input
            type="number"
            min="0"
            step="0.01"
            placeholder="e.g., 24.99 (on your statement)"
            value={apr}
            onChange={(e) => setApr(e.target.value)}
          />
        </label>
        <label>
          Monthly payment ($)
          <input
            type="number"
            min="1"
            step="0.01"
            placeholder={paymentHint}
            value={payment}
            onChange={(e) => setPayment(e.target.value)}
          />
        </label>
        <label>
          New charges per month ($, optional)
          <input
            type="number"
            min="0"
            step="0.01"
            placeholder="If you keep using the card, e.g., 100"
            value={newCharges}
            onChange={(e) => setNewCharges(e.target.value)}
          />
        </label>
        <label>
          Credit limit ($, optional)
          <input
            type="number"
            min="1"
            step="0.01"
            placeholder="To see when you use under 30% of it"
            value={creditLimit}
            onChange={(e) => setCreditLimit(e.target.value)}
          />
        </label>

        <button className="primary-btn" disabled={loading} onClick={() => run()}>
          {loading ? "Calculating..." : "Show My Payoff Plan"}
        </button>
        {error && <p className="error-message">{error}</p>}
      </div>

      {result && (
        <div className="result-card">
          {!result.coversInterest && (
            <p className="rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm font-medium text-red-800">
              This payment doesn't cover the interest and new charges, so the balance keeps growing. Pay more or stop
              using the card.
            </p>
          )}

          <div className="whatif-grid">
            <PlanCard
              title={`Your plan: ${money(result.input.payment)}/month`}
              plan={result.yours}
              limit={result.input.creditLimit}
            />
            <PlanCard
              title={`Minimum only (starts at ${money(result.minimumNow)})`}
              plan={result.minimumOnly}
              limit={result.input.creditLimit}
            />
          </div>

          <p className="small-note">
            {result.interestSaved != null && result.interestSaved > 0 && (
              <>
                Paying {money(result.input.payment)} instead of the minimum saves{" "}
                <strong>{money(result.interestSaved)}</strong> in interest and gets you out of debt{" "}
                {duration(result.minimumOnly.months - result.yours.months)} sooner.
                <br />
              </>
            )}
            {!result.minimumOnly.paidOff && result.minimumOnly.maxedOutMonth == null && result.input.newCharges > 0 && (
              <>
                Paying only the minimum while adding {money(result.input.newCharges)} of new charges each month never
                clears this card.
                <br />
              </>
            )}
            {result.input.creditLimit && (
              <>
                {result.yours.underLowUseMonth === 0
                  ? "You already use less than 30% of your limit, which is good for your credit."
                  : result.yours.underLowUseMonth
                    ? `With your plan you use less than 30% of your limit after ${duration(result.yours.underLowUseMonth)}, which helps your credit.`
                    : "With this plan you don't get under 30% of your limit."}
              </>
            )}
          </p>

          {chart && (
            <div className="h-[300px]">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={chart} margin={{ top: 5, right: 20, left: 10, bottom: 5 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e5e7eb" />
                  <XAxis
                    dataKey="month"
                    stroke="#64748b"
                    fontSize={12}
                    tickFormatter={(m) => (m % 12 === 0 ? `Yr ${m / 12}` : "")}
                    interval={0}
                    tickLine={false}
                  />
                  <YAxis stroke="#64748b" fontSize={12} tickFormatter={(v) => `$${v}`} />
                  <Tooltip labelFormatter={(m) => `Month ${m}`} formatter={(v) => (v == null ? "–" : money(v))} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  {result.input.creditLimit && (
                    <ReferenceLine
                      y={result.input.creditLimit}
                      ifOverflow="extendDomain"
                      stroke="#dc2626"
                      label={{ value: "Credit limit", fontSize: 11, fill: "#b91c1c", position: "insideTopRight" }}
                    />
                  )}
                  {lowUse && (
                    <ReferenceLine
                      y={lowUse}
                      stroke="#10b981"
                      strokeDasharray="6 4"
                      label={{ value: "30% of limit", fontSize: 11, fill: "#047857", position: "insideTopRight" }}
                    />
                  )}
                  <Line
                    type="monotone"
                    dataKey="yours"
                    name="Your plan"
                    stroke="#2563eb"
                    strokeWidth={2.5}
                    dot={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="minimum"
                    name="Minimum only"
                    stroke="#dc2626"
                    strokeWidth={2}
                    strokeDasharray="6 4"
                    dot={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}

          <h3>Pay it off by a date</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 !gap-3">
            {result.payoffIn.map((p) => (
              <button
                key={p.months}
                onClick={() => pickPayment(p.payment)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-semibold text-slate-800 hover:bg-blue-50"
              >
                <span className="block text-sm text-slate-500">
                  In {p.months / 12} year{p.months > 12 ? "s" : ""}
                </span>
                <strong className="text-lg">{money(p.payment)}/month</strong>
              </button>
            ))}
          </div>

          <p className="small-note">{result.note}</p>
        </div>
      )}
    </>
  );
}
