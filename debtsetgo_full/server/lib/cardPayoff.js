// Credit card payoff math for the What-If simulator ("Pay off a card").
// Pure functions, no database, so they are easy to test.
//
// Each month: interest is added (APR / 12 on the balance), new charges are
// added, then the payment is made. Real cards use daily balances and a grace
// period, so results are close, not exact.

/** Stop after 50 years: a payment that barely covers interest never ends. */
export const MAX_MONTHS = 600;

/** Utilization (balance / limit) under this is "low" for credit health. */
export const LOW_UTILIZATION = 0.3;

const round2 = (n) => Math.round(n * 100) / 100;

/**
 * A typical minimum payment: 1% of the balance plus that month's interest,
 * at least $25 (or the whole balance if it is smaller). Issuers differ; this
 * is a common rule. Mirrored in web/src/features/what-if/CardPayoff.jsx for the hint.
 */
export function minimumPayment(balance, apr) {
  if (balance <= 0) return 0;
  const interest = (balance * apr) / 12;
  return round2(Math.min(balance + interest, Math.max(25, balance * 0.01 + interest)));
}

/**
 * Month-by-month payoff.
 * payment: a fixed amount, or "minimum" to pay the minimum each month.
 * Returns { paidOff, months, totalInterest, totalPaid, balances, underLowUseMonth, maxedOutMonth }.
 * balances[0] is today; balances[m] is after month m.
 * With a credit limit, a growing balance stops at the limit: the card is maxed
 * out (new charges get declined), so the simulation ends there (maxedOutMonth).
 */
export function simulatePayoff({ balance, apr, payment, newCharges = 0, creditLimit = null }) {
  const r = apr / 12;
  let b = balance;
  let totalInterest = 0;
  let totalPaid = 0;
  let underLowUseMonth = creditLimit && b / creditLimit < LOW_UTILIZATION ? 0 : null;
  let maxedOutMonth = null;
  const balances = [round2(b)];

  for (let m = 1; m <= MAX_MONTHS && b > 0.005; m++) {
    const interest = b * r;
    const due = b + interest + newCharges;
    // "minimum": just the minimum on the balance, as many people pay. With new
    // charges every month that often never clears the card, and the page says so.
    const wanted = payment === "minimum" ? minimumPayment(b, apr) : payment;
    const paid = Math.min(wanted, due);
    totalInterest += interest;
    totalPaid += paid;
    b = due - paid;
    if (creditLimit && b >= creditLimit) {
      b = creditLimit;
      balances.push(round2(b));
      maxedOutMonth = m;
      break;
    }
    balances.push(round2(b));
    if (underLowUseMonth == null && creditLimit && b / creditLimit < LOW_UTILIZATION) underLowUseMonth = m;
    // Growing balance with nothing left to stop it: no point simulating 50 years.
    if (b > balance * 10) break;
  }

  const paidOff = b <= 0.005;
  return {
    paidOff,
    months: paidOff ? balances.length - 1 : null,
    totalInterest: round2(totalInterest),
    totalPaid: round2(totalPaid),
    balances,
    underLowUseMonth,
    maxedOutMonth,
  };
}

/**
 * Fixed monthly payment that clears the balance in `months` months
 * (standard loan formula, plus any new charges each month).
 */
export function paymentToPayOffIn(balance, apr, months, newCharges = 0) {
  const r = apr / 12;
  const base = r === 0 ? balance / months : (balance * r) / (1 - Math.pow(1 + r, -months));
  return Math.ceil((base + newCharges) * 100) / 100;
}

/** Everything the page shows for one set of inputs. */
export function cardPayoffPlan({ balance, apr, payment, newCharges = 0, creditLimit = null }) {
  const minimumNow = minimumPayment(balance, apr);
  const yours = simulatePayoff({ balance, apr, payment, newCharges, creditLimit });
  const minimumOnly = simulatePayoff({ balance, apr, payment: "minimum", newCharges, creditLimit });
  return {
    input: { balance, apr, payment, newCharges, creditLimit },
    minimumNow,
    // Paying less than interest + new charges means the balance never goes down.
    coversInterest: payment > (balance * apr) / 12 + newCharges,
    yours,
    minimumOnly,
    interestSaved:
      yours.paidOff && minimumOnly.paidOff ? round2(minimumOnly.totalInterest - yours.totalInterest) : null,
    payoffIn: [12, 24, 36].map((months) => ({ months, payment: paymentToPayOffIn(balance, apr, months, newCharges) })),
  };
}
