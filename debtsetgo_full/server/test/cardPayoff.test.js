// Tests for the What-If "Pay off a card" math (lib/cardPayoff.js).
import { test } from "node:test";
import assert from "node:assert/strict";
import { minimumPayment, simulatePayoff, paymentToPayOffIn, cardPayoffPlan, MAX_MONTHS } from "../lib/cardPayoff.js";

test("minimumPayment: 1% + interest, at least $25, never more than what is owed", () => {
  assert.equal(minimumPayment(5000, 0.24), 150); // 50 + 100 interest
  assert.equal(minimumPayment(500, 0.24), 25); // 5 + 10 = 15, raised to 25
  assert.equal(minimumPayment(10, 0.24), 10.2); // whole balance plus interest
  assert.equal(minimumPayment(0, 0.24), 0);
});

test("simulatePayoff: zero APR is simple division; interest adds up with APR", () => {
  const flat = simulatePayoff({ balance: 1200, apr: 0, payment: 100 });
  assert.equal(flat.months, 12);
  assert.equal(flat.totalInterest, 0);
  assert.equal(flat.totalPaid, 1200);

  const withApr = simulatePayoff({ balance: 1200, apr: 0.24, payment: 100 });
  assert.equal(withApr.paidOff, true);
  assert.equal(withApr.months, 14);
  assert.ok(withApr.totalInterest > 150 && withApr.totalInterest < 200);
  assert.equal(withApr.balances[0], 1200);
  assert.equal(withApr.balances.at(-1), 0);
});

test("paymentToPayOffIn matches the simulation", () => {
  const p = paymentToPayOffIn(3000, 0.2, 24);
  const sim = simulatePayoff({ balance: 3000, apr: 0.2, payment: p });
  assert.equal(sim.months, 24);
});

test("a payment that only covers interest never pays off", () => {
  const sim = simulatePayoff({ balance: 1000, apr: 0.24, payment: 20 });
  assert.equal(sim.paidOff, false);
  assert.equal(sim.months, null);
  assert.ok(sim.balances.length <= MAX_MONTHS + 1);
});

test("minimum only with new charges every month never clears the card", () => {
  const sim = simulatePayoff({ balance: 2000, apr: 0.22, payment: "minimum", newCharges: 100 });
  assert.equal(sim.paidOff, false);
});

test("cardPayoffPlan: your plan vs minimum only, interest saved, low-use month", () => {
  const plan = cardPayoffPlan({ balance: 3000, apr: 0.24, payment: 200, creditLimit: 4000 });
  assert.equal(plan.minimumNow, 90);
  assert.equal(plan.coversInterest, true);
  assert.equal(plan.yours.paidOff, true);
  assert.equal(plan.minimumOnly.paidOff, true);
  assert.ok(plan.minimumOnly.months > plan.yours.months);
  assert.ok(plan.interestSaved > 0);
  // 30% of 4000 = 1200: reached after some months of paying 200.
  assert.ok(plan.yours.underLowUseMonth > 0 && plan.yours.underLowUseMonth < plan.yours.months);
  assert.deepEqual(
    plan.payoffIn.map((p) => p.months),
    [12, 24, 36]
  );
});

test("with a credit limit, a growing balance stops at the limit (maxed out)", () => {
  const sim = simulatePayoff({ balance: 3000, apr: 0.2499, payment: "minimum", newCharges: 100, creditLimit: 4000 });
  assert.equal(sim.paidOff, false);
  assert.ok(sim.maxedOutMonth > 0);
  assert.equal(sim.balances.at(-1), 4000);
  assert.ok(sim.balances.every((b) => b <= 4000));
  assert.equal(sim.balances.length, sim.maxedOutMonth + 1);
  // No limit given: no cap, same as before.
  assert.equal(simulatePayoff({ balance: 3000, apr: 0.2499, payment: "minimum", newCharges: 100 }).maxedOutMonth, null);
  // A plan that pays it off never maxes out.
  assert.equal(
    simulatePayoff({ balance: 3000, apr: 0.2499, payment: 250, newCharges: 100, creditLimit: 4000 }).maxedOutMonth,
    null
  );
});
