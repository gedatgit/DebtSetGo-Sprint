// Tests for the Credit Coach rounds ("I can / can't do this"). No database, no real AI.
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildContext } from "../ai/context.js";
import * as rounds from "../ai/tools/coachRounds.js";

process.env.JWT_SECRET ??= "test-secret";
const { creditCoachRound } = await import("../routes/ai.js");

const NOW = new Date(2026, 11, 9);
const ctx = () =>
  buildContext(
    {
      profile: null,
      income: [{ month: "2026-01", amount: 1800 }],
      spending: [
        { year: 2026, month: 11, category: "Food", total: 900 },
        { year: 2026, month: 11, category: "Rent", total: 1100 },
        { year: 2026, month: 10, category: "Food", total: 800 },
        { year: 2026, month: 10, category: "Rent", total: 1100 },
        { year: 2026, month: 9, category: "Food", total: 500 },
        { year: 2026, month: 9, category: "Rent", total: 1100 },
      ],
      goals: [],
    },
    NOW
  );
const answers = { hasCard: true, paysOnTime: "sometimes", utilization: "low", numCards: "one" };
const h = (id, text, choice, round = 0, critical = false, replaces = null) => ({
  id,
  text,
  critical,
  choice,
  round,
  replaces,
});

test("readHistory checks every item and rejects bad input", () => {
  assert.equal(rounds.readHistory([h("t1", "Do x", "can")]).length, 1);
  assert.throws(() => rounds.readHistory([]), /non-empty/);
  assert.throws(() => rounds.readHistory([h("t1", "Do x", "maybe")]), /choice/);
  assert.throws(() => rounds.readHistory([h("t1", "", "can")]), /text/);
  assert.throws(() => rounds.readHistory([h("t1", "Do x", "can", 9)]), /round/);
  assert.throws(() => rounds.readHistory(Array.from({ length: 41 }, (_, i) => h(`t${i}`, "x", "can"))), /at most/);
});

test("isFinalStep: when asked, after the last round, or when nothing is left", () => {
  assert.equal(rounds.isFinalStep([h("t1", "x", "cant")], false), false);
  assert.equal(rounds.isFinalStep([h("t1", "x", "cant")], true), true);
  assert.equal(rounds.isFinalStep([h("t1", "x", "can")], false), true);
  assert.equal(rounds.isFinalStep([h("t1", "x", "cant"), h("r3-1", "y", "cant", rounds.MAX_ROUNDS)], false), true);
});

test("round input is small: the latest can't-dos, can-dos and earlier rejects as one-liners", () => {
  const history = [
    h("t1", "Pay on time", "cant", 0, true),
    h("t2", "Track spending", "can"),
    h("r1-1", "Use autopay", "cant", 1, true),
  ];
  const input = rounds.buildRoundInput({ incomeMonthly: 1800 }, history);
  assert.deepEqual(input.cantDoNow, [
    { id: "r1-1", about: "paying the card on time", text: "Use autopay", critical: true },
  ]);
  assert.deepEqual(input.canDo, ["Track spending"]);
  assert.deepEqual(input.alreadyRejected, ["Pay on time"]);
  assert.equal(input.round, 2);
  assert.ok(JSON.stringify(input).length < 1500);
});

test("validateRound: needs a critical note for critical tips, valid ids and new suggestions", () => {
  const input = rounds.buildRoundInput({ cutPerMonth: 200 }, [
    h("t1", "Always pay at least the minimum.", "cant", 0, true),
    h("t2", "Track spending", "can"),
  ]);
  const good = {
    message: "Here are easier steps.",
    criticalNote: "Paying late hurts your credit badly. You need to fix this.",
    suggestions: [{ replaces: "t1", text: "Set autopay for the minimum payment." }],
  };
  const out = rounds.validateRound(good, input);
  assert.equal(out.suggestions[0].critical, true);
  assert.throws(() => rounds.validateRound({ ...good, criticalNote: "" }, input), /criticalNote is required/);
  assert.throws(
    () => rounds.validateRound({ ...good, suggestions: [{ replaces: "t9", text: "Do y" }] }, input),
    /not allowed/
  );
  // One bad suggestion next to a good one is dropped, not a failure.
  assert.equal(
    rounds.validateRound({ ...good, suggestions: [...good.suggestions, { replaces: "t9", text: "Do y" }] }, input)
      .suggestions.length,
    1
  );
  assert.throws(
    () => rounds.validateRound({ ...good, suggestions: [{ replaces: "t1", text: "Track spending" }] }, input),
    /repeats/
  );
  assert.throws(
    () => rounds.validateRound({ ...good, suggestions: [{ replaces: "t1", text: "Cut $450 a month." }] }, input),
    /not in DATA/
  );
  assert.doesNotThrow(() =>
    rounds.validateRound({ ...good, suggestions: [{ replaces: "t1", text: "Cut $200 a month." }] }, input)
  );
});

test("ruleRound gives a smaller step per can't-do and flags critical ones", () => {
  const input = rounds.buildRoundInput({}, [
    h("t1", "Always pay at least the minimum payment before the due date.", "cant", 0, true),
    h("t2", "A budget for Food is the easiest place to start.", "cant"),
  ]);
  const out = rounds.ruleRound(input);
  assert.equal(out.suggestions.length, 2);
  assert.match(out.suggestions[0].text, /autopay/);
  assert.equal(out.suggestions[0].critical, true);
  assert.ok(out.criticalNote.length > 0);
});

test("ruleFinal puts critical can-dos first and writes a blocker for each stuck chain", () => {
  const input = rounds.buildFinalInput({}, [
    h("t1", "Track spending", "can"),
    h("t2", "Use autopay", "can", 0, true),
    h("t3", "You spent more than your income.", "cant", 0, true),
  ]);
  const out = rounds.ruleFinal(input);
  assert.deepEqual(
    out.steps.map((s) => s.text),
    ["Use autopay", "Track spending"]
  );
  assert.equal(out.blockers.length, 1);
  assert.equal(out.blockers[0].critical, true);
  assert.match(out.blockers[0].text, /critical/);
});

test("creditCoachRound: a round with the AI, then the final plan", async () => {
  const history = [
    h("t1", "Always pay at least the minimum payment before the due date.", "cant", 0, true),
    h("t2", "Track spending", "can"),
  ];
  let sent;
  const ask = async ({ user, validate, onAttempt }) => {
    sent = user;
    onAttempt({ model: "qwen", index: 0, previous: null });
    return {
      ok: true,
      provider: "ollama",
      model: "qwen",
      data: validate({
        message: "Try these instead.",
        criticalNote: "Paying late hurts you most. Do the small version at least.",
        suggestions: [{ replaces: "t1", text: "Set autopay for the minimum." }],
      }),
    };
  };
  const res = await creditCoachRound(1, answers, history, { loadContext: async () => ctx(), ask });
  assert.equal(res.step, "round");
  assert.equal(res.round, 1);
  assert.deepEqual(res.suggestions[0], {
    id: "r1-1",
    replaces: "t1",
    text: "Set autopay for the minimum.",
    critical: true,
  });
  assert.ok(sent.student.problems.length > 0);
  assert.equal(/Georgia|"age"|email/.test(JSON.stringify(sent)), false);

  const fin = await creditCoachRound(1, answers, history, {
    wantsFinal: true,
    loadContext: async () => ctx(),
    ask: async () => ({ ok: false, reason: "all_failed" }),
  });
  assert.equal(fin.step, "final");
  assert.equal(fin.source, "rules");
  assert.deepEqual(
    fin.steps.map((s) => s.text),
    ["Track spending"]
  );
  assert.equal(fin.blockers.length, 1);
  assert.equal(fin.blockers[0].critical, true);
});

test("validateRound rejects copied example text, reworded tips and skipped can't-dos", () => {
  const input = rounds.buildRoundInput({}, [
    h("t1", "Set up automatic payments for at least the minimum amount to avoid late fees.", "cant", 0, true),
    h("t2", "Make a budget for Food.", "cant"),
  ]);
  const note = "Late payments hurt your credit the most. You have to fix this.";
  const ok = [
    { replaces: "t1", text: "Put a phone reminder three days before the due date." },
    { replaces: "t2", text: "Cook at home two nights a week." },
  ];
  assert.doesNotThrow(() =>
    rounds.validateRound({ message: "Try these smaller steps.", criticalNote: note, suggestions: ok }, input)
  );
  assert.throws(
    () =>
      rounds.validateRound(
        { message: "<1-2 sentences about these options>", criticalNote: note, suggestions: ok },
        input
      ),
    /copies the example/
  );
  assert.throws(
    () =>
      rounds.validateRound(
        {
          message: "Try these.",
          criticalNote: note,
          suggestions: [{ replaces: "t1", text: "Set up autopay for at least the minimum payment amount." }],
        },
        input
      ),
    /almost the same/
  );
  assert.deepEqual(
    rounds
      .validateRound(
        {
          message: "Try these.",
          criticalNote: note,
          suggestions: [{ replaces: "t1", text: "Set up autopay for at least the minimum payment amount." }, ok[1]],
        },
        input
      )
      .suggestions.map((s) => s.replaces),
    ["t2"]
  );
  // A tip the AI skipped gets a code option, marked fromCode.
  const filled = rounds.fillMissing([{ replaces: "t1", text: ok[0].text, critical: true }], input);
  assert.equal(filled.length, 2);
  assert.equal(filled[1].replaces, "t2");
  assert.equal(filled[1].fromCode, true);
});

test("ruleRound picks an alternative that fits each tip", () => {
  const input = rounds.buildRoundInput({}, [
    h(
      "t1",
      "You spent more than your income in all of the last 3 full months. Spending more than you earn is how card balances build up.",
      "cant",
      0,
      true
    ),
    h("t6", "Set up automatic payments for at least the minimum amount to avoid late fees.", "cant", 0, true),
    h(
      "t8",
      "If possible, make extra payments before the statement date to temporarily lower utilization.",
      "cant",
      0,
      true
    ),
  ]);
  const [a, b, c] = rounds.ruleRound(input).suggestions.map((s) => s.text);
  assert.match(a, /Write down every purchase/);
  assert.match(b, /phone reminder/);
  assert.match(c, /debit or cash/);
});

// One problem told as a story: the tip, then a smaller option, then a third.
const story = () => [
  h("t1", "Cut your Food spending by $200 a month.", "cant", 0, false),
  h("r1-1", "Cook at home two nights a week.", "cant", 1, false, "t1"),
  h("r2-1", "Pack lunch on weekdays.", "cant", 2, false, "r1-1"),
  h("t2", "Set up automatic payments for at least the minimum.", "cant", 0, true),
  h("r1-2", "Set a phone reminder three days before the due date.", "can", 1, true, "t2"),
  h("t3", "Check your balance once a week.", "can"),
];
const student = {
  categories: [
    { name: "Food", avgMonthly: 733 },
    { name: "Rent", avgMonthly: 1100 },
  ],
  goals: [],
  shortEachMonth: 200,
};

test("buildChains: follows replaces back to the original tip", () => {
  const chains = rounds.buildChains(story());
  assert.equal(chains.length, 3);
  const [food, late, balance] = chains;
  assert.deepEqual(
    food.tried.map((t) => t.id),
    ["t1", "r1-1", "r2-1"]
  );
  assert.equal(food.outcome, "none");
  assert.equal(food.needsBlocker, true);
  assert.equal(late.outcome, "alternative");
  assert.equal(late.needsBlocker, true, "critical tip only done in a smaller way");
  assert.equal(balance.outcome, "original");
  assert.equal(balance.needsBlocker, false);
  // Older saved plans have no replaces: every item is its own chain.
  assert.equal(rounds.buildChains(story().map((x) => ({ ...x, replaces: null }))).length, 6);
  assert.equal(rounds.readHistory([h("r1-1", "x", "can", 1, false, "t1")])[0].replaces, "t1");
});

test("validateFinal: steps come from can-dos with a specific how; every stuck chain gets a blocker", () => {
  const input = rounds.buildFinalInput(student, story());
  assert.deepEqual(input.mustAddress, ["c1", "c2"]);
  const good = {
    summary:
      "You took on paying on time but said no to every way of cutting Food. Food is where the gap of $200 comes from, so it comes first.",
    steps: [
      {
        from: "t3",
        text: "Check your balance once a week.",
        how: "Do it every Sunday and compare it with your Food spending so far.",
      },
      {
        from: "r1-2",
        text: "Set a phone reminder before the due date.",
        how: "Three days before, so the payment never lands late.",
      },
    ],
    blockers: [
      {
        chain: "c1",
        text: "You said no to every Food option. Try a weekly Food limit on the Budget page instead of cutting meals.",
      },
      {
        chain: "c2",
        text: "A reminder is a start, but autopay for the minimum is what makes a late payment impossible. Work up to it.",
      },
    ],
  };
  const out = rounds.validateFinal(good, input);
  assert.deepEqual(
    out.steps.map((s) => s.from),
    ["r1-2", "t3"],
    "critical first"
  );
  assert.equal(out.blockers[0].critical, true);
  assert.equal(out.blockers.find((b) => b.chain === "c1").said, 3);

  const run = (change) => rounds.validateFinal({ ...structuredClone(good), ...change }, input);
  // Only can-dos become steps; with none usable the AI is asked again.
  assert.throws(() => run({ steps: [{ from: "t1", text: "Cut Food.", how: "Cut Food by $200." }] }), /no usable steps/);
  assert.deepEqual(
    run({ steps: [{ from: "t1", text: "Cut Food.", how: "Cut Food by $200." }, good.steps[0]] }).steps.map(
      (s) => s.from
    ),
    ["t3"]
  );
  // Every "how" that needed data is generic: asked again.
  assert.throws(
    () => run({ steps: [{ from: "t3", text: "Check your balance.", how: "Stay on top of things every week." }] }),
    /too general/
  );
  // A missing blocker, or one that repeats a rejected option, gets code's text.
  const filled = run({ blockers: [good.blockers[0]] }).blockers.find((x) => x.chain === "c2");
  assert.equal(filled.fromCode, true);
  const repeat = run({
    blockers: [{ chain: "c1", text: "Maybe try to cook at home two nights a week." }, good.blockers[1]],
  }).blockers.find((x) => x.chain === "c1");
  assert.equal(repeat.fromCode, true);
  assert.equal(
    out.blockers.every((x) => !x.fromCode),
    true
  );
  // A blocker for a chain that doesn't need one is dropped, not an error.
  assert.equal(
    rounds.validateFinal(
      {
        ...good,
        blockers: [...good.blockers, { chain: "c3", text: "Keep checking your balance every week, it works." }],
      },
      input
    ).blockers.length,
    2
  );
});

test("buildProfile: months, categories with budget and trend, goals; no personal details", () => {
  const c = buildContext(
    {
      profile: { age: 20, state: "Georgia", credit_card_owned: 1 },
      income: [{ month: "2026-01", amount: 1800 }],
      spending: [
        { year: 2026, month: 9, category: "Food", total: 500 },
        { year: 2026, month: 9, category: "Rent", total: 1100 },
        { year: 2026, month: 10, category: "Food", total: 800 },
        { year: 2026, month: 10, category: "Rent", total: 1100 },
        { year: 2026, month: 11, category: "Food", total: 900 },
        { year: 2026, month: 11, category: "Rent", total: 1100 },
        { year: 2026, month: 12, category: "Food", total: 120 },
      ],
      goals: [{ name: "Laptop", target_amount: 1200, target_date: "2027-06-01" }],
      categoryBudgets: [
        { category: "Food", month: "2026-09", amount: 600 },
        { category: "Rent", month: "2026-09", amount: 1100 },
        { category: "Rent", month: "2026-11", amount: 0 }, // budget removed
        { category: "Food", month: "2027-01", amount: 400 }, // not in force yet
      ],
    },
    NOW
  );
  assert.deepEqual(c.budgets, [{ category: "Food", monthly: 600 }]);
  const p = rounds.buildProfile(answers, [], c);
  assert.deepEqual(
    p.months.map((m) => m.month),
    ["2026-09", "2026-10", "2026-11"]
  );
  assert.equal(p.thisMonthSoFar.month, "2026-12");
  const food = p.categories.find((x) => x.name === "Food");
  assert.deepEqual(food, {
    name: "Food",
    avgMonthly: 730,
    fixed: false,
    budget: 600,
    overBudget: true,
    trend: "rising",
  });
  assert.equal(p.categories.find((x) => x.name === "Rent").trend, "steady");
  assert.equal(p.goals[0].name, "Laptop");
  assert.equal(/Georgia|"age"|ageBand|email/.test(JSON.stringify(p)), false);
});

test("readCoachSaid keeps up to 3 trimmed strings; they reach the AI input", () => {
  assert.deepEqual(rounds.readCoachSaid("nope"), []);
  assert.deepEqual(rounds.readCoachSaid([" a ", 5, "", "b", "c", "d"]), ["a", "b", "c"]);
  const input = rounds.buildRoundInput({}, [h("t1", "x", "cant")], ["You said this."]);
  assert.deepEqual(input.yourEarlierMessages, ["You said this."]);
  assert.deepEqual(rounds.buildFinalInput({}, [h("t1", "x", "can")], ["Earlier."]).yourEarlierMessages, ["Earlier."]);
});

test("validateFinal: a generic how among specific ones is left out, the step stays", () => {
  const input = rounds.buildFinalInput(student, [
    h("t1", "Make a budget for Food.", "can"),
    h("t2", "Check your balance once a week.", "can"),
  ]);
  const out = rounds.validateFinal(
    {
      summary: "You can start with Food, your biggest flexible category, and keep an eye on your balance.",
      steps: [
        {
          from: "t1",
          text: "Budget for Food.",
          how: "Set the Food limit at about $733 a month and lower it step by step.",
        },
        { from: "t2", text: "Check your balance.", how: "Stay on top of things every week." },
      ],
      blockers: [],
    },
    input
  );
  assert.equal(out.steps.length, 2);
  assert.equal(out.steps[1].how, null);
});

test("ruleFinal blockers talk to the student and don't repeat themselves", () => {
  const input = rounds.buildFinalInput({}, [
    h("t1", "You spent more than your income.", "cant", 0, true),
    h("t2", "Try to pay your full statement balance.", "cant"),
    h("t3", "Make extra payments before the statement date.", "cant"),
  ]);
  const out = rounds.ruleFinal(input);
  assert.ok(out.blockers.every((b) => !/\b(they|their)\b/.test(b.text)));
  assert.equal(out.blockers.length, 2, "t2 and t3 are both about card use");
});
