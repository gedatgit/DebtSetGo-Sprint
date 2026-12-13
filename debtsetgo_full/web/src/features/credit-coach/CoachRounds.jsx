import { useState } from "react";
import { streamCreditCoachRound } from "../../api";

// "All tips" with "I can do this" / "I can't do this" buttons. The tips marked
// "can't" go to the AI, which suggests 1–3 other options; this repeats for up to
// MAX_ROUNDS rounds, then the AI writes a final plan (server: ai/tools/coachRounds.js).
//
// The browser keeps the whole history and sends it each round. State:
//   steps:   [{ round, items: [{ id, text, critical, replaces? }], message?, criticalNote?, source?, reason? }]
//   choices: { [itemId]: "can" | "cant" }
//   final:   { summary, steps: [{ text, how }], blockers: [{ about, critical, text }], source, reason } once finished
//            (plans saved before blockers have steps as strings and a criticalNote; both still show)
// The parent saves it (onChange) so it survives leaving the page, until Reset.
const MAX_ROUNDS = 3;

const NOT_AI = "Not AI: the AI couldn't answer, so these are simpler suggestions written by code.";

function ChoiceButtons({ value, onChange, disabled }) {
  const base = "h-8 w-8 rounded-full border border-solid p-0 text-base font-bold leading-none";
  return (
    <div className="flex shrink-0 gap-1">
      <button
        type="button"
        title="I can do this"
        aria-label="I can do this"
        aria-pressed={value === "can"}
        disabled={disabled}
        onClick={() => onChange("can")}
        className={`${base} ${
          value === "can"
            ? "border-emerald-600 bg-emerald-600 text-white hover:bg-emerald-700"
            : "border-slate-300 bg-white text-emerald-700 hover:bg-emerald-50"
        } disabled:cursor-default`}
      >
        ✓
      </button>
      <button
        type="button"
        title="I can't do this"
        aria-label="I can't do this"
        aria-pressed={value === "cant"}
        disabled={disabled}
        onClick={() => onChange("cant")}
        className={`${base} ${
          value === "cant"
            ? "border-red-600 bg-red-600 text-white hover:bg-red-700"
            : "border-slate-300 bg-white text-red-600 hover:bg-red-50"
        } disabled:cursor-default`}
      >
        ✗
      </button>
    </div>
  );
}

function TipRow({ item, choice, onChoose, locked }) {
  return (
    <li
      className={`flex items-start gap-3 rounded-lg border p-3 ${
        item.critical ? "border-red-200 bg-red-50/40" : "border-slate-200 bg-white"
      } ${locked ? "opacity-80" : ""}`}
    >
      <div className="flex-1 text-sm text-slate-800">
        {item.critical && (
          <span className="mr-2 inline-block rounded bg-red-100 px-1.5 py-0.5 text-[11px] font-semibold uppercase text-red-700">
            Critical
          </span>
        )}
        {item.text}
        {item.fromCode && <span className="ml-2 text-[11px] font-medium text-amber-700">(Not AI: basic option)</span>}
      </div>
      <ChoiceButtons value={choice} onChange={onChoose} disabled={locked} />
    </li>
  );
}

function AiNote({ source }) {
  if (source === "rules") return <p className="mb-2 mt-0 text-xs font-medium text-amber-800">{NOT_AI}</p>;
  return null;
}

export default function CoachRounds({ answers, tips, initial, onChange }) {
  const [state, setState] = useState(() => initial ?? { steps: [{ round: 0, items: tips }], choices: {}, final: null });
  const [loading, setLoading] = useState(false);
  const [fallback, setFallback] = useState(null);
  const [error, setError] = useState("");

  // Always from the latest state (several quick clicks in a row must all count).
  const update = (change) =>
    setState((prev) => {
      const next = change(prev);
      onChange(next);
      return next;
    });

  const { steps, choices, final } = state;
  const current = steps[steps.length - 1];
  const allMarked = current.items.every((i) => choices[i.id]);
  const cantCount = current.items.filter((i) => choices[i.id] === "cant").length;
  const lastRound = current.round >= MAX_ROUNDS;

  const choose = (id, choice) => update((prev) => ({ ...prev, choices: { ...prev.choices, [id]: choice } }));

  const history = () =>
    steps.flatMap((s) =>
      s.items
        .filter((i) => choices[i.id])
        // replaces: which tip a suggestion was offered instead of, so the final plan sees each problem's whole story.
        .map((i) => ({
          id: i.id,
          text: i.text,
          critical: !!i.critical,
          choice: choices[i.id],
          round: s.round,
          replaces: i.replaces,
        }))
    );

  const submit = async (wantsFinal) => {
    setError("");
    setLoading(true);
    setFallback(null);
    try {
      const data = await streamCreditCoachRound(
        {
          ...answers,
          history: history(),
          final: wantsFinal,
          // What the coach said in earlier rounds, so it doesn't repeat itself.
          coachSaid: steps
            .slice(1)
            .map((s) => [s.message, s.criticalNote].filter(Boolean).join(" "))
            .filter(Boolean),
        },
        (p) => p.fallback && setFallback({ model: p.model, previous: p.previous })
      );
      if (data.step === "final") {
        update((prev) => ({ ...prev, final: data }));
      } else {
        update((prev) => ({
          ...prev,
          steps: [
            ...prev.steps,
            {
              round: data.round,
              items: data.suggestions.map(({ id, text, critical, fromCode, replaces }) => ({
                id,
                text,
                critical,
                replaces,
                fromCode: !!fromCode,
              })),
              message: data.message,
              criticalNote: data.criticalNote,
              source: data.source,
            },
          ],
        }));
      }
    } catch (err) {
      console.error(err);
      setError("The coach couldn't answer. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  const busyText = fallback
    ? "Trying another AI model… (this might take a few seconds)"
    : "Thinking… (this might take a few seconds)";
  const goesToFinal = lastRound || cantCount === 0;

  return (
    <section>
      <h3>All tips ({tips.length})</h3>
      <p className="mb-2 mt-0 text-xl font-semibold text-slate-800">Mark each tip:</p>
      <div className="mb-3 flex flex-wrap items-center gap-3 text-2xl font-bold">
        <span className="rounded-lg border-2 border-emerald-300 bg-emerald-50 px-4 py-2 text-emerald-700">
          ✓ I can do this
        </span>
        <span className="text-lg font-medium text-slate-500">or</span>
        <span className="rounded-lg border-2 border-red-300 bg-red-50 px-4 py-2 text-red-600">✗ I can't do this</span>
      </div>
      <p className="mt-0 text-sm text-slate-600">
        For the ones you can't do, the coach suggests other options, for up to {MAX_ROUNDS} rounds, then gives you a
        final plan.
      </p>

      {steps.map((s, idx) => {
        const locked = idx < steps.length - 1 || !!final || loading;
        return (
          <div key={s.round} className={idx > 0 ? "mt-5" : ""}>
            {idx > 0 && (
              <div className="mb-2">
                <h4 className="m-0 text-base font-semibold text-slate-800">
                  Round {s.round} of {MAX_ROUNDS}: other options
                </h4>
                <AiNote source={s.source} />
                {s.message && <p className="mb-2 mt-1 text-sm text-slate-700">{s.message}</p>}
                {s.criticalNote && (
                  <p className="mb-2 mt-1 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm font-medium text-red-800">
                    {s.criticalNote}
                  </p>
                )}
              </div>
            )}
            {s.items.length > 0 ? (
              <ul className="m-0 list-none space-y-2 p-0">
                {s.items.map((item) => (
                  <TipRow
                    key={item.id}
                    item={item}
                    choice={choices[item.id]}
                    onChoose={(c) => choose(item.id, c)}
                    locked={locked}
                  />
                ))}
              </ul>
            ) : (
              <p className="text-sm text-slate-600">No new options this round.</p>
            )}
          </div>
        );
      })}

      {!final && (
        <div className="mt-4">
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={!allMarked || loading}
              onClick={() => submit(goesToFinal)}
              className="w-auto rounded-lg border border-solid border-blue-600 bg-blue-600 px-4 py-2 font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:border-slate-300 disabled:bg-slate-300"
            >
              {loading ? busyText : goesToFinal ? "Submit and get my final plan" : "Submit"}
            </button>
            {!goesToFinal && !loading && steps.length > 1 && (
              <button
                type="button"
                disabled={!allMarked}
                onClick={() => submit(true)}
                className="w-auto rounded-lg border border-solid border-slate-300 bg-white px-4 py-2 font-semibold text-slate-700 hover:bg-slate-100 disabled:cursor-not-allowed disabled:opacity-50"
              >
                Stop here and get my final plan
              </button>
            )}
          </div>
          {!allMarked && !loading && (
            <p className="mb-0 mt-2 text-xs text-slate-500">Mark every tip above to submit.</p>
          )}
          {loading && fallback && (
            <p className="mt-2 text-sm text-amber-800" role="status">
              The first AI model ({fallback.previous}) didn't answer, so another one ({fallback.model}) is trying now.
            </p>
          )}
          {error && <p className="error-message">{error}</p>}
        </div>
      )}

      {final && (
        <div className="mt-6 rounded-xl border-2 border-emerald-400 bg-emerald-50/50 p-4">
          <h3 className="mt-0">Your final plan</h3>
          <AiNote source={final.source} />
          <p className="mt-1 text-base leading-relaxed text-slate-800">{final.summary}</p>
          {final.steps.length > 0 && (
            <>
              <h4 className="mb-1 mt-3 text-base font-semibold text-slate-800">Your steps</h4>
              <ol className="mb-3 list-decimal space-y-2 pl-6 text-slate-800">
                {final.steps.map((s, i) =>
                  typeof s === "string" ? (
                    <li key={i}>{s}</li>
                  ) : (
                    <li key={i}>
                      <span className="font-semibold">{s.text}</span>
                      {s.how && <div className="text-sm text-slate-600">{s.how}</div>}
                    </li>
                  )
                )}
              </ol>
            </>
          )}
          {final.blockers?.length > 0 && (
            <>
              <h4 className="mb-1 mt-3 text-base font-semibold text-slate-800">What's in the way</h4>
              <ul className="m-0 list-none space-y-2 p-0">
                {final.blockers.map((b) => (
                  <li
                    key={b.chain}
                    className={`rounded-lg border px-3 py-2 text-sm ${
                      b.critical
                        ? "border-red-300 bg-red-50 font-medium text-red-800"
                        : "border-amber-300 bg-amber-50 text-amber-900"
                    }`}
                  >
                    {b.critical && (
                      <span className="mr-2 inline-block rounded bg-red-100 px-1.5 py-0.5 text-[11px] font-semibold uppercase text-red-700">
                        Critical
                      </span>
                    )}
                    {b.text}
                    {b.fromCode && final.source !== "rules" && (
                      <span className="ml-2 text-[11px] font-medium text-amber-700">(Not AI)</span>
                    )}
                  </li>
                ))}
              </ul>
            </>
          )}
          {final.criticalNote && (
            <p className="mb-0 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm font-medium text-red-800">
              {final.criticalNote}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
