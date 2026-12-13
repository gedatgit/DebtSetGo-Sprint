// Marks features that are not finished, so demo users aren't misled.
//   variant="frontend" -> "DEMO · front end only" (looks real, nothing real happens, e.g. payments)
//   variant="work"     -> "DEMO · under work"     (works, but not the final version, e.g. rule-based "AI")
// Remove the badge from a feature once it's real.

const VARIANTS = {
  frontend: {
    label: "DEMO · front end only",
    className: "bg-amber-100 text-amber-800 border-amber-300",
    title: "Demo only: no real payment or account change happens here.",
  },
  work: {
    label: "DEMO · under work",
    className: "bg-blue-100 text-blue-800 border-blue-300",
    title: "Work in progress: currently rule-based, the AI version is being built.",
  },
};

// compact: shows just "DEMO" (full text on hover), for tight spots like the navbar
export default function DemoBadge({ variant = "work", size = "md", compact = false, className = "" }) {
  const v = VARIANTS[variant] || VARIANTS.work;
  const sizeClass = size === "sm" ? "text-[10px] px-1.5 py-0.5" : "text-xs px-2 py-0.5";
  return (
    <span
      className={`inline-flex items-center whitespace-nowrap rounded-full border font-semibold uppercase tracking-wide align-middle ${sizeClass} ${v.className} ${className}`}
      title={v.title}
      aria-label={v.label}
    >
      {compact ? "Demo" : v.label}
    </span>
  );
}

/** One-line explanation shown under a page title. */
export function DemoNotice({ variant = "work", children }) {
  const tone =
    variant === "frontend" ? "bg-amber-50 border-amber-200 text-amber-900" : "bg-blue-50 border-blue-200 text-blue-900";
  return (
    <div
      className={`mt-2 mb-4 flex flex-wrap items-center gap-2 rounded-lg border px-3 py-2 text-sm ${tone}`}
      role="note"
    >
      <DemoBadge variant={variant} size="sm" />
      <span>{children}</span>
    </div>
  );
}
