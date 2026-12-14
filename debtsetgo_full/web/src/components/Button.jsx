// The app's buttons. Pick the look with variant; give size and spacing in className
// (for example "w-full px-6 py-2" or "mt-3 px-4 py-2 text-sm").
//   primary: blue with white text, the main action of a form or card
//   outline: white with a gray border, a second action next to a primary one
//   link:    blue text only, looks like a link
// Every other prop (onClick, type, disabled, ...) goes to the <button>. Like any
// <button>, inside a form it submits unless you pass type="button".
const VARIANTS = {
  primary:
    "rounded-lg bg-blue-600 text-white font-semibold hover:bg-blue-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed",
  outline:
    "rounded-lg border border-slate-300 bg-white text-slate-700 font-semibold hover:bg-slate-100 disabled:opacity-50 disabled:cursor-not-allowed",
  link: "text-sm font-medium text-blue-600 hover:text-blue-700",
};

export default function Button({ variant = "primary", className = "", ...props }) {
  const look = VARIANTS[variant] ?? VARIANTS.primary;
  return <button className={className ? `${look} ${className}` : look} {...props} />;
}
