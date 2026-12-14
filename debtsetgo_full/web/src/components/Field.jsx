// Form pieces with the app's standard look (Budget, Transactions and Goals forms):
// <Label>, then an <Input> or <Select> under it. They take every normal prop
// (value, onChange, type, required, ...); extra classes go in className.
export const LABEL_CLASS = "block text-sm font-medium text-slate-700 mb-1";
export const FIELD_CLASS =
  "w-full px-4 py-2 border border-slate-300 rounded-lg focus:ring-2 focus:ring-green-500 focus:border-green-500";

const join = (base, extra) => (extra ? `${base} ${extra}` : base);

export function Label({ className = "", ...props }) {
  return <label className={join(LABEL_CLASS, className)} {...props} />;
}

export function Input({ className = "", ...props }) {
  return <input className={join(FIELD_CLASS, className)} {...props} />;
}

export function Select({ className = "", children, ...props }) {
  return (
    <select className={join(FIELD_CLASS, className)} {...props}>
      {children}
    </select>
  );
}
