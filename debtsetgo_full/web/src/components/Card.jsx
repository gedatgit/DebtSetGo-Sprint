// The white card box used on most pages (Dashboard, Budget, Transactions, Goals, ...).
// <Card>…</Card> is a div; <Card as="form" onSubmit={…}> makes the card a form.
// Extra classes (spacing, hover, sticky) go in className and are added to the card's own.
export const CARD_CLASS = "bg-white rounded-xl p-6 shadow-sm border border-slate-200";

export default function Card({ as: Tag = "div", className = "", children, ...props }) {
  return (
    <Tag className={className ? `${CARD_CLASS} ${className}` : CARD_CLASS} {...props}>
      {children}
    </Tag>
  );
}
