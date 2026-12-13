// X axes for month charts where each month is a band BETWEEN two notches, with
// its name centred in the band, so it's clear where a month starts and ends.
//
// How: the x axis is a number line from 0 to N. Month i covers [i, i + 1]; its
// data point sits in the middle (x = i + 0.5). One axis draws the notches at
// 0, 1, …, N (no labels); a second axis, with no line or notches, writes the
// month names at 0.5, 1.5, …
//
// Usage (call it as a function, Recharts needs the XAxis elements directly):
//   <LineChart data={data}>            // data[i].x = i + 0.5
//     <CartesianGrid xAxisId={MONTH_AXIS_ID} ... />
//     {monthBandAxes(labels)}
//     <Line xAxisId={MONTH_AXIS_ID} ... />
import { XAxis } from "recharts";

export const MONTH_AXIS_ID = "months";

/** Adds `x` (the band centre) to each row: rows[i].x = i + 0.5 */
export const withBandX = (rows) => rows.map((row, i) => ({ ...row, x: i + 0.5 }));

/** Month name for an x value from the chart (e.g. in the tooltip). */
export const labelAt = (labels) => (x) => labels[Math.floor(x)] ?? "";

export function monthBandAxes(labels) {
  const n = labels.length;
  const notches = Array.from({ length: n + 1 }, (_, i) => i);
  const centres = Array.from({ length: n }, (_, i) => i + 0.5);
  return [
    <XAxis
      key="month-labels"
      xAxisId="months-labels" // keep this id sorting after MONTH_AXIS_ID: Recharts stacks bottom axes by id, so the notch line stays on the plot edge with the names under it
      type="number"
      dataKey="x" // same data and range as the notch axis, so the labels line up
      domain={[0, n]}
      allowDataOverflow
      ticks={centres}
      interval={0}
      tickFormatter={labelAt(labels)}
      axisLine={false}
      tickLine={false}
      height={22}
      stroke="#64748b"
    />,
    <XAxis
      key="month-notches"
      xAxisId={MONTH_AXIS_ID}
      type="number"
      dataKey="x"
      domain={[0, n]}
      allowDataOverflow // keep the range exactly 0..n (Recharts otherwise rounds it out)
      ticks={notches}
      tickFormatter={() => ""}
      tickSize={8}
      height={10}
      stroke="#64748b"
    />,
  ];
}
