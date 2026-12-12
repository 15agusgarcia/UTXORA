// Small charts drawn with HTML and SVG, no library. Specs: bars at most 24px
// thick with a rounded data end, a 2px surface gap between touching marks, a
// 2px ring on dots, hairline recessive grid, one value per bar at its tip, a
// tooltip on hover and focus, and a table view so nothing needs the pointer.

import { type ReactNode, useRef, useState } from "react";

import { useT } from "./i18n.js";

type Tip = { x: number; y: number; title: string; value: string; note?: string };

function useTip() {
  const box = useRef<HTMLDivElement>(null);
  const [tip, setTip] = useState<Tip>();
  const show = (e: { clientX: number; clientY: number }, title: string, value: string, note?: string) => {
    const r = box.current?.getBoundingClientRect();
    if (r) setTip({ x: e.clientX - r.left, y: e.clientY - r.top, title, value, note });
  };
  const showAt = (el: Element, title: string, value: string, note?: string) => {
    const r = el.getBoundingClientRect();
    show({ clientX: r.left + r.width / 2, clientY: r.top }, title, value, note);
  };
  const node = tip && (
    <div className="chart-tip" style={{ left: tip.x, top: tip.y }} role="status">
      <strong>{tip.value}</strong>
      <span>{tip.title}</span>
      {tip.note && <span className="muted">{tip.note}</span>}
    </div>
  );
  return { box, show, showAt, hide: () => setTip(undefined), node };
}

function TableView({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  const tr = useT();
  return (
    <details className="chart-table">
      <summary>{tr("View as a table")}</summary>
      <table>
        <thead>
          <tr>{head.map((h) => <th key={h}>{h}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>{r.map((c, j) => <td key={j}>{c}</td>)}</tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}

export type Bar = { label: string; value: number; color?: string; note?: string };

/** Ranked horizontal bars: a name, a bar and one number at its tip. */
export function BarList({ title, bars, unit = "" }: { title: string; bars: Bar[]; unit?: string }) {
  const tr = useT();
  const { box, show, showAt, hide, node } = useTip();
  const max = Math.max(1, ...bars.map((b) => b.value));
  return (
    <figure className="chart" ref={box}>
      <figcaption>{title}</figcaption>
      <div className="bars">
        {bars.map((b) => (
          <div className="bar-row" key={b.label}>
            <span className="bar-label">{b.label}</span>
            <div className="bar-track">
              <div
                className="cbar"
                tabIndex={0}
                role="img"
                aria-label={`${b.label}: ${b.value}${unit}`}
                style={{ width: `${(b.value / max) * 100}%`, background: b.color ?? "var(--primary)" }}
                onPointerMove={(e) => show(e, b.label, `${b.value}${unit}`, b.note)}
                onPointerLeave={hide}
                onFocus={(e) => showAt(e.currentTarget, b.label, `${b.value}${unit}`, b.note)}
                onBlur={hide}
              />
              <span className="bar-value">{b.value}{unit}</span>
            </div>
          </div>
        ))}
      </div>
      {node}
      <TableView head={[tr("Item"), tr("Value")]} rows={bars.map((b) => [b.label, `${b.value}${unit}`])} />
    </figure>
  );
}

export type Segment = { label: string; value: number; color: string };

/** Stacked horizontal bars on one shared scale, one row per whole. */
export function StackedBars({ title, rows, legend }: { title: string; rows: { label: string; segments: Segment[] }[]; legend: Segment[] }) {
  const tr = useT();
  const { box, show, showAt, hide, node } = useTip();
  const max = Math.max(1, ...rows.map((r) => r.segments.reduce((n, s) => n + s.value, 0)));
  return (
    <figure className="chart" ref={box}>
      <figcaption>{title}</figcaption>
      <div className="bars">
        {rows.map((r) => {
          const total = r.segments.reduce((n, s) => n + s.value, 0);
          return (
            <div className="bar-row" key={r.label}>
              <span className="bar-label">{r.label}</span>
              <div className="bar-track">
                <div className="stack" style={{ width: `${(total / max) * 100}%` }}>
                  {r.segments.filter((s) => s.value > 0).map((s) => (
                    <div
                      key={s.label}
                      className="seg"
                      tabIndex={0}
                      role="img"
                      aria-label={`${r.label}, ${s.label}: ${s.value}`}
                      style={{ flexGrow: s.value, background: s.color }}
                      onPointerMove={(e) => show(e, `${r.label} · ${s.label}`, String(s.value))}
                      onPointerLeave={hide}
                      onFocus={(e) => showAt(e.currentTarget, `${r.label} · ${s.label}`, String(s.value))}
                      onBlur={hide}
                    />
                  ))}
                </div>
                <span className="bar-value">{total}</span>
              </div>
            </div>
          );
        })}
      </div>
      <div className="legend">
        {legend.map((l) => (
          <span key={l.label}><i style={{ background: l.color }} />{l.label}</span>
        ))}
      </div>
      {node}
      <TableView
        head={[tr("Item"), ...legend.map((l) => l.label)]}
        rows={rows.map((r) => [r.label, ...legend.map((l) => r.segments.find((s) => s.label === l.label)?.value ?? 0)])}
      />
    </figure>
  );
}

export type Point = { t: number; v: number; note: string };

/** A step line over time (a balance that changes at events), with a crosshair. */
export function StepLine({ title, points, unit, format }: { title: string; points: Point[]; unit: string; format: (v: number) => string }) {
  const tr = useT();
  const { box, show, hide, node } = useTip();
  const [hover, setHover] = useState<number>();
  const W = 640, H = 200, L = 44, R = 16, T = 14, B = 26;
  const t0 = points[0]!.t, t1 = Math.max(points.at(-1)!.t, t0 + 1);
  const vmax = Math.max(1, ...points.map((p) => p.v));
  const x = (t: number) => L + ((t - t0) / (t1 - t0)) * (W - L - R);
  const y = (v: number) => T + (1 - v / vmax) * (H - T - B);
  const step = points.map((p, i) => (i === 0 ? `M${x(p.t)} ${y(p.v)}` : `H${x(p.t)} V${y(p.v)}`)).join(" ");
  const area = `${step} V${H - B} H${x(t0)} Z`;
  const ticks = [0, vmax / 2, vmax];
  const date = (t: number) => new Date(t).toLocaleDateString(undefined, { month: "short", day: "numeric" });
  const last = points.at(-1)!;
  const move = (e: React.PointerEvent<SVGSVGElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const px = ((e.clientX - r.left) / r.width) * W;
    let best = 0;
    points.forEach((p, i) => { if (Math.abs(x(p.t) - px) < Math.abs(x(points[best]!.t) - px)) best = i; });
    setHover(best);
    const p = points[best]!;
    show(e, new Date(p.t).toLocaleString(), format(p.v), p.note);
  };
  return (
    <figure className="chart" ref={box}>
      <figcaption>{title}</figcaption>
      <svg viewBox={`0 0 ${W} ${H}`} className="line-chart" role="img" aria-label={`${title}: ${format(last.v)}`} onPointerMove={move} onPointerLeave={() => { setHover(undefined); hide(); }}>
        {ticks.map((v) => (
          <g key={v}>
            <line x1={L} x2={W - R} y1={y(v)} y2={y(v)} className="grid" />
            <text x={L - 8} y={y(v) + 4} textAnchor="end" className="axis">{format(v)}</text>
          </g>
        ))}
        <text x={L} y={H - 6} className="axis">{date(t0)}</text>
        <text x={W - R} y={H - 6} textAnchor="end" className="axis">{date(t1)}</text>
        <path d={area} className="area" />
        <path d={step} className="line" />
        {hover !== undefined && <line x1={x(points[hover]!.t)} x2={x(points[hover]!.t)} y1={T} y2={H - B} className="cross" />}
        <circle cx={x(last.t)} cy={y(last.v)} r={5} className="dot" />
        <text x={x(last.t) - 10} y={y(last.v) - 10} textAnchor="end" className="endlabel">{format(last.v)}</text>
      </svg>
      {node}
      <TableView head={[tr("Time"), unit, tr("Event")]} rows={points.map((p) => [new Date(p.t).toLocaleString(), format(p.v), p.note])} />
    </figure>
  );
}

export function ChartGrid({ children }: { children: ReactNode }) {
  return <div className="chart-grid">{children}</div>;
}
