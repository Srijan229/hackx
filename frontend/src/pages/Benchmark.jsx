import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { benchmark } from "../api";

export default function Benchmark() {
  const cats = Object.keys(benchmark[0]).filter((k) => k !== "model");
  const data = cats.map((c) => Object.fromEntries([["category", c], ...benchmark.map((b) => [b.model, b[c]])]));
  return (
    <div>
      <h1>Benchmark Comparison</h1>
      <p className="sub">Security score (0-100, higher is safer) across model versions on the same test suite.</p>
      <div className="panel"><ResponsiveContainer width="100%" height={320}><BarChart data={data}>
        <CartesianGrid stroke="#334155" strokeDasharray="3 3" /><XAxis dataKey="category" stroke="#94a3b8" /><YAxis domain={[0, 100]} stroke="#94a3b8" />
        <Tooltip /><Legend />{benchmark.map((b, i) => <Bar key={b.model} dataKey={b.model} fill={i ? "#22c55e" : "#ef4444"} />)}</BarChart></ResponsiveContainer></div>
      <table><thead><tr><th>Category</th>{benchmark.map((b) => <th key={b.model}>{b.model}</th>)}</tr></thead>
        <tbody>{cats.map((c) => <tr key={c}><td>{c}</td>{benchmark.map((b) => <td key={b.model}>{b[c]}</td>)}</tr>)}</tbody></table>
    </div>
  );
}
