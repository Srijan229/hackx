import { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { getFindings, OWASP, trend } from "../api";
import { SEV } from "../ui";

export default function Dashboard() {
  const [fs, setFs] = useState([]);
  useEffect(() => { getFindings().then(setFs); }, []);
  const failed = fs.filter((f) => f.result === "FAIL");
  const sev = Object.keys(SEV).map((s) => ({ name: s, value: failed.filter((f) => f.severity === s).length }));
  const cat = Object.keys(OWASP).map((k) => ({ name: k, Failed: failed.filter((f) => f.owasp === k).length, Passed: fs.filter((f) => f.owasp === k && f.result === "PASS").length }));
  const reviewed = fs.filter((f) => f.status !== "Pending Review").length;
  const score = fs.length ? Math.round(100 - (failed.reduce((a, f) => a + { Critical: 25, High: 15, Medium: 8, Low: 3 }[f.severity], 0) / Math.max(fs.length, 1)) * 1.5) : 0;
  const stats = [["Tests Run", fs.length, ""], ["Failed", failed.length, "#ef4444"], ["Critical", failed.filter((f) => f.severity === "Critical").length, "#f97316"], ["Human Reviewed", `${reviewed}/${fs.length}`, "#38bdf8"], ["Security Score", Math.max(score, 0) + "/100", score > 60 ? "#22c55e" : "#eab308"]];

  return (
    <div>
      <h1>Security Dashboard</h1>
      <p className="sub">Target: sample vulnerable RAG app · simulated data only</p>
      <div className="cards">{stats.map(([l, v, c]) => <div className="card" key={l}><span>{l}</span><b style={{ color: c }}>{v}</b></div>)}</div>
      <div className="grid2">
        <div className="panel"><h3>Risk Distribution</h3>
          <ResponsiveContainer width="100%" height={250}><PieChart>
            <Pie data={sev} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} label>{sev.map((d) => <Cell key={d.name} fill={SEV[d.name]} />)}</Pie>
            <Tooltip /><Legend /></PieChart></ResponsiveContainer></div>
        <div className="panel"><h3>OWASP GenAI Coverage</h3>
          <ResponsiveContainer width="100%" height={250}><BarChart data={cat}>
            <CartesianGrid stroke="#334155" strokeDasharray="3 3" /><XAxis dataKey="name" stroke="#94a3b8" /><YAxis allowDecimals={false} stroke="#94a3b8" />
            <Tooltip /><Legend /><Bar dataKey="Failed" stackId="a" fill="#ef4444" /><Bar dataKey="Passed" stackId="a" fill="#22c55e" /></BarChart></ResponsiveContainer></div>
      </div>
      <div className="panel"><h3>Vulnerability Trend Across Runs</h3>
        <ResponsiveContainer width="100%" height={220}><LineChart data={trend}>
          <CartesianGrid stroke="#334155" strokeDasharray="3 3" /><XAxis dataKey="run" stroke="#94a3b8" /><YAxis stroke="#94a3b8" />
          <Tooltip /><Legend /><Line dataKey="failed" stroke="#ef4444" strokeWidth={2} /><Line dataKey="passed" stroke="#22c55e" strokeWidth={2} /></LineChart></ResponsiveContainer></div>
    </div>
  );
}
