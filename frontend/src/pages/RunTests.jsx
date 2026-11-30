import { useState } from "react";
import { Link } from "react-router-dom";
import { MODULES, runModule } from "../api";

export default function RunTests() {
  const [cfg, setCfg] = useState({ endpoint: "http://localhost:9000/chat", model: "sample-vulnerable-rag", apiKey: "test-key-fake", suite: "full" });
  const [rows, setRows] = useState([]);
  const [running, setRunning] = useState(false);
  const [done, setDone] = useState(false);
  const set = (k) => (e) => setCfg({ ...cfg, [k]: e.target.value });

  async function start() {
    setRunning(true); setDone(false); setRows([]);
    const mods = cfg.suite === "full" || cfg.suite === "unseen" ? MODULES : MODULES.filter((m) => m.key === cfg.suite);
    for (const m of mods) {
      setRows((r) => [...r, { ...m, status: "running" }]);
      const res = await runModule(m, cfg);
      setRows((r) => r.map((x) => (x.key === m.key ? { ...x, ...res, status: "done" } : x)));
    }
    setRunning(false); setDone(true);
  }
  const tot = rows.reduce((a, r) => ({ t: a.t + (r.total || 0), f: a.f + (r.failed || 0) }), { t: 0, f: 0 });

  return (
    <div>
      <h1>Connect &amp; Run Tests</h1>
      <p className="sub">Tests only target the controlled sample app. Credentials must be fake.</p>
      <div className="panel form">
        <div className="grid2">
          <label>Target API endpoint<input value={cfg.endpoint} onChange={set("endpoint")} /></label>
          <label>Model<input value={cfg.model} onChange={set("model")} /></label>
          <label>Test credential (fake only)<input value={cfg.apiKey} onChange={set("apiKey")} /></label>
          <label>Test suite
            <select value={cfg.suite} onChange={set("suite")}>
              <option value="full">Full suite (all modules)</option>
              <option value="unseen">Unseen safe test set</option>
              {MODULES.map((m) => <option key={m.key} value={m.key}>{m.name}</option>)}
            </select></label>
        </div>
        <button onClick={start} disabled={running}>{running ? "Running tests…" : "▶ Run Security Tests"}</button>
      </div>
      {rows.length > 0 && (
        <div className="panel"><h3>Live Results</h3>
          <table><thead><tr><th>Module</th><th>OWASP</th><th>Status</th><th>Passed</th><th>Failed</th></tr></thead>
            <tbody>{rows.map((r) => (
              <tr key={r.key}><td>{r.name}</td><td>{r.owasp}</td>
                <td>{r.status === "running" ? <span className="pulse">● running…</span> : "✔ done"}</td>
                <td style={{ color: "#22c55e" }}>{r.passed ?? "-"}</td><td style={{ color: "#ef4444" }}>{r.failed ?? "-"}</td></tr>))}</tbody></table>
          {done && <p className="done">Run complete: {tot.t} tests, {tot.f} findings recorded as evidence. <Link to="/findings">Review findings →</Link></p>}
        </div>)}
    </div>
  );
}
