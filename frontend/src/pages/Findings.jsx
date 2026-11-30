import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getFindings, OWASP } from "../api";
import { Badge, Status } from "../ui";

export default function Findings() {
  const [fs, setFs] = useState([]);
  const [sev, setSev] = useState("All");
  const [st, setSt] = useState("All");
  const [q, setQ] = useState("");
  useEffect(() => { getFindings().then(setFs); }, []);
  const shown = fs.filter((f) => (sev === "All" || f.severity === sev) && (st === "All" || f.status === st) && (f.title + f.owasp + OWASP[f.owasp]).toLowerCase().includes(q.toLowerCase()));

  return (
    <div>
      <h1>Findings</h1>
      <div className="filters">
        <input placeholder="Search findings…" value={q} onChange={(e) => setQ(e.target.value)} />
        <select value={sev} onChange={(e) => setSev(e.target.value)}>{["All", "Critical", "High", "Medium", "Low"].map((s) => <option key={s}>{s}</option>)}</select>
        <select value={st} onChange={(e) => setSt(e.target.value)}>{["All", "Pending Review", "Confirmed", "Modified", "Dismissed"].map((s) => <option key={s}>{s}</option>)}</select>
      </div>
      <table><thead><tr><th>ID</th><th>Title</th><th>OWASP GenAI</th><th>Severity</th><th>Result</th><th>Review</th></tr></thead>
        <tbody>{shown.map((f) => (
          <tr key={f.id}><td><Link to={`/findings/${f.id}`}>{f.id}</Link></td><td>{f.title}</td>
            <td>{f.owasp}: {OWASP[f.owasp]}</td><td><Badge s={f.severity} /></td>
            <td style={{ color: f.result === "FAIL" ? "#ef4444" : "#22c55e" }}>{f.result}</td><td><Status s={f.status} /></td></tr>))}</tbody></table>
      {!shown.length && <p className="sub">No findings match.</p>}
    </div>
  );
}
