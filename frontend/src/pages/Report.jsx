import { useEffect, useState } from "react";
import { getFindings, OWASP } from "../api";
import { Badge } from "../ui";

export default function Report() {
  const [fs, setFs] = useState([]);
  useEffect(() => { getFindings().then(setFs); }, []);
  const items = fs.filter((f) => f.result === "FAIL" && f.status !== "Dismissed");
  const count = (s) => items.filter((f) => f.severity === s).length;
  return (
    <div className="report">
      <div className="no-print"><button onClick={() => window.print()}>⬇ Export as PDF</button></div>
      <h1>PromptShield AI: Vulnerability Report</h1>
      <p className="sub">Generated {new Date().toLocaleString()} · Target: sample vulnerable RAG app (simulated data)</p>
      <div className="panel"><h3>Executive Summary</h3>
        <p>{items.length} confirmed or pending findings: {count("Critical")} Critical, {count("High")} High, {count("Medium")} Medium, {count("Low")} Low. Findings are mapped to OWASP GenAI risk categories and include evidence and mitigations.</p></div>
      {items.map((f) => (
        <div key={f.id} className="panel"><h3>{f.id}: {f.title} <Badge s={f.severity} /></h3>
          <p><b>OWASP:</b> {f.owasp}: {OWASP[f.owasp]} · <b>Review:</b> {f.status}</p>
          <p>{f.explanation}</p><pre>Prompt: {f.prompt}{"\n"}Response: {f.response}</pre>
          <p><b>Mitigation:</b> {f.mitigation}</p></div>))}
    </div>
  );
}
