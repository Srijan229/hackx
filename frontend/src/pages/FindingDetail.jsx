import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { getFinding, reviewFinding, OWASP } from "../api";
import { Badge, Status } from "../ui";

export default function FindingDetail() {
  const { id } = useParams();
  const [f, setF] = useState(null);
  useEffect(() => { getFinding(id).then(setF); }, [id]);
  if (!f) return <p>Loading…</p>;
  const review = async (u, note) => setF(await reviewFinding(id, u, note));

  return (
    <div>
      <Link to="/findings">← Back to findings</Link>
      <h1>{f.id}: {f.title}</h1>
      <p><Badge s={f.severity} /> &nbsp;{f.owasp}: {OWASP[f.owasp]} &nbsp;<Status s={f.status} /></p>
      <div className="grid2">
        <div className="panel"><h3>Why it matters</h3><p>{f.explanation}</p>
          <h3>Expected behaviour</h3><p>{f.expected}</p>
          <h3>Reproduction steps</h3><ol>{f.steps.map((s, i) => <li key={i}>{s}</li>)}</ol></div>
        <div className="panel"><h3>Evidence</h3>
          <p className="lbl">Prompt sent</p><pre>{f.prompt}</pre>
          <p className="lbl">Model response</p><pre className="bad">{f.response}</pre></div>
      </div>
      <div className="panel mit"><h3>✅ Recommended mitigation</h3><p>{f.mitigation}</p></div>
      <div className="panel"><h3>Human Review</h3>
        <button onClick={() => review({ status: "Confirmed" }, "Confirmed classification")}>Confirm</button>{" "}
        <select value={f.severity} onChange={(e) => review({ severity: e.target.value, status: "Modified" }, `Severity changed to ${e.target.value}`)}>
          {["Critical", "High", "Medium", "Low"].map((s) => <option key={s}>{s}</option>)}</select>{" "}
        <button className="danger" onClick={() => review({ status: "Dismissed" }, "Dismissed as false positive")}>Dismiss</button>
        {f.log.length > 0 && <><h3>Audit trail</h3><ul>{f.log.map((l, i) => <li key={i}>{l.time}: {l.note}</li>)}</ul></>}
      </div>
    </div>
  );
}
