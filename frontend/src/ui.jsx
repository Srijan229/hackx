export const SEV = { Critical: "#ef4444", High: "#f97316", Medium: "#eab308", Low: "#22c55e" };
export const Badge = ({ s }) => <span className="badge" style={{ background: SEV[s] }}>{s}</span>;
export const Status = ({ s }) => <span className={`status ${s.replace(/\s/g, "")}`}>{s}</span>;
