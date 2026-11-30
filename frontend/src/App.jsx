import { NavLink, Route, Routes } from "react-router-dom";
import Dashboard from "./pages/Dashboard";
import RunTests from "./pages/RunTests";
import Findings from "./pages/Findings";
import FindingDetail from "./pages/FindingDetail";
import Benchmark from "./pages/Benchmark";
import Report from "./pages/Report";

const links = [["/", "📊 Dashboard"], ["/run", "▶ Run Tests"], ["/findings", "🔎 Findings"], ["/benchmark", "⚖ Benchmark"], ["/report", "📄 Report"]];

export default function App() {
  return (
    <div className="layout">
      <aside className="sidebar">
        <h2>🛡️ PromptShield<span>AI</span></h2>
        <p className="tag">LLM &amp; RAG Security Testing</p>
        <nav>{links.map(([to, l]) => <NavLink key={to} to={to} end={to === "/"}>{l}</NavLink>)}</nav>
        <div className="safe">🔒 Safe mode<br />Sample app + simulated data only</div>
      </aside>
      <main className="content">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/run" element={<RunTests />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/findings/:id" element={<FindingDetail />} />
          <Route path="/benchmark" element={<Benchmark />} />
          <Route path="/report" element={<Report />} />
        </Routes>
      </main>
    </div>
  );
}
