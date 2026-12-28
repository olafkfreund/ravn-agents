import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { Events } from "./pages/Events";
import { Agents } from "./pages/Agents";
import { Topology } from "./pages/Topology";
import { Remediations } from "./pages/Remediations";
import { RemediationRecord } from "./pages/RemediationRecord";
import { Knowledge } from "./pages/Knowledge";
import { PromotionSuggestions } from "./pages/PromotionSuggestions";
import { Outcomes } from "./pages/Outcomes";
import { HostTimeline } from "./pages/HostTimeline";
import { Incidents } from "./pages/Incidents";
import { Settings } from "./pages/Settings";
import { Silences } from "./pages/Silences";

export function App() {
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Navigate to="/events" replace />} />
        <Route path="/events" element={<Events />} />
        <Route path="/agents" element={<Agents />} />
        <Route path="/topology" element={<Topology />} />
        <Route path="/incidents" element={<Incidents />} />
        <Route path="/remediations" element={<Remediations />} />
        <Route path="/remediations/:id" element={<RemediationRecord />} />
        <Route path="/knowledge" element={<Knowledge />} />
        <Route path="/knowledge/:id" element={<Knowledge />} />
        <Route path="/remediations/promotion-suggestions" element={<PromotionSuggestions />} />
        <Route path="/remediations/outcomes" element={<Outcomes />} />
        <Route path="/hosts/timeline" element={<HostTimeline />} />
        <Route path="/settings" element={<Settings />} />
        <Route path="/silences" element={<Silences />} />
        <Route path="*" element={<Navigate to="/events" replace />} />
      </Route>
    </Routes>
  );
}
