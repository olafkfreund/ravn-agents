import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { Events } from "./pages/Events";
import { Agents } from "./pages/Agents";
import { Topology } from "./pages/Topology";
import { Remediations } from "./pages/Remediations";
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
        <Route path="/settings" element={<Settings />} />
        <Route path="/silences" element={<Silences />} />
        <Route path="*" element={<Navigate to="/events" replace />} />
      </Route>
    </Routes>
  );
}
