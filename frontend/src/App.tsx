import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth/AuthContext";
import { Layout } from "./components/Layout";
import { Loading } from "./components/ui";
import { AlertsPage } from "./pages/Alerts";
import { AlertSettingsPage } from "./pages/AlertSettings";
import { AuditPage } from "./pages/Audit";
import { DatabasesPage } from "./pages/Databases";
import { DataRetentionPage } from "./pages/DataRetention";
import { EventDetailPage } from "./pages/EventDetail";
import { EventsPage } from "./pages/Events";
import { LoginPage } from "./pages/Login";
import { OverviewPage } from "./pages/Overview";

function Protected({ children }: { children: JSX.Element }) {
  const { user, loading } = useAuth();
  if (loading) {
    return <div style={{ padding: 40 }}><Loading /></div>;
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return children;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/" element={<Protected><Layout /></Protected>}>
        <Route index element={<Navigate to="/overview" replace />} />
        <Route path="overview" element={<OverviewPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="events/:id" element={<EventDetailPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="databases" element={<DatabasesPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="settings/alerts" element={<AlertSettingsPage />} />
        <Route path="settings/data-retention" element={<DataRetentionPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/overview" replace />} />
    </Routes>
  );
}
