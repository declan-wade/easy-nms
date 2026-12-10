import { Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "@/lib/auth";
import { useLiveUpdates } from "@/lib/live";
import { Layout } from "@/components/Layout";
import { Setup, Login } from "@/pages/Auth";
import { Dashboard } from "@/pages/Dashboard";
import { Devices } from "@/pages/Devices";
import { DevicePage } from "@/pages/DevicePage";
import { InterfacePage } from "@/pages/InterfacePage";
import { Alerts } from "@/pages/Alerts";
import { Events } from "@/pages/Events";
import { Logs } from "@/pages/Logs";
import { Discovery } from "@/pages/Discovery";
import { Settings } from "@/pages/Settings";

function Gate() {
  const { loading, needsSetup, user } = useAuth();
  useLiveUpdates(!!user);
  if (loading) return <div className="flex h-screen items-center justify-center text-sm text-zinc-500">Loading...</div>;
  if (needsSetup) return <Setup />;
  if (!user) return <Login />;
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/devices" element={<Devices />} />
        <Route path="/devices/:id" element={<DevicePage />} />
        <Route path="/interfaces/:id" element={<InterfacePage />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/events" element={<Events />} />
        <Route path="/logs" element={<Logs />} />
        <Route path="/discovery" element={<Discovery />} />
        <Route path="/settings/*" element={<Settings />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <Gate />
    </AuthProvider>
  );
}
