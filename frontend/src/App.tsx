import { useQuery } from "@tanstack/react-query";
import { FormEvent, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Logo } from "./components/Logo";
import { Shell } from "./layouts/Shell";
import { AIPage, AnalysisLab, AuditPage, EvidencePage, IncidentsPage, IntegrityPage, IntelligencePage, InvestigationIndex, InvestigationPage, ReportsPage, SandboxPage, SettingsPage, SupplyPage, ValidationPage } from "./pages/Workspaces";
import { CommandCentre } from "./pages/CommandCentre";
import { ApiError, api } from "./services/api";
import { healthLabel } from "./utilities/format";

type Me = { username: string; role: string };
type Health = { status: string; recovery_blocked?: boolean; ready_for_analysis?: boolean };

export function App() {
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/api/auth/me"), retry: false });
  const health = useQuery({
    queryKey: ["health"],
    queryFn: () => api<Health>("/api/health"),
    refetchInterval: 10000,
    retry: false,
  });
  if (me.isLoading) return <div className="grid min-h-full place-items-center text-muted">Connecting to Aegis Security…</div>;
  if (me.isError) return <Login onSuccess={() => me.refetch()} />;
  const reachable = health.isError ? false : health.isLoading ? true : Boolean(health.data);
  const statusLabel = health.isLoading ? "CHECKING" : healthLabel(health.data?.status, reachable);
  return (
    <Shell username={me.data!.username} statusLabel={statusLabel}>
      <Routes>
        <Route path="/" element={<CommandCentre />} />
        <Route path="/analysis" element={<AnalysisLab />} />
        <Route path="/investigations" element={<InvestigationIndex />} />
        <Route path="/investigations/:id" element={<InvestigationPage />} />
        <Route path="/integrity" element={<IntegrityPage />} />
        <Route path="/sandbox" element={<SandboxPage />} />
        <Route path="/evidence" element={<EvidencePage />} />
        <Route path="/intelligence" element={<IntelligencePage />} />
        <Route path="/supply" element={<SupplyPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/ai" element={<AIPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route path="/validation" element={<ValidationPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Shell>
  );
}

function Login({ onSuccess }: { onSuccess: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  async function submit(event: FormEvent) {
    event.preventDefault();
    try {
      await api("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) });
      onSuccess();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign-in failed");
    }
  }
  return (
    <div className="grid min-h-full place-items-center bg-ink px-4">
      <form onSubmit={submit} className="w-full max-w-md rounded-2xl border border-line bg-console p-8 shadow-console">
        <Logo />
        <p className="mt-6 text-sm text-muted">Detect. Analyse. Understand. Defend.</p>
        <label className="mt-6 block text-xs tracking-[0.14em] text-faint">USERNAME<input value={username} onChange={(event) => setUsername(event.target.value)} className="mt-2 w-full rounded-lg border border-line bg-ink px-3 py-2 text-sm tracking-normal text-white" /></label>
        <label className="mt-4 block text-xs tracking-[0.14em] text-faint">PASSWORD<input type="password" value={password} onChange={(event) => setPassword(event.target.value)} className="mt-2 w-full rounded-lg border border-line bg-ink px-3 py-2 text-sm tracking-normal text-white" /></label>
        {error && <p className="mt-3 text-sm text-critical">{error}</p>}
        <button className="mt-6 w-full rounded-lg bg-teal py-2 text-sm font-medium text-ink">Sign in</button>
        <p className="mt-4 text-xs text-faint">The first administrator is created from the admin password in the local .env file. There is no built-in default password.</p>
      </form>
    </div>
  );
}
