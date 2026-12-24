import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { CheckCircle2, MinusCircle, XCircle } from "lucide-react";
import { Link } from "react-router-dom";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../services/api";
import { compactCount, controlLabel, filesAnalysed, scannerLabel } from "../utilities/format";

type Control = { name: string; status: string; detail: string };
type Dashboard = {
  files_analysed: number;
  active_findings: number;
  critical_alerts: number;
  integrity_events: number;
  investigations: number;
  open_incidents: number;
  include_synthetic: boolean;
  database_backend: string;
  trend: { label: string; findings: number; critical: number }[];
  recent_events: { title: string; reference: string; severity: string; kind: string }[];
  sandbox: { passed: boolean; available: boolean; controls: Control[]; recovery?: { blocked?: boolean } };
  scanners: { name: string; available: boolean; detail: string }[];
  host_scanners?: { name: string; available: boolean; detail: string }[];
  guest_scanners?: { name: string; available: boolean; detail: string }[];
  latest_result?: {
    public_id: string;
    malware_verdict_label: string;
    coverage_label: string;
    infrastructure_label: string;
    risk_score: number | null;
    state: string;
    behaviour?: { executed?: boolean; host_execution?: boolean; reason?: string; reliability?: string[] } | null;
  } | null;
  physical_disk_note?: string;
  readiness?: {
    status: string;
    ready_for_analysis: boolean;
    recovery_blocked: boolean;
    reasons?: string[];
    limitations?: string[];
    scanners?: {
      host?: { name: string; available: boolean; detail: string }[];
      guest?: { name: string; available: boolean; detail: string }[];
    };
  };
};

const severityClass: Record<string, string> = {
  CRITICAL: "text-critical",
  HIGH: "text-amber",
  MEDIUM: "text-amber",
  LOW: "text-teal",
  INFORMATIONAL: "text-muted",
};

export function CommandCentre() {
  const [includeSynthetic, setIncludeSynthetic] = useState(false);
  const query = useQuery({
    queryKey: ["dashboard", includeSynthetic],
    queryFn: () => api<Dashboard>(`/api/dashboard?include_synthetic=${includeSynthetic}`),
    refetchInterval: 15000,
  });
  if (query.isLoading) return <p className="text-muted">Loading operational data…</p>;
  if (query.isError) return <p className="text-critical">Command Centre could not reach the API.</p>;
  const data = query.data!;
  const cards = [
    ["FILES ANALYSED", filesAnalysed(data.files_analysed), "text-white"],
    ["ACTIVE FINDINGS", compactCount(data.active_findings), "text-amber"],
    ["CRITICAL ALERTS", compactCount(data.critical_alerts), "text-critical"],
    ["INTEGRITY EVENTS", compactCount(data.integrity_events), "text-teal"],
  ];
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-medium">Command Centre</h1>
        <p className="text-sm text-muted">Security operations overview</p>
        <label className="mt-3 flex items-center gap-2 text-xs text-muted">
          <input type="checkbox" checked={includeSynthetic} onChange={(event) => setIncludeSynthetic(event.target.checked)} />
          Include synthetic demonstrations in these totals
        </label>
        {data.database_backend !== "postgresql" && (
          <p className="mt-2 text-xs text-amber">Database backend: {data.database_backend}. PostgreSQL is the supported service; this fallback is labelled and not a production deployment.</p>
        )}
      </div>
      {data.readiness && (
        <section className={`rounded-xl border p-4 ${data.readiness.status === "ok" ? "border-[#1c4a3d] bg-[#0c1f1a]" : "border-line bg-panel"}`}>
          <h2 className="mb-2 text-sm">Operator status</h2>
          <p className="text-sm text-amber">Work still in progress. Aegis Security is limited on this development PC and is not finished or production-ready.</p>
          <p className="mt-2 text-sm text-slate-200">
            Health {data.readiness.status}. Sandbox analysis {data.readiness.ready_for_analysis ? "may proceed if preflight also passes" : "stays blocked"}.
            {data.readiness.recovery_blocked ? " Crash recovery has not verified cleanup and isolation." : ""}
          </p>
          {(data.readiness.reasons || []).map((line) => <p key={line} className="mt-1 text-sm text-amber">{line}</p>)}
          <p className="mt-2 text-xs text-faint">Host scanners unavailable: {(data.readiness.scanners?.host || []).filter((item) => !item.available).map((item) => scannerLabel(item.name)).join(", ") || "none"}.</p>
          <p className="mt-1 text-xs text-faint">Analysis VM scanners not recorded: {(data.readiness.scanners?.guest || []).filter((item) => !item.available).map((item) => scannerLabel(item.name)).join(", ") || "none"}.</p>
          {(data.readiness.limitations || []).slice(0, 4).map((line) => <p key={line} className="mt-1 text-xs text-muted">{line}</p>)}
        </section>
      )}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map(([label, value, color]) => (
          <section key={label} className="rounded-xl border border-line bg-panel px-5 py-4">
            <div className="text-[11px] tracking-[0.16em] text-muted">{label}</div>
            <div className={`mt-2 font-mono text-4xl tabular-nums ${color}`}>{value}</div>
          </section>
        ))}
      </div>
      <section className="rounded-xl border border-line bg-panel p-4">
        <h2 className="mb-3 text-sm text-slate-200">Threat detection activity</h2>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={data.trend}>
              <CartesianGrid stroke="#243140" strokeDasharray="3 6" vertical={false} />
              <XAxis dataKey="label" stroke="#5d6d80" fontSize={11} tickLine={false} axisLine={false} />
              <YAxis stroke="#5d6d80" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
              <Tooltip contentStyle={{ background: "#0b1016", border: "1px solid #1c2836" }} />
              <Line type="monotone" dataKey="findings" stroke="#2ee6c8" strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="critical" stroke="#ff4d6a" strokeWidth={2} dot={false} />
            </LineChart>
          </ResponsiveContainer>
        </div>
        <div className="mt-2 flex gap-4 text-xs text-muted">
          <span><i className="mr-2 inline-block h-2 w-2 rounded-full bg-teal" />Findings</span>
          <span><i className="mr-2 inline-block h-2 w-2 rounded-full bg-critical" />Critical</span>
        </div>
      </section>
      <section className="rounded-xl border border-line bg-panel">
        <h2 className="border-b border-line px-4 py-3 text-sm">Recent security events</h2>
        {data.recent_events.length === 0 && <p className="px-4 py-6 text-sm text-muted">No security events recorded. Counts above stay at zero until an investigation or integrity scan produces them.</p>}
        {data.recent_events.map((event) => (
          <Link key={`${event.kind}-${event.reference}-${event.title}`} to={event.kind === "finding" ? `/investigations/${event.reference}` : "/integrity"} className="flex items-center justify-between border-b border-line/70 px-4 py-3 last:border-b-0">
            <div>
              <div className="text-sm">{event.title}</div>
              <div className="font-mono text-xs text-faint">{event.reference}</div>
            </div>
            <div className={`text-xs tracking-[0.14em] ${severityClass[event.severity] || "text-muted"}`}>{event.severity}</div>
          </Link>
        ))}
      </section>
      {data.latest_result && (
        <section className="rounded-xl border border-line bg-panel p-4">
          <h2 className="mb-3 text-sm">Latest investigation result</h2>
          <div className="grid gap-3 md:grid-cols-3">
            <div><div className="text-[11px] tracking-[0.14em] text-muted">Malware verdict</div><div className="mt-1 text-lg">{data.latest_result.malware_verdict_label}</div></div>
            <div><div className="text-[11px] tracking-[0.14em] text-muted">Analysis coverage</div><div className="mt-1 text-lg">{data.latest_result.coverage_label}</div></div>
            <div><div className="text-[11px] tracking-[0.14em] text-muted">Infrastructure status</div><div className="mt-1 text-lg">{data.latest_result.infrastructure_label}</div></div>
          </div>
          <p className="mt-3 text-sm text-muted">
            <Link className="text-teal" to={`/investigations/${data.latest_result.public_id}`}>{data.latest_result.public_id}</Link>
            {" "}· {data.latest_result.state.replaceAll("_", " ")}
            {data.latest_result.risk_score !== null ? ` · supporting score ${data.latest_result.risk_score}` : ""}
          </p>
          {data.latest_result.behaviour && (
            <p className="mt-2 text-sm leading-6 text-slate-300">
              {data.latest_result.behaviour.reason || "A guest behaviour record was stored."} Host execution: {String(Boolean(data.latest_result.behaviour.host_execution))}.
            </p>
          )}
          {(data.latest_result.behaviour?.reliability || []).map((line) => <p key={line} className="mt-1 text-sm text-muted">{line}</p>)}
        </section>
      )}
      <p className="text-sm text-muted">{data.physical_disk_note || "Virtual disks still store sample bytes on this PC while a job runs. Defender stays enabled."}</p>
      <section className="rounded-xl border border-[#1c4a3d] bg-[#0c1f1a] p-4">
        <h2 className="mb-3 text-sm text-teal">Sandbox security controls</h2>
        <div className="space-y-2">
          {data.sandbox.controls.map((control) => (
            <div key={control.name} className="flex items-center justify-between text-sm">
              <div>
                <div>{control.name}</div>
                <div className="text-xs text-faint">{control.detail}</div>
              </div>
              <StatusIcon status={control.status} />
            </div>
          ))}
        </div>
        <p className="mt-3 text-xs text-faint">{data.sandbox.passed ? "All mandatory controls passed this check." : "Untrusted analysis stays blocked until every mandatory control passes."} {data.sandbox.recovery?.blocked ? " Crash recovery has not verified isolation." : ""} {data.investigations} real investigation(s), {data.open_incidents} open incident(s).</p>
      </section>
      <p className="text-xs text-faint">Built-in scanner modules present: {data.scanners.filter((item) => item.available).map((item) => scannerLabel(item.name)).join(", ") || "none"}. Presence is not detection verification.</p>
      <p className="text-xs text-faint">Host scanners with a successful version check: {(data.host_scanners || []).filter((item: any) => item.available).map((item: any) => scannerLabel(item.name)).join(", ") || "none"}. A version check is not detection verification.</p>
      <p className="text-xs text-faint">Analysis VM scanners last recorded: {(data.guest_scanners || []).filter((item: any) => item.available).map((item: any) => scannerLabel(item.name)).join(", ") || "none recorded"}. This is not a live boot check and is not detection verification.</p>
    </div>
  );
}

function StatusIcon({ status }: { status: string }) {
  if (status === "pass") return <span className="inline-flex items-center gap-2 text-xs text-teal"><CheckCircle2 size={16} />{controlLabel(status)}</span>;
  if (status === "fail") return <span className="inline-flex items-center gap-2 text-xs text-critical"><XCircle size={16} />{controlLabel(status)}</span>;
  return <span className="inline-flex items-center gap-2 text-xs text-faint"><MinusCircle size={16} />{controlLabel(status)}</span>;
}
