import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormEvent, ReactNode, useState } from "react";
import { Link, Navigate, useParams, useSearchParams } from "react-router-dom";
import { ApiError, api } from "../services/api";
import { coveragePlain, findingPlace, scannerLabel, scorePlain, topFindings, verdictPlain } from "../utilities/format";

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-panel p-4">
      <h2 className="mb-3 text-sm text-slate-200">{title}</h2>
      {children}
    </section>
  );
}

function useGet<T>(key: string | string[], path: string, refetchInterval?: number | false | ((query: any) => number | false)) {
  return useQuery({
    queryKey: Array.isArray(key) ? key : [key],
    queryFn: () => api<T>(path),
    refetchInterval,
  });
}

export function AnalysisLab() {
  const client = useQueryClient();
  const [uploadMessage, setUploadMessage] = useState<{ id: string; text: string } | null>(null);
  const [uploadError, setUploadError] = useState("");
  const [fixtureMessage, setFixtureMessage] = useState("");
  const [fixtureState, setFixtureState] = useState("");
  const [urlMessage, setUrlMessage] = useState<{ id: string; text: string } | null>(null);
  const [urlError, setUrlError] = useState("");
  const [fresh, setFresh] = useState(false);
  const scanners = useGet<any>("scanners", "/api/scanners");
  const fixtures = useGet<any>("fixtures", "/api/investigations/fixtures");
  const health = useGet<any>("health", "/api/health", 10000);
  const synthetic = useMutation({
    mutationFn: () => api<any>("/api/investigations/synthetic", { method: "POST" }),
    onSuccess: (data) => {
      setFixtureMessage(data.public_id);
      setFixtureState(data.reused ? "This practice file was already submitted." : `${String(data.state || "").replaceAll("_", " ")}. ${data.block_reason || ""}`.trim());
      client.invalidateQueries();
    },
    onError: (error: Error) => setFixtureMessage(error.message),
  });
  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const input = event.currentTarget.elements.namedItem("file") as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    const body = new FormData();
    body.set("file", file);
    setUploadError("");
    try {
      const result = await api<any>(`/api/investigations/upload?fresh=${fresh ? "true" : "false"}`, { method: "POST", body });
      const text = result.reused
        ? "This file was already submitted. Tick Request fresh analysis to scan it again after a scanner or signature update."
        : `${result.state.replaceAll("_", " ")}. ${result.block_reason || ""}`.trim();
      setUploadMessage({ id: result.public_id, text });
      client.invalidateQueries();
    } catch (error) {
      setUploadMessage(null);
      setUploadError(error instanceof Error ? error.message : "Upload failed");
    }
  }
  return (
    <div className="space-y-4">
      <section className="space-y-4 rounded-xl border border-line bg-panel p-5">
        <h1 className="text-2xl">Start here</h1>
        <p className="text-base leading-7 text-slate-100">Run the practice scan. It sends the approved practice file into the offline analysis VM. The Windows host does not execute it.</p>
        <button className="rounded-lg bg-teal px-4 py-2 text-sm font-medium text-ink" disabled={synthetic.isPending} onClick={() => synthetic.mutate()}>
          {synthetic.isPending ? "Running the practice scan…" : "Run the practice scan"}
        </button>
        {fixtureMessage && (
          <p className="text-sm text-slate-200">
            Practice scan {fixtureState || "queued"}. <Link className="text-teal" to={`/investigations/${fixtureMessage}`}>Open {fixtureMessage}</Link>
          </p>
        )}
        <p className="text-sm leading-6 text-muted">Unknown files and public web addresses are refused. A finished scan does not mean a file is safe.</p>
      </section>
      <details className="rounded-xl border border-line bg-panel p-4">
        <summary className="cursor-pointer text-sm text-slate-200">Scan an approved file</summary>
        <div className="mt-3">
          <form onSubmit={onSubmit} className="flex flex-wrap items-center gap-3">
            <input name="file" type="file" className="text-sm" />
            <button className="rounded-lg border border-teal px-3 py-2 text-sm text-teal">Submit</button>
          </form>
          <label className="mt-3 flex items-center gap-2 text-sm text-muted">
            <input type="checkbox" checked={fresh} onChange={(event) => setFresh(event.target.checked)} />
            Request fresh analysis
          </label>
          <p className="mt-3 text-sm text-muted">Only these approved files are accepted: demo-fixture.py, quiet-negative.py, gitleaks-canary.py, and inspect-mismatch.txt. Any other file is rejected. Repeating the same file returns the existing investigation unless a fresh analysis is requested.</p>
          {health.data && (
            <p className={`mt-2 text-sm ${health.data.ready_for_analysis ? "text-muted" : "text-amber"}`}>
              Operator health {health.data.status}. Sandbox analysis {health.data.ready_for_analysis ? "may proceed if isolation preflight also passes" : "stays blocked until recovery and isolation are verified"}.
              {health.data.recovery_blocked ? ` ${health.data.recovery?.reason || "Crash recovery has not verified isolation."}` : ""}
            </p>
          )}
          {uploadMessage && (
            <p className="mt-3 text-sm text-slate-200">
              <Link className="text-teal" to={`/investigations/${uploadMessage.id}`}>{uploadMessage.id}</Link> {uploadMessage.text}
            </p>
          )}
          {uploadError && <p className="mt-3 text-sm text-critical">{uploadError}</p>}
        </div>
      </details>
      <details className="rounded-xl border border-line bg-panel p-4">
        <summary className="cursor-pointer text-sm text-slate-200">Check the localhost fixture address</summary>
        <div className="mt-3">
          <form
            onSubmit={async (event) => {
              event.preventDefault();
              const input = event.currentTarget.elements.namedItem("url") as HTMLInputElement;
              setUrlError("");
              try {
                const result = await api<any>(`/api/investigations/url?fresh=${fresh ? "true" : "false"}`, { method: "POST", body: JSON.stringify({ url: input.value }) });
                setUrlMessage({ id: result.public_id, text: `${result.state.replaceAll("_", " ")}. ${result.block_reason || ""}`.trim() });
                client.invalidateQueries();
              } catch (error) {
                setUrlMessage(null);
                setUrlError(error instanceof Error ? error.message : "URL intake failed");
              }
            }}
            className="space-y-3"
          >
            <input name="url" defaultValue={fixtures.data?.fixture_url || "http://127.0.0.1:8765/demo-fixture.py"} className="w-full rounded-lg border border-line bg-ink px-3 py-2 text-sm" />
            <button className="rounded-lg border border-teal px-3 py-2 text-sm text-teal">Fetch localhost fixture</button>
          </form>
          <p className="mt-3 text-sm text-muted">Only {fixtures.data?.fixture_url || "the localhost fixture URL"} is accepted. Public URLs are rejected without a download.</p>
          {urlMessage && (
            <p className="mt-3 text-sm text-slate-200">
              <Link className="text-teal" to={`/investigations/${urlMessage.id}`}>{urlMessage.id}</Link> {urlMessage.text}
            </p>
          )}
          {urlError && <p className="mt-3 text-sm text-critical">{urlError}</p>}
        </div>
      </details>
      <details className="rounded-xl border border-line bg-panel p-4">
        <summary className="cursor-pointer text-sm text-slate-200">Scanner availability</summary>
        <div className="mt-3">
          <ScannerList data={scanners.data} />
        </div>
      </details>
    </div>
  );
}

function ScannerList({ data }: { data: any }) {
  if (!data) return <p className="text-sm text-muted">Checking scanners…</p>;
  const host = data.host || data.optional || [];
  const guest = data.guest || [];
  return (
    <div className="space-y-4 text-sm">
      <p className="text-muted">{data.note || "Host health is this PC. Guest health is the last recorded analysis VM coverage."}</p>
      <div>
        <h3 className="mb-2 text-slate-200">Built-in scanners</h3>
        <ul className="space-y-1">
          {(data.builtin || []).map((item: any) => (
            <li key={item.name} className="flex justify-between gap-4">
              <span>{scannerLabel(item.name)}</span>
              <span className={item.available ? "text-teal" : "text-faint"}>{item.available ? `${item.version || "present"} · not detection verification` : item.detail}</span>
            </li>
          ))}
        </ul>
      </div>
      <div>
        <h3 className="mb-2 text-slate-200">Host scanners</h3>
        <ul className="space-y-1">
          {host.filter((item: any) => !item.available).map((item: any) => (
            <li key={`host-${item.name}`} className="flex justify-between gap-4">
              <span>{scannerLabel(item.name)}</span>
              <span className="text-faint">Not installed on this PC. Scans use the analysis VM.</span>
            </li>
          ))}
        </ul>
      </div>
      <div>
        <h3 className="mb-2 text-slate-200">Analysis VM scanners</h3>
        <ul className="space-y-1">
          {guest.map((item: any) => (
            <li key={`guest-${item.name}`} className="flex justify-between gap-4">
              <span>{scannerLabel(item.name)}</span>
              <span className={item.available ? "text-teal" : "text-faint"}>{item.available ? `Working in the analysis VM. Version ${item.version || "recorded"}. A version is not proof of a detection.` : `Unavailable. ${item.detail}`}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}

function scannerSentence(row: any): string {
  const name = scannerLabel(row.name);
  const count = Number(row.finding_count || 0);
  if (row.status === "unavailable") return `${name} did not run because it is not available.`;
  if (row.status === "skipped") return `${name} skipped this sample${row.error ? `: ${row.error}` : "."}`;
  if (row.status === "timed_out") return `${name} timed out before it finished.`;
  if (row.status === "failed") return `${name} failed and did not finish.`;
  if (row.status !== "completed") return `${name} has not finished yet.`;
  if (row.detection && count) return `${name} finished and found ${count} ${count === 1 ? "match" : "matches"}.`;
  return `${name} finished and found no matches.`;
}

function verdictTone(value: string | null | undefined): string {
  if (value === "malicious") return "text-critical";
  if (value === "suspicious") return "text-amber";
  if (value === "no_threats_detected") return "text-teal";
  return "text-amber";
}

export function InvestigationPage() {
  const { id = "" } = useParams();
  const query = useGet<any>(["investigation", id], `/api/investigations/${id}`, (current) => {
    const item = current.state.data;
    if (!item) return 2000;
    const terminal = ["completed", "failed", "cancelled", "blocked_by_security_control"].includes(item.state);
    return item.result_ready || (terminal && item.coverage_ready) ? false : 2000;
  });
  const client = useQueryClient();
  if (query.isLoading) return <p className="text-muted">Loading investigation…</p>;
  if (query.isError) return <p className="text-critical">Investigation not available.</p>;
  const item = query.data;
  const waiting = !item.result_ready;
  const scannedName = item.evidence?.filename || item.title || "an unnamed file";
  const findings = topFindings(item.findings);
  return (
    <div className="space-y-4">
      <header>
        <p className="font-mono text-xs text-faint">{item.public_id}</p>
        <h1 className="text-2xl">{scannedName}</h1>
        <p className="text-sm text-muted">
          {item.origin === "synthetic" ? "Practice run" : "Submitted file"}
        </p>
        <p className="mt-2 text-sm"><Link className="text-teal" to="/investigations?all=1">All investigations</Link></p>
      </header>
      {item.block_reason && <p className="rounded-lg border border-critical/40 bg-critical/10 px-3 py-2 text-sm">{item.block_reason}</p>}
      <section className="space-y-3 rounded-xl border border-line bg-panel p-5">
        {waiting ? (
          <p className="text-base leading-7 text-slate-100">The scan of {scannedName} is still running. Wait until this page says the job finished.</p>
        ) : (
          <>
            <p className={`text-2xl leading-8 ${verdictTone(item.malware_verdict)}`}>{verdictPlain(item.malware_verdict, item.coverage_status)}</p>
            <p className="text-lg leading-7 text-slate-100">{scorePlain(item.risk_score)}</p>
            <p className="text-base leading-7 text-amber">{coveragePlain(item.coverage_status)}</p>
            <p className="text-sm leading-6 text-muted">A finished scan does not mean the file is safe. Click a finding to see the issue.</p>
          </>
        )}
      </section>
      {!waiting && (
        <section className="space-y-3 rounded-xl border border-line bg-panel p-5">
          <h2 className="text-lg text-white">What was found</h2>
          {findings.length === 0 && <p className="text-sm leading-6 text-muted">No findings were listed. That is not proof the file is safe.</p>}
          {findings.map((finding: any) => (
            <details key={finding.public_id} className="rounded-lg border border-line/70 bg-ink/40 p-3">
              <summary className="cursor-pointer">
                <span className="text-base text-slate-100">{finding.title}</span>
                <span className="mt-1 block text-sm text-muted">{findingPlace(finding.file, finding.line, scannedName)}</span>
              </summary>
              <div className="mt-3 space-y-2">
                <p className="text-sm leading-6 text-slate-200">{finding.description}</p>
                {finding.evidence && (
                  <p className="text-sm leading-6 text-slate-300">
                    In the file: <span className="font-mono text-teal">{finding.evidence}</span>
                  </p>
                )}
                {finding.impact && <p className="text-sm leading-6 text-slate-300">{finding.impact}</p>}
                {finding.remediation && <p className="text-sm leading-6 text-muted">What to do: {finding.remediation}</p>}
                <p className="text-xs text-faint">Found by {scannerLabel(finding.scanner)}. Priority {finding.severity}.</p>
                {finding.status !== "duplicate" && (
                  <button className="text-xs text-teal" onClick={async () => {
                    await api("/api/incidents", { method: "POST", body: JSON.stringify({ finding_id: finding.public_id, title: finding.title, severity: finding.severity, description: finding.description }) });
                    client.invalidateQueries();
                  }}>Create incident</button>
                )}
              </div>
            </details>
          ))}
        </section>
      )}
      {!waiting && (
        <>
          <p className="text-xs tracking-[0.14em] text-faint">MORE DETAIL</p>
          <SecondaryBlock title="The three result labels">
            <div className="grid gap-3 md:grid-cols-3">
              <ResultCard label="Malware verdict" value={item.malware_verdict_label || "Inconclusive"} detail={item.malware_verdict_detail || "The malware verdict is not available yet."} tone={verdictTone(item.malware_verdict)} />
              <ResultCard label="Analysis coverage" value={item.coverage_label || item.coverage_status} detail={coverageSentence(item)} tone={item.coverage_status === "complete" ? "text-teal" : "text-amber"} />
              <ResultCard label="Infrastructure status" value={item.infrastructure_label || "Unknown"} detail={item.infrastructure_detail || "Infrastructure status has not been recorded yet."} tone={item.infrastructure_status === "critical" ? "text-critical" : item.infrastructure_status === "healthy" ? "text-teal" : "text-muted"} />
            </div>
          </SecondaryBlock>
          <SecondaryBlock title="What the scanners did">
            {(item.scanner_summaries || []).length === 0 && <p className="text-sm text-muted">No scanner status was stored for this investigation.</p>}
            {(item.scanner_summaries || ((item.coverage_detail && item.coverage_detail.scanners) || []).map(scannerSentence)).map((line: string) => (
              <p key={line} className="mb-2 text-sm leading-6 text-slate-200">{line}</p>
            ))}
          </SecondaryBlock>
          <SecondaryBlock title="Why these findings matter">
            {(item.correlations || []).length === 0 && <p className="text-sm text-muted">No correlation rule matched.</p>}
            {(item.correlations || []).map((row: any) => <p key={row.rule_id} className="mb-2 text-sm leading-6">{row.explanation}</p>)}
          </SecondaryBlock>
          <SecondaryBlock title="Dynamic behaviour">
            {!item.behaviour && <p className="text-sm text-muted">No guest behaviour record was stored for this investigation.</p>}
            {item.behaviour && (
              <>
                <p className="text-sm leading-6 text-slate-200">{item.behaviour.reason}</p>
                <p className="mt-2 text-sm text-muted">Executed in guest: {String(Boolean(item.behaviour.executed))}. Host execution: {String(Boolean(item.behaviour.host_execution))}. Exit code: {item.behaviour.exit_code ?? "none"}. Timed out: {String(Boolean(item.behaviour.timed_out))}.</p>
                <p className="mt-2 text-sm text-muted">Child processes: {(item.behaviour.child_processes || []).length}. New files: {(item.behaviour.files_created || []).length}. Network sockets: {item.behaviour.network_sockets ?? 0}.</p>
                {(item.behaviour.reliability || []).map((line: string) => <p key={line} className="mt-2 text-sm leading-6 text-slate-300">{line}</p>)}
              </>
            )}
          </SecondaryBlock>
          <SecondaryBlock title="Supporting risk score">
            <p className="text-sm text-slate-300">{item.risk_score ?? "—"} · {item.risk_band || "not scored"}</p>
            <p className="mt-2 text-sm leading-6 text-slate-300">{item.risk_explanation || "No score has been produced."}</p>
          </SecondaryBlock>
          <SecondaryBlock title="Evidence">
            <p className="text-sm">{item.evidence?.filename || item.title}</p>
            <p className="mt-1 font-mono text-xs text-faint">{item.evidence?.sha256 || "Hash not recorded"}</p>
            <p className="mt-2 text-sm text-muted">{item.evidence_verified ? "Evidence hash verified." : "Evidence hash not verified."} {item.sandbox_restored === null ? "Sandbox restore was not used." : item.sandbox_restored ? "Snapshot restored." : "Snapshot was not restored."}</p>
            {(item.limitations || []).map((line: string) => <p key={line} className="mt-2 text-sm leading-6 text-slate-300">{line}</p>)}
          </SecondaryBlock>
          <SecondaryBlock title="Related techniques">
            <p className="mb-2 text-sm text-muted">Mapped from the local ATT&CK subset only. Aegis Security does not query MITRE or any external intelligence service.</p>
            {(item.attack || []).length === 0 && <p className="text-sm text-muted">No technique in the local dataset matched these findings or behaviour records.</p>}
            {(item.attack || []).map((row: any) => (
              <p key={row.technique_id} className="text-sm leading-6">
                {row.technique_id} {row.name}. Tactic: {row.tactic}. Confidence: {row.confidence}. Source: {(row.sources || ["finding"]).join(", ")}. {row.statement}
              </p>
            ))}
            {(item.attack_notes || []).map((note: string) => <p key={note} className="mt-2 text-sm leading-6 text-slate-300">{note}</p>)}
          </SecondaryBlock>
          <SecondaryBlock title="Local intelligence">
            <p className="text-sm leading-6 text-slate-300">{item.local_intel?.note || "Local intelligence matching has not been recorded."}</p>
            <p className="mt-2 text-sm text-muted">Library size: {item.local_intel?.library_size ?? 0}. Matches: {item.local_intel?.match_count ?? 0}. External lookup: {String(Boolean(item.local_intel?.external_lookup))}.</p>
            {(item.local_intel?.matches || []).map((row: any) => <p key={row.reference} className="mt-2 font-mono text-xs">{row.reference} · {row.source}</p>)}
          </SecondaryBlock>
          <SecondaryBlock title="Reports">
            <div className="flex flex-wrap gap-3 text-sm">
              {(item.reports || []).length === 0 && <p className="text-sm text-muted">No report has been stored for this investigation.</p>}
              {(item.reports || []).map((report: any) => <a key={report.public_id} className="text-teal" href={`/api/reports/${report.public_id}/download`}>{report.format}</a>)}
            </div>
          </SecondaryBlock>
        </>
      )}
    </div>
  );
}

function SecondaryBlock({ title, children }: { title: string; children: ReactNode }) {
  return (
    <details className="rounded-xl border border-line bg-panel p-4">
      <summary className="cursor-pointer text-sm text-slate-200">{title}</summary>
      <div className="mt-3">{children}</div>
    </details>
  );
}

function coverageSentence(item: any): string {
  if (item.coverage_status === "complete") return "Every recorded scanner finished.";
  if (item.coverage_status === "reduced") return "Required scanners finished, but optional coverage is reduced.";
  if (item.coverage_status === "incomplete") return "Required coverage is incomplete, so the malware verdict is inconclusive.";
  return "Coverage has not been recorded yet.";
}

function ResultCard({ label, value, detail, tone }: { label: string; value: string; detail: string; tone: string }) {
  return (
    <section className="rounded-xl border border-line bg-panel px-4 py-3">
      <div className="text-[11px] tracking-[0.14em] text-muted">{label}</div>
      <div className={`mt-1 text-xl ${tone}`}>{value}</div>
      <p className="mt-2 text-sm leading-6 text-slate-300">{detail}</p>
    </section>
  );
}

export function IntegrityPage() {
  const client = useQueryClient();
  const query = useGet<any[]>("dirs", "/api/integrity/directories");
  const events = useGet<any[]>("events", "/api/integrity/events");
  const [path, setPath] = useState("");
  const [error, setError] = useState("");
  async function add(event: FormEvent) {
    event.preventDefault();
    try {
      await api("/api/integrity/directories", { method: "POST", body: JSON.stringify({ path }) });
      setPath("");
      setError("");
      client.invalidateQueries();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not register the directory");
    }
  }
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">File Integrity</h1>
      <Panel title="Register a directory">
        <form onSubmit={add} className="flex gap-2">
          <input value={path} onChange={(event) => setPath(event.target.value)} placeholder="C:\\path\\to\\directory" className="flex-1 rounded-lg border border-line bg-ink px-3 py-2 text-sm" />
          <button className="rounded-lg bg-teal px-3 text-sm text-ink">Register</button>
        </form>
        {error && <p className="mt-2 text-sm text-critical">{error}</p>}
      </Panel>
      {(query.data || []).map((directory) => (
        <Panel key={directory.id} title={directory.path}>
          <p className="text-xs text-muted">Baseline {directory.baseline ? `v${directory.baseline.version} · ${directory.baseline.files} files` : "not created"} · {directory.paused ? "paused" : "active"}</p>
          <div className="mt-3 flex gap-2 text-sm">
            <button className="text-teal" onClick={() => api(`/api/integrity/directories/${directory.id}/baseline?approve=true`, { method: "POST" }).then(() => client.invalidateQueries())}>Create approved baseline</button>
            <button className="text-teal" onClick={() => api(`/api/integrity/directories/${directory.id}/scan`, { method: "POST" }).then(() => client.invalidateQueries())}>Scan</button>
            <button className="text-muted" onClick={() => api(`/api/integrity/directories/${directory.id}/pause?paused=${!directory.paused}`, { method: "POST" }).then(() => client.invalidateQueries())}>{directory.paused ? "Resume" : "Pause"}</button>
          </div>
        </Panel>
      ))}
      <Panel title="Detected changes">
        <ChangeTable rows={events.data || []} />
      </Panel>
    </div>
  );
}

function ChangeTable({ rows }: { rows: any[] }) {
  if (!rows.length) return <p className="text-sm text-muted">No integrity events yet.</p>;
  return (
    <div className="space-y-3">
      {rows.map((row) => (
        <article key={row.public_id}>
          <div className="flex justify-between text-sm"><span>{row.kind} · {row.path}</span><span className="font-mono text-xs text-faint">{row.public_id}</span></div>
          <div className="font-mono text-xs text-muted">old {row.old_hash || "—"}<br />new {row.new_hash || "—"}</div>
          {row.diff && <pre className="mt-2 overflow-auto rounded bg-ink p-2 text-xs">{row.diff}</pre>}
        </article>
      ))}
    </div>
  );
}

export function EvidencePage() {
  const query = useGet<any[]>("evidence", "/api/evidence");
  const client = useQueryClient();
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Evidence Vault</h1>
      <Panel title="Chain of custody">
        {(query.data || []).map((item) => (
          <article key={item.public_id} className="border-b border-line py-3">
            <div className="flex justify-between text-sm"><span>{item.filename}</span><span className="font-mono text-xs">{item.public_id}</span></div>
            <div className="font-mono text-xs text-muted">{item.sha256}</div>
            <div className="text-xs text-faint">{item.integrity_status} · {item.deletion_status} · {item.source}</div>
            {item.deletion_status === "active" && <button className="text-xs text-amber" onClick={() => api(`/api/evidence/${item.public_id}/deletion-request`, { method: "POST" }).then(() => client.invalidateQueries())}>Request deletion</button>}
          </article>
        ))}
        {!query.data?.length && <p className="text-sm text-muted">No evidence has been registered.</p>}
      </Panel>
    </div>
  );
}

export function IntelligencePage() {
  const techniques = useGet<any[]>("attack", "/api/intelligence/techniques");
  const iocs = useGet<any[]>("iocs", "/api/intelligence/iocs");
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Threat Intelligence</h1>
      <Panel title="Local ATT&CK subset">
        <p className="mb-2 text-sm text-muted">This page reads the on-disk subset only. It does not download ATT&CK data or send indicators off this PC.</p>
        {(techniques.data || []).map((item) => <p key={item.id} className="text-sm">{item.id} {item.name} · {item.tactic}</p>)}
      </Panel>
      <Panel title="IOC library">
        {(iocs.data || []).length === 0 && <p className="text-sm text-muted">No indicators imported. Synthetic investigation indicators stay on the investigation and are not mixed into this library.</p>}
        {(iocs.data || []).map((item: any) => <p key={`${item.type}-${item.value}`} className="font-mono text-xs">{item.type} {item.value} · {item.source}</p>)}
      </Panel>
    </div>
  );
}

export function SupplyPage() {
  const query = useGet<any>("supply", "/api/supply-chain");
  const client = useQueryClient();
  const [path, setPath] = useState("");
  const [note, setNote] = useState("");
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Software Supply Chain</h1>
      <Panel title="Scan an authorised project directory">
        <form className="flex gap-2" onSubmit={async (event) => {
          event.preventDefault();
          try {
            const result = await api<any>("/api/supply-chain/scan", { method: "POST", body: JSON.stringify({ path }) });
            setNote(result.coverage?.note || "Scan recorded.");
            client.invalidateQueries();
          } catch (error) {
            setNote(error instanceof Error ? error.message : "Scan failed");
          }
        }}>
          <input value={path} onChange={(event) => setPath(event.target.value)} className="flex-1 rounded-lg border border-line bg-ink px-3 py-2 text-sm" placeholder="Project path" />
          <button className="rounded-lg bg-teal px-3 text-sm text-ink">Scan</button>
        </form>
        {note && <p className="mt-2 text-sm text-muted">{note}</p>}
      </Panel>
      <Panel title="Components">
        {(query.data?.components || []).map((item: any, index: number) => <p key={`${item.purl}-${index}`} className="font-mono text-xs">{item.ecosystem} {item.name}@{item.version}</p>)}
        <p className="mt-3 text-xs text-faint">{query.data?.coverage_note}</p>
      </Panel>
      <Panel title="Advisories">
        {(query.data?.vulnerabilities || []).map((item: any) => <p key={item.vuln_id} className="text-sm">{item.vuln_id} · {item.severity} · fixed {item.fixed_version || "unknown"} {item.synthetic ? "· synthetic" : ""}</p>)}
      </Panel>
    </div>
  );
}

export function SandboxPage() {
  const query = useGet<any>("sandbox", "/api/sandbox");
  const client = useQueryClient();
  const recovery = query.data?.recovery;
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Sandbox Control Centre</h1>
      <Panel title="Crash recovery">
        <p className="text-sm text-muted">
          {recovery?.blocked
            ? "New investigations stay blocked until cleanup and isolation are verified."
            : "Cleanup and isolation were verified. New investigations may proceed if preflight also passes."}
        </p>
        <p className="mt-2 text-sm">Infrastructure status: {recovery?.infrastructure_status || "unknown"}</p>
        <p className="mt-1 text-xs text-faint">{recovery?.reason || "Recovery has not recorded a result yet."}</p>
        <p className="mt-2 text-sm text-muted">{query.data?.worker?.detail || "The control plane talks to the configured analysis worker."}</p>
        {recovery?.preserved?.length ? <p className="mt-2 text-xs text-faint">Historical transfer leftovers preserved: {recovery.preserved.join(", ")}</p> : null}
        <button className="mt-3 text-sm text-teal" onClick={() => api("/api/sandbox/recover", { method: "POST" }).then(() => client.invalidateQueries())}>Verify cleanup and isolation</button>
      </Panel>
      <Panel title="Latest preflight">
        <p className="mb-3 text-sm text-muted">{query.data?.preflight?.passed ? "Mandatory controls passed." : "Mandatory controls have not all passed. Untrusted analysis is blocked."}</p>
        {(query.data?.preflight?.controls || []).map((control: any) => (
          <div key={control.name} className="flex justify-between border-b border-line py-2 text-sm">
            <span>{control.name}<span className="block text-xs text-faint">{control.detail}</span></span>
            <span className={control.status === "pass" ? "text-teal" : control.status === "fail" ? "text-critical" : "text-faint"}>{control.status}</span>
          </div>
        ))}
        <button className="mt-3 text-sm text-teal" onClick={() => api("/api/sandbox/preflight", { method: "POST" }).then(() => client.invalidateQueries())}>Run preflight again</button>
      </Panel>
      <Panel title="Acquisition VM">
        <p className="text-sm leading-6 text-slate-300">{query.data?.acquisition?.limitation || "The acquisition VM is not present on this development PC."}</p>
        <p className="mt-2 text-sm text-muted">Present: {String(Boolean(query.data?.acquisition?.present))}. Public download: {String(Boolean(query.data?.acquisition?.public_download))}.</p>
      </Panel>
      <Panel title="Dynamic analysis and extra scanners">
        <p className="text-sm leading-6 text-slate-300">Approved fixtures may run only inside the offline analysis VM. The Windows host does not execute samples. Snapshot restore remains mandatory after every run.</p>
        <p className="mt-2 text-sm text-muted">Gitleaks 8.30.1 is installed in the offline analysis VM with the official default rules. Trivy 0.77.0 is on the guest scan path with a local vulnerability database. A quiet Trivy result is not verified detection. Aegis Security remains limited and still in progress. The analysis VM still has no network adapter.</p>
        {query.data?.readiness && (
          <p className="mt-2 text-sm text-muted">
            Health {query.data.readiness.status}. Sandbox analysis {query.data.readiness.ready_for_analysis ? "may proceed if preflight also passes" : "stays blocked"}.
            Quiet results with reduced coverage stay inconclusive.
          </p>
        )}
      </Panel>
      <Panel title="Signature maintenance">
        <p className="text-sm leading-6 text-slate-300">{query.data?.signatures?.limitation || "Signature updates stay offline. The analysis VM is not given a network adapter."}</p>
        <p className="mt-2 text-sm text-muted">Download attempted: {String(Boolean(query.data?.signatures?.download_attempted))}. Updated: {String(Boolean(query.data?.signatures?.updated))}.</p>
        <button className="mt-3 text-sm text-teal" onClick={() => api("/api/sandbox/signatures/maintain", { method: "POST" }).then(() => client.invalidateQueries())}>Check offline signature status</button>
      </Panel>
    </div>
  );
}

export function IncidentsPage() {
  const query = useGet<any[]>("incidents", "/api/incidents");
  const client = useQueryClient();
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Incidents</h1>
      {(query.data || []).map((incident) => (
        <Panel key={incident.public_id} title={`${incident.public_id} · ${incident.title}`}>
          <p className="text-sm text-muted">{incident.severity} · {incident.status}</p>
          <p className="mt-2 text-sm">{incident.description}</p>
          <p className="mt-2 text-xs text-faint">{incident.recommended_actions}</p>
          <div className="mt-3 flex flex-wrap gap-2 text-xs">
            {["under_investigation", "remediation_planned", "resolved", "false_positive"].map((status) => (
              <button key={status} className="text-teal" onClick={() => api(`/api/incidents/${incident.public_id}`, { method: "PATCH", body: JSON.stringify({ status }) }).then(() => client.invalidateQueries())}>{status}</button>
            ))}
          </div>
        </Panel>
      ))}
      {!query.data?.length && <p className="text-sm text-muted">No incidents yet. Create one from a finding.</p>}
    </div>
  );
}

export function AIPage() {
  const health = useGet<any>("ai", "/api/ai/health");
  const investigations = useGet<any[]>("inv", "/api/investigations?include_synthetic=true");
  const [id, setId] = useState("");
  const [question, setQuestion] = useState("Explain the highest-severity finding and the remediation.");
  const [answer, setAnswer] = useState<any>(null);
  const [error, setError] = useState("");
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">AI Security Analyst</h1>
      <p className="text-sm text-muted">{health.data?.available ? `Ollama is reachable. Configured model: ${health.data.model}` : health.data?.detail || "Checking the local model…"}</p>
      <Panel title="Ask about an existing investigation">
        <select value={id} onChange={(event) => setId(event.target.value)} className="mb-3 w-full rounded-lg border border-line bg-ink px-3 py-2 text-sm">
          <option value="">Select investigation</option>
          {(investigations.data || []).map((item) => <option key={item.public_id} value={item.public_id}>{item.public_id} · {item.title}</option>)}
        </select>
        <textarea value={question} onChange={(event) => setQuestion(event.target.value)} className="h-24 w-full rounded-lg border border-line bg-ink px-3 py-2 text-sm" />
        <button className="mt-3 rounded-lg bg-teal px-3 py-2 text-sm text-ink" onClick={async () => {
          setError("");
          try {
            setAnswer(await api("/api/ai/ask", { method: "POST", body: JSON.stringify({ investigation_id: id, question }) }));
          } catch (err) {
            setAnswer(null);
            setError(err instanceof Error ? err.message : "AI request failed");
          }
        }}>Ask</button>
        {error && <p className="mt-3 text-sm text-amber">{error}</p>}
        {answer && (
          <div className="mt-4 text-sm">
            <p className="text-xs tracking-[0.14em] text-teal">{answer.label} · overrides findings: {String(answer.overrides_findings)}</p>
            <p className="mt-2">{answer.summary}</p>
            <p className="mt-2 text-xs text-faint">{answer.limitations}</p>
          </div>
        )}
      </Panel>
    </div>
  );
}

export function ReportsPage() {
  const query = useGet<any[]>("reports", "/api/reports");
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Reports</h1>
      <Panel title="Historical reports">
        {(query.data || []).map((report) => (
          <div key={report.public_id} className="flex items-center justify-between border-b border-line py-2 text-sm">
            <div>
              <Link className="text-teal" to={`/investigations/${report.investigation_id}`}>{report.investigation_id}</Link>
              <div className="font-mono text-xs text-faint">{report.public_id} · {report.origin}</div>
            </div>
            <a className="text-teal" href={`/api/reports/${report.public_id}/download`}>{report.format}</a>
          </div>
        ))}
        {!query.data?.length && <p className="text-sm text-muted">No reports yet.</p>}
      </Panel>
    </div>
  );
}

export function AuditPage() {
  const events = useGet<any[]>("audit", "/api/audit");
  const verify = useGet<any>("audit-verify", "/api/audit/verify");
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Audit Trail</h1>
      <p className={`text-sm ${verify.data?.valid ? "text-teal" : "text-critical"}`}>{verify.data ? (verify.data.valid ? "Chain and checkpoint match." : verify.data.checkpoint?.reason || verify.data.chain?.reason) : "Checking the chain…"}</p>
      <Panel title="Events">
        {(events.data || []).map((event) => (
          <div key={event.public_id} className="grid grid-cols-[140px_1fr_auto] gap-3 border-b border-line py-2 text-xs">
            <span className="font-mono text-faint">{event.public_id}</span>
            <span>{event.actor} · {event.action} · {event.resource}</span>
            <span>{event.outcome}</span>
          </div>
        ))}
      </Panel>
    </div>
  );
}

export function SettingsPage() {
  const query = useGet<any>("settings", "/api/settings");
  const users = useGet<any[]>("users", "/api/users");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("analyst");
  const [note, setNote] = useState("");
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Settings</h1>
      <Panel title="Risk policy">
        <pre className="overflow-auto text-xs text-muted">{JSON.stringify(query.data?.risk_policy?.bands || query.data, null, 2)}</pre>
      </Panel>
      <Panel title="Users">
        {(users.data || []).map((user) => <p key={user.username} className="text-sm">{user.username} · {user.role}</p>)}
        {users.error && <p className="text-sm text-muted">User management is limited to administrators.</p>}
        <form className="mt-3 grid gap-2 md:grid-cols-4" onSubmit={async (event) => {
          event.preventDefault();
          try {
            await api("/api/users", { method: "POST", body: JSON.stringify({ username, password, role }) });
            setNote("User created.");
          } catch (error) {
            setNote(error instanceof Error ? error.message : "Could not create the user");
          }
        }}>
          <input value={username} onChange={(event) => setUsername(event.target.value)} placeholder="username" className="rounded border border-line bg-ink px-2 py-1 text-sm" />
          <input value={password} onChange={(event) => setPassword(event.target.value)} placeholder="12+ character password" type="password" className="rounded border border-line bg-ink px-2 py-1 text-sm" />
          <select value={role} onChange={(event) => setRole(event.target.value)} className="rounded border border-line bg-ink px-2 py-1 text-sm"><option>analyst</option><option>viewer</option><option>administrator</option></select>
          <button className="rounded bg-teal text-sm text-ink">Create</button>
        </form>
        {note && <p className="mt-2 text-sm">{note}</p>}
      </Panel>
    </div>
  );
}

export function ValidationPage() {
  const latest = useGet<any>("evaluation", "/api/evaluation/latest");
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);
  const data = result || latest.data?.results;
  return (
    <div className="space-y-4">
      <h1 className="text-2xl">Security validation</h1>
      <p className="text-sm text-muted">Targets are not assumed results. This page shows the measurement from the seeded synthetic dataset.</p>
      <button disabled={running} className="rounded-lg bg-teal px-3 py-2 text-sm text-ink disabled:opacity-50" onClick={async () => {
        setRunning(true);
        setError("");
        try {
          setResult(await api("/api/evaluation/run?count=1000", { method: "POST" }));
        } catch (err) {
          setError(err instanceof Error ? err.message : "Evaluation failed");
        } finally {
          setRunning(false);
        }
      }}>{running ? "Measuring…" : "Run 1,000-file evaluation"}</button>
      {error && <p className="text-sm text-critical">{error}</p>}
      {data && (
        <Panel title={data.dataset || "Latest measurement"}>
          <p className="text-sm">Duration {data.duration_seconds}s · {data.files_per_second} files/s · memory {data.memory_rss_bytes} bytes</p>
          {Object.entries(data.tasks || {}).map(([name, task]: any) => (
            <p key={name} className="mt-2 font-mono text-xs">{name} tp {task.tp} fp {task.fp} tn {task.tn} fn {task.fn} precision {task.precision} recall {task.recall} f1 {task.f1}</p>
          ))}
          <pre className="mt-3 overflow-auto text-xs text-muted">{JSON.stringify(data.integrity, null, 2)}</pre>
          <p className="mt-2 text-xs text-faint">Credential leakage count: {data.credential_leakage?.count}. {data.external_scanners}</p>
        </Panel>
      )}
    </div>
  );
}

export function InvestigationIndex() {
  const [params] = useSearchParams();
  const query = useGet<any[]>("investigations", "/api/investigations?include_synthetic=true");
  if (query.isLoading) return <p className="text-muted">Opening the latest result…</p>;
  if (query.isError) return <p className="text-critical">Investigations could not be loaded.</p>;
  const rows = query.data || [];
  if (params.get("all") !== "1" && rows[0]) return <Navigate to={`/investigations/${rows[0].public_id}`} replace />;
  return (
    <div className="space-y-3">
      <h1 className="text-2xl">Investigations</h1>
      {rows.length === 0 && (
        <p className="text-sm text-muted">No result yet. <Link className="text-teal" to="/analysis">Run the practice scan</Link>.</p>
      )}
      {rows.map((item) => (
        <Link key={item.public_id} to={`/investigations/${item.public_id}`} className="block rounded-xl border border-line bg-panel px-4 py-3 hover:border-teal">
          <div className="flex justify-between gap-3"><span>{item.title}</span><span className="text-xs text-teal">Open</span></div>
          <div className="mt-1 flex justify-between gap-3 text-xs text-faint"><span>{item.public_id} · {item.origin} · {item.state.replaceAll("_", " ")}</span><span className="text-amber">{item.malware_verdict ? item.malware_verdict.replaceAll("_", " ") : item.risk_band || item.state}</span></div>
          {(item.coverage_status || item.infrastructure_status) && <div className="mt-1 text-xs text-muted">Coverage {item.coverage_status || "unknown"} · Infrastructure {item.infrastructure_status || "unknown"}</div>}
        </Link>
      ))}
    </div>
  );
}
