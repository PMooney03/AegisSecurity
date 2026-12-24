export function filesAnalysed(value: number): string {
  return value.toLocaleString("en-US");
}

export function compactCount(value: number): string {
  return String(value).padStart(3, "0");
}

export function controlLabel(status: string): string {
  if (status === "pass") return "Passed";
  if (status === "fail") return "Failed";
  return "Not tested";
}

const SCANNER_LABELS: Record<string, string> = {
  "sentinel-secrets": "Secrets scanner",
  "sentinel-static": "Static indicator scanner",
  "sentinel-inspect": "File inspection",
  "sentinel-network": "Network indicator scanner",
  yara: "YARA",
  clamscan: "ClamAV",
  bandit: "Bandit",
  gitleaks: "Gitleaks",
  semgrep: "Semgrep",
  trivy: "Trivy",
  "sentinel-dynamic": "Dynamic behaviour check",
};

export function scannerLabel(name: string | undefined): string {
  if (!name) return "Scanner";
  return SCANNER_LABELS[name] || name;
}

export function healthLabel(status: string | undefined, reachable: boolean): string {
  if (!reachable) return "OFFLINE";
  if (status === "blocked") return "BLOCKED";
  if (status === "degraded") return "LIMITED";
  if (status === "error") return "ERROR";
  if (status === "ok") return "ONLINE";
  return "CHECKING";
}

export function verdictPlain(verdict: string | null | undefined, coverage: string | null | undefined): string {
  if (verdict === "malicious") return "This file looks malicious.";
  if (verdict === "suspicious") return "This file looks suspicious.";
  if (verdict === "no_threats_detected" && coverage === "complete") {
    return "No threats were detected. That is not proof the file is safe.";
  }
  if (coverage === "reduced" || coverage === "incomplete" || verdict === "inconclusive" || !verdict) {
    return "The result is inconclusive. This is not a clean safe result.";
  }
  return "The result is inconclusive. This is not a clean safe result.";
}

export function coveragePlain(coverage: string | null | undefined): string {
  if (coverage === "complete") return "The available checks finished.";
  if (coverage === "reduced") return "The check was not complete. Reduced coverage is not a clean safe result.";
  if (coverage === "incomplete") return "The check was not complete. Incomplete coverage is not a clean safe result.";
  return "The check has not finished yet.";
}

export function scorePlain(score: number | null | undefined): string {
  if (score === null || score === undefined) return "No score has been produced. A score is not proof.";
  return `Score ${score} out of 100. A score is not proof.`;
}

export function findingPlace(file: string | null | undefined, line: number | null | undefined, fallbackFile: string): string {
  const name = file || fallbackFile || "this file";
  if (line === null || line === undefined) return `${name}, line not recorded`;
  return `${name}, line ${line}`;
}

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

export function topFindings<T extends { severity?: string; status?: string }>(findings: T[] | undefined): T[] {
  return [...(findings || [])]
    .filter((item) => item.status !== "duplicate")
    .sort((left, right) => (SEVERITY_ORDER[String(left.severity || "").toLowerCase()] ?? 9) - (SEVERITY_ORDER[String(right.severity || "").toLowerCase()] ?? 9));
}
