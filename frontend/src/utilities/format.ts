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
