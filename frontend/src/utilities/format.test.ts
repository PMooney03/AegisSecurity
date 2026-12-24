import { compactCount, controlLabel, coveragePlain, filesAnalysed, findingPlace, healthLabel, scannerLabel, scorePlain, topFindings, verdictPlain } from "./format";

import { describe, expect, it } from "vitest";

describe("display formatting", () => {
  it("groups file totals and pads smaller counters", () => {
    expect(filesAnalysed(1284)).toBe("1,284");
    expect(compactCount(3)).toBe("003");
    expect(compactCount(12)).toBe("012");
  });

  it("does not describe an unchecked control as passed", () => {
    expect(controlLabel("not_tested")).toBe("Not tested");
    expect(controlLabel("fail")).toBe("Failed");
    expect(controlLabel("pass")).toBe("Passed");
  });

  it("shows built-in scanner names without internal ids", () => {
    expect(scannerLabel("sentinel-secrets")).toBe("Secrets scanner");
    expect(scannerLabel("sentinel-static")).toBe("Static indicator scanner");
    expect(scannerLabel("yara")).toBe("YARA");
  });

  it("does not call a reachable API ready when analysis is blocked or limited", () => {
    expect(healthLabel(undefined, false)).toBe("OFFLINE");
    expect(healthLabel("blocked", true)).toBe("BLOCKED");
    expect(healthLabel("degraded", true)).toBe("LIMITED");
    expect(healthLabel("error", true)).toBe("ERROR");
    expect(healthLabel("ok", true)).toBe("ONLINE");
  });

  it("keeps a reduced or quiet result from reading as safe", () => {
    expect(verdictPlain("suspicious", "reduced")).toBe("This file looks suspicious.");
    expect(verdictPlain("malicious", "complete")).toBe("This file looks malicious.");
    expect(verdictPlain("inconclusive", "reduced")).toContain("not a clean safe result");
    expect(verdictPlain("no_threats_detected", "reduced")).toContain("not a clean safe result");
    expect(verdictPlain("no_threats_detected", "complete")).toContain("not proof the file is safe");
    expect(coveragePlain("reduced")).toContain("not a clean safe result");
    expect(scorePlain(100)).toContain("A score is not proof");
  });

  it("names the file and line for a finding", () => {
    expect(findingPlace("demo-fixture.py", 4, "fallback.py")).toBe("demo-fixture.py, line 4");
    expect(findingPlace("", null, "demo-fixture.py")).toBe("demo-fixture.py, line not recorded");
  });

  it("puts higher severity findings first and skips duplicates", () => {
    const ranked = topFindings([
      { severity: "low", status: "open", title: "low" },
      { severity: "high", status: "duplicate", title: "dup" },
      { severity: "high", status: "open", title: "high" },
    ]);
    expect(ranked.map((item) => item.title)).toEqual(["high", "low"]);
  });
});
