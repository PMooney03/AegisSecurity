import { compactCount, controlLabel, filesAnalysed } from "./format";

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
});
