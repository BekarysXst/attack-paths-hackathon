import { expect, test } from "vitest";

import { formatRoundDuration } from "./duration";

const assert = {
  equal: <T>(actual: T, expected: T): void => {
    expect(actual).toBe(expected);
  },
};

test("0 ms formats to zero everywhere", () => {
  const r = formatRoundDuration(0, true);
  assert.equal(r.normalizedMs, 0);
  assert.equal(r.secondsText, "0.000 с");
  assert.equal(r.clockText, "00:00.000");
  assert.equal(r.verdict, "within_limit");
  assert.equal(r.verdictLabel, "В пределах лимита");
  assert.equal(r.limitSecondsText, "120 с");
});

test("1500 ms formats to 1.500 s and clock 00:01.500", () => {
  const r = formatRoundDuration(1500, true);
  assert.equal(r.normalizedMs, 1500);
  assert.equal(r.secondsText, "1.500 с");
  assert.equal(r.clockText, "00:01.500");
  assert.equal(r.verdict, "within_limit");
});

test("negative durationMs normalizes to 0", () => {
  const r = formatRoundDuration(-500, true);
  assert.equal(r.normalizedMs, 0);
  assert.equal(r.secondsText, "0.000 с");
  assert.equal(r.clockText, "00:00.000");
});

test("NaN durationMs normalizes to 0", () => {
  const r = formatRoundDuration(NaN, true);
  assert.equal(r.normalizedMs, 0);
  assert.equal(r.secondsText, "0.000 с");
  assert.equal(r.clockText, "00:00.000");
});

test("Infinity durationMs normalizes to 0", () => {
  const r = formatRoundDuration(Infinity, true);
  assert.equal(r.normalizedMs, 0);
  assert.equal(r.secondsText, "0.000 с");
  assert.equal(r.clockText, "00:00.000");
});

test("fractional durationMs normalizes to an integer", () => {
  const r = formatRoundDuration(1500.9, true);
  assert.equal(r.normalizedMs, 1500);
  assert.equal(r.secondsText, "1.500 с");
  assert.equal(r.clockText, "00:01.500");
});

// --- T17 boundary values: 119 999 / 120 000 / 120 001 ms ---

test("T17: 119999 ms is within the limit", () => {
  const r = formatRoundDuration(119999, true);
  assert.equal(r.normalizedMs, 119999);
  assert.equal(r.secondsText, "119.999 с");
  assert.equal(r.clockText, "01:59.999");
  assert.equal(r.verdict, "within_limit");
  assert.equal(r.verdictLabel, "В пределах лимита");
});

test("T17: 120000 ms is within the limit (inclusive boundary)", () => {
  const r = formatRoundDuration(120000, true);
  assert.equal(r.normalizedMs, 120000);
  assert.equal(r.secondsText, "120.000 с");
  assert.equal(r.clockText, "02:00.000");
  assert.equal(r.verdict, "within_limit");
  assert.equal(r.verdictLabel, "В пределах лимита");
});

test("T17: 120001 ms exceeds the limit", () => {
  const r = formatRoundDuration(120001, false);
  assert.equal(r.normalizedMs, 120001);
  assert.equal(r.secondsText, "120.001 с");
  assert.equal(r.clockText, "02:00.001");
  assert.equal(r.verdict, "over_limit");
  assert.equal(r.verdictLabel, "Превышен лимит");
});

// --- Invariant: verdict is taken strictly from withinLimit, never recomputed ---

test("invariant: 120001 ms with withinLimit=true yields within_limit", () => {
  const r = formatRoundDuration(120001, true);
  assert.equal(r.verdict, "within_limit");
  assert.equal(r.verdictLabel, "В пределах лимита");
});

test("invariant: 119999 ms with withinLimit=false yields over_limit", () => {
  const r = formatRoundDuration(119999, false);
  assert.equal(r.verdict, "over_limit");
  assert.equal(r.verdictLabel, "Превышен лимит");
});

test("null withinLimit yields pending verdict", () => {
  const r = formatRoundDuration(5000, null);
  assert.equal(r.verdict, "pending");
  assert.equal(r.verdictLabel, "Идёт измерение");
  assert.equal(r.secondsText, "5.000 с");
  assert.equal(r.clockText, "00:05.000");
});

test("custom limitMs is reflected in limitSecondsText without changing verdict source", () => {
  const r = formatRoundDuration(5000, true, 90000);
  assert.equal(r.limitSecondsText, "90 с");
  assert.equal(r.verdict, "within_limit");
});
