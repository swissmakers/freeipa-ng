// Unit tests (vitest) of the TOTP helper of the login e2e steps
// (cypress/e2e/login/otp.ts; vitest does not collect tests below cypress/).
import { describe, expect, it } from "vitest";
import { TOTP } from "otpauth";

import {
  generateOTP,
  getMsUntilNextPeriod,
  setOTPSecret,
} from "../../cypress/e2e/login/otp";

const PERIOD_MS = 30000;
// A period start (multiple of 30 s) as the time base
const T0 = 1_800_000_000_000 - (1_800_000_000_000 % PERIOD_MS);

const newSecret = () => new TOTP().secret.base32;

describe("getMsUntilNextPeriod", () => {
  it("does not wait for a fresh token with time left in the period", () => {
    setOTPSecret(newSecret());
    expect(getMsUntilNextPeriod(T0 + 1000)).toBe(0);
    expect(getMsUntilNextPeriod(T0 + 20000)).toBe(0);
  });

  it("waits for the next period when too little of the period is left", () => {
    setOTPSecret(newSecret());
    expect(getMsUntilNextPeriod(T0 + 28000)).toBe(2000 + 500);
  });

  it("never hands out the code of a period that was used (replay)", () => {
    // T5-F3: password reset with the code of a period at 0.5 s, re-login
    // 1 s later. The old helper waited only 500 ms there (< 2 s into the
    // period) and generated the same, already consumed, code again.
    const secret = newSecret();
    setOTPSecret(secret);
    generateOTP(T0 + 500);
    const wait = getMsUntilNextPeriod(T0 + 1500);
    expect(wait).toBe(PERIOD_MS - 1500 + 500);
    // the code of the next period
    expect(generateOTP(T0 + 1500 + wait)).toBe(
      new TOTP({ secret, period: 30 }).generate({ timestamp: T0 + PERIOD_MS })
    );
    // that period is used now as well; the one after it is free
    expect(getMsUntilNextPeriod(T0 + PERIOD_MS + 5000)).toBe(
      PERIOD_MS - 5000 + 500
    );
    expect(getMsUntilNextPeriod(T0 + 2 * PERIOD_MS + 1000)).toBe(0);
  });

  it("remembers the used periods per token", () => {
    const a = newSecret();
    const b = newSecret();
    setOTPSecret(a);
    generateOTP(T0 + 1000);
    setOTPSecret(b);
    expect(getMsUntilNextPeriod(T0 + 2000)).toBe(0);
    setOTPSecret(a);
    expect(getMsUntilNextPeriod(T0 + 2000)).toBe(PERIOD_MS - 2000 + 500);
  });

  it("generates the code of the given time", () => {
    const secret = newSecret();
    setOTPSecret(secret);
    const expected = new TOTP({ secret, period: 30 }).generate({
      timestamp: T0 + 4000,
    });
    expect(generateOTP(T0 + 4000)).toBe(expected);
  });
});
