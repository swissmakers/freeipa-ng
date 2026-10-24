import { TOTP } from "otpauth";

let totp: TOTP | undefined;

// The IPA server refuses a TOTP code whose counter (time step) is not newer
// than the last one it accepted for the token (replay protection, also when
// the code was used for a password change). Remember the last counter handed
// out per token secret so that the next code is always from a later period.
const lastCounters = new Map<string, number>();

// Start a period this long after its beginning (clock skew between runner and
// server), and do not start a code with less than this left in its period.
const PERIOD_MARGIN_MS = 500;
const MIN_REMAINING_MS = 3000;

export const extractOTPSecret = (qrCodeLink: string) => {
  return qrCodeLink.split("secret=")[1]?.split("&")[0];
};

/** Use the token with `secret` (30 s TOTP) for the next codes. */
export const setOTPSecret = (secret: string) => {
  totp = new TOTP({
    secret,
    period: 30,
  });
};

const currentTotp = () => {
  if (!totp) {
    throw new Error("No token provider, secret has not been provided.");
  }
  return totp;
};

const counterAt = (token: TOTP, now: number) =>
  Math.floor(now / 1000 / token.period);

/**
 * Code of the current period; the period is remembered as used. Call
 * getMsUntilNextPeriod() (at command execution time) and wait first so that
 * the code is not one the server has already seen.
 */
export const generateOTP = (now = Date.now()) => {
  const token = currentTotp();
  lastCounters.set(token.secret.base32, counterAt(token, now));
  return token.generate({ timestamp: now });
};

/**
 * Milliseconds to wait so that the next generateOTP() call yields a code
 * the server accepts: its period must be later than the last one used for
 * this token (replay protection) and have at least MIN_REMAINING_MS left
 * (no expiry while the form is submitted). 0 when the current period fits.
 */
export const getMsUntilNextPeriod = (now = Date.now()) => {
  const token = currentTotp();
  const periodMs = token.period * 1000;
  const counter = counterAt(token, now);
  const last = lastCounters.get(token.secret.base32);
  const remaining = (counter + 1) * periodMs - now;
  if ((last === undefined || counter > last) && remaining >= MIN_REMAINING_MS) {
    return 0;
  }
  const next = Math.max(counter, last ?? counter) + 1;
  return next * periodMs - now + PERIOD_MARGIN_MS;
};
