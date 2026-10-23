# Cypress features of the `login-pages` area

Pages outside the application (`src/navigation/routes/login-pages.tsx`):
login, reset password, sync OTP, password migration, browser setup and the
Kerberos "unauthorized" page.

| Feature               | Covers                                                                                                                                                                                                                                                                                                               |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `login_pages.feature` | login errors (wrong password, `denied`), password policy error (`X-IPA-Pwchange-Policy-Error`), direct `/reset-password/:uid`, expired password with "Reset password and log in", password migration, OTP sync rejection, the Apache 401 shim (`unauthorized.html`) and `/unauthorized`, language of the login pages |
| `otp_login.feature`   | password + OTP login, resynchronization of a drifted TOTP token (with token ID), expired password changed with a one-time password                                                                                                                                                                                   |

The OTP steps (`otp_steps.ts`) create the tokens with `ipa otptoken-add`
and compute the codes from the token secret (`otpauth`), using codes of
later 30 s periods instead of waiting for the clock.

Conventions: `cypress/README.md`, `doc/designs/ng/05-testing.md`.
Run: `developer/ng-e2e.sh cypress/e2e/login_pages`.
