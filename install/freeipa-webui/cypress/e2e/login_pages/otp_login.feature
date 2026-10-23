Feature: One-time passwords on the login pages
  Password + OTP login, an expired password changed with a one-time
  password, and the resynchronization of a TOTP token whose clock drifted
  (legacy LoginScreen.js, SyncOTPScreen.js). The codes are computed from the
  token secret; codes of later 30 s periods replace waiting for the clock.

  @seed
  Scenario: Create the OTP users of the login page tests
    Given OTP user "lp-otp1" "Drift" "Token" with password "Secret123" and TOTP token "lp-otp1-token" exists
    And the password of user "lp-otp1" does not expire
    Given OTP user "lp-otp2" "Expired" "Otp" with password "Secret123" and TOTP token "lp-otp2-token" exists

  @test
  Scenario: A drifted OTP token is synchronized and the user logs in
    # The token's clock runs 10 minutes ahead: outside the authentication
    # window (5 min), inside the synchronization window (1 day)
    When I log in as "lp-otp1" with password "Secret123" and the "lp-otp1-token" code of 600 seconds from now
    Then I should see "login-alert-error" alert
    When I click on the "login-button-sync-otp" button
    Then I should be on "sync-otp" page
    And I should see "lp-otp1" in the "sync-otp-textbox-username" textbox
    When I type in the "sync-otp-textbox-password" textbox text "Secret123"
    And I type the "lp-otp1-token" codes of 600 and 630 seconds from now in the "sync-otp-textbox-first-otp" and "sync-otp-textbox-second-otp" textboxes
    And I type in the "sync-otp-textbox-token-id" textbox text "lp-otp1-token"
    And I click on the "sync-otp-button-sync" button
    Then I should be on "login" page
    And I should see "login-alert-notice" alert
    And the "login-alert-notice" alert should contain "OTP token synced successfully."
    When I log in as "lp-otp1" with password "Secret123" and the "lp-otp1-token" code of 690 seconds from now
    Then I should be logged in as "Drift Token"
    When I log out
    Then I should be logged out

  @test
  Scenario: An expired password is changed with a one-time password
    When I log in as "lp-otp2" with password "Secret123" and the "lp-otp2-token" code of 0 seconds from now
    Then I should be on "reset-password/lp-otp2" page
    And I should see "reset-password-alert-expired" alert
    When I type in the "reset-password-textbox-current-password" textbox text "Secret123"
    And I type in the "reset-password-textbox-new-password" textbox text "NewSecret123"
    And I type in the "reset-password-textbox-verify-password" textbox text "NewSecret123"
    And I type in the "reset-password-textbox-otp" textbox the "lp-otp2-token" code of 30 seconds from now
    # A one-time password cannot be used twice: no automatic login
    Then I should not see "reset-password-button-reset-and-login" element
    When I click on the "reset-password-button-reset" button
    Then I should be on "login" page
    And the "login-alert-notice" alert should contain "Log in with your new password and a new one-time password."
    When I log in as "lp-otp2" with password "NewSecret123" and the "lp-otp2-token" code of 60 seconds from now
    Then I should be logged in as "Expired Otp"
    When I log out
    Then I should be logged out

  @cleanup
  Scenario: Delete the OTP users of the login page tests
    Given I delete the TOTP token "lp-otp1-token" and user "lp-otp1"
    And I delete the TOTP token "lp-otp2-token" and user "lp-otp2"
