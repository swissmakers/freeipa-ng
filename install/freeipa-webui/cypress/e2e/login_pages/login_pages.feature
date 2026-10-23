Feature: Pages outside the application
  Login errors, expired password with "reset and log in", password policy
  errors, OTP token sync, password migration, the Kerberos "unauthorized"
  page, browser Kerberos setup and the language of the login pages (legacy
  LoginScreen.js, SyncOTPScreen.js, MigrateScreen.js, ssbrowser.html,
  unauthorized.html).

  @seed
  Scenario: Create the user of the login page tests
    Given User "lp-user1" "Login" "Pages" exists and is using password "Secret123"

  @test
  Scenario: A wrong password is reported in the login form
    When I log in as "lp-user1" with password "WrongSecret"
    Then I should see "login-alert-error" alert
    And the "login-alert-error" alert should contain "The password or username you entered is incorrect."
    And I should see the "login-textbox-password" textbox is empty

  @test
  Scenario: A malformed user name is denied by the server
    When I log in as "lp-user1@IPA.TEST@OTHER.TEST" with password "Secret123"
    Then I should see "login-alert-error" alert
    And the "login-alert-error" alert should contain "Login denied. Check the user name."

  @test
  Scenario: The password policy error of the server is shown
    # Opened directly (it crashed without navigation state before)
    Given I am on "reset-password/lp-user1" page
    Then I should see "lp-user1" in the "reset-password-textbox-username" textbox
    When I type in the "reset-password-textbox-current-password" textbox text "Secret123"
    And I type in the "reset-password-textbox-new-password" textbox text "a1"
    And I type in the "reset-password-textbox-verify-password" textbox text "a1"
    And I click on the "reset-password-button-reset" button
    Then I should see "reset-password-alert-error" alert
    And the "reset-password-alert-error" alert should contain "The new password was rejected by the password policy."
    And the "reset-password-policy-error" alert should contain "Password is too short"
    And I should see the "reset-password-textbox-new-password" textbox is empty

  @test
  Scenario: A wrong current password is reported on the reset page
    Given I am on "reset-password/lp-user1" page
    When I type in the "reset-password-textbox-current-password" textbox text "WrongSecret"
    And I type in the "reset-password-textbox-new-password" textbox text "NewSecret123"
    And I type in the "reset-password-textbox-verify-password" textbox text "NewSecret123"
    And I click on the "reset-password-button-reset" button
    Then I should see "reset-password-alert-error" alert
    And the "reset-password-alert-error" alert should contain "The current password or the username is incorrect."

  @test
  Scenario: An expired password is changed and the user is logged in
    When I log in as "lp-user1" with password "Secret123"
    Then I should be on "reset-password/lp-user1" page
    And I should see "reset-password-alert-expired" alert
    When I type in the "reset-password-textbox-current-password" textbox text "Secret123"
    And I type in the "reset-password-textbox-new-password" textbox text "NewSecret123"
    And I type in the "reset-password-textbox-verify-password" textbox text "NewSecret123"
    And I click on the "reset-password-button-reset-and-login" button
    Then I should be logged in as "Login Pages"
    When I log out
    Then I should be logged out

  @test
  Scenario: The password of a migrated user is migrated
    Given I am on "migration" page
    When I type in the "migration-textbox-username" textbox text "lp-user1"
    And I type in the "migration-textbox-password" textbox text "NewSecret123"
    And I click on the "migration-button-migrate" button
    Then I should see "migration-alert-success" alert
    When I click on the "migration-button-login" button
    Then I should be on "login" page
    And I should see "login-alert-notice" alert
    And I should see "lp-user1" in the "login-textbox-username" textbox

  @test
  Scenario: The migration page rejects a wrong password
    Given I am on "migration" page
    When I type in the "migration-textbox-username" textbox text "lp-user1"
    And I type in the "migration-textbox-password" textbox text "WrongSecret"
    And I click on the "migration-button-migrate" button
    Then I should see "migration-alert-error" alert
    And the "migration-alert-error" alert should contain "The password or username you entered is incorrect."

  @test
  Scenario: Token sync rejects codes of a user without tokens
    Given I am on "login" page
    When I type in the "login-textbox-username" textbox text "lp-user1"
    And I click on the "login-button-sync-otp" button
    Then I should be on "sync-otp" page
    And I should see "lp-user1" in the "sync-otp-textbox-username" textbox
    When I type in the "sync-otp-textbox-password" textbox text "NewSecret123"
    And I type in the "sync-otp-textbox-first-otp" textbox text "111111"
    And I type in the "sync-otp-textbox-second-otp" textbox text "222222"
    And I click on the "sync-otp-button-sync" button
    Then I should see "sync-otp-alert-error" alert
    And I should see the "sync-otp-textbox-first-otp" textbox is empty

  @test
  Scenario: The Apache 401 page leads to the unauthorized page
    # public/unauthorized.html is the ErrorDocument 401 of /ipa
    When I open the static page "unauthorized.html"
    Then I should be on "unauthorized" page
    And I should see the login page title "Unable to verify your Kerberos credentials"
    When I click on the "unauthorized-button-retry" button
    Then I should see "unauthorized-alert-error" alert
    And the "unauthorized-alert-error" alert should contain "Authentication with Kerberos failed."
    When I click on the "unauthorized-link-browser-config" button
    Then I should be on "browser-config" page
    Given I am on "unauthorized" page
    When I click on the "unauthorized-button-login" button
    Then I should be on "login" page

  @test
  Scenario: The login pages follow the selected language
    Given I am on "login" page
    When I choose the "de" language on the login page
    Then I should see the login page title "Bei Ihrem Konto anmelden"
    When I click on the "login-pages-link-browser-config" button
    Then I should be on "browser-config" page
    And I should see the login page title "Kerberos-Einrichtung des Browsers"
    When I click on the "browser-config-firefox" section toggle
    Then I should see the "Zertifikat der Zertifizierungsstelle" link to "/ipa/config/ca.crt"
    Given I am on "login" page
    When I choose the "en" language on the login page
    Then I should see the login page title "Log in to your account"

  @cleanup
  Scenario: Delete the user of the login page tests
    Given I delete user "lp-user1"
