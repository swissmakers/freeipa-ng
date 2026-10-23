Feature: Passkey configuration
  Global passkey options (legacy passkeyconfig.js)

  @seed
  Scenario: User verification is required
    Given passkey user verification is required

  @test
  Scenario: Disable and enable "Require user verification"
    Given I am logged in as admin
    And I am on "passkey-configuration" page
    Then I should see the "passkey-configuration-checkbox-iparequireuserverification" checkbox is checked
    And I should see the "passkey-configuration-button-save" button is disabled

    When I click on the "passkey-configuration-checkbox-iparequireuserverification" checkbox
    Then I should see the "passkey-configuration-checkbox-iparequireuserverification" checkbox is unchecked
    When I click on the "passkey-configuration-button-save" button
    Then I should see "passkey-configuration-updated" alert
    And the IPA command "passkeyconfig-show" prints "Require user verification: False"

    When I click on the "passkey-configuration-checkbox-iparequireuserverification" checkbox
    And I click on the "passkey-configuration-button-save" button
    Then the IPA command "passkeyconfig-show" prints "Require user verification: True"

  @test
  Scenario: Revert a change
    Given I am logged in as admin
    And I am on "passkey-configuration" page
    When I click on the "passkey-configuration-checkbox-iparequireuserverification" checkbox
    And I click on the "passkey-configuration-button-revert" button
    Then I should see "passkey-configuration-reverted" alert
    And I should see the "passkey-configuration-checkbox-iparequireuserverification" checkbox is checked

  @cleanup
  Scenario: Restore the default
    Given passkey user verification is required
