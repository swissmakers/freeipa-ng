Feature: Certificate profiles
  Search, inspect, export, import, modify and delete certificate profiles
  (legacy plugins/certprofile.js plus import/export and the raw
  configuration editor)

  @test
  Scenario: The default profiles are listed
    Given I am logged in as admin
    And I am on "certificate-profiles" page

    When I search for "caIPAserviceCert" in the data table
    Then I should see "caIPAserviceCert" entry in the data table
    And I should see "caIPAserviceCert" profile with store issued certificates "Yes"

    When I search for "KDCs_PKINIT_Certs" in the data table
    Then I should see "KDCs_PKINIT_Certs" profile with store issued certificates "No"

  @test
  Scenario: Export the configuration of a profile
    Given I am logged in as admin
    And I am on "certificate-profiles/caIPAserviceCert" page
    And I should see the settings of certificate profile "caIPAserviceCert"

    When I click on the "certificate-profiles-tab-configuration" tab
    Then I should be on "certificate-profiles/caIPAserviceCert/configuration" page
    And I should see the profile configuration containing "profileId=caIPAserviceCert"

    When I click on the "certificate-profiles-tab-configuration-button-download" button
    Then the downloaded file "caIPAserviceCert.cfg" should contain "profileId=caIPAserviceCert"

  @test
  Scenario: Import a profile from a file
    Given I am logged in as admin
    And I am on "certificate-profiles" page

    When I click on the "certificate-profiles-button-import" button
    Then I should see "import-certificate-profile-modal" modal

    When I upload the "caIPAserviceCert" configuration as "ngE2eProfile" into the import dialog
    Then I should see the import dialog configuration containing "profileId=ngE2eProfile"

    When I type in the "modal-textbox-profile-id" textbox text "ngE2eProfile"
    And I type in the "modal-textbox-description" textbox text "E2E profile"
    And I click on the "modal-checkbox-store-issued" checkbox
    Then I should see the "modal-checkbox-store-issued" checkbox is unchecked

    When I click on the "modal-button-import" button
    Then I should not see "import-certificate-profile-modal" modal
    And I should see "import-certificate-profile-success" alert

    When I search for "ngE2eProfile" in the data table
    Then I should see "ngE2eProfile" entry in the data table
    And I should see "ngE2eProfile" profile with store issued certificates "No"

  @test
  Scenario: The server checks the profile ID of the configuration
    Given I am logged in as admin
    And I am on "certificate-profiles" page

    When I click on the "certificate-profiles-button-import" button
    And I upload the "caIPAserviceCert" configuration as "ngE2eOther" into the import dialog
    And I type in the "modal-textbox-profile-id" textbox text "ngE2eMismatch"
    And I type in the "modal-textbox-description" textbox text "Mismatch"
    And I click on the "modal-button-import" button
    Then the "modal-helper-profile-config-error" element should contain "does not match profile data"
    And I should see "import-certificate-profile-modal" modal

    When I click on the "modal-button-cancel" button
    Then I should not see "import-certificate-profile-modal" modal

  @test
  Scenario: Modify the settings of a profile
    Given I am logged in as admin
    And I am on "certificate-profiles/ngE2eProfile" page
    And I should see the settings of certificate profile "ngE2eProfile"

    When I clear the "certificate-profiles-tab-settings-textbox-description" textbox
    And I type in the "certificate-profiles-tab-settings-textbox-description" textbox text "Modified E2E profile"
    And I click on the "certificate-profiles-tab-settings-checkbox-store-issued" checkbox
    And I click on the "certificate-profiles-tab-settings-button-save" button
    Then I should see "save-certificate-profile-success" alert
    And the certificate profile "ngE2eProfile" should have the description "Modified E2E profile"

    When I click on the "certificate-profiles-tab-settings-button-refresh" button
    Then I should see "Modified E2E profile" in the "certificate-profiles-tab-settings-textbox-description" textbox
    And I should see the "certificate-profiles-tab-settings-checkbox-store-issued" checkbox is checked

  @test
  Scenario: Edit the raw configuration
    Given I am logged in as admin
    And I am on "certificate-profiles/ngE2eProfile/configuration" page

    When I replace "desc=This certificate profile" with "desc=Edited by E2E. This certificate profile" in the profile configuration
    Then I should see the "certificate-profiles-tab-configuration-button-save" button is enabled

    When I click on the "certificate-profiles-tab-configuration-button-save" button
    Then I should see "save-certificate-profile-configuration-success" alert

    When I click on the "certificate-profiles-tab-configuration-button-refresh" button
    Then I should see the profile configuration containing "desc=Edited by E2E. This certificate profile"

  @test
  Scenario: The server's validation of the configuration is shown
    Given I am logged in as admin
    And I am on "certificate-profiles/ngE2eProfile/configuration" page

    When I replace "subjectNameConstraintImpl" with "noSuchConstraintImpl" in the profile configuration
    And I click on the "certificate-profiles-tab-configuration-button-save" button
    Then I should see "certificate-profiles-tab-configuration-error" alert
    And the "certificate-profiles-tab-configuration-error" element should contain "Invalid profile data"
    And the "certificate-profiles-tab-configuration-helper-profile-config-error" element should contain "Invalid profile data"

    When I click on the "certificate-profiles-tab-configuration-button-revert" button
    Then I should see the profile configuration containing "subjectNameConstraintImpl"
    And I should not see "certificate-profiles-tab-configuration-error" element

  @test
  Scenario: Predefined profiles cannot be deleted
    Given I am logged in as admin
    And I am on "certificate-profiles" page

    When I search for "caIPAserviceCert" in the data table
    And I select entry "caIPAserviceCert" in the data table
    And I click on the "certificate-profiles-button-delete" button
    Then I should see "delete-certificate-profiles-modal" modal

    When I click on the "modal-button-delete" button
    Then I should see "delete-certificate-profiles-modal-error" alert
    And the "delete-certificate-profiles-modal-error" element should contain "cannot be deleted"

    When I click on the "modal-button-cancel" button
    Then I should not see "delete-certificate-profiles-modal" modal

  @test
  Scenario: Delete the imported profile
    Given I am logged in as admin
    And I am on "certificate-profiles" page

    When I search for "ngE2eProfile" in the data table
    And I select entry "ngE2eProfile" in the data table
    And I click on the "certificate-profiles-button-delete" button
    Then I should see "delete-certificate-profiles-modal" modal

    When I click on the "modal-button-delete" button
    Then I should not see "delete-certificate-profiles-modal" modal
    And I should see "remove-certificate-profiles-success" alert

    When I search for "ngE2eProfile" in the data table
    Then I should not see "ngE2eProfile" entry in the data table

  @cleanup
  Scenario: Remove the imported profiles
    Given I delete certificate profile "ngE2eProfile"
    And I delete certificate profile "ngE2eMismatch"
    And I delete certificate profile "ngE2eOther"

  @seed
  Scenario: Create a profile for the details page tests
    Given certificate profile "ngE2eSeeded" exists as a copy of "caIPAserviceCert"

  @test
  Scenario: Delete a profile from its page
    Given I am logged in as admin
    And I am on "certificate-profiles/ngE2eSeeded" page
    And I should see the settings of certificate profile "ngE2eSeeded"

    When I click on the "certificate-profiles-tab-settings-kebab" kebab menu
    And I click on the "certificate-profiles-tab-settings-kebab-delete" button
    Then I should see "delete-certificate-profiles-modal" modal

    When I click on the "modal-button-delete" button
    Then I should see "remove-certificate-profiles-success" alert
    And I should be on "certificate-profiles" page

  @cleanup
  Scenario: Remove the seeded profile
    Given I delete certificate profile "ngE2eSeeded"
