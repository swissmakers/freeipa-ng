Feature: Certificate authorities
  Search, add, inspect, modify, rename, enable/disable and delete
  certificate authorities (legacy plugins/ca.js plus enable/disable/rename)

  @test
  Scenario: The IPA CA is listed and protected
    Given I am logged in as admin
    And I am on "certificate-authorities" page

    When I search for "ipa" in the data table
    Then I should see "ipa" entry in the data table
    And I should see that certificate authority "ipa" cannot be selected

    When I navigate to "certificate-authorities/ipa" page
    Then I should see the settings of certificate authority "ipa"
    And I should see "CN=Certificate Authority,O=IPA.TEST" in the "certificate-authorities-tab-settings-textbox-ipacasubjectdn" textbox

    When I click on the "certificate-authorities-tab-settings-kebab" kebab menu
    Then I should see "certificate-authorities-tab-settings-kebab" kebab menu expanded
    And I should see the "certificate-authorities-tab-settings-kebab-disable" kebab menu item is disabled
    And I should see the "certificate-authorities-tab-settings-kebab-rename" kebab menu item is disabled
    And I should see the "certificate-authorities-tab-settings-kebab-delete" kebab menu item is disabled

  @test
  Scenario: Certificate and chain of the IPA CA
    Given I am logged in as admin
    And I am on "certificate-authorities/ipa/certificate" page

    Then the "certificate-authorities-tab-certificate-certificate-subject" element should contain "CN=Certificate Authority,O=IPA.TEST"
    And the "certificate-authorities-tab-certificate-chain-count" element should contain "1 certificate"

    When I click on the "certificate-authorities-tab-certificate-button-download-certificate" button
    Then the downloaded file "ipa.pem" should contain 1 certificates

  @test
  Scenario: Add a sub-CA
    Given I am logged in as admin
    And I am on "certificate-authorities" page

    When I click on the "certificate-authorities-button-add" button
    Then I should see "add-ca-modal" modal

    When I type in the "modal-textbox-ca-name" textbox text "ng_e2e_ca"
    Then I should see "ng_e2e_ca" in the "modal-textbox-ca-name" textbox

    When I type in the "modal-textbox-subject-dn" textbox text "CN=NG E2E CA,O=IPA.TEST"
    Then I should see "CN=NG E2E CA,O=IPA.TEST" in the "modal-textbox-subject-dn" textbox

    When I type in the "modal-textbox-description" textbox text "E2E sub CA"
    And I click on the "modal-button-add" button
    Then I should not see "add-ca-modal" modal
    And I should see "add-ca-success" alert

    When I search for "ng_e2e_ca" in the data table
    Then I should see "ng_e2e_ca" entry in the data table
    And the "table-row-ng_e2e_ca-ipacasubjectdn" element should contain "CN=NG E2E CA,O=IPA.TEST"

  @test
  Scenario: The server rejects an invalid subject DN
    Given I am logged in as admin
    And I am on "certificate-authorities" page

    When I click on the "certificate-authorities-button-add" button
    And I type in the "modal-textbox-ca-name" textbox text "ng_e2e_bad"
    And I type in the "modal-textbox-subject-dn" textbox text "FOO=bar"
    And I click on the "modal-button-add" button
    Then I should see "add-ca-modal-error" alert
    And the "add-ca-modal" element should contain "Unrecognized attributes"
    And the certificate authority "ng_e2e_bad" should not exist

    When I click on the "modal-button-cancel" button
    Then I should not see "add-ca-modal" modal

  @test
  Scenario: Certificate and chain of the sub-CA
    Given I am logged in as admin
    And I am on "certificate-authorities/ng_e2e_ca/certificate" page

    Then the "certificate-authorities-tab-certificate-certificate-subject" element should contain "CN=NG E2E CA,O=IPA.TEST"
    And the "certificate-authorities-tab-certificate-certificate-issuer" element should contain "CN=Certificate Authority,O=IPA.TEST"
    And the "certificate-authorities-tab-certificate-chain-count" element should contain "2 certificates"

    When I click on the "certificate-authorities-tab-certificate-button-download-chain" button
    Then the downloaded file "ng_e2e_ca-chain.pem" should contain 2 certificates

  @test
  Scenario: Modify the description of the sub-CA
    Given I am logged in as admin
    And I am on "certificate-authorities/ng_e2e_ca" page
    And I should see the settings of certificate authority "ng_e2e_ca"

    When I clear the "certificate-authorities-tab-settings-textbox-description" textbox
    And I type in the "certificate-authorities-tab-settings-textbox-description" textbox text "Changed by E2E"
    Then I should see the "certificate-authorities-tab-settings-button-save" button is enabled

    When I click on the "certificate-authorities-tab-settings-button-save" button
    Then I should see "save-ca-success" alert
    And I should see the "certificate-authorities-tab-settings-button-save" button is disabled
    And the certificate authority "ng_e2e_ca" should have the description "Changed by E2E"

  @test
  Scenario: Disable and enable the sub-CA from its page
    Given I am logged in as admin
    And I am on "certificate-authorities/ng_e2e_ca" page
    And I should see the settings of certificate authority "ng_e2e_ca"

    When I click on the "certificate-authorities-tab-settings-kebab" kebab menu
    And I click on the "certificate-authorities-tab-settings-kebab-disable" button
    Then I should see "disable-cas-modal" modal

    When I click on the "modal-button-disable" button
    Then I should not see "disable-cas-modal" modal
    And I should see "disable-cas-success" alert

    When I click on the "certificate-authorities-tab-settings-kebab" kebab menu
    And I click on the "certificate-authorities-tab-settings-kebab-enable" button
    Then I should see "enable-cas-modal" modal

    When I click on the "modal-button-enable" button
    Then I should not see "enable-cas-modal" modal
    And I should see "enable-cas-success" alert

  @test
  Scenario: Rename the sub-CA
    Given I am logged in as admin
    And I am on "certificate-authorities/ng_e2e_ca" page
    And I should see the settings of certificate authority "ng_e2e_ca"

    When I click on the "certificate-authorities-tab-settings-kebab" kebab menu
    And I click on the "certificate-authorities-tab-settings-kebab-rename" button
    Then I should see "rename-ca-modal" modal

    When I type in the "modal-textbox-new-name" textbox text "ng_e2e_ca_renamed"
    And I click on the "modal-button-rename" button
    Then I should not see "rename-ca-modal" modal
    And I should see "rename-ca-success" alert
    And I should be on "certificate-authorities/ng_e2e_ca_renamed" page
    And I should see "ng_e2e_ca_renamed" in the "certificate-authorities-tab-settings-textbox-cn" textbox
    And the certificate authority "ng_e2e_ca_renamed" should exist

  @test
  Scenario: Delete the renamed sub-CA (disabled first)
    Given I am logged in as admin
    And I am on "certificate-authorities" page

    When I search for "ng_e2e_ca_renamed" in the data table
    And I select entry "ng_e2e_ca_renamed" in the data table
    Then I should see "ng_e2e_ca_renamed" entry selected in the data table

    When I click on the "certificate-authorities-button-delete" button
    Then I should see "delete-cas-modal" modal
    And I should see the "modal-checkbox-disable-first" checkbox is checked

    When I click on the "modal-button-delete" button
    Then I should not see "delete-cas-modal" modal
    And I should see "remove-cas-success" alert
    And the certificate authority "ng_e2e_ca_renamed" should not exist

    When I search for "ng_e2e_ca_renamed" in the data table
    Then I should not see "ng_e2e_ca_renamed" entry in the data table

  @cleanup
  Scenario: Remove the sub-CAs of the tests
    Given I delete certificate authority "ng_e2e_ca"
    And I delete certificate authority "ng_e2e_ca_renamed"

  @seed
  Scenario: Create two sub-CAs for the bulk operations
    Given certificate authority "ng_e2e_bulk1" exists with subject "CN=NG E2E Bulk 1,O=IPA.TEST"
    And certificate authority "ng_e2e_bulk2" exists with subject "CN=NG E2E Bulk 2,O=IPA.TEST"

  @test
  Scenario: Disable, enable and delete several sub-CAs
    Given I am logged in as admin
    And I am on "certificate-authorities" page

    When I search for "ng_e2e_bulk1" in the data table
    And I select entry "ng_e2e_bulk1" in the data table
    And I search for "ng_e2e_bulk2" in the data table
    And I select entry "ng_e2e_bulk2" in the data table
    And I click on the "certificate-authorities-button-disable" button
    Then I should see "disable-cas-modal" modal

    When I click on the "modal-button-disable" button
    Then I should see "disable-cas-success" alert
    And the "disable-cas-success" element should contain "2 certificate authorities disabled"

    When I search for "ng_e2e_bulk" in the data table
    And I check entry "ng_e2e_bulk1" in the data table
    And I check entry "ng_e2e_bulk2" in the data table
    And I click on the "certificate-authorities-button-enable" button
    And I click on the "modal-button-enable" button
    Then I should see "enable-cas-success" alert

    When I check entry "ng_e2e_bulk1" in the data table
    And I check entry "ng_e2e_bulk2" in the data table
    And I click on the "certificate-authorities-button-delete" button
    Then I should see "delete-cas-modal" modal

    When I click on the "modal-button-delete" button
    Then I should not see "delete-cas-modal" modal
    And I should see "remove-cas-success" alert
    And the certificate authority "ng_e2e_bulk1" should not exist
    And the certificate authority "ng_e2e_bulk2" should not exist

  @cleanup
  Scenario: Remove the bulk sub-CAs
    Given I delete certificate authority "ng_e2e_bulk1"
    And I delete certificate authority "ng_e2e_bulk2"
