Feature: Realm domains
  DNS domains associated with the IPA realm (legacy realmdomains.js)

  @cleanup
  Scenario: The test domain is not configured
    Given realm domain "mc-realm.example" is not configured

  @test
  Scenario: Realm domains list the IPA domain, which cannot be removed
    Given I am logged in as admin
    And I am on "realm-domains" page
    Then I should see realm domain "ipa.test"
    And I should see the "realm-domains-button-save" button is disabled
    And I should see the "realm-domains-button-revert" button is disabled

  @test
  Scenario: Add a realm domain with a forced update
    Given I am logged in as admin
    And I am on "realm-domains" page
    When I add realm domain "mc-realm.example"
    Then I should see realm domain "mc-realm.example"
    And I should see the "realm-domains-button-save" button is enabled

    When I click on the "realm-domains-button-save" button
    Then I should see "realm-domains-check-dns-modal" modal

    When I click on the "modal-button-force-update" button
    Then I should not see "realm-domains-check-dns-modal" modal
    And I should see "realm-domains-updated" alert after the server-side DNS lookup
    And the IPA command "realmdomains-show" prints "mc-realm.example"

  @test
  Scenario: The DNS check rejects a domain without DNS records
    Given I am logged in as admin
    And I am on "realm-domains" page
    When I add realm domain "mc-nodns.example"
    And I click on the "realm-domains-button-save" button
    And I click on the "modal-button-check-dns" button
    Then I should see "realm-domains-error" alert after the server-side DNS lookup
    And the IPA command "realmdomains-show" does not print "mc-nodns.example"

    When I click on the "realm-domains-button-revert" button
    Then I should not see realm domain "mc-nodns.example"

  @test
  Scenario: Remove a realm domain
    Given I am logged in as admin
    And I am on "realm-domains" page
    Then I should see realm domain "mc-realm.example"
    When I remove realm domain "mc-realm.example"
    Then I should not see realm domain "mc-realm.example"

    When I click on the "realm-domains-button-save" button
    And I click on the "modal-button-force-update" button
    Then I should see "realm-domains-updated" alert after the server-side DNS lookup
    And the IPA command "realmdomains-show" does not print "mc-realm.example"

  @cleanup
  Scenario: Remove the test domain
    Given realm domain "mc-realm.example" is not configured
