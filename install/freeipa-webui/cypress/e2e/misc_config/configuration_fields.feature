Feature: Additional configuration fields
  Maximum hostname length and service key type and size (config_mod)

  @seed
  Scenario: Default key type
    Given the service key type and size is "rsa:2048"

  @test
  Scenario: Show the maximum hostname length and change the service key type
    Given I am logged in as admin
    And I am on "configuration" page
    Then I should see "64" in the "configuration-textbox-ipamaxhostnamelength" textbox
    And I should see "rsa:2048" in the "configuration-textbox-ipaservicekeytypesize" textbox

    When I type in the "configuration-textbox-ipaservicekeytypesize" textbox text "rsa:3072"
    And I click on the "configuration-button-save" button
    Then I should see "save-success" alert
    And the IPA command "config-show --raw" prints "ipaservicekeytypesize: rsa:3072"

  @cleanup
  Scenario: Restore the key type
    Given the service key type and size is "rsa:2048"
