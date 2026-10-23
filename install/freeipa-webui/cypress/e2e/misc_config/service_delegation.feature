Feature: Service delegation rules and targets
  Resource-based constrained delegation (servicedelegationrule_*,
  servicedelegationtarget_*), not available in the legacy UI

  @cleanup
  Scenario: Remove leftovers
    Given I delete service delegation rule "mc-rule-1"
    And I delete service delegation target "mc-target-1"
    And I delete service delegation target "mc-target-2"

  @seed
  Scenario: Create a delegation target
    Given service delegation target "mc-target-1" exists

  @test
  Scenario: The pages are in the Identity menu
    Given I am logged in as admin
    Then the navigation should contain the "nav-link-service-delegation-rules" entry
    And the navigation should contain the "nav-link-service-delegation-targets" entry

  @test
  Scenario: The IPA rule is protected
    Given I am logged in as admin
    And I am on "service-delegation-rules" page
    Then I should see "ipa-http-delegation" entry in the data table
    And the "ipa-http-delegation" row checkbox should be disabled

  @test
  Scenario: Add a rule with a member principal and a target
    Given I am logged in as admin
    And I am on "service-delegation-rules" page
    When I click on the "service-delegation-rules-button-add" button
    And I type in the "add-service-delegation-modal-textbox-cn" textbox text "mc-rule-1"
    And I click on the "modal-button-add-and-edit" button
    Then I should see "add-service-delegation-success" alert
    And I should be on "service-delegation-rules/mc-rule-1" page

    When I click on the "service-delegation-rules-members-button-add" button
    And I search for "HTTP" in the "add-principals-modal" add dialog
    And I select "HTTP/webui1.ipa.test@IPA.TEST" in the "add-principals-modal" add dialog
    And I click on the "modal-button-add" button
    Then I should see "service-delegation-members-success" alert
    And I should see "HTTP/webui1.ipa.test@IPA.TEST" entry in the data table with ID "service-delegation-rules-members-table"

    When I click on the "service-delegation-rules-targets-button-add" button
    And I select "mc-target-1" in the "add-targets-modal" add dialog
    And I click on the "modal-button-add" button
    Then I should see "service-delegation-members-success" alert
    And I should see "mc-target-1" entry in the data table with ID "service-delegation-rules-targets-table"
    And the IPA command "servicedelegationrule-show mc-rule-1" prints "mc-target-1"

  @test
  Scenario: Remove the target and delete the rule
    Given I am logged in as admin
    And I am on "service-delegation-rules/mc-rule-1" page
    When I select "mc-target-1" entry in the data table with ID "service-delegation-rules-targets-table"
    And I click on the "service-delegation-rules-targets-button-remove" button
    And I click on the "modal-button-remove" button
    Then I should see "service-delegation-members-success" alert
    And I should not see "mc-target-1" entry in the data table with ID "service-delegation-rules-targets-table"

    When I click on the "service-delegation-rules-details-button-delete" button
    And I click on the "modal-button-delete" button
    Then I should see "delete-service-delegation-success" alert
    And I should be on "service-delegation-rules" page
    And I should not see "mc-rule-1" entry in the data table

  @test
  Scenario: Add a target with a typed principal and delete it from the list
    Given I am logged in as admin
    And I am on "service-delegation-targets" page
    When I click on the "service-delegation-targets-button-add" button
    And I type in the "add-service-delegation-modal-textbox-cn" textbox text "mc-target-2"
    And I click on the "modal-button-add" button
    Then I should see "add-service-delegation-success" alert
    And I should see "mc-target-2" entry in the data table

    When I open the "mc-target-2" entry
    And I click on the "service-delegation-targets-members-button-add" button
    And I type in the "add-principals-modal-textbox-custom" textbox text "ldap/webui1.ipa.test@IPA.TEST"
    And I click on the "modal-button-add" button
    Then I should see "service-delegation-members-success" alert
    And I should see "ldap/webui1.ipa.test@IPA.TEST" entry in the data table with ID "service-delegation-targets-members-table"

    When I am on "service-delegation-targets" page
    And I check entry "mc-target-2" in the data table
    And I click on the "service-delegation-targets-button-delete" button
    And I click on the "modal-button-delete" button
    Then I should see "delete-service-delegation-success" alert
    And I should not see "mc-target-2" entry in the data table

  @cleanup
  Scenario: Delete the test entries
    Given I delete service delegation rule "mc-rule-1"
    And I delete service delegation target "mc-target-1"
    And I delete service delegation target "mc-target-2"
