Feature: HBAC test
  Simulate host-based access control (legacy hbactest wizard): user,
  target host and service (each also as external name), rules with the
  include enabled / disabled options, run the test and inspect the
  matched and unmatched rules.

  @seed
  Scenario: Create the HBAC test data
    Given User "hbt-user1" "HBAC" "Tester" exists and is using password "Secret123"
    And host "hbt-host1.ipa.test" exists
    And HBAC rule "hbt-allow" allows user "hbt-user1" to access "hbt-host1.ipa.test" via "sshd"
    And HBAC rule "hbt-other" allows user "admin" to access "hbt-host1.ipa.test" via "ftp"
    And disabled HBAC rule "hbt-disabled" applies to anyone

  @test
  Scenario: Access is granted by the enabled rules
    Given I am logged in as admin
    And I am on "hbac-test" page
    When I choose "hbt-user1" in the HBAC test "user" step
    And I go to the next HBAC test step
    Then I should be on "hbac-test/target-host" page

    When I choose "hbt-host1.ipa.test" in the HBAC test "targethost" step
    And I go to the next HBAC test step
    And I choose "sshd" in the HBAC test "service" step
    And I go to the next HBAC test step
    Then I should be on "hbac-test/rules" page

    When I go to the next HBAC test step
    Then I should be on "hbac-test/run-test" page
    And the HBAC test request should show "hbt-user1" for "user"
    And the HBAC test request should show "hbt-host1.ipa.test" for "targethost"
    And the HBAC test request should show "sshd" for "service"
    And the HBAC test request should show "All enabled rules" for "rules"

    When I run the HBAC test
    Then the HBAC test should report access "granted"

    # other features may have added rules: show them all
    When I show 100 HBAC test results per page
    Then I should see the HBAC test result "hbt-allow" as "Yes"
    And I should see the HBAC test result "hbt-other" as "No"
    And I should not see the HBAC test result "hbt-disabled"

  @test
  Scenario: Matched and unmatched filters and rule details
    Given I am logged in as admin
    And I am on "hbac-test" page
    When I choose "hbt-user1" in the HBAC test "user" step
    And I open the HBAC test step "targethost"
    And I choose "hbt-host1.ipa.test" in the HBAC test "targethost" step
    And I open the HBAC test step "service"
    And I choose "sshd" in the HBAC test "service" step
    And I open the HBAC test step "rules"
    And I check the HBAC test rule "hbt-allow"
    And I check the HBAC test rule "hbt-other"
    And I open the HBAC test step "run"
    Then the HBAC test request should show "Selected rules: hbt-allow, hbt-other" for "rules"

    When I run the HBAC test
    Then the HBAC test should report access "granted"
    And I should see the HBAC test result "hbt-allow" as "Yes"
    And I should see the HBAC test result "hbt-other" as "No"

    When I expand the details of HBAC test result "hbt-other"
    Then the details of HBAC test result "hbt-other" should show "Users: admin"
    And the details of HBAC test result "hbt-other" should show "Hosts: hbt-host1.ipa.test"
    And the details of HBAC test result "hbt-other" should show "Services: ftp"

    When I click on the "hbac-test-checkbox-matched" checkbox
    Then I should not see the HBAC test result "hbt-allow"
    And I should see the HBAC test result "hbt-other" as "No"

    When I click on the "hbac-test-checkbox-matched" checkbox
    And I click on the "hbac-test-checkbox-unmatched" checkbox
    Then I should see the HBAC test result "hbt-allow" as "Yes"
    And I should not see the HBAC test result "hbt-other"

  @test
  Scenario: External user, host and service are denied by a selected rule
    Given I am logged in as admin
    And I am on "hbac-test" page
    When I specify the external "user" "outsider" in the HBAC test
    Then the HBAC test "user" step should have "Selected (external): outsider" selected

    When I go to the next HBAC test step
    And I specify the external "targethost" "external.example.com" in the HBAC test
    And I go to the next HBAC test step
    And I specify the external "service" "hbt-service" in the HBAC test
    And I go to the next HBAC test step
    And I check the HBAC test rule "hbt-allow"
    And I go to the next HBAC test step
    Then the HBAC test request should show "outsider (external)" for "user"
    And the HBAC test request should show "external.example.com (external)" for "targethost"
    And the HBAC test request should show "hbt-service (external)" for "service"

    When I run the HBAC test
    Then the HBAC test should report access "denied"
    And I should see the HBAC test result "hbt-allow" as "No"

  @test
  Scenario: Disabled rules are tested on request
    Given I am logged in as admin
    And I am on "hbac-test" page
    When I choose "hbt-user1" in the HBAC test "user" step
    And I open the HBAC test step "targethost"
    And I choose "hbt-host1.ipa.test" in the HBAC test "targethost" step
    And I open the HBAC test step "service"
    And I choose "sshd" in the HBAC test "service" step
    And I open the HBAC test step "rules"
    And I click on the "hbac-test-checkbox-include-disabled" checkbox
    Then I should see the "hbac-test-checkbox-include-disabled" checkbox is checked

    When I open the HBAC test step "run"
    Then the HBAC test request should show "All disabled rules" for "rules"

    When I run the HBAC test
    Then the HBAC test should report access "granted"

    When I show 100 HBAC test results per page
    Then I should see the HBAC test result "hbt-disabled" as "Yes"
    And I should see the HBAC test result "hbt-disabled" with status "Disabled"
    And I should not see the HBAC test result "hbt-allow"

  @test
  Scenario: Missing values are listed with links to their steps
    Given I am logged in as admin
    And I am on "hbac-test/run-test" page
    Then the HBAC test request should show "Not selected" for "user"

    When I run the HBAC test
    Then I should see "hbac-test-validation-modal" modal
    And the HBAC test validation should list "user"
    And the HBAC test validation should list "targethost"
    And the HBAC test validation should list "service"

    When I click on the "hbac-test-validation-link-targethost" button
    Then I should not see "hbac-test-validation-modal" modal
    And I should be on "hbac-test/target-host" page

  @test
  Scenario: Errors of the server are shown
    Given I am logged in as admin
    And I am on "hbac-test" page
    When I specify the external "user" "someone@ad.example.com" in the HBAC test
    And I open the HBAC test step "run"
    And I click on the "hbac-test-request-targethost-button-change" button
    And I choose "hbt-host1.ipa.test" in the HBAC test "targethost" step
    And I open the HBAC test step "service"
    And I choose "sshd" in the HBAC test "service" step
    And I open the HBAC test step "run"
    And I run the HBAC test
    Then the HBAC test should show the error "No trusted domain is configured"

  @test
  Scenario: New test starts over
    Given I am logged in as admin
    And I am on "hbac-test" page
    When I choose "hbt-user1" in the HBAC test "user" step
    And I open the HBAC test step "rules"
    And I check the HBAC test rule "hbt-allow"
    And I open the HBAC test step "run"
    Then the HBAC test request should show "hbt-user1" for "user"

    When I click on the "hbac-test-button-new-test" button
    Then I should be on "hbac-test/user" page
    And the HBAC test "user" step should not have "Selected: hbt-user1" selected

    When I open the HBAC test step "run"
    Then the HBAC test request should show "All enabled rules" for "rules"
    And the HBAC test request should show "Not selected" for "targethost"

  @cleanup
  Scenario: Delete the HBAC test data
    Given I remove the HBAC test object "hbacrule" "hbt-allow"
    And I remove the HBAC test object "hbacrule" "hbt-other"
    And I remove the HBAC test object "hbacrule" "hbt-disabled"
    And I remove the HBAC test object "host" "hbt-host1.ipa.test"
    And I remove the HBAC test object "user" "hbt-user1"
