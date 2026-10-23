Feature: Server roles
  Server roles with their status over all servers, the servers of a role
  and the role attributes (legacy topology.js server_role facets).

  @test
  Scenario: List the server roles with their status
    Given I am logged in as admin
    And I open the "server-roles" page
    Then I should see "CA server" entry in the data table
    And I should see "DNS server" entry in the data table
    And I should see "AD trust agent" entry in the data table
    And I should see "Enabled" in the "status" column of "CA server"
    And I should see "Absent" in the "status" column of "AD trust agent"
    And I should see "webui.ipa.test" in the "servers" column of "KRA server"

  @test
  Scenario: Show the role attributes
    Given I am logged in as admin
    And I open the "server-roles" page
    Then the "server-roles-ca-renewal-master" element should contain "webui.ipa.test"
    And the "server-roles-pkinit-servers" element should contain "webui.ipa.test"
    And the "server-roles-dnssec-key-master" element should contain "None"
    And the "server-roles-hidden-servers" element should contain "None"

  @test
  Scenario: Show the servers of a server role
    Given I am logged in as admin
    And I open the "server-roles" page
    When I click on the "server-roles-link-DNS server" link
    Then I should be on "server-roles/DNS%20server" page
    And I should see "webui.ipa.test" entry in the data table
    And I should see "Enabled" in the "status" column of "webui.ipa.test"

    When I click on the "server-role-link-webui.ipa.test" link
    Then I should be on "servers/webui.ipa.test" page

  @test
  Scenario: A role without servers lists none
    Given I am logged in as admin
    And I open the "server-roles/AD%20trust%20agent" page
    Then I should see the "server-role-servers-table-empty" element

  @test
  Scenario: An unknown server role shows a not found page
    Given I am logged in as admin
    When I go to the "server-roles/no-such-role" page
    Then I should see the "server-role-not-found" element
