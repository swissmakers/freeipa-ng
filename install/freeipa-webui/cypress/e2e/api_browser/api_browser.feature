Feature: API browser
  Browse the commands, objects, params and help topics of the IPA API
  (legacy plugins/api_browser.js). The data comes from the server's
  introspection commands, so the scenarios only read and need no test data.

  @test
  Scenario: The menu entry opens the overview
    Given I am logged in as admin
    When I navigate to "api-browser" page
    Then I should see the API browser overview
    And the API browser overview should show the server API version
    And the API browser list should be labelled "Commands"

  @test
  Scenario: Browse commands opens the default command (legacy)
    Given I am logged in as admin
    And I am on "api-browser" page
    And the API browser overview should count the commands and objects
    And I record the API browser requests
    When I click on the "api-browser-link-browse-commands" button
    Then I should be on "api-browser/command/user_show" page
    And the API browser title should be "Command user_show"
    And the API browser doc should contain "Display information about a user."
    And the API browser should show the CLI usage "ipa user-show LOGIN [options]"
    And the API browser example request should call "user_show" with the server API version
    And I should see the API browser "arguments" section
    And I should see the API browser "common-options" section
    And I should see the API browser "output" section
    And the API browser param "uid" should be flagged "required"
    And the API browser should only have used introspection commands for "user_show"

  @test
  Scenario: Filter the commands and open one
    Given I am logged in as admin
    And I am on "api-browser/command/user_show" page
    When I filter the API browser list with "^GROUP_ADD$"
    Then the API browser list should contain exactly "group_add"
    When I open the API browser "command" entry "group_add"
    Then I should be on "api-browser/command/group_add" page
    And the API browser title should be "Command group_add"
    And the API browser filter should be "^GROUP_ADD$"
    And the API browser list should contain exactly "group_add"

  @test
  Scenario: A command shows the schema details of its options
    Given I am logged in as admin
    And I am on "api-browser/command/user_add" page
    Then the API browser title should be "Command user_add"
    And the API browser param "cn" should show "default-from" as "givenname, sn"
    And the API browser param "userpassword" should be flagged "sensitive"
    And the API browser param "krbprincipalexpiration" should show "cli-option" as "--principal-expiration"
    And the API browser example request should call "user_add" with the server API version

  @test
  Scenario: Objects link to their params and methods
    Given I am logged in as admin
    And I am on "api-browser/object/user" page
    Then the API browser title should be "Object user"
    And the API browser list should be labelled "Objects"
    When I click on the "api-browser-param-givenname-link" button
    Then I should be on "api-browser/param/user/givenname" page
    And the API browser title should be "Parameter givenname"
    And the API browser list should be labelled "Parameters of user"
    And the API browser should list "user_add" under "used-by"
    When I click on the "api-browser-command-link-user_add" button
    Then I should be on "api-browser/command/user_add" page
    And the API browser title should be "Command user_add"
    When I click on the "api-browser-object-link" button
    Then I should be on "api-browser/object/user" page
    When I click on the "api-browser-method-link-unlock" button
    Then I should be on "api-browser/command/user_unlock" page

  @test
  Scenario: Objects show the attributes only their schema knows
    Given I am logged in as admin
    And I am on "api-browser" page
    And the API browser overview should count the commands and objects
    And I record the API browser requests
    When I click on the "api-browser-link-browse-objects" button
    Then I should be on "api-browser/object/user" page
    And the API browser object should show "full_name" as "user/1"
    And I should see the API browser "output-params" section
    And the API browser param "memberof_group" should be flagged "outputOnly"
    And the API browser should have asked for the schema of "user"
    When I click on the "api-browser-param-memberof_group-link" button
    Then I should be on "api-browser/param/user/memberof_group" page
    And the API browser title should be "Parameter memberof_group"
    And the API browser list should contain "memberof_group"
    When I open the API browser "param" entry "has_keytab"
    Then I should be on "api-browser/param/user/has_keytab" page
    And the API browser title should be "Parameter has_keytab"
    When I open the API browser "param" entry "krbprincipalexpiration"
    Then I should be on "api-browser/param/user/krbprincipalexpiration" page
    When I click on the "api-browser-command-link-user_mod" button
    Then I should be on "api-browser/command/user_mod" page
    When I click on the "api-browser-param-krbprincipalexpiration-link" button
    Then I should be on "api-browser/param/user/krbprincipalexpiration" page

  @test
  Scenario: Browse the help topics
    Given I am logged in as admin
    And I am on "api-browser" page
    When I click on the "api-browser-toggle-topics" button
    Then the API browser list should be labelled "Topics"
    When I filter the API browser list with "^hbac$"
    And I open the API browser "topic" entry "hbac"
    Then I should be on "api-browser/topic/hbac" page
    And the API browser title should be "Topic hbac"
    And the API browser doc should contain "Host-based access control commands"
    When I click on the "api-browser-topic-link-hbacrule" button
    Then I should be on "api-browser/topic/hbacrule" page
    And the API browser should list "hbacrule_add" under "topic-commands-list"

  @test
  Scenario: Unknown items are reported
    Given I am logged in as admin
    When I navigate to "api-browser/command/no_such_command" page
    Then I should see the API browser not found message
    When I click on the "api-browser-link-overview" button
    Then I should be on "api-browser" page
    And I should see the API browser overview
