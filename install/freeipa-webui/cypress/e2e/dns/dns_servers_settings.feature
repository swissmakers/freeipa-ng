Feature: DNS Servers
    Configure DNS servers

    @test
    Scenario: Change SOA name
        Given I am logged in as admin
        And I am on "dns-servers/webui.ipa.test" page

        When I change SOA name to "my-soa-name"
        Then I should see "my-soa-name" in the "dns-servers-tab-settings-textbox-idnssoamname" textbox

        When I click on the "dns-servers-tab-settings-button-save" button
        Then I should see "my-soa-name" in the "dns-servers-tab-settings-textbox-idnssoamname" textbox
        And I should see "success" alert

    @test
    Scenario: Add new forwarder
        # A forwarder left behind by an earlier, failed run would make the
        # added value a duplicate.
        Given DNS server "webui.ipa.test" has no forwarders and forward policy "only"
        And I am logged in as admin
        And I am on "dns-servers/webui.ipa.test" page

        When I add new forwarder to "192.168.44.66"
        Then I should see "192.168.44.66" in the "dns-servers-tab-settings-textbox-idnsforwarders" textbox list

        When I click on the "dns-servers-tab-settings-button-save" button
        Then I should see "192.168.44.66" in the "dns-servers-tab-settings-textbox-idnsforwarders" textbox list
        And I should see "success" alert

    @test
    Scenario: Remove forwarder
        Given I am logged in as admin
        And I am on "dns-servers/webui.ipa.test" page

        When I remove forwarder "192.168.44.66"
        Then I should not see "192.168.44.66" in the "dns-servers-tab-settings-textbox-idnsforwarders" textbox list

        When I click on the "dns-servers-tab-settings-button-save" button
        Then I should not see "192.168.44.66" in the "dns-servers-tab-settings-textbox-idnsforwarders" textbox list
        And I should see "success" alert

    @test
    Scenario: Select forward policy
        # Start from a known policy so that selecting "first" is a change and
        # enables the Save button (independent of earlier runs).
        Given DNS server "webui.ipa.test" has no forwarders and forward policy "only"
        And I am logged in as admin
        And I am on "dns-servers/webui.ipa.test" page

        When I click on the "dns-servers-tab-settings-radio-forward-first" radio button
        Then I should see the "dns-servers-tab-settings-radio-forward-first" radio button is selected

        When I click on the "dns-servers-tab-settings-button-save" button
        Then I should see the "dns-servers-tab-settings-radio-forward-first" radio button is selected
        And I should see "success" alert

    @cleanup
    Scenario: Set DNS server to default values
        Given I reset DNS server "webui.ipa.test" SOA name to "webui.ipa.test", remove its forwarders and set forward policy to "only"
