Feature: Certificates
  Search, details, revoke, remove hold, download and issue of certificates
  (legacy certificate.js: cert search and details facets)

  @seed
  Scenario: Create the host and a certificate of its HTTP service
    Given the certificate test host "ngcerttest.ipa.test" exists
    And a certificate is issued for service "HTTP/ngcerttest.ipa.test@IPA.TEST"

  @test
  Scenario: Certificates are in the authentication menu
    Given I am logged in as admin
    And I am on the certificates page
    Then I should see "certificates-table" element
    And the navigation should contain the "nav-link-certificates" link

  @test
  Scenario: Issue a certificate for a new service principal
    Given I am logged in as admin
    And I am on the certificates page
    When I click on the "certificates-button-issue" button
    Then I should see "issue-certificate-modal" modal
    When I type in the "modal-textbox-principal" textbox text "HTTP/ngcerttest.ipa.test@IPA.TEST"
    And I click on the "modal-checkbox-add-principal" checkbox
    And I choose "caIPAserviceCert" in the "modal-select-profile" form select
    And I paste the test certificate request for "ngcerttest.ipa.test" into the "modal-textbox-csr" textbox
    And I click on the "modal-button-issue" button
    Then I should see "issue-certificate-modal-result" element
    And I should see "certificate-requested" alert
    When I click on the "modal-button-view-certificate" button
    Then the "certificate-details-subject" element should contain "CN=ngcerttest.ipa.test,O=IPA.TEST"
    And the "certificate-details-status" element should contain "Valid"
    And the "certificate-details-cacn" element should contain "ipa"
    And the "certificate-details-owner-service" element should contain "HTTP/ngcerttest.ipa.test@IPA.TEST"
    And the "certificate-details-san-dnsname" element should contain "ngcerttest.ipa.test"
    And the certificate chain should have 2 certificates

  @test
  Scenario: Issuing without a CSR shows the required fields
    Given I am logged in as admin
    And I am on the certificates page
    When I click on the "certificates-button-issue" button
    And I click on the "modal-button-issue" button
    Then the "issue-certificate-modal" element should contain "Enter the principal of the certificate"
    And the "issue-certificate-modal" element should contain "Paste a certificate signing request"
    When I click on the "modal-button-cancel" button
    Then I should not see "issue-certificate-modal" modal

  @test
  Scenario: Search certificates by subject, status and owner
    Given I am logged in as admin
    And I am on the certificates page
    When I search certificates by subject "ngcerttest.ipa.test"
    Then the certificates table should list "CN=ngcerttest.ipa.test,O=IPA.TEST" with status "Valid"
    And I should see "certificates-filter-chip-subject" element
    When I choose "VALID" in the "certificates-select-status" form select
    Then the certificates table should list "CN=ngcerttest.ipa.test,O=IPA.TEST" with status "Valid"
    When I click on the "certificates-button-advanced-search" button
    And I type in the "certificates-filter-textbox-service" textbox text "HTTP/ngcerttest.ipa.test@IPA.TEST"
    And I click on the "certificates-filter-button-search" button
    Then I should see "certificates-filter-chip-service" element
    And the certificates table should list "CN=ngcerttest.ipa.test,O=IPA.TEST" with status "Valid"
    When I click on the "certificates-button-clear-filters" button
    Then I should not see "certificates-active-filters" element

  @test
  Scenario: Advanced search validates serial numbers and dates
    Given I am logged in as admin
    And I am on the certificates page
    When I click on the "certificates-button-advanced-search" button
    And I type in the "certificates-filter-textbox-min-serial-number" textbox text "abc"
    Then I should see the "certificates-filter-button-search" button is disabled
    When I type in the "certificates-filter-textbox-min-serial-number" textbox text "0x1"
    And I type in the "certificates-filter-textbox-validnotafter-from" textbox text "2026-01-01"
    And I type in the "certificates-filter-textbox-subject" textbox text "ngcerttest.ipa.test"
    And I click on the "certificates-filter-checkbox-exactly" checkbox
    Then I should see the "certificates-filter-button-search" button is enabled
    When I click on the "certificates-filter-button-search" button
    Then I should see "certificates-filter-chip-min-serial-number" element
    And I should see "certificates-filter-chip-validnotafter-from" element
    And I should see "certificates-filter-chip-exactly" element
    And the certificates table should list "CN=ngcerttest.ipa.test,O=IPA.TEST" with status "Valid"
    When I type in the "certificates-filter-textbox-max-serial-number" textbox text "1"
    And I click on the "certificates-filter-button-search" button
    Then the certificates table should be empty

  @test
  Scenario: Show and download a certificate
    Given I am logged in as admin
    When I open the certificate of "ngcerttest.ipa.test" with status "VALID"
    Then I should see "certificate-details-section-fingerprints" element
    And I should see "certificate-details-section-chain" element
    And the "certificate-details-pem" element should contain "-----BEGIN CERTIFICATE-----"
    When I click on the "certificate-details-button-download" button
    And I click on the "certificate-details-download-pem" button
    Then a downloaded file name should contain ".pem"
    When I click on the "certificate-details-button-download" button
    And I click on the "certificate-details-download-der" button
    Then a downloaded file name should contain ".der"
    When I click on the "certificate-details-button-download" button
    And I click on the "certificate-details-download-chain" button
    Then a downloaded file name should contain "-chain.pem"

  @test
  Scenario: Put a certificate on hold, find it and remove the hold
    Given I am logged in as admin
    When I open the certificate of "ngcerttest.ipa.test" with status "VALID"
    Then I should see the "certificate-details-button-remove-hold" button is disabled
    When I click on the "certificate-details-button-revoke" button
    Then I should see "revoke-certificate-modal" modal
    And the "modal-select-ca" select should have value "ipa"
    When I choose "6" in the "modal-select-revocation-reason" form select
    And I click on the "modal-button-revoke" button
    Then I should see "certificate-revoked" alert
    And the "certificate-details-status" element should contain "Revoked (Certificate hold)"
    And the "certificate-details-revocation-reason" element should contain "Certificate hold"
    And I should see the "certificate-details-button-revoke" button is disabled
    When I navigate to "certificates?subject=ngcerttest.ipa.test&exactly=true&revocation_reason=6" page
    Then the certificates table should list "CN=ngcerttest.ipa.test,O=IPA.TEST" with status "Revoked"
    When I open the first certificate found by "subject=ngcerttest.ipa.test&exactly=true&revocation_reason=6"
    Then the "certificate-details-revocation-reason" element should contain "Certificate hold"
    When I click on the "certificate-details-button-remove-hold" button
    Then I should see "remove-hold-certificate-modal" modal
    When I click on the "modal-button-remove-hold" button
    Then I should see "certificate-hold-removed" alert
    And the "certificate-details-status" element should contain "Valid"

  @test
  Scenario: Revoke a certificate for good
    Given I am logged in as admin
    When I open the certificate of "ngcerttest.ipa.test" with status "VALID"
    And I click on the "certificate-details-button-revoke" button
    And I choose "1" in the "modal-select-revocation-reason" form select
    And I click on the "modal-button-revoke" button
    Then I should see "certificate-revoked" alert
    And the "certificate-details-status" element should contain "Revoked (Key compromise)"
    And I should see the "certificate-details-button-remove-hold" button is disabled
    When I navigate to "certificates?subject=ngcerttest.ipa.test&exactly=true&status=REVOKED" page
    Then the certificates table should list "CN=ngcerttest.ipa.test,O=IPA.TEST" with status "Revoked"

  @seed
  Scenario: Create a sub-CA for the test certificates
    Given the certificate test sub-CA "ngcertsub" with CA ACL "ngcertsub_acl" exists

  @test
  Scenario: Issue a certificate from a sub-CA
    Given I am logged in as admin
    And I am on the certificates page
    When I click on the "certificates-button-issue" button
    And I type in the "modal-textbox-principal" textbox text "HTTP/ngcerttest.ipa.test@IPA.TEST"
    And I choose "ngcertsub" in the "modal-select-ca" form select
    And I choose "caIPAserviceCert" in the "modal-select-profile" form select
    And I paste the test certificate request for "ngcerttest.ipa.test" into the "modal-textbox-csr" textbox
    And I click on the "modal-button-issue" button
    Then I should see "issue-certificate-modal-result" element
    When I click on the "modal-button-view-certificate" button
    Then the "certificate-details-cacn" element should contain "ngcertsub"
    And the "certificate-details-issuer" element should contain "CN=ngcertsub test CA,O=IPA.TEST"
    And the certificate chain should have 3 certificates
    And the page URL should contain "?cacn=ngcertsub"
    When I click on the "certificate-details-button-revoke" button
    Then the "modal-select-ca" select should have value "ngcertsub"
    When I click on the "modal-button-revoke" button
    Then I should see "certificate-revoked" alert
    And the "certificate-details-status" element should contain "Revoked (Unspecified)"

  @cleanup
  Scenario: Delete the test host, its certificates and the sub-CA
    Given I delete host "ngcerttest.ipa.test"
    And I delete the certificate test sub-CA "ngcertsub" with CA ACL "ngcertsub_acl"
