# Native certificate services

The native CA and KRA replace the Dogtag services used by FreeIPA. They retain
the supported data and protocol contracts needed by IPA clients and mixed
FreeIPA topologies. The implementation is in `ipaserver/ca/`.

## Processes and storage

Apache handles TLS and client certificates. Its `ipa-ca` mod_wsgi daemon
serves certificate, vault, OCSP and ACME requests. `ipa-ca.service` runs
background jobs, including CRL generation, key synchronization and renewal.
The `ipa` mod_wsgi daemon continues to serve the FreeIPA framework API.

The CA/KRA data remains in the replicated `o=ipaca` suffix. The service uses
local LDAPI authentication and scoped LDAP permissions. Private keys reside
in PKCS#11 tokens; NSS softoken is the default. Hardware modules must be
validated for the target deployment.

| Path | Purpose |
| --- | --- |
| `/etc/ipa/ca/ipa-ca.conf` | Service configuration |
| `/var/lib/ipa/ca/` | Token and service state |
| `/var/log/ipa-ca/` | Audit records |
| `/var/lib/ipa/pki-ca/publish/` | Published CRLs; path retained for compatibility |

## Implementation map

| Module | Responsibility |
| --- | --- |
| `storage/` | LDAP records, codecs and repository operations |
| `token/` | PKCS#11 access, NSS and hardware-token adapters |
| `x509/`, `asn1/` | Certificate and protocol encoding |
| `profile/` | Supported Dogtag profile parsing, defaults and constraints |
| `engine.py`, `lwca.py` | Issuance, revocation and lightweight CAs |
| `kra.py` | Vault key archival and recovery |
| `crl.py`, `ocsp.py` | Revocation publication and responses |
| `acme/` | ACME accounts, orders, challenges and validation |
| `web/` | HTTP authentication, routing and serialization |
| `client.py` | Framework access to native and Dogtag peers |
| `migrate.py`, `install.py` | Conversion, installation and service integration |
| `worker.py`, `audit.py` | Scheduled work and signed audit records |

## Compatibility and limits

The compatibility baseline is FreeIPA 4.13.4 with Dogtag 11.9. The tests in
`ipatests/test_ipaserver/test_ca/` include protocol fixtures and LDAP record
fixtures from an isolated test realm. Synthetic fixture keys are public test
material and must never be used for a real installation.

The replacement serves the CA/KRA operations used by FreeIPA, including
certmonger enrollment, vaults, sub-CAs, OCSP, CRLs and ACME. It is not a general
replacement for every Dogtag product or enrollment protocol. CMC, TPS/TKS,
EST and arbitrary command-executing profile components are outside its scope.

New issuance uses random serial numbers. Existing certificates and their
serials remain readable. The installer checks the time-zone interpretation
of stored Dogtag dates; every CA in a mixed topology must agree on it.

Exactly one server generates the shared CRL. Role changes must be explicit.
Some new algorithms and profile edits must remain disabled while Dogtag peers
are present. See [migration](migration.md) for the mixed-topology rules and
rollback procedure.

## Security behavior

The service takes authenticated client-certificate identity from Apache's
verified TLS environment, not from caller-supplied HTTP headers. Permission
checks apply before CA operations. Profile import and modification reject
components that execute external commands.

ACME http-01 validation rejects loopback, link-local and unspecified addresses.
The optional `validation_deny_self` setting also rejects this server's own
addresses unless explicitly allowed. Apply validation network settings to the
actual address ranges and restart Apache after changing request-service
configuration.

The audit implementation filters event attributes and signs record chains.
Never add credentials, private keys or recovered vault contents to logs.

Use [release status](STATUS.md) for outstanding hardware, renewal, concurrency
and deployment checks. Passing software-token tests does not establish
support for every PKCS#11 device or FIPS policy.
