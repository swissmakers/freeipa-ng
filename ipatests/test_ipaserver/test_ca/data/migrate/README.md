# Dogtag conversion fixtures

Inputs of `test_migrate.py`, `test_migrate_cscfg.py` and
`test_migrate_ldap.py` (`ipaserver/ca/migrate.py`).

Captured read-only on 2026-10-23 from the reference oracle `dogtag1`
(FreeIPA `ipa-server-4.13.4-1.el10_2`, Dogtag `idm-pki-ca-11.9.0-6`, CA +
KRA + ACME, CRL generator, RSNv3, lab realm `IPA.TEST`; see
`../golden/MANIFEST.md`). Nothing here comes from a production realm.

| File | Source on `dogtag1` | Changes |
|---|---|---|
| `ca-CS.cfg`, `kra-CS.cfg` | `/etc/pki/pki-tomcat/{ca,kra}/CS.cfg` (same as `../golden/config/`) | none (CS.cfg holds no plaintext secret) |
| `ipa-pki-proxy.conf` | `/etc/httpd/conf.d/ipa-pki-proxy.conf` (VERSION 17) | AJP `secret=` replaced by `REDACTED` |
| `acme-engine.conf`, `acme-issuer.conf` | `/etc/pki/pki-tomcat/acme/` | `password=` replaced by `REDACTED` |
| `default.conf` | `/etc/ipa/default.conf` | none |
| `sysrestore.state` | `/var/lib/ipa/sysrestore/sysrestore.state` | none |
| `systemd/ipa.conf` | `/etc/systemd/system/pki-tomcatd@pki-tomcat.service.d/ipa.conf` | none |
| `certmonger/requests/*`, `certmonger/cas/*` | `/var/lib/certmonger/{requests,cas}/` | `key_pin=` replaced by the test PIN `Test.NSS.PIN.12345` |
| `password.conf` | written for the tests | test values only (`internal=Test.NSS.PIN.12345`, `replicationdb=Test.Replication.Secret.678`) |

The NSS database is not copied: the conversion tests use placeholder
database files with the faked `certutil` listing of `test_migrate.py`, and
`TestRealNSSDatabase` builds a Dogtag-like database with `certutil`.
