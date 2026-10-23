# Windows GPO bundle fixtures

Golden fixtures for `ipatests/test_ipaserver/test_winbundle.py`
(design `doc/ng/windows-design.md`, section 9).

| File | Format |
|---|---|
| `machine-registry.pol`, `user-registry.pol` | `Registry.pol` (PReg version 1, [MS-GPREG] 2.1): every value type, the `**del.`, `**delvals.`, `**DeleteValues`, `**DeleteKeys`, `**soft.` and `**SecureKey` special names, key creation, the default value, `REG_DWORD_BIG_ENDIAN` and a duplicate setting |
| `GptTmpl.inf` | security template as written by `secedit /export`: UTF-16LE with BOM, CRLF, `[Unicode]`, `[System Access]`, `[Event Audit]`, `[Kerberos Policy]`, `[Registry Values]`, `[Privilege Rights]`, `[Service General Setting]`, `[Version]` |
| `audit.csv` | advanced audit policy as written by `auditpol /backup`: UTF-8 with BOM, CRLF, lowercase subcategory GUIDs |
| `gpmc-backup.zip` | GPMC backup layout (`manifest.xml`, `{GUID}/Backup.xml`, `{GUID}/DomainSysvol/GPO/...`) with all four files |
| `lgpo-backup.zip` | `LGPO.exe /b` layout (`{GUID}/DomainSysvol/GPO/Machine/registry.pol`, `.../User/registry.pol`) |
| `unsupported.zip` | a `Registry.pol` plus unsupported `Scripts/` and `Preferences/` content |
| `*.expected.json` | the normalized items and warnings the parsers must produce |

The binary fixtures were generated with an independent encoder that uses
only `struct` and `zipfile` (not `ipaserver.plugins.winbundle`), following
the published formats byte by byte; ZIP members have fixed timestamps so
the files are reproducible.  The expected JSON files were reviewed by hand
against the fixture content.

Fixtures exported from a real Windows machine with LGPO.exe and GPMC are a
lab item (design 16.6, T-12 and T-14) and should be added here when
available.
