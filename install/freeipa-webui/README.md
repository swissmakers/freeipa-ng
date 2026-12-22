# freeipa-ng web UI

The React and PatternFly application is part of the main freeipa-ng repository.
The main entry point is `/ipa/ui/`. The login page offers password, Kerberos and
certificate authentication. The browser setup guide at `/ipa/ui/browser-config`
uses the current server name. The older UI remains available for compatibility at
`/ipa/legacy-ui/` without a link in the application.
There is no separate source checkout or release required.

The UI provides administration and private self-service. Ordinary users open
their own profile and can manage their password, OTP tokens and personal vaults.
The server enforces directory privacy and write permissions independently of
which menu the browser displays.

## Lists and certificates

Lists open with 50 rows unless the URL or a saved browser preference selects
another size. The active user list supports account status, job title and
organisational unit filters. Select a row to show bulk actions.

The certificate list opens on valid certificates ordered by expiry. The next
30 days are a subset of valid certificates. The revoked view includes expired
revocations. Open All to inspect historical entries. A CA record does not
identify the certificate currently installed on a service.

API 2.260 adds `cert_inventory`. It runs `cert_find` with the caller's access,
counts the visible records and returns the requested page. The CA search
limit still applies. Large inventories should be filtered by subject or CA.
The UI uses `cert_find` on older replicas and in advanced search. Advanced
search has its own result limit, independent of the page size.

## Build and test

From this directory with Node.js 22:

```sh
CYPRESS_INSTALL_BINARY=0 npm ci
npm run build
npm test
npm run lint
```

`dist/` contains the production bundle. The main container build performs
these build and unit-test steps and packages the bundle in the server RPM.
The application uses API metadata and JSON-RPC from the server.

## Development

See [development scenarios](developer/README.md) for a container development
server and [the browser test runner](developer/README-ng.md) for Cypress tests
against a disposable freeipa-ng server. Do not use production credentials or
point tests at a production realm.

Component architecture and conventions are documented in
[the UI design guide](doc/designs/ng/00-index.md). Translations are under
`src/i18n/locales/`. English, German, French and Italian catalogs are included;
some pre-existing pages still contain English text.

## Reporting changes

Use the main repository's issue tracker and
[contribution guide](../../CONTRIBUTING.md). Preserve the UI's license and
third-party notices when distributing the bundle.
