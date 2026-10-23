# THROWAWAY TEST KEYS. DO NOT TRUST, DO NOT REUSE

These PKCS#12 files hold private keys of the **isolated lab realm
`IPA.TEST`**. That realm ran in the disposable podman container `dogtag1`
(FreeIPA 4.13.4 + Dogtag 11.9, network `ipang-test`) and exists only to
produce golden test data for freeipa-ng. The keys protect nothing. They
are published on purpose, so that tests can check the decryption and
unwrapping formats Dogtag produces.

Never import them into a trust store, and never use them anywhere else.
Any certificate chaining to `CN=Certificate Authority,O=IPA.TEST` is a
lab artefact.

| File | NSS nickname in `/etc/pki/pki-tomcat/alias` | Use in tests |
|---|---|---|
| `ca-signing.p12` | `caSigningCert cert-pki-ca` (RSA 3072, serial `0x2e0ccd547e01aaef262fcbedb9e38d34`) | unwrap the Custodia/LWCA `PKIArchiveOptions` in `../custodia/`; verify CRL, OCSP and issued-certificate signatures |
| `kra-storage.p12` | `storageCert cert-pki-kra` (RSA 2048) | decrypt `privateKeyData` of the `keyRecord` entries in `../ldif/o=ipaca.ldif` |
| `kra-transport.p12` | `transportCert cert-pki-kra` (RSA 2048) | unwrap `transWrappedSessionKey` in the archival/recovery requests in `../ipa-wire/` and `../rest/kra/` |

- Password for all three files: `Secret123`.
- Export command (run inside the container):
  `pk12util -o <file>.p12 -n '<nickname>' -d /etc/pki/pki-tomcat/alias
  -k /etc/pki/pki-tomcat/alias/pwdfile.txt -w <file containing Secret123>`.
  The script is `contrib/ng/capture-golden.sh keys`.
- All three files load with `cryptography`
  `pkcs12.load_key_and_certificates(data, b'Secret123')`. This was checked
  with python3-cryptography 43.0.0.
- No other private keys are shipped. End-entity keys, the asymmetric vault
  key and the ACME account keys stayed in the container.
