# Identity and self-service

`whoami` identifies the authenticated object. The login flow reads that
object's details and builds `state.global.identity`.

API 2.259 adds `has_management_role`, based on the caller's transitive IPA
privilege membership. The UI uses this flag or membership in `admins` to
select management navigation. An unrelated group or empty role does not
select the management UI. Older servers use role lookups as a fallback.

Ordinary IPA users receive Profile, OTP and personal-vault routes. AD users
receive their profile route. `/active-users` redirects self-service users to
`/profile`; another user's detail route redirects before mounting components
that fetch its data. The own-profile editor does not fetch an all-user picker.
Memberships are shown read-only.

Menus and route guards are presentation controls. LDAP ACIs enforce user-entry
privacy and group-write permissions for the API, CLI and direct LDAP access.
See [privacy defaults](../../../../../doc/ng/privacy-defaults.md).

The user menu contains the profile link, password change, preferences, version
information and logout. Password changes use the current password and OTP
where required. Session expiration and principal changes are handled by the
shared RPC layer. A principal change reloads the application to clear cached
data from the previous session.
