# Identity, self-service profiles and route guard

Equivalent of the legacy `Application_controller.js:181-275` and
`navigation/menu_spec.js:344-386`.

## Who is logged in

`whoami` tells the object of the identity; the initial batch then reads that
object (`<object>_show --all`). `src/utils/identityUtils.ts`:

| whoami | `identity.kind` | `loggedInUser` / `identity.pkey` | profile page |
|---|---|---|---|
| `user`, `["admin"]` | `user` | `admin` | `/active-users/admin` |
| `idoverrideuser`, `["default trust view", "user@ad.test"]` | `aduser` | `user@ad.test` (`identity.idView` = the view) | `/profile` |
| `host`, `["client.ipa.test"]` | `host` | FQDN | `/profile` |
| `service`, `["HTTP/x@REALM"]` | `service` | principal | `/profile` |

(Before, `loggedInUser` was `arguments.toString()`, which broke AD users,
hosts and services.)

`identity.isAdmin` follows the legacy rule: member of `admins` (directly or
indirectly) **or** of any role (directly or indirectly).
`state.global.profile`:

- `admin`: full admin menu
- `self-service`: not admin (IPA users, hosts, services): Users, OTP tokens,
  Vaults
- `ad-self-service`: AD user that is not admin: Profile only

`identity.displayName` (cn, displayname, gecos, principal, original uid) is
shown in the masthead.

## Route guard

Routes declare the profiles that may use them (`profiles` /
`defaultProfiles`, default admin only, see [02](02-registries.md)). Routes of
other profiles are not part of the route tree, so a self-service user who
types an admin URL lands on the profile page. `/` leads to `/active-users`
for admins and to the profile page otherwise. The server's ACIs stay the
real protection; the guard is about a usable UI.

Self-service-capable routes today: `active-users/**` and `otp-tokens/**`
(core), the vault routes (vaults area), `profile` (self-service area).
Pages used by self-service users must work with reduced rights: use the
`attributelevelrights` helpers (`isWritable` in `utils/ipaObjectUtils.ts`)
and hide actions the user cannot perform (legacy self-service OTP adder:
type and description only).

## User menu

`src/components/UserMenu/`: Profile (profile page of the identity),
Change password (IPA users only, uses the existing reset-password dialog
with current password + OTP), Customization (table page size, language,
theme; stored per browser), About (product, UI/server/API version, realm,
user), Log out (disables silent Kerberos re-login for the browser tab).
The masthead also has the light/dark theme toggle.

## Session

The re-authentication dialog and the reload on principal change are part of
the baseQuery ([01](01-rpc-layer.md)). Logging out keeps the principal
tracker, so a different user logging in afterwards gets a clean reload.
