# Theming, branding and preferences

## Dark mode

PatternFly 6 switches all design tokens when `pf-v6-theme-dark` is set on
`<html>` (`src/theme/theme.ts`). The theme preference (`system`, `light`,
`dark`) is chosen with the masthead toggle or in Customization and stored
per browser; `system` follows `prefers-color-scheme`.

Rules for components:

- Only PatternFly components and PF utility classes.
- No hard-coded colours (`#fff`, `rgb(...)`, named colours) in components or
  CSS. Use semantic tokens, e.g.
  `var(--pf-t--global--text--color--regular)`,
  `var(--pf-t--global--background--color--secondary--default)`,
  `var(--pf-t--global--color--brand--default)`,
  `var(--pf-t--global--color--status--{success,warning,danger}--default)`.
  (Exception: the OTP QR code keeps black on white for scanners.)
- Check new pages in both themes.

## Branding

`src/branding/branding.ts` is the single source of the product name
("freeipa-ng"), the browser title base ("Identity Management"), the About link, the UI version and the logos
(`public/assets/images`). Use `useBranding()` in components and
`pageTitle()` for titles; never hard-code product names. Build-time
overrides: `VITE_BRAND_PRODUCT_NAME`, `VITE_BRAND_TITLE`,
`VITE_BRAND_WEBSITE_URL`.

The application header and public pages pair the product name with the left-hand mark of `product-name.png`. Keep the mark in the first 100 by 90 pixels when replacing the artwork.

## Preferences

`src/preferences/preferences.ts` (`usePreferences()`, `getPreferences()`,
`setPreferences()`): `tablePageSize` (legacy "Customization", default page
size of all list pages via `useListPageSearchParams`), `language`, `theme`.
Stored in `localStorage` under `freeipa-ng.ui.preferences`.

## Build

- Every route is a lazily loaded chunk (`lazyPage`); Rollup builds the
  shared chunks. Do not add `manualChunks` for React/PatternFly: vendor
  chunks created circular chunk imports and React was undefined at start-up.
  The topology libraries end up in the topology graph's chunk only.
- Production builds have no source maps (`VITE_SOURCEMAP=true` to enable).
