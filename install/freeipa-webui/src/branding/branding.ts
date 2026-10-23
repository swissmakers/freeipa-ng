/**
 * Product branding: the single place that defines names, logos and links.
 *
 * Distributions can rebrand at build time without code changes through
 * Vite environment variables (e.g. in .env.production.local):
 *   VITE_BRAND_PRODUCT_NAME   product name shown in About/login ("freeipa-ng")
 *   VITE_BRAND_TITLE          base of the browser title ("Identity Management")
 *   VITE_BRAND_WEBSITE_URL    project website linked from About/login
 *   VITE_BRAND_LEGACY_UI_URL  URL of the classic web UI ("/ipa/ui/")
 * Logos are files in public/assets/images (the RPM spec may replace them,
 * see freeipa.spec.in).
 */
import React from "react";
import headerLogo from "/assets/images/header-logo.png";
import productNameLogo from "/assets/images/product-name.png";
import loginBackground from "/assets/images/login-screen-background.jpg";
import avatarImg from "/assets/images/avatarImg.svg";

/** @public */
export interface Branding {
  productName: string;
  titleBase: string;
  websiteUrl: string;
  legacyUiUrl: string;
  uiVersion: string;
  headerLogo: string;
  loginLogo: string;
  loginBackground: string;
  avatar: string;
}

const env = import.meta.env;

const pick = (value: unknown, fallback: string) =>
  typeof value === "string" && value.trim() !== "" ? value.trim() : fallback;

export const BRANDING: Branding = Object.freeze({
  productName: pick(env.VITE_BRAND_PRODUCT_NAME, "freeipa-ng"),
  titleBase: pick(env.VITE_BRAND_TITLE, "Identity Management"),
  websiteUrl: pick(env.VITE_BRAND_WEBSITE_URL, "https://www.freeipa.org/"),
  legacyUiUrl: pick(env.VITE_BRAND_LEGACY_UI_URL, "/ipa/ui/"),
  uiVersion: pick(env.VITE_UI_VERSION, "dev"),
  headerLogo,
  loginLogo: productNameLogo,
  loginBackground,
  avatar: avatarImg,
});

/** React hook (a hook so branding can become dynamic, e.g. server-provided). */
export const useBranding = (): Branding => React.useMemo(() => BRANDING, []);

/**
 * "Identity Management - <page>"
 * @public
 */
export const pageTitle = (page?: string) =>
  page ? `${BRANDING.titleBase} - ${page}` : BRANDING.titleBase;
