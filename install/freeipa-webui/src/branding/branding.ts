import React from "react";
import headerLogo from "/assets/images/header-logo.png";
import productNameLogo from "/assets/images/product-name.png";
import avatarImg from "/assets/images/avatarImg.svg";

/** @public */
export interface Branding {
  productName: string;
  titleBase: string;
  websiteUrl: string;
  uiVersion: string;
  headerLogo: string;
  loginLogo: string;
  avatar: string;
}

const env = import.meta.env;

const pick = (value: unknown, fallback: string) =>
  typeof value === "string" && value.trim() !== "" ? value.trim() : fallback;

export const BRANDING: Branding = Object.freeze({
  productName: pick(env.VITE_BRAND_PRODUCT_NAME, "freeipa-ng"),
  titleBase: pick(env.VITE_BRAND_TITLE, "Identity Management"),
  websiteUrl: pick(env.VITE_BRAND_WEBSITE_URL, "https://www.freeipa.org/"),
  uiVersion: pick(env.VITE_UI_VERSION, "dev"),
  headerLogo,
  loginLogo: productNameLogo,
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
