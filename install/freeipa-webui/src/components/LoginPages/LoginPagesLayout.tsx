import React from "react";
// PatternFly
import {
  FormSelect,
  FormSelectOption,
  ListItem,
  ListVariant,
  LoginFooterItem,
} from "@patternfly/react-core";
// Navigation
import { Link } from "react-router";
// Layout
import { LoginPage } from "src/pages/Login/LoginPage";
// Branding, i18n
import { pageTitle, useBranding } from "src/branding/branding";
import {
  isSupportedLanguage,
  LANGUAGE_NAMES,
  SUPPORTED_LANGUAGES,
  useTranslation,
} from "src/i18n";

interface LoginPagesLayoutProps {
  /** Card title (also the browser title). */
  title: string;
  subtitle?: string;
  /** Text below the card (legacy "aside" of LoginScreen). */
  aside?: React.ReactNode;
  /** Links below the form (certificate login, sync OTP). */
  formFooter?: React.ReactNode;
  formFooterLabel?: string;
  children: React.ReactNode;
}

/** UI language selector for logged-out users (persisted preference). */
const LanguageSelector = () => {
  const { t, language, setLanguage } = useTranslation("login-pages");
  return (
    <FormSelect
      data-cy="login-pages-select-language"
      aria-label={t("layout.language")}
      value={language}
      onChange={(_event, value) => {
        if (isSupportedLanguage(value)) void setLanguage(value);
      }}
    >
      {SUPPORTED_LANGUAGES.map((lang) => (
        <FormSelectOption
          key={lang}
          value={lang}
          label={LANGUAGE_NAMES[lang]}
        />
      ))}
    </FormSelect>
  );
};

/**
 * Common frame of the login, password reset, OTP sync and migration pages:
 * branding, language selector and the footer links of the legacy login
 * screen.
 */
const LoginPagesLayout = ({
  title,
  subtitle,
  aside,
  formFooter,
  formFooterLabel,
  children,
}: LoginPagesLayoutProps) => {
  const { t } = useTranslation("login-pages");
  const branding = useBranding();

  React.useEffect(() => {
    document.title = pageTitle(title);
  }, [title]);

  const footerLinks = (
    <>
      <ListItem>
        <Link to="/browser-config" data-cy="login-pages-link-browser-config">
          {t("layout.browserSetup")}
        </Link>
      </ListItem>
      <ListItem>
        <a href={branding.legacyUiUrl} data-cy="login-pages-link-classic-ui">
          {t("layout.classicUi")}
        </a>
      </ListItem>
      <ListItem>
        <LoginFooterItem
          href={branding.websiteUrl}
          target="_blank"
          rel="noopener noreferrer"
        >
          {t("layout.website")}
        </LoginFooterItem>
      </ListItem>
    </>
  );

  return (
    <LoginPage
      footerListVariants={ListVariant.inline}
      brandImgSrc={branding.loginLogo}
      brandImgAlt={branding.productName}
      backgroundImgSrc={branding.loginBackground}
      loginTitle={title}
      loginSubtitle={subtitle}
      headerUtilities={<LanguageSelector />}
      loginPageContent={aside}
      footerListItems={footerLinks}
      socialMediaLoginContent={formFooter}
      socialMediaLoginAriaLabel={formFooterLabel}
    >
      {children}
    </LoginPage>
  );
};

export default LoginPagesLayout;
