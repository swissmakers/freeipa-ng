import React from "react";
import {
  ChevronDownIcon,
  GlobeIcon,
  ServerIcon,
  ArrowLeftIcon,
} from "@patternfly/react-icons";
import { Link } from "react-router";
import { pageTitle } from "src/branding/branding";
import ProductBrand from "src/branding/ProductBrand";
import {
  isSupportedLanguage,
  LANGUAGE_NAMES,
  SUPPORTED_LANGUAGES,
  useTranslation,
} from "src/i18n";
import "./account.css";

interface LoginPagesLayoutProps {
  title: string;
  subtitle?: string;
  aside?: React.ReactNode;
  guide?: boolean;
  children: React.ReactNode;
}

const LanguageSelector = () => {
  const { t, language, setLanguage } = useTranslation("login-pages");
  return (
    <label className="ipa-language">
      <GlobeIcon aria-hidden />
      <select
        data-cy="login-pages-select-language"
        aria-label={t("layout.language")}
        value={language}
        onChange={({ target: { value } }) => {
          if (isSupportedLanguage(value)) void setLanguage(value);
        }}
      >
        {SUPPORTED_LANGUAGES.map((lang) => (
          <option key={lang} value={lang} lang={lang}>
            {LANGUAGE_NAMES[lang]}
          </option>
        ))}
      </select>
      <ChevronDownIcon aria-hidden />
    </label>
  );
};

const LoginPagesLayout = ({
  title,
  subtitle,
  aside,
  guide,
  children,
}: LoginPagesLayoutProps) => {
  const { t } = useTranslation("login-pages");
  React.useEffect(() => {
    document.title = pageTitle(title);
  }, [title]);

  return (
    <div className={guide ? "ipa-account ipa-guide" : "ipa-account"}>
      <div className="ipa-account-pane">
        <header>
          <ProductBrand />
          <LanguageSelector />
        </header>
        <main>
          {guide && (
            <Link
              className="ipa-back"
              to="/login"
              data-cy="browser-config-link-login"
            >
              <ArrowLeftIcon aria-hidden /> {t("browserSetup.back")}
            </Link>
          )}
          <h1>{title}</h1>
          {subtitle && <p className="ipa-subtitle">{subtitle}</p>}
          {children}
          {aside && <aside>{aside}</aside>}
        </main>
        <footer>
          <span>
            <ServerIcon aria-hidden /> {window.location.host}
          </span>
          {!guide && (
            <Link
              to="/browser-config"
              data-cy="login-pages-link-browser-config"
            >
              {t("layout.browserSetup")}
            </Link>
          )}
        </footer>
      </div>
      <div className="ipa-landscape" aria-hidden="true" />
    </div>
  );
};

export default LoginPagesLayout;
