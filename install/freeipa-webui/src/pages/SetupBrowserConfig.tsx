import React from "react";
import {
  ChromeIcon,
  DownloadIcon,
  EdgeIcon,
  FirefoxBrowserIcon,
} from "@patternfly/react-icons";
import LoginPagesLayout from "src/components/LoginPages/LoginPagesLayout";
import RichText from "src/components/LoginPages/RichText";
import { useTranslation } from "src/i18n";

const browsers = [
  { id: "firefox", name: "Firefox", Icon: FirefoxBrowserIcon },
  { id: "chrome", name: "Chrome", Icon: ChromeIcon },
  { id: "edge", name: "Edge", Icon: EdgeIcon },
] as const;

const SetupBrowserConfig = () => {
  const { t } = useTranslation("login-pages");
  const [browser, setBrowser] =
    React.useState<(typeof browsers)[number]["id"]>("firefox");
  const firefox = browser === "firefox";
  const renderers = {
    host: () => (
      <code>{firefox ? window.location.origin : window.location.hostname}</code>
    ),
    policy: () => <code>{browser}://policy</code>,
  };

  return (
    <LoginPagesLayout
      guide
      title={t("browserSetup.title")}
      subtitle={t("browserSetup.intro")}
    >
      <div
        className="ipa-browsers"
        role="group"
        aria-label={t("browserSetup.choose")}
      >
        {browsers.map(({ id, name, Icon }) => (
          <button
            key={id}
            type="button"
            data-cy={`browser-config-${id}`}
            aria-pressed={id === browser}
            onClick={() => setBrowser(id)}
          >
            <Icon aria-hidden />
            {name}
          </button>
        ))}
      </div>
      <ol className="ipa-steps" aria-live="polite">
        <li>
          <RichText
            text={t(
              firefox ? "browserSetup.preferences" : "browserSetup.allowlist"
            )}
            renderers={renderers}
          />
        </li>
        <li>
          <RichText
            text={t(firefox ? "browserSetup.trust" : "browserSetup.check")}
            renderers={renderers}
          />
        </li>
        <li>{t("browserSetup.finish")}</li>
      </ol>
      <aside>
        <h2>{t("browserSetup.ca")}</h2>
        <p>{t("browserSetup.verify")}</p>
        <a href="/ipa/config/ca.crt" download="ca.crt">
          <DownloadIcon aria-hidden />
          {t("browserSetup.download")}
        </a>
      </aside>
    </LoginPagesLayout>
  );
};

export default SetupBrowserConfig;
