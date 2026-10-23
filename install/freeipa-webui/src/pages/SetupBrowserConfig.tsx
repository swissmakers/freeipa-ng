import React from "react";
// PatternFly
import {
  Page,
  PageSection,
  Masthead,
  MastheadMain,
  MastheadLogo,
  MastheadBrand,
  Brand,
  List,
  ListComponent,
  OrderType,
  ListItem,
  ExpandableSection,
  Content,
} from "@patternfly/react-core";
// Branding
import { pageTitle, useBranding } from "src/branding/branding";
// Components
import TitleLayout from "src/components/layouts/TitleLayout";
import RichText, { RichTextRenderer } from "src/components/LoginPages/RichText";
// Navigation
import { Link } from "react-router";
// i18n
import { KeyOf, useTranslation } from "src/i18n";

type BrowserSetupKey = KeyOf<"login-pages">;

const CA_CERTIFICATE_URL = "/ipa/config/ca.crt";

const caLink: RichTextRenderer = (content) => (
  <a href={CA_CERTIFICATE_URL} target="_blank" rel="noopener noreferrer">
    {content}
  </a>
);

const loginLink: RichTextRenderer = (content) => (
  <Link to="/login">{content}</Link>
);

/** Numbered list of translated steps. */
const Steps = ({
  steps,
  renderers,
}: {
  steps: BrowserSetupKey[];
  renderers?: Record<string, RichTextRenderer>;
}) => {
  const { t } = useTranslation("login-pages");
  return (
    <List
      component={ListComponent.ol}
      type={OrderType.number}
      className="pf-v6-u-mt-md pf-v6-u-ml-md"
    >
      {steps.map((step) => (
        <ListItem key={step}>
          <RichText text={t(step)} renderers={renderers} />
        </ListItem>
      ))}
    </List>
  );
};

/** Expandable instructions of one browser. */
const BrowserPanel = ({
  id,
  heading,
  children,
}: {
  id: string;
  heading: BrowserSetupKey;
  children: React.ReactNode;
}) => {
  const { t } = useTranslation("login-pages");
  const [isExpanded, setIsExpanded] = React.useState(false);
  return (
    <PageSection hasBodyWrapper={false}>
      <Content component="h2" className="pf-v6-u-mb-md">
        {t(heading)}
      </Content>
      <ExpandableSection
        data-cy={`browser-config-${id}`}
        toggleText={
          isExpanded ? t("browserSetup.showLess") : t("browserSetup.showMore")
        }
        onToggle={() => setIsExpanded(!isExpanded)}
        isExpanded={isExpanded}
        displaySize="lg"
      >
        {children}
      </ExpandableSection>
    </PageSection>
  );
};

/**
 * Browser Kerberos setup (legacy install/html/ssbrowser.html): how to make
 * Firefox, Chrome and Internet Explorer send Kerberos tickets to the IPA
 * server. Available logged in and logged out.
 */
const SetupBrowserConfig = () => {
  const { t } = useTranslation("login-pages");
  const branding = useBranding();

  React.useEffect(() => {
    document.title = pageTitle(t("browserSetup.title"));
  }, [t]);

  const header = (
    <Masthead>
      <MastheadMain>
        <MastheadBrand>
          <MastheadLogo>
            <Brand src={branding.headerLogo} alt={branding.productName} />
          </MastheadLogo>
        </MastheadBrand>
      </MastheadMain>
    </Masthead>
  );

  return (
    <Page masthead={header}>
      <PageSection hasBodyWrapper={false}>
        <TitleLayout
          id="page-title"
          headingLevel="h1"
          text={t("browserSetup.title")}
        />
      </PageSection>
      <BrowserPanel id="firefox" heading="browserSetup.firefox.heading">
        <Content component="p">{t("browserSetup.firefox.intro")}</Content>
        <Steps
          steps={[
            "browserSetup.firefox.importCa",
            "browserSetup.firefox.aboutConfig",
            "browserSetup.firefox.filter",
            "browserSetup.firefox.trustedUris",
            "browserSetup.firefox.domain",
            "browserSetup.firefox.back",
          ]}
          renderers={{ ca: caLink, login: loginLink }}
        />
      </BrowserPanel>
      <BrowserPanel id="chrome" heading="browserSetup.chrome.heading">
        <Content component="p">{t("browserSetup.chrome.intro")}</Content>
        <Content component="h3" className="pf-v6-u-mt-md">
          {t("browserSetup.chrome.importHeading")}
        </Content>
        <Steps
          steps={[
            "browserSetup.chrome.download",
            "browserSetup.chrome.settings",
            "browserSetup.chrome.advanced",
            "browserSetup.chrome.authorities",
            "browserSetup.chrome.select",
          ]}
          renderers={{ ca: caLink }}
        />
        <Content component="h3" className="pf-v6-u-mt-md">
          {t("browserSetup.chrome.spnegoHeading")}
        </Content>
        <List
          component={ListComponent.ol}
          type={OrderType.number}
          className="pf-v6-u-mt-md pf-v6-u-ml-md"
        >
          <ListItem>
            {t("browserSetup.chrome.mkdir")}
            <br />
            <code>
              [root@client]# mkdir -p /etc/opt/chrome/policies/managed/
            </code>
          </ListItem>
          <ListItem>
            <RichText text={t("browserSetup.chrome.policyFile")} />
            <br />
            <code>{'{ "AuthServerWhitelist": "*.example.com" }'}</code>
            <Content component="p" className="pf-v6-u-mt-md">
              <RichText text={t("browserSetup.chrome.chromium")} />
            </Content>
          </ListItem>
        </List>
      </BrowserPanel>
      <BrowserPanel id="ie" heading="browserSetup.ie.heading">
        <Content component="p">
          <RichText text={t("browserSetup.ie.warning")} />
        </Content>
        <Content component="p">{t("browserSetup.ie.ticket")}</Content>
        <Content component="p">
          <RichText text={t("browserSetup.ie.login")} />
        </Content>
        <Content component="p">
          <RichText text={t("browserSetup.ie.options")} />
        </Content>
        <Steps
          steps={[
            "browserSetup.ie.security",
            "browserSetup.ie.localIntranet",
            "browserSetup.ie.sites",
            "browserSetup.ie.advanced",
            "browserSetup.ie.addDomain",
          ]}
        />
        <Steps
          steps={[
            "browserSetup.ie.security",
            "browserSetup.ie.localIntranet",
            "browserSetup.ie.customLevel",
            "browserSetup.ie.automaticLogon",
          ]}
        />
        <Steps steps={["browserSetup.ie.visit", "browserSetup.ie.done"]} />
      </BrowserPanel>
    </Page>
  );
};

export default SetupBrowserConfig;
