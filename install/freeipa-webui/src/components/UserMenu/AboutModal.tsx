import React from "react";
// PatternFly
import { AboutModal as PfAboutModal, Content } from "@patternfly/react-core";
// Redux
import { useAppSelector } from "src/store/hooks";
// i18n / branding
import { useTranslation } from "src/i18n";
import { useBranding } from "src/branding/branding";

interface AboutModalProps {
  isOpen: boolean;
  onClose: () => void;
}

const asText = (value: unknown) =>
  Array.isArray(value) ? value.join(", ") : value ? String(value) : "";

/** User menu > About (legacy IPA.about_dialog). */
const AboutModal = (props: AboutModalProps) => {
  const { t } = useTranslation("app");
  const branding = useBranding();
  const environment = useAppSelector((state) => state.global.environment);
  const identity = useAppSelector((state) => state.global.identity);

  const rows: [string, string, string][] = [
    ["ui-version", t("about.uiVersion"), branding.uiVersion],
    ["server-version", t("about.serverVersion"), asText(environment.version)],
    ["api-version", t("about.apiVersion"), asText(environment.api_version)],
    ["realm", t("about.realm"), asText(environment.realm)],
    ["domain", t("about.domain"), asText(environment.domain)],
    ["logged-in-as", t("about.loggedInAs"), identity?.pkey ?? ""],
  ];

  return (
    <PfAboutModal
      isOpen={props.isOpen}
      onClose={props.onClose}
      productName={branding.productName}
      brandImageSrc={branding.headerLogo}
      brandImageAlt={t("masthead.logoAlt", { product: branding.productName })}
      closeButtonAriaLabel={t("common:actions.close")}
      data-cy="about-modal"
    >
      <Content>
        <dl>
          {rows.map(([key, label, value]) => (
            <React.Fragment key={key}>
              <dt>{label}</dt>
              <dd data-cy={`about-modal-${key}`}>{value || "-"}</dd>
            </React.Fragment>
          ))}
        </dl>
        <p>
          <a href={branding.websiteUrl} target="_blank" rel="noreferrer">
            {t("about.website")}
          </a>
        </p>
      </Content>
    </PfAboutModal>
  );
};

export default AboutModal;
