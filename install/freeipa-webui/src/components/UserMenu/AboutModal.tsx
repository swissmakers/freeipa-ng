import React from "react";
// PatternFly
import { ModalHeader, ModalBody } from "@patternfly/react-core";
import { GithubIcon } from "@patternfly/react-icons";
import { Modal } from "src/components/Localized/Modal";
import ProductBrand from "src/branding/ProductBrand";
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
    <Modal
      variant="medium"
      className="ipa-about"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby="ipa-about-title"
      data-cy="about-modal"
    >
      <ModalHeader labelId="ipa-about-title" title={<ProductBrand />} />
      <ModalBody>
        <p>{t("about.intro")}</p>
        <p>{t("about.privacy")}</p>
        <h3>{t("about.installation")}</h3>
        <dl>
          {rows.map(([key, label, value]) => (
            <React.Fragment key={key}>
              <dt>{label}</dt>
              <dd data-cy={`about-modal-${key}`}>{value || "-"}</dd>
            </React.Fragment>
          ))}
        </dl>
        <footer>
          <p>{t("about.maintainer")}</p>
          <a href={branding.websiteUrl} target="_blank" rel="noreferrer">
            <GithubIcon aria-hidden /> {t("about.website")}
          </a>
        </footer>
      </ModalBody>
    </Modal>
  );
};

export default AboutModal;
