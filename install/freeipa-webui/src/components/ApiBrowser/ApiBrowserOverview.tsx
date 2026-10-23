import React from "react";
// PatternFly
import {
  Card,
  CardBody,
  CardTitle,
  Content,
  Gallery,
  Title,
} from "@patternfly/react-core";
// Router
import { Link } from "react-router";
// Redux
import { useAppSelector } from "src/store/hooks";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import { apiBrowserPath } from "src/utils/apiBrowserUtils";
// Components
import { Code, PropertyList } from "./ApiBrowserCommon";

const asText = (value: unknown) =>
  Array.isArray(value) ? value.join(", ") : value ? String(value) : "";

/** One "Browse ..." entry with the number of items. */
const BrowseCard = (props: {
  id: string;
  title: string;
  to: string;
  count?: string;
}) => (
  <Card isCompact data-cy={`api-browser-card-${props.id}`}>
    <CardTitle component="h3">
      <Link to={props.to} data-cy={`api-browser-link-browse-${props.id}`}>
        {props.title}
      </Link>
    </CardTitle>
    {props.count && (
      <CardBody className="pf-v6-u-text-color-subtle">{props.count}</CardBody>
    )}
  </Card>
);

/**
 * Default view (legacy show_default: "Browse Commands" / "Browse Objects"),
 * with the server's API version and how requests are sent.
 */
const ApiBrowserOverview = (props: {
  commandCount?: number;
  objectCount?: number;
  topicCount?: number;
}) => {
  const { t } = useTranslation("api-browser");
  const environment = useAppSelector((state) => state.global.environment);
  const count = (
    key:
      | "overview.commandCount"
      | "overview.objectCount"
      | "overview.topicCount",
    value?: number
  ) => (value === undefined ? undefined : t(key, { count: value }));

  return (
    <div data-cy="api-browser-overview">
      <Title headingLevel="h2" size="2xl">
        {t("overview.title")}
      </Title>
      <Content className="pf-v6-u-mt-md">
        <p>{t("overview.intro")}</p>
        <p>{t("overview.usage")}</p>
      </Content>
      <PropertyList
        dataCy="api-browser-overview-properties"
        rows={[
          {
            key: "endpoint",
            term: t("overview.endpoint"),
            value: <Code>POST /ipa/session/json</Code>,
          },
          {
            key: "api-version",
            term: t("overview.apiVersion"),
            value: asText(environment.api_version) || "-",
          },
          {
            key: "server-version",
            term: t("overview.serverVersion"),
            value: asText(environment.version) || "-",
          },
        ]}
      />
      <Gallery
        hasGutter
        minWidths={{ default: "14rem" }}
        className="pf-v6-u-mt-lg"
      >
        <BrowseCard
          id="commands"
          title={t("overview.browseCommands")}
          to={apiBrowserPath("command")}
          count={count("overview.commandCount", props.commandCount)}
        />
        <BrowseCard
          id="objects"
          title={t("overview.browseObjects")}
          to={apiBrowserPath("object")}
          count={count("overview.objectCount", props.objectCount)}
        />
        <BrowseCard
          id="topics"
          title={t("overview.browseTopics")}
          to={apiBrowserPath("topic")}
          count={count("overview.topicCount", props.topicCount)}
        />
      </Gallery>
    </div>
  );
};

export default ApiBrowserOverview;
