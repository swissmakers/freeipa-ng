import React from "react";
// PatternFly
import { Content } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  ApiCommandSummary,
  ApiTopicSummary,
  commandsOfTopic,
  firstLine,
} from "src/utils/apiBrowserUtils";
// Components
import {
  DocText,
  InlineList,
  ItemLink,
  ItemTitle,
  NotFoundState,
  PropertyList,
  PropertyRow,
  SectionTitle,
} from "./ApiBrowserCommon";

/**
 * Help topic (`ipa help <topic>`, topic_find): the help text, parent topic,
 * subtopics and the commands of the topic with their summaries. The legacy
 * browser had no topics; they group the commands like the CLI help.
 */
const TopicDetails = (props: {
  name: string;
  topics: ApiTopicSummary[];
  commands: ApiCommandSummary[];
}) => {
  const { t } = useTranslation("api-browser");
  const topic = props.topics.find((item) => item.name === props.name);

  if (!topic) {
    return (
      <NotFoundState
        message={t("states.notFound.topic", { name: props.name })}
      />
    );
  }

  const subtopics = props.topics.filter((item) => item.parent === topic.name);
  const commands = commandsOfTopic(topic.name, props.commands);

  const rows: PropertyRow[] = [];
  if (topic.parent) {
    rows.push({
      key: "parent",
      term: t("topic.parent"),
      value: (
        <ItemLink
          type="topic"
          name={topic.parent}
          dataCy="api-browser-parent-topic-link"
        />
      ),
    });
  }
  if (subtopics.length > 0) {
    rows.push({
      key: "subtopics",
      term: t("topic.subtopics"),
      value: (
        <InlineList
          dataCy="api-browser-subtopics"
          items={subtopics.map((item) => ({
            key: item.name,
            node: (
              <ItemLink
                type="topic"
                name={item.name}
                dataCy={`api-browser-topic-link-${item.name}`}
              />
            ),
          }))}
        />
      ),
    });
  }

  return (
    <div data-cy="api-browser-details-topic">
      <ItemTitle type="topic" name={topic.name} />
      <PropertyList rows={rows} dataCy="api-browser-topic-properties" />
      <DocText text={topic.doc} dataCy="api-browser-doc" />
      <section
        aria-labelledby="api-browser-topic-commands"
        data-cy="api-browser-section-commands"
      >
        <SectionTitle id="api-browser-topic-commands">
          {t("topic.commands")}
        </SectionTitle>
        {commands.length > 0 ? (
          <PropertyList
            dataCy="api-browser-topic-commands-list"
            rows={commands.map((command) => ({
              key: command.name,
              term: (
                <ItemLink
                  type="command"
                  name={command.name}
                  dataCy={`api-browser-command-link-${command.name}`}
                />
              ),
              value: firstLine(command.doc),
            }))}
          />
        ) : (
          <Content component="p" className="pf-v6-u-text-color-subtle">
            {t("topic.noCommands")}
          </Content>
        )}
      </section>
    </div>
  );
};

export default TopicDetails;
