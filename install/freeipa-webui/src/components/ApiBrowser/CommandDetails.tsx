import React from "react";
// PatternFly
import {
  ClipboardCopy,
  ClipboardCopyButton,
  CodeBlock,
  CodeBlockAction,
  CodeBlockCode,
  Content,
  Label,
  LabelGroup,
} from "@patternfly/react-core";
// Redux
import { useAppSelector } from "src/store/hooks";
// RPC
import { useApiBrowserCommandQuery } from "src/services/rpcApiBrowser";
// i18n
import { KeyOf, useTranslation } from "src/i18n";
// Utils
import {
  ApiCommandSummary,
  ApiObjectsMap,
  ApiOutput,
  cliSynopsis,
  getObject,
  isCliCommand,
  jsonRpcExample,
  objectParams,
  partitionOptions,
} from "src/utils/apiBrowserUtils";
// Components
import {
  Code,
  DocText,
  ErrorAlert,
  ItemLink,
  ItemTitle,
  LoadingState,
  NotFoundState,
  PropertyList,
  PropertyRow,
  SectionTitle,
} from "./ApiBrowserCommon";
import { ParamList } from "./ParamDetails";

/** Example request with a copy button. */
const JsonRequestExample = (props: { code: string }) => {
  const { t } = useTranslation("api-browser");
  const [copied, setCopied] = React.useState(false);
  const onCopy = () => {
    void navigator.clipboard?.writeText(props.code);
    setCopied(true);
  };
  return (
    <CodeBlock
      className="pf-v6-u-mt-sm"
      data-cy="api-browser-json-request"
      actions={
        <CodeBlockAction>
          <ClipboardCopyButton
            id="api-browser-json-request-copy"
            aria-label={t("actions.copy")}
            onClick={onCopy}
            exitDelay={copied ? 1500 : 600}
            onTooltipHidden={() => setCopied(false)}
            variant="plain"
            data-cy="api-browser-json-request-button-copy"
          >
            {copied ? t("actions.copied") : t("actions.copy")}
          </ClipboardCopyButton>
        </CodeBlockAction>
      }
    >
      <CodeBlockCode id="api-browser-json-request-code">
        {props.code}
      </CodeBlockCode>
    </CodeBlock>
  );
};

/** Output members of a command (output_find). */
const OutputList = (props: { outputs: ApiOutput[] }) => {
  const { t } = useTranslation("api-browser");
  return (
    <PropertyList
      dataCy="api-browser-output"
      rows={props.outputs.map((output) => ({
        key: output.name,
        term: <Code>{output.name}</Code>,
        value: (
          <>
            {output.type && <Code>{output.type}</Code>}
            {(output.required || output.multivalue) && (
              <LabelGroup className="api-browser__flags">
                {output.required && (
                  <Label isCompact>{t("param.flags.required")}</Label>
                )}
                {output.multivalue && (
                  <Label isCompact>{t("param.flags.multivalued")}</Label>
                )}
              </LabelGroup>
            )}
            {output.doc && (
              <div className="pf-v6-u-text-color-subtle">{output.doc}</div>
            )}
          </>
        ),
      }))}
    />
  );
};

/**
 * Command (legacy CommandDetailWidget): doc, object, topic, CLI usage,
 * example request, arguments, options, common options and output.
 */
const CommandDetails = (props: {
  name: string;
  summary: ApiCommandSummary | undefined;
  objects: ApiObjectsMap | undefined;
}) => {
  const { t } = useTranslation("api-browser");
  const apiVersion = useAppSelector(
    (state) => state.global.environment.api_version
  ) as string | undefined;
  const query = useApiBrowserCommandQuery(props.name);
  const { summary } = props;

  // currentData: never show the previous command while the next one loads
  const data = query.currentData;
  if (query.isError) {
    return (
      <ErrorAlert
        title={t("states.loadFailed.command", { name: props.name })}
        error={query.error}
        dataCy="api-browser-command-error"
        onRetry={() => void query.refetch()}
      />
    );
  }
  if (!data) {
    return <LoadingState dataCy="api-browser-details-loading" />;
  }
  const metadata = data.metadata;
  if (!metadata) {
    return (
      <NotFoundState
        message={t("states.notFound.command", { name: props.name })}
      />
    );
  }

  const object = getObject(props.objects, summary?.object);
  // args and options that are params of the object link to their page
  // (the legacy browser linked the output params like this)
  const objectParamNames = new Set(objectParams(object).map((p) => p.name));
  const { specific, common } = partitionOptions(metadata.takes_options);
  const outputs = data.outputs;
  const notAvailableIn = (summary?.exclude ?? []).map((context) =>
    t(`contexts.${context}` as KeyOf<"api-browser">, {
      defaultValue: context,
    })
  );

  const rows: PropertyRow[] = [];
  if (summary?.object) {
    rows.push({
      key: "object",
      term: t("command.object"),
      value: object ? (
        <ItemLink
          type="object"
          name={object.name}
          dataCy="api-browser-object-link"
        />
      ) : (
        <Code>{summary.object}</Code>
      ),
    });
  }
  if (summary?.method) {
    rows.push({
      key: "method",
      term: t("command.method"),
      value: <Code>{summary.method}</Code>,
    });
  }
  if (summary?.topic) {
    rows.push({
      key: "topic",
      term: t("command.topic"),
      value: (
        <ItemLink
          type="topic"
          name={summary.topic}
          dataCy="api-browser-topic-link"
        />
      ),
    });
  }
  rows.push({
    key: "cli",
    term: t("command.cli"),
    value: isCliCommand(summary, metadata) ? (
      <ClipboardCopy
        isReadOnly
        isCode
        variant="inline-compact"
        hoverTip={t("actions.copy")}
        clickTip={t("actions.copied")}
        copyAriaLabel={t("actions.copy")}
        data-cy="api-browser-cli"
      >
        {cliSynopsis(metadata)}
      </ClipboardCopy>
    ) : (
      <span data-cy="api-browser-cli">{t("command.notInCli")}</span>
    ),
  });
  if (notAvailableIn.length > 0) {
    rows.push({
      key: "not-available-in",
      term: t("command.notAvailableIn"),
      value: notAvailableIn.join(", "),
    });
  }

  const noParams =
    metadata.takes_args.length === 0 &&
    specific.length === 0 &&
    common.length === 0;

  return (
    <div data-cy="api-browser-details-command">
      <ItemTitle type="command" name={metadata.name} />
      <DocText text={metadata.doc ?? summary?.doc} dataCy="api-browser-doc" />
      <PropertyList rows={rows} dataCy="api-browser-command-properties" />

      <SectionTitle id="api-browser-json-request-title">
        {t("command.jsonRequest")}
      </SectionTitle>
      <JsonRequestExample code={jsonRpcExample(metadata, apiVersion)} />

      {noParams && (
        <Content component="p" className="pf-v6-u-mt-md">
          {t("command.noParams")}
        </Content>
      )}
      {metadata.takes_args.length > 0 && (
        <section
          aria-labelledby="api-browser-arguments"
          data-cy="api-browser-section-arguments"
        >
          <SectionTitle id="api-browser-arguments">
            {t("command.arguments")}
          </SectionTitle>
          <ParamList
            params={metadata.takes_args}
            isArg
            object={object?.name}
            linkable={objectParamNames}
            idPrefix="api-browser-arg"
          />
        </section>
      )}
      {specific.length > 0 && (
        <section
          aria-labelledby="api-browser-options"
          data-cy="api-browser-section-options"
        >
          <SectionTitle id="api-browser-options">
            {t("command.options")}
          </SectionTitle>
          <ParamList
            params={specific}
            isArg={false}
            object={object?.name}
            linkable={objectParamNames}
            idPrefix="api-browser-option"
          />
        </section>
      )}
      {common.length > 0 && (
        <section
          aria-labelledby="api-browser-common-options"
          data-cy="api-browser-section-common-options"
        >
          <SectionTitle id="api-browser-common-options">
            {t("command.commonOptions")}
          </SectionTitle>
          <ParamList
            params={common}
            isArg={false}
            idPrefix="api-browser-common-option"
          />
        </section>
      )}
      {outputs.length > 0 && (
        <section
          aria-labelledby="api-browser-output-title"
          data-cy="api-browser-section-output"
        >
          <SectionTitle id="api-browser-output-title">
            {t("command.output")}
          </SectionTitle>
          <OutputList outputs={outputs} />
        </section>
      )}
    </div>
  );
};

// memo: the page re-renders when the side panel changes
export default React.memo(CommandDetails);
