import React from "react";
// PatternFly
import { Content, Label, LabelGroup, Title } from "@patternfly/react-core";
// RPC
import { useApiBrowserClassQuery } from "src/services/rpcApiBrowser";
// i18n
import { KeyOf, useTranslation } from "src/i18n";
// Utils
import {
  ApiCommandSummary,
  ApiObjectsMap,
  ApiParam,
  cliOptionName,
  commandsUsingParam,
  formatValue,
  getObject,
  mergeSchemaParams,
  objectParams,
  outputOnlyParams,
  paramFlags,
  usableLabel,
} from "src/utils/apiBrowserUtils";
// Components
import {
  Code,
  DocText,
  ErrorAlert,
  InlineList,
  ItemLink,
  ItemTitle,
  LoadingState,
  NotFoundState,
  PropertyList,
  PropertyRow,
  SectionTitle,
} from "./ApiBrowserCommon";

const hasValue = (value: unknown) =>
  value !== undefined &&
  value !== null &&
  value !== "" &&
  !(Array.isArray(value) && value.length === 0);

/** Translated names of the contexts in include/exclude ("cli", "webui"). */
const useContextNames = () => {
  const { t } = useTranslation("api-browser");
  return (contexts: string[]) =>
    contexts
      .map((context) =>
        t(`contexts.${context}` as KeyOf<"api-browser">, {
          defaultValue: context,
        })
      )
      .join(", ");
};

/**
 * Properties of a param (legacy render_param_properties): label, type,
 * default value and where it comes from, possible values, length and value
 * limits, pattern, CLI option name and option group, plus the flags and
 * contexts of the API schema.
 */
const useParamRows = (param: ApiParam, isArg: boolean): PropertyRow[] => {
  const { t } = useTranslation("api-browser");
  const contextNames = useContextNames();
  const rows: PropertyRow[] = [];
  const add = (
    key: string,
    term: KeyOf<"api-browser">,
    value: unknown,
    asCode = false
  ) => {
    if (!hasValue(value)) return;
    const text = formatValue(value);
    rows.push({
      key,
      term: t(term),
      value: asCode ? <Code>{text}</Code> : text,
    });
  };

  add("label", "param.fields.label", usableLabel(param.label));
  add("type", "param.fields.type", param.type, true);
  add("class", "param.fields.class", param.class, true);
  add("default", "param.fields.default", param.default, true);
  add(
    "default-from",
    "param.fields.defaultFrom",
    param.default_from ?? param.default_from_param,
    true
  );
  add("values", "param.fields.values", param.values, true);
  add("min-length", "param.fields.minLength", param.minlength);
  add("max-length", "param.fields.maxLength", param.maxlength);
  add("pattern", "param.fields.pattern", param.pattern, true);
  add("pattern-error", "param.fields.patternError", param.pattern_errmsg);
  add("min-value", "param.fields.minValue", param.minvalue);
  add("max-value", "param.fields.maxValue", param.maxvalue);
  add("precision", "param.fields.precision", param.precision);
  // output-only attributes have no CLI option
  if (!isArg && !param.outputOnly) {
    add("cli-option", "param.fields.cliOption", cliOptionName(param), true);
    add(
      "cli-aliases",
      "param.fields.cliAliases",
      (param.deprecated_cli_aliases ?? []).map((alias) =>
        cliOptionName({ name: alias })
      ),
      true
    );
  }
  add("option-group", "param.fields.optionGroup", param.option_group);
  add("flags", "param.fields.flags", param.flags, true);
  if (hasValue(param.exclude)) {
    rows.push({
      key: "excluded-from",
      term: t("param.fields.excludedFrom"),
      value: contextNames(param.exclude ?? []),
    });
  }
  if (hasValue(param.include)) {
    rows.push({
      key: "included-in",
      term: t("param.fields.includedIn"),
      value: contextNames(param.include ?? []),
    });
  }
  return rows;
};

/** required / multivalued / ... labels next to the param name. */
const ParamFlags = (props: { param: ApiParam; dataCy: string }) => {
  const { t } = useTranslation("api-browser");
  const flags = paramFlags(props.param);
  if (flags.length === 0) return null;
  return (
    <LabelGroup
      className="api-browser__flags"
      numLabels={flags.length}
      data-cy={`${props.dataCy}-flags`}
    >
      {flags.map((flag) => (
        <Label key={flag} isCompact data-cy={`${props.dataCy}-flag-${flag}`}>
          {t(`param.flags.${flag}`)}
        </Label>
      ))}
    </LabelGroup>
  );
};

/** Doc and properties of a param (shared by all param views). */
const ParamProperties = (props: {
  param: ApiParam;
  isArg: boolean;
  dataCy: string;
  /** Rows shown before the param's own properties. */
  leadingRows?: PropertyRow[];
}) => {
  const rows = useParamRows(props.param, props.isArg);
  return (
    <>
      <DocText text={props.param.doc} dataCy={`${props.dataCy}-doc`} />
      <PropertyList
        rows={[...(props.leadingRows ?? []), ...rows]}
        dataCy={`${props.dataCy}-properties`}
      />
    </>
  );
};

/**
 * One param of a command or object (legacy render_param): name, flags,
 * doc and properties. Params of an object link to their own page.
 */
const ParamBlock = (props: {
  param: ApiParam;
  isArg: boolean;
  /** Object of the params: the name links to the param page. */
  object?: string;
  /** Only these names link (command params that the object also has). */
  linkable?: Set<string>;
  idPrefix: string;
}) => {
  const { param } = props;
  const dataCy = `api-browser-param-${param.name}`;
  const isLink =
    props.object !== undefined &&
    (props.linkable === undefined || props.linkable.has(param.name));
  return (
    <section
      className="api-browser__param"
      aria-labelledby={`${props.idPrefix}-${param.name}`}
      data-cy={dataCy}
    >
      <div className="api-browser__param-header">
        <Title
          headingLevel="h4"
          size="lg"
          id={`${props.idPrefix}-${param.name}`}
        >
          {isLink ? (
            <ItemLink
              type="param"
              object={props.object}
              name={param.name}
              dataCy={`${dataCy}-link`}
            />
          ) : (
            <Code>{param.name}</Code>
          )}
        </Title>
        <ParamFlags param={param} dataCy={dataCy} />
      </div>
      <ParamProperties param={param} isArg={props.isArg} dataCy={dataCy} />
    </section>
  );
};

/** Params of one section (arguments, options, object params). */
export const ParamList = (props: {
  params: ApiParam[];
  isArg: boolean;
  object?: string;
  linkable?: Set<string>;
  idPrefix: string;
}) => (
  <>
    {props.params.map((param) => (
      <ParamBlock
        key={param.name}
        param={param}
        isArg={props.isArg}
        object={props.object}
        linkable={props.linkable}
        idPrefix={props.idPrefix}
      />
    ))}
  </>
);

/**
 * Param of an object (legacy ParamDetailWidget, #/p/apibrowser/type=param
 * &name=<object>:<param>), plus the commands of the object that take it.
 * Attributes that only appear in results come from the object's schema
 * (class_show), which also adds what json_metadata does not say.
 */
const ParamDetails = (props: {
  objectName: string;
  paramName: string;
  objects: ApiObjectsMap | undefined;
  commands: ApiCommandSummary[];
}) => {
  const { t } = useTranslation("api-browser");
  const object = getObject(props.objects, props.objectName);
  const classQuery = useApiBrowserClassQuery(props.objectName, {
    skip: !object,
  });
  const classSchema = classQuery.currentData;
  const params = objectParams(object);
  const known = params.find((p) => p.name === props.paramName);
  const param = known
    ? mergeSchemaParams([known], classSchema?.schema ?? [])[0]
    : outputOnlyParams(params, classSchema).find(
        (p) => p.name === props.paramName
      );

  if (object && !param) {
    // it may be an attribute that only the schema knows
    if (classQuery.isError) {
      return (
        <ErrorAlert
          title={t("states.loadFailed.class", { name: object.name })}
          error={classQuery.error}
          dataCy="api-browser-class-error"
          onRetry={() => void classQuery.refetch()}
        />
      );
    }
    if (!classSchema) {
      return <LoadingState dataCy="api-browser-details-loading" />;
    }
  }

  if (!object || !param) {
    return (
      <NotFoundState
        message={t("states.notFound.param", {
          name: props.paramName,
          object: props.objectName,
        })}
      />
    );
  }

  const usedBy = commandsUsingParam(object.name, param.name, props.commands);
  const dataCy = "api-browser-param";

  return (
    <div data-cy="api-browser-details-param">
      <div className="api-browser__param-header">
        <ItemTitle type="param" name={param.name} />
        <ParamFlags param={param} dataCy={dataCy} />
      </div>
      <ParamProperties
        param={param}
        isArg={false}
        dataCy={dataCy}
        leadingRows={[
          {
            key: "object",
            term: t("param.object"),
            value: (
              <ItemLink
                type="object"
                name={object.name}
                dataCy="api-browser-object-link"
              />
            ),
          },
        ]}
      />
      <SectionTitle id="api-browser-used-by">{t("param.usedBy")}</SectionTitle>
      {param.outputOnly ? (
        <Content
          component="p"
          className="pf-v6-u-text-color-subtle"
          data-cy="api-browser-output-only"
        >
          {t("param.outputOnly")}
        </Content>
      ) : usedBy.length > 0 ? (
        <Content component="p">
          <InlineList
            dataCy="api-browser-used-by"
            items={usedBy.map((name) => ({
              key: name,
              node: (
                <ItemLink
                  type="command"
                  name={name}
                  dataCy={`api-browser-command-link-${name}`}
                />
              ),
            }))}
          />
        </Content>
      ) : (
        <Content component="p" className="pf-v6-u-text-color-subtle">
          {t("param.notUsed")}
        </Content>
      )}
    </div>
  );
};

export default ParamDetails;
