import React from "react";
// PatternFly
import { Content, List, ListItem } from "@patternfly/react-core";
// RPC
import { useApiBrowserClassQuery } from "src/services/rpcApiBrowser";
// i18n
import { KeyOf, useTranslation } from "src/i18n";
// Utils
import {
  ApiCommandSummary,
  ApiObjectMetadata,
  ApiObjectsMap,
  commandOfMethod,
  formatValue,
  getObject,
  mergeSchemaParams,
  objectParams,
  outputOnlyParams,
} from "src/utils/apiBrowserUtils";
// Components
import {
  ApiName,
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
import { ParamList } from "./ParamDetails";

type TextField =
  | "label"
  | "label_singular"
  | "container_dn"
  | "object_class"
  | "object_class_config"
  | "object_name"
  | "object_name_plural"
  | "uuid_attribute"
  | "rdn_attribute"
  | "aciattrs"
  | "default_attributes"
  | "hidden_attributes";

/** Fields shown as monospace values (API names, DNs, attributes). */
const CODE_FIELDS: TextField[] = [
  "container_dn",
  "object_class",
  "object_class_config",
  "uuid_attribute",
  "rdn_attribute",
  "aciattrs",
  "default_attributes",
  "hidden_attributes",
];

/** attribute_members / relationships: one line per key, values as JSON. */
const MapValue = (props: { value: Record<string, unknown> }) => (
  <List isPlain>
    {Object.entries(props.value).map(([key, value]) => (
      <ListItem key={key}>
        <Code>{key}</Code>: <Code>{JSON.stringify(value)}</Code>
      </ListItem>
    ))}
  </List>
);

/** Properties of an object (legacy ObjectDetailWidget). */
const useObjectRows = (
  object: ApiObjectMetadata,
  objects: ApiObjectsMap | undefined,
  /** Versioned schema name (class_show full_name). */
  fullName: string | undefined
): PropertyRow[] => {
  const { t } = useTranslation("api-browser");
  const rows: PropertyRow[] = [];
  const term = (field: string) => (
    <>
      {t(`object.fields.${field}` as KeyOf<"api-browser">)}{" "}
      <span className="api-browser__key">
        <ApiName name={field} />
      </span>
    </>
  );

  const parent = getObject(objects, object.parent_object);
  if (object.parent_object) {
    rows.push({
      key: "parent_object",
      term: term("parent_object"),
      value: parent ? (
        <ItemLink
          type="object"
          name={parent.name}
          dataCy="api-browser-parent-object-link"
        />
      ) : (
        <Code>{object.parent_object}</Code>
      ),
    });
  }
  if (object.primary_key) {
    const isParam = objectParams(object).some(
      (p) => p.name === object.primary_key
    );
    rows.push({
      key: "primary_key",
      term: term("primary_key"),
      value: isParam ? (
        <ItemLink
          type="param"
          object={object.name}
          name={object.primary_key}
          dataCy="api-browser-primary-key-link"
        />
      ) : (
        <Code>{object.primary_key}</Code>
      ),
    });
  }
  if (fullName) {
    rows.push({
      key: "full_name",
      term: term("full_name"),
      value: <Code>{fullName}</Code>,
    });
  }
  const text = (field: TextField) => {
    const value = formatValue(object[field]);
    if (value === "") return;
    rows.push({
      key: field,
      term: term(field),
      value: CODE_FIELDS.includes(field) ? <Code>{value}</Code> : value,
    });
  };
  const flag = (field: "bindable" | "can_have_permissions") => {
    if (typeof object[field] !== "boolean") return;
    rows.push({
      key: field,
      term: term(field),
      value: object[field] ? t("common:labels.yes") : t("common:labels.no"),
    });
  };
  const map = (field: "attribute_members" | "relationships") => {
    const value = object[field];
    if (!value || typeof value !== "object" || Object.keys(value).length === 0)
      return;
    rows.push({
      key: field,
      term: term(field),
      value: <MapValue value={value} />,
    });
  };

  text("label");
  text("label_singular");
  text("container_dn");
  text("object_class");
  text("object_class_config");
  text("object_name");
  text("object_name_plural");
  text("uuid_attribute");
  text("rdn_attribute");
  flag("bindable");
  text("aciattrs");
  flag("can_have_permissions");
  text("default_attributes");
  text("hidden_attributes");
  map("attribute_members");
  map("relationships");
  return rows;
};

/**
 * Object (legacy ObjectDetailWidget): properties, methods (links to their
 * commands), params (links to the param pages) and the attributes of the
 * object's schema that only appear in results (class_show).
 */
const ObjectDetails = (props: {
  name: string;
  objects: ApiObjectsMap | undefined;
  commands: ApiCommandSummary[];
}) => {
  const { t } = useTranslation("api-browser");
  const object = getObject(props.objects, props.name);
  const classQuery = useApiBrowserClassQuery(props.name, { skip: !object });
  // currentData: never the schema of the previous object
  const classSchema = classQuery.currentData;
  // hooks must run unconditionally: use an empty object while not found
  const rows = useObjectRows(
    object ?? { name: props.name, takes_params: [] },
    props.objects,
    classSchema?.fullName
  );

  if (!object) {
    return (
      <NotFoundState
        message={t("states.notFound.object", { name: props.name })}
      />
    );
  }

  // the schema adds what json_metadata does not say (sensitive values)
  const params = mergeSchemaParams(
    objectParams(object),
    classSchema?.schema ?? []
  );
  const outputOnly = outputOnlyParams(params, classSchema);
  const methods = object.methods ?? [];

  let outputSection: React.ReactNode = null;
  if (classQuery.isError) {
    outputSection = (
      <ErrorAlert
        title={t("states.loadFailed.class", { name: object.name })}
        error={classQuery.error}
        dataCy="api-browser-class-error"
        onRetry={() => void classQuery.refetch()}
      />
    );
  } else if (!classSchema) {
    outputSection = <LoadingState dataCy="api-browser-class-loading" />;
  } else if (outputOnly.length > 0) {
    outputSection = (
      <section
        aria-labelledby="api-browser-output-params"
        data-cy="api-browser-section-output-params"
      >
        <SectionTitle id="api-browser-output-params">
          {t("object.outputParams")}
        </SectionTitle>
        <Content component="p" className="pf-v6-u-text-color-subtle">
          {t("object.outputParamsHelp")}
        </Content>
        <ParamList
          params={outputOnly}
          isArg={false}
          object={object.name}
          idPrefix="api-browser-object-output-param"
        />
      </section>
    );
  }

  return (
    <div data-cy="api-browser-details-object">
      <ItemTitle type="object" name={object.name} />
      <DocText text={object.doc} dataCy="api-browser-doc" />
      <SectionTitle id="api-browser-properties">
        {t("object.properties")}
      </SectionTitle>
      <PropertyList
        rows={rows}
        dataCy="api-browser-object-properties"
        aria-label={t("object.properties")}
      />

      {methods.length > 0 && (
        <section
          aria-labelledby="api-browser-methods"
          data-cy="api-browser-section-methods"
        >
          <SectionTitle id="api-browser-methods">
            {t("object.methods")}
          </SectionTitle>
          <Content component="p">
            <InlineList
              dataCy="api-browser-methods"
              items={methods.map((method) => {
                const command = commandOfMethod(
                  object.name,
                  method,
                  props.commands
                );
                return {
                  key: method,
                  node: command ? (
                    <ItemLink
                      type="command"
                      name={command}
                      dataCy={`api-browser-method-link-${method}`}
                    >
                      <Code>{method}</Code>
                    </ItemLink>
                  ) : (
                    <Code>{method}</Code>
                  ),
                };
              })}
            />
          </Content>
        </section>
      )}

      <section
        aria-labelledby="api-browser-params"
        data-cy="api-browser-section-params"
      >
        <SectionTitle id="api-browser-params">
          {t("object.params")}
        </SectionTitle>
        {params.length > 0 ? (
          <ParamList
            params={params}
            isArg={false}
            object={object.name}
            idPrefix="api-browser-object-param"
          />
        ) : (
          <Content component="p" className="pf-v6-u-text-color-subtle">
            {t("object.noParams")}
          </Content>
        )}
      </section>
      {outputSection}
    </div>
  );
};

// memo: the page re-renders when the side panel changes
export default React.memo(ObjectDetails);
