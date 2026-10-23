import React from "react";
// PatternFly
import { FormGroup, Label, LabelGroup } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import { stringList } from "src/utils/miscConfigUtils";

interface PermissionManagedAttributesProps {
  /** Permission entry (`permission_show --all`). */
  permission: Record<string, unknown>;
  dataCy: string;
}

const FIELDS = [
  { name: "ipapermdefaultattr", key: "permission.defaultAttrs" },
  { name: "ipapermincludedattr", key: "permission.includedAttrs" },
  { name: "ipapermexcludedattr", key: "permission.excludedAttrs" },
] as const;

/**
 * "Attribute breakdown" of a managed permission (legacy aci.js `managed`
 * section): the default attributes defined by IPA and the attributes an
 * administrator included or excluded. Read-only: they change through the
 * effective attributes (`attrs`). Renders form groups for the (horizontal)
 * form of the permission settings.
 */
const PermissionManagedAttributes = (
  props: PermissionManagedAttributesProps
) => {
  const { t } = useTranslation("misc-config");

  return (
    <>
      {FIELDS.map((field) => {
        const values = stringList(props.permission[field.name]);
        return (
          <FormGroup
            key={field.name}
            label={t(field.key)}
            fieldId={`${props.dataCy}-${field.name}`}
            role="group"
          >
            <div
              id={`${props.dataCy}-${field.name}`}
              data-cy={`${props.dataCy}-${field.name}`}
              className="pf-v6-u-pt-sm"
            >
              {values.length === 0 ? (
                <span className="pf-v6-u-text-color-subtle">
                  {t("common:labels.none")}
                </span>
              ) : (
                <LabelGroup
                  numLabels={12}
                  aria-label={t(field.key)}
                  expandedText={t("permission.showLess")}
                  collapsedText={t("permission.showMore", {
                    count: values.length - 12,
                  })}
                >
                  {values.map((value) => (
                    <Label key={value} variant="outline" isCompact>
                      {value}
                    </Label>
                  ))}
                </LabelGroup>
              )}
            </div>
          </FormGroup>
        );
      })}
    </>
  );
};

export default PermissionManagedAttributes;
