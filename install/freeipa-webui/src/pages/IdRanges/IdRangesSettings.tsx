import React from "react";
// PatternFly
import {
  Alert,
  Form,
  FormGroup,
  FormSelect,
  FormSelectOption,
} from "@patternfly/react-core";
// Layouts
import TabLayout from "src/components/layouts/TabLayout";
// Components
import SettingsTextField from "src/components/IdOverridesRadiusIdRanges/SettingsTextField";
import { settingsToolbarItems } from "src/components/IdOverridesRadiusIdRanges/SettingsToolbar";
import { alertServerMessages } from "src/components/IdOverridesRadiusIdRanges/serverMessages";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useIdRangeDetailsQuery,
  useIdRangeModMutation,
} from "src/services/rpcIdRanges";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  AUTO_PRIVATE_GROUPS_VALUES,
  effectiveIdRange,
  ID_RANGE_NUMBER_FIELDS,
  idRangeVisibleFields,
  isIdRangeModifiable,
} from "src/utils/idRangesUtils";
import {
  isAttrWritable,
  isValidUnsignedInt,
  useEntryForm,
} from "src/utils/entryFormUtils";

interface IdRangesSettingsProps {
  cn: string;
}

const DATA_CY = "id-ranges-tab-settings";
const FORM_ID = "id-range-settings-form";

/**
 * Settings of an ID range (legacy idrange.js details facet): name and type,
 * base ID, range size, RID bases, domain SID and auto private groups. The
 * fields shown depend on the range type (legacy `idrange_policy`); changes
 * are saved with `idrange_mod`. Ranges of the local IPA domain cannot be
 * changed through the API and are shown read-only.
 */
const IdRangesSettings = (props: IdRangesSettingsProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const dispatch = useAppDispatch();
  useUpdateRoute({ pathname: "id-ranges", noBreadcrumb: true });

  const realm = useAppSelector(
    (state) => (state.global.environment.realm as string | undefined) ?? ""
  );

  const query = useIdRangeDetailsQuery(props.cn);
  const range = query.data;
  const [modRange, { isLoading: isSaving }] = useIdRangeModMutation();
  const form = useEntryForm(range?.values);

  if (!range) return null;

  const modifiable = isIdRangeModifiable(range, realm);
  const writable = (attr: string) =>
    modifiable && isAttrWritable(range.rights, attr);
  const visible = idRangeVisibleFields(range.rangeTypeRaw);

  // Base ID and size are required, the RID bases optional
  const isRequiredNumber = (attr: string) =>
    attr === "ipabaseid" || attr === "ipaidrangesize";
  const numberError = (attr: string) => {
    if (!writable(attr)) return undefined;
    const value = form.text(attr);
    if (isRequiredNumber(attr) && value.trim() === "") {
      return t("shared.required");
    }
    return isValidUnsignedInt(value) ? undefined : t("shared.invalidNumber");
  };
  const isValid = ID_RANGE_NUMBER_FIELDS.every(
    (attr) => numberError(attr) === undefined
  );

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!form.isModified || !isValid) return;
    modRange({
      cn: props.cn,
      changes: form.changes as Record<string, string>,
    }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: "id-range-save-error",
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      dispatch(
        addAlert({
          name: "id-range-save-success",
          title: t("idRange.saved", { name: props.cn }),
          variant: "success",
        })
      );
      alertServerMessages(dispatch, response.data.result.messages, "id-range");
    });
  };

  const toolbarItems = settingsToolbarItems({
    t,
    dataCy: DATA_CY,
    formId: FORM_ID,
    onRefresh: () => {
      form.revert();
      query.refetch();
    },
    onRevert: form.revert,
    isModified: form.isModified,
    isValid,
    isSaving,
    isFetching: query.isFetching,
    readOnly: !modifiable,
  });

  const numberField = (attr: string, label: string, helper?: string) => (
    <SettingsTextField
      id={"id-range-" + attr}
      label={label}
      value={form.text(attr)}
      onChange={(value) => form.setValue(attr, value)}
      readOnly={!writable(attr)}
      isRequired={isRequiredNumber(attr)}
      inputMode="numeric"
      error={numberError(attr)}
      helperText={writable(attr) ? helper : undefined}
      dataCy={DATA_CY + "-textbox-" + attr}
    />
  );

  const autoPrivateGroupsLabel = (value: string) => {
    switch (value) {
      case "true":
        return t("idRange.autoPrivateGroups.true");
      case "false":
        return t("idRange.autoPrivateGroups.false");
      case "hybrid":
        return t("idRange.autoPrivateGroups.hybrid");
      default:
        return t("idRange.autoPrivateGroups.unset");
    }
  };

  const effective = effectiveIdRange(
    form.text("ipabaseid"),
    form.text("ipaidrangesize")
  );

  return (
    <TabLayout id="settings-page" toolbarItems={toolbarItems} dataCy={DATA_CY}>
      {!modifiable && (
        <Alert
          variant="info"
          isInline
          isPlain
          className="pf-v6-u-mb-md"
          title={t("idRange.localReadOnly")}
          data-cy={DATA_CY + "-local-read-only"}
        />
      )}
      <Form
        id={FORM_ID}
        className="pf-v6-u-mt-sm pf-v6-u-mr-md pf-v6-u-mb-lg"
        isHorizontal
        onSubmit={onSave}
      >
        <SettingsTextField
          id="id-range-cn"
          label={t("idRange.fields.cn")}
          value={range.cn}
          readOnly
          dataCy={DATA_CY + "-textbox-cn"}
        />
        <SettingsTextField
          id="id-range-iparangetype"
          label={t("idRange.fields.rangeType")}
          value={range.rangeType}
          readOnly
          dataCy={DATA_CY + "-textbox-iparangetype"}
        />
        {numberField(
          "ipabaseid",
          t("idRange.fields.baseId"),
          t("idRange.help.baseId")
        )}
        {numberField(
          "ipaidrangesize",
          t("idRange.fields.size"),
          t("idRange.help.size")
        )}
        <SettingsTextField
          id="id-range-effective"
          label={t("idRange.fields.effectiveRange")}
          value={effective || "-"}
          readOnly
          dataCy={DATA_CY + "-textbox-calculatedeffectiverange"}
        />
        {visible.ipabaserid &&
          numberField(
            "ipabaserid",
            t("idRange.fields.baseRid"),
            t("idRange.help.baseRid")
          )}
        {visible.ipasecondarybaserid &&
          numberField(
            "ipasecondarybaserid",
            t("idRange.fields.secondaryBaseRid"),
            t("idRange.help.secondaryBaseRid")
          )}
        {visible.ipanttrusteddomainsid && (
          <SettingsTextField
            id="id-range-ipanttrusteddomainsid"
            label={t("idRange.fields.domainSid")}
            value={range.domainSid}
            readOnly
            dataCy={DATA_CY + "-textbox-ipanttrusteddomainsid"}
          />
        )}
        {writable("ipaautoprivategroups") ? (
          <FormGroup
            label={t("idRange.fields.autoPrivateGroups")}
            fieldId="id-range-ipaautoprivategroups"
          >
            <FormSelect
              id="id-range-ipaautoprivategroups"
              data-cy={DATA_CY + "-select-ipaautoprivategroups"}
              value={form.text("ipaautoprivategroups")}
              onChange={(_event, value) =>
                form.setValue("ipaautoprivategroups", value)
              }
            >
              {AUTO_PRIVATE_GROUPS_VALUES.map((value) => (
                <FormSelectOption
                  key={value}
                  value={value}
                  label={autoPrivateGroupsLabel(value)}
                />
              ))}
            </FormSelect>
          </FormGroup>
        ) : (
          <SettingsTextField
            id="id-range-ipaautoprivategroups"
            label={t("idRange.fields.autoPrivateGroups")}
            value={autoPrivateGroupsLabel(form.text("ipaautoprivategroups"))}
            readOnly
            dataCy={DATA_CY + "-textbox-ipaautoprivategroups"}
          />
        )}
      </Form>
    </TabLayout>
  );
};

export default IdRangesSettings;
