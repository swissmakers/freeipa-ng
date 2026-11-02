import React from "react";
// PatternFly
import {
  ActionGroup,
  Button,
  Card,
  CardBody,
  CardTitle,
  Checkbox,
  DatePicker,
  Flex,
  FlexItem,
  Form,
  FormGroup,
  FormHelperText,
  FormSection,
  FormSelect,
  FormSelectOption,
  Grid,
  GridItem,
  HelperText,
  HelperTextItem,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  CertSearchFilters,
  emptyFilters,
  filterErrors,
  FilterOption,
  OWNER_OPTIONS,
  OwnerOption,
  REVOCATION_REASONS,
  splitList,
  TextOption,
} from "src/utils/certificateUtils";

interface CertificateSearchPanelProps {
  /** Filters currently applied (URL). */
  filters: CertSearchFilters;
  onApply: (filters: CertSearchFilters) => void;
  /** Size limit used when the size limit filter is empty. */
  defaultSizeLimit: number;
  id: string;
}

type DateRangeField =
  | "validNotBefore"
  | "validNotAfter"
  | "issuedOn"
  | "revokedOn";

const DATE_RANGES: {
  field: DateRangeField;
  from: TextOption;
  to: TextOption;
}[] = [
  {
    field: "validNotBefore",
    from: "validnotbefore_from",
    to: "validnotbefore_to",
  },
  {
    field: "validNotAfter",
    from: "validnotafter_from",
    to: "validnotafter_to",
  },
  { field: "issuedOn", from: "issuedon_from", to: "issuedon_to" },
  { field: "revokedOn", from: "revokedon_from", to: "revokedon_to" },
];

/** data-cy of a filter input: certificates-filter-textbox-min-serial-number */
const cy = (kind: string, option: string) =>
  `certificates-filter-${kind}-${option.replace(/_/g, "-")}`;

const ownerTextOf = (filters: CertSearchFilters) =>
  OWNER_OPTIONS.reduce(
    (acc, option) => ({ ...acc, [option]: filters[option].join(", ") }),
    {} as Record<OwnerOption, string>
  );

/**
 * All other cert_find options of the search page (legacy search_options plus
 * issuer, owners, certificate, exact match and limits). Mount it with a key
 * that changes with the applied filters: the form starts from them.
 */
const CertificateSearchPanel = (props: CertificateSearchPanelProps) => {
  const { t, language } = useTranslation("certificates");
  const [draft, setDraft] = React.useState<CertSearchFilters>(
    () => props.filters
  );
  const [ownerText, setOwnerText] = React.useState(() =>
    ownerTextOf(props.filters)
  );

  const draftFilters: CertSearchFilters = {
    ...draft,
    ...OWNER_OPTIONS.reduce(
      (acc, option) => ({ ...acc, [option]: splitList(ownerText[option]) }),
      {} as Record<OwnerOption, string[]>
    ),
  };
  const errors = filterErrors(draftFilters);
  const hasErrors = Object.keys(errors).length > 0;

  const setText = (option: TextOption, value: string) =>
    setDraft((current) => ({ ...current, [option]: value }));

  const onSubmit = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (hasErrors) return;
    props.onApply(draftFilters);
  };

  const onReset = () => {
    const empty = emptyFilters();
    setDraft(empty);
    setOwnerText(ownerTextOf(empty));
  };

  const errorText = (option: FilterOption) => {
    switch (errors[option]) {
      case "serial":
        return t("filters.serialInvalid");
      case "date":
        return t("filters.dateInvalid");
      case "number":
        return t("filters.numberInvalid");
      case "certificate":
        return t("filters.certificateInvalid");
      default:
        return undefined;
    }
  };

  const helper = (option: FilterOption, help?: string) => {
    const error = errorText(option);
    if (!error && !help) return null;
    return (
      <FormHelperText>
        <HelperText>
          <HelperTextItem variant={error ? "error" : "default"}>
            {error ?? help}
          </HelperTextItem>
        </HelperText>
      </FormHelperText>
    );
  };

  const textField = (option: TextOption, help?: string, type = "text") => (
    <FormGroup label={t(`options.${option}`)} fieldId={`cert-filter-${option}`}>
      <TextInput
        id={`cert-filter-${option}`}
        data-cy={cy("textbox", option)}
        type={type as "text" | "number"}
        min={type === "number" ? 0 : undefined}
        value={draft[option]}
        onChange={(_event, value) => setText(option, value)}
        validated={errors[option] ? "error" : "default"}
      />
      {helper(option, help)}
    </FormGroup>
  );

  const dateField = (
    field: DateRangeField,
    option: TextOption,
    bound: "from" | "to"
  ) => {
    const label = t(`filters.${field}`);
    const boundLabel = t(`filters.${bound}`);
    return (
      <FlexItem>
        <DatePicker
          locale={language}
          prevMonthAriaLabel={t("common:calendar.previous")}
          nextMonthAriaLabel={t("common:calendar.next")}
          yearInputAriaLabel={t("common:calendar.year")}
          value={draft[option]}
          onChange={(_event, value) => setText(option, value)}
          placeholder={t("filters.datePlaceholder")}
          aria-label={t("filters.dateAriaLabel", {
            field: label,
            bound: boundLabel,
          })}
          buttonAriaLabel={t("filters.dateToggle", {
            field: label,
            bound: boundLabel,
          })}
          invalidFormatText={t("filters.dateInvalid")}
          weekStart={language === "en" ? 0 : 1}
          inputProps={
            {
              id: `cert-filter-${option}`,
              "data-cy": cy("textbox", option),
            } as React.ComponentProps<typeof TextInput>
          }
        />
      </FlexItem>
    );
  };

  return (
    <Card isCompact data-cy="certificates-advanced-search" id={props.id}>
      <CardTitle component="h2">{t("filters.title")}</CardTitle>
      <CardBody>
        <Form id="certificates-search-form" onSubmit={onSubmit}>
          <Grid hasGutter>
            <GridItem span={12} lg={6}>
              <FormSection
                title={t("filters.subjectSection")}
                titleElement="h3"
              >
                <FormGroup
                  label={t("options.subject")}
                  fieldId="cert-filter-subject"
                >
                  <TextInput
                    id="cert-filter-subject"
                    data-cy={cy("textbox", "subject")}
                    value={draft.subject}
                    onChange={(_event, value) => setText("subject", value)}
                  />
                </FormGroup>
                <Checkbox
                  id="cert-filter-exactly"
                  data-cy={cy("checkbox", "exactly")}
                  label={t("filters.exactly")}
                  isChecked={draft.exactly}
                  onChange={(_event, checked) =>
                    setDraft((current) => ({ ...current, exactly: checked }))
                  }
                />
                {textField("issuer", t("filters.issuerHelp"))}
                <FormGroup
                  label={t("options.revocation_reason")}
                  fieldId="cert-filter-revocation_reason"
                >
                  <FormSelect
                    id="cert-filter-revocation_reason"
                    data-cy={cy("select", "revocation_reason")}
                    value={draft.revocation_reason}
                    onChange={(_event, value) =>
                      setText("revocation_reason", value)
                    }
                  >
                    <FormSelectOption value="" label={t("filters.anyReason")} />
                    {REVOCATION_REASONS.map((reason) => (
                      <FormSelectOption
                        key={reason.code}
                        value={String(reason.code)}
                        label={t(`reasons.${reason.key}`)}
                      />
                    ))}
                  </FormSelect>
                </FormGroup>
              </FormSection>
            </GridItem>
            <GridItem span={12} lg={6}>
              <FormSection title={t("filters.serialSection")} titleElement="h3">
                {textField("min_serial_number", t("filters.serialHelp"))}
                {textField("max_serial_number", t("filters.serialHelp"))}
              </FormSection>
            </GridItem>
            <GridItem span={12} lg={6}>
              <FormSection title={t("filters.datesSection")} titleElement="h3">
                {DATE_RANGES.map((range) => (
                  <FormGroup
                    key={range.field}
                    label={t(`filters.${range.field}`)}
                    fieldId={`cert-filter-${range.from}`}
                    role="group"
                  >
                    <Flex
                      spaceItems={{ default: "spaceItemsSm" }}
                      alignItems={{ default: "alignItemsFlexStart" }}
                    >
                      {dateField(range.field, range.from, "from")}
                      {dateField(range.field, range.to, "to")}
                    </Flex>
                    {/* the picker reports bad formats itself, but accepts
                        non-existing dates such as 2026-02-30 */}
                    {[range.from, range.to]
                      .filter(
                        (option) =>
                          errors[option] &&
                          /^\d{4}-\d{2}-\d{2}$/.test(draft[option])
                      )
                      .slice(0, 1)
                      .map((option) => (
                        <React.Fragment key={option}>
                          {helper(option)}
                        </React.Fragment>
                      ))}
                  </FormGroup>
                ))}
              </FormSection>
            </GridItem>
            <GridItem span={12} lg={6}>
              <FormSection title={t("filters.ownersSection")} titleElement="h3">
                <Grid hasGutter>
                  {OWNER_OPTIONS.map((option) => (
                    <GridItem key={option} span={12} md={6}>
                      <FormGroup
                        label={t(`options.${option}`)}
                        fieldId={`cert-filter-${option}`}
                      >
                        <TextInput
                          id={`cert-filter-${option}`}
                          data-cy={cy("textbox", option)}
                          value={ownerText[option]}
                          onChange={(_event, value) =>
                            setOwnerText((current) => ({
                              ...current,
                              [option]: value,
                            }))
                          }
                          aria-describedby={`cert-filter-owners-help`}
                        />
                      </FormGroup>
                    </GridItem>
                  ))}
                </Grid>
                <HelperText id="cert-filter-owners-help">
                  <HelperTextItem>{t("filters.listHelp")}</HelperTextItem>
                </HelperText>
              </FormSection>
            </GridItem>
            <GridItem span={12} lg={6}>
              <FormSection
                title={t("filters.certificateSection")}
                titleElement="h3"
              >
                <FormGroup
                  label={t("options.certificate")}
                  fieldId="cert-filter-certificate"
                >
                  <TextArea
                    id="cert-filter-certificate"
                    data-cy={cy("textbox", "certificate")}
                    value={draft.certificate}
                    onChange={(_event, value) => setText("certificate", value)}
                    validated={errors.certificate ? "error" : "default"}
                    resizeOrientation="vertical"
                    rows={4}
                    className="pf-v6-u-font-family-monospace"
                  />
                  {helper("certificate", t("filters.certificateHelp"))}
                </FormGroup>
              </FormSection>
            </GridItem>
            <GridItem span={12} lg={6}>
              <FormSection title={t("filters.limitsSection")} titleElement="h3">
                {textField(
                  "sizelimit",
                  t("filters.sizeLimitHelp", { count: props.defaultSizeLimit }),
                  "number"
                )}
                {textField("timelimit", t("filters.timeLimitHelp"), "number")}
              </FormSection>
            </GridItem>
          </Grid>
          <ActionGroup>
            <Button
              data-cy="certificates-filter-button-search"
              variant="primary"
              type="submit"
              isDisabled={hasErrors}
            >
              {t("filters.apply")}
            </Button>
            <Button
              data-cy="certificates-filter-button-reset"
              variant="link"
              onClick={onReset}
            >
              {t("filters.reset")}
            </Button>
          </ActionGroup>
        </Form>
      </CardBody>
    </Card>
  );
};

export default CertificateSearchPanel;
