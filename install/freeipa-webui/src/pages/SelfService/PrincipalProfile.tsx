import React from "react";
// PatternFly
import {
  Button,
  EmptyState,
  EmptyStateActions,
  EmptyStateBody,
  EmptyStateFooter,
  Form,
  FormGroup,
  PageSection,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import { ExclamationCircleIcon } from "@patternfly/react-icons";
// Components
import TitleLayout from "src/components/layouts/TitleLayout";
import DataSpinner from "src/components/layouts/DataSpinner";
import TabLayout from "src/components/layouts/TabLayout";
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useSelfServicePrincipalModMutation,
  useSelfServicePrincipalShowQuery,
} from "src/services/rpcSelfService";
import { describeError } from "src/services/rpcErrors";
// Utils
import {
  allValues,
  canWrite,
  certificateCount,
  EDITABLE_PRINCIPAL_ATTRIBUTES,
  firstValue,
  HOST_PROFILE_ATTRIBUTES,
  PrincipalProfileAttribute,
  SERVICE_PROFILE_ATTRIBUTES,
} from "src/utils/selfServiceUtils";

interface PropsToPrincipalProfile {
  object: "host" | "service";
  /** Host FQDN or service principal (whoami arguments). */
  pkey: string;
}

const isEditable = (attribute: PrincipalProfileAttribute) =>
  (EDITABLE_PRINCIPAL_ATTRIBUTES as readonly string[]).includes(attribute);

/**
 * Profile of a host or service identity that logged in to the web UI
 * (legacy `on_profile` opens the host/service details of the whoami
 * object). The admin host and service pages are not part of the
 * self-service menu, so the own entry is shown here: description and
 * location attributes are editable when the ACIs allow it (by default
 * hosts may change their description, locality, location, platform and
 * operating system), everything else is read-only.
 */
const PrincipalProfile = (props: PropsToPrincipalProfile) => {
  const { t } = useTranslation("self-service");
  const dispatch = useAppDispatch();
  useUpdateRoute({ pathname: "profile" });
  const query = useSelfServicePrincipalShowQuery({
    object: props.object,
    pkey: props.pkey,
  });
  const [save, { isLoading: isSaving }] = useSelfServicePrincipalModMutation();

  const attributes: readonly PrincipalProfileAttribute[] =
    props.object === "host"
      ? HOST_PROFILE_ATTRIBUTES
      : SERVICE_PROFILE_ATTRIBUTES;

  const original = React.useMemo(() => {
    const values: Record<string, string> = {};
    for (const attribute of EDITABLE_PRINCIPAL_ATTRIBUTES) {
      values[attribute] = firstValue(query.data?.values[attribute]);
    }
    return values;
  }, [query.data]);
  // Edited values on top of the loaded entry (reverted and saved: empty)
  const [edits, setEdits] = React.useState<Record<string, string>>({});
  const values = { ...original, ...edits };

  const changes = Object.fromEntries(
    Object.entries(values).filter(
      ([attribute, value]) => value !== original[attribute]
    )
  );
  const isModified = Object.keys(changes).length > 0;

  const display = (attribute: PrincipalProfileAttribute): string => {
    const raw = query.data?.values[attribute];
    if (attribute === "has_keytab" || attribute === "has_password") {
      const value = Array.isArray(raw) ? raw[0] : raw;
      return value === true || value === "TRUE"
        ? t("common:labels.yes")
        : t("common:labels.no");
    }
    return allValues(raw).join(", ");
  };

  const onSave = (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!isModified || isSaving) return;
    save({ object: props.object, pkey: props.pkey, changes }).then(
      (response) => {
        if ("error" in response) {
          dispatch(
            addAlert({
              name: "self-service-profile-save-error",
              title: describeError(response.error),
              variant: "danger",
            })
          );
          return;
        }
        dispatch(
          addAlert({
            name: "self-service-profile-saved",
            title: t("profile.saved"),
            variant: "success",
          })
        );
      }
    );
  };

  const title = (
    <PageSection hasBodyWrapper={false}>
      <TitleLayout
        id="profile-title"
        headingLevel="h1"
        preText={
          props.object === "host"
            ? t("profile.hostPrefix")
            : t("profile.servicePrefix")
        }
        text={props.pkey}
      />
    </PageSection>
  );

  if (query.isLoading) {
    return (
      <>
        {title}
        <DataSpinner />
      </>
    );
  }
  if (query.isError || !query.data) {
    return (
      <>
        {title}
        <PageSection hasBodyWrapper={false} isFilled>
          <EmptyState
            headingLevel="h2"
            icon={ExclamationCircleIcon}
            status="danger"
            titleText={t("profile.loadFailed")}
            data-cy="profile-load-error"
          >
            <EmptyStateBody>{describeError(query.error)}</EmptyStateBody>
            <EmptyStateFooter>
              <EmptyStateActions>
                <Button
                  variant="primary"
                  data-cy="profile-button-retry"
                  onClick={() => query.refetch()}
                >
                  {t("common:actions.retry")}
                </Button>
              </EmptyStateActions>
            </EmptyStateFooter>
          </EmptyState>
        </PageSection>
      </>
    );
  }

  const rights = query.data.rights;
  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy="profile-button-refresh"
          onClick={() => {
            setEdits({});
            query.refetch();
          }}
          isDisabled={query.isFetching}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 1,
      element: (
        <Button
          variant="secondary"
          data-cy="profile-button-revert"
          onClick={() => setEdits({})}
          isDisabled={!isModified || isSaving}
        >
          {t("common:actions.revert")}
        </Button>
      ),
    },
    {
      key: 2,
      element: (
        <Button
          variant="primary"
          type="submit"
          form="principal-profile-form"
          data-cy="profile-button-save"
          isDisabled={!isModified || isSaving}
          isLoading={isSaving}
        >
          {t("common:actions.save")}
        </Button>
      ),
    },
  ];

  const field = (attribute: PrincipalProfileAttribute) => {
    const id = "principal-profile-" + attribute;
    const writable = isEditable(attribute) && canWrite(rights, attribute);
    const value = isEditable(attribute)
      ? (values[attribute] ?? "")
      : display(attribute);
    const onChange = (newValue: string) =>
      setEdits((current) => ({ ...current, [attribute]: newValue }));
    if (attribute === "description") {
      return (
        <TextArea
          id={id}
          data-cy={id}
          value={value}
          onChange={(_event, newValue) => onChange(newValue)}
          readOnlyVariant={writable ? undefined : "plain"}
          autoResize
        />
      );
    }
    return (
      <TextInput
        id={id}
        data-cy={id}
        value={value}
        onChange={(_event, newValue) => onChange(newValue)}
        readOnlyVariant={writable ? undefined : "plain"}
      />
    );
  };

  return (
    <>
      {title}
      <PageSection hasBodyWrapper={false} isFilled type="tabs">
        <TabLayout id="principal-profile" toolbarItems={toolbarItems}>
          <Form
            id="principal-profile-form"
            isHorizontal
            onSubmit={onSave}
            aria-label={t("profile.detailsLabel")}
            className="pf-v6-u-mr-md"
          >
            {attributes.map((attribute) => (
              <FormGroup
                key={attribute}
                label={t(`profile.attributes.${attribute}`)}
                fieldId={"principal-profile-" + attribute}
              >
                {field(attribute)}
              </FormGroup>
            ))}
            <FormGroup
              label={t("profile.attributes.usercertificate")}
              fieldId="principal-profile-usercertificate"
            >
              <TextInput
                id="principal-profile-usercertificate"
                data-cy="principal-profile-usercertificate"
                value={t("profile.certificateCount", {
                  count: certificateCount(query.data.values),
                })}
                readOnlyVariant="plain"
              />
            </FormGroup>
          </Form>
        </TabLayout>
      </PageSection>
    </>
  );
};

export default PrincipalProfile;
