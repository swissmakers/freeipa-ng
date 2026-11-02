import React from "react";
import {
  Button,
  Checkbox,
  FormGroup,
  TextInput,
  Alert,
} from "@patternfly/react-core";
import { api, getCommand, FindRPCResponse } from "src/services/rpc";
import { useTranslation } from "src/i18n";

const sidApi = api.injectEndpoints({
  endpoints: (build) => ({
    configureSids: build.mutation<
      FindRPCResponse,
      { add_sids: boolean; netbios_name?: string }
    >({
      query: (options) =>
        getCommand({
          method: "config_mod",
          params: [[], { enable_sid: true, ...options }],
        }),
      extraOptions: { rejectRpcErrors: true },
      invalidatesTags: ["FullConfig"],
    }),
  }),
});

/** Explicit operation: these options are commands, not stored configuration. */
const ConfigSidOptions = () => {
  const { t } = useTranslation("misc-config");
  const [addSids, setAddSids] = React.useState(false);
  const [netbios, setNetbios] = React.useState("");
  const [run, { isLoading, isSuccess, error }] =
    sidApi.useConfigureSidsMutation();
  return (
    <>
      <FormGroup label={t("sid.netbios")} fieldId="sid-netbios">
        <TextInput
          data-cy="config-sid-netbios"
          id="sid-netbios"
          value={netbios}
          maxLength={15}
          onChange={(_event, value) => setNetbios(value)}
        />
      </FormGroup>
      <Checkbox
        id="sid-existing"
        label={t("sid.existing")}
        isChecked={addSids}
        onChange={(_event, value) => setAddSids(value)}
      />
      <Button
        data-cy="config-sid-enable"
        isLoading={isLoading}
        isDisabled={isLoading}
        onClick={() =>
          run({
            add_sids: addSids,
            ...(netbios.trim() ? { netbios_name: netbios.trim() } : {}),
          })
        }
      >
        {t("sid.enable")}
      </Button>
      {isSuccess && (
        <Alert isInline variant="success" title={t("sid.success")} />
      )}
      {error && <Alert isInline variant="danger" title={t("sid.failed")} />}
    </>
  );
};
export default ConfigSidOptions;
