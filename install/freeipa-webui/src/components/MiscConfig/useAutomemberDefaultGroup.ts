// i18n
import { useTranslation } from "src/i18n";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  ChangeDefaultPayload,
  useChangeDefaultGroupMutation,
} from "src/services/rpcAutomember";
import {
  AutomemberType,
  useAutomemberDefaultGroupRemoveMutation,
} from "src/services/rpcMiscConfig";
import {
  describeError,
  getRpcError,
  IPA_ERROR_CODES,
  isIpaRpcErrorObject,
} from "src/services/rpcErrors";

/**
 * Set or remove the default (fallback) group of automember rules (legacy
 * automember.js default group widget). Choosing the "no selection" entry
 * removes the default group with `automember_default_group_remove`; any
 * other entry sets it with `automember_default_group_set`.
 *
 * `apply` resolves to true on success; alerts are shown either way.
 */
const useAutomemberDefaultGroup = (type: AutomemberType) => {
  const { t } = useTranslation("misc-config");
  const dispatch = useAppDispatch();
  const [setDefaultGroup] = useChangeDefaultGroupMutation();
  const [removeDefaultGroup] = useAutomemberDefaultGroupRemoveMutation();

  const success = (title: string) =>
    dispatch(
      addAlert({ name: "default-group-success", title, variant: "success" })
    );
  const failure = (title: string) =>
    dispatch(
      addAlert({ name: "default-group-failure", title, variant: "danger" })
    );

  const apply = async (group: string, isRemoval: boolean): Promise<boolean> => {
    if (isRemoval) {
      try {
        await removeDefaultGroup(type).unwrap();
        success(t("automember.defaultRemoved"));
        return true;
      } catch (error) {
        failure(describeError(error as Parameters<typeof describeError>[0]));
        return false;
      }
    }
    const payload: ChangeDefaultPayload = { defaultGroup: group, type };
    const result = await setDefaultGroup(payload);
    const error = "error" in result ? result.error : getRpcError(result.data);
    // the same group again: nothing changed, which is fine
    const code = isIpaRpcErrorObject(error)
      ? error.code
      : getRpcError(error)?.code;
    const unchanged = code === IPA_ERROR_CODES.EMPTY_MODLIST;
    if (error && !unchanged) {
      failure(describeError(error));
      return false;
    }
    success(t("automember.defaultUpdated"));
    return true;
  };

  return { apply };
};

export default useAutomemberDefaultGroup;
