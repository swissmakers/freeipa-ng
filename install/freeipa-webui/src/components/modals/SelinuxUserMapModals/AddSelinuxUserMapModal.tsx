import React from "react";
// PatternFly
import { Alert, FormGroup, TextInput } from "@patternfly/react-core";
// React Router
import { useNavigate } from "react-router";
// Components
import FormModal, { AddMode } from "src/components/AutomountSelinux/FormModal";
import SelinuxUserHelperText from "src/pages/SELinuxUserMaps/SelinuxUserHelperText";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useAddSelinuxUserMapMutation } from "src/services/rpcSelinuxUserMaps";
import { describeError } from "src/services/rpcErrors";
// Utils
import { SELINUX_USER_INVALID_CHARS } from "src/utils/selinuxUserMapUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAddSelinuxUserMapModal {
  isOpen: boolean;
  onClose: () => void;
  onRefresh: () => void;
}

/** Legacy adder of `selinuxusermap` (rule name, SELinux user). */
const AddSelinuxUserMapModal = (props: PropsToAddSelinuxUserMapModal) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const navigate = useNavigate();

  const [addSelinuxUserMap, { isLoading }] = useAddSelinuxUserMapMutation();

  const [cn, setCn] = React.useState<string>("");
  const [ipaselinuxuser, setIpaselinuxuser] = React.useState<string>("");
  const [error, setError] = React.useState<string>("");

  const userInvalid = SELINUX_USER_INVALID_CHARS.test(ipaselinuxuser);

  const clearFields = () => {
    setCn("");
    setIpaselinuxuser("");
    setError("");
  };

  const onAdd = (mode: AddMode) => {
    const name = cn.trim();
    setError("");
    addSelinuxUserMap({ cn: name, ipaselinuxuser: ipaselinuxuser.trim() }).then(
      (response) => {
        if ("error" in response) {
          setError(describeError(response.error));
          return;
        }
        dispatch(
          addAlert({
            name: "add-selinux-user-map-success",
            title: t("selinux.add.success", { name }),
            variant: "success",
          })
        );
        clearFields();
        props.onRefresh();
        if (mode === "another") return;
        props.onClose();
        if (mode === "edit") {
          navigate("/selinux-user-maps/" + encodeURIComponent(name));
        }
      }
    );
  };

  const cleanAndCloseModal = () => {
    clearFields();
    props.onClose();
  };

  return (
    <FormModal
      dataCy="add-selinux-user-map-modal"
      formId="add-selinux-user-map-modal"
      title={t("selinux.add.title")}
      isOpen={props.isOpen}
      isSubmitDisabled={
        cn.trim() === "" || ipaselinuxuser.trim() === "" || userInvalid
      }
      isSpinning={isLoading}
      onSubmit={onAdd}
      onClose={cleanAndCloseModal}
      withAddAnother
      withAddAndEdit
      variant="medium"
      alert={
        error ? (
          <Alert
            isInline
            variant="danger"
            title={error}
            data-cy="add-selinux-user-map-error"
            className="pf-v6-u-mb-md"
          />
        ) : undefined
      }
    >
      <FormGroup
        label={t("selinux.fields.cn")}
        fieldId="modal-form-selinux-user-map-cn"
        isRequired
      >
        <TextInput
          data-cy="modal-textbox-cn"
          id="modal-form-selinux-user-map-cn"
          name="cn"
          value={cn}
          isRequired
          onChange={(_event, value) => setCn(value)}
        />
      </FormGroup>
      <FormGroup
        label={t("selinux.fields.ipaselinuxuser")}
        fieldId="modal-form-selinux-user-map-ipaselinuxuser"
        isRequired
      >
        <TextInput
          data-cy="modal-textbox-ipaselinuxuser"
          id="modal-form-selinux-user-map-ipaselinuxuser"
          name="ipaselinuxuser"
          value={ipaselinuxuser}
          isRequired
          validated={userInvalid ? "error" : "default"}
          onChange={(_event, value) => setIpaselinuxuser(value)}
        />
        <SelinuxUserHelperText isInvalid={userInvalid} />
      </FormGroup>
    </FormModal>
  );
};

export default AddSelinuxUserMapModal;
