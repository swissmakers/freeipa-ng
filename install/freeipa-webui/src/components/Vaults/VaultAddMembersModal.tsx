import React from "react";
// PatternFly
import {
  Button,
  ModalBody,
  ModalFooter,
  ModalHeader,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// i18n
import { useTranslation } from "src/i18n";
// Components
import VaultDualList from "./VaultDualList";
// Hooks
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// RPC
import { useVaultPrincipalSearchQuery } from "src/services/rpcVaults";
// Utils
import { MemberKind } from "src/utils/vaultUtils";

interface PropsToVaultAddMembersModal {
  isOpen: boolean;
  onClose: () => void;
  kind: MemberKind;
  title: string;
  /** Current members (not offered again). */
  existing: string[];
  onAdd: (names: string[]) => void;
  isAdding: boolean;
}

const InnerModal = (props: PropsToVaultAddMembersModal) => {
  const { t } = useTranslation("vaults");
  const searchLimit = useSearchSizeLimit();
  const [criteria, setCriteria] = React.useState("");
  const [chosen, setChosen] = React.useState<string[]>([]);

  const search = useVaultPrincipalSearchQuery({
    kind: props.kind,
    criteria,
    sizeLimit: searchLimit.sizeLimit,
  });

  const available = (search.data ?? []).filter(
    (name) => name && !props.existing.includes(name)
  );

  return (
    <Modal
      data-cy="vault-members-add-modal"
      variant="medium"
      position="top"
      positionOffset="76px"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby="vault-members-add-modal-title"
    >
      <ModalHeader
        title={props.title}
        labelId="vault-members-add-modal-title"
      />
      <ModalBody>
        <VaultDualList
          id="vault-members-dual-list"
          available={available}
          chosen={chosen}
          onChosenChange={setChosen}
          onSearch={setCriteria}
          availableTitle={t(`members.available.${props.kind}`)}
          chosenTitle={t(`members.chosen.${props.kind}`)}
          ariaLabel={props.title}
        />
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-add"
          variant="primary"
          isDisabled={chosen.length === 0 || props.isAdding}
          isLoading={props.isAdding}
          onClick={() => props.onAdd(chosen)}
        >
          {t("common:actions.add")}
        </Button>
        <Button
          data-cy="modal-button-cancel"
          variant="link"
          onClick={props.onClose}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

/** Choose users, groups or services to add as members/owners. */
const VaultAddMembersModal = (props: PropsToVaultAddMembersModal) =>
  props.isOpen ? <InnerModal {...props} /> : null;

export default VaultAddMembersModal;
