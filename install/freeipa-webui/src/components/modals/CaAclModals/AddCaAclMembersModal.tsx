import React from "react";
// PatternFly
import {
  Button,
  DualListSelector,
  DualListSelectorControl,
  DualListSelectorControlsWrapper,
  DualListSelectorList,
  DualListSelectorListItem,
  DualListSelectorPane,
  ModalBody,
  ModalFooter,
  ModalHeader,
  SearchInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
import {
  AngleDoubleLeftIcon,
  AngleDoubleRightIcon,
  AngleLeftIcon,
  AngleRightIcon,
  ExclamationTriangleIcon,
  InfoCircleIcon,
} from "@patternfly/react-icons";
// RPC
import { useLazyCaaclMemberCandidatesQuery } from "src/services/rpcCaAcls";
import { describeError } from "src/services/rpcErrors";
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// Utils
import { CaAclMemberType } from "src/utils/caAclUtils";
// i18n
import { useTranslation } from "src/i18n";

interface Option {
  name: string;
  isSelected: boolean;
}

interface PropsToAddMembers {
  show: boolean;
  /** CA ACL name (title). */
  cn: string;
  type: CaAclMemberType;
  /** Current members: not offered again. */
  existing: string[];
  isAdding: boolean;
  onAdd: (names: string[]) => void;
  onClose: () => void;
}

type Status = "searching" | "empty" | "error" | "valid";

const toOptions = (names: string[]): Option[] =>
  names.map((name) => ({ name, isSelected: false }));

/**
 * Member adder (legacy association_adder_dialog): searches the candidates
 * (configured search size limit) and moves them to the chosen list.
 */
const AddCaAclMembersInner = (props: PropsToAddMembers) => {
  const { t } = useTranslation("caacl");
  const searchLimit = useSearchSizeLimit();
  const [findCandidates] = useLazyCaaclMemberCandidatesQuery();

  const [searchValue, setSearchValue] = React.useState("");
  const [available, setAvailable] = React.useState<Option[]>([]);
  const [chosen, setChosen] = React.useState<Option[]>([]);
  const [status, setStatus] = React.useState<Status>("searching");
  const [errorMessage, setErrorMessage] = React.useState("");

  const search = async (value: string) => {
    setStatus("searching");
    const result = await findCandidates({
      type: props.type,
      searchValue: value,
      sizeLimit: searchLimit.sizeLimit,
    });
    if (result.error || !result.data) {
      setErrorMessage(describeError(result.error));
      setAvailable([]);
      setStatus("error");
      return;
    }
    const exclude = new Set([
      ...props.existing,
      ...chosen.map((option) => option.name),
    ]);
    const names = result.data.names.filter((name) => !exclude.has(name));
    setAvailable(toOptions(names));
    setStatus(names.length === 0 ? "empty" : "valid");
  };

  // Like the legacy adder: list the first entries right away
  React.useEffect(() => {
    search("");
  }, []);

  const toggle = (isChosen: boolean, index: number) => {
    const update = (options: Option[]) =>
      options.map((option, idx) =>
        idx === index ? { ...option, isSelected: !option.isSelected } : option
      );
    if (isChosen) {
      setChosen(update(chosen));
    } else {
      setAvailable(update(available));
    }
  };

  const move = (fromAvailable: boolean, all: boolean) => {
    const source = fromAvailable ? available : chosen;
    const moving = source
      .filter((option) => all || option.isSelected)
      .map((option) => ({ ...option, isSelected: false }));
    const staying = source.filter((option) => !(all || option.isSelected));
    if (fromAvailable) {
      setAvailable(staying);
      setChosen([...chosen, ...moving]);
      if (staying.length === 0) setStatus("empty");
    } else {
      setChosen(staying);
      setAvailable([...available, ...moving]);
      if (moving.length > 0) setStatus("valid");
    }
  };

  const paneStatus = (options: Option[]) =>
    t("dualList.status", {
      selected: options.filter((option) => option.isSelected).length,
      total: options.length,
    });

  const infoItem = (key: string, dataCy: string, content: React.ReactNode) => (
    <DualListSelectorListItem
      key={key}
      data-cy={dataCy}
      isDisabled
      onOptionSelect={() => {}}
    >
      {content}
    </DualListSelectorListItem>
  );

  const availableItems = (): React.ReactNode[] => {
    switch (status) {
      case "searching":
        return [
          infoItem(
            "searching",
            "item-searching",
            <>
              <InfoCircleIcon className="pf-v6-u-mr-sm" />
              {t("dualList.searching")}
            </>
          ),
        ];
      case "empty":
        return [
          infoItem(
            "empty",
            "dual-list-no-matching-results",
            <>
              <ExclamationTriangleIcon className="pf-v6-u-mr-sm" />
              {t("dualList.noResults")}
            </>
          ),
        ];
      case "error":
        return [
          infoItem(
            "error",
            "dual-list-search-error",
            <>
              <ExclamationTriangleIcon className="pf-v6-u-mr-sm" />
              {errorMessage}
            </>
          ),
        ];
      default:
        return available.map((option, index) => (
          <DualListSelectorListItem
            key={option.name}
            data-cy={"item-" + option.name}
            isSelected={option.isSelected}
            onOptionSelect={() => toggle(false, index)}
          >
            {option.name}
          </DualListSelectorListItem>
        ));
    }
  };

  const title = t(`addMembers.${props.type}`, { name: props.cn });

  return (
    <Modal
      data-cy="dual-list-modal"
      variant="medium"
      position="top"
      isOpen={props.show}
      onClose={props.onClose}
      aria-labelledby="caacl-add-members-title"
    >
      <ModalHeader title={title} labelId="caacl-add-members-title" />
      <ModalBody>
        <DualListSelector data-cy="dual-list-selector">
          <DualListSelectorPane
            title={t("dualList.available")}
            status={status === "valid" ? paneStatus(available) : ""}
            data-cy="dual-list-left"
            searchInput={
              <SearchInput
                data-cy="dual-list-available-search"
                aria-label={t("dualList.searchAriaLabel")}
                placeholder={t("dualList.searchPlaceholder")}
                value={searchValue}
                onChange={(_event, value) => setSearchValue(value)}
                onSearch={(_event, value) => search(value)}
                onClear={() => {
                  setSearchValue("");
                  search("");
                }}
                submitSearchButtonLabel={t("common:actions.search")}
                resetButtonLabel={t("common:actions.reset")}
                isDisabled={status === "searching"}
              />
            }
          >
            <DualListSelectorList>{availableItems()}</DualListSelectorList>
          </DualListSelectorPane>
          <DualListSelectorControlsWrapper>
            <DualListSelectorControl
              data-cy="dual-list-add-selected"
              aria-label={t("dualList.addSelected")}
              tooltipContent={t("dualList.addSelected")}
              isDisabled={
                status !== "valid" ||
                !available.some((option) => option.isSelected)
              }
              onClick={() => move(true, false)}
              icon={<AngleRightIcon />}
            />
            <DualListSelectorControl
              data-cy="dual-list-add-all"
              aria-label={t("dualList.addAll")}
              tooltipContent={t("dualList.addAll")}
              isDisabled={status !== "valid" || available.length === 0}
              onClick={() => move(true, true)}
              icon={<AngleDoubleRightIcon />}
            />
            <DualListSelectorControl
              data-cy="dual-list-remove-all"
              aria-label={t("dualList.removeAll")}
              tooltipContent={t("dualList.removeAll")}
              isDisabled={chosen.length === 0}
              onClick={() => move(false, true)}
              icon={<AngleDoubleLeftIcon />}
            />
            <DualListSelectorControl
              data-cy="dual-list-remove-selected"
              aria-label={t("dualList.removeSelected")}
              tooltipContent={t("dualList.removeSelected")}
              isDisabled={!chosen.some((option) => option.isSelected)}
              onClick={() => move(false, false)}
              icon={<AngleLeftIcon />}
            />
          </DualListSelectorControlsWrapper>
          <DualListSelectorPane
            isChosen
            title={t("dualList.chosen")}
            status={paneStatus(chosen)}
            data-cy="dual-list-right"
          >
            <DualListSelectorList>
              {chosen.map((option, index) => (
                <DualListSelectorListItem
                  key={option.name}
                  data-cy={"item-" + option.name}
                  isSelected={option.isSelected}
                  onOptionSelect={() => toggle(true, index)}
                >
                  {option.name}
                </DualListSelectorListItem>
              ))}
            </DualListSelectorList>
          </DualListSelectorPane>
        </DualListSelector>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="modal-button-add"
          onClick={() => props.onAdd(chosen.map((option) => option.name))}
          isDisabled={chosen.length === 0 || props.isAdding}
          isLoading={props.isAdding}
          spinnerAriaValueText={t("dualList.adding")}
        >
          {props.isAdding ? t("dualList.adding") : t("common:actions.add")}
        </Button>
        <Button
          data-cy="modal-button-cancel"
          variant="link"
          onClick={props.onClose}
          isDisabled={props.isAdding}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

/** Mounted only while open, so every opening starts with a fresh search. */
const AddCaAclMembersModal = (props: PropsToAddMembers) =>
  props.show ? <AddCaAclMembersInner {...props} /> : null;

export default AddCaAclMembersModal;
