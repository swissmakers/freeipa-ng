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
// Hooks
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// RPC
import { useLazySelinuxSearchNamesQuery } from "src/services/rpcSelinuxUserMaps";
import { describeError } from "src/services/rpcErrors";
// Utils
import { SelinuxMemberType } from "src/utils/selinuxUserMapUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToSelinuxMemberAddModal {
  type: SelinuxMemberType;
  title: string;
  isOpen: boolean;
  /** Current members (not offered). */
  exclude: string[];
  isSpinning: boolean;
  onAdd: (names: string[]) => void;
  onClose: () => void;
}

interface Option {
  name: string;
  isSelected: boolean;
}

type Status = "toSearch" | "searching" | "empty" | "valid" | "error";

/**
 * Legacy association adder dialog: search the available entries
 * (`<type>_find --pkey-only` with the configured search size limit) and
 * move them to the prospective list. Mount it only while it is open, so
 * every opening starts with a fresh state.
 */
const SelinuxMemberAddModal = (props: PropsToSelinuxMemberAddModal) => {
  const { t } = useTranslation("automount-selinux");
  const searchLimit = useSearchSizeLimit();
  const [search] = useLazySelinuxSearchNamesQuery();

  const [searchValue, setSearchValue] = React.useState("");
  const [available, setAvailable] = React.useState<Option[]>([]);
  const [chosen, setChosen] = React.useState<Option[]>([]);
  const [status, setStatus] = React.useState<Status>("toSearch");
  const [errorText, setErrorText] = React.useState("");

  const doSearch = (criteria: string) => {
    setStatus("searching");
    search({ type: props.type, criteria, sizelimit: searchLimit.sizeLimit })
      .unwrap()
      .then((result) => {
        const chosenNames = chosen.map((c) => c.name);
        const names = result.names.filter(
          (name) => !props.exclude.includes(name) && !chosenNames.includes(name)
        );
        setAvailable(names.map((name) => ({ name, isSelected: false })));
        setStatus(names.length === 0 ? "empty" : "valid");
      })
      .catch((error) => {
        setErrorText(describeError(error));
        setStatus("error");
      });
  };

  const toggle = (list: "available" | "chosen", index: number) => {
    const update = list === "available" ? setAvailable : setChosen;
    update((options) =>
      options.map((option, i) =>
        i === index ? { ...option, isSelected: !option.isSelected } : option
      )
    );
  };

  const move = (fromAvailable: boolean, all: boolean) => {
    const source = fromAvailable ? available : chosen;
    const moving = source
      .filter((o) => all || o.isSelected)
      .map((o) => ({ ...o, isSelected: false }));
    const staying = source.filter((o) => !(all || o.isSelected));
    if (fromAvailable) {
      setAvailable(staying);
      setChosen([...chosen, ...moving]);
    } else {
      setChosen(staying);
      setAvailable([...available, ...moving]);
      if (moving.length > 0) setStatus("valid");
    }
  };

  const infoItem = (key: string, dataCy: string, content: React.ReactNode) => (
    <DualListSelectorListItem
      key={key}
      data-cy={dataCy}
      // informational rows cannot be selected
      onOptionSelect={() => {}}
    >
      {content}
    </DualListSelectorListItem>
  );

  let availableItems: React.ReactNode[];
  switch (status) {
    case "toSearch":
      availableItems = [
        infoItem(
          "search",
          "item-search",
          <Button
            variant="link"
            isInline
            data-cy="dual-list-search-link"
            icon={<InfoCircleIcon />}
            onClick={() => doSearch(searchValue)}
          >
            {t("dualList.searchHint")}
          </Button>
        ),
      ];
      break;
    case "searching":
      availableItems = [
        infoItem("searching", "item-searching", t("dualList.searching")),
      ];
      break;
    case "empty":
      availableItems = [
        infoItem(
          "empty",
          "dual-list-no-matching-results",
          <>
            <ExclamationTriangleIcon className="pf-v6-u-mr-sm" />
            {t("dualList.noResults")}
          </>
        ),
      ];
      break;
    case "error":
      availableItems = [infoItem("error", "dual-list-error", errorText)];
      break;
    default:
      availableItems = available.map((option, index) => (
        <DualListSelectorListItem
          key={option.name}
          data-cy={"item-" + option.name}
          isSelected={option.isSelected}
          onOptionSelect={() => toggle("available", index)}
        >
          {option.name}
        </DualListSelectorListItem>
      ));
  }

  const statusText = (options: Option[]) =>
    t("dualList.status", {
      selected: options.filter((o) => o.isSelected).length,
      total: options.length,
    });

  const titleId = "selinux-member-add-modal-title";

  return (
    <Modal
      data-cy="selinux-user-map-add-members-modal"
      variant="medium"
      position="top"
      positionOffset="76px"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby={titleId}
    >
      <ModalHeader title={props.title} labelId={titleId} />
      <ModalBody>
        <SearchInput
          data-cy="dual-list-available-search"
          aria-label={t("dualList.searchLabel")}
          placeholder={t("dualList.searchLabel")}
          value={searchValue}
          onChange={(_event, value) => setSearchValue(value)}
          onSearch={(_event, value) => doSearch(value)}
          onClear={() => {
            setSearchValue("");
            doSearch("");
          }}
          className="pf-v6-u-mb-md"
        />
        <DualListSelector data-cy="dual-list-selector">
          <DualListSelectorPane
            title={t("dualList.available")}
            status={status === "valid" ? statusText(available) : ""}
            data-cy="dual-list-left"
          >
            <DualListSelectorList>{availableItems}</DualListSelectorList>
          </DualListSelectorPane>
          <DualListSelectorControlsWrapper>
            <DualListSelectorControl
              isDisabled={!available.some((o) => o.isSelected)}
              onClick={() => move(true, false)}
              aria-label={t("dualList.addSelected")}
              data-cy="dual-list-add-selected"
            >
              <AngleRightIcon />
            </DualListSelectorControl>
            <DualListSelectorControl
              isDisabled={status !== "valid" || available.length === 0}
              onClick={() => move(true, true)}
              aria-label={t("dualList.addAll")}
              data-cy="dual-list-add-all"
            >
              <AngleDoubleRightIcon />
            </DualListSelectorControl>
            <DualListSelectorControl
              isDisabled={chosen.length === 0}
              onClick={() => move(false, true)}
              aria-label={t("dualList.removeAll")}
              data-cy="dual-list-remove-all"
            >
              <AngleDoubleLeftIcon />
            </DualListSelectorControl>
            <DualListSelectorControl
              isDisabled={!chosen.some((o) => o.isSelected)}
              onClick={() => move(false, false)}
              aria-label={t("dualList.removeSelected")}
              data-cy="dual-list-remove-selected"
            >
              <AngleLeftIcon />
            </DualListSelectorControl>
          </DualListSelectorControlsWrapper>
          <DualListSelectorPane
            isChosen
            title={t("dualList.chosen")}
            status={statusText(chosen)}
            data-cy="dual-list-right"
          >
            <DualListSelectorList>
              {chosen.map((option, index) => (
                <DualListSelectorListItem
                  key={option.name}
                  data-cy={"item-" + option.name}
                  isSelected={option.isSelected}
                  onOptionSelect={() => toggle("chosen", index)}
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
          variant="primary"
          isDisabled={chosen.length === 0 || props.isSpinning}
          isLoading={props.isSpinning}
          onClick={() => props.onAdd(chosen.map((o) => o.name))}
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

export default SelinuxMemberAddModal;
