import React from "react";
// PatternFly
import {
  DualListSelector,
  DualListSelectorControl,
  DualListSelectorControlsWrapper,
  DualListSelectorList,
  DualListSelectorListItem,
  DualListSelectorPane,
  SearchInput,
} from "@patternfly/react-core";
import {
  AngleDoubleLeftIcon,
  AngleDoubleRightIcon,
  AngleLeftIcon,
  AngleRightIcon,
} from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToVaultDualList {
  id: string;
  /** Names offered on the left (already chosen ones are hidden). */
  available: string[];
  chosen: string[];
  onChosenChange: (chosen: string[]) => void;
  /** Server-side search of the available names. */
  onSearch: (criteria: string) => void;
  availableTitle: string;
  chosenTitle: string;
  ariaLabel: string;
}

/**
 * Dual list with a server search (translated; same data-cy names as
 * DualListSelectorGeneric so the shared Cypress steps apply).
 */
const VaultDualList = (props: PropsToVaultDualList) => {
  const { t } = useTranslation("vaults");
  const [filter, setFilter] = React.useState("");
  const [selectedLeft, setSelectedLeft] = React.useState<string[]>([]);
  const [selectedRight, setSelectedRight] = React.useState<string[]>([]);

  const left = props.available.filter((name) => !props.chosen.includes(name));
  const right = props.chosen;

  const toggle = (
    name: string,
    selected: string[],
    setSelected: (v: string[]) => void
  ) =>
    setSelected(
      selected.includes(name)
        ? selected.filter((n) => n !== name)
        : [...selected, name]
    );

  const addSelected = () => {
    props.onChosenChange([
      ...right,
      ...left.filter((n) => selectedLeft.includes(n)),
    ]);
    setSelectedLeft([]);
  };
  const addAll = () => {
    props.onChosenChange([...right, ...left]);
    setSelectedLeft([]);
  };
  const removeSelected = () => {
    props.onChosenChange(right.filter((n) => !selectedRight.includes(n)));
    setSelectedRight([]);
  };
  const removeAll = () => {
    props.onChosenChange([]);
    setSelectedRight([]);
  };

  const status = (selected: string[], all: string[]) =>
    t("dualList.status", {
      selected: selected.filter((n) => all.includes(n)).length,
      total: all.length,
    });

  return (
    <DualListSelector
      id={props.id}
      aria-label={props.ariaLabel}
      data-cy="dual-list-selector"
    >
      <DualListSelectorPane
        title={props.availableTitle}
        status={status(selectedLeft, left)}
        searchInput={
          <SearchInput
            value={filter}
            placeholder={t("dualList.searchPlaceholder")}
            aria-label={t("dualList.searchAria")}
            onChange={(_event, value) => setFilter(value)}
            onSearch={(_event, value) => props.onSearch(value)}
            onClear={() => {
              setFilter("");
              props.onSearch("");
            }}
            data-cy="dual-list-available-search"
          />
        }
        data-cy="dual-list-left"
      >
        <DualListSelectorList>
          {left.map((name, index) => (
            <DualListSelectorListItem
              key={name}
              id={`${props.id}-available-${index}`}
              isSelected={selectedLeft.includes(name)}
              onOptionSelect={() => toggle(name, selectedLeft, setSelectedLeft)}
              data-cy={"item-" + name}
            >
              {name}
            </DualListSelectorListItem>
          ))}
        </DualListSelectorList>
      </DualListSelectorPane>
      <DualListSelectorControlsWrapper>
        <DualListSelectorControl
          isDisabled={!left.some((n) => selectedLeft.includes(n))}
          onClick={addSelected}
          aria-label={t("dualList.addSelected")}
          data-cy="dual-list-add-selected"
          icon={<AngleRightIcon />}
        />
        <DualListSelectorControl
          isDisabled={left.length === 0}
          onClick={addAll}
          aria-label={t("dualList.addAll")}
          data-cy="dual-list-add-all"
          icon={<AngleDoubleRightIcon />}
        />
        <DualListSelectorControl
          isDisabled={right.length === 0}
          onClick={removeAll}
          aria-label={t("dualList.removeAll")}
          data-cy="dual-list-remove-all"
          icon={<AngleDoubleLeftIcon />}
        />
        <DualListSelectorControl
          isDisabled={!right.some((n) => selectedRight.includes(n))}
          onClick={removeSelected}
          aria-label={t("dualList.removeSelected")}
          data-cy="dual-list-remove-selected"
          icon={<AngleLeftIcon />}
        />
      </DualListSelectorControlsWrapper>
      <DualListSelectorPane
        title={props.chosenTitle}
        status={status(selectedRight, right)}
        isChosen
        data-cy="dual-list-right"
      >
        <DualListSelectorList>
          {right.map((name, index) => (
            <DualListSelectorListItem
              key={name}
              id={`${props.id}-chosen-${index}`}
              isSelected={selectedRight.includes(name)}
              onOptionSelect={() =>
                toggle(name, selectedRight, setSelectedRight)
              }
              data-cy={"item-" + name}
            >
              {name}
            </DualListSelectorListItem>
          ))}
        </DualListSelectorList>
      </DualListSelectorPane>
    </DualListSelector>
  );
};

export default VaultDualList;
