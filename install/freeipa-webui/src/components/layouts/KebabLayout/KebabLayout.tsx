/* eslint-disable @typescript-eslint/no-explicit-any */
import React from "react";
// PatternFly
import {
  Dropdown,
  MenuToggle,
  MenuToggleElement,
} from "@patternfly/react-core";
// Icons
import { EllipsisVIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToKebab {
  dataCy: string;
  // Dropdown
  onDropdownSelect?:
    | ((event?: React.MouseEvent<Element, MouseEvent> | undefined) => void)
    | undefined;
  isKebabOpen?: boolean;
  className?: string;
  isDisabled?: boolean;
  isPlain?: boolean;
  dropdownItems?: any[] | undefined;
  // Toggle
  onKebabToggle?: () => void;
  idKebab: string;
  direction?: "up" | "down";
  /** Accessible name of the toggle (default: "Actions"). */
  ariaLabel?: string;
}

const KebabLayout = (props: PropsToKebab) => {
  const { t } = useTranslation("common");
  // Toggle
  const toggleKebab = (toggleRef: React.Ref<MenuToggleElement>) => (
    <MenuToggle
      data-cy={props.dataCy}
      ref={toggleRef}
      id={props.idKebab}
      aria-label={props.ariaLabel ?? t("labels.actions")}
      variant="plain"
      onClick={props.onKebabToggle}
      isExpanded={props.isKebabOpen}
      isDisabled={props.isDisabled}
    >
      <EllipsisVIcon />
    </MenuToggle>
  );

  return (
    <Dropdown
      data-cy={props.dataCy + "-kebab"}
      onSelect={props.onDropdownSelect}
      onOpenChange={(open) => {
        if (open !== Boolean(props.isKebabOpen)) props.onKebabToggle?.();
      }}
      className={props.className}
      toggle={toggleKebab}
      isOpen={props.isKebabOpen}
      isPlain={props.isPlain || false}
      popperProps={{
        direction: props.direction,
        position: "end",
        enableFlip: true,
        preventOverflow: true,
      }}
    >
      {props.dropdownItems}
    </Dropdown>
  );
};

export default KebabLayout;
