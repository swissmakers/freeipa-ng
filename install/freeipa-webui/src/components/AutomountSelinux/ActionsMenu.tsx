import React from "react";
// PatternFly
import {
  Dropdown,
  DropdownItem,
  DropdownList,
  MenuToggle,
  MenuToggleElement,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";

interface ActionsMenuItem {
  key: string;
  label: string;
  onClick: () => void;
  isDisabled?: boolean;
  isDanger?: boolean;
}

interface PropsToActionsMenu {
  dataCy: string;
  items: ActionsMenuItem[];
  isDisabled?: boolean;
  direction?: "up" | "down";
}

/** Kebab menu with the actions of a details page. */
const ActionsMenu = (props: PropsToActionsMenu) => {
  const { t } = useTranslation("automount-selinux");
  const [isOpen, setIsOpen] = React.useState(false);

  return (
    <Dropdown
      data-cy={props.dataCy + "-dropdown"}
      isOpen={isOpen}
      onOpenChange={setIsOpen}
      onSelect={() => setIsOpen(false)}
      popperProps={{
        preventOverflow: true,
        direction: props.direction ?? "up",
        position: "right",
      }}
      toggle={(toggleRef: React.Ref<MenuToggleElement>) => (
        <MenuToggle
          ref={toggleRef}
          data-cy={props.dataCy}
          variant="plain"
          aria-label={t("common:labels.actions")}
          isExpanded={isOpen}
          isDisabled={props.isDisabled}
          onClick={() => setIsOpen(!isOpen)}
          icon={<EllipsisVIcon />}
        />
      )}
      shouldFocusToggleOnSelect
    >
      <DropdownList>
        {props.items.map((item) => (
          <DropdownItem
            key={item.key}
            data-cy={`${props.dataCy}-${item.key}`}
            isDisabled={item.isDisabled}
            isDanger={item.isDanger}
            onClick={item.onClick}
          >
            {item.label}
          </DropdownItem>
        ))}
      </DropdownList>
    </Dropdown>
  );
};

export default ActionsMenu;
