import React from "react";
// PatternFly
import {
  Button,
  Dropdown,
  DropdownItem,
  DropdownList,
  MenuToggle,
} from "@patternfly/react-core";
import { EllipsisVIcon } from "@patternfly/react-icons";
// Layouts
import { ToolbarItem } from "src/components/layouts/ToolbarLayout";
// i18n
import { TFunction, useTranslation } from "src/i18n";

interface KebabAction {
  key: string;
  label: string;
  onClick: () => void;
  isDisabled?: boolean;
}

interface SettingsKebabProps {
  actions: KebabAction[];
  isDisabled?: boolean;
  dataCy: string;
}

const SettingsKebab = (props: SettingsKebabProps) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const [isOpen, setIsOpen] = React.useState(false);
  return (
    <Dropdown
      data-cy={props.dataCy + "-menu"}
      isOpen={isOpen}
      onOpenChange={setIsOpen}
      onSelect={() => setIsOpen(false)}
      popperProps={{ preventOverflow: true, direction: "up" }}
      toggle={(toggleRef) => (
        <MenuToggle
          ref={toggleRef}
          variant="plain"
          data-cy={props.dataCy}
          aria-label={t("shared.moreActions")}
          isExpanded={isOpen}
          isDisabled={props.isDisabled}
          onClick={() => setIsOpen(!isOpen)}
          icon={<EllipsisVIcon />}
        />
      )}
    >
      <DropdownList>
        {props.actions.map((action) => (
          <DropdownItem
            key={action.key}
            data-cy={props.dataCy + "-" + action.key}
            isDisabled={action.isDisabled}
            onClick={action.onClick}
          >
            {action.label}
          </DropdownItem>
        ))}
      </DropdownList>
    </Dropdown>
  );
};

interface SettingsToolbarOptions {
  t: TFunction<"idoverrides-radius-idranges">;
  /** data-cy prefix, e.g. "radius-server-tab-settings". */
  dataCy: string;
  /** id of the form the Save button submits. */
  formId: string;
  onRefresh: () => void;
  onRevert: () => void;
  isModified: boolean;
  /** Form values are valid (Save enabled). */
  isValid: boolean;
  isSaving: boolean;
  isFetching: boolean;
  /** Read-only entry: no Revert/Save. */
  readOnly?: boolean;
  kebabActions?: KebabAction[];
}

/**
 * Toolbar of a settings tab (same buttons as the other settings pages):
 * Refresh, Revert, Save and a kebab with the entry's actions.
 */
export const settingsToolbarItems = (
  options: SettingsToolbarOptions
): ToolbarItem[] => {
  const { t } = options;
  const isBusy = options.isSaving || options.isFetching;
  const items: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <Button
          variant="secondary"
          data-cy={options.dataCy + "-button-refresh"}
          onClick={options.onRefresh}
          isDisabled={isBusy}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
  ];
  if (!options.readOnly) {
    items.push(
      {
        key: 1,
        element: (
          <Button
            variant="secondary"
            data-cy={options.dataCy + "-button-revert"}
            onClick={options.onRevert}
            isDisabled={!options.isModified || isBusy}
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
            form={options.formId}
            data-cy={options.dataCy + "-button-save"}
            isDisabled={!options.isModified || !options.isValid || isBusy}
            isLoading={options.isSaving}
            spinnerAriaValueText={t("shared.saving")}
          >
            {t("common:actions.save")}
          </Button>
        ),
      }
    );
  }
  if (options.kebabActions && options.kebabActions.length > 0) {
    items.push({
      key: 3,
      element: (
        <SettingsKebab
          actions={options.kebabActions}
          isDisabled={isBusy}
          dataCy={options.dataCy + "-kebab"}
        />
      ),
    });
  }
  return items;
};
