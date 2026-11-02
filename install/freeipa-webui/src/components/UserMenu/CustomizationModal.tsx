import React from "react";
// PatternFly
import {
  Button,
  Form,
  FormGroup,
  FormHelperText,
  FormSelect,
  FormSelectOption,
  HelperText,
  HelperTextItem,
  ModalBody,
  ModalFooter,
  ModalHeader,
  TextInput,
} from "@patternfly/react-core";
import { Modal } from "src/components/Localized/Modal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// Preferences
import {
  MAX_PAGE_SIZE,
  MIN_PAGE_SIZE,
  setPreferences,
  ThemePreference,
  usePreferences,
} from "src/preferences/preferences";
import { applyTheme } from "src/theme/theme";
// i18n
import {
  i18n,
  isSupportedLanguage,
  LANGUAGE_NAMES,
  matchLanguage,
  SUPPORTED_LANGUAGES,
  useTranslation,
} from "src/i18n";

interface CustomizationModalProps {
  isOpen: boolean;
  onClose: () => void;
}

const isValidPageSize = (value: string) => {
  if (!/^\d+$/.test(value)) return false;
  const size = Number(value);
  return size >= MIN_PAGE_SIZE && size <= MAX_PAGE_SIZE;
};

/**
 * User menu > Customization (legacy Application_controller.on_configuration):
 * table page size, plus UI language and theme. Stored per browser.
 */
const CustomizationModal = (props: CustomizationModalProps) => {
  const { t } = useTranslation("app");
  const dispatch = useAppDispatch();
  const preferences = usePreferences();

  // The modal is mounted when opened, so the form starts from the saved values
  const [pageSize, setPageSize] = React.useState(() =>
    String(preferences.tablePageSize)
  );
  const [language, setLanguage] = React.useState(() => preferences.language);
  const [theme, setTheme] = React.useState<ThemePreference>(
    () => preferences.theme
  );

  const pageSizeValid = isValidPageSize(pageSize);

  const onSave = async (event?: React.FormEvent) => {
    event?.preventDefault();
    if (!pageSizeValid) return;
    setPreferences({ tablePageSize: Number(pageSize), language, theme });
    applyTheme(theme);
    const effective = isSupportedLanguage(language)
      ? language
      : matchLanguage(navigator.languages ?? [navigator.language]);
    await i18n.setLanguage(effective);
    dispatch(
      addAlert({
        name: "customization-saved",
        title: i18n.translate("app", "customization.saved"),
        variant: "success",
      })
    );
    props.onClose();
  };

  return (
    <Modal
      variant="small"
      isOpen={props.isOpen}
      onClose={props.onClose}
      aria-labelledby="customization-modal-title"
      data-cy="customization-modal"
    >
      <ModalHeader
        title={t("customization.title")}
        labelId="customization-modal-title"
      />
      <ModalBody>
        <Form id="customization-form" onSubmit={onSave}>
          <FormGroup
            label={t("customization.pageSize")}
            fieldId="customization-page-size"
            isRequired
          >
            <TextInput
              id="customization-page-size"
              data-cy="customization-modal-textbox-page-size"
              type="number"
              min={MIN_PAGE_SIZE}
              max={MAX_PAGE_SIZE}
              value={pageSize}
              validated={pageSizeValid ? "default" : "error"}
              onChange={(_event, value) => setPageSize(value)}
              isRequired
            />
            <FormHelperText>
              <HelperText>
                <HelperTextItem variant={pageSizeValid ? "default" : "error"}>
                  {pageSizeValid
                    ? t("customization.pageSizeHelp", {
                        min: MIN_PAGE_SIZE,
                        max: MAX_PAGE_SIZE,
                      })
                    : t("customization.pageSizeInvalid", {
                        min: MIN_PAGE_SIZE,
                        max: MAX_PAGE_SIZE,
                      })}
                </HelperTextItem>
              </HelperText>
            </FormHelperText>
          </FormGroup>
          <FormGroup
            label={t("customization.language")}
            fieldId="customization-language"
          >
            <FormSelect
              id="customization-language"
              data-cy="customization-modal-select-language"
              value={language}
              onChange={(_event, value) => setLanguage(value)}
            >
              <FormSelectOption
                value="auto"
                label={t("customization.languageAuto")}
              />
              {SUPPORTED_LANGUAGES.map((lang) => (
                <FormSelectOption
                  key={lang}
                  value={lang}
                  label={LANGUAGE_NAMES[lang]}
                />
              ))}
            </FormSelect>
          </FormGroup>
          <FormGroup
            label={t("customization.theme")}
            fieldId="customization-theme"
          >
            <FormSelect
              id="customization-theme"
              data-cy="customization-modal-select-theme"
              value={theme}
              onChange={(_event, value) => setTheme(value as ThemePreference)}
            >
              <FormSelectOption value="system" label={t("theme.system")} />
              <FormSelectOption value="light" label={t("theme.light")} />
              <FormSelectOption value="dark" label={t("theme.dark")} />
            </FormSelect>
          </FormGroup>
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button
          data-cy="customization-modal-button-save"
          variant="primary"
          type="submit"
          form="customization-form"
          isDisabled={!pageSizeValid}
        >
          {t("common:actions.save")}
        </Button>
        <Button
          data-cy="customization-modal-button-cancel"
          variant="link"
          onClick={props.onClose}
        >
          {t("common:actions.cancel")}
        </Button>
      </ModalFooter>
    </Modal>
  );
};

export default CustomizationModal;
