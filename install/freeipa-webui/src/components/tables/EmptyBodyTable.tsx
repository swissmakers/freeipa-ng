import React from "react";
// PatternFly
import { Td, Tr } from "@patternfly/react-table";
import {
  Bullseye,
  Button,
  EmptyState,
  EmptyStateBody,
  EmptyStateFooter,
  EmptyStateVariant,
} from "@patternfly/react-core";
// Icons
import { SearchIcon } from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";

interface EmptyBodyTableProps {
  colSpan?: number;
  onClickFilter?: () => void;
}

const EmptyBodyTable = (props: EmptyBodyTableProps) => {
  const { t } = useTranslation("common");
  return (
    <Tr>
      <Td colSpan={props.colSpan || 8}>
        <Bullseye>
          <EmptyState
            headingLevel="h2"
            icon={SearchIcon}
            titleText={t("messages.noResults")}
            variant={EmptyStateVariant.sm}
          >
            <EmptyStateBody>{t("messages.clearFilters")}</EmptyStateBody>
            {props.onClickFilter && (
              <EmptyStateFooter>
                <Button
                  data-cy="button-clear-all-filters"
                  variant="link"
                  onClick={props.onClickFilter}
                >
                  {t("actions.clearFilters")}
                </Button>
              </EmptyStateFooter>
            )}
          </EmptyState>
        </Bullseye>
      </Td>
    </Tr>
  );
};

export default EmptyBodyTable;
