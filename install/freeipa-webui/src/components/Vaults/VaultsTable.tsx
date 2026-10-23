import React from "react";
// PatternFly
import {
  Bullseye,
  Checkbox,
  EmptyState,
  EmptyStateBody,
  Skeleton,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { SearchIcon } from "@patternfly/react-icons";
// React Router
import { Link } from "react-router";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  containerOfVault,
  Vault,
  vaultContainerPath,
  vaultDetailsPath,
  vaultKey,
  VaultScope,
} from "src/utils/vaultUtils";

interface VaultsTableSelection {
  selectedKeys: string[];
  onSelect: (vaults: Vault[], isSelected: boolean) => void;
}

interface PropsToVaultsTable {
  scope: VaultScope;
  /** Vaults of the current page. */
  vaults: Vault[];
  isLoading: boolean;
  ariaLabel: string;
  tableId: string;
  /** Row selection (omit for a read-only table). */
  selection?: VaultsTableSelection;
}

/**
 * Vaults of a search page. Rows are keyed by container and name: user and
 * service vaults of different owners may have the same name (legacy
 * `show_values_with_dup_key`). The owner column links to the container.
 */
const VaultsTable = (props: PropsToVaultsTable) => {
  const { t } = useTranslation("vaults");
  const { scope, vaults, selection } = props;

  const rows = vaults.map((vault) => {
    const container = containerOfVault(vault, scope);
    return { vault, container, key: vaultKey(vault.cn, container) };
  });

  const ownerColumn =
    scope === "user"
      ? t("fields.username")
      : scope === "service"
        ? t("fields.service")
        : undefined;
  const columnCount = (selection ? 1 : 0) + (ownerColumn ? 4 : 3);

  const isSelected = (key: string) =>
    selection?.selectedKeys.includes(key) ?? false;
  const allSelected =
    rows.length > 0 && rows.every((row) => isSelected(row.key));

  let body: React.ReactNode;
  if (props.isLoading) {
    body = [0, 1, 2].map((i) => (
      <Tr key={"skeleton-" + i}>
        <Td colSpan={columnCount}>
          <Skeleton screenreaderText={t("common:labels.loading")} />
        </Td>
      </Tr>
    ));
  } else if (rows.length === 0) {
    body = (
      <Tr>
        <Td colSpan={columnCount}>
          <Bullseye>
            <EmptyState
              headingLevel="h2"
              icon={SearchIcon}
              titleText={t("list.emptyTitle")}
              variant="sm"
              data-cy="vaults-table-empty"
            >
              <EmptyStateBody>{t("list.emptyBody")}</EmptyStateBody>
            </EmptyState>
          </Bullseye>
        </Td>
      </Tr>
    );
  } else {
    body = rows.map(({ vault, container, key }) => (
      <Tr key={key} id={key}>
        {selection && (
          <Td className="pf-v6-c-table__check">
            <Checkbox
              id={"select-vault-" + key}
              aria-label={t("list.selectRow", { name: key })}
              isChecked={isSelected(key)}
              onChange={(_event, checked) =>
                selection.onSelect([vault], checked)
              }
            />
          </Td>
        )}
        <Td dataLabel={t("fields.cn")} data-cy={`table-row-${key}-cn`}>
          <Link to={vaultDetailsPath(vault.cn, container)}>{vault.cn}</Link>
        </Td>
        {ownerColumn && (
          <Td dataLabel={ownerColumn} data-cy={`table-row-${key}-owner`}>
            <Link to={vaultContainerPath(container)}>
              {scope === "user" ? vault.username : vault.service}
            </Link>
          </Td>
        )}
        <Td dataLabel={t("fields.type")} data-cy={`table-row-${key}-type`}>
          {t(`types.${vault.ipavaulttype}`)}
        </Td>
        <Td
          dataLabel={t("fields.description")}
          data-cy={`table-row-${key}-description`}
        >
          {vault.description}
        </Td>
      </Tr>
    ));
  }

  return (
    <Table
      aria-label={props.ariaLabel}
      id={props.tableId}
      variant="compact"
      borders
      isStickyHeader
      className="pf-v6-u-mt-md"
    >
      <Thead>
        <Tr>
          {selection && (
            <Th
              className="pf-v6-c-table__check"
              screenReaderText={t("list.select")}
            >
              <Checkbox
                id={props.tableId + "-select-all"}
                aria-label={t("list.selectAll")}
                isChecked={allSelected}
                isDisabled={rows.length === 0 || props.isLoading}
                onChange={(_event, checked) =>
                  selection.onSelect(
                    rows.map((r) => r.vault),
                    checked
                  )
                }
              />
            </Th>
          )}
          <Th modifier="wrap">{t("fields.cn")}</Th>
          {ownerColumn && <Th modifier="wrap">{ownerColumn}</Th>}
          <Th modifier="wrap">{t("fields.type")}</Th>
          <Th modifier="wrap">{t("fields.description")}</Th>
        </Tr>
      </Thead>
      <Tbody>{body}</Tbody>
    </Table>
  );
};

export default VaultsTable;
