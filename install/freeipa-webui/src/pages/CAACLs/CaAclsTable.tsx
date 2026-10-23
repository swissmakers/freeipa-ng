import React from "react";
// PatternFly
import {
  Bullseye,
  Checkbox,
  EmptyState,
  EmptyStateVariant,
  Spinner,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import { CheckIcon, MinusIcon, SearchIcon } from "@patternfly/react-icons";
// React Router
import { Link } from "react-router";
// Utils
import { CaAcl } from "src/utils/caAclUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToTable {
  caAcls: CaAcl[];
  isLoading: boolean;
  selected: string[];
  onSelect: (cns: string[], isSelected: boolean) => void;
}

/** Status cell text: icon + "Enabled" / "Disabled" (legacy boolean_status). */
export const CaAclStatus = ({ enabled }: { enabled: boolean }) => {
  const { t } = useTranslation("caacl");
  return enabled ? (
    <>
      <CheckIcon className="pf-v6-u-mr-xs" aria-hidden />
      {t("status.enabled")}
    </>
  ) : (
    <>
      <MinusIcon className="pf-v6-u-mr-xs" aria-hidden />
      {t("status.disabled")}
    </>
  );
};

/** Search results of the CA ACLs page: name (link), status, description. */
const CaAclsTable = (props: PropsToTable) => {
  const { t } = useTranslation("caacl");
  const selected = new Set(props.selected);
  const allSelected =
    props.caAcls.length > 0 &&
    props.caAcls.every((acl) => selected.has(acl.cn));

  // shift+click selects the range from the last clicked row
  const lastRow = React.useRef<number | null>(null);
  const onRowSelect = (
    event: React.FormEvent<HTMLInputElement>,
    rowIndex: number,
    isSelecting: boolean
  ) => {
    const shift = !!(event.nativeEvent as MouseEvent).shiftKey;
    if (shift && lastRow.current !== null) {
      const [from, to] = [
        Math.min(lastRow.current, rowIndex),
        Math.max(lastRow.current, rowIndex),
      ];
      props.onSelect(
        props.caAcls.slice(from, to + 1).map((acl) => acl.cn),
        isSelecting
      );
    } else {
      props.onSelect([props.caAcls[rowIndex].cn], isSelecting);
    }
    lastRow.current = rowIndex;
  };

  const columns = {
    cn: t("fields.cn"),
    status: t("fields.status"),
    description: t("fields.description"),
  };

  let body: React.ReactNode;
  if (props.isLoading) {
    body = (
      <Tr>
        <Td colSpan={4}>
          <Bullseye>
            <Spinner size="lg" aria-label={t("list.loading")} />
          </Bullseye>
        </Td>
      </Tr>
    );
  } else if (props.caAcls.length === 0) {
    body = (
      <Tr>
        <Td colSpan={4}>
          <EmptyState
            variant={EmptyStateVariant.sm}
            titleText={t("list.empty")}
            headingLevel="h2"
            icon={SearchIcon}
            data-cy="ca-acls-empty"
          />
        </Td>
      </Tr>
    );
  } else {
    body = props.caAcls.map((acl, rowIndex) => (
      <Tr key={acl.cn} id={acl.cn} data-cy={"ca-acls-row-" + acl.cn}>
        <Td className="pf-v6-c-table__check">
          <Checkbox
            id={"ca-acls-select-" + rowIndex}
            aria-label={t("list.selectRow", { name: acl.cn })}
            isChecked={selected.has(acl.cn)}
            onChange={(event, checked) => onRowSelect(event, rowIndex, checked)}
          />
        </Td>
        <Td dataLabel={columns.cn}>
          <Link to={"/ca-acls/" + encodeURIComponent(acl.cn)}>{acl.cn}</Link>
        </Td>
        <Td
          dataLabel={columns.status}
          className={
            acl.ipaenabledflag ? undefined : "pf-v6-u-text-color-subtle"
          }
        >
          <CaAclStatus enabled={acl.ipaenabledflag} />
        </Td>
        <Td dataLabel={columns.description}>{acl.description}</Td>
      </Tr>
    ));
  }

  return (
    <Table
      aria-label={t("list.tableAriaLabel")}
      variant="compact"
      id="ca-acls-table"
      data-cy="ca-acls-table"
      isStickyHeader
    >
      <Thead>
        <Tr>
          <Th className="pf-v6-c-table__check">
            <Checkbox
              id="ca-acls-select-page"
              aria-label={t("list.selectPage")}
              isChecked={allSelected}
              isDisabled={props.isLoading || props.caAcls.length === 0}
              onChange={(_event, checked) =>
                props.onSelect(
                  props.caAcls.map((acl) => acl.cn),
                  checked
                )
              }
            />
          </Th>
          <Th modifier="wrap">{columns.cn}</Th>
          <Th modifier="wrap">{columns.status}</Th>
          <Th modifier="wrap">{columns.description}</Th>
        </Tr>
      </Thead>
      <Tbody>{body}</Tbody>
    </Table>
  );
};

export default CaAclsTable;
