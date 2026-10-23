import React from "react";
// PatternFly
import {
  Button,
  SearchInput,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
} from "@patternfly/react-core";
// React Router
import { Link } from "react-router";
// Components
import EntryTable, {
  EntryColumn,
} from "src/components/AutomountSelinux/EntryTable";
import ConfirmModal from "src/components/AutomountSelinux/ConfirmModal";
import AreaPagination from "src/components/AutomountSelinux/AreaPagination";
import SelinuxMemberAddModal from "src/pages/SELinuxUserMaps/SelinuxMemberAddModal";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import {
  useSelinuxUserMapAddMembersMutation,
  useSelinuxUserMapRemoveMembersMutation,
} from "src/services/rpcSelinuxUserMaps";
import { describeError, getBatchRpcErrors } from "src/services/rpcErrors";
// Utils
import {
  selinuxCompleted,
  selinuxMemberFailures,
  SelinuxMemberType,
  selinuxMemberUrl,
} from "src/utils/selinuxUserMapUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToSelinuxMemberTable {
  cn: string;
  type: SelinuxMemberType;
  members: string[];
  /** Write access to the member attribute and category is not "all". */
  canEdit: boolean;
  /**
   * The category was switched to "specified" but not saved yet: unset it
   * before adding (legacy rule_association_table add).
   */
  unsetCategory: boolean;
}

/**
 * Users, user groups, hosts or host groups of a SELinux user map, added and
 * removed immediately (legacy `rule_association_table`).
 */
const SelinuxMemberTable = (props: PropsToSelinuxMemberTable) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const [addMembers, addState] = useSelinuxUserMapAddMembersMutation();
  const [removeMembers, removeState] = useSelinuxUserMapRemoveMembersMutation();

  const [filter, setFilter] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [perPage, setPerPage] = React.useState(5);
  const [selected, setSelected] = React.useState<string[]>([]);
  const [showAdd, setShowAdd] = React.useState(false);
  const [showRemove, setShowRemove] = React.useState(false);

  const typeLabel = t(`selinux.memberTypes.${props.type}`);
  const column = t(`selinux.memberColumns.${props.type}`);
  const prefix = `selinux-user-map-${props.type}`;

  const filtered = [...props.members]
    .sort((a, b) => a.localeCompare(b))
    .filter((name) => name.toLowerCase().includes(filter.toLowerCase()));
  const lastPage = Math.max(1, Math.ceil(filtered.length / perPage));
  const currentPage = Math.min(page, lastPage);
  const shown = filtered.slice(
    (currentPage - 1) * perPage,
    currentPage * perPage
  );
  // keep only selections that are still members and editable
  const selectedMembers = props.canEdit
    ? selected.filter((name) => props.members.includes(name))
    : [];

  const reportFailures = (name: string, output: unknown) => {
    const failures = selinuxMemberFailures(output, props.type);
    if (failures.length > 0) {
      dispatch(
        addAlert({
          name,
          title: failures
            .map((f) => (f.reason ? `${f.name}: ${f.reason}` : f.name))
            .join("; "),
          variant: "danger",
        })
      );
    }
  };

  const onAdd = (names: string[]) => {
    addMembers({
      cn: props.cn,
      type: props.type,
      members: names,
      unsetCategory: props.unsetCategory,
    }).then((response) => {
      if ("error" in response) {
        dispatch(
          addAlert({
            name: `${prefix}-add-error`,
            title: describeError(response.error),
            variant: "danger",
          })
        );
        return;
      }
      const errors = getBatchRpcErrors(response.data);
      if (errors.length > 0) {
        dispatch(
          addAlert({
            name: `${prefix}-add-error`,
            title: errors.map((e) => e.message).join("; "),
            variant: "danger",
          })
        );
        return;
      }
      const results = (
        response.data?.result as unknown as { results?: unknown[] }
      )?.results;
      const output = results?.[results.length - 1];
      if (selinuxCompleted(output) > 0) {
        dispatch(
          addAlert({
            name: `${prefix}-add-success`,
            title: t("selinux.members.added", {
              count: selinuxCompleted(output),
              name: props.cn,
            }),
            variant: "success",
          })
        );
      }
      reportFailures(`${prefix}-add-failed`, output);
      setShowAdd(false);
    });
  };

  const onRemove = () => {
    const names = [...selectedMembers];
    removeMembers({ cn: props.cn, type: props.type, members: names }).then(
      (response) => {
        if ("error" in response) {
          dispatch(
            addAlert({
              name: `${prefix}-remove-error`,
              title: describeError(response.error),
              variant: "danger",
            })
          );
          setShowRemove(false);
          return;
        }
        const output = response.data?.result;
        if (selinuxCompleted(output) > 0) {
          dispatch(
            addAlert({
              name: `${prefix}-remove-success`,
              title: t("selinux.members.removed", {
                count: selinuxCompleted(output),
                name: props.cn,
              }),
              variant: "success",
            })
          );
        }
        reportFailures(`${prefix}-remove-failed`, output);
        setSelected([]);
        setShowRemove(false);
      }
    );
  };

  const columns: EntryColumn<string>[] = [
    {
      key: props.type,
      label: column,
      render: (name) => (
        <Link to={selinuxMemberUrl(props.type, name)}>{name}</Link>
      ),
    },
  ];

  return (
    <div className="pf-v6-u-ml-md pf-v6-u-mt-sm" data-cy={prefix + "-members"}>
      <Toolbar>
        <ToolbarContent>
          <ToolbarItem>
            <SearchInput
              data-cy={`search-${prefix}`}
              aria-label={t("selinux.members.filter", { type: typeLabel })}
              placeholder={t("selinux.members.filter", { type: typeLabel })}
              value={filter}
              onChange={(_event, value) => {
                setFilter(value);
                setPage(1);
              }}
              onClear={() => {
                setFilter("");
                setPage(1);
              }}
            />
          </ToolbarItem>
          <ToolbarItem>
            <Button
              variant="secondary"
              data-cy={`${prefix}-button-delete`}
              isDisabled={!props.canEdit || selectedMembers.length === 0}
              onClick={() => setShowRemove(true)}
            >
              {t("common:actions.delete")}
            </Button>
          </ToolbarItem>
          <ToolbarItem>
            <Button
              variant="secondary"
              data-cy={`${prefix}-button-add`}
              isDisabled={!props.canEdit}
              onClick={() => setShowAdd(true)}
            >
              {t("common:actions.add")}
            </Button>
          </ToolbarItem>
          <ToolbarItem align={{ default: "alignEnd" }}>
            <AreaPagination
              widgetId={prefix + "-pagination"}
              itemCount={filtered.length}
              page={currentPage}
              perPage={perPage}
              perPageOptions={[5, 10, 20, 50]}
              onChange={(newPage, newPerPage) => {
                setPage(newPage);
                setPerPage(newPerPage);
              }}
              isCompact
            />
          </ToolbarItem>
        </ToolbarContent>
      </Toolbar>
      <EntryTable
        tableId={prefix + "-table"}
        ariaLabel={t("selinux.members.tableLabel", {
          type: typeLabel,
          name: props.cn,
        })}
        entries={shown}
        rowId={(name) => name}
        columns={columns}
        selectable={props.canEdit}
        selected={selectedMembers}
        onSelectedChange={setSelected}
        isLoading={false}
        emptyText={t("selinux.members.empty")}
      />
      {showAdd && (
        <SelinuxMemberAddModal
          type={props.type}
          title={t(`selinux.members.addTitle.${props.type}`, {
            name: props.cn,
          })}
          isOpen={showAdd}
          exclude={props.members}
          isSpinning={addState.isLoading}
          onAdd={onAdd}
          onClose={() => setShowAdd(false)}
        />
      )}
      <ConfirmModal
        dataCy="selinux-user-map-remove-members-modal"
        title={t(`selinux.members.removeTitle.${props.type}`, {
          name: props.cn,
        })}
        message={t("selinux.members.removeMessage")}
        items={selectedMembers}
        confirmLabel={t("common:actions.delete")}
        isOpen={showRemove}
        isSpinning={removeState.isLoading}
        onConfirm={onRemove}
        onClose={() => setShowRemove(false)}
      />
    </div>
  );
};

export default SelinuxMemberTable;
