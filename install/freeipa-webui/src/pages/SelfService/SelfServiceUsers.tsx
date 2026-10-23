import React from "react";
// PatternFly
import {
  Bullseye,
  Button,
  EmptyState,
  EmptyStateBody,
  Flex,
  FlexItem,
  Label,
  PageSection,
  PaginationVariant,
  Skeleton,
  ToolbarItemVariant,
} from "@patternfly/react-core";
import { Table, Tbody, Td, Th, Thead, Tr } from "@patternfly/react-table";
import {
  CheckIcon,
  ExclamationCircleIcon,
  MinusIcon,
  SearchIcon,
} from "@patternfly/react-icons";
// React Router
import { Link } from "react-router";
// Layouts
import TitleLayout from "src/components/layouts/TitleLayout";
import ToolbarLayout, {
  ToolbarItem,
} from "src/components/layouts/ToolbarLayout";
import SearchInputLayout from "src/components/layouts/SearchInputLayout";
import PaginationLayout from "src/components/layouts/PaginationLayout";
// i18n
import { useTranslation } from "src/i18n";
// Hooks
import useUpdateRoute from "src/hooks/useUpdateRoute";
import useListPageSearchParams from "src/hooks/useListPageSearchParams";
// Redux
import { useAppSelector } from "src/store/hooks";
// RPC
import { useSelfServiceUserListQuery } from "src/services/rpcSelfService";
import { describeError } from "src/services/rpcErrors";
// Utils
import { isOwnUser, SelfServiceUserRow } from "src/utils/selfServiceUtils";

/**
 * Users search of the self-service menu (legacy user search facet with the
 * `self-service` state: no add, delete, enable, disable or rebuild actions,
 * search.js:526-542, user.js:116-131). Users open their own page to edit
 * it; other users are shown read-only.
 */
const SelfServiceUsers = () => {
  const { t } = useTranslation("self-service");
  useUpdateRoute({ pathname: "active-users" });

  const identity = useAppSelector((state) => state.global.identity);
  const { page, perPage, searchValue } = useListPageSearchParams();
  const startIdx = (page - 1) * perPage;

  const query = useSelfServiceUserListQuery({
    searchValue,
    startIdx,
    stopIdx: startIdx + perPage,
  });
  const users = query.data?.users ?? [];
  const totalCount = query.data?.totalCount ?? 0;
  const title = t("users.title");

  const toolbarItems: ToolbarItem[] = [
    {
      key: 0,
      element: (
        <SearchInputLayout
          dataCy="search"
          name="search"
          ariaLabel={t("users.searchAria")}
          placeholder={t("common:actions.search")}
        />
      ),
      toolbarItemVariant: ToolbarItemVariant.label,
      toolbarItemGap: { default: "gapMd" },
    },
    { key: 1, toolbarItemVariant: ToolbarItemVariant.separator },
    {
      key: 2,
      element: (
        <Button
          variant="secondary"
          size="sm"
          data-cy="active-users-button-refresh"
          onClick={() => query.refetch()}
          isDisabled={query.isFetching}
        >
          {t("common:actions.refresh")}
        </Button>
      ),
    },
    {
      key: 3,
      element: (
        <PaginationLayout
          list={users}
          totalCount={totalCount}
          widgetId="pagination-options-menu-top"
          isCompact
        />
      ),
      toolbarItemAlignment: { default: "alignEnd" },
    },
  ];

  const columns: { key: keyof SelfServiceUserRow; label: string }[] = [
    { key: "uid", label: t("users.columns.uid") },
    { key: "givenname", label: t("users.columns.givenname") },
    { key: "sn", label: t("users.columns.sn") },
    { key: "disabled", label: t("common:labels.status") },
    { key: "uidnumber", label: t("users.columns.uidnumber") },
    { key: "mail", label: t("users.columns.mail") },
    { key: "telephonenumber", label: t("users.columns.telephonenumber") },
    { key: "title", label: t("users.columns.title") },
  ];

  const renderCell = (
    user: SelfServiceUserRow,
    key: keyof SelfServiceUserRow
  ) => {
    switch (key) {
      case "uid":
        return (
          <>
            <Link to={"/active-users/" + encodeURIComponent(user.uid)}>
              {user.uid}
            </Link>
            {isOwnUser(identity, user.uid) && (
              <Label
                isCompact
                color="blue"
                className="pf-v6-u-ml-sm"
                data-cy="active-users-label-you"
              >
                {t("users.you")}
              </Label>
            )}
          </>
        );
      case "disabled":
        return user.disabled ? (
          <span>
            <MinusIcon className="pf-v6-u-mr-xs" aria-hidden />
            {t("common:labels.disabled")}
          </span>
        ) : (
          <span>
            <CheckIcon className="pf-v6-u-mr-xs" aria-hidden />
            {t("common:labels.enabled")}
          </span>
        );
      default:
        return user[key] as string;
    }
  };

  let body: React.ReactNode;
  if (query.isFetching) {
    body = [0, 1, 2].map((i) => (
      <Tr key={"skeleton-" + i}>
        <Td colSpan={columns.length}>
          <Skeleton screenreaderText={t("common:labels.loading")} />
        </Td>
      </Tr>
    ));
  } else if (query.isError) {
    body = (
      <Tr>
        <Td colSpan={columns.length}>
          <Bullseye>
            <EmptyState
              headingLevel="h2"
              icon={ExclamationCircleIcon}
              status="danger"
              titleText={t("users.loadFailed")}
              variant="sm"
              data-cy="active-users-table-error"
            >
              <EmptyStateBody>{describeError(query.error)}</EmptyStateBody>
            </EmptyState>
          </Bullseye>
        </Td>
      </Tr>
    );
  } else if (users.length === 0) {
    body = (
      <Tr>
        <Td colSpan={columns.length}>
          <Bullseye>
            <EmptyState
              headingLevel="h2"
              icon={SearchIcon}
              titleText={t("common:messages.noResults")}
              variant="sm"
              data-cy="active-users-table-empty"
            >
              <EmptyStateBody>{t("users.emptyBody")}</EmptyStateBody>
            </EmptyState>
          </Bullseye>
        </Td>
      </Tr>
    );
  } else {
    body = users.map((user) => (
      <Tr key={user.uid} id={user.uid}>
        {columns.map((column) => (
          <Td
            key={column.key}
            dataLabel={column.label}
            data-cy={`table-row-${user.uid}-${column.key}`}
          >
            {renderCell(user, column.key)}
          </Td>
        ))}
      </Tr>
    ));
  }

  return (
    <div>
      <PageSection hasBodyWrapper={false}>
        <TitleLayout id="active-users-title" headingLevel="h1" text={title} />
      </PageSection>
      <PageSection hasBodyWrapper={false} isFilled={false}>
        <Flex direction={{ default: "column" }}>
          <FlexItem>
            <ToolbarLayout toolbarItems={toolbarItems} />
          </FlexItem>
          <FlexItem style={{ flex: "0 0 auto" }}>
            <Table
              aria-label={t("users.tableAria")}
              id="active-users-table"
              variant="compact"
              borders
              isStickyHeader
            >
              <Thead>
                <Tr>
                  {columns.map((column) => (
                    <Th key={column.key} modifier="wrap">
                      {column.label}
                    </Th>
                  ))}
                </Tr>
              </Thead>
              <Tbody>{body}</Tbody>
            </Table>
          </FlexItem>
          <FlexItem style={{ flex: "0 0 auto", position: "sticky", bottom: 0 }}>
            <PaginationLayout
              list={users}
              totalCount={totalCount}
              variant={PaginationVariant.bottom}
              widgetId="pagination-options-menu-bottom"
            />
          </FlexItem>
        </Flex>
      </PageSection>
    </div>
  );
};

export default SelfServiceUsers;
