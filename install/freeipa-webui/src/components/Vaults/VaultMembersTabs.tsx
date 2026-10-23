import React from "react";
// PatternFly
import { Badge, Tab, Tabs, TabTitleText } from "@patternfly/react-core";
// i18n
import { useTranslation } from "src/i18n";
// Components
import VaultMembersTable from "./VaultMembersTable";
// RPC
import { VaultMemberModResult } from "src/services/rpcVaults";
// Utils
import {
  MEMBER_KINDS,
  MemberKind,
  memberAttribute,
  MemberRelation,
  Vault,
} from "src/utils/vaultUtils";

type MemberLists = Pick<
  Vault,
  | "member_user"
  | "member_group"
  | "member_service"
  | "owner_user"
  | "owner_group"
  | "owner_service"
>;

interface PropsToVaultMembersTabs {
  relation: MemberRelation;
  /** Vault or container entry with the member/owner lists. */
  entry: Partial<MemberLists>;
  objectName: string;
  activeKind: MemberKind;
  onKindChange: (kind: MemberKind) => void;
  isLoading: boolean;
  canModify: boolean;
  onModify: (
    kind: MemberKind,
    action: "add" | "remove",
    names: string[]
  ) => Promise<VaultMemberModResult>;
  onRefresh: () => void;
}

/** Users / user groups / services tabs of the members or owners. */
const VaultMembersTabs = (props: PropsToVaultMembersTabs) => {
  const { t } = useTranslation("vaults");

  const namesOf = (kind: MemberKind): string[] =>
    props.entry[memberAttribute(props.relation, kind)] ?? [];

  return (
    <Tabs
      activeKey={props.activeKind}
      onSelect={(_event, key) => props.onKindChange(key as MemberKind)}
      isBox={false}
      mountOnEnter
      unmountOnExit
      aria-label={t(`members.relationsTitle.${props.relation}`)}
    >
      {MEMBER_KINDS.map((kind) => (
        <Tab
          key={kind}
          eventKey={kind}
          data-cy={`vault-${props.relation}s-tab-${kind}`}
          title={
            <TabTitleText>
              {t(`members.tabs.${kind}`)}{" "}
              <Badge isRead>{namesOf(kind).length}</Badge>
            </TabTitleText>
          }
        >
          <VaultMembersTable
            kind={kind}
            relation={props.relation}
            names={namesOf(kind)}
            objectName={props.objectName}
            isLoading={props.isLoading}
            canModify={props.canModify}
            onModify={(action, names) => props.onModify(kind, action, names)}
            onRefresh={props.onRefresh}
          />
        </Tab>
      ))}
    </Tabs>
  );
};

export default VaultMembersTabs;
