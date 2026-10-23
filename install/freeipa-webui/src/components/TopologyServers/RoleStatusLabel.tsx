import React from "react";
// PatternFly
import { Label } from "@patternfly/react-core";
import {
  CheckCircleIcon,
  EyeSlashIcon,
  InProgressIcon,
  MinusCircleIcon,
} from "@patternfly/react-icons";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import { RoleStatus } from "src/utils/topologyServersUtils";

const LABEL_PROPS: Record<
  RoleStatus,
  { color: "green" | "blue" | "orange" | "grey"; icon: React.ReactNode }
> = {
  enabled: { color: "green", icon: <CheckCircleIcon /> },
  hidden: { color: "blue", icon: <EyeSlashIcon /> },
  configured: { color: "orange", icon: <InProgressIcon /> },
  absent: { color: "grey", icon: <MinusCircleIcon /> },
};

/** Status of a server role (enabled, hidden, configured, absent). */
const RoleStatusLabel = ({ status }: { status: RoleStatus }) => {
  const { t } = useTranslation("topology-servers");
  const { color, icon } = LABEL_PROPS[status];
  return (
    <Label color={color} icon={icon} isCompact data-status={status}>
      {t(`status.${status}`)}
    </Label>
  );
};

export default RoleStatusLabel;
