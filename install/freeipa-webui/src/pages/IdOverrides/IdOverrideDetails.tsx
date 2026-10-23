import React from "react";
// React Router
import { useNavigate } from "react-router";
// Components
import DetailsPageLayout from "src/components/IdOverridesRadiusIdRanges/DetailsPageLayout";
import IdOverrideSettings, { IdOverrideKind } from "./IdOverrideSettings";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import {
  useIdOverrideGroupShowQuery,
  useIdOverrideUserShowQuery,
} from "src/services/rpcIdOverrides";
// Utils
import { useSafeParams } from "src/utils/paramsUtils";
import { idOverridePath, idViewOverridesPath } from "src/utils/idOverrideUtils";

type IdOverrideParams = { cn: string; anchor: string };

/**
 * Details page of a user or group ID override of an ID view
 * (`/id-views/:cn/override-users/:anchor`,
 * `/id-views/:cn/override-groups/:anchor`).
 */
const IdOverrideDetails = ({ kind }: { kind: IdOverrideKind }) => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const navigate = useNavigate();
  const { cn, anchor } = useSafeParams<IdOverrideParams>(["cn", "anchor"]);
  const isUser = kind === "user";

  // Same cache entry as the settings tab (one request)
  const key = { idView: cn, anchor };
  const userQuery = useIdOverrideUserShowQuery(key, { skip: !isUser });
  const groupQuery = useIdOverrideGroupShowQuery(key, { skip: isUser });
  const query = isUser ? userQuery : groupQuery;
  const name = query.data?.anchor || anchor;

  const overridesPath = idViewOverridesPath(cn, kind);

  return (
    <DetailsPageLayout
      breadcrumb={[
        { name: t("nav:items.id-views"), url: "/id-views" },
        { name: cn, url: overridesPath },
        {
          name,
          url: idOverridePath(cn, anchor, kind),
          isActive: true,
        },
      ]}
      preText={
        isUser ? t("overrideUser.titlePrefix") : t("overrideGroup.titlePrefix")
      }
      name={name}
      isLoading={query.isLoading}
      error={query.error}
      onRetry={() => query.refetch()}
      notFoundTitle={
        isUser
          ? t("overrideUser.notFoundTitle")
          : t("overrideGroup.notFoundTitle")
      }
      notFoundBody={
        isUser
          ? t("overrideUser.notFoundBody", { name: anchor, view: cn })
          : t("overrideGroup.notFoundBody", { name: anchor, view: cn })
      }
      backTo={overridesPath}
      backLabel={t("shared.backToView", { name: cn })}
      dataCy={isUser ? "idoverrideuser" : "idoverridegroup"}
    >
      <IdOverrideSettings
        kind={kind}
        idView={cn}
        anchor={anchor}
        onDeleted={() => navigate(overridesPath)}
      />
    </DetailsPageLayout>
  );
};

export default IdOverrideDetails;
