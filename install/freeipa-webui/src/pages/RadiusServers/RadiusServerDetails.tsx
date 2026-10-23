import React from "react";
// React Router
import { useNavigate } from "react-router";
// Components
import DetailsPageLayout from "src/components/IdOverridesRadiusIdRanges/DetailsPageLayout";
import RadiusServerSettings from "./RadiusServerSettings";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useRadiusServerShowQuery } from "src/services/rpcRadiusServers";
// Utils
import { CnParams, useSafeParams } from "src/utils/paramsUtils";

/** Details page of a RADIUS proxy server (`/radius-servers/:cn`). */
const RadiusServerDetails = () => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const navigate = useNavigate();
  const { cn } = useSafeParams<CnParams>(["cn"]);
  const query = useRadiusServerShowQuery(cn);

  return (
    <DetailsPageLayout
      breadcrumb={[
        { name: t("nav:items.radius-servers"), url: "/radius-servers" },
        {
          name: cn,
          url: "/radius-servers/" + encodeURIComponent(cn),
          isActive: true,
        },
      ]}
      preText={t("radius.titlePrefix")}
      name={cn}
      isLoading={query.isLoading}
      error={query.error}
      onRetry={() => query.refetch()}
      notFoundTitle={t("radius.notFoundTitle")}
      notFoundBody={t("radius.notFoundBody", { name: cn })}
      backTo="/radius-servers"
      backLabel={t("radius.backToList")}
      dataCy="radius-server"
    >
      <RadiusServerSettings
        cn={cn}
        onDeleted={() => navigate("/radius-servers")}
      />
    </DetailsPageLayout>
  );
};

export default RadiusServerDetails;
