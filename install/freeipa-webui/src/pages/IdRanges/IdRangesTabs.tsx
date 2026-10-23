import React from "react";
// Components
import DetailsPageLayout from "src/components/IdOverridesRadiusIdRanges/DetailsPageLayout";
import IdRangesSettings from "src/pages/IdRanges/IdRangesSettings";
// i18n
import { useTranslation } from "src/i18n";
// RPC
import { useIdRangeDetailsQuery } from "src/services/rpcIdRanges";
// Utils
import { CnParams, useSafeParams } from "src/utils/paramsUtils";

/** Details page of an ID range (`/id-ranges/:cn`). */
const IdRangesTabs = () => {
  const { t } = useTranslation("idoverrides-radius-idranges");
  const { cn } = useSafeParams<CnParams>(["cn"]);
  const query = useIdRangeDetailsQuery(cn);

  return (
    <DetailsPageLayout
      breadcrumb={[
        { name: t("nav:items.id-ranges"), url: "/id-ranges" },
        {
          name: cn,
          url: "/id-ranges/" + encodeURIComponent(cn),
          isActive: true,
        },
      ]}
      preText={t("idRange.titlePrefix")}
      name={cn}
      isLoading={query.isLoading}
      error={query.error}
      onRetry={() => query.refetch()}
      notFoundTitle={t("idRange.notFoundTitle")}
      notFoundBody={t("idRange.notFoundBody", { name: cn })}
      backTo="/id-ranges"
      backLabel={t("idRange.backToList")}
      dataCy="id-ranges"
    >
      <IdRangesSettings cn={cn} />
    </DetailsPageLayout>
  );
};

export default IdRangesTabs;
