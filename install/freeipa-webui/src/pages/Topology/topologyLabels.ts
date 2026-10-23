import { useTranslation } from "src/i18n";
import { TopologySegmentDirection } from "src/utils/topologyUtils";

/** Translated label of a segment direction ("Both directions", ...). */
export const useDirectionLabel = () => {
  const { t } = useTranslation("topology-replication");
  return (direction: TopologySegmentDirection | string) => {
    switch (direction) {
      case "left-right":
        return t("directions.leftRight");
      case "right-left":
        return t("directions.rightLeft");
      case "both":
        return t("directions.both");
      default:
        return direction;
    }
  };
};
