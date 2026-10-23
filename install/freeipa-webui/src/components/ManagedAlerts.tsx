import React from "react";
// PatternFly
import {
  Alert,
  AlertActionCloseButton,
  AlertGroup,
} from "@patternfly/react-core";
// Alerts
import { removeAlert, removeAllAlerts } from "src/store/Global/alerts-slice";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
// i18n
import { useTranslation } from "src/i18n";

/**
 * Toast area of the alerts in the store (`addAlert`). Each alert is keyed by
 * its id, so an alert that replaced one of the same name starts a new
 * timeout.
 */
const ManagedAlerts = () => {
  const { t } = useTranslation("common");
  const dispatch = useAppDispatch();
  const alerts = useAppSelector((state) => state.alerts);

  return (
    <AlertGroup
      isToast
      isLiveRegion
      onOverflowClick={() => dispatch(removeAllAlerts())}
    >
      {alerts.map((alert) => (
        <Alert
          key={alert.id}
          data-cy={alert.name}
          variant={alert.variant}
          title={alert.title}
          role="alert"
          timeout
          isLiveRegion
          onTimeout={() => dispatch(removeAlert({ name: alert.name }))}
          actionClose={
            <AlertActionCloseButton
              data-cy={"alert-button-close"}
              aria-label={t("labels.closeAlert")}
              onClose={() => dispatch(removeAlert({ name: alert.name }))}
            />
          }
        />
      ))}
    </AlertGroup>
  );
};

export default ManagedAlerts;
