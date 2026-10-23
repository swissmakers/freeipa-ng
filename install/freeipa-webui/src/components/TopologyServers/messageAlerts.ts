/**
 * Show the messages of a command result (warnings such as "Service
 * named.service requires restart" or "Location without DNS server") as
 * alerts, like the legacy UI does with `result.messages`.
 */
import { AlertProps } from "@patternfly/react-core";
import { addAlert } from "src/store/Global/alerts-slice";
import type { AppDispatch } from "src/store/store";
import { RpcMessage } from "src/utils/topologyServersUtils";

let counter = 0;

const variantOf = (type: string): AlertProps["variant"] => {
  switch (type) {
    case "error":
      return "danger";
    case "warning":
      return "warning";
    case "success":
      return "success";
    default:
      return "info";
  }
};

export const alertMessages = (
  dispatch: AppDispatch,
  messages: RpcMessage[],
  prefix: string
) => {
  for (const message of messages) {
    counter += 1;
    dispatch(
      addAlert({
        // unique: the same warning may come twice before the first expires
        name: `${prefix}-message-${counter}`,
        title: message.message,
        variant: variantOf(message.type),
      })
    );
  }
};
