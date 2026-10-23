import type { AppDispatch } from "src/store/store";
import { addAlert } from "src/store/Global/alerts-slice";

interface ServerMessage {
  type?: string;
  name?: string;
  message: string;
}

/**
 * Show the messages a command returned (e.g. `idrange_mod`: "Service
 * dirsrv requires restart") as alerts, like the legacy UI's notifications.
 */
export const alertServerMessages = (
  dispatch: AppDispatch,
  messages: ServerMessage[] | undefined,
  name: string
) => {
  (messages ?? [])
    // the API version handshake of the first request is not for the user
    .filter((message) => message.name !== "VersionMissing")
    .forEach((message, index) => {
      dispatch(
        addAlert({
          name: name + "-message-" + index,
          title: message.message,
          variant:
            message.type === "error"
              ? "danger"
              : message.type === "warning"
                ? "warning"
                : "info",
        })
      );
    });
};
