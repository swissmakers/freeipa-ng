import { createSlice, nanoid, PayloadAction } from "@reduxjs/toolkit";
import { AlertProps } from "@patternfly/react-core";

interface AlertInfo {
  name: string;
  title: React.ReactNode;
  variant: AlertProps["variant"];
}

/** An alert in the toast area; `id` is unique per `addAlert`. */
interface ShownAlert extends AlertInfo {
  id: string;
}

const alertsSlice = createSlice({
  name: "alerts",
  initialState: [] as ShownAlert[],
  reducers: {
    /**
     * Show an alert. An alert of the same name that is still shown (the same
     * action repeated within the alert timeout) is replaced: the new alert
     * gets its own element and a full timeout, and there are never two
     * alerts with the same name.
     */
    addAlert: {
      reducer: (state, action: PayloadAction<ShownAlert>) => {
        const index = state.findIndex(
          (alert) => alert.name === action.payload.name
        );
        if (index !== -1) {
          state.splice(index, 1);
        }
        state.push(action.payload);
      },
      prepare: (alert: AlertInfo) => ({
        payload: { ...alert, id: nanoid() },
      }),
    },
    removeAlert: (state, action: PayloadAction<{ name: string }>) => {
      const index = state.findIndex(
        (alert) => alert.name === action.payload.name
      );

      if (index !== -1) {
        state.splice(index, 1);
      }
    },
    removeAllAlerts: (state) => {
      state.length = 0;
    },
  },
});

export const { addAlert, removeAlert, removeAllAlerts } = alertsSlice.actions;

export default alertsSlice.reducer;
