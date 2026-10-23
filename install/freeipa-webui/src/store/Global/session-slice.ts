import { createSlice } from "@reduxjs/toolkit";

/**
 * UI state of the session layer. The baseQuery (services/ipaBaseQuery.ts)
 * sets `reauthRequired` when a request hit HTTP 401 and silent Kerberos
 * re-authentication failed; the ReauthModal then asks for credentials.
 */
interface SessionSliceState {
  reauthRequired: boolean;
}

const initialState: SessionSliceState = {
  reauthRequired: false,
};

const sessionSlice = createSlice({
  name: "session",
  initialState,
  reducers: {
    reauthRequested: (state) => {
      state.reauthRequired = true;
    },
    reauthFinished: (state) => {
      state.reauthRequired = false;
    },
  },
});

export const { reauthRequested, reauthFinished } = sessionSlice.actions;
export default sessionSlice.reducer;
