import { createSlice, PayloadAction } from "@reduxjs/toolkit";
import { authApi, UserMetadata } from "src/services/rpcAuth";

const initialState: UserMetadata = {
  ipaServerConfiguration: {},
  loggedInUser: "",
  environment: {},
  dnsIsEnabled: false,
  trustConfiguration: {},
  domainLevel: 0,
  caIsEnabled: false,
  vaultConfiguration: {},
  whoami: null,
  identity: null,
  profile: "admin",
  trustIsEnabled: false,
  kraIsEnabled: false,
};

const globalSlice = createSlice({
  name: "global",
  initialState,
  reducers: {
    /** Set the initial data directly (unit tests, embedding). */
    userMetadataLoaded: (state, action: PayloadAction<UserMetadata>) => {
      Object.assign(state, action.payload);
    },
    /** The domain level was raised (domainlevel_set). */
    domainLevelChanged: (state, action: PayloadAction<number>) => {
      state.domainLevel = action.payload;
    },
    // We need logout reducer, whoami together with Kerberos will always report a user thus being unable to logout
    logoutUser: (state) => {
      state.loggedInUser = "";
      state.whoami = null;
      state.identity = null;
      state.profile = "admin";
    },
  },
  extraReducers: (builder) => {
    builder
      .addMatcher(
        authApi.endpoints.userMetadata.matchFulfilled,
        (state, action) => {
          Object.assign(state, action.payload);
        }
      )
      .addMatcher(authApi.endpoints.userMetadata.matchRejected, (state) => {
        state.loggedInUser = "";
        state.whoami = null;
        state.identity = null;
      });
  },
});

export const { domainLevelChanged, logoutUser, userMetadataLoaded } =
  globalSlice.actions;
export default globalSlice.reducer;
