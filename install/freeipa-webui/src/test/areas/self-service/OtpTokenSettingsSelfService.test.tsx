/**
 * OTP token details of the core page in the self-service profile: legacy
 * otptoken.js hides "Enable token" / "Disable token" in self-service
 * (`hide_cond: ['self-service']`) and keeps "Delete"; administrators get
 * all three.
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, waitFor } from "@testing-library/react";
import OtpTokensSettings from "src/pages/OtpTokens/OtpTokensSettings";
import {
  adminMetadata,
  renderWithProviders,
  selfServiceMetadata,
} from "src/test/render";
import { mockIpaServer, MockIpaServer } from "src/test/rpcMock";
import { apiToOtpToken } from "src/utils/otpTokensUtils";
import type { Metadata } from "src/utils/datatypes/globalDataTypes";

const TIMEOUT = 30000;

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement | null;

const PARAMS = [
  "ipatokenuniqueid",
  "type",
  "description",
  "ipatokenowner",
  "ipatokennotbefore",
  "ipatokennotafter",
  "ipatokenvendor",
  "ipatokenmodel",
  "ipatokenserial",
  "ipatokenotpalgorithm",
  "ipatokenotpdigits",
  "ipatokentotpclockoffset",
  "ipatokentotptimestep",
];

const metadata = {
  objects: {
    otptoken: {
      name: "otptoken",
      primary_key: "ipatokenuniqueid",
      takes_params: PARAMS.map((name) => ({
        name,
        label: name,
        flags: [],
        multivalue: false,
        type: "str",
        primary_key: name === "ipatokenuniqueid",
      })),
    },
  },
} as unknown as Metadata;

// otptoken_show --all --rights of an own token as webui1 returns it to a
// self-service user
const token = apiToOtpToken({
  ipatokenuniqueid: ["081a01c3-80d0-4a40-868c-b751a11ef327"],
  type: "TOTP",
  description: ["ss token"],
  ipatokenowner: ["jdoe"],
  managedby_user: ["jdoe"],
  ipatokenotpalgorithm: ["sha1"],
  ipatokenotpdigits: ["6"],
  ipatokentotptimestep: ["30"],
  attributelevelrights: {
    ipatokenuniqueid: "rsc",
    description: "rscwo",
    ipatokenowner: "rsc",
    ipatokendisabled: "rscwo",
  },
});

const renderSettings = (profile: "admin" | "self-service") =>
  renderWithProviders(
    <OtpTokensSettings
      otpToken={token}
      originalOtpToken={token}
      users={[]}
      metadata={metadata}
      onOtpTokenChange={() => undefined}
      onRefresh={() => undefined}
      isDataLoading={false}
      modifiedValues={() => ({})}
      isModified={false}
      onResetValues={() => undefined}
      pathname="otp-tokens"
    />,
    {
      route: "/otp-tokens/" + token.ipatokenuniqueid,
      metadata: profile === "admin" ? adminMetadata() : selfServiceMetadata(),
    }
  );

const openKebab = async () => {
  await waitFor(
    () => expect(byCy("otp-tokens-tab-settings-kebab")).not.toBeNull(),
    { timeout: TIMEOUT }
  );
  fireEvent.click(byCy("otp-tokens-tab-settings-kebab")!);
  await waitFor(() =>
    expect(byCy("otp-tokens-tab-settings-kebab-delete")).not.toBeNull()
  );
};

describe("OTP token details in self-service", () => {
  it(
    "offers only Delete to self-service users",
    async () => {
      server = mockIpaServer({ handlers: {} });
      renderSettings("self-service");
      await openKebab();
      expect(byCy("otp-tokens-tab-settings-kebab-enable")).toBeNull();
      expect(byCy("otp-tokens-tab-settings-kebab-disable")).toBeNull();
    },
    TIMEOUT
  );

  it(
    "keeps enable and disable for administrators",
    async () => {
      server = mockIpaServer({ handlers: {} });
      renderSettings("admin");
      await openKebab();
      expect(byCy("otp-tokens-tab-settings-kebab-enable")).not.toBeNull();
      expect(byCy("otp-tokens-tab-settings-kebab-disable")).not.toBeNull();
    },
    TIMEOUT
  );
});
