/**
 * Reduced OTP token adder of the self-service profile (legacy
 * otptoken.js `selfservice_fields`) and the QR code dialog. The admin
 * adder (components/modals/UserModals/AddOtpToken) switches to it for
 * non-admin identities.
 */
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  configure,
  fireEvent,
  screen,
  waitFor,
} from "@testing-library/react";
import {
  findOutput,
  mockIpaServer,
  MockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import {
  adminMetadata,
  renderWithProviders,
  selfServiceMetadata,
} from "src/test/render";
import AddOtpToken from "src/components/modals/UserModals/AddOtpToken";

configure({ asyncUtilTimeout: 15000 });
const TIMEOUT = 30000;

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

/** Options of a recorded command without the API version (baseQuery). */
const optionsOf = (options: Record<string, unknown>) => {
  const rest = { ...options };
  delete rest.version;
  return rest;
};

const byCy = (value: string) =>
  document.querySelector(`[data-cy='${value}']`) as HTMLElement | null;

const findCy = (value: string) =>
  waitFor(() => {
    const element = byCy(value);
    if (!element) throw new Error(`no [data-cy='${value}']`);
    return element;
  });

const URI =
  "otpauth://hotp/jdoe@IPA.TEST:cfe621b2?issuer=jdoe%40IPA.TEST&secret=FBW2C6AMPXCFXVQL&digits=6&algorithm=SHA1&counter=0";

// otptoken_add as webui1 answers a self-service user (ID generated)
const added = (options: Record<string, unknown>) =>
  showOutput(
    {
      ipatokenuniqueid: ["cfe621b2"],
      ipatokenowner: [options.ipatokenowner],
      description: [options.description],
      type: String(options.type).toUpperCase(),
      uri: URI,
      managedby_user: [options.ipatokenowner],
    },
    null as unknown as string
  );

const renderAdder = (metadata = selfServiceMetadata()) => {
  const onClose = vi.fn();
  const setIsOpen = vi.fn();
  const onRefresh = vi.fn();
  renderWithProviders(
    <AddOtpToken
      uid={undefined}
      isOpen
      setIsOpen={setIsOpen}
      onClose={onClose}
      onRefresh={onRefresh}
    />,
    { route: "/otp-tokens", metadata }
  );
  return { onClose, setIsOpen, onRefresh };
};

describe("AddOwnOtpTokenModal", () => {
  it(
    "asks only for type and description and owns the token",
    async () => {
      server = mockIpaServer({
        handlers: { otptoken_add: (_args, options) => added(options) },
      });
      const { setIsOpen, onRefresh } = renderAdder();

      await findCy("add-otp-token-modal");
      expect(
        (byCy("modal-radio-totp") as HTMLInputElement).checked
      ).toBeTruthy();
      // reduced adder: no owner, ID, key, algorithm, validity, ...
      expect(byCy("modal-select-owner-toggle")).toBeNull();
      expect(byCy("modal-textbox-unique-id")).toBeNull();
      expect(screen.queryByText(/Algorithm/)).toBeNull();

      fireEvent.click(byCy("modal-radio-hotp")!);
      fireEvent.change(byCy("modal-textbox-description")!, {
        target: { value: "my phone" },
      });
      fireEvent.click(byCy("modal-button-add")!);

      await waitFor(() =>
        expect(server!.callsOf("otptoken_add")).toHaveLength(1)
      );
      const call = server!.callsOf("otptoken_add")[0];
      expect(call.args).toEqual([]);
      expect(optionsOf(call.options)).toEqual({
        type: "hotp",
        description: "my phone",
        ipatokenowner: "jdoe",
      });

      // QR code dialog with the otpauth URI
      const link = await findCy("qr-code-link");
      expect(link).toHaveAttribute("href", URI);
      expect(setIsOpen).toHaveBeenCalledWith(false);
      expect(onRefresh).toHaveBeenCalled();
      expect(byCy("self-service-otp-token-added")).not.toBeNull();

      fireEvent.click(byCy("configure-your-token-modal-button-show-uri")!);
      expect(
        (
          (await findCy("configure-your-token-modal-uri")).querySelector(
            "input"
          ) as HTMLInputElement
        ).value
      ).toBe(URI);

      fireEvent.click(byCy("modal-button-ok")!);
      await waitFor(() =>
        expect(byCy("configure-your-token-modal")).toBeNull()
      );
    },
    TIMEOUT
  );

  it(
    "omits an empty description and shows server errors in the dialog",
    async () => {
      server = mockIpaServer({
        handlers: {
          otptoken_add: () =>
            rpcError(2100, "ACIError", "Insufficient access: no add"),
        },
      });
      const { setIsOpen } = renderAdder();

      fireEvent.click(await findCy("modal-button-add"));
      expect(
        await screen.findByText("Insufficient access: no add")
      ).toBeInTheDocument();
      expect(optionsOf(server!.callsOf("otptoken_add")[0].options)).toEqual({
        type: "totp",
        ipatokenowner: "jdoe",
      });
      expect(setIsOpen).not.toHaveBeenCalled();
      expect(byCy("configure-your-token-modal")).toBeNull();
    },
    TIMEOUT
  );

  it(
    "leaves the full adder to administrators",
    async () => {
      server = mockIpaServer({
        handlers: { user_find: () => findOutput([{ uid: ["admin"] }]) },
      });
      renderAdder(adminMetadata());
      expect(await findCy("modal-select-owner-toggle")).toBeInTheDocument();
    },
    TIMEOUT
  );
});
