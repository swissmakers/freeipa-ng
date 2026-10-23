/**
 * ID range details and editing (legacy idrange.js details facet,
 * `idrange_mod`).
 */
import React from "react";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanup,
  configure,
  fireEvent,
  screen,
  waitFor,
} from "@testing-library/react";
import { Route, Routes } from "react-router";
import {
  mockIpaServer,
  MockIpaServer,
  RecordedCall,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import IdRangesTabs from "src/pages/IdRanges/IdRangesTabs";
import { idRange } from "./fixtures";

configure({ asyncUtilTimeout: 10000 });

let server: MockIpaServer | undefined;

afterEach(() => {
  cleanup();
  server?.restore();
  server = undefined;
});

const renderPage = (cn: string) =>
  renderWithProviders(
    <Routes>
      <Route path="/id-ranges/:cn" element={<IdRangesTabs />} />
    </Routes>,
    { route: "/id-ranges/" + cn, metadata: adminMetadata() }
  );

const sentOptions = (call: RecordedCall) => {
  const options = { ...call.options };
  delete options.version;
  return options;
};

const field = (label: string) =>
  screen.queryByLabelText(new RegExp("^" + label), {
    selector: "input,textarea,select",
  }) as HTMLInputElement | HTMLSelectElement | null;

const waitForForm = () =>
  waitFor(() => expect(field("Base ID")?.value).toBe("900000000"));

describe("ID range details", { timeout: 40000 }, () => {
  it("edits an AD trust range with idrange_mod", async () => {
    server = mockIpaServer({
      handlers: {
        idrange_show: ([cn]) =>
          showOutput(idRange("ipa-ad-trust", cn as string), cn as string),
        idrange_mod: ([cn]) => ({
          ...showOutput(idRange("ipa-ad-trust", cn as string), cn as string),
          messages: [
            {
              type: "warning",
              name: "ServiceRestartRequired",
              message: "Service sssd.service requires restart",
            },
          ],
        }),
      },
    });
    renderPage("AD.TEST_id_range");
    expect(await screen.findByRole("heading", { level: 1 })).toHaveTextContent(
      "ID range:AD.TEST_id_range"
    );
    await waitForForm();

    expect(field("Range type")?.value).toBe("Active Directory domain range");
    expect(field("Domain SID")?.value).toBe("S-1-5-21-1-2-3");
    expect(field("Domain SID")).toHaveAttribute("readonly");
    expect(field("Primary RID base")?.value).toBe("0");
    // not used by AD ranges
    expect(field("Secondary RID base")).toBeNull();
    expect(field("Effective range")?.value).toBe("900000000 - 900199999");
    expect(field("Auto private groups")?.value).toBe("hybrid");

    fireEvent.change(field("Range size")!, { target: { value: "100000" } });
    expect(field("Effective range")?.value).toBe("900000000 - 900099999");
    fireEvent.change(field("Auto private groups")!, {
      target: { value: "" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(server!.callsOf("idrange_mod")).toHaveLength(1));
    const mod = server.callsOf("idrange_mod")[0];
    expect(mod.args).toEqual(["AD.TEST_id_range"]);
    expect(sentOptions(mod)).toEqual({
      ipaidrangesize: "100000",
      ipaautoprivategroups: "",
    });
    expect(
      await screen.findByText('ID range "AD.TEST_id_range" modified')
    ).toBeInTheDocument();
    // the server's restart notice is shown too
    expect(
      await screen.findByText("Service sssd.service requires restart")
    ).toBeInTheDocument();
  });

  it("hides the RID bases of AD ranges with POSIX attributes", async () => {
    server = mockIpaServer({
      handlers: {
        idrange_show: ([cn]) =>
          showOutput(idRange("ipa-ad-trust-posix", cn as string)),
      },
    });
    renderPage("AD.TEST_posix");
    await waitForForm();
    expect(field("Primary RID base")).toBeNull();
    expect(field("Secondary RID base")).toBeNull();
    expect(field("Domain SID")).not.toBeNull();
  });

  it("validates base ID and size", async () => {
    server = mockIpaServer({
      handlers: {
        idrange_show: ([cn]) =>
          showOutput(idRange("ipa-ad-trust", cn as string)),
      },
    });
    renderPage("AD.TEST_id_range");
    await waitForForm();

    fireEvent.change(field("Base ID")!, { target: { value: "" } });
    expect(screen.getByText("This field is required.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    fireEvent.change(field("Base ID")!, { target: { value: "-5" } });
    expect(
      screen.getByText("Enter a whole number (0 or greater).")
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
  });

  it("shows ranges of the local domain read-only", async () => {
    server = mockIpaServer({
      handlers: {
        idrange_show: ([cn]) => showOutput(idRange("ipa-local", cn as string)),
      },
    });
    renderPage("IPA.TEST_id_range");
    await waitForForm();

    expect(
      screen.getByText(
        /The ID ranges of the local IPA domain cannot be changed/
      )
    ).toBeInTheDocument();
    expect(field("Base ID")).toHaveAttribute("readonly");
    expect(field("Secondary RID base")?.value).toBe("100000000");
    expect(field("Secondary RID base")).toHaveAttribute("readonly");
    expect(field("Domain SID")).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
    expect(screen.getByRole("button", { name: "Refresh" })).toBeEnabled();
  });

  it("treats the realm's subid range as local", async () => {
    server = mockIpaServer({
      handlers: {
        idrange_show: ([cn]) =>
          showOutput(idRange("ipa-ad-trust", cn as string)),
      },
    });
    renderPage("IPA.TEST_subid_range");
    await waitForForm();
    expect(field("Base ID")).toHaveAttribute("readonly");
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("shows a not-found state", async () => {
    server = mockIpaServer({
      handlers: {
        idrange_show: () => rpcError(4001, "NotFound", "x: ID range not found"),
      },
    });
    renderPage("x");
    expect(await screen.findByText("ID range not found")).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Back to ID ranges" })
    ).toHaveAttribute("href", "/id-ranges");
  });

  it("shows other load errors with a retry", async () => {
    let failures = 1;
    server = mockIpaServer({
      handlers: {
        idrange_show: ([cn]) =>
          failures-- > 0
            ? rpcError(2100, "ACIError", "Insufficient access")
            : showOutput(idRange("ipa-ad-trust", cn as string)),
      },
    });
    renderPage("AD.TEST_id_range");
    expect(await screen.findByText("Insufficient access")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await waitForForm();
  });
});
