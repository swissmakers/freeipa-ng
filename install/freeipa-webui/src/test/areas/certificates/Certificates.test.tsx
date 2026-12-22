import React from "react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  cleanup,
  fireEvent,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { Route, Routes, useLocation } from "react-router";
import {
  findOutput,
  MockIpaServer,
  mockIpaServer,
  rpcError,
  showOutput,
} from "src/test/rpcMock";
import { adminMetadata, renderWithProviders } from "src/test/render";
import { i18n } from "src/i18n";
import Certificates from "src/pages/Certificates/Certificates";
import { CSR_PEM } from "./fixtures";

let server: MockIpaServer;

const CERTS = [
  {
    // JSON number of a 128 bit serial: imprecise, the hex value is exact
    serial_number: Number("151643467048322555249732198028150919539"),
    serial_number_hex: "0x7215782afc48519dedbd082264515173",
    subject: "CN=Certificate Authority,O=IPA.TEST",
    issuer: "CN=Certificate Authority,O=IPA.TEST",
    valid_not_before: "Fri Oct 23 00:49:44 2026 UTC",
    valid_not_after: "Tue Oct 23 00:49:44 2046 UTC",
    status: "VALID",
    revoked: false,
    cacn: "ipa",
  },
  {
    serial_number: Number("76041950308454853932732745518769536025"),
    serial_number_hex: "0x3935259c14e293ec2833cddd1e347c19",
    subject: "CN=ngcertprobe.ipa.test,O=IPA.TEST",
    issuer: "CN=Certificate Authority,O=IPA.TEST",
    valid_not_before: "Fri Oct 23 05:47:54 2026 UTC",
    valid_not_after: "Mon Oct 23 05:47:54 2028 UTC",
    status: "REVOKED",
    revoked: true,
    cacn: "ipa",
  },
  {
    // found in LDAP only (not issued by the IPA CA): no status, no link
    serial_number: 7,
    serial_number_hex: "0x7",
    subject: "CN=external.example.com",
    issuer: "CN=External CA",
  },
];

const SERIAL_CA = "151643467048322555249732198028150919539";
const SERIAL_REVOKED = "76041950308454853932732745518769536025";

const handlers = (overrides: Record<string, () => unknown> = {}) => ({
  cert_find: () => findOutput(CERTS),
  ca_find: () =>
    findOutput([
      { cn: ["ipa"], ipacasubjectdn: ["CN=Certificate Authority,O=IPA.TEST"] },
      { cn: ["sub"], ipacasubjectdn: ["CN=Sub CA,O=IPA.TEST"] },
    ]),
  certprofile_find: () =>
    findOutput([
      { cn: ["caIPAserviceCert"], description: ["Standard profile"] },
      { cn: ["IECUserRoles"], description: ["User roles"] },
    ]),
  ...overrides,
});

const LocationProbe = () => {
  const location = useLocation();
  return (
    <div data-testid="location">{location.pathname + location.search}</div>
  );
};

const renderPage = (route = "/certificates", api_version = "2.257") =>
  renderWithProviders(
    <Routes>
      <Route path="/certificates" element={<Certificates />} />
      <Route path="/certificates/:serial" element={<LocationProbe />} />
    </Routes>,
    {
      route,
      metadata: adminMetadata({
        environment: { ...adminMetadata().environment, api_version },
      }),
    }
  );

const lastFind = () => {
  const calls = server.callsOf("cert_find");
  return calls[calls.length - 1];
};

/** Options of the last cert_find without the API version of the baseQuery. */
const lastFindOptions = () => {
  const options = { ...lastFind().options };
  delete options.version;
  return options;
};

const row = (serial: string) =>
  document.querySelector(`tr[id='${serial}']`) as HTMLElement;

beforeEach(async () => {
  await i18n.setLanguage("en");
});

afterEach(() => {
  cleanup();
  server.restore();
});

// generous timeouts: the suite runs in parallel with other heavy suites
describe("Certificates search page", { timeout: 20000 }, () => {
  it("uses cert_find if the replica has not yet registered cert_inventory", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_inventory: () => rpcError(905, "CommandError", "unknown command"),
      }),
    });
    renderPage("/certificates", "2.260");
    await screen.findByRole("link", { name: SERIAL_CA });
    expect(lastFindOptions()).toEqual({ status: "VALID", sizelimit: 0 });
  });

  it("includes expired revocations on older replicas", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_find: () =>
          findOutput([CERTS[0], { ...CERTS[1], status: "REVOKED_EXPIRED" }]),
      }),
    });
    renderPage("/certificates?view=revoked");
    await screen.findByRole("link", { name: SERIAL_REVOKED });
    expect(row(SERIAL_CA)).toBeNull();
    expect(lastFindOptions()).toEqual({ sizelimit: 0 });
  });

  it("requests the next 50 certificates after sorting the entire visible inventory", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_inventory: () => ({
          ...findOutput([CERTS[0]]),
          count: 93,
          counts: {
            valid: 93,
            all: 369,
            expired: 269,
            revoked: 7,
            expiring: 34,
          },
        }),
      }),
    });
    renderPage("/certificates?p=2", "2.260");
    await screen.findByRole("link", { name: SERIAL_CA });
    expect(server.callsOf("cert_inventory")[0].options).toMatchObject({
      view: "valid",
      limit: 50,
      offset: 50,
      sort: "valid_not_after",
      descending: false,
    });
    expect(
      screen.getByRole("button", { name: /Next 30 days.*34/ })
    ).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: /Next 30 days.*34/ }));
    await waitFor(() =>
      expect(server.callsOf("cert_inventory").at(-1)?.options).toMatchObject({
        view: "expiring",
        offset: 0,
      })
    );
    expect(server.callsOf("cert_find")).toHaveLength(0);
  });
  it("supports the complete all view on older servers", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage("/certificates?view=all");

    const link = await screen.findByRole("link", { name: SERIAL_CA });
    expect(link).toHaveAttribute("href", `/certificates/${SERIAL_CA}?cacn=ipa`);
    for (const column of [
      "Serial number",
      "Subject",
      "CA",
      "Expires on",
      "Status",
    ]) {
      expect(
        screen.getByRole("columnheader", { name: column })
      ).toBeInTheDocument();
    }
    expect(screen.getByRole("link", { name: SERIAL_REVOKED })).toBeVisible();
    const revokedRow = row(SERIAL_REVOKED);
    expect(within(revokedRow).getByText("Revoked")).toBeInTheDocument();
    expect(within(revokedRow).getByText(/Oct 23, 2028/)).toBeInTheDocument();

    // certificates only found in LDAP are not linked (legacy search facet)
    const external = row("7");
    expect(within(external).queryByRole("link")).toBeNull();
    expect(
      within(external).getByText("Not issued by the IPA CA")
    ).toBeInTheDocument();

    // no criteria argument, no client-side sorting of a truncated first page
    expect(lastFind().args).toEqual([]);
    expect(lastFind().options).toMatchObject({ sizelimit: 0 });
  });

  it("sends every search option of the URL to cert_find and shows them as filters", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage(
      "/certificates?subject=web&exactly=true&status=REVOKED&cacn=sub" +
        "&revocation_reason=1&min_serial_number=10&max_serial_number=0xff" +
        "&issuer=CN%3DSub+CA%2CO%3DIPA.TEST&validnotafter_from=2026-01-01" +
        "&revokedon_to=2026-12-31&user=alice&user=bob&no_host=h.ipa.test" +
        "&service=HTTP%2Fw.ipa.test%40IPA.TEST&sizelimit=0&timelimit=5"
    );
    await waitFor(() => expect(server.callsOf("cert_find")).toHaveLength(1));
    expect(lastFind().options).toMatchObject({
      subject: "web",
      exactly: true,
      status: "REVOKED",
      cacn: "sub",
      revocation_reason: 1,
      min_serial_number: "10",
      max_serial_number: "0xff",
      issuer: "CN=Sub CA,O=IPA.TEST",
      validnotafter_from: "2026-01-01Z",
      revokedon_to: "2026-12-31Z",
      user: ["alice", "bob"],
      no_host: ["h.ipa.test"],
      service: ["HTTP/w.ipa.test@IPA.TEST"],
      sizelimit: 0,
      timelimit: 5,
    });

    const filters = screen.getByRole("list", { name: "Active filters" });
    expect(within(filters).getByText("Status: Revoked")).toBeInTheDocument();
    expect(
      within(filters).getByText("Revocation reason: Key compromise")
    ).toBeInTheDocument();
    expect(within(filters).getByText("Users: alice, bob")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Remove filter: Status" })
    );
    await waitFor(() => expect(server.callsOf("cert_find")).toHaveLength(2));
    expect(lastFind().options.status).toBeUndefined();
    expect(lastFind().options.subject).toBe("web");

    fireEvent.click(screen.getByRole("button", { name: "Clear all filters" }));
    await waitFor(() =>
      expect(lastFindOptions()).toEqual({ status: "VALID", sizelimit: 0 })
    );
  });

  it("filters by subject, status and issuing CA from the toolbar", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();
    await screen.findByRole("link", { name: SERIAL_CA });

    const search = screen.getByRole("textbox", {
      name: "Search certificates by subject",
    });
    fireEvent.change(search, { target: { value: "ngcertprobe" } });
    fireEvent.keyDown(search, { key: "Enter", code: "Enter" });
    await waitFor(() => expect(lastFind().options.subject).toBe("ngcertprobe"));

    fireEvent.click(screen.getByRole("button", { name: "Advanced search" }));
    fireEvent.change(screen.getByLabelText("Filter by status"), {
      target: { value: "VALID" },
    });
    await waitFor(() => expect(lastFind().options.status).toBe("VALID"));

    const caSelect = screen.getByLabelText("Filter by issuing CA");
    await waitFor(() =>
      expect(within(caSelect).getByRole("option", { name: "sub" })).toBeTruthy()
    );
    fireEvent.change(caSelect, { target: { value: "sub" } });
    await waitFor(() => expect(lastFind().options.cacn).toBe("sub"));
    expect(lastFind().options).toMatchObject({
      subject: "ngcertprobe",
      status: "VALID",
    });
  });

  it("applies the advanced search and validates its fields", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();
    await screen.findByRole("link", { name: SERIAL_CA });

    const toggle = screen.getByRole("button", { name: "Advanced search" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");

    const min = screen.getByLabelText("Minimum serial number");
    fireEvent.change(min, { target: { value: "abc" } });
    expect(
      screen.getAllByText(
        "Enter a decimal number or a hexadecimal number starting with 0x"
      )
    ).toHaveLength(1);
    const panel = document.querySelector(
      "[data-cy='certificates-advanced-search']"
    ) as HTMLElement;
    const searchButton = within(panel).getByRole("button", { name: "Search" });
    expect(searchButton).toBeDisabled();

    // a well formed date that does not exist
    fireEvent.change(min, { target: { value: "0x10" } });
    fireEvent.change(screen.getByLabelText("Issued on (From)"), {
      target: { value: "2026-02-30" },
    });
    expect(screen.getByText("Enter a date as YYYY-MM-DD")).toBeInTheDocument();
    expect(searchButton).toBeDisabled();

    fireEvent.change(screen.getByLabelText("Issuer"), {
      target: { value: "CN=Certificate Authority,O=IPA.TEST" },
    });
    fireEvent.change(screen.getByLabelText("Revocation reason"), {
      target: { value: "6" },
    });
    fireEvent.change(screen.getByLabelText("Users"), {
      target: { value: "alice, bob" },
    });
    fireEvent.change(screen.getByLabelText("Without services"), {
      target: { value: "HTTP/x.ipa.test@IPA.TEST" },
    });
    fireEvent.change(screen.getByLabelText("Issued on (From)"), {
      target: { value: "2026-10-01" },
    });
    fireEvent.change(screen.getByLabelText("Size limit"), {
      target: { value: "500" },
    });
    expect(searchButton).toBeEnabled();
    fireEvent.click(searchButton);

    await waitFor(() =>
      expect(lastFindOptions()).toEqual({
        min_serial_number: "0x10",
        issuer: "CN=Certificate Authority,O=IPA.TEST",
        revocation_reason: 6,
        user: ["alice", "bob"],
        no_service: ["HTTP/x.ipa.test@IPA.TEST"],
        issuedon_from: "2026-10-01Z",
        sizelimit: 500,
      })
    );
  });

  it("shows the server error of a failed search", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_find: () =>
          rpcError(4301, "CertificateOperationError", "CA is unreachable"),
      }),
    });
    renderPage();
    expect(
      await screen.findByText("The certificate search failed")
    ).toBeInTheDocument();
    expect(screen.getByText("CA is unreachable")).toBeInTheDocument();
  });

  it("sorts by column", async () => {
    server = mockIpaServer({ handlers: handlers() });
    renderPage();
    await screen.findByRole("link", { name: SERIAL_CA });
    const serials = () =>
      Array.from(document.querySelectorAll("#certificates-table tbody tr")).map(
        (row) => row.id
      );
    expect(serials()).toEqual(["7", SERIAL_REVOKED, SERIAL_CA]);
    fireEvent.click(screen.getByRole("button", { name: "Subject" }));
    expect(serials()).toEqual([SERIAL_CA, "7", SERIAL_REVOKED]);
    fireEvent.click(screen.getByRole("button", { name: "Subject" }));
    expect(serials()).toEqual([SERIAL_REVOKED, "7", SERIAL_CA]);
  });

  it("issues a certificate for any principal and opens it", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_request: () =>
          showOutput(
            {
              request_id: "0xa1d0ae490bea5908b9f6307e578afe22",
              cert_request_status: "complete",
              subject: "CN=ngcerttest.ipa.test,O=IPA.TEST",
              serial_number: "76041950308454853932732745518769536025",
              serial_number_hex: "0x3935259C14E293EC2833CDDD1E347C19",
              cacn: "sub",
            },
            "0xa1d0ae490bea5908b9f6307e578afe22"
          ),
      }),
    });
    const { store } = renderPage();
    await screen.findByRole("link", { name: SERIAL_CA });

    fireEvent.click(screen.getByRole("button", { name: "Issue certificate" }));
    const dialog = await screen.findByRole("dialog", {
      name: "Issue new certificate",
    });
    // instructions with the subject base of the realm
    expect(
      within(dialog).getByText(
        (_text, element) =>
          element?.tagName === "LI" &&
          (element.textContent ?? "").includes(
            "-s 'CN=<common name>,O=IPA.TEST'"
          )
      )
    ).toBeInTheDocument();

    // required fields
    fireEvent.click(within(dialog).getByRole("button", { name: "Issue" }));
    expect(
      within(dialog).getByText("Enter the principal of the certificate")
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText("Paste a certificate signing request")
    ).toBeInTheDocument();
    expect(server.callsOf("cert_request")).toHaveLength(0);

    fireEvent.change(within(dialog).getByLabelText(/Principal/), {
      target: { value: "HTTP/ngcerttest.ipa.test@IPA.TEST" },
    });
    fireEvent.click(within(dialog).getByLabelText("Add principal"));
    await waitFor(() =>
      expect(
        within(within(dialog).getByLabelText(/^CA/)).getByRole("option", {
          name: "sub",
        })
      ).toBeTruthy()
    );
    fireEvent.change(within(dialog).getByLabelText(/^CA/), {
      target: { value: "sub" },
    });
    await waitFor(() =>
      expect(
        within(within(dialog).getByLabelText("Profile ID")).getByRole(
          "option",
          { name: "caIPAserviceCert (Standard profile)" }
        )
      ).toBeTruthy()
    );
    fireEvent.change(within(dialog).getByLabelText("Profile ID"), {
      target: { value: "caIPAserviceCert" },
    });
    // bare base64 gets the PEM delimiters (legacy pem_csr_format)
    const base64 = CSR_PEM.split("\n").slice(1, -1).join("");
    fireEvent.change(within(dialog).getByLabelText(/Certificate signing/), {
      target: { value: base64 },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Issue" }));

    await waitFor(() => expect(server.callsOf("cert_request")).toHaveLength(1));
    const call = server.callsOf("cert_request")[0];
    expect(call.args).toEqual([CSR_PEM]);
    expect(call.options).toEqual({
      principal: "HTTP/ngcerttest.ipa.test@IPA.TEST",
      cacn: "sub",
      add: true,
      profile_id: "caIPAserviceCert",
      version: "2.257",
    });

    const result = await screen.findByRole("dialog", {
      name: "Certificate issued",
    });
    expect(within(result).getByText(SERIAL_REVOKED)).toBeInTheDocument();
    expect(
      within(result).getByText("0xa1d0ae490bea5908b9f6307e578afe22")
    ).toBeInTheDocument();
    expect(store.getState().alerts.map((a) => a.name)).toContain(
      "certificate-requested"
    );
    // the list is refreshed (cert tag invalidated)
    await waitFor(() => expect(server.callsOf("cert_find")).toHaveLength(2));

    fireEvent.click(
      within(result).getByRole("button", { name: "View certificate" })
    );
    expect(await screen.findByTestId("location")).toHaveTextContent(
      `/certificates/${SERIAL_REVOKED}?cacn=sub`
    );
  });

  it("shows the error of a rejected request in the dialog", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_request: () =>
          rpcError(
            2100,
            "ACIError",
            "Insufficient access: Principal 'x' is not permitted to use CA 'ipa'"
          ),
      }),
    });
    renderPage();
    fireEvent.click(
      await screen.findByRole("button", { name: "Issue certificate" })
    );
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByLabelText(/Principal/), {
      target: { value: "x" },
    });
    fireEvent.change(within(dialog).getByLabelText(/Certificate signing/), {
      target: { value: CSR_PEM },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Issue" }));
    expect(
      await within(dialog).findByText("The certificate cannot be issued")
    ).toBeInTheDocument();
    expect(
      within(dialog).getByText(/is not permitted to use CA/)
    ).toBeVisible();
    expect(server.callsOf("cert_request")[0].options).toEqual({
      principal: "x",
      cacn: "ipa",
      version: "2.257",
    });
  });

  it("checks the status of a certificate request", async () => {
    server = mockIpaServer({
      handlers: handlers({
        cert_status: () =>
          showOutput({
            cert_request_status: "complete",
            request_id: "12",
            serial_number: 42,
            serial_number_hex: "0x2A",
          }),
      }),
    });
    renderPage();
    await screen.findByRole("link", { name: SERIAL_CA });
    fireEvent.click(screen.getByRole("button", { name: "More actions" }));
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Check request status" })
    );
    const dialog = await screen.findByRole("dialog", {
      name: "Check certificate request status",
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Check" }));
    expect(within(dialog).getByText("Enter a request ID")).toBeInTheDocument();

    fireEvent.change(within(dialog).getByLabelText(/Request ID/), {
      target: { value: "12" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Check" }));
    expect(await within(dialog).findByText("complete")).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "42" })).toHaveAttribute(
      "href",
      "/certificates/42?cacn=ipa"
    );
    expect(server.callsOf("cert_status")[0]).toMatchObject({
      args: ["12"],
      options: { cacn: "ipa" },
    });
  });

  it("is translated", async () => {
    server = mockIpaServer({ handlers: handlers() });
    await i18n.setLanguage("de");
    renderPage();
    expect(
      await screen.findByRole("columnheader", { name: "Seriennummer" })
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Zertifikat ausstellen" })
    ).toBeVisible();
    // the status label of the revoked certificate (the status filter of the
    // search panel has an option with the same text)
    expect(
      await within(screen.getByRole("grid")).findByText("Widerrufen")
    ).toBeInTheDocument();
  });
});
