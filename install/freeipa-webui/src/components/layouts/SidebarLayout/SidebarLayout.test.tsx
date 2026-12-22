import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, describe } from "vitest";
// Component
import SidebarLayout from "./SidebarLayout";

const sidebarChildren = [
  <div key="1">Test Content</div>,
  <div key="2">Test Content</div>,
  <div key="3">Test Content</div>,
];

describe("SidebarLayout Component", () => {
  test("should render SidebarLayout component", () => {
    render(
      <SidebarLayout itemNames={["Test Item 1", "Test Item 2"]}>
        {sidebarChildren}
      </SidebarLayout>
    );

    expect(screen.getByText("Test Item 1")).toBeInTheDocument();
    expect(screen.getByText("Test Item 2")).toBeInTheDocument();
    expect(screen.getAllByText("Test Content")).toHaveLength(3);
  });

  test("tracks the scrolling drawer and moves to a linked section", () => {
    render(
      <main className="pf-v6-c-drawer__content">
        <SidebarLayout itemNames={["Identity", "Contact"]}>
          <h2 id="identity">Details</h2>
          <h2 id="contact">Addresses</h2>
        </SidebarLayout>
      </main>
    );
    const root = screen.getByRole("main");
    Object.defineProperties(root, {
      clientHeight: { value: 400 },
      scrollHeight: { value: 1200 },
    });
    const target = screen.getByText("Addresses");
    target.getBoundingClientRect = () =>
      ({ top: 500 - root.scrollTop }) as DOMRect;
    const contact = screen.getByRole("link", { name: "Contact" });
    try {
      fireEvent.click(contact);
      expect(window.location.hash).toBe("#contact");
      expect(root.scrollTop).toBe(484);
      expect(contact.closest("li")).toHaveAttribute("aria-current", "location");
      root.scrollTop = 0;
      fireEvent.scroll(root);
      expect(
        screen.getByRole("link", { name: "Identity" }).closest("li")
      ).toHaveAttribute("aria-current", "location");
      root.scrollTop = 510;
      fireEvent.scroll(root);
      expect(contact.closest("li")).toHaveAttribute("aria-current", "location");
    } finally {
      window.history.replaceState(null, "", window.location.pathname);
    }
  });

  test("should render JumpLinks with correct href and text content", () => {
    render(
      <SidebarLayout itemNames={["User Settings", "Password Policy"]}>
        <div>Content</div>
      </SidebarLayout>
    );

    const userSettingsLink = screen.getByRole("link", {
      name: /User Settings/i,
    });
    expect(userSettingsLink).toHaveAttribute("href", "#user-settings");

    const passwordPolicyLink = screen.getByRole("link", {
      name: /Password Policy/i,
    });
    expect(passwordPolicyLink).toHaveAttribute("href", "#password-policy");
  });
});
