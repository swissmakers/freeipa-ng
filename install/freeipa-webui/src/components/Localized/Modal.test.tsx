import React from "react";
import { afterEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, screen } from "@testing-library/react";
import { ModalBody } from "@patternfly/react-core";
import { Modal } from "./Modal";
import { i18n } from "src/i18n";
import { renderWithProviders } from "src/test/render";

afterEach(async () => {
  cleanup();
  await i18n.setLanguage("en", { persist: false });
});
it("translates the close button and preserves close and Escape callbacks", async () => {
  await i18n.setLanguage("de", { persist: false });
  const close = vi.fn();
  renderWithProviders(
    <Modal isOpen onClose={close} aria-label="Test">
      <ModalBody>Inhalt</ModalBody>
    </Modal>
  );
  fireEvent.click(await screen.findByRole("button", { name: "Schliessen" }));
  expect(close).toHaveBeenCalledTimes(1);
  fireEvent.keyDown(document.body, { key: "Escape", keyCode: 27 });
  expect(close).toHaveBeenCalledTimes(2);
});
