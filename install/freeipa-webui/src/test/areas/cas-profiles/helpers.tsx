/**
 * Helpers of the cas-profiles page tests.
 */
import React from "react";
import { waitFor } from "@testing-library/react";
import { useLocation } from "react-router";
import { vi } from "vitest";

/** Element by data-cy (modals are rendered into document.body). */
export const byCy = (value: string): HTMLElement => {
  const element = document.querySelector<HTMLElement>(`[data-cy="${value}"]`);
  if (!element) throw new Error(`no element with data-cy="${value}"`);
  return element;
};

export const findByCy = (value: string, timeout = 5000) =>
  waitFor(() => byCy(value), { timeout });

/** Renders the current location (to assert navigation). */
export const LocationDisplay = () => {
  const location = useLocation();
  return <div data-testid="location">{location.pathname}</div>;
};

/** CA entries as returned by ca_find / ca_show. */
export const caEntry = (cn: string, extra: Record<string, unknown> = {}) => ({
  cn: [cn],
  description: [`${cn} description`],
  ipacaid: [`${cn}-id`],
  ipacasubjectdn: [`CN=${cn},O=IPA.TEST`],
  ipacaissuerdn: ["CN=Certificate Authority,O=IPA.TEST"],
  ...extra,
});

export const profileEntry = (
  cn: string,
  store = true,
  extra: Record<string, unknown> = {}
) => ({
  cn: [cn],
  description: [`${cn} description`],
  ipacertprofilestoreissued: [store],
  ...extra,
});

/** Text of a Blob (jsdom's Blob has no text()). */
export const readBlob = (blob: Blob) =>
  new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });

/**
 * Captures the files the page lets the browser save (downloadTextFile):
 * returns them as { name, blob } and restores the stubs on `restore()`.
 */
export const captureDownloads = () => {
  const files: { name: string; blob: Blob }[] = [];
  const pending: Blob[] = [];
  const originalCreate = URL.createObjectURL;
  const originalRevoke = URL.revokeObjectURL;
  URL.createObjectURL = (blob: Blob) => {
    pending.push(blob);
    return `blob:test-${pending.length}`;
  };
  URL.revokeObjectURL = () => undefined;
  const click = vi
    .spyOn(HTMLAnchorElement.prototype, "click")
    .mockImplementation(function (this: HTMLAnchorElement) {
      const blob = pending.shift();
      if (blob) files.push({ name: this.download, blob });
    });
  return {
    files,
    restore: () => {
      URL.createObjectURL = originalCreate;
      URL.revokeObjectURL = originalRevoke;
      click.mockRestore();
    },
  };
};
