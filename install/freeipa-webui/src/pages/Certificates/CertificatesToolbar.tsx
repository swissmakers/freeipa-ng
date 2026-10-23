import React from "react";
// PatternFly
import {
  Toolbar,
  ToolbarContent,
  ToolbarItem,
  ToolbarItemProps,
} from "@patternfly/react-core";

export interface CertToolbarItem {
  /** Unique DOM id of the item. */
  id: string;
  element?: React.ReactNode;
  variant?: "separator" | "pagination";
  align?: ToolbarItemProps["align"];
}

interface CertificatesToolbarProps {
  items: CertToolbarItem[];
  className?: string;
  contentClassName?: string;
}

/**
 * Toolbar of the certificates pages. Like ToolbarLayout, but with unique
 * item ids (ToolbarLayout uses the numeric key as id, which collides with
 * table rows identified by small serial numbers) and without the "label"
 * item variant, which hides the search input from assistive technology
 * (aria-hidden).
 */
const CertificatesToolbar = (props: CertificatesToolbarProps) => (
  <Toolbar className={props.className}>
    <ToolbarContent className={props.contentClassName}>
      {props.items.map((item) => (
        <ToolbarItem
          key={item.id}
          id={item.id}
          variant={item.variant}
          align={item.align}
        >
          {item.element}
        </ToolbarItem>
      ))}
    </ToolbarContent>
  </Toolbar>
);

export default CertificatesToolbar;
