import React from "react";
// PatternFly
import {
  Toolbar,
  ToolbarContent,
  ToolbarItem,
  ToolbarItemProps,
  ToolbarItemVariant,
} from "@patternfly/react-core";

type ToolbarItemGap = ToolbarItemProps["gap"];
type ToolbarItemAlignment = ToolbarItemProps["align"];

export interface ToolbarItem {
  key: number;
  id?: string;
  element?: JSX.Element;
  toolbarItemVariant?: ToolbarItemVariant;
  toolbarItemGap?: ToolbarItemGap;
  toolbarItemAlignment?: ToolbarItemAlignment;
}

interface PropsToToolbar {
  toolbarItems: ToolbarItem[];
  className?: string;
  contentClassName?: string;
  isSticky?: boolean;
}

/**
 * PatternFly renders the "label" variant with aria-hidden="true" (it is
 * meant for a text label next to a control). The pages use it for their
 * search input, which would then be hidden from screen readers: render it
 * as a plain item instead.
 */
const itemVariant = (variant?: ToolbarItemVariant) =>
  variant === ToolbarItemVariant.label ? undefined : variant;

const ToolbarLayout = (props: PropsToToolbar) => {
  return (
    <Toolbar className={props.className} isSticky={props.isSticky}>
      <ToolbarContent className={props.contentClassName}>
        {props.toolbarItems.map((elem) => (
          <ToolbarItem
            key={elem.key}
            // no numeric fallback: ids like "0" clash with table rows
            id={elem.id}
            variant={itemVariant(elem.toolbarItemVariant)}
            align={elem.toolbarItemAlignment}
            gap={elem.toolbarItemGap}
          >
            {elem.element}
          </ToolbarItem>
        ))}
      </ToolbarContent>
    </Toolbar>
  );
};

export default ToolbarLayout;
