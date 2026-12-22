import SectionLinks from "src/components/layouts/SectionLinks";
import { useTranslation } from "src/i18n";
import React from "react";
// PatternFly
import { Sidebar, SidebarContent, SidebarPanel } from "@patternfly/react-core";
import HelpTextWithIconLayout from "../HelpTextWithIconLayout";

interface SidebarLayoutProps {
  itemNames: string[];
  children: React.ReactNode;
  onHelpClick?: () => void;
}

const SidebarLayout = (props: SidebarLayoutProps) => {
  const { t } = useTranslation();
  // Utility functions
  const parseNameToId = (name: string) => {
    return name.toLowerCase().replace(/ /g, "-");
  };

  // Render component
  return (
    <>
      <Sidebar isPanelRight>
        <SidebarPanel variant="sticky">
          <HelpTextWithIconLayout
            textContent={t("common:help.title")}
            onClick={props.onHelpClick}
          />
          <SectionLinks
            items={props.itemNames.map((label) => ({
              id: parseNameToId(label),
              label,
            }))}
          />
        </SidebarPanel>
        <SidebarContent className="pf-v6-u-mr-xl">
          {props.children}
        </SidebarContent>
      </Sidebar>
    </>
  );
};

export default SidebarLayout;
