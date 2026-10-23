import React from "react";
// PatternFly
import {
  Button,
  CodeBlock,
  CodeBlockAction,
  CodeBlockCode,
  Content,
  Flex,
  FlexItem,
  PageSection,
  Title,
  Toolbar,
  ToolbarContent,
  ToolbarItem,
  Tooltip,
} from "@patternfly/react-core";
import { CopyIcon, DownloadIcon } from "@patternfly/react-icons";
// Components
import {
  ErrorState,
  LoadingState,
} from "src/components/AutomountSelinux/States";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { addAlert } from "src/store/Global/alerts-slice";
// RPC
import { useAutomountLocationToFilesQuery } from "src/services/rpcAutomount";
// Utils
import {
  AutomountFile,
  automountFilesText,
  toAutomountFiles,
} from "src/utils/automountUtils";
// i18n
import { useTranslation } from "src/i18n";

interface PropsToAutomountLocationExport {
  location: string;
}

/**
 * The automount configuration of a location as files
 * (`automountlocation_tofiles`, CLI `ipa automountlocation-tofiles`).
 * Not in the legacy UI; read-only.
 */
const AutomountLocationExport = (props: PropsToAutomountLocationExport) => {
  const { t } = useTranslation("automount-selinux");
  const dispatch = useAppDispatch();
  const filesQuery = useAutomountLocationToFilesQuery(props.location);
  const [copied, setCopied] = React.useState<string>("");

  const files = React.useMemo(
    () => toAutomountFiles(filesQuery.data),
    [filesQuery.data]
  );
  const allText = automountFilesText(
    files,
    t("automount.export.orphans") + ":"
  );

  const copy = (id: string, text: string) => {
    const done = () => setCopied(id);
    const failed = () =>
      dispatch(
        addAlert({
          name: "automount-export-copy-error",
          title: t("automount.export.copyFailed"),
          variant: "danger",
        })
      );
    if (!navigator.clipboard) {
      failed();
      return;
    }
    navigator.clipboard.writeText(text).then(done, failed);
  };

  const download = () => {
    const blob = new Blob([allText], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.download = `automount-${props.location}.txt`;
    link.href = url;
    link.click();
    // revoke after the browser has started the download
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const fileBlock = (file: AutomountFile, idx: number, prefix: string) => {
    const id = `${prefix}-${idx}`;
    const text = file.lines.join("\n");
    const label = t("automount.export.copyFile", { path: file.path });
    return (
      <div key={id} className="pf-v6-u-mb-md">
        <Title
          headingLevel="h3"
          size="md"
          className="pf-v6-u-mb-xs"
          id={id + "-title"}
        >
          {file.path}
        </Title>
        <CodeBlock
          data-cy={`automount-export-file-${file.path}`}
          actions={
            <CodeBlockAction>
              <Tooltip
                content={copied === id ? t("automount.export.copied") : label}
                onTooltipHidden={() => setCopied("")}
                aria="none"
                aria-live="polite"
              >
                <Button
                  variant="plain"
                  aria-label={label}
                  data-cy={`automount-export-button-copy-${idx}-${prefix}`}
                  icon={<CopyIcon />}
                  onClick={() => copy(id, text)}
                />
              </Tooltip>
            </CodeBlockAction>
          }
        >
          <CodeBlockCode aria-labelledby={id + "-title"}>
            {file.lines.length > 0 ? text : t("automount.export.noKeys")}
          </CodeBlockCode>
        </CodeBlock>
      </div>
    );
  };

  let content: React.ReactNode;
  if (filesQuery.isLoading) {
    content = <LoadingState />;
  } else if (filesQuery.isError) {
    content = (
      <ErrorState
        title={t("automount.export.loadError")}
        error={filesQuery.error}
        dataCy="automount-export-error"
        onRetry={filesQuery.refetch}
      />
    );
  } else {
    content = (
      <>
        {files.files.map((file, idx) => fileBlock(file, idx, "connected"))}
        <Title headingLevel="h2" className="pf-v6-u-mt-lg pf-v6-u-mb-sm">
          {t("automount.export.orphans")}
        </Title>
        {files.orphans.length === 0 ? (
          <Content component="p" data-cy="automount-export-no-orphans">
            {t("automount.export.noOrphans")}
          </Content>
        ) : (
          files.orphans.map((file, idx) => fileBlock(file, idx, "orphan"))
        )}
      </>
    );
  }

  return (
    <PageSection hasBodyWrapper={false} className="pf-v6-u-pt-md">
      <Flex direction={{ default: "column" }}>
        <FlexItem>
          <Content component="p">{t("automount.export.intro")}</Content>
        </FlexItem>
        <FlexItem>
          <Toolbar>
            <ToolbarContent>
              <ToolbarItem>
                <Button
                  variant="secondary"
                  data-cy="automount-export-button-refresh"
                  onClick={filesQuery.refetch}
                  isDisabled={filesQuery.isFetching}
                >
                  {t("common:actions.refresh")}
                </Button>
              </ToolbarItem>
              <ToolbarItem>
                <Button
                  variant="secondary"
                  data-cy="automount-export-button-copy-all"
                  icon={<CopyIcon />}
                  onClick={() => copy("all", allText)}
                  isDisabled={!filesQuery.isSuccess}
                >
                  {copied === "all"
                    ? t("automount.export.copied")
                    : t("automount.export.copyAll")}
                </Button>
              </ToolbarItem>
              <ToolbarItem>
                <Button
                  variant="secondary"
                  data-cy="automount-export-button-download"
                  icon={<DownloadIcon />}
                  onClick={download}
                  isDisabled={!filesQuery.isSuccess}
                >
                  {t("common:actions.download")}
                </Button>
              </ToolbarItem>
            </ToolbarContent>
          </Toolbar>
        </FlexItem>
        <FlexItem>{content}</FlexItem>
      </Flex>
    </PageSection>
  );
};

export default AutomountLocationExport;
