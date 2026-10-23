import React from "react";
// PatternFly
import { Sidebar, SidebarContent, SidebarPanel } from "@patternfly/react-core";
// Router
import { Navigate, useLocation, useParams } from "react-router";
// Layouts
import PageLayout from "src/components/layouts/PageLayout";
// RPC
import { api } from "src/services/rpc";
import {
  useApiBrowserClassQuery,
  useApiBrowserCommandsQuery,
  useApiBrowserTopicsQuery,
} from "src/services/rpcApiBrowser";
// i18n
import { useTranslation } from "src/i18n";
// Utils
import {
  API_BROWSER_PATH,
  apiBrowserPath,
  ApiCommandSummary,
  ApiItemType,
  ApiObjectsMap,
  browsableObjects,
  firstLine,
  getObject,
  objectParams,
  outputOnlyParams,
  parseApiBrowserRoute,
  usableLabel,
} from "src/utils/apiBrowserUtils";
// Components
import ApiBrowserNav, {
  ApiBrowserNavEntry,
} from "src/components/ApiBrowser/ApiBrowserNav";
import ApiBrowserOverview from "src/components/ApiBrowser/ApiBrowserOverview";
import CommandDetails from "src/components/ApiBrowser/CommandDetails";
import ObjectDetails from "src/components/ApiBrowser/ObjectDetails";
import ParamDetails from "src/components/ApiBrowser/ParamDetails";
import TopicDetails from "src/components/ApiBrowser/TopicDetails";
import {
  ErrorAlert,
  LoadingState,
} from "src/components/ApiBrowser/ApiBrowserCommon";

const NO_COMMANDS: ApiCommandSummary[] = [];

/**
 * API browser (legacy plugins/api_browser.js + widgets/APIBrowserWidget.js):
 * browse the commands, objects, params and help topics of the server's API.
 *
 * URLs (legacy #/p/apibrowser/type=<type>&name=<name>):
 *   /api-browser                          overview (legacy default view)
 *   /api-browser/command[/<command>]      command (default user_show)
 *   /api-browser/object[/<object>]        object (default user)
 *   /api-browser/param/<object>/<param>   param of an object
 *   /api-browser/topic[/<topic>]          help topic (new)
 *
 * The page stays mounted while the URL changes, so the filter is kept like
 * in the legacy browser.
 */
const ApiBrowser = () => {
  const { t } = useTranslation("api-browser");
  const params = useParams();
  const { pathname } = useLocation();
  const route = parseApiBrowserRoute(params);
  const routeType: ApiItemType = route.kind === "item" ? route.type : "command";

  // List shown in the side panel: the type of the shown item, unless the
  // user picked another one for this URL
  const [listChoice, setListChoice] = React.useState<{
    path: string;
    type: ApiItemType;
  }>();
  const listType =
    listChoice && listChoice.path === pathname ? listChoice.type : routeType;

  const commandsQuery = useApiBrowserCommandsQuery();
  // json_metadata --object=all, shared with the other pages (like
  // useGetObjectMetadataQuery, whose result type is not inferred)
  const metadataQuery = api.endpoints.getObjectMetadata.useQuery(undefined, {
    refetchOnMountOrArgChange: false,
  });
  const needsTopics =
    listType === "topic" || route.kind === "overview" || routeType === "topic";
  const topicsQuery = useApiBrowserTopicsQuery(undefined, {
    skip: !needsTopics,
  });

  const commands = commandsQuery.data ?? NO_COMMANDS;
  const objects = metadataQuery.data?.objects as ApiObjectsMap | undefined;
  const topics = topicsQuery.data;
  const paramObject =
    route.kind === "item" && route.type === "param" ? route.object : undefined;
  // the params list also shows the attributes only the schema knows
  const classQuery = useApiBrowserClassQuery(paramObject ?? "", {
    skip: listType !== "param" || !paramObject,
  });
  const classSchema = classQuery.currentData;

  // Legacy scrolls back to the top when another item is shown
  const topRef = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    topRef.current?.scrollIntoView?.({ block: "nearest" });
  }, [pathname]);

  const entries = React.useMemo((): ApiBrowserNavEntry[] | undefined => {
    switch (listType) {
      case "command":
        return commandsQuery.data?.map((command) => ({
          key: command.name,
          name: command.name,
          to: apiBrowserPath("command", command.name),
        }));
      case "object":
        return objects
          ? browsableObjects(objects).map((object) => ({
              key: object.name,
              name: object.name,
              secondary: object.label,
              to: apiBrowserPath("object", object.name),
            }))
          : undefined;
      case "param": {
        if (!objects) return undefined;
        const params = objectParams(getObject(objects, paramObject));
        return [...params, ...outputOnlyParams(params, classSchema)].map(
          (param) => ({
            key: param.name,
            name: param.name,
            secondary: usableLabel(param.label),
            to: apiBrowserPath("param", paramObject, param.name),
          })
        );
      }
      case "topic":
        return topics?.map((topic) => ({
          key: topic.name,
          name: topic.name,
          secondary: firstLine(topic.doc),
          to: apiBrowserPath("topic", topic.name),
        }));
    }
  }, [listType, commandsQuery.data, objects, topics, paramObject, classSchema]);

  const listQuery =
    listType === "command"
      ? commandsQuery
      : listType === "topic"
        ? topicsQuery
        : metadataQuery;
  const listErrorTitle =
    listType === "command"
      ? t("states.loadFailed.commands")
      : listType === "topic"
        ? t("states.loadFailed.topics")
        : t("states.loadFailed.objects");

  if (route.kind === "redirect") {
    return <Navigate to={route.to} replace />;
  }

  const selectedKey =
    route.kind === "item" && route.type === listType ? route.name : undefined;

  /** Details need the lists they link into before they can render. */
  const waitFor = (
    queries: { isLoading: boolean; isError: boolean; error?: unknown }[],
    titles: string[],
    render: () => React.ReactNode
  ) => {
    const failed = queries.findIndex((query) => query.isError);
    if (failed >= 0) {
      return (
        <ErrorAlert
          title={titles[failed]}
          error={queries[failed].error as never}
          dataCy="api-browser-details-error"
        />
      );
    }
    if (queries.some((query) => query.isLoading)) {
      return <LoadingState dataCy="api-browser-details-loading" />;
    }
    return render();
  };

  const commandsTitle = t("states.loadFailed.commands");
  const objectsTitle = t("states.loadFailed.objects");
  const topicsTitle = t("states.loadFailed.topics");

  let details: React.ReactNode;
  if (route.kind === "overview") {
    details = (
      <ApiBrowserOverview
        commandCount={commandsQuery.data?.length}
        objectCount={objects ? browsableObjects(objects).length : undefined}
        topicCount={topics?.length}
      />
    );
  } else if (route.type === "command") {
    details = waitFor(
      [commandsQuery, metadataQuery],
      [commandsTitle, objectsTitle],
      () => (
        <CommandDetails
          name={route.name}
          summary={commands.find((command) => command.name === route.name)}
          objects={objects}
        />
      )
    );
  } else if (route.type === "object") {
    details = waitFor(
      [metadataQuery, commandsQuery],
      [objectsTitle, commandsTitle],
      () => (
        <ObjectDetails
          name={route.name}
          objects={objects}
          commands={commands}
        />
      )
    );
  } else if (route.type === "param") {
    details = waitFor(
      [metadataQuery, commandsQuery],
      [objectsTitle, commandsTitle],
      () => (
        <ParamDetails
          objectName={route.object}
          paramName={route.name}
          objects={objects}
          commands={commands}
        />
      )
    );
  } else {
    details = waitFor(
      [topicsQuery, commandsQuery],
      [topicsTitle, commandsTitle],
      () => (
        <TopicDetails
          name={route.name}
          topics={topics ?? []}
          commands={commands}
        />
      )
    );
  }

  return (
    <PageLayout
      title={t("nav:items.api-browser")}
      pathname={API_BROWSER_PATH}
      hasAlerts
    >
      <Sidebar hasGutter className="api-browser" data-cy="api-browser">
        <SidebarPanel
          // sticky next to the details (CSS), not above them on phones
          variant="static"
          className="api-browser__sidebar-panel"
          width={{ default: "width_100", md: "width_33", xl: "width_25" }}
        >
          <ApiBrowserNav
            listType={listType}
            onListTypeChange={(type) => setListChoice({ path: pathname, type })}
            entries={entries}
            selectedKey={selectedKey}
            paramObject={paramObject}
            isLoading={listQuery.isLoading}
            error={listQuery.isError ? listQuery.error : undefined}
            errorTitle={listErrorTitle}
            onRetry={() => void listQuery.refetch()}
          />
        </SidebarPanel>
        <SidebarContent className="api-browser__content">
          <div ref={topRef} />
          {details}
        </SidebarContent>
      </Sidebar>
    </PageLayout>
  );
};

export default ApiBrowser;
