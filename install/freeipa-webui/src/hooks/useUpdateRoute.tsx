import { useEffect } from "react";
import {
  getBreadCrumbByPath,
  getGroupByPath,
  getTitleByPath,
} from "src/navigation/NavRoutes";
import {
  updateActiveFirstLevel,
  updateActivePageName,
  updateActiveSecondLevel,
  updateBreadCrumbPath,
  updateBrowserTitle,
} from "src/store/Global/routes-slice";
import { useAppDispatch } from "src/store/hooks";
import { useConfigurationSettings } from "src/utils/configurationSettings";
import { useTranslation } from "src/i18n";

/**
 * Given a pathname, this hook updates the Redux route slice with the current route data.
 * This allows to keep track of the current route and update the UI accordingly
 * (e.g., keep the Nav links highlighted and expanded).
 * @param pathname Current pathname
 * @returns {loadedGroup, breadCrumbPath, browserTitle}
 */

interface UpdateRouteProps {
  pathname?: string;
  noBreadcrumb?: boolean;
}

const useUpdateRoute = ({ pathname, noBreadcrumb }: UpdateRouteProps) => {
  const dispatch = useAppDispatch();
  const configurationSettings = useConfigurationSettings();
  const { language } = useTranslation();

  // Get route data when the page is loaded
  useEffect(() => {
    if (pathname === undefined) return;

    // Menu chain, e.g. ["identity", "users", "active-users"]
    const loadedGroup = getGroupByPath(pathname, configurationSettings);
    if (loadedGroup.length > 0) {
      const currentSecondLevel = loadedGroup[loadedGroup.length - 1];
      // Parent entry (group or section); for top-level links the link itself
      const currentFirstLevel =
        loadedGroup.length > 1
          ? loadedGroup[loadedGroup.length - 2]
          : currentSecondLevel;

      dispatch(updateActiveFirstLevel(currentFirstLevel));
      dispatch(updateActiveSecondLevel(currentSecondLevel));
      dispatch(updateActivePageName(currentSecondLevel)); // Corresponds to the page name
    }

    // Get breadcrumb data based on current path
    if (noBreadcrumb === undefined || !noBreadcrumb) {
      const breadCrumbPath = getBreadCrumbByPath(
        pathname,
        configurationSettings
      );
      dispatch(updateBreadCrumbPath(breadCrumbPath));
    }

    // Get browser title based on current path
    const browserTitle = getTitleByPath(pathname, configurationSettings);
    dispatch(updateBrowserTitle(browserTitle));
    // re-run when the language changes (translated titles)
  }, [pathname, dispatch, configurationSettings, noBreadcrumb, language]);
};

export default useUpdateRoute;
