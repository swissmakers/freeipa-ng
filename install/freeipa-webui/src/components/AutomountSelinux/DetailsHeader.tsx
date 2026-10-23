import React from "react";
// PatternFly
import { Flex, FlexItem, PageSection } from "@patternfly/react-core";
// Components
import BreadCrumb, {
  BreadCrumbItem,
} from "src/components/layouts/BreadCrumb/BreadCrumb";
import TitleLayout from "src/components/layouts/TitleLayout";
// Redux
import { useAppDispatch } from "src/store/hooks";
import { updateBreadCrumbPath } from "src/store/Global/routes-slice";

interface PropsToDetailsHeader {
  /** Path from the search page to this page; the last item is active. */
  breadcrumbs: BreadCrumbItem[];
  titleId: string;
  titlePrefix: string;
  title: string;
  /** Rendered next to the title (e.g. status label). */
  extra?: React.ReactNode;
}

/** Breadcrumb and title of a details page (nested pages included). */
const DetailsHeader = (props: PropsToDetailsHeader) => {
  const dispatch = useAppDispatch();
  const key = JSON.stringify(props.breadcrumbs);

  React.useEffect(() => {
    dispatch(updateBreadCrumbPath(props.breadcrumbs));
  }, [key, dispatch]);

  return (
    <PageSection hasBodyWrapper={false}>
      <BreadCrumb
        className="pf-v6-u-mb-sm"
        breadcrumbItems={props.breadcrumbs}
      />
      <Flex alignItems={{ default: "alignItemsCenter" }}>
        <FlexItem>
          <TitleLayout
            id={props.titleId}
            preText={props.titlePrefix}
            text={props.title}
            headingLevel="h1"
          />
        </FlexItem>
        {props.extra && <FlexItem>{props.extra}</FlexItem>}
      </Flex>
    </PageSection>
  );
};

export default DetailsHeader;
