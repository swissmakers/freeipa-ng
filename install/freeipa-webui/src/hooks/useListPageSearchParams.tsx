import { useSearchParams } from "react-router";
import { MembershipDirection } from "src/components/MemberOf/MemberOfToolbar";
import {
  getPreferences,
  usePreferences,
  MAX_PAGE_SIZE,
} from "src/preferences/preferences";

export const parsePage = (value: string | null): number => {
  const page = Number(value);
  return Number.isSafeInteger(page) && page > 0 ? page : 1;
};

/**
 * Rows per page: the `size` URL parameter, else the user's preferred table
 * page size (User menu > Customization).
 */
export const parsePerPage = (
  value: string | null,
  defaultPerPage: number = getPreferences().tablePageSize
): number => {
  const size = Number(value);
  return Number.isInteger(size) && size > 0 && size <= MAX_PAGE_SIZE
    ? size
    : defaultPerPage;
};

const parseMembership = (value: string | null): MembershipDirection =>
  value === "indirect" ? value : "direct";

const useListPageSearchParams = () => {
  const [params, setParams] = useSearchParams();
  const { tablePageSize } = usePreferences();

  const page = parsePage(params.get("p"));
  const perPage = parsePerPage(params.get("size"), tablePageSize);
  const searchValue = params.get("search") || "";
  const membershipDirection = parseMembership(params.get("membership"));

  const setPage = (newPage: number) => {
    const nextPage = isNaN(newPage) ? 1 : Math.max(1, newPage);
    setParams(
      (currentParams) => {
        if (nextPage > 1) {
          currentParams.set("p", nextPage.toString(10));
        } else {
          currentParams.delete("p");
        }
        return currentParams;
      },
      { replace: true }
    );
  };

  const setPerPage = (newPerPage: number) => {
    const nextPerPage = isNaN(newPerPage)
      ? tablePageSize
      : Math.max(1, newPerPage);
    setParams(
      (currentParams) => {
        currentParams.delete("p");
        if (nextPerPage !== tablePageSize) {
          currentParams.set("size", nextPerPage.toString(10));
        } else {
          currentParams.delete("size");
        }
        return currentParams;
      },
      { replace: true }
    );
  };

  const setSearchValue = (value: string) => {
    setParams(
      (currentParams) => {
        if (value !== "") {
          currentParams.set("search", value);
        } else {
          currentParams.delete("search");
        }
        return currentParams;
      },
      { replace: true }
    );
  };

  const setMembershipDirection = (direction: MembershipDirection) => {
    setParams(
      (currentParams) => {
        if (direction !== "direct") {
          currentParams.set("membership", direction);
        } else {
          currentParams.delete("membership");
        }
        return currentParams;
      },
      { replace: true }
    );
  };

  return {
    page,
    setPage,
    perPage,
    setPerPage,
    searchValue,
    setSearchValue,
    membershipDirection,
    setMembershipDirection,
  };
};

export default useListPageSearchParams;
