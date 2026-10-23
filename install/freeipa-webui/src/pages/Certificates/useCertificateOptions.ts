// Hooks
import useSearchSizeLimit from "src/hooks/useSearchSizeLimit";
// RPC
import {
  useCertificatesCaListQuery,
  useCertificatesProfileListQuery,
} from "src/services/rpcCertificates";

/** Name of the top-level IPA CA (legacy IPA.cert.TOPLEVEL_CA). */
export const TOPLEVEL_CA = "ipa";

/** Certificate authorities for the CA selectors (ca_find, search size limit). */
export const useCaList = () => {
  const { sizeLimit } = useSearchSizeLimit();
  const query = useCertificatesCaListQuery({ sizeLimit });
  const cas = query.data ?? [];
  // the top-level CA always exists; keep it selectable while loading
  const names = cas.some((ca) => ca.cn === TOPLEVEL_CA)
    ? cas.map((ca) => ca.cn)
    : [TOPLEVEL_CA, ...cas.map((ca) => ca.cn)];
  return { names, cas, isLoading: query.isLoading, error: query.error };
};

/** Certificate profiles for the issue dialog (certprofile_find). */
export const useProfileList = () => {
  const { sizeLimit } = useSearchSizeLimit();
  const query = useCertificatesProfileListQuery({ sizeLimit });
  return {
    profiles: query.data ?? [],
    isLoading: query.isLoading,
    error: query.error,
  };
};
