import React from "react";
// Redux
import { useAppSelector } from "src/store/hooks";
// Layouts
import DataSpinner from "src/components/layouts/DataSpinner";

/**
 * Pages and dialogs shared by the admin and the self-service menu profiles
 * (`active-users/**`, the OTP token adder) render their self-service
 * variant for non-admin identities: legacy facets switch to reduced
 * actions and fields with `IPA.is_selfservice` (search.js:526,
 * user.js:768, otptoken.js:337). The variant is loaded lazily, so admins
 * never download it.
 *
 *   export default withSelfServiceVariant(ActiveUsers, () =>
 *     import("src/pages/SelfService/SelfServiceUsers")
 *   );
 */
export const withSelfServiceVariant = <P extends object>(
  AdminComponent: React.ComponentType<P>,
  loadSelfService: () => Promise<{ default: React.ComponentType<P> }>
) => {
  // (cast: the lazy wrapper's props are those of the loaded component)
  const SelfServiceComponent = React.lazy(
    loadSelfService
  ) as unknown as React.ComponentType<P>;

  const WithSelfServiceVariant = (props: P) => {
    const profile = useAppSelector((state) => state.global.profile);
    if (profile === "admin") {
      return <AdminComponent {...props} />;
    }
    return (
      <React.Suspense fallback={<DataSpinner />}>
        <SelfServiceComponent {...props} />
      </React.Suspense>
    );
  };
  WithSelfServiceVariant.displayName = `withSelfServiceVariant(${
    AdminComponent.displayName || AdminComponent.name || "Component"
  })`;
  return WithSelfServiceVariant;
};
