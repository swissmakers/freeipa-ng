import React from "react";
import { Navigate } from "react-router";
// Redux
import { useAppSelector } from "src/store/hooks";
// Utils
import { profilePathOf } from "src/utils/identityUtils";
// Pages
import PlaceholderPage from "src/pages/Placeholder/PlaceholderPage";

/**
 * "Profile" of the logged-in identity (user menu, self-service landing page).
 * IPA users are redirected to their user page. AD users (ID override in the
 * Default Trust View), hosts and services get the self-service area's page;
 * until it exists a placeholder is shown.
 */
const ProfilePage = () => {
  const identity = useAppSelector((state) => state.global.identity);
  const target = profilePathOf(identity);

  if (target !== "/profile") {
    return <Navigate to={target} replace />;
  }

  return (
    <PlaceholderPage
      pathname="profile"
      titleKey="items.profile"
      area="self-service"
    />
  );
};

export default ProfilePage;
