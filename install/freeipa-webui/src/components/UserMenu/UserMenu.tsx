import React from "react";
// PatternFly
import {
  Avatar,
  Divider,
  Dropdown,
  DropdownItem,
  DropdownList,
  MenuToggle,
  MenuToggleElement,
} from "@patternfly/react-core";
import {
  CogIcon,
  InfoCircleIcon,
  KeyIcon,
  ShareSquareIcon,
  UserIcon,
} from "@patternfly/react-icons";
// Navigation
import { useNavigate } from "react-router";
// Redux
import { useAppDispatch, useAppSelector } from "src/store/hooks";
import { logoutUser } from "src/store/Global/global-slice";
// RPC
import { authApi, useLogoutMutation } from "src/services/rpcAuth";
import { beginLogout, endLogout } from "src/services/session/sessionState";
import { setKerberosAutoLoginDisabled } from "src/services/session/login";
// Components
import ResetPassword from "src/components/modals/UserModals/ResetPassword";
import AboutModal from "./AboutModal";
import CustomizationModal from "./CustomizationModal";
import PasswordExpiryNotice from "./PasswordExpiryNotice";
// i18n / branding
import { useTranslation } from "src/i18n";
import { useBranding } from "src/branding/branding";
import { profilePathOf } from "src/utils/identityUtils";

type OpenModal = "none" | "password" | "customization" | "about";

/**
 * Masthead user menu (legacy widgets/App.js user menu): Profile, Change
 * password, Customization, About, Log out.
 */
const UserMenu = () => {
  const { t } = useTranslation("app");
  const branding = useBranding();
  const dispatch = useAppDispatch();
  const navigate = useNavigate();
  const identity = useAppSelector((state) => state.global.identity);

  const [isOpen, setIsOpen] = React.useState(false);
  const [modal, setModal] = React.useState<OpenModal>("none");
  const [logout] = useLogoutMutation();

  // Only IPA users can change their password here (legacy: disabled for AD
  // users; hosts and services have no password)
  const canChangePassword = identity?.kind === "user";

  const onLogout = async () => {
    beginLogout();
    // do not log in again silently with the Kerberos ticket
    setKerberosAutoLoginDisabled(true);
    try {
      await logout();
    } finally {
      dispatch(logoutUser());
      endLogout();
    }
  };

  const initials = identity?.displayName
    ?.trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part[0])
    .join("")
    .toUpperCase();
  const toggle = (toggleRef: React.Ref<MenuToggleElement>) => (
    <MenuToggle
      data-cy="toolbar-username"
      ref={toggleRef}
      id="toggle-plain-text"
      onClick={() => setIsOpen(!isOpen)}
      isExpanded={isOpen}
      aria-label={t("masthead.userMenu")}
      className="pf-v6-u-mr-md"
      icon={
        initials ? (
          <span aria-hidden="true" className="ipa-avatar">
            {initials}
          </span>
        ) : (
          <Avatar src={branding.avatar} alt="" size="sm" />
        )
      }
    >
      {identity?.displayName ?? ""}
    </MenuToggle>
  );

  // After a password change: reload the identity, its password expiration
  // (legacy: whoami again) hides the masthead notice
  const onPasswordChanged = () => {
    dispatch(
      authApi.endpoints.userMetadata.initiate(undefined, {
        forceRefetch: true,
        subscribe: false,
      })
    );
  };

  return (
    <>
      {canChangePassword && (
        <PasswordExpiryNotice onChangePassword={() => setModal("password")} />
      )}
      <Dropdown
        data-cy="toolbar-dropdown"
        isOpen={isOpen}
        onSelect={() => setIsOpen(false)}
        onOpenChange={(open) => setIsOpen(open)}
        popperProps={{ preventOverflow: true, position: "right" }}
        toggle={toggle}
      >
        <DropdownList>
          <DropdownItem
            key="profile"
            data-cy="toolbar-button-profile"
            icon={<UserIcon />}
            onClick={() => navigate(profilePathOf(identity))}
          >
            {t("userMenu.profile")}
          </DropdownItem>
          <DropdownItem
            key="change-password"
            data-cy="toolbar-button-change-password"
            icon={<KeyIcon />}
            isDisabled={!canChangePassword}
            description={
              canChangePassword ? undefined : t("password.notAvailable")
            }
            onClick={() => setModal("password")}
          >
            {t("userMenu.changePassword")}
          </DropdownItem>
          <DropdownItem
            key="customization"
            data-cy="toolbar-button-customization"
            icon={<CogIcon />}
            onClick={() => setModal("customization")}
          >
            {t("userMenu.customization")}
          </DropdownItem>
          <DropdownItem
            key="about"
            data-cy="toolbar-button-about"
            icon={<InfoCircleIcon />}
            onClick={() => setModal("about")}
          >
            {t("userMenu.about")}
          </DropdownItem>
          <Divider component="li" key="separator" />
          <DropdownItem
            key="logout"
            data-cy="toolbar-button-logout"
            icon={<ShareSquareIcon />}
            onClick={onLogout}
          >
            {t("userMenu.logout")}
          </DropdownItem>
        </DropdownList>
      </Dropdown>
      {modal === "password" && identity && (
        <ResetPassword
          uid={identity.pkey}
          isOpen
          onClose={() => setModal("none")}
          onRefresh={onPasswordChanged}
        />
      )}
      {modal === "customization" && (
        <CustomizationModal isOpen onClose={() => setModal("none")} />
      )}
      {modal === "about" && (
        <AboutModal isOpen onClose={() => setModal("none")} />
      )}
    </>
  );
};

export default UserMenu;
