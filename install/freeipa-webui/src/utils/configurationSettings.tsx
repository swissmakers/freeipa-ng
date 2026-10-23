import React from "react";
import { useAppSelector } from "src/store/hooks";
import type { FeatureFlags } from "src/navigation/types";
import type { UiProfile } from "src/utils/identityUtils";

/**
 * Custom hook containing modern WebUI configuration settings
 * This can be based on:
 * - metadata
 * - Redux data
 * - pre-defined parameters
 * The hook is flexible and more parameters can be added to be
 * consumed in other components
 */

export interface ConfigurationSettings {
  dnsIsEnabled: boolean;
  caIsEnabled: boolean;
  kraIsEnabled: boolean;
  trustIsEnabled: boolean;
  /** Menu/route profile of the logged-in identity. */
  profile: UiProfile;
  /** Server features as used by the menu and route registries. */
  features: FeatureFlags;
}

const useConfigurationSettings = () => {
  const dnsIsEnabled = useAppSelector((state) => state.global.dnsIsEnabled);
  const caIsEnabled = useAppSelector((state) => state.global.caIsEnabled);
  const kraIsEnabled = useAppSelector((state) => state.global.kraIsEnabled);
  const trustIsEnabled = useAppSelector((state) => state.global.trustIsEnabled);
  const profile = useAppSelector((state) => state.global.profile);

  const configurationSettings: ConfigurationSettings = React.useMemo(
    () => ({
      dnsIsEnabled: dnsIsEnabled === true,
      caIsEnabled: caIsEnabled === true,
      kraIsEnabled: kraIsEnabled === true,
      trustIsEnabled: trustIsEnabled === true,
      profile,
      features: {
        dns: dnsIsEnabled === true,
        ca: caIsEnabled === true,
        kra: kraIsEnabled === true,
        trust: trustIsEnabled === true,
      },
    }),
    [dnsIsEnabled, caIsEnabled, kraIsEnabled, trustIsEnabled, profile]
  );

  return configurationSettings;
};

export { useConfigurationSettings };
