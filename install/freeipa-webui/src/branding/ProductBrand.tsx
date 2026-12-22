import React from "react";
import { useBranding } from "./branding";

const ProductBrand = () => {
  const { loginLogo, productName } = useBranding();
  return (
    <span className="ipa-brand">
      <img src={loginLogo} alt="" />
      {productName}
    </span>
  );
};

export default ProductBrand;
