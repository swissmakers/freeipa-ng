import React from "react";
import { Navigate } from "react-router";

/** Directory searches are reserved for delegated readers and administrators. */
const SelfServiceUsers = () => <Navigate to="/profile" replace />;
export default SelfServiceUsers;
