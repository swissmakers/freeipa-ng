import { describe, expect, it } from "vitest";
import {
  describeError,
  getBatchRpcErrors,
  getHttpStatus,
  getRpcError,
  isIpaRpcQueryError,
  toIpaRpcQueryError,
} from "./rpcErrors";

const notFound = { code: 4001, name: "NotFound", message: "user not found" };

describe("rpcErrors", () => {
  it("extracts the IPA error of a JSON-RPC response", () => {
    expect(getRpcError({ result: null, error: notFound })).toEqual(notFound);
    expect(getRpcError({ result: {}, error: null })).toBeUndefined();
  });

  it("extracts errors of batch items", () => {
    const batch = {
      result: {
        results: [
          { result: {}, error: null },
          {
            error: "user not found",
            error_code: 4001,
            error_name: "NotFound",
            error_kw: { reason: "x" },
          },
        ],
      },
      error: null,
    };
    expect(getBatchRpcErrors(batch)).toEqual([
      { ...notFound, data: { reason: "x" } },
    ]);
  });

  it("round-trips RTK errors made by rejectRpcErrors", () => {
    const rtk = toIpaRpcQueryError(notFound);
    expect(isIpaRpcQueryError(rtk)).toBe(true);
    expect(getRpcError(rtk)).toEqual(notFound);
    expect(describeError(rtk)).toBe("user not found");
  });

  it("describes transport errors", () => {
    expect(describeError({ status: 500, data: "" })).toBe("HTTP error 500");
    expect(describeError({ status: "FETCH_ERROR", error: "x" })).toBe(
      "Cannot reach the server."
    );
    expect(
      describeError({
        status: "PARSING_ERROR",
        originalStatus: 401,
        data: "",
        error: "SyntaxError",
      })
    ).toBe("HTTP error 401");
    expect(describeError({ message: "boom" })).toBe("boom");
    expect(describeError(undefined)).toBe("Unknown error");
    expect(
      getHttpStatus({ status: "PARSING_ERROR", originalStatus: 401 })
    ).toBe(401);
  });
});
