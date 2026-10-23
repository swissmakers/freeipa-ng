import React from "react";

/**
 * Editable copy of an object loaded from the server (details pages). The
 * edits belong to the loaded version: when the server data is (re)loaded,
 * the draft is the new data again.
 */
const useDraft = <T extends object, K extends keyof T>(
  original: T | undefined,
  fields: readonly K[]
) => {
  const [edits, setEdits] = React.useState<{
    base: T | undefined;
    values: Partial<Pick<T, K>>;
  }>({ base: original, values: {} });

  const values = edits.base === original ? edits.values : {};
  const draft: T | undefined =
    original === undefined ? undefined : { ...original, ...values };

  const modifiedFields = fields.filter(
    (field) =>
      draft !== undefined &&
      original !== undefined &&
      draft[field] !== original[field]
  );

  const setField = <F extends K>(field: F, value: T[F]) =>
    setEdits({ base: original, values: { ...values, [field]: value } });

  return {
    draft,
    setField,
    modifiedFields,
    isModified: modifiedFields.length > 0,
    reset: () => setEdits({ base: original, values: {} }),
  };
};

export default useDraft;
