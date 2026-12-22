import React from "react";
import { Button } from "@patternfly/react-core";
import { CheckIcon, CopyIcon } from "@patternfly/react-icons";
import { useTranslation } from "src/i18n";

interface CopyProps {
  value: string;
  label: string;
  display?: "primary" | "link" | "plain";
}

const CopyButton = ({ value, label, display = "plain" }: CopyProps) => {
  const { t } = useTranslation();
  const [feedback, setFeedback] = React.useState<"copied" | "failed">();
  React.useEffect(() => {
    if (!feedback) return;
    const timer = window.setTimeout(() => setFeedback(undefined), 3000);
    return () => window.clearTimeout(timer);
  }, [feedback, value]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setFeedback("copied");
    } catch {
      setFeedback("failed");
    }
  };
  const message =
    feedback === "copied"
      ? t("workspace.copied")
      : feedback === "failed"
        ? t("workspace.copyFailed")
        : "";
  return (
    <>
      <Button
        data-cy="copy-value"
        type="button"
        className="ipa-copy"
        variant={display}
        icon={feedback === "copied" ? <CheckIcon /> : <CopyIcon />}
        title={message || label}
        aria-label={label}
        onClick={copy}
        isDisabled={!value}
      >
        {display === "plain" ? undefined : label}
      </Button>
      <span
        role="status"
        className={
          feedback === "failed" ? "ipa-copy-error" : "pf-v6-screen-reader"
        }
      >
        {message}
      </span>
    </>
  );
};
export default CopyButton;
