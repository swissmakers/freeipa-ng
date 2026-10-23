import React from "react";

/**
 * Renders a translated sentence that contains inline markup tags, so that
 * links and emphasis stay inside one translatable string:
 *
 *   "kerberos": "Make sure you have <link>configured the browser</link>."
 *   <RichText text={t("login.kerberos")} renderers={{ link: (c) => <Link to="/browser-config">{c}</Link> }} />
 *
 * Supported without renderer: <strong>, <b>, <em>, <i>, <code>. Tags are not
 * nested; unknown tags render their content as plain text. No HTML is ever
 * injected: the catalog text is only split into React elements.
 */
export type RichTextRenderer = (content: string) => React.ReactNode;

const DEFAULT_RENDERERS: Record<string, RichTextRenderer> = {
  strong: (content) => <strong>{content}</strong>,
  b: (content) => <strong>{content}</strong>,
  em: (content) => <em>{content}</em>,
  i: (content) => <em>{content}</em>,
  code: (content) => <code>{content}</code>,
};

const TAG = /<([a-zA-Z][\w-]*)>([\s\S]*?)<\/\1>/g;

const renderRichText = (
  text: string,
  renderers: Record<string, RichTextRenderer> = {}
): React.ReactNode[] => {
  const parts: React.ReactNode[] = [];
  let last = 0;
  let index = 0;
  for (const match of text.matchAll(TAG)) {
    const [whole, tag, content] = match;
    const start = match.index ?? 0;
    if (start > last) parts.push(text.slice(last, start));
    const render = renderers[tag] ?? DEFAULT_RENDERERS[tag];
    parts.push(
      <React.Fragment key={`${tag}-${index++}`}>
        {render ? render(content) : content}
      </React.Fragment>
    );
    last = start + whole.length;
  }
  if (last < text.length) parts.push(text.slice(last));
  return parts;
};

interface RichTextProps {
  text: string;
  renderers?: Record<string, RichTextRenderer>;
}

const RichText = ({ text, renderers }: RichTextProps) => (
  <>{renderRichText(text, renderers)}</>
);

export default RichText;
