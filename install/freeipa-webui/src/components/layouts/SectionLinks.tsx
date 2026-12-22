import React from "react";
import { JumpLinks, JumpLinksItem } from "@patternfly/react-core";
import { useTranslation } from "src/i18n";

interface Section {
  id: string;
  label: string;
  hidden?: boolean;
}

const gap = 16;

export default function SectionLinks({
  items,
  className,
}: {
  items: Section[];
  className?: string;
}) {
  const { t } = useTranslation("self-service");
  const panel = React.useRef<HTMLDivElement>(null);
  const [active, setActive] = React.useState("");
  const visible = items.filter((item) => !item.hidden);
  const anchors = visible.map((item) => item.id).join(" ");

  React.useLayoutEffect(() => {
    const root = panel.current?.closest<HTMLElement>(
      ".pf-v6-c-drawer__content, main"
    );
    if (!root) return;
    const sections = anchors.split(" ").flatMap((id) => {
      const target = document.getElementById(id);
      return target && root.contains(target)
        ? [{ hash: "#" + id, target }]
        : [];
    });
    if (!sections.length) return;

    const nav = panel.current;
    const sidebar = nav?.closest<HTMLElement>(".pf-v6-c-sidebar__panel");
    const offset = () => {
      const toggle = nav?.querySelector<HTMLElement>(
        ".pf-v6-c-jump-links__toggle"
      );
      return gap + (toggle?.offsetHeight ? (sidebar?.offsetHeight ?? 0) : 0);
    };
    let pinned: number | undefined;
    const update = () => {
      if (pinned !== undefined && Math.abs(root.scrollTop - pinned) < 1) return;
      pinned = undefined;
      const top = root.getBoundingClientRect().top + offset() + 1;
      const atEnd =
        root.scrollTop > 0 &&
        root.scrollTop + root.clientHeight >= root.scrollHeight - 1;
      const current = atEnd
        ? sections[sections.length - 1]
        : sections
            .filter(({ target }) => target.getBoundingClientRect().top <= top)
            .pop();
      setActive((current || sections[0]).hash);
    };

    const jump = () => {
      const section = sections.find(
        ({ hash }) => hash === window.location.hash
      );
      if (!section) {
        if (!window.location.hash) root.scrollTop = 0;
        pinned = undefined;
        update();
        return;
      }
      root.scrollTop +=
        section.target.getBoundingClientRect().top -
        root.getBoundingClientRect().top -
        offset();
      // Several short sections can share the same final scroll position.
      pinned = root.scrollTop;
      setActive(section.hash);
    };
    let pending = 0;
    const onClick = (event: MouseEvent) => {
      const link =
        event.target instanceof Element ? event.target.closest("a") : null;
      if (
        !link ||
        event.button ||
        event.ctrlKey ||
        event.metaKey ||
        event.altKey ||
        event.shiftKey
      )
        return;
      event.preventDefault();
      if (window.location.hash !== link.hash)
        window.history.pushState(window.history.state, "", link.hash);
      const toggle = nav?.querySelector<HTMLButtonElement>(
        '.pf-v6-c-jump-links__toggle button[aria-expanded="true"]'
      );
      if (toggle?.offsetHeight) {
        toggle.click();
        pending = requestAnimationFrame(jump);
      } else jump();
    };
    nav?.addEventListener("click", onClick);
    root.addEventListener("scroll", update, { passive: true });
    window.addEventListener("hashchange", jump);
    window.addEventListener("resize", update);
    if (window.location.hash) jump();
    else update();
    return () => {
      if (pending) cancelAnimationFrame(pending);
      nav?.removeEventListener("click", onClick);
      root.removeEventListener("scroll", update);
      window.removeEventListener("hashchange", jump);
      window.removeEventListener("resize", update);
    };
  }, [anchors]);

  React.useLayoutEffect(() => {
    const nav = panel.current;
    const item = nav?.querySelector<HTMLElement>('[aria-current="location"]');
    if (!nav || !item) return;
    const { top, bottom } = nav.getBoundingClientRect();
    const rect = item.getBoundingClientRect();
    if (rect.top < top) nav.scrollTop += rect.top - top;
    else if (rect.bottom > bottom) nav.scrollTop += rect.bottom - bottom;
  }, [active]);

  return (
    <div className="ipa-section-links" ref={panel}>
      <JumpLinks
        isVertical
        label={t("user.jumpTo")}
        className={className}
        expandable={{ default: "expandable", md: "nonExpandable" }}
      >
        {visible.map(({ id, label }) => (
          <JumpLinksItem
            key={id}
            href={"#" + id}
            isActive={active === "#" + id}
          >
            {label}
          </JumpLinksItem>
        ))}
      </JumpLinks>
    </div>
  );
}
