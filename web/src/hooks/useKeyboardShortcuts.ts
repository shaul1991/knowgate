import { useEffect } from "react";
import type { TabId } from "../types/status";

const TAB_ORDER: TabId[] = ["overview", "clients", "activity", "usage", "database", "rules"];
if (document.getElementById("root")?.dataset.weekly === "on") TAB_ORDER.push("weekly");

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
}

export function useKeyboardShortcuts(actions: {
  onSelectTab: (tab: TabId) => void;
  onRefresh: () => void;
  onCycleTheme: () => void;
  onToggleHelp: () => void;
  onEscape: () => void;
}) {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return;

      if (event.key === "Escape") {
        actions.onEscape();
        return;
      }

      if (isTypingTarget(event.target)) return;

      if (event.key >= "1" && event.key <= String(TAB_ORDER.length)) {
        const tab = TAB_ORDER[Number(event.key) - 1];
        if (tab) {
          event.preventDefault();
          actions.onSelectTab(tab);
        }
        return;
      }

      if (event.key === "r" || event.key === "R") {
        event.preventDefault();
        actions.onRefresh();
        return;
      }

      if (event.key === "t" || event.key === "T") {
        event.preventDefault();
        actions.onCycleTheme();
        return;
      }

      if (event.key === "?") {
        event.preventDefault();
        actions.onToggleHelp();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [actions]);
}
