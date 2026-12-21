import { useEffect, useState } from "react";

export type ViewportMode = "desktop" | "mobile";

const MOBILE_QUERY = "(max-width: 1023px)";

function detectViewport(): ViewportMode {
  if (typeof window === "undefined") return "desktop";
  if (typeof window.matchMedia === "function") {
    return window.matchMedia(MOBILE_QUERY).matches ? "mobile" : "desktop";
  }
  return window.innerWidth <= 1023 ? "mobile" : "desktop";
}

export function useViewportMode(): ViewportMode {
  const [mode, setMode] = useState<ViewportMode>(detectViewport);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }
    const mq = window.matchMedia(MOBILE_QUERY);
    const update = () => setMode(mq.matches ? "mobile" : "desktop");
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  return mode;
}
