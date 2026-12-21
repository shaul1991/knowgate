import { useEffect, useRef, useState } from "react";

export type RefreshIntervalSec = 0 | 15 | 30 | 60;

export interface AutoRefreshState {
  intervalSec: RefreshIntervalSec;
  setIntervalSec: (sec: RefreshIntervalSec) => void;
  secondsLeft: number;
  pausedByHidden: boolean;
  resetCountdown: () => void;
}

const STORAGE_KEY = "knowgate.status.refreshIntervalSec";

function readInitialInterval(): RefreshIntervalSec {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === "15" || raw === "30" || raw === "60" || raw === "0") {
      return Number(raw) as RefreshIntervalSec;
    }
  } catch {
    // ignore storage errors
  }
  return 30;
}

export function useAutoRefresh(onTick: () => void, busy: boolean): AutoRefreshState {
  const [intervalSec, setIntervalSecState] = useState<RefreshIntervalSec>(readInitialInterval);
  const [secondsLeft, setSecondsLeft] = useState<number>(intervalSec);
  const [pausedByHidden, setPausedByHidden] = useState<boolean>(
    typeof document !== "undefined" ? document.hidden : false,
  );
  const onTickRef = useRef(onTick);
  onTickRef.current = onTick;

  const setIntervalSec = (sec: RefreshIntervalSec) => {
    setIntervalSecState(sec);
    setSecondsLeft(sec);
    try {
      window.localStorage.setItem(STORAGE_KEY, String(sec));
    } catch {
      // ignore storage errors
    }
  };

  const resetCountdown = () => {
    setSecondsLeft(intervalSec);
  };

  useEffect(() => {
    const handleVisibility = () => {
      const hidden = document.hidden;
      setPausedByHidden(hidden);
    };
    document.addEventListener("visibilitychange", handleVisibility);
    return () => document.removeEventListener("visibilitychange", handleVisibility);
  }, []);

  useEffect(() => {
    setSecondsLeft(intervalSec);
    if (intervalSec === 0) return;

    const timer = window.setInterval(() => {
      if (document.hidden || busy) return;
      setSecondsLeft((prev) => {
        if (prev <= 1) {
          onTickRef.current();
          return intervalSec;
        }
        return prev - 1;
      });
    }, 1000);

    return () => window.clearInterval(timer);
  }, [intervalSec, busy]);

  return {
    intervalSec,
    setIntervalSec,
    secondsLeft,
    pausedByHidden: intervalSec > 0 && pausedByHidden,
    resetCountdown,
  };
}
