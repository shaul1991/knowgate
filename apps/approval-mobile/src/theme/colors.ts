export interface AppPalette {
  bg: string;
  surface: string;
  surfaceMuted: string;
  border: string;
  text: string;
  muted: string;
  primary: string;
  primaryText: string;
  accent: string;
  accentText: string;
  dangerBg: string;
  dangerText: string;
  dangerBorder: string;
  okBg: string;
  okText: string;
  warnBg: string;
  warnText: string;
  browserBg: string;
  browserText: string;
  cliBg: string;
  cliText: string;
  focusBorder: string;
}

export const LIGHT_PALETTE: AppPalette = {
  bg: "#f8fafc",
  surface: "#ffffff",
  surfaceMuted: "#f1f5f9",
  border: "#e2e8f0",
  text: "#0f172a",
  muted: "#475569",
  primary: "#0f172a",
  primaryText: "#ffffff",
  accent: "#1d4ed8",
  accentText: "#ffffff",
  dangerBg: "#fef2f2",
  dangerText: "#b91c1c",
  dangerBorder: "#fca5a5",
  okBg: "#ecfdf5",
  okText: "#065f46",
  warnBg: "#fffbeb",
  warnText: "#92400e",
  browserBg: "#eff6ff",
  browserText: "#1d4ed8",
  cliBg: "#f3e8ff",
  cliText: "#6b21a8",
  focusBorder: "#2563eb",
};

export const DARK_PALETTE: AppPalette = {
  bg: "#0f172a",
  surface: "#1e293b",
  surfaceMuted: "#0b1220",
  border: "#334155",
  text: "#f8fafc",
  muted: "#94a3b8",
  primary: "#f8fafc",
  primaryText: "#0f172a",
  accent: "#3b82f6",
  accentText: "#ffffff",
  dangerBg: "#450a0a",
  dangerText: "#fecaca",
  dangerBorder: "#991b1b",
  okBg: "#064e3b",
  okText: "#a7f3d0",
  warnBg: "#451a03",
  warnText: "#fde68a",
  browserBg: "#172554",
  browserText: "#93c5fd",
  cliBg: "#3b0764",
  cliText: "#d8b4fe",
  focusBorder: "#60a5fa",
};

export function getPalette(scheme: "light" | "dark" | null | undefined): AppPalette {
  return scheme === "dark" ? DARK_PALETTE : LIGHT_PALETTE;
}
