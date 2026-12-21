import type { ThemePreference, ThemeState } from "../hooks/useTheme";

const OPTIONS: Array<{ value: ThemePreference; label: string }> = [
  { value: "system", label: "시스템" },
  { value: "light", label: "라이트" },
  { value: "dark", label: "다크" },
];

export function ThemeSwitcher({ theme }: { theme: ThemeState }) {
  return (
    <div className="theme-switcher seg-group" role="group" aria-label="화면 테마 선택">
      {OPTIONS.map((opt) => (
        <button
          key={opt.value}
          type="button"
          className="seg-btn theme-seg-btn"
          aria-pressed={theme.preference === opt.value}
          onClick={() => theme.setPreference(opt.value)}
        >
          {opt.label}
        </button>
      ))}
    </div>
  );
}
