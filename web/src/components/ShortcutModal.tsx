export function ShortcutModal({
  open,
  onClose,
}: {
  open: boolean;
  onClose: () => void;
}) {
  if (!open) return null;

  const rows: Array<[string, string]> = [
    ["1 ~ 6", "탭 즉시 전환 (개요 · 기기 · 호출 · 사용량 · DB · 규칙)"],
    ["R", "상태 데이터 즉시 새로고침"],
    ["T", "화면 테마 순환 (시스템 · 라이트 · 다크)"],
    ["?", "단축키 도움말 열기/닫기"],
    ["Esc", "상세 인스펙터 또는 모달 닫기"],
  ];

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="shortcut-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-card">
        <div className="card-head mb-sm">
          <h3 id="shortcut-modal-title" className="card-title">
            키보드 단축키
          </h3>
          <button type="button" className="btn btn-sm btn-ghost" onClick={onClose}>
            닫기
          </button>
        </div>
        <div className="kv-grid">
          {rows.map(([k, desc]) => (
            <div key={k} className="kv-row">
              <div className="kv-key">
                <span className="kbd">{k}</span>
              </div>
              <div className="kv-val">{desc}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
