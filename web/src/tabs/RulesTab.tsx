import { useCallback, useEffect, useState } from "react";
import {
  createRule,
  deleteRule,
  fetchRuleHistory,
  fetchRules,
  fetchSkillsCatalog,
  restoreRule,
  updateRule,
} from "../api/client";
import type {
  OperatingRule,
  RuleHistoryEntry,
  RulesApiResponse,
  SkillsCatalogResponse,
} from "../types/status";
import { formatDateTime, shortCommit } from "../utils/format";
import { StatusPill } from "../components/StatusPill";

const SKILL_KIND_META: Array<{ key: string; label: string; tag?: string }> = [
  { key: "all", label: "전체" },
  { key: "role", label: "역할 (role)", tag: "skill-role" },
  { key: "tool", label: "도구 (tool)", tag: "skill-tool" },
  { key: "workflow", label: "워크플로 (workflow)", tag: "skill-workflow" },
  { key: "meta", label: "메타 (meta)", tag: "skill-meta" },
  { key: "learned", label: "AI 학습 (learned)" },
  { key: "general", label: "일반 (general)" },
];

const CATALOG_KINDS = ["all", "role", "tool", "workflow", "meta"] as const;

export function RulesTab({
  refreshSeq,
  onRulesMutated,
}: {
  refreshSeq: number;
  onRulesMutated: () => void;
}) {
  const [rulesData, setRulesData] = useState<RulesApiResponse | null>(null);
  const [catalogData, setCatalogData] = useState<SkillsCatalogResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [skillFilter, setSkillFilter] = useState<string>("all");
  const [simTags, setSimTags] = useState<string>("");
  const [appliedSimTags, setAppliedSimTags] = useState<string>("");

  const [catalogOpen, setCatalogOpen] = useState<boolean>(true);
  const [catalogKind, setCatalogKind] = useState<(typeof CATALOG_KINDS)[number]>("all");

  const [historyOpen, setHistoryOpen] = useState<boolean>(false);
  const [historyEntries, setHistoryEntries] = useState<RuleHistoryEntry[]>([]);
  const [historyLoading, setHistoryLoading] = useState<boolean>(false);

  // Create / Edit form
  const [formOpen, setFormOpen] = useState<boolean>(false);
  const [editingRule, setEditingRule] = useState<OperatingRule | null>(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [category, setCategory] = useState("workflow");
  const [target, setTarget] = useState("mcp");
  const [priority, setPriority] = useState(100);
  const [ruleKey, setRuleKey] = useState("");
  const [tagsText, setTagsText] = useState("");
  const [matchMode, setMatchMode] = useState<"any" | "all">("any");
  const [formSkillKind, setFormSkillKind] = useState<string>("general");
  const [saving, setSaving] = useState(false);

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [rulesRes, catalogRes] = await Promise.all([
          fetchRules(
            {
              tags: appliedSimTags || undefined,
              skillKind: skillFilter,
            },
            signal,
          ),
          fetchSkillsCatalog(undefined, signal).catch(() => null),
        ]);
        setRulesData(rulesRes);
        setCatalogData(catalogRes);
      } catch (err: unknown) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setError(err instanceof Error ? err.message : "규칙 목록 조회 실패");
      } finally {
        setLoading(false);
      }
    },
    [appliedSimTags, skillFilter],
  );

  useEffect(() => {
    const ac = new AbortController();
    void loadData(ac.signal);
    return () => ac.abort();
  }, [loadData, refreshSeq]);

  const loadHistory = async () => {
    setHistoryLoading(true);
    try {
      const res = await fetchRuleHistory({ limit: 20 });
      setHistoryEntries(res.changes);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "변경 이력 조회 실패");
    } finally {
      setHistoryLoading(false);
    }
  };

  const resetForm = () => {
    setEditingRule(null);
    setTitle("");
    setDescription("");
    setCategory("workflow");
    setTarget("mcp");
    setPriority(100);
    setRuleKey("");
    setTagsText("");
    setMatchMode("any");
    setFormSkillKind("general");
  };

  const openCreateForm = () => {
    resetForm();
    setFormOpen(true);
  };

  const openEditForm = (rule: OperatingRule) => {
    setEditingRule(rule);
    setTitle(rule.title);
    setDescription(rule.description);
    setCategory(rule.category);
    setTarget(rule.target);
    setPriority(rule.priority);
    setRuleKey(rule.rule_key);
    setTagsText(rule.tags.join(", "));
    setMatchMode(rule.match_mode);
    setFormSkillKind(rule.skill_kind);
    setFormOpen(true);
  };

  const handleSkillKindSelect = (nextKind: string) => {
    setFormSkillKind(nextKind);
    const cleaned = tagsText
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s && !/^skill-(role|tool|workflow|meta)$/i.test(s));
    if (nextKind === "role" || nextKind === "tool" || nextKind === "workflow" || nextKind === "meta") {
      cleaned.unshift(`skill-${nextKind}`);
    }
    setTagsText(cleaned.join(", "));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    setSaving(true);
    setError(null);
    setFeedback(null);
    const parsedTags = tagsText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      if (editingRule) {
        await updateRule(editingRule.id, {
          expected_updated_at: editingRule.updated_at,
          title: title.trim(),
          description: description.trim(),
          category,
          target,
          priority: Number(priority) || 100,
          tags: parsedTags,
          match_mode: matchMode,
        });
        setFeedback(`규칙 '${title.trim()}'을 수정했습니다.`);
      } else {
        await createRule({
          title: title.trim(),
          description: description.trim(),
          category,
          target,
          enabled: true,
          priority: Number(priority) || 100,
          rule_key: ruleKey.trim() || null,
          tags: parsedTags,
          match_mode: matchMode,
        });
        setFeedback(`새 규칙 '${title.trim()}'을 등록했습니다.`);
      }
      setFormOpen(false);
      resetForm();
      await loadData();
      onRulesMutated();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "규칙 저장 실패");
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (rule: OperatingRule) => {
    setError(null);
    try {
      await updateRule(rule.id, {
        expected_updated_at: rule.updated_at,
        enabled: !rule.enabled,
      });
      await loadData();
      onRulesMutated();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "규칙 상태 변경 실패");
    }
  };

  const handleDelete = async (rule: OperatingRule) => {
    if (!window.confirm(`규칙 '${rule.title}'을 삭제할까요?`)) return;
    setError(null);
    try {
      await deleteRule(rule.id);
      setFeedback(`규칙 '${rule.title}'을 삭제했습니다.`);
      await loadData();
      onRulesMutated();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "규칙 삭제 실패");
    }
  };

  const handleRestore = async (entry: RuleHistoryEntry) => {
    const current = rulesData?.rules.find((r) => r.id === entry.rule_id);
    setError(null);
    try {
      await restoreRule(entry.rule_id, entry.id, current?.updated_at ?? null);
      setFeedback(`변경 #${entry.id} 직전 상태로 복원했습니다.`);
      await loadData();
      await loadHistory();
      onRulesMutated();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "복원 실패");
    }
  };

  const taxonomy = rulesData?.skill_taxonomy;
  const filteredCatalog = (catalogData?.skills ?? []).filter(
    (sk) => catalogKind === "all" || sk.kind === catalogKind,
  );

  return (
    <div id="panel-rules" role="tabpanel" aria-labelledby="tab-rules" className="tab-panel">
      {error && <div className="alert-banner">{error}</div>}
      {feedback && (
        <div className="instruction-banner" role="status">
          <span>{feedback}</span>
          <button
            type="button"
            className="btn btn-sm btn-ghost"
            onClick={() => setFeedback(null)}
          >
            닫기
          </button>
        </div>
      )}

      {/* Layer 1: Git Skill Catalog */}
      <section className="section-block" id="skill-catalog-section">
        <div className="section-header">
          <h2>Layer 1 · Git 스킬 카탈로그 ({catalogData?.summary.total ?? 0})</h2>
          <div className="row-actions">
            {catalogData?.summary.last_synced_at && (
              <span className="section-meta">
                동기화: {formatDateTime(catalogData.summary.last_synced_at)}
              </span>
            )}
            <button
              type="button"
              className="btn btn-sm"
              aria-expanded={catalogOpen}
              onClick={() => setCatalogOpen((prev) => !prev)}
            >
              {catalogOpen ? "접기" : "펼치기"}
            </button>
          </div>
        </div>

        {catalogOpen && (
          <>
            <div className="toolbar">
              <div className="seg-group" role="group" aria-label="스킬 카탈로그 분류">
                {CATALOG_KINDS.map((k) => (
                  <button
                    key={k}
                    type="button"
                    className="seg-btn"
                    aria-pressed={catalogKind === k}
                    onClick={() => setCatalogKind(k)}
                  >
                    {k === "all"
                      ? `전체 (${catalogData?.summary.total ?? 0})`
                      : `${k} (${catalogData?.summary.by_kind?.[k] ?? 0})`}
                  </button>
                ))}
              </div>
            </div>

            <div id="skill-catalog-list">
              {filteredCatalog.length === 0 ? (
                <div className="empty-state">동기화된 스킬 카탈로그 항목이 없습니다.</div>
              ) : (
                <div className="card-grid">
                  {filteredCatalog.map((sk) => (
                    <article key={sk.skill_name} className="surface-card">
                      <div className="card-head">
                        <h3 className="card-title mono">{sk.skill_name}</h3>
                        <span className="chip mono">{sk.kind}</span>
                      </div>
                      <div className="card-sub">{sk.description || "설명 없음"}</div>
                      <div className="card-meta-row mono">
                        <span>주기: {sk.refresh_cadence}</span>
                        {sk.source_commit && <span>{shortCommit(sk.source_commit)}</span>}
                        {sk.external && <span>external</span>}
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </section>

      {/* Layer 2: Operating Rules & Skill Taxonomy */}
      <section className="section-block">
        <div className="section-header">
          <h2>Layer 2 · Operating Rules &amp; Automation Policy</h2>
          <div className="row-actions">
            <button type="button" className="btn btn-sm btn-primary" onClick={openCreateForm}>
              + 규칙 추가
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const next = !historyOpen;
                setHistoryOpen(next);
                if (next) void loadHistory();
              }}
            >
              {historyOpen ? "이력 닫기" : "변경 이력"}
            </button>
          </div>
        </div>

        {taxonomy && (
          <div className="card-grid-dense mb-sm" id="skill-taxonomy-cards">
            {(["role", "tool", "workflow", "meta", "general"] as const).map((k) => (
              <div key={k} className="surface-card">
                <div className="section-meta">{k}</div>
                <div className="hud-value">
                  {taxonomy.by_kind?.[k]?.enabled ?? 0} / {taxonomy.by_kind?.[k]?.total ?? 0}
                </div>
                <div className="section-meta">활성 / 전체</div>
              </div>
            ))}
            <div className="surface-card">
              <div className="section-meta">AI 학습 (learned-*)</div>
              <div className="hud-value">
                {taxonomy.learned_enabled} / {taxonomy.learned_total}
              </div>
              <div className="section-meta">자동 보완 규칙</div>
            </div>
          </div>
        )}

        <div className="toolbar" id="rules-skill-filter-bar">
          <div className="seg-group" role="group" aria-label="규칙 분류 필터">
            {SKILL_KIND_META.map((item) => (
              <button
                key={item.key}
                type="button"
                className="seg-btn"
                aria-pressed={skillFilter === item.key}
                onClick={() => setSkillFilter(item.key)}
              >
                {item.label}
              </button>
            ))}
          </div>

          <form
            className="row-actions"
            onSubmit={(e) => {
              e.preventDefault();
              setAppliedSimTags(simTags.trim());
            }}
          >
            <label className="sr-only" htmlFor="sim-tags-input">
              태그 시뮬레이터
            </label>
            <input
              id="sim-tags-input"
              type="search"
              className="input"
              placeholder="태그 시뮬레이션 (예: knowgate,python)"
              value={simTags}
              onChange={(e) => setSimTags(e.target.value)}
            />
            <button type="submit" className="btn btn-sm">
              매칭 확인
            </button>
            {appliedSimTags && (
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => {
                  setSimTags("");
                  setAppliedSimTags("");
                }}
              >
                해제
              </button>
            )}
          </form>
        </div>

        {formOpen && (
          <form className="rule-form" onSubmit={handleSubmit}>
            <div className="field-group full-span">
              <label htmlFor="rule-title">제목 *</label>
              <input
                id="rule-title"
                className="input"
                required
                maxLength={160}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
            </div>

            <div className="field-group full-span">
              <label htmlFor="rule-desc">설명</label>
              <textarea
                id="rule-desc"
                className="textarea"
                maxLength={800}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>

            <div className="field-group">
              <label htmlFor="rule-skill-kind">스킬 분류</label>
              <select
                id="rule-skill-kind"
                className="select"
                value={formSkillKind}
                onChange={(e) => handleSkillKindSelect(e.target.value)}
              >
                <option value="general">일반 (general)</option>
                <option value="role">역할 (role)</option>
                <option value="tool">도구 (tool)</option>
                <option value="workflow">워크플로 (workflow)</option>
                <option value="meta">메타 (meta)</option>
              </select>
            </div>

            <div className="field-group">
              <label htmlFor="rule-category">카테고리</label>
              <select
                id="rule-category"
                className="select"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
              >
                <option value="workflow">workflow</option>
                <option value="security">security</option>
                <option value="quality">quality</option>
                <option value="ops">ops</option>
                <option value="mcp">mcp</option>
              </select>
            </div>

            <div className="field-group">
              <label htmlFor="rule-target">대상</label>
              <select
                id="rule-target"
                className="select"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
              >
                <option value="mcp">mcp</option>
                <option value="all">all</option>
                <option value="runtime">runtime</option>
              </select>
            </div>

            <div className="field-group">
              <label htmlFor="rule-priority">우선순위 (1~999)</label>
              <input
                id="rule-priority"
                type="number"
                className="input"
                min={1}
                max={999}
                value={priority}
                onChange={(e) => setPriority(Number(e.target.value))}
              />
            </div>

            <div className="field-group">
              <label htmlFor="rule-tags">태그 (쉼표 구분, 비우면 전역)</label>
              <input
                id="rule-tags"
                className="input"
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
              />
            </div>

            <div className="field-group">
              <label htmlFor="rule-match-mode">태그 매칭</label>
              <select
                id="rule-match-mode"
                className="select"
                value={matchMode}
                onChange={(e) => setMatchMode(e.target.value as "any" | "all")}
              >
                <option value="any">any (하나라도 일치)</option>
                <option value="all">all (모두 일치)</option>
              </select>
            </div>

            {!editingRule && (
              <div className="field-group full-span">
                <label htmlFor="rule-key">규칙 키 (선택)</label>
                <input
                  id="rule-key"
                  className="input mono"
                  maxLength={64}
                  placeholder="비우면 자동 생성"
                  value={ruleKey}
                  onChange={(e) => setRuleKey(e.target.value)}
                />
              </div>
            )}

            <div className="row-actions full-span">
              <button type="submit" className="btn btn-primary" disabled={saving}>
                {saving ? "저장 중..." : editingRule ? "수정 저장" : "규칙 등록"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => {
                  setFormOpen(false);
                  resetForm();
                }}
              >
                취소
              </button>
            </div>
          </form>
        )}

        {loading && !rulesData ? (
          <div className="empty-state">운영 규칙을 불러오는 중...</div>
        ) : (rulesData?.rules ?? []).length === 0 ? (
          <div className="empty-state">조건에 해당하는 운영 규칙이 없습니다.</div>
        ) : (
          <div>
            {(rulesData?.rules ?? []).map((rule) => (
              <article
                key={rule.id}
                className={`rule-card${rule.enabled ? "" : " disabled"}`}
              >
                <div className="card-head">
                  <div>
                    <h3 className="card-title">{rule.title}</h3>
                    <div className="card-meta-row mono">
                      <span>{rule.rule_key}</span>
                      <span>P{rule.priority}</span>
                      <span>{rule.category}</span>
                      <span>target:{rule.target}</span>
                      <span>kind:{rule.skill_kind}</span>
                      {rule.is_learned && <span>AI-learned</span>}
                      <span>{rule.scope_type === "global" ? "전역" : `태그(${rule.match_mode})`}</span>
                    </div>
                  </div>
                  <div className="row-actions">
                    <StatusPill
                      status={rule.enabled ? "ok" : "off"}
                      label={rule.enabled ? "ON" : "OFF"}
                    />
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => handleToggle(rule)}
                    >
                      {rule.enabled ? "끄기" : "켜기"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => openEditForm(rule)}
                    >
                      편집
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => handleDelete(rule)}
                    >
                      삭제
                    </button>
                  </div>
                </div>
                {rule.description && <div className="card-sub">{rule.description}</div>}
                {rule.tags.length > 0 && (
                  <div className="chip-list mt-xs">
                    {rule.tags.map((tag) => (
                      <button
                        key={tag}
                        type="button"
                        className="chip chip-btn mono"
                        onClick={() => {
                          setSimTags(tag);
                          setAppliedSimTags(tag);
                        }}
                      >
                        #{tag}
                      </button>
                    ))}
                  </div>
                )}
              </article>
            ))}
          </div>
        )}

        {historyOpen && (
          <div className="section-block mt-sm">
            <div className="section-header">
              <h2>최근 규칙 변경 이력</h2>
              <span className="section-meta">
                {historyLoading ? "조회 중..." : `${historyEntries.length}건`}
              </span>
            </div>
            {historyEntries.length === 0 ? (
              <div className="empty-state">기록된 변경 이력이 없습니다.</div>
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <th>#</th>
                      <th>시각</th>
                      <th>규칙 키</th>
                      <th>작업</th>
                      <th>복원</th>
                    </tr>
                  </thead>
                  <tbody>
                    {historyEntries.map((entry) => (
                      <tr key={entry.id}>
                        <td className="mono">{entry.id}</td>
                        <td className="mono">{formatDateTime(entry.occurred_at)}</td>
                        <td className="mono">{entry.rule_key}</td>
                        <td>
                          <StatusPill
                            status={
                              entry.operation === "deleted"
                                ? "fail"
                                : entry.operation === "created"
                                  ? "ok"
                                  : "configured"
                            }
                            label={entry.operation}
                          />
                        </td>
                        <td>
                          {entry.before_rule ? (
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => handleRestore(entry)}
                            >
                              직전 값 복원
                            </button>
                          ) : (
                            <span className="section-meta">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
