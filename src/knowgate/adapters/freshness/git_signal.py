from __future__ import annotations

import fnmatch

from knowgate.domain.models import DocumentRecord, GitSyncSignal


def _path_matches(changed_path: str, pattern: str) -> bool:
    norm_path = changed_path.lstrip("./")
    norm_pat = pattern.lstrip("./")
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        return norm_path == prefix or norm_path.startswith(prefix + "/")
    return fnmatch.fnmatch(norm_path, norm_pat)


class GitHashFreshnessAdapter:
    """Port 3 구현체: linked_paths glob 매칭 + Commit SHA 비교로 LLM 비용 0원 Drift 판정."""

    def match_affected_documents(
        self,
        signal: GitSyncSignal,
        documents: list[DocumentRecord],
    ) -> list[DocumentRecord]:
        affected: list[DocumentRecord] = []
        for doc in documents:
            if not doc.linked_repo or doc.linked_repo != signal.repo:
                continue
            if doc.verified_commit_sha and doc.verified_commit_sha == signal.commit_sha:
                continue
            if not doc.linked_paths:
                continue
            if any(
                _path_matches(changed, pat)
                for changed in signal.changed_paths
                for pat in doc.linked_paths
            ):
                affected.append(doc)
        return affected
