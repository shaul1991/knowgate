# 마이그레이션 파일을 psql --single-transaction으로 적용해도 안전한지 정적으로 검사한다.
# 사용: LC_ALL=C awk -f deploy/lib/check-migration.awk 파일.sql
#
# - apply-migrations.sh는 파일마다 한 트랜잭션으로 적용하고, 실패하면 그 파일의 변경이 모두 되돌려진다고 안내한다.
#   파일 안에 COMMIT 같은 트랜잭션 제어문이 있으면 그 앞부분은 이미 커밋되어 이 전제가 깨지므로 적용 전에 막는다.
# - 문자열('…', E'…')·따옴표 식별자("…")·주석(--, /* */)·달러 인용 본문($$…$$, $tag$…$tag$)은 건너뛰고
#   최상위 SQL 문장의 첫 단어만 본다. 그래서 DO 블록·함수 본문 안의 BEGIN … END; 는 문제로 보지 않는다.
#   (본문 안의 COMMIT은 트랜잭션 블록 안에서 실행 오류가 나므로 파일 전체가 되돌려진다)
# - SQL 표준 함수 본문(CREATE FUNCTION … BEGIN ATOMIC … END)은 psql처럼 BEGIN·CASE·END 짝을 세어 한 문장으로 본다.
# - psql 메타 명령(\connect, \i 등)은 쓰지 않는다. 마이그레이션은 순수 SQL만 둔다.
# 문제가 있으면 "  줄 N: 이유 — 문장 앞부분"을 출력하고 1로 끝난다. 없으면 아무것도 출력하지 않고 0.

function add(s) {
    if (s !~ /^[ \t\r]*$/ && stmt ~ /^[ \t\r]*$/) stmt_line = NR
    stmt = stmt s
}

function report(line, reason, text) {
    gsub(/[ \t\r]+/, " ", text)
    sub(/^ /, "", text)
    sub(/ $/, "", text)
    if (length(text) > 70) text = substr(text, 1, 70) "…"
    printf "  줄 %d: %s — %s\n", line, reason, text
    bad = 1
}

# 정규화한 단어 목록(대문자, 식별자 문자 외는 공백)
function words(s, w) {
    s = toupper(s)
    gsub(/[^A-Z0-9_]+/, " ", s)
    return split(s, w, " ")
}

# CREATE [OR REPLACE] FUNCTION|PROCEDURE … BEGIN ATOMIC 본문 안이면 0보다 큰 값
function atomic_depth(   w, n, i, d) {
    n = words(stmt, w)
    if (w[1] != "CREATE") return 0
    if (!(w[2] == "FUNCTION" || w[2] == "PROCEDURE" || (w[2] == "OR" && w[3] == "REPLACE" && (w[4] == "FUNCTION" || w[4] == "PROCEDURE"))))
        return 0
    d = 0
    for (i = 1; i <= n; i++) {
        if (w[i] == "BEGIN" || w[i] == "CASE") d++
        else if (w[i] == "END") d--
    }
    return d
}

function flush(   w, n, i, reason, conc, dbsys) {
    n = words(stmt, w)
    reason = ""
    if (n > 0) {
        conc = 0; dbsys = 0
        for (i = 2; i <= n; i++) {
            if (w[i] == "CONCURRENTLY") conc = 1
            if (w[i] == "DATABASE" || w[i] == "SYSTEM") dbsys = 1
        }
        if (w[1] == "BEGIN" || w[1] == "COMMIT" || w[1] == "END" || w[1] == "ABORT" ||
            (w[1] == "START" && w[2] == "TRANSACTION") ||
            (w[1] == "ROLLBACK" && w[2] != "TO") ||
            (w[1] == "PREPARE" && w[2] == "TRANSACTION"))
            reason = "트랜잭션 제어문(파일마다 apply-migrations.sh가 한 트랜잭션으로 감싼다)"
        else if (w[1] == "VACUUM" || (w[1] == "CLUSTER" && n == 1) ||
                 ((w[1] == "CREATE" || w[1] == "DROP") && (w[2] == "DATABASE" || w[2] == "TABLESPACE" || w[2] == "SUBSCRIPTION")) ||
                 (w[1] == "ALTER" && w[2] == "SYSTEM") ||
                 (w[1] == "REINDEX" && dbsys) ||
                 ((w[1] == "CREATE" || w[1] == "DROP" || w[1] == "REINDEX" || w[1] == "ALTER") && conc))
            reason = "트랜잭션 블록 안에서 실행할 수 없는 문장"
    }
    if (reason != "") report(stmt_line, reason, stmt)
    stmt = ""
}

BEGIN {
    state = "N"    # N: 일반, BC: 블록 주석, SQ: '…', EQ: E'…', DQ: "…", DOL: 달러 인용
    stmt = ""; stmt_line = 0; bad = 0; bdepth = 0; tag = ""
}

{
    line = $0
    len = length(line)
    i = 1
    while (i <= len) {
        c = substr(line, i, 1)
        c2 = substr(line, i, 2)
        prev = (i > 1) ? substr(line, i - 1, 1) : ""
        if (state == "N") {
            if (c2 == "--") break
            if (c2 == "/*") { state = "BC"; bdepth = 1; add(" "); i += 2; continue }
            if (c == "'") {
                prev2 = (i > 2) ? substr(line, i - 2, 1) : ""
                if ((prev == "E" || prev == "e") && prev2 !~ /[A-Za-z0-9_$]/) state = "EQ"
                else state = "SQ"
                add(" STR "); i++; continue
            }
            if (c == "\"") { state = "DQ"; add(" QID "); i++; continue }
            if (c == "$" && prev !~ /[A-Za-z0-9_$]/ && match(substr(line, i), /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/)) {
                tag = substr(line, i, RLENGTH)
                state = "DOL"; add(" BODY "); i += RLENGTH; continue
            }
            if (c == "\\") {
                report(NR, "psql 메타 명령(마이그레이션은 순수 SQL만 둔다)", substr(line, i))
                break
            }
            if (c == ";") {
                if (atomic_depth() > 0) add(";")
                else flush()
                i++; continue
            }
            add(c); i++; continue
        }
        if (state == "BC") {
            if (c2 == "/*") { bdepth++; i += 2 }
            else if (c2 == "*/") { bdepth--; i += 2; if (bdepth == 0) state = "N" }
            else i++
            continue
        }
        if (state == "SQ" || state == "EQ") {
            if (state == "EQ" && c == "\\") { i += 2; continue }
            if (c == "'") {
                if (substr(line, i + 1, 1) == "'") i += 2
                else { state = "N"; i++ }
            } else i++
            continue
        }
        if (state == "DQ") {
            if (c == "\"") {
                if (substr(line, i + 1, 1) == "\"") i += 2
                else { state = "N"; i++ }
            } else i++
            continue
        }
        # DOL
        if (substr(line, i, length(tag)) == tag) { state = "N"; i += length(tag) }
        else i++
    }
    if (state == "N") add(" ")
}

END {
    if (state != "N") report(stmt_line ? stmt_line : NR, "닫히지 않은 따옴표·주석·달러 인용", stmt)
    else if (stmt !~ /^[ \t\r]*$/) flush()
    exit (bad ? 1 : 0)
}
