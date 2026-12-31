# 개인·가족 회고의 Linux 발행 권한

macOS의 새 표준 계정은 [Mac 전용 점검과 정책](macOS.md)을 사용한다.

이 예시는 기존 일요일 회고가 **처음부터 별도 UID로 실행**될 때 사용한다. 봇 이름이나 입력이 권한을 결정하지 않는다. Linux의 sudoers가 호출 UID별로 실행 가능한 대상 계정과 명령을 제한하고, 발행 프로그램이 실제 실행 UID의 계정과 보호 설정의 출처를 대조한다. 서버는 기존 전용 키로 출처를 결정한다.

| 회고 호출 UID | 허용된 발행 UID | 표준 입력 한 줄 |
|---|---|---|
| kg-bot-personal | kg-publish-personal | YYYY-Www evaluation improvement monthly |
| kg-bot-family | kg-publish-family | YYYY-Www execution |

## 적용 전 조건

- 관리자는 두 봇이 각각 자기 호출 UID로만 시작하고 다른 봇의 실행 환경·세션·파일·호스트 자격에 접근할 수 없는지 확인한다. 공유 계정에 두 UID로 전환할 권한을 주거나 두 환경을 모두 제어할 수 있는 공통 셸·Docker 소켓을 노출하면 분리가 깨진다. 이 조건이 충족되지 않으면 설치하지 않는다.
- 네 계정은 서로 다른 UID를 사용한다. 발행 계정은 로그인 불가, 별도 그룹, 홈 0700으로 두고 발행 명령 이외의 전환 권한을 주지 않는다. 기존 그룹·sudoers·ACL에 더 넓은 권한이 없어야 한다. 호스트를 나누면 각 호스트에는 해당 출처의 규칙과 계정만 설치한다.
- 관리자가 이 버전의 패키지를 root 소유 가상환경 `/opt/knowgate`에 일반 설치한다. 편집 가능 설치를 피하고 인터프리터, 라이브러리, 모든 상위 경로와 명령을 봇과 발행 계정이 쓸 수 없게 한다. `publish-weekly`를 `/opt/knowgate/bin/publish-weekly`에 root 소유 0755로 설치한다.
- 관리자가 `knowgate-weekly.sudoers`를 `visudo -cf`로 검사한 뒤 `/etc/sudoers.d/knowgate-weekly`에 root 소유 0440으로 적용하고 전체 정책을 재검사한다. 명령 뒤의 `""`는 인자 0개를 강제한다. 실제 두 회고 실행 환경에서 각자 `sudo -n -l`과 아래 거부 항목을 확인한다. 키가 없을 때 자기 명령은 설정 오류(2), 상대 명령은 sudo 거부(1)여야 한다.
- 권한 검증과 출처별 승인을 마친 뒤에만 [기존 설정 절차](../../README.ko.md#회고-종료-시-한-번-발행하기)에 따라 각 **발행 계정**에 자기 설정만 주입한다. 서버의 기존 출처를 보존한다. 해제는 먼저 해당 sudoers 허용을 제거하고 전용 키를 폐기한다.

## 회고에서 호출

아래는 형식 예시다. 대상 일요일의 KST ISO 주차와 확인한 상태값으로 바꿔 해당 봇의 명령만 호출한다. 표준 입력은 ASCII 한 줄과 EOF로 끝낸다. 별도 예약은 없다.

```sh
printf '%s\n' '2026-W51 unmeasured unchanged not_due' | /usr/bin/sudo -n -u kg-publish-personal -- /opt/knowgate/bin/publish-weekly
```

```sh
printf '%s\n' '2026-W51 completed' | /usr/bin/sudo -n -u kg-publish-family -- /opt/knowgate/bin/publish-weekly
```

sudo 자체가 거부한 경우에도 종료 코드 1이 가능하다. CLI가 접수 미확인이라고 알린 경우에만 원래 주차와 같은 값으로 재시도한다.

## 로컬 격리 검사

저장소 루트에서 실행한다. 시험 이미지에 실제 파일이나 자격을 마운트하지 않는다. 설치용 이미지가 아니다.

```sh
docker build -f deploy/weekly/Dockerfile.test -t weekly-isolation-test .
docker run --rm --network none --tmpfs /home:mode=755 weekly-isolation-test
```

일회용 컨테이너에서 실제 UID와 sudo 정책을 사용한다. 표준 입력, 타 출처 전환, 공통 사용자, 설정 읽기·쓰기, 셸·인터프리터·root 실행, 환경 주입, 설정 출처 불일치를 검사한다. HTTP만 대체해 목적지·허용 필드·인증 헤더를 확인한다. 실제 봇의 UID 배정이나 원격 인증을 검증하지 않는다.
