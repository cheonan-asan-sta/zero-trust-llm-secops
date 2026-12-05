# Keycloak 로그아웃과 앱 세션 회수

Keycloak이 로그아웃한 세션의 서명 통지를 앱으로 보내면 그 세션의 다음 API 요청을 즉시 거절합니다. 통지에서 확인한 세션만 회수하므로 같은 계정의 다른 로그인과 다른 테넌트는 계속 사용할 수 있습니다. 요청 처리 중 권한을 다시 확인하는 API는 응답을 내보내기 전에도 회수 상태를 조회합니다.

## 연결 방법

1. 앱 실행 계정으로 전용 데이터 디렉터리에 새 회수 DB를 생성합니다. 기존 DB는 그대로 사용합니다.

   ```powershell
   python -m app.services.oidc_logout_store runtime/oidc-logout.sqlite3
   ```

2. 기존 `AUTH_MODE=oidc`, issuer, JWKS URL, API audience에 아래 설정을 추가합니다. Keycloak의 클라이언트 ID는 앱용 액세스 토큰의 `azp`와 로그아웃 통지의 `aud`에 사용됩니다. API audience에는 기존 설정을 사용합니다.

   ```dotenv
   OIDC_LOGOUT_DB_PATH=runtime/oidc-logout.sqlite3
   OIDC_LOGOUT_CLIENT_ID=secops-web
   OIDC_LOGOUT_ACCESS_LIFETIME_SECONDS=600
   ```

3. Keycloak 클라이언트의 Front-channel logout을 끄고 Backchannel logout URL에 앱의 `/auth/oidc/backchannel-logout` 주소를 등록합니다. Backchannel logout session required를 켜고 액세스 토큰에 `sid`를 포함합니다. 이 선택형 구성을 사용하는 앱은 등록한 클라이언트의 세션 토큰을 받습니다. Keycloak의 액세스 토큰 수명은 앱 설정 이하로 맞춥니다. 운영 주소는 HTTPS와 IdP 전용 네트워크 경로를 사용합니다. [Keycloak 관리자 가이드](https://www.keycloak.org/docs/latest/server_admin/#_oidc-logout)

## 검증과 보관

- 앱은 등록한 issuer와 클라이언트를 대상으로 RS256 서명, 발급 시각, 만료 시각, `jti`, `sid`, 로그아웃 이벤트를 검증합니다. 120초를 넘긴 통지는 거절합니다. 통지가 중복되면 처음 처리한 세션 기록을 유지하고 200을 반환합니다. [OIDC Back-Channel Logout 명세](https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutTokenValidation)
- DB에 발급원·클라이언트 범위와 세션·통지 ID의 해시를 보관합니다. 통지 원문과 토큰은 저장하지 않습니다. 회수 상태는 허용한 토큰 최대 수명과 통지 유효 구간을 덮도록 보존합니다. DB를 읽을 수 없으면 활성화된 OIDC 요청은 503을 반환합니다.
- 앱을 재시작하거나 여러 작업자가 같은 호스트에서 실행될 때 같은 DB 경로를 사용합니다. 오래된 DB를 덮어쓰면 최신 회수 상태가 사라질 수 있으므로 보존 중인 DB와 함께 관리합니다. IdP에서 앱까지 통지가 전달되지 않은 경우 기존 만료 및 운영자 회수 정책이 적용됩니다.

```powershell
python -m pytest -q tests/test_oidc_backchannel_logout.py tests/test_verified_session_oidc.py tests/test_dashboard_identity.py
```

## 12월 2일 로컬 검증

Keycloak 26.8.0과 앱을 전용 Docker 내부망에 띄웠습니다. 정상 토큰으로 정책을 조회하고 실제 Keycloak 로그아웃을 실행했습니다. 그 세션의 이전 토큰은 401이었고, 같은 계정의 두 번째 세션과 다른 테넌트는 200을 유지했습니다. 새 로그인도 200이었습니다. 앱을 재시작한 뒤 같은 DB에 회수 기록 1건이 남았고 기존 토큰만 계속 거절됐습니다. 11개 검증을 통과했고 전용 시험 자원을 정리했습니다. [Keycloak 연동 결과](infrastructure-results/keycloak-oidc-backchannel-20261202.json)

첫 Docker 준비 시험에서는 65초 동안 Keycloak이 열리지 않아 앱의 로그아웃 경로에 들어가지 못했습니다. 시험 기동 대기를 조정한 뒤 같은 앱 소스로 연동을 확인했습니다. OIDC·기존 권한·저장소 집중 시험은 Linux와 Windows에서 각각 132건 통과했습니다.

로컬 보호 자원 API에서도 Keycloak의 현재 세션과 실제 자원 접근 결과를 요청별로 결합해 검증했습니다. [요청 결합 방법과 접근 확인 경보 비교](extra-local-keycloak-web-access-evidence-20261202.md)
