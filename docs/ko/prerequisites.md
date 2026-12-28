# 설치 전 준비

## 호환 서버

- 프로토콜 0.74.0을 받는 첫 REview 또는 그 이후 버전. Crusher보다 먼저
  설치합니다. 그 전의 REview는 연결을 거절합니다.
- Giganto 0.46.x (0.46.0 이상, 같은 마이너 버전만 지원)

Manager와 Giganto 모두 TLS 1.3에서 X25519MLKEM768을 지원해야 합니다.
Crusher는 이 하이브리드 키 교환 그룹만 제안하며, 고전 키 교환으로 대체하지 않습니다.

## 필수 준비 사항

- `--cert`: Crusher 인증서(PEM)
- `--key`: Crusher 인증서 개인키(PEM)
- `--ca-certs`: 접속 대상 서버 검증용 CA 인증서(PEM) 목록
- Manager 서버 주소

## 로컬 설정 모드 사용 시 추가 준비

`-c` 옵션을 사용할 경우 아래 항목이 추가로 필요합니다.

- TOML 설정 파일
