# 설정 (toml)

## 주요 설정 항목 요약

| 설정 항목 | 설명 | 기본값 |
| --- | --- | --- |
| giganto_name | Giganto 서버 이름. TLS 연결 시 서버 이름으로 사용 (필수) | - |
| giganto_ingest_srv_addr | 집계 결과를 전송할 서버 주소 | - |
| giganto_publish_srv_addr | 이벤트 데이터를 받아올 서버 주소 | - |
| last_timestamp_data | 정책별 재개 위치와 쓰기 세대 저장 파일 경로 (필수) | - |

## 설정 예시

```toml
giganto_name = "giganto.example.local"
giganto_ingest_srv_addr = "10.10.10.20:38370"
giganto_publish_srv_addr = "10.10.10.20:38371"
last_timestamp_data = "/path/to/last_timestamp.json"
```

로그

crusher는 로그를 표준 출력에 씁니다. 수준은 `RUST_LOG`로 정하며 기본값은 `info`입니다. 표준 출력이나 표준 오류가
systemd 저널에 연결되어 있으면(`JOURNAL_STREAM`) 각 이벤트를 syslog 우선순위(`<3>` 오류, `<4>` 경고,
`<6>` 정보, `<7>` 디버그·트레이스)로 시작하는 한 줄로, 타임스탬프와 색상 코드 없이 쓰고, 이벤트 안의 줄바꿈은 `\n`으로
씁니다. 패닉은 오류 항목 하나로 기록합니다. 그 밖의 경우 색상 코드는 터미널에만 씁니다. `log_path`는 제거되었으며 이를 지정한
설정은 거부됩니다.

`last_timestamp_data` 파일 형식

- 파일은 정책 ID마다 최대 두 필드를 가진 객체를 저장합니다. `timestamp`는
  Data Store가 확인한 마지막 윈도의 시작 시각(Unix 나노초)으로, 정책이 이어서
  시작하는 위치입니다. `generation`은 정책의 가장 최근 스트림 요청의 쓰기
  세대(Unix 밀리초)입니다. 예:
  `{"42": {"timestamp": 1700006400000000000, "generation": 1764000000000}}`
- `timestamp`가 있는 정책은 그 윈도부터 이어서 시작하며, 그 윈도를 다시
  기록합니다. 없는 정책은 처음부터 시작합니다.
- 파일이 없으면 빈 파일을 만들고, 모든 정책이 처음부터 시작합니다.
- Crusher는 윈도가 확인될 때 `timestamp`를, 나누는 정책의 스트림을 요청할 때
  `generation`을 갱신합니다. 윈도 내내 정책의 모든 센서가 다른 고객에 속했던 윈도는
  기록하지 않으므로, 그런 윈도만 지나는 동안 `timestamp`는 마지막으로 기록한 윈도에
  머무릅니다.
- 정책을 삭제하거나, 내부 네트워크, 고객 네트워크, 사이트, 센서가 다른 고객에
  속했던 시간이 아닌 다른 항목이 바뀌어 정책이 체크포인트 없이 다시 시작하면
  `timestamp`를 지웁니다. 이 넷만 바뀌면 실행 중인 정책과 `timestamp`를 그대로
  둡니다. `generation`은 어느 경우에도 남깁니다. 그래서 같은 ID로 다시 만든 정책도
  더 큰 세대를 받습니다.
- 파일은 Crusher만 씁니다. 직접 수정하지 마십시오. 이 형식이 아닌 파일이 있으면
  Crusher가 시작하지 않습니다.
