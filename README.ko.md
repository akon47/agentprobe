<p align="center"><img src="docs/icon.png" width="88" alt=""></p>
<h1 align="center">agentprobe</h1>
<p align="center">
  <b>AI 코딩 에이전트가 다른 Windows PC를 디버깅하고 테스트하게 해 줍니다.</b><br>
  실행 파일 하나면 됩니다. 테스트할 PC에는 설치도, SSH도, 계정도, 열어 둘 포트도 필요 없습니다.
</p>
<p align="center">
  <a href="https://github.com/akon47/agentprobe/releases/latest"><img src="https://img.shields.io/github/v/release/akon47/agentprobe?label=download&color=2563eb" alt="최신 릴리스"></a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-0f172a" alt="Windows 10, 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/akon47/agentprobe?color=10b981" alt="MIT 라이선스"></a>
</p>
<p align="center"><a href="README.md">English</a> · <b>한국어</b></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.ko.png">
    <img src="docs/images/dashboard-light.ko.png" width="900" alt="대시보드: 연결된 PC마다 화면, CPU, 메모리, 마지막 명령이 타일로 보임">
  </picture><br>
  <sub>대시보드 (예시 PC)</sub>
</p>

"그 PC에서만 문제가 생겨요." 그 PC에 파일 하나를 복사하고 **허용**을 클릭하면, 에이전트가 그 PC를 들여다보고, 누르고,
테스트하고, 측정할 수 있습니다. 창을 닫으면 끝입니다.

## 동작 방식

<p align="center"><img src="docs/images/how-it-works.ko.svg" width="820" alt="테스트할 PC가 개발 PC로 연결합니다. 명령이 가고 짧은 답이 돌아옵니다."></p>

| | 어디서 | 할 일 |
|:-:|---|---|
| **1** | 문제가 있는 PC | `agentprobe.exe`를 복사해 더블클릭하고 **이 PC 공유**를 고릅니다 |
| **2** | 같은 PC | 개발 PC를 스스로 찾습니다. 그 이름을 클릭해 허용합니다 |
| **3** | 개발 PC | 사람이나 에이전트가 `agentprobe ...`를 실행하면 저쪽 PC에서 돕니다 |

## 빠른 시작

**1. 개발 PC에서 처음 한 번.** [`agentprobe.exe`](https://github.com/akon47/agentprobe/releases/latest)를 계속 둘 폴더에 놓고 실행합니다.

```powershell
.\agentprobe.exe setup      # PATH에 등록하고, 이 PC의 방화벽 포트 하나를 엽니다
```

**2. 테스트할 PC에서.** 같은 exe를 실행해 **이 PC 공유**를 고르고 개발 PC를 허용합니다(표시된 키가 같은지 확인하세요).

**3. 다시 개발 PC에서.**

```powershell
agentprobe list                         # 연결된 PC
agentprobe triage                       # 그 PC에 지금 무슨 문제가 있는지
agentprobe exec 'Get-Service Spooler'   # 무엇이든 실행 (PowerShell)
```

**4. 에이전트에게 맡기기.** Claude Code, Codex, Gemini CLI, Cursor 등 셸 명령을 실행할 수 있으면 됩니다. 이렇게 붙여 넣으세요.

```text
agentprobe로 이 PC에 Windows PC 한 대가 공유되어 있어. `agentprobe guide`와 `agentprobe list`를 실행한 다음, 그 명령으로 다음 문제를 조사해 줘: ...
```

<details>
<summary><b>에이전트에 MCP로 등록하고 싶다면</b></summary>

```powershell
claude mcp add agentprobe -- "C:\tools\agentprobe.exe" mcp      # Claude Code
codex mcp add agentprobe -- "C:\tools\agentprobe.exe" mcp       # Codex
```

다른 클라이언트에는 명령 `agentprobe.exe`에 인자 `mcp` 하나로 등록합니다. 작은 도구 네 개가 있고, `run`으로 모든 명령을 쓸 수 있습니다.
</details>

<details>
<summary><b>사용자가 알려 줘서 읽고 있는 AI 에이전트라면</b></summary>

1. 이 PC에 `agentprobe`가 없으면 이 저장소의 최신 릴리스에서 `agentprobe.exe`를 받아(파일 하나, Windows x64, 설치 프로그램 없음) 경로를 지정해 실행하세요.
2. `agentprobe guide`를 실행하고 그대로 따르세요. `agentprobe list`가 작업할 수 있는 PC를 보여 줍니다.
3. 목록에 PC가 없으면, 사용자에게 같은 exe를 문제가 있는 PC에 복사해 실행하고 승인해 달라고 요청하세요.
</details>

<details>
<summary><b>PC를 찾지 못한다면</b></summary>

같은 네트워크와 대부분의 VPN에서는 스스로 찾습니다. 라우터 너머나 큰 VPN에서는 개발 PC의 주소를 직접 줍니다:
`agentprobe share 192.168.0.20`. `agentprobe share --dry-run`은 어디를 찾는지와 누가 응답하는지 보여 줍니다. [자세히](docs/reference.ko.md#설정과-pc-찾기)
</details>

## 무엇이 궁금한가요?

| 궁금한 것 | 명령 | 얻는 답 |
|---|---|---|
| 저 PC에 무슨 문제가 있지? | `triage MyApp` | 응답 없는 창, 크래시, 오류, 디스크, 네트워크와 다음에 볼 것 |
| 왜 실행이 안 되지? | `deps MyApp.exe` | 없는 DLL, x86/x64 불일치, 없는 .NET 런타임 |
| 왜 저 PC에서만? | `compare LAB-PC01 local` | OS, 드라이버, 런타임, PATH, 프로그램, 파일의 차이 |
| 왜 죽었지? | `crashes --why MyApp` | 덤프에서 읽은 예외, 스택, 거기 있던 DLL |
| 멈췄나? 무엇 때문에? | `stacks MyApp` | 스레드마다 기다리는 것, 그것을 잡은 쪽, 교착 상태 |
| 누수가 있나? | `watch start MyApp`, 나중에 `watch` | 분당 증가량과 판정 |
| 무엇이 객체를 붙들고 있지? | `heap MyApp --why Order` | 참조 사슬 (.NET) |
| 어떤 파일이나 키에서 실패하지? | `trace start MyApp`, 나중에 `trace` | 실패한 파일, 레지스트리, DNS, TCP 접근을 묶어서 |
| 화면이 어떻게 보이지? | `screenshot --window MyApp` | 창 하나, 컨트롤 하나, 또는 바뀐 부분만 |
| 눌러 볼 수 있나? | `ui click Save --window MyApp` | 누르고, 무엇이 바뀌었는지 |
| 고친 게 정말 고쳐졌나? | `run steps.txt --repeat 200` | `ok`, 또는 실패한 단계와 그 증거 |

**[모든 명령](docs/reference.ko.md#명령)** · `agentprobe help` · `agentprobe help <명령>`

## 이렇게 동작합니다

**누수를 답 하나로 알려 줍니다**

<p><img src="docs/images/leak.svg" width="760" alt="agentprobe watch가 private 메모리가 210M에서 480M으로 늘었다며 LIKELY LEAK이라고 답함"></p>

**클릭은 무엇이 바뀌었는지 답하고, 테스트 전체가 명령 하나입니다**

<p><img src="docs/images/click.svg" width="760" alt="agentprobe ui click이 열린 대화상자를 알려 주고, agentprobe run이 ok: 8 steps in 9.4s라고 답함"></p>

## 에이전트에 맞춘 설계

에이전트는 턴마다 대화 전체를 다시 싣습니다. 그래서 글자 수와 턴 수를 함께 줄였습니다.

| | |
|---|---|
| **짧은 답** | 셸 출력 한 페이지 대신 열 줄. 걸러내기는 테스트할 PC에서 합니다 |
| **결과까지 말하는 동작** | 클릭이 열린 대화상자를 함께 알려 주어 다시 볼 필요가 없습니다 |
| **반복 조회 없음** | `wait`는 창, 포트, 파일, 컨트롤이 나타날 때까지 기다리고, `watch`는 추세를 기록합니다 |
| **테스트 하나가 명령 하나** | `run steps.txt`는 모두 통과하면 한 줄로 답합니다 |
| **새로운 것만** | `read --new`, `ui --diff`, `screenshot --diff` |
| **말없이 추측하지 않음** | 잘린 것, 어림한 것, 모르는 것은 같은 줄에서 그렇다고 말합니다 |

## 내 PC에 있는 앱

방금 빌드한 앱을 시험하는 데 다른 PC가 꼭 필요하지는 않습니다. `-t local`은 이 PC입니다.

```powershell
agentprobe -t local start --exe bin\Debug\MyApp.exe
agentprobe -t local ui click Save --window MyApp
agentprobe -t local end                                # 앱을 멈추고 바꾼 설정을 되돌립니다
```

## PC가 여러 대일 때

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/console-dark.ko.png">
    <img src="docs/images/console-light.ko.png" width="900" alt="대시보드의 PC 패널. 콘솔에서 그 PC에 어떤 agentprobe 명령이든 실행">
  </picture><br>
  <sub>PC를 클릭하면 상태, 화면, 프로세스, 기록, 콘솔이 나옵니다</sub>
</p>

| 하고 싶은 일 | 명령 |
|---|---|
| 한눈에 보기 | `agentprobe dashboard` |
| 짧은 이름 붙이기 | `agentprobe name -t LAB-PC07 gpu-rig` |
| 하나, 여러 대, 전부 지정하기 | `-t gpu-rig`, `-t a,b`, `-t "LAB-*"`, `-t all` (같은 답은 한 번만 출력) |
| 같은 테스트를 여러 대에서 | `agentprobe run steps.txt --on gpu-rig,clean-vm` |

`-t`가 없는 명령이 말없이 다른 PC로 가는 일은 없습니다. 쓰던 PC가 끊기고 다른 PC만 남아 있으면 거절하고 그 이유를 알려 줍니다.

## SSH와 비교

| | SSH | agentprobe |
|---|---|---|
| 테스트할 PC 준비 | 서버 설치, 포트 열기, 계정 공유 | exe 하나 복사해서 실행 |
| 뒷정리 | 제거, 포트 닫기, 키 삭제 | 창 닫기 |
| PC 찾기 | 주소를 알아야 함 | 같은 네트워크면 자동 |
| Windows 앱 | 보이지 않음 (세션 0) | 사용자의 바탕 화면에서 실행: 보이고, 캡처되고, 눌림 |
| 그 PC 앞의 사람 | 아무것도 알 수 없음 | 배너, 실시간 명령 목록, 로그 파일 |
| 연결이 끊기면 | 명령도 죽음 | 계속 돌고, `result`로 이어받음 |

## 안전

다른 PC에 명령을 실행할 권한을 주는 도구이므로, 눈에 보이고 멈출 수 있게 만들었습니다.

| | |
|---|---|
| **사람이 허용합니다** | 테스트할 PC에 있는 사람이 직접 실행하고, 개발 PC 하나를 키로 확인해 승인합니다 |
| **늘 보입니다** | 화면에 배너가 떠 있고, 실행되는 명령이 모두 목록에 나옵니다. 원격에서 숨길 수 없습니다 |
| **멈출 수 있습니다** | 그 창에서 스페이스 바를 누르면 Enter를 누를 때까지 새 명령을 모두 거절합니다 |
| **보기만 할 수도 있습니다** | `agentprobe share --read-only`는 PC를 바꾸는 모든 명령을 거절합니다 |
| **기록이 남습니다** | 변경, 파일 전송, 화면 캡처, 입력이 그 PC의 로그 파일에 적힙니다 |
| **포트를 열지 않습니다** | 바깥으로 연결만 하고, 통신은 암호화됩니다 (ECDH P-256, AES-256-GCM) |
| **정리하고 끝납니다** | 세션이 끝나면 시작한 것을 멈추고 agentprobe가 바꾼 설정을 되돌립니다 |
| **업데이트는 서명을 확인합니다** | 올바른 서명이 없는 릴리스는 설치하지 않습니다 |

> [!IMPORTANT]
> 승인받은 개발 PC는 승인한 사용자가 할 수 있는 일을 그 PC에서 모두 할 수 있습니다. 믿을 수 있는 네트워크에서, 믿을 수 있는 PC만 승인하세요.
> [자세히](docs/reference.ko.md#안전)

## 요구 사항

| | |
|---|---|
| **Windows** | 두 PC 모두 64비트 Windows 10 (1809 이상) 또는 11. .NET 설치 불필요 |
| **네트워크** | 테스트할 PC에서 개발 PC로 직접 연결할 수 있어야 합니다 (LAN 또는 VPN). 중계 서버는 없습니다 |
| **권한** | 실행한 사람의 권한으로 돕니다. 몇몇 도구는 관리자 권한이 필요하며, `elevate`가 그 PC의 사람에게 묻습니다 |
| **할 수 없는 것** | UAC 창과 잠금 화면을 보거나 누르기 |
| **언어** | 사람이 읽는 화면은 한국어와 영어. 에이전트가 읽는 도구의 답은 늘 영어 |

## 더 보기

| | |
|---|---|
| [참고서](docs/reference.ko.md) | 모든 명령, 업데이트, 재부팅, 안전, 한계 |
| `agentprobe guide` | 에이전트가 먼저 읽을 안내 ([파일로 보기](docs/agent-guide.md), 영어) |
| `agentprobe update` | 최신 릴리스를 설치합니다. 연결된 PC는 `-t <이름>`을 붙입니다 |
| [결과를 믿을 수 있는가](docs/reference.ko.md#결과를-믿을-수-있는가) | 답이 맞는지 Windows와 비교해 확인하는 방법 |

<details>
<summary><b>직접 빌드하기</b></summary>

```powershell
dotnet build src/AgentProbe                             # .NET 10 SDK
dotnet publish src/AgentProbe -c Release -o publish     # 네이티브 exe 하나 (VS의 "C++를 사용한 데스크톱 개발" 필요)
.\tests\verify.ps1 -Session                             # 테스트. 누가 쓰고 있는 PC에서는 -SkipInput 추가
```

태그를 푸시하면 GitHub Actions가 빌드, 테스트, 서명을 거쳐 릴리스를 만듭니다. 포크에는 자기 서명 키가 필요합니다: `signing/new-update-key.ps1`
</details>

## 라이선스

[MIT](LICENSE). 대시보드에는 [Pretendard](https://github.com/orioncactus/pretendard) 글꼴이 들어 있으며 SIL Open Font License 1.1을 따릅니다 (`src/AgentProbe/Controller/fonts/OFL.txt`).
