# FACEIT Service Internals: Network, Crypto, and TPM Attestation

> **Decompilation & Trace-Lifting Note:** Native (non-virtualized) code blocks come directly from IDA Pro / Hex-Rays. Functions marked *Devirtualized C* or *Lifted C* (`0x1470xxxxx` or `local_buf`/`g_dv_iat`) come from trace-guided concrete emulation and lifting; they may show fixed 4-register Win64 ABI artifacts (extra `a3`/`a4` args or truncated 5th–7th args), constant-folded `0`/`nullptr` outputs from stubbed APIs, or elided calls (`...`). Assembly excerpts mark skipped instructions with `...`.

---

## 1. Subsystem Layout

### 1.1 `.text` and `.grfn1` layout

All statically linked third-party libraries and FACEIT proprietary modules have been partitioned by exact end-exclusive `[start, end)` virtual address boundaries to separate real service logic from linked SDK noise:

| Virtual Address Range | Subsystem / Compilation Unit | Network / Crypto / IPC Role |
|---|---|---|
| `0x140001000..0x14010D000` | Rust `weaver-probe/0.1.1` (std, `tokio`, `mio`, `socket2`, `hyper`, `ring`) | Async socket runtime, HTTP/1.1 client, `ring` AEAD/ECC |
| `0x14010D190..0x14010D920` | NVIDIA NVAPI SDK (C/C++) | GPU hardware telemetry (NOT Rust code) |
| `0x14010DA00..0x140352000` | Rust `weaver-probe/0.1.1` (`rustls 0.23.46`, `reqwest 0.13.5`, `probing`, `gpn.rs`, `visp`) | `api.faceit.com`, `api.visp.gg`, 32 B & 64 B custom UDP probing protocols |
| `0x140352000..0x14035BA00` | Embedded TCG `tpm2-tss` (`tss2-mu` / `tss2-sys`) | Wire marshalers for TPM 2.0 attestation commands (§8.5) |
| `0x14035BA00..0x1403B7000` | FACEIT Core Service (Anti-LSP, RSA-4096, AES-128-GCM, SMBIOS/NIC, System) | `WSCSetApplicationCategory`, `GetIfTable2`, RSA/AES-GCM crypto |
| `0x1403B7000..0x1403E7200` | Google Protobuf C++ Generated Message Classes (**71 messages**) | Binary serialization for FACEIT Backend WebSocket, Local IPC, and Analytics |
| `0x1403E7200..0x1403F4000` | FACEIT Backend WebSocket Client (`wss://ac-client-ws.faceit.com/websocket`) | Persistent backend session, exponential backoff, TCG/Process/NIC handlers |
| `0x140403000..0x14040A000` | FACEIT Local IPC / Overlapped `\\.\` Device & Pipe Bridge | `CreateFileW(L"\\\\.\\...", FILE_FLAG_OVERLAPPED)`, Protobuf IPC |
| `0x140410000..0x14041F000` | Analytics HTTP/Protobuf + ICMP Traceroute + TCP/UDP PID + VISP Bridge | `analytics.faceitanalytics.com`, `IcmpSendEcho2`, `GetExtendedTcp/UdpTable` |
| `0x140426000..0x14067E000` | Qt6 Core + Qt6 Network + Qt6 WebSockets (`QWebSocket @ 0x140671D40..0x14067D900`) | `QWebSocket`, `QNetworkAccessManager`, `WinHttp` proxy, `QLocalSocket/Server` |
| `0x14067F000..0x14090F000` | OpenSSL 3.6.2 (`libcrypto` + Google Protobuf runtime `0x14085D000..0x140866000`) | `id-aes128-GCM`, ECDH, X.509/TLS crypto primitives |
| `0x14090F000..0x140924000` | FACEIT TPM 2.0 Attestation & Online EK PKI Client | Intel PTT (`ekop.intel.com`) & AMD fTPM (`ftpm.amd.com`) EK verification |
| `0x14093C000..0x140B40000` | Chilkat C++ SDK (`CkHttp`, `CkJsonObject`, `CkCert`, `CkPublicKey`, `CkBinData`, `CkXml`) | Used exclusively for TPM EK certificate HTTP fetching & RSA Modulus checks |
| `0x140B40000..0x140C7C000` | OpenSSL 3.6.2 (`libssl` — `7 Apr 2026` build) | Qt6 `QSslSocket` / `QWebSocket` TLS 1.2/1.3 backend |
| `0x142628000..0x146974000` | Griffin `.grfn1` Virtualized Code Section (`67.3 MiB`) | Virtualized bodies of all 307 FACEIT core functions |

### 1.2 Network, cryptography, and IPC overview

`faceitservice.exe` links four separate user-mode networking stacks (`Qt6Network`/`Qt6WebSockets`, Rust `reqwest`/`rustls`/`tokio`, `Chilkat CkHttp`, and raw `WS2_32`/`IPHLPAPI`), two local IPC channels (encrypted Qt6 `QLocalServer`/`QLocalSocket` named pipes and overlapped `\\.\` Protobuf handles), and two TPM 2.0 interfaces (Windows CNG `Microsoft Platform Crypto Provider` and raw `tbs.dll`).

```mermaid
flowchart TB
    subgraph R0["Ring-0 Kernel Space"]
        DRV["FACEIT.sys / FACEIT_IOMMU.sys
Kernel Integrity, IOMMU, Driver Telemetry"]
    end

    subgraph R3["Ring-3 Service: faceitservice.exe (109.96 MB)"]
        direction TB
        IPC_OVL["Overlapped \\.\ Bridge (sub_1404040F0)
CreateFileW + GetOverlappedResultEx(2000ms)"]
        IPC_PIPE["Qt6 Named-Pipe IPC
QLocalServer + AES-128-GCM seal"]
        PB["Google Protobuf C++ Layer
71 Message Schemas @ 0x1403B7000"]
        CRYPTO["Hybrid Crypto Core
RSA-4096 + ECDH, AES-128-GCM"]

        WS["Stack 1: Qt6WebSockets + OpenSSL
sub_1403E7400..0x1403F2E50, TLS + AEAD"]
        AN["Stack 1b: QNetworkAccessManager
sub_140411FD0, HTTP/1.1 only"]
        RUST["Stack 2: Rust weaver-probe/0.1.1
reqwest + rustls 0.23.46 + tokio"]
        TPM["Stack 3: TPM 2.0 CNG/TBS + Chilkat
faceit-ak key + 3-tier EK PKI"]
        HOST["Stack 4: WS2_32 + IPHLPAPI telemetry
Traceroute + TCP/UDP PID + NIC GUID"]
    end

    subgraph UI["User Session"]
        CLIENT["FACEIT Client / Game Process
CS2GameInfoReader + SCM handler"]
    end

    subgraph CLOUD["Remote Cloud & PKI Infrastructure"]
        C_WS["wss://ac-client-ws.faceit.com/websocket"]
        C_AN["analytics.faceitanalytics.com/v3/events"]
        C_WV["https://api.faceit.com/location-score/v1/*
& api.faceit-stage.com"]
        C_VP["https://api.visp.gg/v1/ingress-probes/*
& api.dev.visp.gg"]
        C_UDP["VISP 32B UDP Echo &
FACEIT 64B UDP Ping Responders"]
        C_PKI["https://ekop.intel.com/ekcertservice/
https://ftpm.amd.com/pki/aia/"]
    end

    DRV <-->|"Overlapped R/W + Protobuf"| IPC_OVL
    CLIENT <-->|"Named Pipe + Peer PID"| IPC_PIPE
    IPC_OVL --> PB
    IPC_PIPE --> PB
    PB <--> CRYPTO
    CRYPTO <--> WS
    PB --> AN
    PB <--> RUST
    PB <--> TPM
    HOST --> PB

    WS <==>|"TLS 1.2/1.3 + AES-128-GCM"| C_WS
    AN -->|"POST application/x-protobuf"| C_AN
    RUST <-->|"rustls HTTPS REST (5 Routes)"| C_WV
    RUST <-->|"rustls HTTPS ProtoJSON"| C_VP
    RUST <-->|"Custom 32B & 64B Raw UDP"| C_UDP
    TPM -->|"Chilkat HTTPS GET (EK Cert)"| C_PKI
```

---

## 2. Delay-Load Imports, Qt6 Feature Bounds, and Remote Endpoints

### 2.1 Delay-load imports and runtime API resolution

Looking only at `IMAGE_DIRECTORY_ENTRY_IMPORT` shows almost no networking, TLS, WinHTTP, TPM, or Authenticode APIs: the standard import table binds core CRT/Win32 primitives and `bcryptprimitives.dll!ProcessPrng`.

Checking `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` (`__delayLoadHelper2` thunks at `0x14067D700..0x14067EB00`, straddling the tail of Qt6 `0x14067E000` and the gap before OpenSSL `libcrypto` at `0x14067F000`) and the `307` lifted `.grfn1` routines shows two late-binding layers:
1. **Tier A — MSVC Delay-Load IAT (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`):** Defers loading `WS2_32.dll`, `IPHLPAPI.DLL`, `WINHTTP.dll`, `ncrypt.dll`, `tbs.dll`, `CRYPT32.dll`, `WINTRUST.dll`, `Secur32.dll`, `AUTHZ.dll`, `wevtapi.dll`, and `ADVAPI32.dll` until first call site invocation, keeping the static import table minimal and isolating initialization failures.
2. **Tier B — `.grfn1` Devirtualized Manual `LoadLibraryExA` + `GetProcAddress`:** Griffin-protected routines bypass even the delay-load thunks, caching module handles in `.data` globals (`WS2_32_dll_handle`, `ole32_dll_handle`, `tbs_dll_handle`, `CRYPT32_dll_handle`, `WINTRUST_dll_handle`, `wevtapi_dll_handle`, `ADVAPI32_dll_handle`) and resolving APIs dynamically — including **resolution by export ordinal** (`WS2_32.dll` ordinal `0x73 = 115` → `WSAStartup` in `sub_140413A50`).

```mermaid
flowchart LR
    PE["faceitservice.exe PE Header"] --> STD["Standard IAT
kernel32 + bcryptprimitives!ProcessPrng"]
    PE --> DLY["Delay-Load IAT
__delayLoadHelper2 @ 0x14067D700"]
    PE --> GRFN[".grfn1 Devirtualized Code
(Runtime LoadLibraryExA + GetProcAddress)"]

    DLY --> WS2["WS2_32.dll (34 APIs)
WSASocketW, WSAIoctl x31, getaddrinfo"]
    DLY --> IPH["IPHLPAPI.DLL (12 APIs)
GetIfTable2 + GetExtendedTcp/UdpTable"]
    DLY --> WHT["WINHTTP.dll (5 APIs)
WinHttpOpen, WinHttpGetProxyForUrl"]
    DLY --> TPMD["ncrypt.dll (9) + tbs.dll (6)
NCryptExportKey, Tbsip_Submit_Command"]
    DLY --> PKID["CRYPT32/WINTRUST/Secur32/AUTHZ
CryptCATAdmin*, CertGetNameStringW"]
    DLY --> WEV["wevtapi.dll (4) + ADVAPI32 (63)
EvtSubscribe, SystemFunction036"]

    GRFN --> ORD["WS2_32 Ordinal 0x73 (115)
WSAStartup(0x0202) @ 0x140413A50"]
    GRFN --> RNG["ADVAPI32!SystemFunction036
32-Byte Session RNG @ 0x14036BF70"]
    GRFN --> REG["ole32!StringFromGUID2
NIC Registry GUID @ 0x1403A1650"]
    GRFN --> TBSD["tbs.dll!Tbsi_Get_TCG_Logs
Dynamic Unlisted Export @ 0x140400320"]
```

**Complete Network, Crypto, TPM, and Telemetry Delay-Load Inventory (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`):**

| Delay-Loaded DLL | Imported Count | Critical Network / Security / Telemetry APIs | Verified Consumer Subsystem(s) |
| --- | :---: | --- | --- |
| **`WS2_32.dll`** | **34** | `WSASocketW`, `WSAConnect`, `WSAAccept`, `WSASend`, `WSASendTo`, `WSARecv`, `WSARecvFrom`, `WSAIoctl` (`31` call sites), `WSAAsyncSelect`, `WSCSetApplicationCategory`, `WSAStartup` (also ordinal `0x73`), `getaddrinfo`, `freeaddrinfo`, `getnameinfo`, `inet_ntop`, `setsockopt`, `getsockopt`, `getsockname`, `getpeername`, `select`, `bind`, `listen`, `closesocket` | Qt6Network, Rust `tokio`/`socket2`, Chilkat, Anti-LSP (`0x14035BC90`), ICMP init (`0x140413A50`) |
| **`IPHLPAPI.DLL`** | **12** | `GetIfTable2`, `FreeMibTable`, `GetAdaptersAddresses`, `GetExtendedTcpTable`, `GetExtendedUdpTable`, `IcmpCreateFile`, `IcmpSendEcho2`, `IcmpCloseHandle`, `ConvertInterfaceNameToLuidW`, `ConvertInterfaceLuidToNameW`, `ConvertInterfaceIndexToLuid`, `ConvertInterfaceLuidToIndex` | ICMPv4 Traceroute (`0x140413AE0`), TCP/UDP PID Tables (`0x14041B3E0`/`0x14041B7E0`), NIC Inventory (`0x1403A20B0`) |
| **`WINHTTP.dll`** | **5** | `WinHttpOpen`, `WinHttpCloseHandle`, `WinHttpGetDefaultProxyConfiguration`, `WinHttpGetIEProxyConfigForCurrentUser`, `WinHttpGetProxyForUrl` | Qt6 `QNetworkProxyFactory::systemProxyForQuery` (`0x140618A60`), Proxy Monitor (`0x1406162D0`) |
| **`ncrypt.dll`** | **9** | `NCryptOpenStorageProvider`, `NCryptCreatePersistedKey`, `NCryptOpenKey`, `NCryptFinalizeKey`, `NCryptExportKey`, `NCryptSetProperty`, `NCryptGetProperty`, `NCryptFreeObject`, `NCryptDeleteKey` | TPM 2.0 `Microsoft Platform Crypto Provider` & `"faceit-ak"` RSA Key (`0x1409170D0`) |
| **`tbs.dll`** | **6** | `Tbsi_Context_Create`, `Tbsip_Context_Close`, `Tbsip_Submit_Command`, `Tbsi_Get_TCG_Log_Ex`, `Tbsi_GetDeviceInfo`, `Tbsi_Physical_Presence_Command` (+ runtime `Tbsi_Get_TCG_Logs`) | Raw TPM Command Submission (`0x14035B96A`), Boot/Current TCG Event Logs (`0x140400320`, `0x14091F0C0`) |
| **`CRYPT32.dll`** | **3** | `CertAddCertificateContextToStore`, `CertGetNameStringW`, `CryptHashCertificate` (+ `CertGetCertificateChain` via Rust/WinAPI) | Certificate Issuer Extraction (`0x140396B90`), Rust `rustls-platform-verifier` Chain Validation |
| **`WINTRUST.dll`** | **9** | `WinVerifyTrust`, `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain`, `WTHelperGetProvCertFromChain`, `CryptCATAdminAcquireContext`, `CryptCATAdminAcquireContext2`, `CryptCATAdminCalcHashFromFileHandle2`, `CryptCATAdminEnumCatalogFromHash`, `CryptCATAdminReleaseContext` | Driver / Binary Authenticode Catalog Verification (`0x140397040`, GUID `DRIVER_ACTION_VERIFY`) |
| **`Secur32.dll` / `AUTHZ.dll`** | **1 / 6** | `InitSecurityInterfaceW`, `AuthzInitializeResourceManager`, `AuthzInitializeContextFromSid`, `AuthzAccessCheck` | SSPI/Schannel & Access Control Context Checks |
| **`wevtapi.dll`** | **4** | `EvtSubscribe`, `EvtRender`, `EvtCreateRenderContext`, `EvtClose` | Live Windows Event Log Streaming Telemetry (`0x14040E960`) |
| **`ADVAPI32.dll`** | **63** | `SystemFunction036` (`RtlGenRandom`), `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `SetServiceObjectSecurity`, `RegOpenKeyExW`, `RegNotifyChangeKeyValue`, `ImpersonateLoggedOnUser`, `OpenSCManagerW`, `OpenServiceW` | Session CSPRNG (`0x14036BF70`), Service SDDL (`0x14035E030`), NIC & TPM Registry Queries, Proxy Watch |

### 2.2 Linked vs. excluded Qt6 network classes

Auditing the statically linked Qt6 RTTI / QMetaObject tables proves exactly which Qt6 networking primitives are compiled into `faceitservice.exe` and which were excluded at link time:

| Qt6 Network Class | Link Status | Observed Binary Role |
| --- | :---: | --- |
| `QWebSocket` | **LINKED** | Primary bidirectional backend control channel (`wss://ac-client-ws.faceit.com/websocket`) |
| `QNetworkAccessManager` | **LINKED** | Analytics Protobuf uploader (`https://analytics.faceitanalytics.com/v3/events`) |
| `QSslConfiguration` / `QSslSocket` | **LINKED** | OpenSSL 3.6.2 TLS backend for both `QWebSocket` and `QNetworkAccessManager` |
| `QLocalServer` / `QLocalSocket` | **LINKED** | Authenticated encrypted local Windows named-pipe IPC (`0x140395B80`, `0x14036A7B0`, `0x14038F410`) |
| `QTcpSocket` / `QUdpSocket` / `QHostInfo` | **LINKED** | Underlying Qt6 transport primitives and host DNS lookup |
| `QHttp2Configuration` | Not linked | Qt6 HTTP requests use HTTP/1.1 only (no HTTP/2 framing) |
| `QDnsLookup` | Not linked | No Qt6 custom DNS TXT/SRV/A queries (`getaddrinfo` / `QHostInfo` only) |

### 2.3 Remote endpoints and protocols (12 observed)

| # | Endpoint / Protocol | Method / Transport | Network Stack & TLS | Auth / Headers / Wire Format | Source VA & `xorstr` Evidence |
|---|---|---|---|---|---|
| **1** | `wss://ac-client-ws.faceit.com/websocket` | WSS (RFC 6455) | Qt6 `QWebSocket` + OpenSSL 3.6.2 (strict cert verification) | `User-Agent: FACEIT Anti-cheat service v<ver>`; in-band `id-aes128-GCM` + RSA-4096 + Protobuf | `0x1403E7400..0x1403F2E50`, `0x1403E9200`, `xorstr 0x1403E93F0` + `0x1403FDD70` |
| **2** | `https://analytics.faceitanalytics.com/v3/events` | HTTPS `POST` | Qt6 `QNetworkAccessManager` + OpenSSL 3.6.2 | `User-Agent: FACEIT Anti-cheat service v<ver>`, `Content-Type: application/x-protobuf`, `Msg#66` (`repeated Any` + `Timestamp`) | `0x140410A90`, `0x140411130`, `0x1404118A0`, `0x140411FD0`, `xorstr 0x1404125A0` |
| **3** | `https://api.faceit.com/location-score/v1/ping-responders` | HTTPS `GET` | Rust `reqwest 0.13.5` + `rustls 0.23.46` (`ring`) | `User-Agent: weaver-probe/0.1.1`, `Accept: */*`, ALPN `http/1.1`; test env: `api.faceit-stage.com` | `0x1402D63DC`, `0x1402D5393`, `.rdata 0x1412B970B` |
| **4** | `https://api.faceit.com/location-score/v1/measurements` | HTTPS `POST` | Rust `reqwest 0.13.5` + `rustls 0.23.46` (`ring`) | `Content-Type: application/json`, CQS (`cs2_pbmm_v1`/`cs2_competitive_v2`) + `gpn.rs` GPN detection | `0x1402B8542`, `0x1402D5393`, `0x1402D63DC` |
| **5** | `https://api.visp.gg/v1/ingress-probes/catalogue` | HTTPS `GET` | Rust `reqwest` + `rustls` (dev: `api.dev.visp.gg`) | JSON probe node catalogue (`ipv4`, `udpPort`, `pop_guid`, `catalogueRevision`) | `0x14041C460`, `xorstr 0x14041C7B0`, `0x1402DBD24..0x1402DDBE1` (`sub_1402DBD24`) |
| **6** | `https://api.visp.gg/v1/ingress-probes/client-location` | HTTPS `GET` | Rust `reqwest` + `rustls` | Client geographic / ASN location query | `0x1402A8E4E..0x1402A9C04` (`sub_1402A8E4E`) |
| **7** | `https://api.visp.gg/v1/ingress-probes/results` | HTTPS `POST` | Rust `reqwest` + `rustls` | `Content-Type: application/json` (ProtoJSON: `claimedUserId`, `runId`, `packetsSent`, `uniqueReplies`, RTT/jitter) | `0x14030DF27..0x1403102A8`, `0x14041CAB0` |
| **8** | **VISP `NODE_ECHO_V1` UDP Echo** (`<ipv4>:<udpPort>`) | Raw UDP (IPv4) | Rust `tokio::net::UdpSocket` / `WSASendTo` | **32-byte binary frame:** `F0 01 01 20 00 00 00 00` + `BE64(session_id)` + `BE64(seq)` + `BE64(ts_us)` | `0x1402F245A`, `0x14028D7DB`, `0x14032DDCF`, `0x14032E7CB` |
| **9** | **FACEIT Location-Score UDP Ping** (`<responder>:<port>`) | Raw UDP (IPv4/IPv6) | Rust `tokio::net::UdpSocket` / `socket2` | **64-byte binary frame:** Req `00 04 ...` / Rsp `00 05 ...`, `+10: BE64(seq)`, `+18: BE64(nonce)` | `0x14028FFF9` |
| **10** | `https://ekop.intel.com/ekcertservice/<SHA256_B64URL>` | HTTPS `GET` | Chilkat `CkHttp::QuickGetBd` | JSON `{"certificate": "<b64url_der>"}` → `_`→`/`, `-`→`+` → DER → RSA Modulus binding check | `0x140920890`, `0x1409206B0`, `0x14091FDE0` |
| **11** | `https://ftpm.amd.com/pki/aia/<SHA256_HEX32>` | HTTPS `GET` | Chilkat `CkHttp::QuickGetBd` | Raw X.509 DER (`00 00 22 22` RSA / `00 00 44 44` ECC prefixed SHA-256 first 32 hex chars) | `0x140920890`, `0x1409202D0`, `0x14091FDE0` |
| **12** | **Dynamic ICMPv4 Traceroute** + **Host Network Inventory** | ICMPv4 / Win32 MIB | `IPHLPAPI.DLL` + `WS2_32.dll` + `WinHttp` | `IcmpSendEcho2` (`"icmp-trace-packet"`, 18 B, 3 probes/TTL, `1000 ms`), `GetExtendedTcp/UdpTable`, `GetIfTable2`, `WSCSetApplicationCategory` | `0x140413AE0`, `0x14041B3E0`, `0x14041B7E0`, `0x1403A20B0`, `0x14035BC90`, `0x1406162D0` |

---

### 2.4 Winsock `WSAIoctl` control codes

Delay-loaded `WS2_32.dll!WSAIoctl` is referenced across `31` call sites spanning Qt6Network, Rust `tokio`/`mio`/`socket2`, and FACEIT's native host-network routines. Scanning `.text` for immediate 32-bit `dwIoControlCode` operands reveals the exact kernel socket behaviors enforced by each embedded stack:

| `dwIoControlCode` | Symbolic Winsock Constant | Verified `.text` Call/Setup Sites | Stack Owner | Low-Level Network Effect |
| --- | --- | --- | --- | --- |
| `0x48000022` | `SIO_BASE_HANDLE` | `0x140030370`, `0x140153CF7`, `0x1405D19BB`, `0x1405F3158` | Rust `tokio` & Qt6Network | Unwraps layered Winsock service providers (LSPs) down to the underlying `mswsock.dll` base kernel handle |
| `0x4800001D` | `SIO_BSP_HANDLE` | `0x140145908`, `0x140166632`, `0x1405E1679`, `0x140616343` | Rust `tokio` & Qt6Network | Queries Base Service Provider socket handle prior to overlapped I/O dispatch |
| `0x98000004` | `SIO_KEEPALIVE_VALS` | `0x14013D12C` | Rust `reqwest` / `socket2` | Configures per-socket TCP keep-alive (`tcp_keepalive`: `onoff`, `keepalivetime`, `keepaliveinterval`) |
| `0x9800000C` | `SIO_UDP_CONNRESET` | `0x14064A0DA` | Qt6 `QUdpSocket` | Suppresses spurious `WSAECONNRESET` (`10054`) errors triggered by ICMP `Port Unreachable` packets |
| `0xC8000006` | `SIO_GET_EXTENSION_FUNCTION_POINTER` | `0x14064A12C`, `0x14064A190` | Qt6Network | Dynamically resolves `ConnectEx`, `AcceptEx`, and `GetAcceptExSockaddrs` from `mswsock.dll` |
| `0x48000016` | `SIO_ADDRESS_LIST_QUERY` | `0x140145A2F`, `0x14038C2A1`, `0x1404002AE`, `0x1405B62C2` | Rust, FACEIT & Qt6 | Enumerates active local IPv4/IPv6 transport bind addresses |
| `0x8004667E` | `FIONBIO` | `0x14013CF36`, `0x140250902`, `0x14064A249`, `0x14064CCEE` | Rust & Qt6 | Switches sockets into non-blocking mode for event-loop / IOCP polling |
| `0x4004667F` | `FIONREAD` | `0x14064ACE0` | Qt6Network | Queries unread receive-buffer byte count before socket buffer allocation |

---

## 3. Backend WebSocket Channel (`wss://ac-client-ws.faceit.com/websocket`)

### 3.1 Setup (`sub_1403E7400`) and connection open (`sub_1403E9200`)

The Backend WebSocket client cluster occupies `0x1403E7210..0x1403F2E50`, comprising **46 `.grfn1`-virtualized functions** plus one native exponential-backoff scheduler (`sub_1403EB820`).

- **Constructor (`0x1403E7400`):**
  1. Instantiates `QWebSocket::QWebSocket(origin="", version=VersionLatest, parent)` (`0x140673190`, allocating a `0x1E8`-byte `QWebSocketPrivate`) at `this + 0x10`.
  2. Initializes monotonic high-resolution session timing via `QueryPerformanceCounter` / `QueryPerformanceFrequency` and ensures the `\tmp` directory via `CreateDirectoryW`.
  3. Invokes **`ADVAPI32.dll!SystemFunction036`** (`RtlGenRandom`) to fill `this + 0x38` with **32 bytes (`0x20`)** of cryptographic session randomness; companion handlers `0x1403EB8E0`/`0x1403EB950` draw **2,496 bytes (`0x9C0`)**, and `0x1403EC120` draws an additional **32 bytes (`0x20`)**.
  4. Embeds two `QTimer` instances at `this + 0x180` (`384`, connect watchdog) and `this + 0x1B0` (`432`, reconnect timer), and tracks the current backoff interval (`uint32_t ms`) at `this + 0x238` (`568`).

- **Exact Connection Open Call Chain (`sub_1403E9200` — Live 2.5M-Instruction Unicorn Trace, Clean `RET`):**
  ```text
  [1] 0x1406734a0(this+0x10)         -> QWebSocket::state() == 0 (QAbstractSocket::UnconnectedState)
  [2] 0x140457300(timer)             -> QTimer::isActive() check
  [3] 0x140457f10(timer, timeout)    -> Watchdog QTimer::start()
  [4] 0x1403e93f0(stack_buf)         -> SIMD xorstr decrypt: "wss://ac-client-ws.faceit.com/websocket" (39 B)
  [5] 0x14043daa0(&qstr_url, buf)    -> QString::fromUtf8("wss://ac-client-ws.faceit.com/websocket")
  [6] 0x140477630(&qurl, &qstr_url)  -> QUrl::QUrl(const QString &)
  [7] 0x1405c0fd0(&req, &qurl)       -> QNetworkRequest::QNetworkRequest(const QUrl &)
  [8] 0x140477940(&qurl)             -> QUrl::~QUrl()
  [9] 0x1403fdd70(ua_buf)            -> SIMD xorstr decrypt: "FACEIT Anti-cheat service v" (27 B)
  [10] 0x14043f500 / 0x140439110     -> Appends service version string to build full User-Agent QString
  [11] 0x140471230(&qvar, &qstr_ua)  -> QVariant::QVariant(const QString &)
  [12] 0x1405c6310(&req, UA, &qvar)  -> QNetworkRequest::setHeader(QNetworkRequest::UserAgentHeader, qvar)
  [13] 0x140471690(&qvar)            -> QVariant::~QVariant()
  [14] 0x140673380(this+0x10, &req)  -> QWebSocket::open(const QNetworkRequest &)
  [15] 0x1405c1400(&req)             -> QNetworkRequest::~QNetworkRequest()
  ```

> **Architectural Finding:** No `Authorization`, `Cookie`, or custom `X-FACEIT-*` HTTP headers are transmitted during the HTTP/1.1 WebSocket Upgrade handshake — only `User-Agent: FACEIT Anti-cheat service v<ver>` is set. Client authentication, session key establishment, and all telemetry/command traffic occur **in-band** over binary WebSocket frames (`sendBinaryMessage`) inside the TLS tunnel.

### 3.2 `QWebSocket` API calls and TLS certificate verification

The entire Qt6 `QWebSocket` public method table (`0x140673190..0x1406734A9`) was recovered and cross-referenced in IDA Pro:

| Address | Qt6 `QWebSocket` Method | Internal Target (`QWebSocketPrivate`) | FACEIT Usage |
|---|---|---|---|
| `0x140673190` | `QWebSocket::QWebSocket(...)` | `0x140674950` (`0x1E8 B`) | `0x1403E7400` ctor |
| `0x140673210` / `0x140673240` | `QWebSocket::~QWebSocket()` | `0x140675DC0` (close `0x3E9`) | Destructor |
| `0x140673290` | `QWebSocket::abort()` | `0x1406755E0` → `0x1405D11F0` | `0x1403F0D00`, `0x1403F1250` |
| `0x1406732D0` | `QWebSocket::close(CloseCode, QString)` | `0x140675800` | Teardown path |
| `0x140673310` | `QWebSocket::error()` | `0x140675DB0` (`[d+0x158]`) | `0x1403F02B0` (`"Network error: "`) |
| `0x140673320` | `QWebSocket::errorString()` | `0x140675E30` (`[d+0x160..0x170]`) | `0x1403F02B0` error logging |
| `0x140673340` | `QWebSocket::closeReason()` | `0x140677390` | `0x1403F02B0` |
| `0x140673370` | `QWebSocket::ignoreSslErrors()` | `0x1406775F0` → `QSslSocket 0x1405F09D0` | **NEVER CALLED (`0` real callers)** |
| `0x140673380` | `QWebSocket::open(const QNetworkRequest &)` | `0x140678700` | `0x1403E9200` (primary connect) |
| `0x140673480` | `QWebSocket::ping(const QByteArray &)` | `0x140679440` | Keep-alive ping |
| `0x140673490` | `QWebSocket::sendBinaryMessage(const QByteArray &)` | `0x14067C4D0` → `0x140676E10` | Binary Protobuf transmission |
| `0x1406734A0` | `QWebSocket::state()` | `0x14067C650` (`[d+0x118]`) | `0x1403E9200`, `0x1403EB820`, `0x1403EA5F0`, `0x1403F0D00` |

**Strict TLS Verification Proof:** An apparent cross-reference to `QWebSocketPrivate::ignoreSslErrors` (`0x1406775F0`) from `0x142764A60` was audited at the raw byte level (`50 74 67 00 e6 75 67 00 ... f0 75 67 00 26 76 67 00`) and proven to be a PE exception directory **`RUNTIME_FUNCTION <rva loc_1406775F0, rva algn_140677626>`** record, not executable code. `QSslSocket::ignoreSslErrors` (`sub_1405F09D0`: `*(_BYTE *)(*(a1 + 8) + 634) = 1`) has zero FACEIT callers; OpenSSL 3.6.2 X.509 certificate validation is strictly enforced on the backend WebSocket.

```asm
; QWebSocketPrivate::close (0x140675DC0) — 1001 GoingAway (0x3E9) close frame
0x140675dc0: push    rbx
0x140675dc2: sub     rsp, 50h
0x140675dc6: cmp     qword ptr [rcx+78h], 0         ; m_pSocket != nullptr
0x140675dcb: mov     rbx, rcx
0x140675dce: jz      short near ptr byte_140675E1F
0x140675dd0: cmp     dword ptr [rcx+118h], 3        ; m_socketState == QAbstractSocket::ConnectedState (3)
0x140675dd7: jnz     short loc_140675E0E
0x140675dd9: xor     r9d, r9d
0x140675ddc: mov     dword ptr [rsp-8+arg_18], 0FFFFFFFFh
0x140675de4: lea     r8, aConnectionClos_0          ; "Connection closed"
0x140675deb: lea     rdx, [rsp-8+arg_21+7]
0x140675df0: lea     rcx, unk_14115AAD0
0x140675df7: call    loc_1404E12F0                  ; QString::fromUtf8("Connection closed")
0x140675dfc: lea     r8, [rsp-8+arg_21+7]
0x140675e01: mov     edx, 3E9h                      ; QWebSocketProtocol::CloseCodeGoingAway (1001)
0x140675e06: mov     rcx, rbx
0x140675e09: call    sub_140675800                  ; QWebSocketPrivate::close(1001, "Connection closed")
0x140675e0e: mov     rdx, [rbx+78h]
0x140675e12: mov     rcx, rbx
0x140675e15: add     rsp, 50h
0x140675e19: pop     rbx
0x140675e1a: jmp     sub_14067C140                  ; releaseSocket()
```

### 3.3 Reconnect backoff and jitter (`sub_1403EB820`)

On disconnect, `sub_1403EB820(this, bool slow_backoff)` seeds an initial jittered delay via `QRandomGenerator::global()` (`loc_1404DA4E0` → `sub_1404DA340`), then doubles on each subsequent retry up to a hard cap of **`30,000 ms` (30 s)**:

- `slow_backoff == 0`: $\text{delay}_0 = \lfloor (4000 \cdot u_{32}) / 2^{32} \rfloor + 1000 \in [1000, 4999]\text{ ms}$
- `slow_backoff != 0`: $\text{delay}_0 = \lfloor (10000 \cdot u_{32}) / 2^{32} \rfloor + 5000 \in [5000, 14999]\text{ ms}$
- Subsequent retries: $\text{delay}_{k+1} = \min(2 \cdot \text{delay}_k,\ 30000)\text{ ms}$

**Decompiled C (`sub_1403EB820`):**
```c
__int64 __fastcall sub_1403EB820(__int64 a1, char a2)
{
  __int64 result; // rax
  int v5; // eax
  __int64 v6; // rax
  unsigned int v7; // eax
  int v8; // eax

  result = sub_1406734A0(a1 + 16);                              // QWebSocket::state()
  if ( (_DWORD)result == 0 )                                    // UnconnectedState (0)
  {
    result = ((__int64 (__fastcall *)(__int64))loc_140457300)(a1 + 432); // reconnectTimer.isActive()
    if ( (_BYTE)result == 0 )
    {
      result = ((__int64 (__fastcall *)(__int64))loc_140457300)(a1 + 384); // watchdogTimer.isActive()
      if ( (_BYTE)result == 0 )
      {
        v5 = *(_DWORD *)(a1 + 568);                             // m_reconnectDelayMs
        if ( v5 != 0 )
        {
          v8 = 2 * v5;
          if ( v8 > 30000 )
            v8 = 30000;                                         // 30s ceiling
        }
        else
        {
          v6 = ((__int64 (*)(void))loc_1404DA4E0)();            // QRandomGenerator::global()
          v7 = sub_1404DA340(v6, 0, 1);                         // generate() -> uint32_t
          if ( a2 != 0 )
            v8 = ((10000 * (unsigned __int64)v7) >> 32) + 5000; // [5000..14999] ms
          else
            v8 = ((4000 * (unsigned __int64)v7) >> 32) + 1000;  // [1000..4999] ms
        }
        *(_DWORD *)(a1 + 568) = v8;
        return sub_140457F10(a1 + 432, (unsigned int)v8);       // reconnectTimer.start(v8)
      }
    }
  }
  return result;
}
```

**Raw x86-64 Disassembly (`0x1403EB820..0x1403EB8A5`):**
```asm
0x1403eb820: mov     [rsp+arg_8], rbx
0x1403eb825: push    rsi
0x1403eb826: sub     rsp, 20h
0x1403eb82a: mov     rbx, rcx
0x1403eb82d: movzx   esi, dl                    ; esi = slow_backoff
0x1403eb830: add     rcx, 10h                   ; &this->m_webSocket
0x1403eb834: call    sub_1406734A0              ; QWebSocket::state()
0x1403eb839: test    eax, eax                   ; == UnconnectedState (0)?
0x1403eb83b: jnz     loc_1403EB8D5
0x1403eb841: lea     rcx, [rbx+1B0h]            ; &this->m_reconnectTimer
...
0x1403eb84d: call    loc_140457300              ; QTimer::isActive()
0x1403eb852: test    al, al
0x1403eb854: jnz     short loc_1403EB8D0
0x1403eb856: lea     rcx, [rbx+180h]            ; &this->m_watchdogTimer
0x1403eb85d: call    loc_140457300              ; QTimer::isActive()
0x1403eb862: test    al, al
0x1403eb864: jnz     short loc_1403EB8D0
0x1403eb866: mov     eax, [rbx+238h]            ; eax = m_reconnectDelayMs
0x1403eb86c: test    eax, eax
0x1403eb86e: jnz     short loc_1403EB8B0        ; != 0 -> 2x (cap 30000)
0x1403eb870: call    loc_1404DA4E0              ; QRandomGenerator::global()
0x1403eb875: xor     edx, edx
0x1403eb877: mov     r8d, 1
0x1403eb87d: mov     rcx, rax
0x1403eb880: call    sub_1404DA340              ; uint32_t rnd
0x1403eb885: mov     ecx, eax
0x1403eb887: test    sil, sil                   ; slow_backoff?
0x1403eb88a: jz      short loc_1403EB89E
0x1403eb88c: imul    rax, rcx, 2710h            ; rnd * 10000
0x1403eb893: shr     rax, 20h                   ; >> 32
0x1403eb897: add     eax, 1388h                 ; + 5000 ms
0x1403eb89c: jmp     short loc_1403EB8BC
0x1403eb89e: imul    rax, rcx, 0FA0h            ; rnd * 4000
0x1403eb8a5: shr     rax, 20h                   ; >> 32 (followed by add eax, 3E8h ; + 1000 ms)
```

```mermaid
stateDiagram-v2
    [*] --> Init: sub_1403E7400 (QWebSocket ctor)
    Init --> Connecting: open(wss://ac-client-ws.faceit.com)
    Connecting --> TlsVerify: OpenSSL 3.6.2 strict TLS verify
    TlsVerify --> Backoff: TLS / socket error (0x1403EADF0)
    TlsVerify --> Connected: connected() -> ConnectedState(3)

    state Connected {
        [*] --> SessionKeying: RSA-4096 + ECDH key init
        SessionKeying --> ActiveTelemetry: Encrypted Protobuf frames (0x1403E7D40)
        ActiveTelemetry --> ActiveTelemetry: Enc/Dec OK (0x1403F0D00)
        ActiveTelemetry --> CryptoAbort: AEAD seal/unseal failed
    }

    CryptoAbort --> Backoff: QWebSocket.abort() (0x140673290)
    Connected --> GracefulClose: Service stop (0x1403E80B0)
    GracefulClose --> Closed: Sleep(100ms) + close(1001)
    Backoff --> Connecting: backoff 1..5s -> 2x -> 30s max
    Closed --> [*]
```

### 3.4 AEAD frame errors, close code `1001`, state sync, and error observers

Devirtualizing the remaining `.grfn1` methods in the `0x1403E7D40..0x1403F1800` cluster reveals the complete wire-level lifecycle wrapping every WebSocket frame:

1. **Outbound & Inbound AEAD Failure Abort (`sub_1403F0D00` @ `0x14701CF70` & `sub_1403F1250` @ `0x14701D790`):**
   - Plaintext error diagnostics at `.rdata 0x1423C3128` (**`"Pending message encryption failed"`**) and `.rdata 0x1423C3150` (**`"Pending message decryption failed"`**) correspond to the OpenSSL `id-aes128-GCM` framing paths in `0x1403F0D00` and `0x1403F1250`.
   - Both handlers inspect `QWebSocket::state()` (`0x1406734A0`), attempt AEAD sealing/unsealing of queued Protobuf frames, and immediately tear down the socket via `QWebSocket::abort()` (`0x140673290`) if tag authentication or encryption fails , dropping the connection without falling back to plaintext.
2. **Graceful `1001 GoingAway` Teardown (`sub_1403E80B0` @ `0x147019410`, orig `0x1403E80B0`):**
   - Sleeps `100 ms` (`Sleep(0x64)`), checks the session flag at `*(byte*)(ctx + 337)`, writes RFC 6455 close code `1001` (`QWebSocketProtocol::CloseCodeGoingAway`) to `*(dword*)(ctx + 344)`, allocates a close-reason buffer, and resolves the virtual dispatch slot at `[*(ctx + 456) + 0x60]` (the lifted trace terminates before the indirect call target).
3. **Worker-Thread Synchronization (`sub_1403E7D40` @ `0x1470192E0` & `sub_1403E8DB0` @ `0x147019CE0`):**
   - Uses Win32 `WaitOnAddress` (`0xFFFFFFFF` infinite timeout) on an 8-byte synchronization/futex state word (`*v5 = 3`) to coordinate worker threads around WebSocket task state.
4. **Error Telemetry Observers (`sub_1403EADF0` @ `0x14701A490` & `sub_1403EBA20` @ `0x14701BAE0`):**
   - Capture `QAbstractSocket::SocketError` (`.rdata 0x1423C3108`) and `QWebSocket::errorString()` (`0x140673320`), formatting diagnostic strings into UTF-16 buffers for service logs and reconnect telemetry.

**Devirtualized C (`sub_1403E80B0` @ `0x147019410` — `100 ms` Drain + RFC 6455 Code `1001`):**
```c
__int64 __fastcall sub_1403E80B0(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  __int64 v6;          // rbx (WebSocket session controller)
  unsigned __int64 v7; // r8
  unsigned __int64 v8; // rax
  _DWORD dst[130];

  imp_Sleep(0x64u);                                   // 100 ms outbound drain window
  if ( *(_BYTE *)(*(_QWORD *)(a1 + 24) + 337LL) != 0 )
    return *(_QWORD *)(**(_QWORD **)(*(_QWORD *)(a1 + 24) + 120LL) + 104LL);

  v6 = *(_QWORD *)(a1 + 24);
  *(_DWORD *)(v6 + 344) = 1001;                       // QWebSocketProtocol::CloseCodeGoingAway
  sub_147000000(dst, 0x18u);
  --**(_DWORD **)(v6 + 352);                          // decrement refcount on prior close reason
  v8 = imp_HeapAlloc((unsigned __int64)hHeap, 0, v7); // v7 size elided in lifted snippet
  *(_QWORD *)v8 = 1;
  v8 += 23LL;
  *(_QWORD *)(v8 - 15) = 4194286;
  dst[0] = 0;
  *(_WORD *)(v8 & 0xFFFFFFFFFFFFFFF8uLL) = -5885;
  LOBYTE(dst[0]) = 0;
  return *(_QWORD *)(**(_QWORD **)(v6 + 456) + 96LL); // resolves vtable slot (trace ends before indirect call)
}
```

**Devirtualized C (`sub_1403E7D40` @ `0x1470192E0` — `WaitOnAddress` State Barrier):**
```c
__int64 __fastcall sub_1403E7D40(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  __int64 v4;
  _QWORD *v5;
  _BYTE v15[128], v16[384], dst[536];

  v15[0] = 0;
  *(_QWORD *)a1 = &off_1423C3230; // WS task vtable
  *(_BYTE *)(a1 + 184) = 1;
  if ( *(_QWORD *)(*(_QWORD *)(a1 + 536) + 8LL) != 0 )
  {
    // Note: v4 = 21769 is a trace-emulator loop-budget artifact (WaitOnAddress stub returned
    // immediately without blocking; v16 compare value is elided/uninitialized in the lift).
    v4 = 21769;
    v5 = *(_QWORD **)(*(_QWORD *)(a1 + 536) + 8LL);
    *v5 = 3; // futex / wait state word
    do
    {
      imp_WaitOnAddress((unsigned __int64)v5, (unsigned __int64)v16, 8u, 0xFFFFFFFF);
      *v5 = 3;
      --v4;
    }
    while ( v4 != 0 );
    return 3;
  }
  ...
```

### 3.5 Message handlers and session flow

| Function VA | Role | Verified API / Library Calls |
|---|---|---|
| `0x1403E7400` | Backend WebSocket Constructor | `QWebSocket::QWebSocket` (`0x140673190`), `QueryPerformanceCounter`, `CreateDirectoryW("\tmp")`, `SystemFunction036(this+0x38, 0x20)` |
| `0x1403E9200` | Connection Opener (`open`) | `QWebSocket::state`, `xorstr 0x1403E93F0` (`wss://ac-client-ws.faceit.com/websocket`), `QNetworkRequest::setHeader(UA)`, `QWebSocket::open` |
| `0x1403EB820` | Reconnect Backoff | `QWebSocket::state`, `QTimer::isActive/start`, `QRandomGenerator` (`1-5s`/`5-15s` → `2x` → `30s`) |
| `0x1403EB8E0` / `0x1403EB950` | Large CSPRNG Session Buffer | `ADVAPI32.dll!SystemFunction036(buf, 0x9C0)` (`2,496`-byte random block) |
| `0x1403EC120` | 256-bit Session Key / Nonce | `ADVAPI32.dll!SystemFunction036(buf, 0x20)` (`32` bytes) |
| `0x1403E8290`, `0x1403E8750`, `0x1403EA5F0`, `0x1403EAF00` | NIC Interface Inventory Senders | `IPHLPAPI.DLL!GetIfTable2` + `FreeMibTable` + Protobuf serialization (`0x1403D3EB0`, `0x140862010`) |
| `0x1403EF5A0` | TPM/TCG & VBS Runtime Attestation | `Tbsi_Get_TCG_Log_Ex(0 & 2)`, `Tbsi_Get_TCG_Logs`, `GetRuntimeAttestationReport` |
| `0x1403EF8A0` | Live Process List Collector | `CreateToolhelp32Snapshot`, `Process32FirstW`, `Process32NextW`, `SystemFunction036` |
| `0x1403F02B0` | Network Error Reporter | `"Network error: "` + `QWebSocket::error()` (`0x140673310`) + `closeReason()` (`0x140673340`) |
| `0x1403F0D00` / `0x1403F1250` | Binary Frame Crypto & Abort | `QWebSocket::state`, `QWebSocket::abort` (`0x140673290`), OpenSSL `id-aes128-GCM` |

---

```mermaid
sequenceDiagram
    participant SVC as faceitservice.exe (Qt6 QWebSocket)
    participant CRYPTO as Crypto Engine (RSA/ECDH/AES-GCM)
    participant WS_SRV as wss://ac-client-ws.faceit.com

    SVC->>WS_SRV: TLS 1.2/1.3 ClientHello (strict CA verify)
    WS_SRV-->>SVC: ServerHello + Certificate + 101 Switching
    SVC->>CRYPTO: Init RSA-4096 + ECDH keys (0x140374D40)
    SVC->>CRYPTO: Seal Protobuf frame (id-aes128-GCM, 0x1403F0D00)
    alt Encryption OK
        SVC->>WS_SRV: Binary frame (AEAD ciphertext + GCM tag)
    else Pending message encryption failed (0x1423C3128)
        SVC->>WS_SRV: QWebSocket::abort() (0x140673290)
    end

    WS_SRV-->>SVC: Server attestation / policy challenge frame
    SVC->>CRYPTO: Unseal & verify GCM tag (0x1403F1250)
    alt Decryption OK
        SVC->>SVC: Dispatch: SMBIOS/NIC/TCP-UDP/TPM/trace
        SVC->>WS_SRV: Encrypted Protobuf response frame
    else Pending message decryption failed (0x1423C3150)
        SVC->>WS_SRV: QWebSocket::abort() (0x140673290)
    end

    Note over SVC,WS_SRV: Service shutdown / clean disconnect (0x1403E80B0)
    SVC->>WS_SRV: Sleep(100 ms) drain -> close frame 1001 GoingAway
```

---

### 3.6 Outbound opcodes (`0x21`, `0x29`, `0x39`), 256 KiB chunked uploads, and topic lookup

Cross-referencing `sub_140862010` with the outbound WebSocket frame dispatcher **`j_sub_1403E8DB0`** (`0x1403E8DB0` → `.devirt 0x147019CE0`) exposes the exact four-argument calling convention used to transmit typed Protobuf payloads over `wss://ac-client-ws.faceit.com/websocket`:

```c
void __fastcall sub_1403E8DB0(
    FaceitWsClient    *ws_client,       // rcx: active WebSocket session instance
    const std::string *serialized_pb,   // rdx: output of sub_140862010 (0x140862010)
    uint32_t           wire_opcode,     // r8d: 32-bit protocol message type / opcode
    uint32_t           correlation_id   // r9d: request sequence ID, or 0xFFFFFFFF (-1) for unsolicited push
);
```

```mermaid
flowchart LR
    subgraph PRODUCERS["Verified Outbound Telemetry Producers"]
        OP21["sub_1403877A0 / 0x1403888E0
Msg#01, opcode 0x21, event 0x84"]
        OP29["sub_14037C480 / 0x1403850E0
Msg#10, opcode 0x29, 256 KiB chunks"]
        OP39["sub_1403F00B0
Msg#23, opcode 0x39, ready flag +355"]
        Q63["Msg#63 Task Queue Envelope
RB-tree topic router 0x1403F43D0"]
    end

    SER["sub_140862010"]
    DISP["sub_1403E8DB0
(this, payload, opcode, 0xFFFFFFFF)"]
    AEAD["sub_1403F0D00
id-aes128-GCM seal, SRWLock arenas"]
    WIRE["wss://ac-client-ws.faceit.com/websocket
Binary WebSocket Frame"]

    OP21 -->|"Msg#01 + Opcode 0x21 (33)"| SER
    OP29 -->|"Msg#10 + Opcode 0x29 (41)"| SER
    OP39 -->|"Msg#23 + Opcode 0x39 (57)"| SER
    Q63 -->|"Msg#63 Envelope"| SER
    SER --> DISP --> AEAD --> WIRE
```

**Verified Outbound Opcode Handlers & Wire Semantics:**

| Wire Opcode | Decimal / ASCII | Protobuf Schema | Producer Function | Verified Behavioral & Wire Mechanics |
| :---: | :---: | --- | --- | --- |
| **`0x21`** | `33` (`'!'`) | **`Msg#01`** (`11` fields, `0x1423C16B0`) | `sub_1403877A0` (`0x1403877A0`, send block `0x1403888E0..0x1403889AC`) | Loops across `2` notification channels (`rbx = 0..1`), atomically clearing dirty flags via `xchg al, [rsi + rbx + 0x110]`; sets status field `= 0x84` (`132`), serializes `Msg#01`, and pushes with `correlation_id = 0xFFFFFFFF`. (`Msg#01` is also populated by EventLog/diagnostic routines `0x14040E0C0`, `0x14040E270`, and `0x14040E3C0`.) |
| **`0x29`** | `41` (`')'`) | **`Msg#10`** (`12` fields, `0x1423C1A10`) | `sub_14037C480` (`0x14037C480`, loop `0x1403850E0..0x1403851C8`) | **Chunked Binary Stream Uploader:** Splits large diagnostic/capture buffers into exact **`256 KiB` (`0x40000 = 262,144` B)** slices (`cmova r9d, edx` where `edx = 0x40000`), assigns each slice into `Msg#10`, and transmits sequential `opcode = 0x29` frames (`remaining -= 0x40000`, `offset += 0x40000`) until `offset >= total_size`. |
| **`0x39`** | `57` (`'9'`) | **`Msg#23`** (`3` fields: `f1:varint, f2:str, f3:str`, `0x1423C1EF0`) | `sub_1403F00B0` | Checks session-ready byte `*(uint8_t *)(this + 355) != 0`, queries context `*(*(this + 1216) + 136)` via `0x140370970`, populates both string fields (`f2`, `f3`) of `Msg#23`, and sends with `opcode = 0x39`, `correlation_id = 0xFFFFFFFF`. |

**Raw x86-64 Disassembly — 256 KiB (`0x40000` B / `262,144` B) Chunked Binary Uploader (`0x140385138..0x1403851BC`, Opcode `0x29`):**
```asm
0x140385138: mov     edx, 40000h                             ; max_chunk_bytes = 262,144 (256 KiB)
0x14038513D: mov     r9d, r15d                               ; r9d = remaining_bytes
0x140385140: cmp     r15d, edx
0x140385143: cmova   r9d, edx                                ; chunk_len = min(remaining_bytes, 256 KiB)
0x140385147: mov     [rsp+20h], rcx                          ; source_ptr + current_offset
0x14038514C: xor     edx, edx
0x14038514E: lea     rcx, [rbp+80h]                          ; &msg10.chunk_payload
0x140385155: call    loc_14038B2D0                           ; assign 256 KiB slice into Msg#10
0x14038515A: mov     rax, [rbp+0D8h]
0x140385161: mov     rax, [rax+0F8h]
0x140385168: mov     rdi, [rax+50h]                          ; rdi = FaceitWsClient*
0x14038516C: lea     rdx, [rbp+0F0h]                         ; &serialized_out
0x140385173: lea     rcx, [rbp+70h]                          ; &msg10 (off_1423C1A10)
0x140385177: call    sub_140862010  ; 0x140862010
...
0x14038518A: mov     r9d, 0FFFFFFFFh                         ; correlation_id = -1 (unsolicited stream)
0x140385190: mov     r8d, 29h                                ; wire_opcode = 0x29 (41)
0x140385196: mov     rdx, rax                                ; serialized Msg#10 bytes
0x140385199: mov     rcx, rdi                                ; FaceitWsClient*
0x14038519C: call    j_sub_1403E8DB0        ; enqueue encrypted WebSocket frame
0x1403851A1: add     r15d, 0FFFC0000h                        ; remaining_bytes -= 0x40000 (256 KiB)
0x1403851A8: lea     rcx, [rbp+70h]
0x1403851AC: call    loc_1403D17D0                           ; Msg#10::~Msg#10()
0x1403851B1: mov     edx, 40000h
0x1403851B6: add     r12d, edx                               ; current_offset += 0x40000
0x1403851B9: cmp     r12d, r13d                              ; while (current_offset < total_bytes)
0x1403851BC: jnb     short loc_1403851C8
```

**Decompiled C (`sub_1403F00B0` — Opcode `0x39` Construction & Dispatch):**
```c
void __fastcall sub_1403F00B0(unsigned __int64 wsClient)
{
  _QWORD msg23[2];
  __int64 *field1;
  _QWORD field2[3], tmpStr[3];
  _BYTE ctxBuf[120], sub1[24], sub2[64];
  unsigned __int64 tmpCap;

  if ( *(_BYTE *)(wsClient + 355) != 0 ) // session active & authenticated
  {
    ((void (__fastcall *)(_QWORD, _BYTE *))loc_140370970)(
        *(_QWORD *)(*(_QWORD *)(wsClient + 1216) + 136LL), ctxBuf);
    if ( sub2[48] != 0 )
    {
      msg23[0]  = &off_1423C1EF0;
      msg23[1]  = 0;
      field1    = &qword_14252D420;
      field2[0] = &qword_14252D420;
      field2[1] = 1;

      // Populate Msg#23 string fields (f2, f3 of 3-field schema), serialize, and transmit with opcode 0x39 (57)
      __int64 s1 = ((__int64 (__fastcall *)(_BYTE *, _QWORD *))loc_140443160)(sub2, tmpStr);
      ((void (__fastcall *)(__int64 **, _QWORD, __int64, _QWORD))loc_14085DA50)(&field1, 0, s1, 0);
      ...
      __int64 s2 = ((__int64 (__fastcall *)(_BYTE *, _QWORD *))loc_140443160)(sub1, tmpStr);
      ((void (__fastcall *)(_QWORD *, _QWORD, __int64, _QWORD))loc_14085DA50)(field2, 0, s2, 0);
      ...
      unsigned __int64 wireBytes = sub_140862010(msg23, tmpStr);
      j_sub_1403E8DB0(wsClient, wireBytes, 0x39u, 0xFFFFFFFF);
      ((void (__fastcall *)(_QWORD *))loc_1403CF2D0)(msg23);
    }
    ((void (__fastcall *)(_BYTE *))loc_140370400)(ctxBuf);
  }
}
```

**Additional WebSocket Framing & Liveness Mechanics:**
- **No Client-Initiated RFC 6455 `PING` Timer (`sub_140673480`):** Cross-references across `.text`, `.dvrdata`, and `.devirt` show zero callers to `QWebSocket::ping` (`sub_140673480`). Connection liveness relies on server-driven WebSocket traffic (with automatic Qt6 `PONG` responses inside `QWebSocketPrivate`) and kernel-level TCP keep-alives.
- **OpenSSL `OPENSSL_ia32cap` & Multi-Megabyte AEAD Stream Arenas (`0x14701D790` / `0x14037B020`):** During AEAD stream setup, the devirtualized framing core queries `GetEnvironmentVariableW(L"OPENSSL_ia32cap", &word_14252B5A0, 0x100)` to configure AES-NI/AVX-512 hardware acceleration and allocates **`16 MiB` (`0x1000000` B)** and **`4 MiB` (`0x400000` B)** 8-byte-aligned heap buffers guarded by `SRWLOCK`s and standard CRT `EncodePointer`-style pointer encoding.
- **String-Keyed Red-Black Tree Topic Router (`sub_1403F43D0`):** Immediately adjacent to `Msg#63` queue management (`0x1403F3860`), `sub_1403F43D0` performs binary-tree lexicographical lookup (`memcmp` over SSO/heap `std::string` keys at node `+0x20`, sentinel byte `node[25]`) to dispatch named service/WebSocket topics to registered handler objects.

---

## 4. Application-Layer Cryptography and `xorstr` Strings

```mermaid
flowchart LR
    subgraph KEYING["Asymmetric & Key Derivation Layer"]
        RSA["Embedded 4096-bit RSA PEM
sub_140374D40, 801 B xorstr"]
        ECDH["OpenSSL 3.6.2 ECDH
ecdh_plain_derive (0x1407BC030)"]
        RNG["ADVAPI32!SystemFunction036
32B session CSPRNG @ 0x14036BF70"]
    end

    subgraph AEAD["Symmetric Authenticated Encryption"]
        GCM["OpenSSL 3.6.2 id-aes128-GCM
seal/unseal 0x1403F0D00/0x1403F1250"]
    end

    subgraph OBF["Compile-Time & State Obfuscation"]
        XSTR["AVX2 / SSE2 SIMD xorstr
Stack-Decrypted Endpoints, Headers, Paths"]
        PTR["CRT Pointer Encoding
EncodePointer (cookie-derived)"]
    end

    RSA -->|"RSA key encapsulation"| GCM
    ECDH -->|"Shared Secret Derivation"| GCM
    RNG -->|"32B key/nonce entropy"| GCM
    GCM -->|"Sealed Binary Frames"| WS_OUT["FACEIT Backend WebSocket (0x1403E7400)
& Encrypted Named-Pipe IPC"]
    XSTR -.->|"Runtime Decryption"| WS_OUT
    PTR -.->|"Protected Global Singleton"| RNG
```

### 4.1 4096-bit RSA public key (`sub_140374D40`) and OpenSSL `id-aes128-GCM`

Layered beneath TLS transport security is a dedicated **application-layer hybrid encryption architecture**:
1. **Embedded 4096-bit RSA Public Key (`sub_140374D40` / `sub_140374F10`):** The `801`-byte (`800` chars + NUL) PEM-encoded 4096-bit RSA public key is never stored in plaintext in `.rdata`; it is decrypted on demand via `sub_140374D40(dst, src)` using a 4-lane SSE2 vectorized path when `dword_142518190 >= 2` and a scalar fallback otherwise.
2. **Symmetric AEAD (`id-aes128-GCM`):** Devirtualization output confirms that **`0x140363210`**, **`0x1403644C0`**, **`0x14036C9B0`**, **`0x1403756D0`**, **`0x140375930`**, **`0x140375E50`**, **`0x1403F0D00`**, and **`0x1403F1250`** all initialize OpenSSL 3.6.2 **`"id-aes128-GCM"`** (paired with `OPENSSL_ia32cap` capability checks).
3. **ECDH Derivation:** FACEIT core (`0x1403BD6FB`) directly invokes OpenSSL 3.6.2 `ecdh_plain_derive` (`sub_1407BC030`, `providers\implementations\exchange\ecdh_exch.c`).
4. **CSPRNG Source:** `0x14036BF70`, `0x1403E7400`, `0x1403EB8E0`, `0x1403EC120`, and `0x1403EF8A0` dynamically resolve `ADVAPI32.dll!SystemFunction036` (`RtlGenRandom`).

**Decompiled C (`sub_140374D40` — 801-Byte RSA-4096 Key SIMD Decryptor):**
```c
char __fastcall sub_140374D40(unsigned __int64 a1, unsigned __int64 a2)
{
  signed int v2 = 0;
  if ( dword_142518190 < 2 )                                    // SSE4/AVX CPU feature gate
    goto LABEL_7;                                               // Fall back to scalar byte loop
  __m128i si128 = _mm_load_si128((const __m128i *)&xmmword_1423C7C80); // {0, 1, 2, 3} lane offsets
  if ( a1 <= a2 + 800 && a1 + 800 >= a2 )                       // dst/src overlap guard
    goto LABEL_7;
  unsigned __int64 v5 = a1 + 4;
  __m128i v6 = _mm_load_si128((const __m128i *)&xmmword_1423C8AA0); // Barrett division multiplier (mod M)
  __m128i v7 = _mm_load_si128((const __m128i *)&xmmword_1423C7D00); // Modulus M vector
  unsigned __int64 v8 = a2 - a1;
  __m128  v9 = (__m128)_mm_load_si128((const __m128i *)&xmmword_1423C7D60); // 0x000000FF mask
  unsigned int v10 = _mm_load_si128(xmmword_1423C8FE0).m128i_u32[0]; // Constant offset K (4-byte broadcast)
  do
  {
    unsigned int v11 = v2 + 4;
    v5 += 8LL;
    __m128i v12 = _mm_add_epi32(_mm_shuffle_epi32(_mm_cvtsi32_si128(v2), 0), si128);
    v2 += 8;
    // Compute (i % M) = i - ((mulhi(i, magic) >> 4) * M)
    __m128i v13 = _mm_srai_epi32(
            (__m128i)_mm_shuffle_ps(
                       (__m128)_mm_mul_epi32(_mm_unpacklo_epi32(v12, v12), v6),
                       (__m128)_mm_mul_epi32(_mm_unpackhi_epi32(v12, v12), v6),
                       221),
            4u);
    __m128i v14 = (__m128i)_mm_and_ps(
                     (__m128)_mm_sub_epi32(v12, _mm_mullo_epi32(_mm_add_epi32(_mm_srli_epi32(v13, 0x1Fu), v13), v7)),
                     v9);
    __m128i v15 = _mm_packus_epi16(v14, v14);
    *(_DWORD *)(v5 - 12) = _mm_cvtsi128_si32(
        (__m128i)_mm_xor_ps(
            (__m128)_mm_add_epi8(_mm_packus_epi16(v15, v15), _mm_cvtsi32_si128(v10)),
            (__m128)_mm_cvtsi32_si128(*(_DWORD *)(v8 + v5 - 12))));
    // ... next 4 bytes (v11..v11+3) decrypted identically (800 bytes + NUL = 801 bytes total)
  } while ( v2 < 800 );
}
```

### 4.2 `ADVAPI32!SystemFunction036` RNG and CRT pointer encoding (`sub_14036BF70`)

In addition to the standard-IAT `bcryptprimitives.dll!ProcessPrng` import used by OpenSSL 3.6.2 and Rust `ring`, the lifted initializer (`sub_14036BF70` @ `0x147004940`, original `0x14036BF70`) dynamically resolves `ADVAPI32.dll!SystemFunction036` (`RtlGenRandom`) to populate a **32-byte (`0x20`) cryptographic random buffer at `this + 84`** (used for local session/pipe keying and nonce material), followed by standard CRT FLS/critical-section and `EncodePointer` (`__crt_fast_encode_pointer`) initialization.

> **Lifter Artifact Note:** The constant `0x112233445566LL` and rotation `26` (`64 - (0x112233445566 & 0x3F) = 64 - 38 = 26`) in the lifted snippet below are **not** a hardcoded FACEIT obfuscation key — they are the emulator's synthetic security cookie constant-folded into standard CRT pointer encoding (yielding `0` for `EncodePointer(NULL)`). Likewise, `a3`/`a4` passed to `imp_SystemFunction036` are 4-register ABI artifacts (`RtlGenRandom` takes 2 parameters), and the matching `LeaveCriticalSection(&CriticalSection)` is elided in the lifted excerpt.

**Devirtualized C (`sub_14036BF70` @ `0x147004940`):**
```c
__int64 __fastcall sub_14036BF70(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  unsigned int LastError, v5;

  if ( qword_14252D518 != 0 )
    return *(_QWORD *)(qword_14252D518 + 32);

  qword_14252D518 = (__int64)&off_142508268;
  dword_14250825C = 1;
  ADVAPI32_dll_handle = imp_LoadLibraryExA((unsigned __int64)"ADVAPI32.dll", 0, 0);
  SystemFunction036 = (BOOLEAN (__stdcall *)(PVOID, ULONG))imp_GetProcAddress(
      ADVAPI32_dll_handle, (unsigned __int64)"SystemFunction036");

  // Fill 32-byte (256-bit) ephemeral key/nonce slot at context + 84 (a3, a4 = lifted ABI artifacts)
  imp_SystemFunction036(a1 + 84, 0x20u, a3, a4);

  LastError = imp_GetLastError();
  v5 = imp_GetLastError();
  imp_FlsSetValue(dwFlsIndex, 0xFFFFFFFFFFFFFFFFuLL);
  imp_SetLastError(v5);
  imp_SetLastError(LastError);

  imp_InitializeCriticalSection((unsigned __int64)&CriticalSection);
  imp_EnterCriticalSection((unsigned __int64)&CriticalSection);
  imp_EnterCriticalSection((unsigned __int64)&unk_142532DE8);
  qword_142532D50 = 0x112233445566LL; // CRT EncodePointer(NULL) folded with emulator cookie
  imp_LeaveCriticalSection((unsigned __int64)&unk_142532DE8);
  return __ROL8__(qword_142532D50 ^ 0x112233445566LL, 26); // CRT DecodePointer -> NULL
}
```

### 4.3 Decrypted network, telemetry, and IPC strings

Because MSVC COMDAT-folds individual 16-byte `xmmword` ciphertext chunks inside `.rdata`, every critical `xorstr` decryptor was executed live inside its calling `.grfn1` frame under Unicorn to capture the full decrypted plaintext strings:

| `xorstr` VA | Caller VA(s) | Length | Complete Decrypted Plaintext (Verified) |
|---|---|---|---|
| `0x1403E93F0` | `0x1403E9200` | `39 B` (`40`) | `wss://ac-client-ws.faceit.com/websocket` |
| `0x1403FDD70` | `0x1403E9200`, `0x140411FD0` | `27 B` (`28`) | `FACEIT Anti-cheat service v` |
| `0x1404125A0` | `0x140410A90`, `0x140411130`, `0x1404118A0`, `0x140411FD0` | `47 B` (`48`) | `https://analytics.faceitanalytics.com/v3/events` |
| `0x140412920` | `0x140411FD0` | `22 B` (`23`) | `application/x-protobuf` (paired with `Content-Type` header name) |
| `0x140410F70` | `0x140410A90` | `60 B` (`61`) | `type.googleapis.com/faceit.ac_client.tracking.fps.v1.FpsData` |
| `0x1404116E0` | `0x140411130` | `70 B` (`71`) | `type.googleapis.com/faceit.ac_client.tracking.traceroute.v1.TraceEvent` |
| `0x140411E20` | `0x1404118A0` | `71 B` (`72`) | `type.googleapis.com/faceit.ac_client.tracking.hardware.v1.HardwareEvent` |
| `0x14041C7B0` | `0x14041C460` | `19 B` (`20`) | `https://api.visp.gg` |
| `0x14041CD50` | `0x14041CAB0` | `48 B` (`49`) | `type=%1 run=%2 status=%3 started=%4 completed=%5` |
| `0x140374D40` | `0x140374F10` / crypto init | `800 B` (`801`) | 4096-bit RSA PEM Public Key (`-----BEGIN PUBLIC KEY-----...`) |
| `0x140413AE0` (inline) | `0x140413AE0` | `17 B (18)` / `24 B (25)` | `icmp-trace-packet` and `Failed to resolve host: ` |
| `0x1403F02B0` (inline) | `0x1403F02B0` | `15 B` (`16`) | `Network error: ` |

---

## 5. Analytics HTTP/Protobuf Endpoint (`analytics.faceitanalytics.com/v3/events`)

### 5.1 Request headers and upload path (`sub_140411FD0`)

Three distinct event emitters (`0x140410A90` FPS, `0x140411130` Traceroute, `0x1404118A0` Hardware) stamp each event with a UUID (`CoCreateGuid`) and UTC timestamp (`GetSystemTimeAsFileTime` → `Msg#65`), wrap them as `google.protobuf.Any` elements inside `Msg#66` (`TrackingEventsBatch`), and dispatch the serialized wire payload through **`sub_140411FD0`**:

```http
POST /v3/events HTTP/1.1
Host: analytics.faceitanalytics.com
User-Agent: FACEIT Anti-cheat service v<service_version>
Content-Type: application/x-protobuf
Content-Length: <serialized_Msg66_bytes>

<protobuf_wire_bytes_of_Msg66>
```

**Verified Qt6 Header Construction Call Sequence (`0x140411FD0`):**
- `0x1404125a0()` → `"https://analytics.faceitanalytics.com/v3/events"`
- `0x14043daa0()` → `QString::fromUtf8` → `0x140477630()` → `QUrl` → `0x1405c0fd0()` → `QNetworkRequest(QUrl)`
- `0x1403fdd70()` → `"FACEIT Anti-cheat service v"` → `0x140471230()` `QVariant` → **`0x1405c6310()` (`QNetworkRequest::setHeader(UserAgentHeader, qvar)`)**
- `0x140429890("application/x-protobuf")` & `0x140429890("Content-Type")` → **`0x1405c63e0()` (`QNetworkRequest::setRawHeader("Content-Type", "application/x-protobuf")`)**

**Decompiled C (`sub_1405C63E0` — `QNetworkRequest::setRawHeader`):**
```c
__int64 __fastcall sub_1405C63E0(__int64 a1, __int64 a2, __int64 a3)
{
  __int64 result = sub_1405C15F0();                             // detach()
  __int64 v6 = *(_QWORD *)(a2 + 16);                            // headerName.size()
  __int64 v7 = result + 8;
  if ( v6 != 0 )
  {
    volatile signed __int32 *v8 = *(volatile signed __int32 **)a2; // QArrayData*
    __int64 v9 = *(_QWORD *)(a2 + 8);                           // headerName.constData()
    void *v10 = *(void **)(a3 + 16);                            // headerValue.size()
    void *v11 = *(void **)(a3 + 8);                             // headerValue.constData()
    // ... d->headers.setRawHeader(name, value)
  }
}
```

```mermaid
flowchart TB
    subgraph HTTP["HTTP/1.1 POST Transport (sub_140411FD0)"]
        URL["POST analytics.faceitanalytics.com/v3/events
Content-Type: application/x-protobuf"]
    end

    subgraph BATCH["Analytics Protobuf Envelope (Msg#65..Msg#70)"]
        M66["Msg#66: TrackingEventsBatch
repeated Any + Timestamp (Msg#65)"]
        M65["Msg#65: google.protobuf.Timestamp
f1: int64 seconds | f2: int32 nanos"]
    end

    subgraph PAYLOADS["Typed Any Payloads (type.googleapis.com/...)"]
        M67["Msg#67: TraceEvent -> Msg#68: TraceHop
faceit.ac_client.tracking.traceroute.v1"]
        M69["Msg#69: HardwareEvent
faceit.ac_client.tracking.hardware.v1"]
        M70["Msg#70: FpsData
faceit.ac_client.tracking.fps.v1"]
    end

    subgraph FAMILIES["All 71 Protobuf C++ Families"]
        F_WS["Backend WebSocket & Attestation
(Msg#01..#45, Msg#56..#64)"]
        F_IPC["Kernel Driver & Local IPC
(Msg#46..#55)"]
    end

    M67 --> M68
    M67 --> M65
    M69 --> M65
    M70 --> M65
    M67 -->|"google.protobuf.Any"| M66
    M69 -->|"google.protobuf.Any"| M66
    M70 -->|"google.protobuf.Any"| M66
    M65 --> M66
    M66 -->|"POST application/x-protobuf"| URL
    F_WS -.->|"Shared Protobuf Runtime"| M66
    F_IPC -.->|"Shared Protobuf Runtime & 2 GB Guard"| M66
```

### 5.2 Analytics Protobuf schemas (`Msg#65..Msg#70`)

#### (a) `Msg#66` — `TrackingEventsBatch` (`vt=0x1423C2F10`, `_InternalSerialize = sub_1403E3CF0`)
```c
__int64 __fastcall sub_1403E3CF0(__int64 a1, _BYTE *a2, _QWORD *a3)
{
  unsigned int v4 = 0;
  unsigned int v5 = *(_DWORD *)(a1 + 24);                       // events_.size()
  if ( v5 != 0 )
  {
    do
    {
      if ( (unsigned __int64)a2 >= *a3 )
        a2 = (_BYTE *)((__int64 (__fastcall *)(_QWORD *, _BYTE *))loc_14085F250)(a3, a2);
      __int64 v8 = *(_QWORD *)(*(_QWORD *)(a1 + 32) + 8LL * (int)v4 + 8); // events_[v4] (google.protobuf.Any)
      *a2 = 10;                                                 // Field 1, wire type 2 (LEN): (1<<3)|2 = 0x0A
      unsigned int v9 = *(_DWORD *)(v8 + 32);                   // cached byte size
      a2[1] = v9;
      a2 = (v9 >= 0x80) ? (_BYTE *)sub_14085F8D0() : (a2 + 2);
      // Inline Any.type_url (Field 1, UTF-8 verified string)
      _QWORD *v10 = (_QWORD *)(*(_QWORD *)(v8 + 16) & 0xFFFFFFFFFFFFFFFEuLL);
      __int64 v11 = v10[2];
      if ( v11 != 0 )
      {
        if ( v10[3] > 0xFu ) v10 = (_QWORD *)*v10;
        ((void (__fastcall *)(_QWORD *, __int64, __int64, const char *))loc_140862FB0)(v10, v11, 1, &byte_1423C0D18);
        a2 = (_BYTE *)sub_1403B7A30(a3, 1, *(_QWORD *)(v8 + 16) & 0xFFFFFFFFFFFFFFFEuLL, a2);
      }
      // Inline Any.value (Field 2, raw serialized inner message bytes)
      unsigned __int64 v12 = *(_QWORD *)(v8 + 24) & 0xFFFFFFFFFFFFFFFEuLL;
      if ( *(_QWORD *)(v12 + 16) != 0 )
        a2 = (_BYTE *)sub_1403B7A30(a3, 2, v12, a2);
      ++v4;
    } while ( v4 < v5 );
  }
  // Field 2 (tag 0x12): Msg#65 (google.protobuf.Timestamp @ loc_1403CF0C0)
}
```

#### (b) `Msg#67` — `faceit.ac_client.tracking.traceroute.v1.TraceEvent` (`vt=0x1423C2F70`, `sub_1403E4EF0`)
```c
__int64 __fastcall sub_1403E4EF0(__int64 a1, _BYTE *a2, _QWORD *a3)
{
  _QWORD *v5 = (_QWORD *)(*(_QWORD *)(a1 + 48) & 0xFFFFFFFFFFFFFFFEuLL); // Field 1: string event_id (UUID)
  if ( v5[2] != 0 )
  {
    if ( v5[3] > 0xFu ) v5 = (_QWORD *)*v5;
    ((void (__fastcall *)(_QWORD *, __int64, __int64, const char *))loc_140862FB0)(v5, v5[2], 1, &byte_1423C0D18);
    a2 = (_BYTE *)sub_1403B7A30(a3, 1, *(_QWORD *)(a1 + 48) & 0xFFFFFFFFFFFFFFFEuLL, a2);
  }
  if ( (__int64 (***)[6])a1 != &off_14251E0D0 && *(_QWORD *)(a1 + 80) != 0 )
  {
    __int64 v9 = *(_QWORD *)(a1 + 80);                          // Field 2 (tag 18 = 0x12): Msg#65 Timestamp
    *a2 = 18;
    unsigned int v10 = *(_DWORD *)(v9 + 28);
    a2[1] = v10;
    __int64 v11 = (v10 >= 0x80) ? sub_14085F8D0() : (__int64)(a2 + 2);
    a2 = (_BYTE *)((__int64 (__fastcall *)(__int64, __int64, _QWORD *))loc_1403CF0C0)(v9, v11, a3);
  }
  // Field 11: string (a1+56) | Field 12: string target_host | Field 13: repeated Msg#68 TraceHop | Field 14: string
}
```

#### (c) `Msg#68` — `TraceHop` (`vt=0x1423C2FD0`, `sub_1403E4620` — Packed Varint RTT Array)
```c
__int64 __fastcall sub_1403E4620(__int64 a1, _BYTE *j, _QWORD *a3)
{
  // Field 1: string hop_ip (UTF-8 verified)
  _QWORD *v6 = (_QWORD *)(*(_QWORD *)(a1 + 40) & 0xFFFFFFFFFFFFFFFEuLL);
  if ( v6[2] != 0 )
  {
    if ( v6[3] > 0xFu ) v6 = (_QWORD *)*v6;
    ((void (__fastcall *)(_QWORD *, __int64, __int64, const char *))loc_140862FB0)(v6, v6[2], 1, &byte_1423C0D18);
    j = (_BYTE *)sub_1403B7A30(a3, 1, *(_QWORD *)(a1 + 40) & 0xFFFFFFFFFFFFFFFEuLL, j);
  }
  // Field 2 (tag 18 = 0x12): packed repeated int32 rtt_ms (3 ICMP probe timings per TTL hop)
  int v8 = *(_DWORD *)(a1 + 32);                                // cached packed byte size
  if ( v8 > 0 )
  {
    *j = 18;                                                    // (2 << 3) | 2 = packed length-delimited
    _BYTE *i;
    for ( i = j + 1; (unsigned int)v8 >= 0x80; ++i )
    {
      *i = (char)v8 | 0x80;
      v8 = (unsigned int)v8 >> 7;
    }
    *i = v8;
    j = i + 1;
    const char *v11 = __crt_win32_buffer_debug_info::file_name((__crt_win32_buffer_debug_info *)(a1 + 16));
    const char *v12 = &v11[4 * (int)sub_14085E6F0(a1 + 16)];    // int32 array end
    do
    {
      unsigned __int64 v14 = *(int *)v11;                       // varint32/64 encoding
      v11 += 4;
      // ... emit varint bytes
    } while ( v11 != v12 );
  }
}
```

#### (d) `Msg#69` (`HardwareEvent`, `sub_1403E5E20`) & `Msg#70` (`FpsData`, `sub_1403E69F0`)
```c
// Msg#70 (FpsData — sub_1403E69F0): tag 97 = (12<<3)|1 (double), tag 105 = (13<<3)|1 (double)
_BYTE *__fastcall sub_1403E69F0(__int64 a1, _BYTE *a2, _QWORD *a3)
{
  // Field 1: string event_id (a1+16)
  // Field 2 (tag 18): Msg#65 Timestamp (a1+32 -> loc_1403CF0C0)
  // Field 11: string game/context (a1+24)
  if ( *(_QWORD *)(a1 + 40) != 0 )
  {
    if ( (unsigned __int64)a2 >= *a3 )
      a2 = (_BYTE *)((__int64 (__fastcall *)(_QWORD *, _BYTE *))loc_14085F250)(a3, a2);
    *a2 = 97;                                                   // Field 12, wire type 1 (64-bit IEEE-754 double)
    *(_QWORD *)(a2 + 1) = *(_QWORD *)(a1 + 40);
    a2 += 9;
  }
  if ( *(_QWORD *)(a1 + 48) != 0 )
  {
    if ( (unsigned __int64)a2 >= *a3 )
      a2 = (_BYTE *)((__int64 (__fastcall *)(_QWORD *, _BYTE *))loc_14085F250)(a3, a2);
    *a2 = 105;                                                  // Field 13, wire type 1 (64-bit IEEE-754 double)
    *(_QWORD *)(a2 + 1) = *(_QWORD *)(a1 + 48);
    a2 += 9;
  }
  return a2;
}
```

**Reconstructed `proto3` Analytics Schema:**
```protobuf
syntax = "proto3";
package faceit.ac_client.tracking;

message Timestamp { int64 seconds = 1; int32 nanos = 2; } // Msg#65 (0x1423C2EB0)
message Any       { string type_url = 1; bytes value = 2; }

message TrackingEventsBatch {                              // Msg#66 (0x1423C2F10)
  repeated Any events = 1;
  Timestamp sent_at   = 2;
}

// type.googleapis.com/faceit.ac_client.tracking.traceroute.v1.TraceEvent
message TraceEvent {                                       // Msg#67 (0x1423C2F70)
  string            event_id    = 1;
  Timestamp         timestamp   = 2;
  string            field_11    = 11;
  string            target_host = 12;
  repeated TraceHop hops        = 13;                      // Msg#68 (0x1423C2FD0)
  string            field_14    = 14;
}
message TraceHop {
  string         hop_ip = 1;
  repeated int32 rtt_ms = 2 [packed = true];
}

// type.googleapis.com/faceit.ac_client.tracking.hardware.v1.HardwareEvent
message HardwareEvent {                                    // Msg#69 (0x1423C3030)
  string    event_id  = 1;
  Timestamp timestamp = 2;
  string    field_11  = 11;
  string    field_12  = 12;
  string    field_13  = 13;
  string    field_14  = 14;
  string    field_15  = 15;
  string    field_16  = 16;
  fixed32   field_17  = 17;                                // float / uint32
}

// type.googleapis.com/faceit.ac_client.tracking.fps.v1.FpsData
message FpsData {                                          // Msg#70 (0x1423C3090)
  string    event_id  = 1;
  Timestamp timestamp = 2;
  string    field_11  = 11;
  double    metric_12 = 12;                                // wire tag 0x61 (fixed64/double)
  double    metric_13 = 13;                                // wire tag 0x69 (fixed64/double)
}
```

---

## 6. Protobuf C++ Message Schemas (71 Classes, `0x1403B7000..0x1403E7200`)

### 6.1 Vtable layout and message families

Every compiled Google Protobuf C++ message class in `faceitservice.exe` shares the standard MSVC vtable structure (`0x1423C1650..0x1423C3090`, paired with `71` default instances in `.data` `0x14251CD30..0x142520000`):
- `slot[3]`: `Clear()`
- `slot[5]`: `MessageLite::CheckTypeAndMergeFrom` (`0x140861D80` — invariant signature matching all 71/71 message classes)
- `slot[7]`: `ByteSizeLong()`
- `slot[9]`: `_InternalParse()`
- `slot[10]`: `_InternalSerialize()`

Key message families:
- **Core Hardware / Session / System Inventory (`Msg#00` `33 fields`, `Msg#40` `17 fields`, `Msg#51` `23 fields`, `Msg#56` `26 fields`, `Msg#57` `25 fields`):** `Msg#00` (`ser=0x1403C3AC0`, `3,618` bytes) embeds `Msg#18`, `Msg#25`, `Msg#36`, and `Msg#45`; `Msg#40` (`ser=0x1403BC200`) embeds `Msg#57` (`25 fields`), `Msg#41`, and `Msg#46`.
- **Timestamp & Utility Types (`Msg#11` & `Msg#65`):** Both COMDAT-share `_InternalSerialize` (`0x1403CF0C0`, `f1:varint`, `f2:varint` — `google.protobuf.Timestamp`).
- **Analytics Tracking Family (`Msg#65..Msg#70`):** Wire-decoded in Section 5 (`TrackingEventsBatch`, `TraceEvent`, `TraceHop`, `HardwareEvent`, and `FpsData`).

### 6.2 All 71 Protobuf message schemas

| ID | Vtable VA | `_InternalSerialize` VA (Size) | Fields | Wire Types and Embedded Submessage References |
|---|---|---|---|---|
| `Msg#00` | `0x1423C1650` | `0x1403C3AC0` (`0xE22`) | 33 | `f3..f6:str`, `f7:msg`, `f8..f14:str`, `f18:str`, `f19:msg`, +19 fields → `Msg#18, Msg#25, Msg#36, Msg#45` |
| `Msg#01` | `0x1423C16B0` | `0x1403CE5A0` (`0x4D4`) | 11 | `f1:varint`, `f2..f4:str`, `f5..f10:varint`, `f11:msg` → `Msg#10` |
| `Msg#02` | `0x1423C1710` | `0x1403CAF50` (`0x6FD`) | 14 | `f1..f5:str`, `f6:msg`, `f7..f9:varint`, `f10..f14:bytes/msg` |
| `Msg#03` | `0x1423C1770` | `0x1403C95D0` (`0x28A`) | 5 | `f2:varint`, `f3:varint`, `f4:str`, `f6:varint`, `f7:str` |
| `Msg#04` | `0x1423C17D0` | `0x1403C7780` (`0x1A2`) | 3 | `f9:str`, `f12:bytes/msg`, `f13:bytes/msg` → `Msg#48` |
| `Msg#05` | `0x1423C1830` | `0x1403BA190` (`0x0B8`) | 1 | `f1:str` (COMDAT-folded with `Msg#61`) |
| `Msg#06` | `0x1423C1890` | `0x1403CCAA0` (`0x0F5`) | 1 | `f2:msg` → `Msg#33` |
| `Msg#07` | `0x1423C18F0` | `0x1403CC630` (`0x0F5`) | 1 | `f1:msg` → `Msg#33` |
| `Msg#08` | `0x1423C1950` | `0x1403C1690` (`0x0DE`) | 1 | `f1:str` (COMDAT-folded with `Msg#24`) |
| `Msg#09` | `0x1423C19B0` | `0x1403CD100` (`0x34A`) | 8 | `f3..f7:varint`, `f8..f10:str` |
| `Msg#10` | `0x1423C1A10` | `0x1403D1F40` (`0x424`) | 12 | `f1..f5:str`, `f6:varint`, `f7:str`, `f8..f9:varint`, `f10:str`, `f11..f12:varint` |
| `Msg#11` | `0x1423C1A70` | `0x1403CF0C0` (`0x163`) | 2 | `f1:varint`, `f2:varint` (`Timestamp` / COMDAT `Msg#65`) |
| `Msg#12` | `0x1423C1AD0` | `0x1403D07C0` (`0x324`) | 9 | `f1..f2:str`, `f3:varint`, `f4:str`, `f5..f6:varint`, `f7..f8:str`, `f9:varint` |
| `Msg#13` | `0x1423C1B30` | `0x1403BFC60` (`0x07B`) | 0 | Empty message (`Empty` / ACK, COMDAT `Msg#42`) |
| `Msg#14` | `0x1423C1B90` | `0x1403C6080` (`0x4F6`) | 12 | `f1..f4:varint`, `f5..f7:str`, `f8:varint`, `f10:str`, `f12..f14:varint` |
| `Msg#15` | `0x1423C1BF0` | `0x1403CDA10` (`0x1D2`) | 4 | `f1:str`, `f2..f4:varint` |
| `Msg#16` | `0x1423C1C50` | `0x1403C8EA0` (`0x0FC`) | 1 | `f2:varint` |
| `Msg#17` | `0x1423C1CB0` | `0x1403C8420` (`0x412`) | 10 | `f2:varint`, `f3:str`, `f4,f6,f7:varint`, `f8..f10:str`, `f11..f12:varint` |
| `Msg#18` | `0x1423C1D10` | `0x1403C1370` (`0x16E`) | 3 | `f1:str`, `f2:str`, `f3:str` |
| `Msg#19` | `0x1423C1D70` | `0x1403BF850` (`0x126`) | 2 | `f1:str`, `f2:str` |
| `Msg#20` | `0x1423C1DD0` | `0x1403BECF0` (`0x148`) | 3 | `f2:str`, `f3:str`, `f4:str` |
| `Msg#21` | `0x1423C1E30` | `0x1403BF2A0` (`0x0F5`) | 1 | `f1:msg` → `Msg#20` |
| `Msg#22` | `0x1423C1E90` | `0x1403BFF50` (`0x0F5`) | 1 | `f1:varint` |
| `Msg#23` | `0x1423C1EF0` | `0x1403BB2D0` (`0x185`) | 3 | `f1:varint`, `f2:str`, `f3:str` (COMDAT `Msg#41`) |
| `Msg#24` | `0x1423C1F50` | `0x1403C1690` (`0x0DE`) | 1 | `f1:str` (COMDAT `Msg#08`) |
| `Msg#25` | `0x1423C1FB0` | `0x1403C0D50` (`0x1D2`) | 4 | `f1:str`, `f2:str`, `f4:str`, `f5:varint` |
| `Msg#26` | `0x1423C2010` | `0x1403BA890` (`0x1C7`) | 2 | `f1:bytes/msg`, `f2:bytes/msg` |
| `Msg#27` | `0x1423C2070` | `0x1403BE420` (`0x2C6`) | 6 | `f1:varint`, `f3:str`, `f9:str`, `f10:varint`, `f11..f12:msg` → `Msg#28` |
| `Msg#28` | `0x1423C20D0` | `0x1403BD970` (`0x2E1`) | 4 | `f1..f4:msg` → `Msg#44` |
| `Msg#29` | `0x1423C2130` | `0x1403BA520` (`0x0F7`) | 1 | `f1:varint` |
| `Msg#30` | `0x1423C2190` | `0x1403B9CF0` (`0x0F5`) | 1 | `f1:msg` → `Msg#47` |
| `Msg#31` | `0x1423C21F0` | `0x1403D11F0` (`0x266`) | 5 | `f1..f2:str`, `f3..f5:varint` |
| `Msg#32` | `0x1423C2250` | `0x1403CA310` (`0x1BE`) | 2 | `f1:str`, `f2:str` |
| `Msg#33` | `0x1423C22B0` | `0x1403CC170` (`0x152`) | 2 | `f1:varint`, `f2:varint` |
| `Msg#34` | `0x1423C2310` | `0x1403D0040` (`0x0EB`) | 2 | `f1:varint`, `f2:varint` |
| `Msg#35` | `0x1423C2370` | `0x1403C9DB0` (`0x202`) | 4 | `f2..f3:varint`, `f4:str`, `f6:varint` |
| `Msg#36` | `0x1423C23D0` | `0x1403C1A60` (`0x1CB`) | 4 | `f1..f2:str`, `f3:varint`, `f4:str` |
| `Msg#37` | `0x1423C2430` | `0x1403CFAE0` (`0x0F7`) | 1 | `f1:msg` → `Msg#38` |
| `Msg#38` | `0x1423C2490` | `0x1403CF620` (`0x173`) | 2 | `f1:bytes/msg`, `f2:fixed32` |
| `Msg#39` | `0x1423C24F0` | `0x1403D2C20` (`0x3D4`) | 9 | `f1..f3:str`, `f4..f9:varint` |
| `Msg#40` | `0x1423C2550` | `0x1403BC200` (`0x63B`) | 17 | `f4..f5:varint`, `f6,f8,f9:str`, `f13:varint`, `f16,f18,f19:str`, `f17:varint`, `f20..f22,f25:msg`, +3 → `Msg#41, Msg#46, Msg#57` |
| `Msg#41` | `0x1423C25B0` | `0x1403BB2D0` (`0x185`) | 3 | `f1:varint`, `f2:str`, `f3:str` (COMDAT `Msg#23`) |
| `Msg#42` | `0x1423C2610` | `0x1403BFC60` (`0x07B`) | 0 | Empty message (COMDAT `Msg#13`) |
| `Msg#43` | `0x1423C2670` | `0x1403C6AA0` (`0x0F2`) | 1 | `f1:varint` |
| `Msg#44` | `0x1423C26D0` | `0x1403BD340` (`0x134`) | 4 | `f1:fixed32`, `f2..f4:fixed64` (high-precision metric / vector) |
| `Msg#45` | `0x1423C2730` | `0x1403C0540` (`0x232`) | 5 | `f1:varint`, `f2..f4:str`, `f5:varint` |
| `Msg#46` | `0x1423C2790` | `0x1403BAD50` (`0x1C4`) | 2 | `f1:bytes/msg`, `f2:bytes/msg` |
| `Msg#47` | `0x1423C27F0` | `0x1403B96E0` (`0x1B1`) | 4 | `f1..f2:varint`, `f3:str`, `f4:varint` |
| `Msg#48` | `0x1423C2850` | `0x1403C6FB0` (`0x1FE`) | 5 | `f1..f5:str` |
| `Msg#49` | `0x1423C28B0` | `0x1403DA120` (`0x13D`) | 3 | `f1..f2:str`, `f3:msg` → `Msg#58` |
| `Msg#50` | `0x1423C2910` | `0x1403D8CC0` (`0x1E2`) | 5 | `f1..f5:varint` |
| `Msg#51` | `0x1423C2970` | `0x1403DB970` (`0x699`) | 23 | `f1..f6:str`, `f7:msg`, `f8:varint`, `f9:str`, `f10:msg`, `f11:str`, `f12..f14:varint`, +9 → `Msg#49, Msg#52, Msg#58` |
| `Msg#52` | `0x1423C29D0` | `0x1403DAB30` (`0x174`) | 3 | `f1:varint`, `f2:str`, `f3:varint` |
| `Msg#53` | `0x1423C2A30` | `0x1403E1180` (`0x0F5`) | 1 | `f1:msg` → `Msg#62` |
| `Msg#54` | `0x1423C2A90` | `0x1403DA670` (`0x0F5`) | 1 | `f1:msg` → `Msg#58` |
| `Msg#55` | `0x1423C2AF0` | `0x1403E23E0` (`0x159`) | 1 | `f1:bytes/msg` |
| `Msg#56` | `0x1423C2B50` | `0x1403DFB30` (`0x864`) | 26 | `f1..f3:str`, `f4:varint`, `f5..f6:str`, `f7:varint`, `f8..f14:str`, +12 → `Msg#52, Msg#58` |
| `Msg#57` | `0x1423C2BB0` | `0x1403D7590` (`0x795`) | 25 | `f1..f10:str`, `f11:msg`, `f12:varint`, `f13..f14:str`, +11 → `Msg#50` |
| `Msg#58` | `0x1423C2C10` | `0x1403D9C40` (`0x185`) | 3 | `f1..f2:varint`, `f3:str` |
| `Msg#59` | `0x1423C2C70` | `0x1403DE290` (`0x4BF`) | 14 | `f1:varint`, `f2:str`, `f3..f4:varint`, `f5:str`, `f6:msg`, `f7..f12:varint`, `f13,f25:msg` → `Msg#18, Msg#64` |
| `Msg#60` | `0x1423C2CD0` | `0x1403E1F60` (`0x186`) | 3 | `f1..f2:varint`, `f3:str` |
| `Msg#61` | `0x1423C2D30` | `0x1403BA190` (`0x0B8`) | 1 | `f1:str` (COMDAT `Msg#05`) |
| `Msg#62` | `0x1423C2D90` | `0x1403E17C0` (`0x1B8`) | 4 | `f1:varint`, `f2:str`, `f3..f4:msg` → `Msg#55, Msg#60` |
| `Msg#63` | `0x1423C2DF0` | `0x1403D9540` (`0x1F5`) | 7 | `f1..f4:str`, `f5..f6:varint`, `f7:str` |
| `Msg#64` | `0x1423C2E50` | `0x1403DD020` (`0x4A2`) | 12 | `f1:fixed32`, `f2:fixed64`, `f3..f5:varint`, `f6:fixed64`, `f7:varint`, `f8:str`, `f9..f11:msg`, `f12:str` |
| `Msg#65` | `0x1423C2EB0` | `0x1403CF0C0` (`0x163`) | 2 | `f1:varint (seconds)`, `f2:varint (nanos)` — `google.protobuf.Timestamp` |
| `Msg#66` | `0x1423C2F10` | `0x1403E3CF0` (`0x32E`) | 2 *(4 incl. inlined Any)* | `f1:repeated Any (type_url+value)`, `f2:Timestamp` — `TrackingEventsBatch` → `Msg#65` |
| `Msg#67` | `0x1423C2F70` | `0x1403E4EF0` (`0x274`) | 6 | `f1:str`, `f2:Timestamp`, `f11..f12:str`, `f13:repeated TraceHop`, `f14:str` — `TraceEvent` → `Msg#65, Msg#68` |
| `Msg#68` | `0x1423C2FD0` | `0x1403E4620` (`0x19D`) | 2 | `f1:str (hop_ip)`, `f2:packed repeated int32 (rtt_ms)` — `TraceHop` |
| `Msg#69` | `0x1423C3030` | `0x1403E5E20` (`0x31E`) | 9 | `f1:str`, `f2:Timestamp`, `f11..f16:str`, `f17:fixed32` — `HardwareEvent` → `Msg#65` |
| `Msg#70` | `0x1423C3090` | `0x1403E69F0` (`0x29A`) | 5 | `f1:str`, `f2:Timestamp`, `f11:str`, `f12:fixed64`, `f13:fixed64` — `FpsData` → `Msg#65` |

---

### 6.3 Message nesting and subsystem ownership

Inter-message constructor, `_InternalParse`, and `_InternalSerialize` calls across `0x1403B7000..0x1403E7200`, combined with external vtable references from `.text` and `.devirt`, group the 71 schemas into three main hierarchies plus standalone RPC messages:

```mermaid
flowchart TD
    subgraph TREE1["Tree 1: Backend Control & Attestation"]
        M00["Msg#00 (33 fields - Largest Schema)
Top-Level Composite Payload"]
        M40["Msg#40 (17 fields)
Composite Report"]
        M01["Msg#01 (11 fields)
WS Opcode 0x21 + EventLog (0x14040E0C0)"]
        M04["Msg#04 (3 fields) -> Msg#48"]
        M06["Msg#06 & Msg#07 (1 field each)
Startup Handshake -> Msg#33"]
        M21["Msg#21 (1 field) -> Msg#20"]
        M27["Msg#27 (6f) -> Msg#28 (4f) -> Msg#44"]
        M30["Msg#30 (1 field) -> Msg#47"]
        M37["Msg#37 (1 field) -> Msg#38"]
        M18["Msg#18, Msg#25, Msg#36, Msg#45"]
        M41["Msg#41 (COMDAT Msg#23) & Msg#46 (2 fields)"]

        M00 --> M18
        M01 --> M10
        M40 --> M41
        M40 --> M57
    end

    subgraph TREE2["Tree 2: Driver IPC & System Snapshot"]
        M56["Msg#56 (26 fields - Second-Largest Schema)
Full System / Driver Integrity Report"]
        M57["Msg#57 (25 fields) -> Msg#50
Process / Module / Driver Snapshot"]
        M51["Msg#51 (23 fields) -> Msg#49, Msg#52, Msg#58"]
        M59["Msg#59 (14 fields) -> Msg#18, Msg#64
Security & Attestation Sub-Report"]
        M53["Msg#53 -> Msg#62 -> Msg#55, Msg#60"]
        M54["Msg#54 (1f) & Msg#49 (3f) -> Msg#58"]
        M63["Msg#63 (7 scalar fields)
WS Queue / Task Envelope (0x1403F3860)"]

        M58["Msg#58 (3f) & Msg#52 (3f)
Shared Sub-Report Leaves"]
        M56 --> M58
        M51 --> M58
        M54 --> M58
    end

    subgraph TREE3["Tree 3: Analytics Batch & WS Leaves"]
        M66["Msg#66: TrackingEventsBatch (2 fields)
POST /v3/events (0x140411FD0)"]
        M65["Msg#65: google.protobuf.Timestamp (2 fields)
COMDAT Msg#11"]
        M67["Msg#67 TraceEvent -> Msg#68 TraceHop"]
        M69["Msg#69: HardwareEvent (9 fields)"]
        M70["Msg#70: FpsData (5 fields)"]
        M10["Msg#10 (12 fields)
WS Opcode 0x29: 256 KiB Chunk Stream"]
        M23["Msg#23 (3 fields, COMDAT Msg#41)
WS Opcode 0x39: Session Context Push"]

        M66 --> M65
        M66 -->|"Any"| M67
        M66 -->|"Any"| M69
        M66 -->|"Any"| M70
    end
```

**Verified Parent → Child Sub-Message Dependencies & External Subsystem Callers (Aligned with Table 6.2):**

| Parent Message | Verified Nested Child Schemas (`_InternalSerialize` Edges in Table 6.2) | Verified External Producer / Consumer Sites |
| --- | --- | --- |
| **`Msg#00`** | `Msg#18`, `Msg#25`, `Msg#36`, `Msg#45` (33 fields — largest schema) | Top-level composite backend telemetry payload |
| **`Msg#01`** | `Msg#10` (`f11:msg`) | `sub_1403877A0`, EventLog/Diag (`0x14040E0C0`, `0x14040E270`, `0x14040E3C0`) |
| **`Msg#04`** / **`Msg#06`** / **`Msg#07`** | `Msg#04` → `Msg#48`; `Msg#06` (1 field) → `Msg#33`; `Msg#07` (1 field) → `Msg#33` | Service Session/Core State Builder (`0x1403602F0` / `0x140361157`) |
| **`Msg#10`** | Standalone 12-field streaming frame (also embedded by `Msg#01`) | `sub_14037C480`, `0x140387B40` (`.devirt 0x147010410`) |
| **`Msg#21`** / **`Msg#27`** / **`Msg#28`** | `Msg#21` (1 field) → `Msg#20`; `Msg#27` → `Msg#28` (4 fields) → `Msg#44` | Multi-subsystem control & telemetry wrappers |
| **`Msg#23`** | Standalone 3-field context message (`f1:varint, f2:str, f3:str`, COMDAT `Msg#41`) | `sub_1403F00B0` (populates `f2`, `f3`) |
| **`Msg#30`** / **`Msg#37`** / **`Msg#40`** | `Msg#30` (1 field) → `Msg#47`; `Msg#37` (1 field) → `Msg#38`; `Msg#40` → `{Msg#41, Msg#46, Msg#57}` | Composite host, policy, and attestation state hierarchy (`0x140C8E500..0x140C8EB20`) |
| **`Msg#32`** | Standalone response/metadata schema | `sub_140411FD0` (`.devirt 0x147027113`) |
| **`Msg#49`** / **`Msg#51`** / **`Msg#53`** / **`Msg#54`** | `Msg#49` → `Msg#58`; `Msg#51` → `{Msg#49, Msg#52, Msg#58}`; `Msg#53` → `Msg#62` → `{Msg#55, Msg#60}`; `Msg#54` → `Msg#58` | Kernel driver overlapped IPC & host integrity sub-reports |
| **`Msg#56`** / **`Msg#57`** / **`Msg#59`** | `Msg#56` (26 fields, 2nd largest) → `{Msg#52, Msg#58}`; `Msg#57` → `Msg#50`; `Msg#59` → `{Msg#18, Msg#64}` | Full system / driver / process / attestation snapshots |
| **`Msg#63`** | 7 scalar fields (`f1..f4:str`, `f5..f6:varint`, `f7:str`; no nested submessages) | Backend WebSocket task/envelope queue (`0x1403F3860` / `0x1403F3A40`, `.devirt 0x14701C840`) |
| **`Msg#65`..`Msg#70`** | `Msg#66 (TrackingEventsBatch)` → `Msg#65 (Timestamp)` + inlined `Any` `{Msg#67 (TraceEvent) → Msg#68 (TraceHop), Msg#69 (HardwareEvent), Msg#70 (FpsData)}` | `https://analytics.faceitanalytics.com/v3/events` (`0x140410A90..0x140411FD0`) |
---

## 7. Embedded Rust Probe (`weaver-probe/0.1.1`, `0x140001000..0x140352000`)

The first `~3.3 MiB` of `.text` (`0x140001000..0x140352000` end-exclusive, excluding the `1.9 KiB` NVIDIA NVAPI C/C++ island at `0x14010D190..0x14010D920` and immediately preceding `tpm2-tss` at `0x140352000..0x14035BA00`) is a statically linked Rust crate (`components\client\probe`, User-Agent `weaver-probe/0.1.1`) built with `tokio`, `reqwest`, `hyper`, `rustls 0.23.46`, `ring 0.17.14`, and `rustls-platform-verifier`. It operates completely independently of Qt6 and OpenSSL, performing multi-PoP latency discovery, dual-protocol custom UDP echo measurements, Connection Quality Score (CQS) evaluation for Counter-Strike 2 (`cs2_pbmm_v1` / `cs2_competitive_v2`), and GPN/WFP traffic-shaping detection.

### 7.1 Base URL selection (`sub_1402D63DC`: `faceit.com` vs `faceit-stage.com`)

`sub_1402D63DC` branches strictly on the environment string length and exact constant-time match:
- `len == 10`: 64-bit + 16-bit XOR check against `"faceit.com"` (`0x632E746965636166` + `0x6D6F`) → **`https://api.faceit.com/location-score/`** (`38 B`)
- `len == 16`: SSE2 `_mm_cmpeq_epi8` against `xmmword_141275D90` (`"faceit-stage.com"`) → **`https://api.faceit-stage.com/location-score/`** (`44 B`)

**Decompiled C + Raw x86-64 Disassembly (`sub_1402D63DC`):**
```c
__int64 __fastcall sub_1402D63DC(_WORD *a1, const __m128i *a2, __int64 a3, __int64 a4)
{
  const char *v6; __int64 v7;
  _QWORD v8[5], v9[13];

  if ( a3 == 16 )
  {
    if ( _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128(a2), xmmword_141275D90)) != 0xFFFF )
      goto LABEL_9;                                             // "faceit-stage.com" mismatch
    v6 = aHttpsApiFaceit;                                       // "https://api.faceit-stage.com/location-score/"
    v7 = 44;
  }
  else
  {
    if ( a3 != 10 )
      goto LABEL_9;
    if ( ((a2->m128i_i64[0] ^ 0x632E746965636166LL) | (a2->m128i_u16[4] ^ 0x6D6FLL)) != 0 )
      goto LABEL_9;                                             // "faceit.com" mismatch
    v6 = aHttpsApiFaceit_0;                                     // "https://api.faceit.com/location-score/"
    v7 = 38;
  }
  v8[0] = v8[2] = v8[4] = 0;
  sub_140265DC4(v9, v8, v6, v7);                                // url::Url::parse(...)
  if ( v9[0] != -1 ) { qmemcpy(a1, v9, 88); return 0; }
LABEL_9:
  a1[4] = 0; *(_QWORD *)a1 = -1; return 0;
}
```

```asm
0x1402d63dc: push    rsi
0x1402d63dd: push    rdi
0x1402d63de: sub     rsp, 0A8h
0x1402d63e5: mov     rdi, rcx
0x1402d63e8: cmp     r8, 10h                                    ; len == 16 ("faceit-stage.com")?
0x1402d63ec: jz      short loc_1402D6424
0x1402d63ee: cmp     r8, 0Ah                                    ; len == 10 ("faceit.com")?
0x1402d63f2: jnz     loc_1402D647C
0x1402d63f8: mov     rax, 632E746965636166h                     ; "faceit.c" (LE)
0x1402d6402: xor     rax, [rdx]
0x1402d6405: movzx   ecx, word ptr [rdx+8]                      ; "om"
0x1402d6409: xor     rcx, 6D6Fh
0x1402d6410: or      rcx, rax
0x1402d6413: jnz     short loc_1402D647C
0x1402d6415: lea     r8, aHttpsApiFaceit_0                      ; "https://api.faceit.com/location-score/"
0x1402d641c: mov     r9d, 26h                                   ; 38 bytes
0x1402d6422: jmp     short loc_1402D6448
0x1402d6424: movdqu  xmm0, xmmword ptr [rdx]
0x1402d6428: pcmpeqb xmm0, cs:xmmword_141275D90                 ; "faceit-stage.com"
0x1402d6430: pmovmskb eax, xmm0
```

### 7.2 `reqwest` and `rustls 0.23.46` (`ring 0.17.14`) TLS settings (`sub_1402D5393`)

`sub_1402D5393` constructs the `weaver-probe` HTTP/TLS client. Cross-checking `.rdata` tables (`0x1412A8CE0`, `0x1412A8610..0x1412A8670`) against IDA Decompilation yields every exact TLS/HTTP parameter:

- **TLS Protocol Versions:** `TLS 1.3` (`0x1412A8670`) + `TLS 1.2` (`0x1412A8640`)
- **ALPN:** Exclusively **`http/1.1`** (`*v17 = 0x312E312F70747468LL` — 8 bytes, no HTTP/2)
- **Root Certificate Verification:** `webpki` X.509 parser (`0x1412AA056`) backed by Windows CryptoAPI platform verification (`CertOpenSystemStore`, `CertGetCertificateChain`, `CertVerifyCertificateChainPolicy`, `CertFreeCertificateChain` @ `0x1424F88EA`); no embedded `webpki-roots` bundle is present.
- **Key Exchange Groups (3 entries, `0x1412A8610..0x1412A8630`):** `X25519` (`0x001D`, `0x1401F06F9`), `secp256r1` (`0x0017`, `0x1401F06D6`), `secp384r1` (`0x0018`, `0x1401F0703`).
- **Enabled 9 `rustls::crypto::ring` Cipher Suites (`0x1412A8CE0`, `9 × 16 B = 144 B`):**

| Index | Table VA | Protocol | `ring` Struct VA | Internal ID (`+0x48`) | Confidentiality Limit (`+0x40`) | IANA Cipher Suite |
|---|---|---|---|---|---|---|
| 0 | `0x1412A8CE0` | TLS 1.3 | `0x1412A87D8` | `0x05` | `2^24` (AES-GCM) | `TLS13_AES_256_GCM_SHA384` (`0x1302`) |
| 1 | `0x1412A8CF0` | TLS 1.3 | `0x1412A88A0` | `0x04` | `2^24` (AES-GCM) | `TLS13_AES_128_GCM_SHA256` (`0x1301`) |
| 2 | `0x1412A8D00` | TLS 1.3 | `0x1412A8958` | `0x06` | `u64::MAX` | `TLS13_CHACHA20_POLY1305_SHA256` (`0x1303`) |
| 3 | `0x1412A8D10` | TLS 1.2 | `0x1412A8A68` | `0x12` | `2^24` (AES-GCM) | `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` (`0xC02C`) |
| 4 | `0x1412A8D20` | TLS 1.2 | `0x1412A8AD0` | `0x11` | `2^24` (AES-GCM) | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` (`0xC02B`) |
| 5 | `0x1412A8D30` | TLS 1.2 | `0x1412A8B68` | `0x16` | `u64::MAX` | `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` (`0xCCA9`) |
| 6 | `0x1412A8D40` | TLS 1.2 | `0x1412A8BD8` | `0x14` | `2^24` (AES-GCM) | `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (`0xC030`) |
| 7 | `0x1412A8D50` | TLS 1.2 | `0x1412A8C30` | `0x13` | `2^24` (AES-GCM) | `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` (`0xC02F`) |
| 8 | `0x1412A8D60` | TLS 1.2 | `0x1412A8C88` | `0x15` | `u64::MAX` | `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` (`0xCCA8`) |

- **HTTP Timeouts & Default Headers (`sub_1402D5393` lines 185–265):**
  - `User-Agent`: **`weaver-probe/0.1.1`** (`0x1412B970B`)
  - `Accept`: **`*/*`** (`byte_14129F1C0`, 3 bytes)
  - `Content-Type` (on POST requests, `sub_1402B8542`): **`application/json`**
  - `pool_idle_timeout`: **`90 s`** (`v37[114] = 90`), `connect_timeout`: **`15 s`** (`v37[118] = 15`), `read_timeout`: **`15 s`** (`v37[122] = 15`), `max_redirects`: **`10`** (`v30[112] = 10`).

**Decompiled C (Core Configuration — `sub_1402D5393`):**
```c
  v2 = sub_1402451C0(0, 144);                                   // 9 * 16 B SupportedCipherSuite
  ((void (__fastcall *)(__int64, void *, __int64))loc_140C7CA20)(v2, &unk_1412A8CE0, 144);
  v4 = (_OWORD *)sub_1402451C0(0, 48);                          // 3 * 16 B &dyn SupportedKxGroup
  v4[2] = *(_OWORD *)&off_1412A8630;                            // SECP384R1
  v4[1] = *(_OWORD *)&off_1412A8620;                            // SECP256R1
  *v4   = *(_OWORD *)&off_1412A8610;                            // X25519
  v51[2] = 9;  v51[3] = v2;  v51[4] = 9;                        // cipher_suites Vec (len=9)
  v51[5] = 3;  v51[6] = v4;  v51[7] = 3;                        // kx_groups Vec (len=3)
  v51[12] = 1; v51[13] = &unk_1412A8640;                        // TLS 1.2
  v51[14] = 1; v51[15] = &unk_1412A8670;                        // TLS 1.3
  // ... ALPN = "http/1.1" (0x312E312F70747468LL)
  *v17 = 0x312E312F70747468LL;
  *v16 = 8; v16[1] = v17; v16[2] = 8;
  // ... Default header Accept: */* (byte_14129F1C0, len=3)
  // ... reqwest::ClientBuilder timeouts & redirect policy:
  *(_QWORD *)&v30[112] = 10;                                    // max_redirects = 10
  *(_QWORD *)&v37[114] = 90;                                    // pool_idle_timeout = 90s
  *(_QWORD *)&v37[118] = 15;                                    // connect_timeout = 15s
  *(_QWORD *)&v37[122] = 15;                                    // read_timeout = 15s
```

### 7.3 136-byte default probe config (`sub_140320DD0`, `0x1412BC3E8`)

```c
__int64 __fastcall sub_140320DD0(__int64 a1)
{
  if ( a1 == 0 ) return 0xFFFFFFFFLL;
  ((void (__fastcall *)(__int64, void *, __int64))loc_140C7CA20)(a1, &unk_1412BC3E8, 136);
  return 0;
}
```
```text
0x1412BC3E8 (+0x00): 0A 00 00 00  64 00 00 00   -> u32=10, u32=100 (ms cadence / burst)
0x1412BC3F0 (+0x08): C0 D4 01 00  02 00 00 00   -> u32=120000 (120 s window), u32=2 (concurrency)
0x1412BC3F8 (+0x10): 0A 00 00 00  00 00 00 00   -> u32=10 (probe count), 0
0x1412BC400 (+0x18): C8 00 00 00  00 00 00 00   -> u32=200 (ms interval / sample), 0
0x1412BC418 (+0x30): 0A 00 00 00  F4 01 00 00   -> u32=10, u32=500 (ms response timeout)
0x1412BC468 (+0x80): 30 75 00 00  00 00 00 00   -> u32=30000 (30 s max run / park duration)
```

### 7.4 Custom UDP protocol 1: VISP `NODE_ECHO_V1` (32-byte frame, `sub_1402F245A`)

The VISP probing engine transmits a fixed **32-byte (`0x20`)** binary UDP echo frame to `ipv4:udpPort` nodes fetched from `api.visp.gg/v1/ingress-probes/catalogue`. Instructions `0x1402F25F5..0x1402F2614` in `sub_1402F245A` establish each byte on the wire:

| Byte Offset | Size | Endianness | Constant / Field | Corresponding `WireFrameError` Variant |
|---|---|---|---|---|
| `0x00` | `1 B` | — | **`0xF0`** (Protocol Magic Byte) | `InvalidLength` / `Frame` |
| `0x01` | `1 B` | — | **`0x01`** (Version = `1`) | `InvalidVersion` |
| `0x02` | `1 B` | — | **`0x01`** (Kind = `1` Echo Request; Reply = `0x02`) | `InvalidKind` |
| `0x03` | `1 B` | — | **`0x20`** (Frame Length = `32` bytes) | `InvalidFrameLength` |
| `0x04..0x07` | `4 B` | — | **`0x00 00 00 00`** (Reserved = `0`) | `InvalidReserved` |
| `0x08..0x0F` | `8 B` | **Big-Endian** | `session_id` (`uint64_t`, must be non-zero) | `ZeroSessionId` / `SessionMismatch` |
| `0x10..0x17` | `8 B` | **Big-Endian** | `sequence` (`uint64_t`, 1-based) | `ZeroSequence` / `SequenceMismatch` |
| `0x18..0x1F` | `8 B` | **Big-Endian** | `tx_timestamp_us / nonce` (`secs * 1_000_000 + nsecs / 1_000`) | `NonceMismatch` |

**Raw x86-64 Disassembly (`sub_1402F245A` @ `0x1402F25D0..0x1402F2614`):**
```asm
0x1402f25d0: mov     r13, [rdi+80h]             ; r13 = session_id (host u64)
0x1402f25d7: mov     rcx, r13
0x1402f25da: bswap   rcx                        ; Big-Endian session_id
0x1402f25dd: or      rax, r9                    ; rax = tx_timestamp_us (or saturating u64::MAX)
0x1402f25e0: mov     rdx, r14                   ; r14 = sequence (host u64, != 0)
0x1402f25e3: bswap   rdx                        ; Big-Endian sequence
0x1402f25e6: mov     r11, [rdi+30h]             ; free_slot_stack
0x1402f25ea: mov     r8, rax
0x1402f25ed: bswap   r8                         ; Big-Endian timestamp_us / nonce
0x1402f25f0: mov     r9, [r11+r12*8-8]          ; pop in-flight slot index
0x1402f25f5: mov     qword ptr [rdi+128h], 200101F0h ; [0..7] = F0 01 01 20 00 00 00 00 !
0x1402f2600: mov     [rdi+130h], rcx            ; [8..15]  = BE64(session_id)
0x1402f2607: mov     [rdi+138h], rdx            ; [16..23] = BE64(sequence)
0x1402f260e: mov     [rdi+140h], r8             ; [24..31] = BE64(tx_timestamp_us)
; ... immediately followed by sub_14015307E(sock, ..., a2 + 0x128, len = 32, dest_sockaddr) UDP send!
```

**Decompiled C (`sub_1402F245A` Frame Builder & Dispatch):**
```c
  v17 = 0xF4240 * (unsigned __int128)(unsigned __int64)v13;     // elapsed.secs * 1_000_000
  v18 = (unsigned int)v16 / 0x3E8uLL;                           // elapsed.subsec_nanos / 1_000
  v20 = v17 + v18;
  v23 = *(_QWORD *)(a2 + 136);                                  // next_sequence (0 triggers ZeroSequence error)
  if ( v23 == 0 ) { v30 = 32; v29 = 12; goto LABEL_16; }
  v25 = *(_QWORD *)(a2 + 128);                                  // session_id
  v26 = v20 | v22;                                              // saturating u64 timestamp_us
  *(_QWORD *)(a2 + 296) = 536936944;                            // 0x200101F0: F0 01 01 20 00 00 00 00
  *(_QWORD *)(a2 + 304) = _byteswap_uint64(v25);                // BE64(session_id)
  *(_QWORD *)(a2 + 312) = _byteswap_uint64(v23);                // BE64(sequence)
  *(_QWORD *)(a2 + 320) = _byteswap_uint64(v26);                // BE64(timestamp_us)
  // ... registers in-flight (seq, session_id) inside SwissTable hash map (a2+80)
  v23 = 32;                                                     // fixed 32-byte datagram
  sub_14015307E(v50, *(_QWORD *)(a2 + 32), a2 + 296, v23, v80); // UdpSocket::try_send_to
```

**Decompiled C (`sub_14032DDCF` — `WireFrameError::fmt` Complete Enum Variants):**
```c
__int64 __fastcall sub_14032DDCF(unsigned __int16 **a1, _QWORD *a2)
{
  unsigned __int16 v2 = **a1;
  __int16 v5 = (v2 < 2u) ? 4 : (v2 - 2);
  switch ( v5 )
  {
    case 0: return write_str(a2, "BufferTooSmall", 14);
    case 1: return write_str(a2, "ZeroSessionId", 13);
    case 2: return write_str(a2, "ZeroSequence", 12);
    case 3: return sub_1401225B0(a2, "Frame", 5);               // nested sub-enum: InvalidLength / InvalidKind / InvalidVersion / InvalidFrameLength / InvalidReserved
    case 4: return sub_140124C90(a2, "UnexpectedSource", 16, &unk_1412BE0DB);
    case 5: return write_str(a2, "SessionMismatch", 15);
    case 6: return write_str(a2, "SequenceMismatch", 16);
    case 7: return write_str(a2, "NonceMismatch", 13);
    case 8: return write_str(a2, "InvalidResponderRequest", 23);
  }
}
```

### 7.5 Custom UDP protocol 2: FACEIT `ping-responders` (64-byte frame, `sub_14028FFF9`)

A second, completely distinct **64-byte (`0x40`)** binary UDP echo protocol exists in `sub_14028FFF9` for probing FACEIT's `location-score/v1/ping-responders` endpoints:

| Byte Offset | Size | Request (`Send`, `64 B`) | Reply (`Recv`, `len >= 64 B`) |
|---|---|---|---|
| `0x00..0x01` | `2 B` | `0x00, 0x04` (`1024` LE — Echo Request) | `0x00, 0x05` (`1280` LE — Echo Reply) |
| `0x02..0x09` | `8 B` | Zero padding | Server-side / ignored |
| `0x0A..0x11` | `8 B` | **`BE64(sequence)`** (`_byteswap_uint64(v98)`) | Verified `seq ∈ [base_seq, base_seq + count)` |
| `0x12..0x19` | `8 B` | **`BE64(nonce)`** (`_byteswap_uint64(v93)`) | Verified `slot[seq - base].nonce == BE64(pkt+18)` and `!received` |
| `0x1A..0x3F` | `38 B` | Zero padding (`64 B` total) | Source IPv4/IPv6 + port checked (`_mm_cmpeq_epi8 == 0xFFFF` IPv6 or `DWORD+WORD` IPv4) |

**Decompiled C (`sub_14028FFF9` — 64-Byte Send & Reply Validation):**
```c
// [Send — lines 939..958] Zeroes 64-byte buffer, writes opcode + BE64(seq) + BE64(nonce):
*(_OWORD *)(v195 + 46) = 0; *((_OWORD *)v99 + 2) = 0; *((_OWORD *)v99 + 1) = 0; *(_OWORD *)v99 = 0;
*((_WORD *)v7 + 112)   = 1024;                                  // offset 0x00 (v7+224): 0x0400 LE -> [00, 04] on wire
*(_QWORD *)(v7 + 234)  = _byteswap_uint64(v98);                 // offset 0x0A (+10): BE64(sequence)
*(_QWORD *)(v7 + 242)  = _byteswap_uint64(v93);                 // offset 0x12 (+18): BE64(nonce)
*((_QWORD *)v7 + 44)   = 64;                                    // UDP payload length = 64 bytes

// [Recv & Validate — lines 1466..1492] Checks source IP/port, len >= 64, opcode 0x0500, seq/nonce:
if ( v157 && v216 >= 0x40 && *(_WORD *)(v232 + 672) == 1280 )   // 0x0500 LE -> [00, 05] on wire
{
  v158 = _byteswap_uint64(*(_QWORD *)(v232 + 682));             // offset +10: BE64(sequence)
  v160 = v158 - *(_QWORD *)(v155 + 120);                        // seq - base_seq
  if ( v158 >= *(_QWORD *)(v155 + 120) && v160 < *(_QWORD *)(v155 + 56) )
  {
    v161 = *(_QWORD *)(v155 + 48) + 32 * v160;                  // in-flight slot[i]
    if ( *(_DWORD *)(v161 + 8) != -1
      && *(_BYTE *)(v161 + 24) == 0                             // duplicate reply guard
      && *(_QWORD *)(v161 + 16) == _byteswap_uint64(*(_QWORD *)(v232 + 690)) ) // offset +18: BE64(nonce)
    {
      *(_BYTE *)(v161 + 24) = 1;                                // mark received = true
      a4 = sub_140247610(v190, *(_QWORD *)v161, *(unsigned int *)(v161 + 8)); // RTT = recv_instant - send_instant
    }
  }
}
```

### 7.6 REST routes, HTTPS/localhost check, proxy tunneling, and control thread

Control-flow analysis of `0x1402A8000..0x140320000` maps five HTTPS REST handlers, a control thread, and HTTP `CONNECT` proxy support:

| REST Route / Component | Function Address Range | HTTP Method & Path | Verified Enforcement / Wire Constraints |
| --- | --- | --- | --- |
| **FACEIT Ping Responders Discovery** | `0x140307C33..0x14030C358` | `GET /v1/ping-responders` | Queries `api.faceit.com/location-score/` (or `api.faceit-stage.com/location-score/`); parses responder JSON array (`ping responder catalogue is not an array`) |
| **FACEIT Measurement Upload** | `0x1402D4C0B..0x1402D5253` (`sub_1402D4C0B`) | `POST /v1/measurements` | **Strict HTTPS-only guard:** rejects plaintext `http://` unless host is explicitly `"localhost"` or bracketed IPv6 literal; rejects URLs containing query strings or fragments |
| **VISP Client Location Discovery** | `0x1402A8E4E..0x1402A9C04` (`sub_1402A8E4E`) | `GET /v1/ingress-probes/client-location` (len `34`; `33` without leading `/`) | Queries `api.visp.gg` (or `api.dev.visp.gg`), enforces a **1,024-byte** response payload ceiling, extracts `[latitude, longitude]` |
| **VISP Ingress Catalogue Fetch** | `0x1402DBD24..0x1402DDBE1` (`sub_1402DBD24`) | `GET /v1/ingress-probes/catalogue` | Retrieves `visp.api.v1.GetIngressProbeCatalogueResponse` PoP/node endpoint list |
| **VISP Probe Results Upload** | `0x14030DF27..0x1403102A8` (`sub_14030DF27`) | `POST /v1/ingress-probes/results` | Uploads `visp.api.v1.SubmitIngressProbeResultsRequest` with per-PoP RTT/loss/CQS and `gpnObservation` |
| **VISP Dev Selector & Control Loop** | `0x14031CC33..0x14031E755` (`0x14031D096`, `0x14031E25D`) | Thread `"weaver-probe-control"` (`.rdata 0x1412BC1C8`) | Switches between `https://api.visp.gg` and `https://api.dev.visp.gg`; coordinates catalogue refresh (`refresh_catalogue`) and scheduled echo bursts |
| **HTTP `CONNECT` Proxy Tunneling** | `0x1401639EF` (`.rdata 0x14129BF61`) | `CONNECT host:443 HTTP/1.1` + `Proxy-Authorization:` | Built-in `reqwest`/`hyper` authenticated proxy tunneling before `rustls` TLS handshake |

**Verified ProtoJSON Schema Types & Enum Constants (`.rdata 0x1412B5000..0x1412BC400`):**
- **VISP Schemas (`visp.api.v1.*`):** `GetIngressProbeCatalogueResponse`, `IngressProbeNode`, `IngressProbeResult`, `SubmitIngressProbeResultsRequest`, `SubmitIngressProbeResultsResponse`, `GetClientLocationResponse`, `GpnObservation`.
- **FACEIT Location-Score Schemas (`faceit.location_score.api.v1alpha1.*`):** `PingResponder`, `SubmitMeasurementsRequest`.
- **Verified ProtoJSON Enums:**
  - `INGRESS_PROBE_RESULT_STATUS_COMPLETED`, `INGRESS_PROBE_RESULT_STATUS_INTERRUPTED`, `INGRESS_PROBE_RESULT_STATUS_LOCAL_ERROR`
  - `INGRESS_PROBE_SELECTION_ROLE_PREFERRED`, `INGRESS_PROBE_SELECTION_ROLE_EXPLORE`
  - `INGRESS_PROBE_TRIGGER_FACEIT_ALL_POPS`, `INGRESS_PROBE_TRIGGER_FACEIT_TARGETED_POPS`
  - `INGRESS_PROBE_PROTOCOL_NODE_ECHO_V1`

```mermaid
sequenceDiagram
    participant CPP as C++ Service Bridge
    participant CTL as weaver-probe-control
    participant REST as reqwest + rustls 0.23.46
    participant CLOUD as api.faceit.com + api.visp.gg
    participant POP as UDP Echo Nodes (PoPs)

    CPP->>CTL: Initialize probe config (136 B @ 0x1412BC3E8)
    CTL->>REST: GET ping-responders, client-location, catalogue
    REST->>CLOUD: HTTPS GET (optional CONNECT proxy)
    CLOUD-->>REST: JSON catalogues + VISP PoP nodes & role

    par Custom UDP Protocol #1 (VISP NODE_ECHO_V1 - 32B)
        CTL->>POP: 32B frame: F0 01 01 20 | session | seq | ts
        POP-->>CTL: 32B echo reply (validated sub_1402F245A)
    and Custom UDP Protocol #2 (FACEIT Location-Score - 64B)
        CTL->>POP: 64B frame: 00 04 (req) + nonce
        POP-->>CTL: 64B reply: 00 05 + payload (sub_14028FFF9)
    end

    CTL->>CTL: Compute p50/p95/p99, jitter, loss, CQS + GPN
    CTL->>REST: POST measurements + probe results (HTTPS-only)
    REST->>CLOUD: Submit telemetry & location scores
```

**Decompiled C (`sub_1402D4C0B` — Branchless `"localhost"` & IPv6 Bracket-Trimming HTTPS Guard):**
```c
__int64 __fastcall sub_1402D4C0B(__int64 clientCtx, _QWORD *baseUrlSlice)
{
  // Extract parsed URL host slice (ptr = v3, len = v4)
  __int64 v3 = sub_1402676CB(baseUrlSlice);
  if ( v3 != 0 )
  {
    // Branchless 9-byte constant comparison against ASCII "localhost" (0x736F686C61636F6C + 't'):
    if ( v4 == 9 && (*(_QWORD *)v3 ^ 0x736F686C61636F6CLL | *(unsigned __int8 *)(v3 + 8) ^ 0x74LL) == 0 )
    {
      isLoopback = 1; // Permits http://localhost for local test runs
    }
    else
    {
      // Rust str::trim_matches(&['[', ']']) -> UTF-32 scalars 0x5B ('[') and 0x5D (']')
      v49[0] = 0x5D0000005BLL;
      // Strips IPv6 literal brackets (e.g. "[::1]") before checking loopback IP;
      // All non-loopback hosts strictly require https:// and zero query/fragment components.
      ...
    }
  }
  // Serializes SubmitMeasurementsRequest JSON and dispatches POST /v1/measurements
  ...
}
```

**Summarized Devirtualized Pseudocode (`sub_14041C460` & `sub_14041CAB0` — C++ ↔ Rust Controller Bridge):**
```c
// 1. 0x14702B320 (orig 0x14041C460): C++ service configures FACEIT & VISP base URLs ("https://api.visp.gg")
__int64 __fastcall sub_14041C460(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  // ... (local config struct initialized on stack)
  if ( (unsigned int)dword_142518190 > 2 )
    return a1;
  // Allocates QString / UTF-8 buffers for "faceit.com" and "https://api.visp.gg" (0x2F2F3A7370747468 = "https://")
  _QWORD *v7 = (_QWORD *)imp_HeapAlloc((unsigned __int64)HeapHandle, 0, 0x38u);
  *v7 = 1;
  v7[1] = 19; // strlen("https://api.visp.gg") == 19
  *(_QWORD *)(((unsigned __int64)v7 + 23) & ~7uLL) = 0x2F2F3A7370747468LL; // "https://"
  ...
  off_142509168 = (__int64 (__fastcall **)())&off_1412AEB68; // binds Rust probe callback table
  return 2;
}

// 2. 0x14702B590 (orig 0x14041CAB0): Formats Rust->C++ probe completion telemetry
// Pattern: "type=%1 run=%2 status=%3 started=%4 completed=%5" (0x2031253D65707974 = "type=%1 ")
```

### 7.7 Connection Quality Score (`cs2_pbmm_v1`) and GPN/WFP checks (`gpn.rs`)

`.rdata` at `0x1412B58F8` (`1,359` bytes) contains the default JSON scoring profile used by `weaver-probe` for CS2 network quality scoring (`profile_id: "cs2_pbmm_v1"`; a second profile ID `"cs2_competitive_v2"` appears at `0x141275CC0`).

The spread penalty breakpoints **`15.625 ms`**, **`31.25 ms`**, **`46.875 ms`**, **`62.5 ms`**, **`93.75 ms`**, and **`125.0 ms`** are exact integer multiples of **`15.625 ms = 1/64 s`**: literally **1, 2, 3, 4, 6, and 8 Counter-Strike 2 64-tick server intervals**.

**Reformatted Embedded CQS Calibration JSON (`1,359 B` raw in `.rdata 0x1412B58F8`):**
```json
{
  "feature_schema_version": 3,
  "profile_id": "cs2_pbmm_v1",
  "profile_version": 1,
  "calibration_status": "engineering_prior",
  "profile_schema_version": 2,
  "active_outage_threshold_ms": 500,
  "p95_rtt_spread_threshold_ms": 15.625,
  "median_latency_only": true,
  "curves": {
    "latency_quality": [
      [0.0, 100.0], [10.0, 100.0], [20.0, 95.0], [30.0, 90.0],
      [75.0, 45.0], [95.0, 35.0], [150.0, 20.0], [200.0, 12.0], [300.0, 5.0]
    ],
    "p95_rtt_spread_factor": [
      [15.625, 0.96], [31.25, 0.925], [46.875, 0.9]
    ],
    "p99_rtt_spread_factor": [
      [0.0, 1.0], [15.625, 1.0], [31.25, 0.99], [46.875, 0.975],
      [62.5, 0.955], [93.75, 0.925], [125.0, 0.9]
    ],
    "packet_loss_factor": [
      [0.0, 1.0], [0.001, 0.99], [0.005, 0.96], [0.01, 0.925],
      [0.02, 0.85], [0.03, 0.77], [0.04, 0.68], [0.05, 0.58],
      [0.10, 0.525], [0.20, 0.505], [1.0, 0.0]
    ],
    "missing_run_factor": [
      [0.0, 1.0], [1.0, 1.0], [2.0, 0.95], [4.0, 0.85],
      [8.0, 0.70], [16.0, 0.50], [32.0, 0.35], [64.0, 0.20]
    ],
    "packet_gap_score_cap": [
      [50.0, 100.0], [100.0, 85.0], [250.0, 60.0], [500.0, 40.0],
      [1000.0, 20.0], [2000.0, 8.0], [3000.0, 4.0]
    ]
  }
}
```

**Gamer Private Network (GPN) & Windows Filtering Platform (WFP) Detection (`components\client\probe\src\ffi\gpn.rs`, `0x1402AFE1B..0x1402B27E5`, `0x1402B939A..0x1402B9572`):**
- Scans running host processes for three explicit GPN routing clients (`.rdata 0x1412B9E30`): **`ExitLag.exe`**, **`mudfish.exe`**, and **`visp-service.exe`** (mapped to normalized labels `"exitlag"`, `"mudfish"`, `"visp"` at `.rdata 0x1412BBA75`).
- Emits structured telemetry fields (`.rdata 0x1412BAD78`): `wfpActive`, `gpnsActive`, `gpnObservation`, `rttP50Us`, `rttP99Us`, `lossPpm`, `maxConsecutiveMissingPackets`, `maxPacketGapUs`, `rtt_p50_ms`, `rtt_p95_ms`, `rtt_p99_ms`, `rtt_ewma_ms`, `jitter_mean_ms`, `jitter_max_ms`, `jitter_pair_count`, `jitter_ewma_ms`, `cqs_current_score`, and `ignoreLossForCqs`.

```mermaid
flowchart LR
    UDP["Raw UDP Echo Samples
(RTT us, Seq Deltas, Gap us)"] --> STATS["Window Aggregator
p50/p95/p99, jitter, lossPpm"]
    STATS --> L_CURVE["latency_quality(p50)
0..10ms -> 100 | 300ms -> 5"]
    STATS --> SPREAD["p95 & p99 RTT Spread Factors
CS2 64-Tick Steps (15.625ms * k)"]
    STATS --> LOSS["packet_loss_factor *
missing_run_factor (burst 2..64)"]
    STATS --> CAP["packet_gap_score_cap
50ms->100, 3000ms->4, outage 500ms"]

    L_CURVE --> SCORE["cqs_current_score
(cs2_pbmm_v1 / cs2_competitive_v2)"]
    SPREAD --> SCORE
    LOSS --> SCORE
    CAP --> SCORE

    GPN["gpn.rs Process & WFP Scanner
ExitLag.exe, mudfish.exe, visp-service.exe"] --> OBS["gpnObservation
wfpActive + gpnsActive"]
    SCORE --> UPLOAD["POST /v1/ingress-probes/results
& POST /v1/measurements"]
    OBS --> UPLOAD
```

---

## 8. TPM 2.0 Attestation (CNG/TBS) and Online EK Certificate Lookup

`faceitservice.exe` combines **local TPM 2.0 hardware attestation** (via delay-loaded `ncrypt.dll` and `tbs.dll`) with an **online Endorsement Key (EK) Certificate PKI client** (via statically linked Chilkat `CkHttp` / `CkCert`). This allows FACEIT to both generate a hardware-backed Attestation Key (`"faceit-ak"`) inside the platform TPM and independently fetch & cryptographically verify the vendor-signed EK certificate from Intel or AMD over HTTPS.

```mermaid
flowchart TD
    START["TPM 2.0 Attestation Request
(Backend WebSocket / Service Startup)"] --> SPLIT{"Attestation Component"}

    SPLIT -->|"1. Local AK"| CNG_OPEN["NCryptOpenStorageProvider
'Microsoft Platform Crypto Provider'"]
    CNG_OPEN --> AK_CREATE["NCryptCreatePersistedKey
RSA key 'faceit-ak', MACHINE_KEY_FLAG"]
    AK_CREATE --> AK_EXP["NCryptExportKey + PlatformQuoteKeys
HKLM\...\Services\TPM\PlatformQuoteKeys"]

    SPLIT -->|"2. Measured Boot & Raw TPM"| TBS_LOG["Tbsi_Get_TCG_Log_Ex (0x140400320)
Log 0 SRTM_CURRENT + Log 2 SRTM_BOOT"]
    TBS_LOG --> TBS_CMD["Tbsip_Submit_Command (0x14035B96A)
Locality=0, Priority=NORMAL (0xC8)"]

    SPLIT -->|"3. Endorsement Key (EK) PKI"| TIER1["Tier 1: Read TPM NV Index
(RSA 2048 EK Cert)"]
    TIER1 -->|"Missing / Unprovisioned"| TIER2["Tier 2: Check Local Disk Cache"]
    TIER2 -->|"Cache Miss"| TIER3{"Tier 3: Vendor Online AIA Fetch
(sub_140920890 via CkHttp)"}
    TIER3 -->|"Intel PTT (INTC)"| INTEL["sub_1409206B0 (Intel PTT)
https://ekop.intel.com/ekcertservice/"]
    TIER3 -->|"AMD fTPM (AMD)"| AMD["sub_1409202D0 (AMD fTPM)
https://ftpm.amd.com/pki/aia/SHA256"]
    TIER1 -->|"Found"| VERIFY["sub_14091FDE0: CkCert X.509 RSA Modulus
Byte-for-Byte Match vs Hardware TPM EK"]
    TIER2 -->|"Hit"| VERIFY
    INTEL --> VERIFY
    AMD --> VERIFY

    AK_EXP --> WS_OUT_TPM["Sealed Protobuf Attestation Report
-> FACEIT Backend WebSocket"]
    TBS_CMD --> WS_OUT_TPM
    VERIFY --> WS_OUT_TPM
```

### 8.1 Three-tier EK lookup (`sub_140920890`)

1. **Tier 1 — TPM NV RAM Read (`sub_14091CCD0`):** If `*((_BYTE *)v8 + 1601) != 0`, reads the embedded EK certificate directly from the TPM hardware NV index (`v8[401]`) and parses the X.509 chain via `loc_1409214F0`.
2. **Tier 2 — Local / Cache Resolution (`sub_1409204A0`):** If NV RAM yields no certificate, falls back to local OS provisioning caches (`TpmCoreProvisioning.dll!TpmRetrieveEkCertificate` / `TpmCertInstallNvEkCerts`).
3. **Tier 3 — Online Manufacturer PKI Download (`a3 != 0`):** If local tiers fail and the TPM vendor enum is `0` (Intel PTT) or `1` (AMD fTPM) (`2` and `3` are skipped):
   - `**a1 == 0` (Intel PTT) → `sub_1409206B0` derives the lookup URL → `CkHttp::QuickGetBd` (`loc_14094EE50`) downloads JSON → `CkJsonObject` (`loc_14094F090`) extracts `"certificate"` → unescapes URL-safe Base64 (`_`→`/`, `-`→`+`) → decodes Base64 to raw DER bytes.
   - `**a1 == 1` (AMD fTPM) → `sub_1409202D0` derives the AIA URL → `CkHttp::QuickGetBd` fetches the raw X.509 DER certificate directly.

**Decompiled C (`sub_140920890` — Online Fetch & Intel JSON Unescape Path):**
```c
    if ( a3 != 0 )                                              // allow_online_fetch == true
    {
      v15 = **a1;                                               // TPM vendor enum: 0 = Intel PTT, 1 = AMD fTPM
      if ( v15 != 3 && v15 != 2 )
      {
        v16 = (__int64)(*a1 + 56);                              // TPMT_PUBLIC EK public area
        if ( v15 != 0 )
        {
          if ( v15 == 1 )
            sub_1409202D0(&v36, v16);                           // AMD: https://ftpm.amd.com/pki/aia/<SHA256_HEX32>
        }
        else
        {
          sub_1409206B0(&v36, v16);                             // Intel: https://ekop.intel.com/ekcertservice/<SHA256_B64URL>
        }
        if ( v37.m128i_i64[0] != 0 )
        {
          ((void (__fastcall *)(_BYTE *, __int64))loc_14094ED70)(v35, v16); // CkHttp::CkHttp()
          ((void (__fastcall *)(_BYTE *))loc_14094D560)(v32);               // CkBinData::CkBinData()
          v18 = (v37.m128i_i64[1] > 0xFuLL) ? (__int128 *)v36 : &v36;
          if ( ((unsigned __int8 (__fastcall *)(_BYTE *, __int128 *, _BYTE *))loc_14094EE50)(v35, v18, v32) != 0 ) // CkHttp::QuickGetBd(url, bd)
          {
            if ( **a1 == 0 )                                    // Intel PTT JSON response:
            {
              ((void (__fastcall *)(_BYTE *))loc_14094D560)(v34); // CkBinData decoded_der
              ((void (__fastcall *)(_BYTE *))loc_14094EFB0)(v33); // CkJsonObject json
              if ( ((unsigned __int8 (__fastcall *)(_BYTE *, _BYTE *))loc_14094F090)(v33, v32) != 0 ) // json.LoadBd(bd)
              {
                v20 = ((__int64 (__fastcall *)(_BYTE *, const char *))loc_14094F140)(v33, "certificate");
                ((void (__fastcall *)(void **, __int64))loc_14094CF80)(Block, v20); // CkString cert_str
                sub_14094D390(Block, "ANSI");
                ((void (__fastcall *)(void **, const char *, __int16 *))loc_14094D260)(Block, "_", &word_1423C0D64); // '_' -> '/'
                ((void (__fastcall *)(void **, const wchar_t *, const char *))loc_14094D260)(Block, L"-", "+");      // '-' -> '+'
                v21 = sub_14094D1F0(Block);
                ((void (__fastcall *)(_BYTE *, __int64, const char *))loc_14094D7A0)(v34, v21, "base64"); // bd.AppendEncoded(str, "base64")
                v19 = 1;
              }
              if ( v19 != 0 ) { loc_14094D8C0(v32); loc_14094D640(v32, v34); } // Move DER bytes into v32
            }
            // ... Copies fetched DER certificate into *a1+44 cache and output vector
          }
        }
      }
    }
```

### 8.2 Intel PTT EK URL builder (`sub_1409206B0`)

Branches on `TPM_ALG_ID` (`[rbx+4]`) to construct the SHA-256 hash input:
- `TPM_ALG_RSA (1)`: `modulus` (`[rbx+66h]`, length `[rbx+64h]`) + 3-byte constant RSA exponent `{0x01, 0x00, 0x01}` (`65537`)
- `TPM_ALG_ECC (0x23 = 35)`: `X` (`[rbx+66h]`, length `[rbx+64h]`) + `Y` (`[rbx+0E8h]`, length `[rbx+0E6h]`)
- Encodes the SHA-256 digest as Base64 (`aBase64_0`), URL-encodes reserved characters, and appends it to `https://ekop.intel.com/ekcertservice/`.

```asm
0x1409206fa: movzx   ecx, word ptr [rbx+4]      ; TPMT_PUBLIC.type (TPM_ALG_ID)
0x1409206fe: sub     ecx, 1                     ; == TPM_ALG_RSA (1)?
0x140920701: jz      short loc_140920730
0x140920703: cmp     ecx, 22h                   ; == TPM_ALG_ECC (35 = 1 + 0x22)?
0x140920706: jnz     loc_140920870
0x14092070c: movzx   r8d, word ptr [rbx+64h]    ; ECC X.size
0x140920711: lea     rdx, [rbx+66h]             ; ECC X.buffer
0x140920715: lea     rcx, [rsp+88h+var_58]      ; CkCrypt2 / SHA-256 hash ctx
0x14092071a: call    loc_14094DF40              ; HashUpdate(X)
0x14092071f: movzx   r8d, word ptr [rbx+0E6h]   ; ECC Y.size
0x140920727: lea     rdx, [rbx+0E8h]            ; ECC Y.buffer
0x14092072e: jmp     short loc_140920763        ; HashUpdate(Y)
0x140920730: movzx   r8d, word ptr [rbx+64h]    ; RSA modulus.size (256 B)
0x140920735: lea     rdx, [rbx+66h]             ; RSA modulus.buffer
0x140920739: lea     rcx, [rsp+88h+var_58]
0x14092073e: call    loc_14094DF40              ; HashUpdate(modulus)
0x140920743: mov     [rsp+88h+arg_8], 1         ; 3-byte BE exponent: 01 00 01 (65537)
0x14092074d: mov     [rsp+88h+arg_A], 1
0x140920755: mov     r8d, 3
0x14092075b: lea     rdx, [rsp+88h+arg_8]
0x140920763: lea     rcx, [rsp+88h+var_58]
0x140920768: call    loc_14094DF40              ; HashUpdate(exp / Y)
0x14092076d: lea     r8, aBase64_0              ; "base64" -> URL-encode -> https://ekop.intel.com/ekcertservice/
```

**Decompiled C (`sub_1409206B0` — Dual `TPM_ALG_RSA` & `TPM_ALG_ECC` Base64url Builder):**
```c
__int64 *__fastcall sub_1409206B0(__int64 *outUrl, _WORD *tpmtPublic)
{
  _BYTE shaCtx[40], b64Obj[48];
  __int16 defaultRsaExp_hi = 1; // 0x0001
  char    defaultRsaExp_lo = 1; // -> 3-byte big-endian exponent 0x010001 (65537)

  *(_OWORD *)outUrl = 0;
  outUrl[2] = 0;
  outUrl[3] = 15;
  *(_BYTE *)outUrl = 0;

  ((void (__fastcall *)(_BYTE *))loc_14094DE00)(shaCtx); // SHA-256 init
  if ( tpmtPublic[2] == 1 )                              // TPM_ALG_RSA (0x0001)
  {
    // Hash RSA-2048 modulus (len = tpmtPublic[50], bytes = tpmtPublic + 51) || 0x010001
    ((void (__fastcall *)(_BYTE *, _WORD *, _QWORD))loc_14094DF40)(
        shaCtx, tpmtPublic + 51, (unsigned __int16)tpmtPublic[50]);
    ((void (__fastcall *)(_BYTE *, __int16 *, __int64))loc_14094DF40)(shaCtx, &defaultRsaExp_hi, 3);
  }
  else
  {
    if ( tpmtPublic[2] != 35 )                           // TPM_ALG_ECC (0x0023 == 35)
      goto CLEANUP;
    // Hash ECC public point X (tpmtPublic + 51) || Y (tpmtPublic + 116)
    ((void (__fastcall *)(_BYTE *, _WORD *, _QWORD))loc_14094DF40)(
        shaCtx, tpmtPublic + 51, (unsigned __int16)tpmtPublic[50]);
    ((void (__fastcall *)(_BYTE *, _WORD *, __int64))loc_14094DF40)(
        shaCtx, tpmtPublic + 116, (unsigned __int16)tpmtPublic[115]);
  }

  // Finalize SHA-256 -> Base64 -> RFC 4648 Base64url ('/' -> '_', '+' -> '-')
  __int64 b64 = ((__int64 (__fastcall *)(_BYTE *, int *, const char *))loc_14094DFE0)(
                    shaCtx, &dword_14116172C, "base64");
  ((void (__fastcall *)(_BYTE *, __int64))loc_14094CF80)(b64Obj, b64);
  ((void (__fastcall *)(_BYTE *, __int16 *, const char *))loc_14094D260)(b64Obj, &word_1423C0D64, "_");
  ((void (__fastcall *)(_BYTE *, const char *, const wchar_t *))loc_14094D260)(b64Obj, "+", L"-");
  sub_14094D3A0(b64Obj, "ANSI"); // URL-encode trailing '=' padding -> "%3D"

  // Prefix with "https://ekop.intel.com/ekcertservice/" (37 bytes)
  sub_14038B6E0(outUrl, 0x25u, 0, (__int64)"https://ekop.intel.com/ekcertservice/", 37);
  const char *encoded = (const char *)sub_14094D1F0(b64Obj);
  sub_140389A60(outUrl, (__int64)encoded, strlen(encoded));
  ((void (__fastcall *)(_BYTE *))loc_14094D070)(b64Obj);

CLEANUP:
  ((void (__fastcall *)(_BYTE *))loc_14094DE60)(shaCtx);
  return outUrl;
}
```

### 8.3 AMD fTPM EK URL builder (`sub_1409202D0`) and modulus check (`sub_14091FDE0`)

**Decompiled C (`sub_1409202D0` — AMD `00 00 22 22` / `00 00 44 44` Prefixed AIA URL):**
```c
__int64 *__fastcall sub_1409202D0(__int64 *a1, __int64 a2)
{
  ((void (__fastcall *)(_BYTE *))loc_14094DE00)(v15);           // SHA-256 hash context
  if ( *(_WORD *)(a2 + 4) == 1 )                                // TPM_ALG_RSA (1)
  {
    v18 = 572653568;                                            // 0x22220000 LE -> bytes: 00 00 22 22
    ((void (__fastcall *)(_BYTE *, int *, __int64))loc_14094DF40)(v15, &v18, 4);
    v6 = *(_DWORD *)(a2 + 96);                                  // RSA exponent (defaults to 65537 if 0)
    if ( v6 == 0 ) v6 = 65537;
    // 4-byte Big-Endian exponent conversion:
    HIBYTE(v18) = v6; BYTE2(v18) = v6 >> 8; BYTE1(v18) = v6 >> 16; LOBYTE(v18) = v6 >> 24;
    ((void (__fastcall *)(_BYTE *, int *, __int64))loc_14094DF40)(v15, &v18, 4);
    v4 = *(unsigned __int16 *)(a2 + 100);                       // modulus size
    v5 = a2 + 102;                                              // modulus bytes
  }
  else
  {
    if ( *(_WORD *)(a2 + 4) != 35 ) goto LABEL_13;              // TPM_ALG_ECC (35)
    v18 = 1145307136;                                           // 0x44440000 LE -> bytes: 00 00 44 44
    ((void (__fastcall *)(_BYTE *, int *, __int64))loc_14094DF40)(v15, &v18, 4);
    ((void (__fastcall *)(_BYTE *, __int64, _QWORD))loc_14094DF40)(v15, a2 + 102, *(unsigned __int16 *)(a2 + 100)); // X
    v4 = *(unsigned __int16 *)(a2 + 230);                       // Y size
    v5 = a2 + 232;                                              // Y bytes
  }
  ((void (__fastcall *)(_BYTE *, __int64, __int64))loc_14094DF40)(v15, v5, v4);
  v8 = ((__int64 (__fastcall *)(_BYTE *, int *, const char *))loc_14094DFE0)(v15, &dword_14116172C, "hex");
  // "https://ftpm.amd.com/pki/aia/" (29 B) + first 32 lowercase hex chars (16-byte SHA-256 prefix):
  sub_14038B6E0((_DWORD)a1, 29, v17, (unsigned int)aHttpsFtpmAmdCo, 29);
  v13 = sub_14094D1F0(v16);
  sub_140389A60(a1, v13, 32);
  return a1;
}
```

**Decompiled C (`sub_14091FDE0` — X.509 Certificate ↔ Hardware EK RSA Modulus Binding Check):**
```c
__int64 __fastcall sub_14091FDE0(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  unsigned __int8 v6 = 0;
  // v14 = CkCert, v15 = CkXml, v12/v13 = CkBinData
  if ( ((unsigned __int8 (__fastcall *)(_BYTE *, _QWORD, _QWORD))loc_14094DD60)(
         v14, *(_QWORD *)a2, *(_DWORD *)(a2 + 8) - (unsigned int)*(_QWORD *)a2) != 0 ) // CkCert::LoadFromBinary(der)
  {
    v7 = ((__int64 (__fastcall *)(_BYTE *))loc_14094DCD0)(v14); // CkCert::ExportPublicKey() -> CkPublicKey*
    if ( v7 != 0 )
    {
      v9 = ((__int64 (__fastcall *)(__int64))loc_14094EC90)(v7); // CkPublicKey::getXml()
      ((void (__fastcall *)(_BYTE *, __int64))loc_14094EA60)(v15, v9); // CkXml::LoadXml(xml)
      v10 = ((__int64 (__fastcall *)(_BYTE *, const char *))loc_14094EB30)(v15, "Modulus"); // <Modulus> tag
      if ( v10 != 0 )
      {
        ((void (__fastcall *)(_BYTE *, __int64, const char *))loc_14094D7A0)(v12, v10, "base64"); // Cert RSA Modulus
        ((void (__fastcall *)(_BYTE *, _QWORD, _QWORD))loc_14094D6F0)(
          v13, *(_QWORD *)(*(_QWORD *)a1 + 40LL),               // Hardware TPM EK Modulus
          *(_DWORD *)(*(_QWORD *)a1 + 48LL) - (unsigned int)*(_QWORD *)(*(_QWORD *)a1 + 40LL));
        if ( ((unsigned __int8 (__fastcall *)(_BYTE *, _BYTE *))loc_14094D900)(v12, v13) != 0 ) // CkBinData::ContentsEqual
        {
          *(_BYTE *)(*(_QWORD *)a1 + 1456LL) = 1;               // m_ekModulusVerified = true
          v6 = 1;
        }
      }
    }
  }
  return v6;
}
```

---

### 8.4 Local attestation key (`"faceit-ak"`), `PlatformQuoteKeys`, TBS, and TCG boot logs

In addition to the online EK client, `faceitservice.exe` calls the Windows CNG Platform Crypto Provider and TPM Base Services (`tbs.dll`) directly:

1. **Persisted TPM RSA Machine Key (`"faceit-ak"`):**
   - At `0x14090FBE7` (`sub_14090FAF0`), the binary copies the 9-byte SSO string **`"faceit-ak"`** (`.rdata 0x141274B78`) and allocates a `0x6D8`-byte attestation context.
   - At `0x14091830C..0x140918313` (`sub_1409170D0`), it opens **`L"Microsoft Platform Crypto Provider"`** (`.rdata 0x1423C3430`) via delay-loaded `NCryptOpenStorageProvider`, creates or opens the persisted TPM-backed **`"RSA"`** key with `dwFlags = 0x20` (`NCRYPT_MACHINE_KEY_FLAG`) via `NCryptCreatePersistedKey` (`0x14091997F`), and exports its public key material via `NCryptExportKey` (`0x140919232`, `0x14091927B`).
2. **`PlatformQuoteKeys` Registry Enumeration (`0x14040298F`):**
   - Opens `HKLM\SYSTEM\CurrentControlSet\Services\TPM\PlatformQuoteKeys` (`.rdata 0x1423C33C0`) with `KEY_READ | KEY_WOW64_64KEY` (`0x20119`) via `RegOpenKeyExW` (`0x14040299D`).
3. **Raw TPM Command Submission (`0x14035B96A`):**
   - Calls delay-loaded `tbs.dll!Tbsip_Submit_Command` with `Locality = 0` (`TBS_COMMAND_LOCALITY_ZERO`) and `Priority = 0xC8` (`200 = TBS_COMMAND_PRIORITY_NORMAL`).
4. **Dual-Pass TCG Measured-Boot Event Logs (`0x140400320` & `0x14091F0C0`):**
   - Both the lifted helper (`sub_140400320` at `0x147021860`) and native helper (`sub_14091F0C0`) query `TBS_TCGLOG_SRTM_CURRENT (0)` and `TBS_TCGLOG_SRTM_BOOT (2)` via `Tbsi_Get_TCG_Log_Ex`. `sub_140400320` also resolves the Windows 11 `Tbsi_Get_TCG_Logs` export dynamically via `GetModuleHandleW(L"tbs.dll")` and `GetProcAddress`.

**Raw x86-64 Disassembly — `"faceit-ak"`, CNG Provider, `PlatformQuoteKeys`, and Raw TBS Submission:**
```asm
; 1. Load 9-byte key name "faceit-ak" (0x141274B78) & allocate 0x6D8-byte context
0x14090FBD7: mov     qword ptr [rcx+20h], 9                  ; std::string::_Mysize = 9 ("faceit-ak")
0x14090FBDF: mov     qword ptr [rcx+28h], 0Fh                ; std::string::_Myres  = 15 (SSO)
0x14090FBE7: movsd   xmm0, cs:qword_141274B78                ; "faceit-a"
0x14090FBEF: movsd   qword ptr [rcx+10h], xmm0
0x14090FBF4: movzx   eax, cs:byte_141274B80                  ; 'k'
0x14090FBFB: mov     [rcx+18h], al
0x14090FC02: mov     ecx, 6D8h
0x14090FC07: call    ??2@YAPEAX_K@Z                          ; operator new(0x6D8)

; 2. Open "Microsoft Platform Crypto Provider" & persist TPM RSA key "faceit-ak"
0x140918309: xor     r8d, r8d                                ; dwFlags = 0
0x14091830C: lea     rdx, pszProviderName                    ; L"Microsoft Platform Crypto Provider"
0x140918313: call    NCryptOpenStorageProvider               ; phProvider = r15 + 0x50
...
0x14091995D: lea     rdx, [rbx+58h]                          ; phKey
0x140919961: mov     [rsp+0B8h+var_90], 20h                  ; dwFlags = NCRYPT_MACHINE_KEY_FLAG (0x20)
0x140919969: mov     [rsp+0B8h+dwLegacyKeySpec], 0
0x140919971: mov     r9, rdi                                 ; pszKeyName = L"faceit-ak"
0x140919974: lea     r8, pszAlgId                            ; L"RSA"
0x14091997B: mov     rcx, [rbx+50h]                          ; hProvider
0x14091997F: call    NCryptCreatePersistedKey

; 3. Query HKLM\SYSTEM\CurrentControlSet\Services\TPM\PlatformQuoteKeys
0x140402986: mov     r9d, 20119h                             ; KEY_READ | KEY_WOW64_64KEY
0x14040298C: xor     r8d, r8d
0x14040298F: lea     rdx, SubKey                             ; L"SYSTEM\CurrentControlSet\Services\TPM\PlatformQuoteKeys"
0x140402996: mov     rcx, 0FFFFFFFF80000002h                 ; HKEY_LOCAL_MACHINE
0x14040299D: call    cs:RegOpenKeyExW

; 4. Submit raw TPM 2.0 command buffer via TBS
0x14035B949: mov     eax, [rsi+70h]                          ; cbCommand
0x14035B94C: mov     rcx, [rsi+60h]                          ; hContext
0x14035B950: mov     r9, [rsi+68h]                           ; pabCommand
...
0x14035B95E: mov     [rsp+20h], eax
0x14035B962: xor     edx, edx                                ; Locality = TBS_COMMAND_LOCALITY_ZERO (0)
0x14035B964: mov     r8d, 0C8h                               ; Priority = TBS_COMMAND_PRIORITY_NORMAL (200)
0x14035B96A: call    Tbsip_Submit_Command
```

**Devirtualized C (`sub_140400320` @ `0x147021860` — Current + Boot TCG Logs & Dynamic `Tbsi_Get_TCG_Logs`):**
```c
__int64 __fastcall sub_140400320(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  int v8 = imp_GetCurrentThreadId();
  imp_AcquireSRWLockExclusive(a1 + 552);
  *(_DWORD *)(a1 + 608) = v8;
  ++*(_DWORD *)(a1 + 612);

  tbs_dll_handle = imp_LoadLibraryExA((unsigned __int64)"tbs.dll", 0, 0);
  Tbsi_Get_TCG_Log_Ex = imp_GetProcAddress(tbs_dll_handle, (unsigned __int64)"Tbsi_Get_TCG_Log_Ex");
  // Note: Tbsi_Get_TCG_Log_Ex takes 3 args (4th arg a4/0 is a lifted Win64 ABI artifact).
  // The second call in each pair shows pbOutput=0 because the emulator stub left size a3a=0.
  imp_Tbsi_Get_TCG_Log_Ex(0, 0, (unsigned __int64)&a3a, a4);   // TBS_TCGLOG_SRTM_CURRENT (0) size query
  imp_Tbsi_Get_TCG_Log_Ex(0, 0, (unsigned __int64)&a3a, a4);   // read pass (pbOutput folded to 0)

  ModuleHandleW = imp_GetModuleHandleW((unsigned __int64)L"tbs.dll");
  imp_GetProcAddress(ModuleHandleW, (unsigned __int64)"Tbsi_Get_TCG_Logs");
  imp_Tbsi_Get_TCG_Logs(0, (unsigned __int64)a2a, 0, 0);       // Multi-log Windows 11 API

  imp_Tbsi_Get_TCG_Log_Ex(2u, 0, (unsigned __int64)&a3a, 0);   // TBS_TCGLOG_SRTM_BOOT (2) size query
  imp_Tbsi_Get_TCG_Log_Ex(2u, 0, (unsigned __int64)&a3a, 0);   // read pass (pbOutput folded to 0)
  return *(_QWORD *)(a1 + 48);
}
```

**Decompiled C (`sub_14091F0C0` — Two-Pass Size-Query & Read):**
```c
bool __fastcall sub_14091F0C0(__int64 logType, __int64 *outVec)
{
  unsigned int cbLog = 0;
  if ( (unsigned int)Tbsi_Get_TCG_Log_Ex((unsigned int)logType, 0, &cbLog) != 0 )
    return false;
  // Grow std::vector<uint8_t> to cbLog bytes if needed, then read log buffer:
  return (unsigned int)Tbsi_Get_TCG_Log_Ex((unsigned int)logType, *outVec, &cbLog) == 0;
}
```

---

### 8.5 Linked `tpm2-tss` (`tss2-mu`), `TpmCoreProvisioning.dll`, and `Tbsi_Create_Windows_Key`

Two additional ranges (`0x140352000..0x14035BA00` and `0x140920DA0..0x140922540`) handle TPM command marshaling and NV provisioning:

1. **Embedded TCG `tpm2-tss` Wire Marshaler (`tss2-mu` / `tss2-sys`, `0x140352000..0x14035BA00`):**
   - Immediately between the Rust `weaver-probe` crate (`0x140001000..0x140352000`) and FACEIT's C++ code (`0x14035BA00..`), the binary statically links the TCG TPM 2.0 Software Stack (`tpm2-tss`).
   - Verified by exact TCG layer-9 (`TSS2_MU_RC_LAYER = 9 << 16 = 0x90000`) return codes **`589829` (`0x00090005 = TSS2_MU_RC_BAD_REFERENCE`)** and **`589830` (`0x00090006 = TSS2_MU_RC_INSUFFICIENT_BUFFER`)** and `_byteswap_ulong` Big-Endian integer serialization in `sub_140356D6E` and `sub_1403547C5`, feeding raw TPM 2.0 command buffers directly into `Tbsip_Submit_Command` (`0x14035B96A`).
2. **Closed-Loop Windows EK NV-RAM Provisioning (`TpmCoreProvisioning.dll!TpmCertInstallNvEkCerts`, `0x140920DCD` → `0x1409224E0`):**
   - `.rdata 0x1423C3348..0x1423C3398` embeds internal Windows provisioning symbol names (`TpmCoreProvisioning.dll`, `TpmRetrieveEkCertificate`, `TpmIsReadyInformation`, `TpmCertInstallNvEkCerts`).
   - Inside `sub_140920890` (`0x140920DCD`), `faceitservice.exe` calls lazy-resolver thunk `sub_1409224E0`, which loads `TpmCoreProvisioning.dll`, resolves `TpmCertInstallNvEkCerts` into `qword_14252E2D0`, and persists EK certificates directly into TPM NV RAM so future boots resolve at Tier 1 offline.
3. **On-Demand Windows TPM Key Creation (`tbs.dll!Tbsi_Create_Windows_Key`, `0x140921D90`):**
   - If reading a persistent TPM handle (`*(uint32_t *)(a1 + 8)`) fails on first attempt, `sub_140921D90` dynamically resolves the undocumented `tbs.dll!Tbsi_Create_Windows_Key` export, provisions the key handle inside the TPM, and immediately retries reading the 616-byte public structure.

```mermaid
sequenceDiagram
    participant ORCH as EK & AK Orchestrator
    participant TSS as TCG tpm2-tss (tss2-mu)
    participant TBS as Windows TBS (tbs.dll)
    participant PROV as TpmCoreProvisioning.dll
    participant PKI as ekop.intel.com / ftpm.amd.com

    ORCH->>TSS: Marshal TPM2 cmd (big-endian, TSS2_RC 0x90005/6)
    TSS->>TBS: Tbsip_Submit_Command(Locality=0, Priority=200)
    alt Persistent TPM Key Missing (0x140921D90)
        ORCH->>TBS: GetProcAddress("Tbsi_Create_Windows_Key")(keyHandle)
        ORCH->>TSS: Retry TPM2_ReadPublic (616-byte Public Key Struct)
    end
    alt NV EK Certificate Missing (0x140920DCD)
        ORCH->>PROV: TpmCertInstallNvEkCerts() via Lazy Thunk 0x1409224E0
        ORCH->>PKI: Tier 3 HTTPS GET (RSA/ECC EK cert, AMD AIA)
        PKI-->>ORCH: Vendor X.509 EK cert -> modulus match (0x14091FDE0)
    end
```

**Decompiled C (`sub_140356D6E` & `sub_140921D90`):**
```c
// 1. 0x140356D6E: TCG tpm2-tss Big-Endian UINT32 wire marshaler
__int64 __fastcall sub_140356D6E(
        unsigned int val, __int64 buf, unsigned __int64 bufSize, unsigned __int64 *offset)
{
  unsigned __int64 cur = offset ? *offset : 0;
  if ( !offset && buf == 0 )
    return 589829; // 0x00090005 == TSS2_MU_RC_BAD_REFERENCE
  if ( buf != 0 )
  {
    if ( bufSize < cur || bufSize - cur < 4 )
      return 589830; // 0x00090006 == TSS2_MU_RC_INSUFFICIENT_BUFFER
    *(_DWORD *)(buf + cur) = _byteswap_ulong(val); // TPM 2.0 network/big-endian byte order
  }
  if ( offset )
    *offset = cur + 4;
  return 0; // TSS2_RC_SUCCESS
}

// 2. 0x140921D90 (summarized pseudocode): On-demand Windows TPM key provisioning via tbs.dll!Tbsi_Create_Windows_Key
__int64 __fastcall sub_140921D90(__int64 ctx, __int64 outPub616, _DWORD *outHandle)
{
  unsigned int keyHandle = *(_DWORD *)(ctx + 8);
  // Internal TPM2_ReadPublic helper call:
  unsigned int rc = internal_tpm_read_public(*(_QWORD *)(ctx + 16), keyHandle, 0, pubBuf, ...);
  if ( rc != 0 )
  {
    HMODULE hTbs = LoadLibraryW(L"tbs.dll");
    unsigned int (__fastcall *pCreateWinKey)(unsigned int) =
        (unsigned int (__fastcall *)(unsigned int))GetProcAddress(hTbs, "Tbsi_Create_Windows_Key");
    *(_QWORD *)ctx = (__int64)pCreateWinKey;
    if ( pCreateWinKey && pCreateWinKey(keyHandle) == 0 )
      rc = internal_tpm_read_public(*(_QWORD *)(ctx + 16), keyHandle, 0, pubBuf, ...);
  }
  if ( rc == 0 )
    *outHandle = keyHandle;
  memcpy((void *)outPub616, pubBuf, 616);
  return rc;
}
```

---

## 9. ICMPv4 Traceroute (`sub_140413AE0` / `.grfn1 0x14282CA69`)

The ICMPv4 traceroute routine is virtualized in `.grfn1` (`0x14282CA69`). Emulating it to `RET` (`2.5M` instructions) alongside devirtualized C (`sub_140413AE0`) proves every wire and API parameter:

- **Dynamic API Resolution:** `WS2_32.dll` (`getaddrinfo`, `freeaddrinfo`, `inet_ntop`) and `IPHLPAPI.DLL` (`IcmpCreateFile`, `IcmpSendEcho2`, `IcmpCloseHandle`).
- **DNS Resolution & Error Path:** Resolves target hostname via `getaddrinfo(host, NULL, &hints, &res)`; on failure emits 64-bit string immediates (`0x742064656c696146` = `"Failed t"`, `0x766c6f736572206f` = `"o resolv"`) constructing **`"Failed to resolve host: <host>"`**.
- **ICMP Probe Parameters (Live Unicorn Proof):**
  - Constant payload: **`"icmp-trace-packet\0"` (`18 bytes`)**
  - `IP_OPTION_INFORMATION`: `Ttl = 1..max_hops`, `Tos = 0`, `Flags = 0`, `OptionsSize = 0`
  - Reply buffer size: **`58 bytes`** (`sizeof(ICMP_ECHO_REPLY)` + `18-byte` echo payload)
  - Timeout: **`1,000 ms`** (`0x3E8`)
  - **3 consecutive ICMP probes per TTL hop:** Each responding hop's IPv4 address is formatted with `inet_ntop`, and the 3 RTT measurements (ms) populate **`Msg#68` (`TraceHop`: `string hop_ip` + `packed repeated int32 rtt_ms`)** inside **`Msg#67` (`TraceEvent`)** for upload to `https://analytics.faceitanalytics.com/v3/events`.

**Lifted C (`sub_140413AE0`):**
```c
uint64_t sub_140413AE0(
    uint64_t arg1_rcx, uint64_t arg2_rdx, uint64_t arg3_r8, uint64_t arg4_r9)
{
    uint8_t local_buf[0x400];
    uint64_t hWs2 = (*(volatile uint64_t *)(&qword_14252AF00));
    if (!hWs2) {
        hWs2 = ((dv_api_fn3)g_dv_iat[67])((uint64_t)(uintptr_t)("WS2_32.dll"), 0, 0); // LoadLibraryExA
        *(volatile uint64_t *)(&qword_14252AF00) = hWs2;
    }
    uint64_t pGetAddrInfo = ((dv_api_fn2)g_dv_iat[44])(hWs2, (uint64_t)(uintptr_t)("getaddrinfo")); // GetProcAddress
    *(volatile uint64_t *)(&qword_142526670) = pGetAddrInfo;
    uint64_t host_ptr = (*(volatile uint64_t *)(uintptr_t)(arg3_r8));
    uint64_t gai_rc = ((dv_api_fn4)g_dv_iat[118])(host_ptr, 0,
        (uint64_t)(uintptr_t)(&local_buf[0x1c8]), (uint64_t)(uintptr_t)(&local_buf[0xe8])); // getaddrinfo
    // Error branch: "Failed t" + "o resolv" + "e host: " + host
    *(volatile uint64_t *)(uintptr_t)(err_buf)     = 0x742064656c696146ULL; // "Failed t"
    *(volatile uint64_t *)(uintptr_t)(err_buf + 8) = 0x766c6f736572206fULL; // "o resolv"
    // Success branch (live Unicorn trace): freeaddrinfo -> inet_ntop -> IcmpCreateFile
    // -> for ttl=1..N: for probe=0..2: IcmpSendEcho2(h, 0,0,0, dst, "icmp-trace-packet", 18, &opt{ttl}, rbuf, 58, 1000)
    // -> inet_ntop(hop_ip) -> IcmpCloseHandle
}
```

---

### 9.1 Winsock 2.2 init by export ordinal (`0x73` = `115`, `WSAStartup`)

Immediately preceding the traceroute engine (`sub_140413AE0`), the Griffin-devirtualized initializer **`sub_140413A50`** (`0x1470271E0`, original `0x140413A50`) avoids referencing `"WSAStartup"` by string name altogether, instead calling `GetProcAddress(hWs2, (LPCSTR)0x73)` (Windows `WS2_32.dll` export ordinal **`115`**, which maps to `WSAStartup`) and initializing Winsock version **`0x0202`** (`2.2`).

**Devirtualized C (`sub_140413A50` @ `0x1470271E0`):**
```c
__int64 __fastcall sub_140413A50(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  unsigned __int64 Library;
  unsigned __int64 wsaData[46];
  _DWORD dst[134];

  sub_147000000(dst, 0x40u);
  *(_DWORD *)(a1 + 72) = -1;
  *(_DWORD *)a1 = 2; // AF_INET
  dst[0] = 0;
  if ( WS2_32_dll_handle != 0 )
  {
    Library = WS2_32_dll_handle;
  }
  else
  {
    Library = imp_LoadLibraryExA((unsigned __int64)"WS2_32.dll", 0, 0);
    WS2_32_dll_handle = Library;
  }
  // Export ordinal 0x73 (115) in WS2_32.dll == WSAStartup
  WSAStartup = (int (__stdcall *)(WORD, LPWSADATA))imp_GetProcAddress(Library, 0x73u);
  // WSAStartup(MAKEWORD(2,2), &wsaData) — a3, a4 are lifted 4-register ABI artifacts
  imp_GetProcAddress_Target(0x202u, (unsigned __int64)wsaData, a3, a4);
  return a1;
}
```

---

## 10. Host Network Inventory, Hardening, Archives, and Event Logs

```mermaid
flowchart LR
    subgraph NET_INV["Active Host Network & Hardware Telemetry"]
        TCP["TCP/UDP Owner-PID Tables
GetExtendedTcpTable / UdpTable"]
        NIC["GetIfTable2 + SMBIOS 'RSMB'
0x1403A20B0 / 0x1403A2C80"]
        REG["NIC Registry GUID Correlation
ole32!StringFromGUID2"]
        ICMP["ICMPv4 Traceroute
WS2_32 Ord 0x73 + IcmpSendEcho2"]
    end

    subgraph HARDEN["Transport Hardening & Proxy"]
        LSP["Anti-LSP & Mitigation
WSCSetApplicationCategory"]
        PRX["WinHTTP System Proxy
WinHttpGetProxyForUrl (0x140618A60)"]
    end

    subgraph PKG_EVT["Archives, Drivers, Signatures & Event Logs"]
        TAR["libarchive + zstd Unpacker
ARCHIVE_READ_MAGIC 0xDEB0C5"]
        IOMMU["Qt Resource Extraction
:/drivers/FACEIT_IOMMU.sys"]
        CAT["Authenticode Catalog & Issuer
CryptCATAdminAcquireContext"]
        EVT["Live Event Log Subscription
wevtapi!EvtSubscribe / EvtRender"]
    end

    TCP --> WS_PIPE["Backend WebSocket / Protobuf Pipeline"]
    NIC --> REG --> WS_PIPE
    ICMP --> WS_PIPE
    LSP -.->|"Protects Sockets"| WS_PIPE
    PRX -.->|"Configures HTTP/WS Proxy"| WS_PIPE
    TAR --> IOMMU
    CAT --> WS_PIPE
    EVT --> WS_PIPE
```

### 10.1 TCP and UDP owner-PID tables (`sub_14041B3E0`, `sub_14041B7E0`)

Two virtualized routines enumerate every active IPv4 TCP and UDP socket along with its owning process PID using the standard double-call sizing pattern (`ERROR_INSUFFICIENT_BUFFER = 122`):
- **`sub_14041B3E0`:** `IPHLPAPI.DLL!GetExtendedTcpTable(pTcpTable, &dwSize, bOrder=TRUE (1), ulAf=AF_INET (2), TableClass=TCP_TABLE_OWNER_PID_ALL (5), Reserved=0)`
- **`sub_14041B7E0`:** `IPHLPAPI.DLL!GetExtendedUdpTable(pUdpTable, &dwSize, bOrder=TRUE (1), ulAf=AF_INET (2), TableClass=UDP_TABLE_OWNER_PID (1), Reserved=0)`

**Lifted C (`sub_14041B3E0` and `sub_14041B7E0`):**
```c
// sub_14041B3E0 — GetExtendedTcpTable(NULL, &size, TRUE, AF_INET=2, TCP_TABLE_OWNER_PID_ALL=5, 0)
uint64_t sub_14041B3E0(...) {
    if (!qword_14252AED8)
        qword_14252AED8 = LoadLibraryExA("IPHLPAPI.DLL", 0, 0);
    qword_1425263A0 = GetProcAddress(qword_14252AED8, "GetExtendedTcpTable");
    GetExtendedTcpTable(NULL, &local_buf[0xa0], 1 /* bOrder */, 2 /* AF_INET */ /* , 5, 0 */);
    // On 122 (ERROR_INSUFFICIENT_BUFFER): HeapAlloc + second GetExtendedTcpTable call populates owner-PID table
}

// sub_14041B7E0 — GetExtendedUdpTable(NULL, &size, TRUE, AF_INET=2, UDP_TABLE_OWNER_PID=1, 0)
uint64_t sub_14041B7E0(...) {
    if (!qword_14252AED8)
        qword_14252AED8 = LoadLibraryExA("IPHLPAPI.DLL", 0, 0);
    qword_142526390 = GetProcAddress(qword_14252AED8, "GetExtendedUdpTable");
    GetExtendedUdpTable(NULL, &local_buf[0xa0], 1 /* bOrder */, 2 /* AF_INET */ /* , 1, 0 */);
}
```

### 10.2 SMBIOS (`'RSMB'`) and NIC inventory (`sub_1403A20B0`, `sub_1403A2C80`, `sub_140640D00`)

- **`sub_1403A20B0` (Combined Hardware + NIC Fingerprinter):** Devirtualized `sub_1403A20B0` allocates a `0x800`-byte buffer tagged with **`0x424D5352` (`'RSMB'` — Raw SMBIOS Firmware Table signature)** and immediately calls `IPHLPAPI.DLL!GetIfTable2` (followed by `FreeMibTable`) to harvest physical adapter MAC addresses, LUIDs, interface types, and aliases. `GetIfTable2` is also called from four WebSocket handlers (`0x1403E8290`, `0x1403E8750`, `0x1403EA5F0`, `0x1403EAF00`).
- **`sub_140640D00` (Qt6 `QNetworkInterface`):** Enumerates all IPv4/IPv6 unicast addresses, MTU, `PhysicalAddressLength`, and address lifetimes (`PreferredLifetime`/`ValidLifetime`) via `GetAdaptersAddresses`.

**Devirtualized Native C (`sub_1403A20B0` — `'RSMB'` + `GetIfTable2`):**
```c
uint64_t sub_1403A20B0(...) {
    uint64_t buf = HeapAlloc(qword_142533698, 0, 0x800ULL);
    if (buf) {
        *(volatile uint32_t *)(buf + 0x0ULL) = 0x424D5352ULL;   // 'RSMB' (SMBIOS table tag)
        *(volatile uint32_t *)(buf + 0x4ULL) = 0x1ULL;
        *(volatile uint32_t *)(buf + 0xcULL) = 0x800ULL;
        // ... (firmware-table query call elided in lifted trace)
        HeapFree(qword_142533698, 0, buf);
        qword_14252AED8 = LoadLibraryExA("IPHLPAPI.DLL", 0, 0);
        qword_142526368 = GetProcAddress(qword_14252AED8, "GetIfTable2");
        GetIfTable2(&local_buf[0x0], ...);                      // MIB_IF_TABLE2 physical NIC inventory
        return 0;
    }
}
```

### 10.3 Winsock2 anti-LSP and extension-point mitigation (`sub_14035BC90`)

During service startup, `sub_14035BC90` hardens the process against third-party Winsock Layered Service Providers (LSPs) and legacy global DLL extension hooks:
1. Retrieves its own image path via `GetModuleFileNameW(NULL, path, 0x104)` and invokes dynamically resolved **`WS2_32.dll!WSCSetApplicationCategory`** to opt out of third-party Winsock LSP interception.
2. Immediately calls **`SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy /* 8 */, &policy, 4)`** to block AppInit_DLLs and legacy extension-point injection into the service process.

**Lifted C (`sub_14035BC90`):**
```c
uint64_t sub_14035BC90(...) {
    uint8_t local_buf[0x400];
    if (*(volatile uint32_t *)(&dword_142518190) < 3) {
        uint64_t hMod = GetModuleHandleW(NULL);
        GetModuleFileNameW(hMod, &local_buf[0xc], 0x104ULL /* MAX_PATH */);
        uint64_t hWs2 = LoadLibraryExA("WS2_32.dll", 0, 0);
        qword_14252AF00 = hWs2;
        qword_142526698 = GetProcAddress(hWs2, "WSCSetApplicationCategory");
        // Winsock2 Anti-LSP (7-arg API truncated to 4 register args in lifted trace)
        WSCSetApplicationCategory(&local_buf[0xc], 0x104ULL, 0, 0 /*, ... */);
        return SetProcessMitigationPolicy(8 /* ProcessExtensionPointDisablePolicy */, &local_buf[0x0], 4);
    }
    return (uint64_t)(uintptr_t)(&local_buf[0xc]);
}
```

### 10.4 System proxy lookup (`sub_140618A60`) and registry watch (`sub_1406162D0`)

Qt6's proxy backend (`sub_1406162D0`, `sub_140618A60`) queries Windows proxy settings via `WinHttpGetIEProxyConfigForCurrentUser` / `WinHttpGetProxyForUrl` and monitors live registry changes via `WaitForMultipleObjects` across three hives:
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` (`-2147483647`)
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings` (`-2147483646`)
- `HKLM\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings` (`-2147483646`)

---

- **PAC / WPAD Resolution (`sub_140618A60`, `372` decompiled lines):** Invokes delay-loaded `WINHTTP.dll!WinHttpGetProxyForUrl` at `0x140619115`, `0x140619175`, and `0x1406191BD` alongside `WinHttpGetIEProxyConfigForCurrentUser` and `WinHttpGetDefaultProxyConfiguration` to resolve per-URL enterprise proxy rules for Qt6 HTTP/WebSocket traffic.

### 10.5 NIC registry class GUID lookup (`sub_1403A1650`)

In addition to enumerating `MIB_IF_ROW2` entries via `GetIfTable2`, **`sub_1403A1650`** (`0x147015DD0`, original `0x1403A1650`) correlates every adapter's `InterfaceGuid` against the Windows PnP network class registry tree:
- Decrypts the `xorstr` path (`0x1403A1AB0`): **`SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\`** (`GUID_DEVCLASS_NET`).
- Dynamically loads `ole32.dll` and resolves `StringFromGUID2` to format each 16-byte `GUID` into a 38-character (`39` with NUL) UTF-16 `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` subkey name inside a `0x28`-WCHAR buffer, then opens `HKLM\...\{4D36E972-...}\{GUID}` via `RegOpenKeyExW` to inspect connection metadata, PnP instance IDs, and virtual/TAP/VPN adapter traits.

**Devirtualized C (`sub_1403A1650` @ `0x147015DD0`):**
```c
__int64 __fastcall sub_1403A1650(
        unsigned __int64 a1, unsigned __int64 pInterfaceGuid, unsigned __int64 a3, unsigned __int64 a4)
{
  unsigned __int64 guidBuf[87]; // UTF-16 output buffer; StringFromGUID2 is capped at 0x28 WCHARs

  if ( ole32_dll_handle == 0 )
    ole32_dll_handle = imp_LoadLibraryExA((unsigned __int64)"ole32.dll", 0, 0);

  StringFromGUID2 = (int (__stdcall *)(const GUID *const, LPOLESTR, int))imp_GetProcAddress(
      ole32_dll_handle, (unsigned __int64)"StringFromGUID2");
  imp_StringFromGUID2(pInterfaceGuid, (unsigned __int64)guidBuf, 0x28u, a4); // a4 = lifted ABI artifact (3-arg API)
  return 0;
}
```

### 10.6 Embedded `tar.zst` reader (`sub_1403667F0`) and driver resource extraction (`sub_14039C9A0`)

`faceitservice.exe` embeds both a statically linked **`libarchive` + `zstd`** decompression engine (used to unpack downloaded update/signature packages) and an embedded kernel driver image inside its Qt resource bundle:
1. **`sub_1403667F0` (`0x147003260`, orig `0x1403667F0`):** Allocates a `0x858`-byte `archive_read` object stamped with `ARCHIVE_READ_MAGIC` (`14594245` = `0xDEB0C5`), registers the `"zstd"` decompression filter (`v7[32] = "zstd"`) and `"tar"` format parser (`v7[84] = "tar"`), and logs the `xorstr` error `"Failed to open tar.zst archive"` (`0x1403676B0`) on failure.
2. **`sub_14039C9A0` (`0x147015130`, orig `0x14039C9A0`):** Extracts the embedded Qt resource **`":/drivers/FACEIT_IOMMU.sys"`** (`"Failed to extract driver: %1"`) while companion routine `0x140365020` manages the main **`\System32\Drivers\FACEIT.sys`** installation path.

**Devirtualized C (`sub_1403667F0` @ `0x147003260` — `libarchive` `tar.zst` Reader):**
```c
__int64 __fastcall sub_1403667F0(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  _DWORD *v6 = (_DWORD *)imp_HeapAlloc((unsigned __int64)hHeap, 8u, 0x858u);
  if ( v6 != nullptr )
  {
    _QWORD *v7 = (_QWORD *)v6;
    *v6 = 14594245;                         // 0x00DEB0C5 == ARCHIVE_READ_MAGIC (libarchive)
    v6[1] = 1;                              // ARCHIVE_STATE_NEW
    _QWORD *v8 = (_QWORD *)imp_HeapAlloc((unsigned __int64)hHeap, 8u, 0x478u);
    *v8 = v7;
    v7[18] = v8;
    v7[1]  = &off_14126CF90;                // archive_read vtable
    v7[32] = "zstd";                        // archive_read_support_filter_zstd
    v7[33] = &off_14126D648;
    v7[84] = "tar";                         // archive_read_support_format_tar
    v7[86] = &loc_1408F43A0;
    ...
  }
```

### 10.7 Windows Event Log subscription (`wevtapi.dll`) and Authenticode catalog checks

Three additional host-telemetry collectors feed code-integrity and OS event signals into the service's reporting pipeline:
- **Live Event Log Subscription (`sub_14040E960` @ `0x147025020`, orig `0x14040E960`):** Uses delay-loaded `wevtapi.dll!EvtSubscribe` (`0x142526918`) and dynamically resolved `wevtapi.dll!EvtRender` (`0x14702506B`) under an exclusive SRW lock to capture and render Windows Event Log records asynchronously.
- **Driver Catalog Verification (`sub_140397040` @ `0x147013180`, orig `0x140397040`):** Dynamically loads `WINTRUST.dll` and invokes `CryptCATAdminAcquireContext(&hCatAdmin, &DRIVER_ACTION_VERIFY, 0)` using the verified 16-byte GUID at `0x14251CD10` (**`{F750E6C3-38EE-11D1-85E5-00C04FC295EE}`** = `DRIVER_ACTION_VERIFY`) to validate catalog-signed drivers and system binaries.
- **X.509 Issuer Extraction (`sub_140396B90` @ `0x1470130E0`, orig `0x140396B90`):** Loads `CRYPT32.dll` and calls `CertGetNameStringW(pCertContext, 4 /* CERT_NAME_SIMPLE_DISPLAY_TYPE */, 1 /* CERT_NAME_ISSUER_FLAG */, 0, ...)` to extract human-readable signer/issuer names for telemetry.

**Devirtualized C (`sub_140397040` & `sub_140396B90`):**
```c
// 0x147013180 (orig 0x140397040): Acquire DRIVER_ACTION_VERIFY catalog context
__int64 __fastcall sub_140397040(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  unsigned __int64 Library = WINTRUST_dll_handle
      ? WINTRUST_dll_handle
      : (WINTRUST_dll_handle = imp_LoadLibraryExA((unsigned __int64)"WINTRUST.dll", 0, 0));
  CryptCATAdminAcquireContext = (BOOL (__stdcall *)(HCATADMIN *, const GUID *, DWORD))
      imp_GetProcAddress(Library, (unsigned __int64)"CryptCATAdminAcquireContext");
  // &unk_14251CD10 == {F750E6C3-38EE-11D1-85E5-00C04FC295EE} (DRIVER_ACTION_VERIFY)
  imp_CryptCATAdminAcquireContext((unsigned __int64)hCatAdminOut, (unsigned __int64)&unk_14251CD10, 0, a4); // a4 = lifted ABI artifact (3-arg API)
  return 0;
}

// 0x1470130E0 (orig 0x140396B90): Extract X.509 Certificate Issuer Simple Display Name
__int64 __fastcall sub_140396B90(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 pCertContext, unsigned __int64 a4)
{
  unsigned __int64 Library = CRYPT32_dll_handle
      ? CRYPT32_dll_handle
      : (CRYPT32_dll_handle = imp_LoadLibraryExA((unsigned __int64)"CRYPT32.dll", 0, 0));
  CertGetNameStringW = (DWORD (__stdcall *)(PCCERT_CONTEXT, DWORD, DWORD, void *, LPWSTR, DWORD))
      imp_GetProcAddress(Library, (unsigned __int64)"CertGetNameStringW");
  return imp_CertGetNameStringW(pCertContext, 4u /* SIMPLE_DISPLAY_TYPE */, 1u /* ISSUER_FLAG */, 0);
}
```

---

## 11. Local IPC: Encrypted Named Pipes, Service SDDL, and Overlapped `\\.\` Bridge

Lifted routines in `0x14036A7B0..0x1403993C0` and `0x1404040F0..0x140408970` implement two separate local IPC transports:
1. **Layer 1 — Authenticated, AES-128-GCM Encrypted Qt6 Named-Pipe IPC (`QLocalServer` + `QLocalSocket`):** Connects `faceitservice.exe` to user-session UI/client processes, enforcing peer-PID validation (`GetNamedPipeServerProcessId` / `GetNamedPipeClientProcessId`), per-pipe 32-byte CSPRNG session keying (`ADVAPI32!SystemFunction036`), and `id-aes128-GCM` message sealing.
2. **Layer 2 — Raw Win32 Overlapped `\\.\` Device/Pipe Protobuf Bridge (`0x1404040F0..0x140408970`):** Dedicated asynchronous `CreateFileW(FILE_FLAG_OVERLAPPED)` + `GetOverlappedResultEx(2000ms)` bridge carrying Protobuf-serialized telemetry between Ring-3 and the Ring-0 driver (`FACEIT.sys`).

```mermaid
sequenceDiagram
    participant UI as User-Session Client / UI
    participant PIPE as Qt6 Named-Pipe IPC (QLocalServer)
    participant SVC as faceitservice.exe (LocalSystem)
    participant OVL as Overlapped \\.\ Bridge
    participant DRV as FACEIT.sys / FACEIT_IOMMU.sys

    UI->>PIPE: Connect to Named Pipe (WaitNamedPipeW / QLocalSocket)
    PIPE->>SVC: GetNamedPipeClientProcessId / GetNamedPipeServerProcessId
    SVC->>SVC: Generate 32-byte ephemeral key (SystemFunction036)
    UI<<->>PIPE: Encrypted local RPC (OpenSSL id-aes128-GCM)
    PIPE->>SVC: Session Auth, Match State & CS2 gameVersionChanged Signals

    SVC->>OVL: CreateFileW("\\.\...", FILE_FLAG_OVERLAPPED)
    OVL->>DRV: Overlapped WriteFile (Protobuf Command, 2 GB Cap Guard)
    DRV-->>OVL: Overlapped ReadFile + GetOverlappedResultEx (2000 ms)
    OVL-->>SVC: Kernel telemetry -> FACEIT Backend WebSocket
```

### 11.1 Encrypted Qt6 named-pipe IPC (`0x14036A7B0..0x1403993C0`)

- **Server & Client Endpoints:** `sub_140395B80` (`0x1470120D0`, orig `0x140395B80`) constructs the Qt6 `QLocalServer` instance (`0x1405CE5D0`, default backlog `30` / timeout `50`), while `sub_14036A7B0` (`0x1470037C0`), `sub_14036AAC0` (`0x147003F50`), and `sub_14038F410` (`0x1470110E0`) instantiate `QLocalSocket` clients (`0x1405C6EB0`), paired with clean close handlers at `0x14036BEA0`, `0x14036C930`, `0x1403991A0`, and `0x1403993C0` (`QLocalSocket::close` @ `0x1405C8090`).
- **Kernel-Backed Peer Identity & Pipe Lifecycle:** Across `.grfn1` IPC handlers, the service directly invokes `CreateNamedPipeW` (`5` handlers), `ConnectNamedPipe` (`4`), `DisconnectNamedPipe` (`7`), `WaitNamedPipeW` (`1`), **`GetNamedPipeServerProcessId`** (`0x140CA76D8`), and **`GetNamedPipeClientProcessId`** (`0x140CA7828`) to verify the exact PID of the local peer before trusting IPC messages.
- **Per-Pipe AEAD Encryption:** Local pipe frames are not sent in cleartext: `0x14036BF70` seeds a 32-byte key via `SystemFunction036` and `0x140363210` / `0x1403644C0` / `0x14036C9B0` seal pipe payloads with OpenSSL `id-aes128-GCM`.

**Devirtualized C (`sub_140395B80` @ `0x1470120D0` — `QLocalServer` Private Init):**
```c
__int64 __fastcall sub_140395B80(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  unsigned __int64 v5 = imp_HeapAlloc((unsigned __int64)hHeap, 0, 0x10u);
  if ( v5 != 0 )
  {
    *(_QWORD *)imp_HeapAlloc((unsigned __int64)hHeap, 0, 0x118u) = &QObjectData::`vftable';
    ...
    *v6 = &QObjectPrivate::`vftable';
    *(_DWORD *)(v8 + 208) = 30;                // QLocalServerPrivate::maxPendingConnections = 30
    *(_QWORD *)v8 = &off_141134C48;            // QLocalServerPrivate::`vftable'
    *(_DWORD *)(v8 + 264) = -1;
    *(_QWORD *)((char *)v10 + 268) = 50;       // Wait/poll interval parameter (50 ms)
    ...
  }
```

### 11.2 Service SDDL (`0x1423C0B80`) and Qt meta-objects

During service initialization, `sub_14035E030` (`0x14035E39E..0x14035E3C7`) converts a hardcoded UTF-16 SDDL string at **`.rdata 0x1423C0B80`** into a binary `SECURITY_DESCRIPTOR` via delay-loaded `ADVAPI32!ConvertStringSecurityDescriptorToSecurityDescriptorW` and applies it to the service handle with `SetServiceObjectSecurity(hService, DACL_SECURITY_INFORMATION (4), pSD)`:

**Verbatim Service SDDL (`.rdata 0x1423C0B80`):**
```text
D:(A;;RPWPSDRC;;;WD)(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)
```

| SDDL ACE | Principal (SID) | Granted / Audited Rights | Architectural Purpose |
| --- | --- | --- | --- |
| `(A;;RPWPSDRC;;;WD)` | `WD` (Everyone) | `SERVICE_START (RP)`, `SERVICE_STOP (WP)`, `DELETE (SD)`, `READ_CONTROL (RC)` | Allows non-elevated user-session FACEIT client to start/stop the anti-cheat service |
| `(A;;CCLCSWRPWPDTLOCRRC;;;SY)` | `SY` (LocalSystem) | Query/Change Config, Query Status, Start/Stop/Pause, Interrogate, Read Control | Full operational lifecycle under `LocalSystem` |
| `(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)` | `BA` (Administrators) | Full Control (`GENERIC_ALL` equivalent + `WRITE_DAC` / `WRITE_OWNER`) | Administrative installation, updates, and uninstall |
| `(A;;CCLCSWLOCRRC;;;IU)` / `(...;;;SU)` | `IU` (Interactive) / `SU` (Service) | Query Config/Status, Enum Dependents, Interrogate, User-Defined Control (`CR`), Read Control | Read-only status polling for interactive UI and dependent services |
| `S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)` | `WD` (Everyone — SACL) | Audit **Failure (`FA`)** on all service access rights | Generates Security Event Log alerts on unauthorized service tampering attempts |

**Raw x86-64 Disassembly (`0x14035E39E..0x14035E3C7` — SDDL Application):**
```asm
0x14035E39E: xor     r9d, r9d                                ; SecurityDescriptorSize = NULL
0x14035E3A1: lea     r8, [rsp+258h+SecurityDescriptor]       ; &pSecurityDescriptor
0x14035E3A6: mov     edx, 1                                  ; SDDL_REVISION_1
0x14035E3AB: lea     rcx, [rsp+258h+StringSecurityDescriptor]; SDDL string from 0x1423C0B80
0x14035E3B3: call    cs:ConvertStringSecurityDescriptorToSecurityDescriptorW
0x14035E3B9: test    eax, eax
0x14035E3BB: jz      short loc_14035E3D0
0x14035E3BD: mov     r8, [rsp+258h+SecurityDescriptor]       ; lpSecurityDescriptor
0x14035E3C2: mov     edx, 4                                  ; DACL_SECURITY_INFORMATION
0x14035E3C7: mov     rcx, rbx                                ; hService -> SetServiceObjectSecurity
```

**Verified Service/Game Qt Meta-Objects (`.rdata 0x1423C0790..0x1423C0B00`):**
- **`QtServiceControllerHandler`** (`0x1423C0AD8`, QMetaObject @ `0x14251CBF8`): Bridges Windows SCM control commands into the Qt event loop.
- **`CS2GameInfoReader`** (`0x1423C07A8`, QMetaObject @ `0x14251CAA8`): Monitors Counter-Strike 2 client version state and emits `gameVersionChanged` to synchronize anti-cheat/CQS state.
- **`DfezpHFefz8458`** (`0x1423C0798`, QMetaObject @ `0x14251CB88`): Intentionally obfuscated `QObject` class identifier adjacent to `CS2GameInfoReader` in the Qt meta-object table.

| `QMetaObject` Address | Class Name (`stringdata`) | Meta Accessor | Static Metacall | Verified Signals / Methods / Role |
| --- | --- | --- | --- | --- |
| `0x14251CAA8` | **`CS2GameInfoReader`** (`0x1423C07A8`) | `0x14035DCE0` | `0x14035D7C0` | Signal `gameVersionChanged` (`0x1423C0842`); tracks live Counter-Strike 2 build updates |
| `0x14251CB88` | **`DfezpHFefz8458`** (`0x1423C0798`) | `0x14035DCD0` | `0x14035D7C0` | Obfuscated local socket/pipe IPC `QObject` adjacent to `message` (`0x1423C0976`), `createSocket` (`0x1423C0EF8`), and `publicKey` (`0x1423C0F68`) |
| `0x14251CBF8` | **`QtServiceControllerHandler`** (`0x1423C0AD8`) | `0x140360390` | `0x14035D7C0` | Dispatches Windows SCM service control transitions into the Qt6 event loop |

### 11.3 Overlapped `\\.\` Protobuf bridge (`0x140404080..0x140408970`, primary I/O from `0x1404040F0`)

Fourteen `.grfn1` functions spanning `0x140404080..0x140408970` implement asynchronous overlapped local device/pipe I/O carrying **Google Protobuf** payloads (confirmed by `" exceeded maximum protobuf size of 2GB: "` inside `0x1404040F0` and `0x140406B70`):

- **`sub_140405AB0` & `sub_140406550`:** `CreateEventW(NULL, FALSE, FALSE, NULL)` → `CreateFileW(L"\\\\.\\" + suffix, GENERIC_READ=0x80000000, FILE_SHARE_READ|FILE_SHARE_WRITE=3, NULL, OPEN_EXISTING=3, FILE_FLAG_OVERLAPPED=0x40000000)` → `GetOverlappedResultEx(hFile, &ov, &bytes, 2000 ms /* 0x7d0 */)` → `CloseHandle`, initializing asynchronous reader state objects (`0x98` / `0xD0` / `0x80` bytes, stored at `qword_142526EA0` with tag `0x5678`).
- **`sub_1404040F0`, `sub_140406B70`, `sub_140408090`:** `ResetEvent` + `GetOverlappedResultEx` + Protobuf framing for bidirectional local IPC messages.

**Lifted C (`sub_140406550`):**
```c
uint64_t sub_140406550(...) {
    uint64_t buf = HeapAlloc(qword_142533698, 0, 0x20eULL);     // 526 B (MAX_PATH WCHAR buffer)
    if (buf) {
        uint64_t hEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
        uint64_t hFile  = CreateFileW(L"\\\\.\\", 0x80000000ULL /* GENERIC_READ */, 3 /* SHARE_RW */,
                                      NULL, 3 /* OPEN_EXISTING */, 0x40000000ULL /* FILE_FLAG_OVERLAPPED */, NULL);
        // ... (overlapped ReadFile/WriteFile elided in lifted trace)
        GetOverlappedResultEx(hFile, &local_buf[0x4], &local_buf[0x0], 0x7d0ULL /* 2000 ms */ /*, bAlertable */);
        // ... builds 0x98 / 0x10 / 0xD0 / 0x80 B async reader objects (qword_142526EA0, tag 0x5678)
    }
}
```

```mermaid
flowchart LR
    OPEN["CreateFileW OVERLAPPED open
sub_140405AB0 + QThread"]
    TX["21-Byte (0x15) Frame Header
sub_140406B70"]
    WAIT["Asynchronous Kernel Sync
CreateEventW + GetOverlappedResultEx(2000 ms)"]
    RX["365-Byte (0x16D) Read Context
sub_1404040F0 · 4096 B ring"]

    OPEN --> TX --> WAIT --> RX
```

**Devirtualized C (`sub_140405AB0` & `sub_140406B70`):**
```c
// 1. 0x147022760 (orig 0x140405AB0): Open overlapped \.\ device handle & spawn QThreadPrivate worker
__int64 __fastcall sub_140405AB0(
        unsigned __int64 a1, unsigned __int64 a2, unsigned __int64 a3, unsigned __int64 a4)
{
  imp_CreateEventW(0, 0, 0, 0);
  // dwDesiredAccess = GENERIC_READ (0x80000000), dwShareMode = FILE_SHARE_READ|WRITE (3),
  // dwCreationDisposition = OPEN_EXISTING (3), dwFlagsAndAttributes = FILE_FLAG_OVERLAPPED (0x40000000)
  unsigned __int64 hDev = imp_CreateFileW((unsigned __int64)devicePathBuf, 0x80000000, 3u, 0, 3u, 0x40000000u /*, NULL */);
  // ... (overlapped I/O dispatch elided in lifted trace; 5th arg bAlertable truncated by lifter)
  imp_GetOverlappedResultEx(hDev, (unsigned __int64)ovl + 4, (unsigned __int64)bytesXfer, 0x7D0u); // 2000 ms

  // Instantiate dedicated Qt6 QThreadPrivate worker (0xD0 bytes) bound to the device channel
  unsigned __int64 thr = imp_HeapAlloc((unsigned __int64)HeapHandle, 0, 0xD0u);
  *(_QWORD *)thr = &QThreadPrivate::`vftable';
  *(_DWORD *)(thr + 140) = -1;
  *(_QWORD *)(thr + 148) = 7;
  ...
}

// 2. 0x147022FE0 (orig 0x140406B70): 21-byte (0x15) header framing + 2000 ms overlapped write + 2 GB Protobuf guard
__int64 __fastcall sub_140406B70(
        unsigned __int64 a1, unsigned __int64 hDev, unsigned __int64 cmdOrSize, unsigned __int64 a4)
{
  imp_CreateEventW(0, 0, 0, 0);
  unsigned __int64 hdr = imp_HeapAlloc((unsigned __int64)HeapHandle, 0, 0x15u); // 21-byte wire header
  if ( hdr != 0 )
  {
    sub_147000000(dst, 0x15u);
    *(_DWORD *)hdr       = (int)cmdOrSize;
    *(_WORD *)(hdr + 6)  = 512;  // 0x0200 protocol/version tag
    *(_WORD *)(hdr + 10) = 9;    // 0x0009 channel/frame tag
    // ... (overlapped WriteFile elided in lifted trace; 5th arg bAlertable truncated by lifter)
    imp_GetOverlappedResultEx(hDev, (unsigned __int64)ovl, (unsigned __int64)&bytesTransferred, 0x7D0u); // 2000 ms
    // Enforces 2 GB Protobuf maximum wire size (" exceeded maximum protobuf size of 2GB: ")
    // and commits into 4096-byte (0x1000) shared ring buffer under CriticalSection 0x1425183D0
    ...
  }
}
```

### 11.4 `DeviceIoControl` check (`sub_1404150A0` / `.grfn1 0x142908451`)

Although `DeviceIoControl` appears as a candidate driver-bridge import during initial triage, live Unicorn execution of **`sub_1404150A0`** (`grfn 0x142908451`) to `RET` proved it is **NOT a custom anti-cheat driver IOCTL**: it issues two standard **`0x2D1400` (`IOCTL_STORAGE_QUERY_PROPERTY`)** calls (`12`-byte header probe followed by `0x400`-byte `STORAGE_DEVICE_DESCRIPTOR` read) for physical disk serial hardware fingerprinting.
