# SX Virtual Link (SXUPTP) Linux クライアント実装 — 第1段階: プロトコル静的解析と設計

作成: 2026-12-15
対象: silex technology SXUPTP (= SX Virtual Link) の Linux クライアントを自前実装し、
最終的に WN-G300TVGR (I-O DATA) 内蔵チューナー (USB 04bb:053d, GV-DTX051, MB86H57/58 系) を
Linux から使うこと。
前提: 実機はまだ使えない。Windows 版バイナリの静的解析と公開情報のみで進めた段階の文書。
既存解析: `~/workspace/wn-g300tvgr/ANALYSIS.md` (パッケージ全体の strings 解析) の続編にあたる。

表記: = バイナリのコード/文字列または公開資料で直接裏付けた事実。
= 構造からの判断で、裏付けは間接的。= 今回決められなかった事項。
アドレスは特に断らない限り Sxuptp.dll (IVL 同梱版, ImageBase 0x10000000) の VA。

---

## 1. 解析環境と手法

- 対象バイナリ:
- `Sxuptp.dll` (86,016 B, IVL 同梱版, x86, エクスポート 10 関数)
- `Sxuptp.sys` WinVista 版 x86 (264,928 B, カーネル VHCI ドライバ)
- `ivl.exe` (1,096,192 B, C++/CLI 混在の.NET アセンブリ。Sxuptp API の利用側)
- 道具: この VM には radare2/rizin/ghidra は無い。`objdump -d -M intel` (binutils 2.42) で
全逆アセンブルし、python venv に入れた pefile + capstone 5.0.7 で PE 構造・IAT 参照・
即値スキャンを自前スクリプトで行った。スクリプトと出力は `~/workspace/sxvl/analysis/`:
- `pe_info.py` (セクション/エクスポート/インポート/ポート定数パターンスキャン)
- `xref.py` / `calls.py` (IAT・PLT スタブ経由の呼び出し箇所列挙)
- `dll_disasm.txt` / `sys_disasm.txt` (全逆アセンブル), `*_pe.txt`, `dll_sock_calls.txt` 等
- バイナリは実行していない (静的解析のみ)。

---

## 2. 解析結果

### 2.1 Sxuptp.dll の全体構造

DLL は性格の違う 2 つのコード群からなる。

1. **ネイティブ C の検索/制御エンジン** (概ね VA 0x10001000〜0x10003500)
- WSOCK32 を直接使う (socket/bind/setsockopt/sendto/recvfrom/select/htons 等)。
- 発見 (デバイスサーバ探索) はこの層が UDP で自前実装している (§2.3)。
- エクスポート関数は全て薄い stdcall ラッパで、内部の cdecl 関数へ転送する (§2.2)。
2. **C++ クラス群** (概ね VA 0x100035e0〜0x10006400)
- SEH・vtable を使うメッセージクラス群。12 バイトヘッダ + ペイロードのメッセージを
組み立て、種別テーブル (`0x1000f0c0` の関数ポインタ表) でディスパッチする箇所がある
(VA 0x10005bb0 周辺)。JCP 系の処理はこちらが担うとみられる (§2.5)。
- ウィンドウクラス `JCP.SEARCH.CLASS` (データ節 VA 0x1000f83c)、`SXUPTP.CLIENT.CLASS`
(同 0x1000f050) を持ち、WSAAsyncSelect による非同期受信もこの層にある。
3. デバイス本体との接続・USB 転送そのものは DLL では完結しない。DLL は
`\\.\sxuptp` (同 0x1000f040) を CreateFileA で開き DeviceIoControl でカーネルドライバ
`Sxuptp.sys` に渡す。実トランスポートはドライバ側 (§2.6)。

### 2.2 エクスポート API

全て stdcall。引数の個数はラッパの `ret N` から確定した。内部関数は転送先アドレス。

| 関数 | 引数数 | 内部関数 | ivl.exe の利用 |
|---|---|---|---|
| SxuptpEnumDeviceServers | 6 | 0x10001fa0 | あり |
| SxuptpEnumDevices | 5 | 0x100021b0 | あり |
| SxuptpDeviceConnect | 5 (内部では第3引数に 0 を挿入) | 0x10002390 | なし (Ex のみ) |
| SxuptpDeviceConnectEx | 5 (第2引数を +0x6a ずらして内部へ) | 0x10002390 | あり |
| SxuptpDeviceDisconnect | 4 (0 を挿入) | 0x10002750 | なし (Ex のみ) |
| SxuptpDeviceDisconnectEx | 4 (+0x6a ずらし) | 0x10002750 | あり |
| SxuptpGetDeviceStatus | 2 | 0x10002900 | あり |
| SxuptpGetDeviceServerInfo | 3 | 0x100020e0 | なし |
| SxuptpSetSrchRuleCookie | 1 (u16) | 0x10002a30 | あり |
| SxuptpRebootDeviceServer | 2 | 0x10002a50 | なし |

- ivl.exe が使うのは上表 6 関数のみ (ivl.exe 内の名前テーブル
`SxuptpDeviceConnectEx / SxuptpDeviceDisconnectEx / SxuptpGetDeviceStatus /
SxuptpEnumDevices / SxuptpEnumDeviceServers / SxuptpSetSrchRuleCookie` と
ログ文字列 `Setting RuleCookie`, `Failed SxuptpSetSrchRuleCookie()`,
`SxuptpGetDeviceStatus() returns:` から)。
- ConnectEx/DisconnectEx の「+0x6a (106)」は、呼び出し側構造体の途中からを内部関数に
渡す差分で、非 Ex 版との違いはこのオフセットだけである。
構造体のレイアウト自体は。

### 2.3 発見プロトコル (デバイスサーバ探索)

検索の中核は VA 0x10002f60 (送信+受信)、0x100030b0 (対象ごとの駆動ループ)、
0x10002c70 (UDP ソケット生成ヘルパ) の 3 関数。

- ソケット: `socket(AF_INET, SOCK_DGRAM, 0)` の UDP。`setsockopt(SOL_SOCKET,
SO_BROADCAST=0x20, 1)` でブロードキャスト有効化 (0x10002c70)。
送信先ポートは探索ルール構造体の +0x26c フィールド (htons して使用)。
既定値が 19540 かは DLL 内では決められない(§2.4 の INI 由来とみられる)。
- **リクエストパケット: 88 バイト固定長 (0x58)**。sendto ラッパ (0x10002d30) への
引数で長さ 0x58 を確認。先頭は関数 0x10002f60 が毎回上書きする:
- +0: u16 ビッグエンディアン = **4**
- +2: u16 ビッグエンディアン = **SrchRuleCookie** (§2.4)
- +4 以降 84 バイト: 探索ルール構造体内のテンプレート領域のコピー。
中身の意味は(IP 範囲・ブロードキャスト指定等のルール本体と推測)。
- **レスポンス: 最大 512 バイト (0x200) 受信**。検証条件 (0x10003058〜):
- +0: u16 ビッグエンディアン = **2** でなければ破棄
- +2: u16 ビッグエンディアン = **SrchRuleCookie と一致** しなければ破棄
- つまり先頭 4 バイトは {種別, cookie} の組で、種別 4=リクエスト / 2=レスポンス。
- サーバレコード: 応答 +6 から 66 バイトをコピーし、{u32 フラグ=1, u16 チェックサム,
66 バイト} の **72 バイト (0x48) レコード**として蓄積する (0x10002f2e〜)。
チェックサムは応答 +0x24 の 6 バイトと +0x38 の 16 バイトの単純合計
(関数 0x10002e50)。+0x24 の 6 バイトは MAC アドレス、+0x38 の 16 バイトは
名称等の識別子という配置は(オフセットと長さからの類推にすぎない)。
重複判定はこのチェックサム + 66 バイト比較 (関数 0x10002ec0)。
- リトライ: 駆動ループ 0x100030b0 は対象ごとにタイムアウトを 500 ms 刻みで
最大 5000 ms (0x1388) まで伸ばしながら再送する (コード中の即値 0x1f4 / 0x1388)。
- 受信は select ベースの同期待ち (ラッパ 0x10002da0)。WSAECONNRESET (0x2746) は
無視して受信を続ける分岐がある (0x1000304f) — ブロードキャスト送信後に
ICMP port unreachable が返る環境への対処とみられる。

注: 前回 ANALYSIS.md で「19540 のバイト列が複数回現れる」としたものの多くは、
今回の精査では wsprintf の書式引数や JCP コマンド文字列中の偶然の一致
(例:.data 0xf9de の `55 4c` = 文字列 "UL" の一部) であり、即値として意味のある
19540 は §2.5・§2.6 の箇所に限られる。バイト列一致だけで用途は決められない。

### 2.4 SrchRuleCookie と探索ルール / ivl の引数

- `SxuptpSetSrchRuleCookie(u16 cookie)` は cookie を 2 つのグローバルに保存する
: 0x1000f0a4 (C エンジン用、setter 0x10002c50) と 0x1000f9e2
(C++ 側用、setter 0x10003890)。C++ 側には {htons(4), htons(cookie)} という
4 バイトのヘッダテンプレートを組み立てるコード (0x100038d0) があり、
§2.3 のリクエスト先頭 4 バイトと一致する。
- cookie の役割は「自分の探索に対する応答だけを選別するタグ」である。ivl が実際にどの値を渡すかは。
- 探索対象 (送信先アドレス/ポート) は INI ファイルから読む設計:
GetPrivateProfileStringA/IntA を使うローダ (0x10003d27〜) が読むキー名が
.data に残っている: ファイル名 `JC-ADMIN32.INI`、キー `IPR%02d` / `IPRCount`、
`UDP%02d` / `UDPCount`、`IPX%02d` / `IPXCount` / `IPXNetWorks`、`Net%02d` /
`NETCOUNT`、`UserDefined`。silex のデバイスサーバ探索ツール NetSeek
(文字列 `NETSEEK.EXE` も残存) と共通の探索ルール形式とみられる。
INI が無い場合の既定動作 (ブロードキャストのみ等) は。
- ivl-startup.bat の引数 `ivl.exe 0 0 1211 1341/1343 チューナー
USB\VID_04BB&PID_053D/USB\VID_04BB&PID_053F TVKingManager 1` について:
- **1211 = 0x04BB、1341 = 0x053D、1343 = 0x053F** (10進→16進の換算)。
すなわち第3引数は VID、第4引数は PID リスト (10進表記) で、後段の USB ID
文字列と対応する。
- ただし SetSrchRuleCookie へ渡るのが 1211 (VID) かどうかは、ivl.exe 側が
C++/CLI で IL 混在のため今回の道具では追い切れず。
cookie は u16 で VID (0x04BB) は入り得るが、根拠は状況証拠のみ。

### 2.5 JCP (制御プロトコル)

- IANA ポート登録では **jcp = 19541 tcp/udp ("JCP Client")**、
sxuptp = 19540 tcp/udp。silex 公式の SX-3000EDM Integration Guide のプロトコル表にも
`JCP(UDP#19541)`, `SXUPTP(TCP/UDP#19540)`, `SX-KeepAlive(UDP#49235)` と明記されている。
- Sxuptp.dll の.data (0x1000f070〜) に JCP のコマンド語彙表が
そのまま入っている (テキストコマンド方式)。抜粋:
`GET USB_DEVICE_LIST`, `GET STATUS:`, `GET EEP_DATA`, `GET ENUM_DATA`,
`GET CONTEXT`, `GET PORT_NAME`, `CHK PASSWORD`, `POLLING`,
`EXEC REBOOT SYSTEM:`, `EXEC REBOOT LOADER:`, `SAVE EEP_DATA`, `SET IP_ADDR:` 等、
プリンタ/スキャナ/ストレージ向けを含む数十語。コマンド表全体は ANALYSIS.md §5 と
本解析の `dll_strings.txt` 参照。
- `SxuptpRebootDeviceServer` の内部関数 (0x10002a50) は、
宛先ポート **htons(19541)** の sockaddr を組み、11 バイトのパケット
(先頭バイト列に 0x01, 0x06 を置き、サーバ構造体の +4 の u16 と引数を格納) を
汎用送信関数 (0x10005b50、C++ 側) へ渡す。少なくとも「再起動」は 19541 側の
経路を使う傍証になる。
- DS-600 の脆弱性情報 (CVE-2024-24485/24486/24487, Tenable)
は同じコマンド群 (GET EEP_DATA / SAVE EEP_DATA / EXEC REBOOT SYSTEM) が
「UDP 19540 の認証前サービス」で処理されると書く。機種・ファーム世代により
ポートが違うのか、Tenable 側が SXUPTP と一括りにしているのかは。
WN-G300TVGR 実機では両ポートとも観測対象にする。
- JCP パケットの正確なフレーミング (コマンド文字列の前後に付くヘッダ) は
。C++ 側に 12 バイトヘッダ + ペイロードのメッセージ構築
(0x10005bb0) があるが、JCP との対応付けはできていない。
- 公開された PoC バイト列は見つからなかった (CVE 発見者の GitHub Advisory は
概要のみで再現コードなし)。

### 2.6 Sxuptp.sys (カーネル VHCI ドライバ)

- 役割: 仮想 USB ホストコントローラ (VHCI)。文字列に `\Device\USBFDO-%d`,
`\Device\USBPDO-%d`, `\DosDevices\Global\HCD%d`, `SXVBMGR\DEVICES`,
`USB\ROOT_HUB&Vid16cc&Pid0101&Rev0000` があり、リモートデバイスを
`USB\VID_%04X&PID_%04X\%s` 形式のデバイスインスタンスとして PnP に合成する。
レジストリ `Services\SXUPTP\Parameters` と `Control\UsbFlags` を参照する。
- ネットワーク: NETIO.SYS の **WSK (Winsock Kernel)** を使う
(WskRegister / WskCaptureProviderNPI / WskDeregister をインポート)。
グローバル変数 (RVA 0x3c710) に DriverEntry 付近 (VA 0x110cf) で **19540** が
代入されており、既定のサービスポートとみられる。接続処理 (VA 0x21757 周辺) は
sockaddr にポート 19540 (バイト列 `4c 54`) と bswap した宛先 IP を埋め、
WSK ディスパッチ経由でソケットを 2 つ作る流れが読める。TCP と UDP の併用
。
- OpenSSL が静的リンクされている (ビルドパス `...\sxuptp\sxuptp347_stbsun\crypto\...`、
PDB パス `sxuptp_repository\winvista\...\Sxuptp.pdb`、ベースは WDK toaster サンプル)。
実際に TLS/暗号化通信に使うかは(ANALYSIS.md から継続)。
- **USB 転送 (control/bulk/interrupt) のワイヤ形式は今回も未解読。**
.sys は 265 KB 中 OpenSSL が大きな割合を占め、転送エンジンの特定には
さらに本格的な逆アセンブル (関数同定と IOCTL ディスパッチ追跡) が要る。
実機キャプチャ (§5) が取れればそちらから確定させる方が速いと判断する。

### 2.7 公開情報の調査結果

| 情報源 | 内容 | URL |
|---|---|---|
| IANA ポート登録 | sxuptp 19540 tcp/udp、jcp 19541 tcp/udp、(隣に fxuptp 19539) | https://www.iana.org/assignments/service-names-port-numbers?search=19540 |
| silex SX-3000EDM Integration Guide (公式 PDF) | JCP(UDP#19541) / SXUPTP(TCP/UDP#19540) / SX-KeepAlive(UDP#49235) の明記 | https://www.silextechnology.com/hubfs/Resource%20PDF/sx-3000edm-integration-guide.pdf |
| silex SX Virtual USB SDK for Linux (公式) | SDK に「SXUPTP protocol specification」「JCP protocol specification」が含まれると明記。ただし SDK は OEM 向け有償で仕様書自体は非公開 | https://www.silextechnology.com/connectivity-solutions/device-connectivity/sx-virtual-usb-sdk-for-linux |
| silex FAQ (公式) | SX-VL は 255.255.255.255 へのブロードキャストで探索、19540 tcp/udp 双方向が必要 | https://www.silextechnology.com/support/box-resources/faq |
| Tenable CVE-2024-24485/24486/24487 | DS-600 で JCP コマンド群が認証前 UDP サービスで処理される実例 (ポート表記は 19540) | https://www.tenable.com/plugins/ot/506551 (ほか 506549/506550) |
| CVE 発見者 Advisory | 概要のみ、PoC バイト列なし | https://github.com/MostafaSoliman/Security-Advisories/blob/master/CVE-2024-24485 |

- Wireshark ディセクタ、OSS の SXUPTP クライアント実装、個人のプロトコル解析記事は
**見つからなかった** (検索語: 'SXUPTP protocol', 'silex JCP protocol',
'sxuptp 19540 19541', 'SX Virtual Link wireshark', 日本語でも同様)。
プロトコル仕様は SDK (有償・OEM) の中にしか公開されていない、が現時点の結論。

---

## 3. 実装アーキテクチャの選択肢

最終目的は「汎用 USB デバイスサーバクライアント」ではなく
「WN-G300TVGR の 053d チューナーを Linux で使う」こと。選択肢を 3 つ比較する。

### A. Linux カーネル VHCI ドライバ (本物の仮想 USB デバイスを作る)

- 内容: usbip の vhci-hcd に相当する自前カーネルモジュール。SXUPTP で接続した
デバイスを本物の USB デバイスとしてカーネルに登録し、既存の全 USB スタック
(usbfs も recgvmvpfz も無改造) が使える。
- 工数: 最大。カーネルモジュール開発 + SXUPTP の USB 転送形式の完全解読が前提。
ディスクリプタ・コンフィギュレーション・文字列の合成、バスリセットや
サスペンド等の USB セマンティクス再現も要る。
- 検証可能性: 低い。デバッグはカーネル空間で、失敗時の切り分けが重い。
- チューナー適否: 汎用性は最高だが、目的 (1 機種のチューナー) に対して過剰。

### B. ユーザースペース SXUPTP クライアント + usbip vhci への橋渡し

- 内容: SXUPTP クライアントをデーモン化し、usbip のサーバ側プロトコル
(usbipd 相当) を喋らせて、カーネル標準の vhci-hcd に attach する。
- 工数: 中〜大。SXUPTP 解読に加えて usbip プロトコルとの二重変換が入る。
usbip はディスクリプタ列挙 (OP_REQ_DEVLIST/IMPORT) のモデルが SXUPTP の
「サーバがデバイス情報を持つ」モデルと素直に対応しない部分がある。
- 検証可能性: 中。ユーザースペースで完結する分 A より楽だが、変換層が
バグの温床になり、レイテンシも増える。TS のバルク転送 (約 15 Mbps 級、
recgvmvpfz 実績) で詰まるリスクがある。
- チューナー適否: 「本物の USB デバイスに見える」利点は A と同じだが、
その利点が要るのは汎用ドライバを使いたい場合で、本件では不要。

### C. ユーザースペース SXUPTP クライアントを recgvmvpfz の Transport として組み込む

- 内容: recgvmvpfz には既に差し替え可能な継ぎ目がある。
`internal/mb86h57/device.go` の `Transport` インターフェース
(Control / BulkWrite / InterruptRead / ClearHalt) を usbfs.Device が実装し、
Mock 実装まで既にある。SXUPTP バックエンドがこの 4 メソッド + TS 用の
バルク IN ストリーム (現在は usbfs.Stream が担当) を実装すれば、
mb86h57 層 (ファームロード、認証、B-CAS、チューニング、TRC) は無改造で
ネットワーク越しに動く計算になる。
- 工数: 最小。解読が必要なのは「SXUPTP セッション上で control/bulk/interrupt
転送を運ぶ形式」だけで、USB の列挙・ディスクリプタ合成は不要
(053d のディスクリプタは gvdtx051 パッケージや実機キャプチャから固定値で
与えられる。recgvmvpfz 側の endpoint 配置は ApplyEndpoints で注入可能)。
- 検証可能性: 最高。各転送を 1 回ずつモックサーバ/実機と突き合わせでき、
既存の単体テスト (Mock Transport 前提) の流儀で進められる。
probe 相当 (STATE 読み、ChipWindow の MB8AC018 確認) が通れば
FZ 系で実績のある全手順がそのまま評価できる。
- チューナー適否: 最適。053d は FZ 系と同一 SoC ファミリ (ファームマジック
MB8AC018 共通) で、mb86h57 層の再利用率が最も高い。プロファイル追加
(VID/PID とファーム bin の差し替え) で済む可能性が高い。
- 欠点: 汎用性はない (他の USB デバイスは使えない)。ただし将来 A/B へ進む場合も、
C で解読した転送形式がそのまま基礎になるため無駄にはならない。

**推奨: C。** 理由は上記の通り「継ぎ目が既にある」「解読範囲が最小」
「検証が転送単位で積み上げられる」の 3 点。A は C の成果を持ってからでも遅くない。

---

## 4. マイルストーン案

- **M0 (前提)**: 実機を LAN に接続し、Windows 公式構成で接続キャプチャ (pcap) を取る (§5)。
静的解析だけでも M1 のリクエスト生成までは進められるが、M2 以降は pcap が事実上の仕様書になる。
- **M1 発見プロトコルの再現**: §2.3 の 88 バイトリクエストを生成し、
WN-G300TVGR からの応答 (種別 2、cookie 一致) を受信して 72 バイトレコードとして
表示できること。cookie の値決め (ivl の実値) が最初の検証ポイント。
応答 +6 以降 66 バイトのフィールド切り分け (MAC、IP、名称、デバイス一覧への接続) もここ。
- **M2 接続 / JCP**: サーバ情報取得とデバイス接続要求の形式を確定する。
JCP (19541) と SXUPTP 制御 (19540) のどちらで接続が始まるかを pcap で確定し、
「接続済み」状態 (公式クライアント側で占有される状態) まで到達すること。
切断 (他クライアントから奪われない/正しく解放できる) も含む。
- **M3 USB 転送**: control 転送 (GET_DESCRIPTOR、ベンダ制御) と bulk IN/OUT、
interrupt IN を SXUPTP 上で往復できること。まずディスクリプタ取得で
053d の実物と一致を確認し、次にベンダ制御 1 回の往復。
- **M4 チューナー動作**: 実装 C の Transport 経由で recgvmvpfz の probe 相当
(STATE / MB8AC018) → ファームロード → 認証 → チューニング → TS 受信まで。
FZ 系の既知の癖 (約31.4 s 周期のセキュアコマンド対など) がネットワーク越しの
レイテンシでどう変わるかも観測する。

---

## 5. 実機検証に必要なもの

### 5.1 現状 (2026-12-15 時点)

- ユーザーは WN-G300TVGR 実機を所有しているが、**今は LAN に接続されていない**。
したがって当面は静的解析のみで進め、実機投入は LAN 接続後になる。
- 実機が LAN に繋がれば、Windows PC + 公式 SX Virtual Link (本パッケージの
IVL + Sxuptp.sys、または silex 公式の現行 SX Virtual Link) での
**公式接続キャプチャ (pcap) が将来取れる見込み**である。これを前提に計画する。

### 5.2 pcap 取得手順 (実機 LAN 接続後に実施)

Windows PC 側で Wireshark を起動し、対象 NIC で以下を段階別に記録する。
フィルタは表示用 `udp.port == 19540 || udp.port == 19541 || tcp.port == 19540 || tcp.port == 19541`、
加えてブロードキャスト全体も残すため保存は無フィルタ (キャプチャフィルタなし) が望ましい。

1. **発見段階**: SX Virtual Link / IVL を起動し、サーバ一覧に WN-G300TVGR が
出るまで。→ M1 と突き合わせ: 88 バイトリクエストの実物、cookie の実値、
宛先 (ブロードキャストか、INI 由来の対象か)、応答 66 バイト部の実物。
2. **接続段階**: 053d デバイスへ接続し、TVKingManager が起動するまで。
→ M2: 接続要求のポート (19540/19541、TCP/UDP) と列、JCP コマンドの実フレーミング。
3. **USB 転送段階**: チャンネルを選局し、数十秒視聴する。
→ M3/M4: control/bulk のワイヤ形式、バルク IN のチャンク分割と
スループット、周期的に流れる制御 (キープアライブ相当) の有無と間隔。
4. **切断段階**: アプリ終了 → 切断まで。→ 解放シーケンスの確定。

各段階で「公式クライアントが送ったバイト列」と「自前実装が送るバイト列」を
1 パケット単位で diff できる形 (pcap + 自前実装の送受信ログ) にするのが
検証の基本形になる。

### 5.3 pcap の有無で進み方がどう変わるか

| 段階 | pcap がある場合 | pcap が無い場合 |
|---|---|---|
| M1 発見 | リクエスト実物と即答合わせができ、cookie・テンプレート 84 バイトの意味がほぼ確定する | 静的解析の 88 バイト/種別/cookie までで一旦実装し、実機の応答有無で当たりを付ける試行錯誤になる |
| M2 接続 | 接続列をそのまま写経できる。最速 | Sxuptp.sys の IOCTL 境界と接続処理を本格 RE する必要があり、工数が桁で増える |
| M3 USB転送 | ヘッダ形式・分割・ACK の実物が仕様になる | 事実上ストップ。転送形式の静的解読は OpenSSL を含む 265 KB のカーネルドライバ相手で見通しが立たない |
| M4 | 転送が通れば mb86h57 層の既知手順で評価できる | M3 で止まるため到達しない |

結論: **M2 以降は pcap の取得を前提とする**。pcap が取れない事態になった場合は、
計画を「M1 + Sxuptp.sys の本格 RE」に組み替える必要がある。

### 5.4 その他に必要なもの

- WN-G300TVGR の IP アドレス確定手段 (DHCP ログ、または M1 の発見そのもの)。
- 実機の mini B-CAS カード装着とアンテナ接続 (M4 の選局・TS 受信に必要)。
- Windows PC 側の公式構成が今も動くことの確認 (Windows 8.1 以前想定の
ドライバ 3.7.3.0。現行 Windows で動かない場合は silex 公式の現行
SX Virtual Link で代替し、その場合クライアント側バイナリが変わるため
pcap の解釈に世代差があり得る点に注意)。

---

## 6. 未確認事項の一覧

1. 発見リクエスト +4 以降 84 バイト (探索ルールテンプレート) の内容と意味。
2. ivl が SetSrchRuleCookie に渡す実値 (VID 1211 説は状況証拠のみ)。
3. 発見の宛先ポート既定値 (19540 と INI の関係)、INI が無い場合の既定動作。
4. 応答 66 バイト部のフィールドレイアウト (MAC が +0x24 の 6 バイトというのは推測)。
5. JCP の正確なフレーミングと、19540/19541 の役割分担 (資料間に相違あり)。
6. 接続 (DeviceConnect) が DLL→IOCTL→.sys の先で何を送るか、の全て。
7. USB 転送 (control/bulk/interrupt) のワイヤ形式、分割・再送・暗号化の有無。
8. Sxuptp.sys 内蔵 OpenSSL の用途 (TLS なのか、鍵交換だけなのか、不使用なのか)。
9. 053d チューナーの実機プロトコルが FZ 系 (mb86h57) と同一か。
(ファームマジックと SoC 系統は一致するが、転送レベルは未検証。)
10. PID_053F の実体 (ANALYSIS.md から継続)。

---

## 付録: 本解析の成果物

`~/workspace/sxvl/analysis/` に以下を残した (再解析・再現用)。

- `pe_info.py`, `xref.py`, `calls.py` — 解析スクリプト (venv は同 dir の `venv/`)
- `sxuptp_dll_pe.txt`, `sxuptp_sys_pe.txt` — PE 構造・輸出入・定数スキャン結果
- `dll_disasm.txt`, `sys_disasm.txt` — objdump 全逆アセンブル
- `dll_xref.txt`, `dll_sock_calls.txt` — IAT/PLT 呼び出し箇所
- `dll_strings.txt`, `sys_strings.txt`, `ivl_strings.txt`, `ivl_strings16.txt` — 文字列
