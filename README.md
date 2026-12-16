# sxvl — SX Virtual Link (SXUPTP) Linux クライアント実装

silex technology の **SX Virtual Link (SXUPTP)** プロトコルのオープンな再実装。
ネットワーク越しに USB 機器を仮想 USB デバイスとして使うためのプロトコルで、
公式クライアントは Windows / Mac のみ（Linux は有償 OEM SDK のみ）しか提供されていない。

開発の動機は I-O DATA **WN-G300TVGR**（地上デジタルチューナー内蔵ルーター）の
チューナー **GV-DTX051 (USB 04bb:053d)** を Linux から使うこと。
最終的には [recgvmvpfz](https://github.com/musemugi1980/recgvmvpfz) の
Transport バックエンドとして組み込み、ルーター越しに録画できる形を目指す。

プロトコル仕様は公開されていないため、公式クライアントの通信を
パケットキャプチャで解析して再現している（キャプチャ由来の仕様は
`capture/FINDINGS.md` / `capture/CONNECT_FINDINGS.md` に記録）。

## 実装状況

| 段階 | 内容 | 状態 |
|---|---|---|
| M1 | サーバー発見（UDP 19540、cookie 0x9506、164B 応答パース） | ✅ 実機検証済み |
| M2 | JCP デバイス一覧、`EXEC SCANNER CONNECT/DISCONNECT`、KA キープアライブ | ✅ 実機検証済み |
| M3 | TCP 19540 制御転送（GET_DESCRIPTOR 等） | 実装済み（フィクスチャ一致）、実機未実行 |
| M3 | バルク／インタラプト転送 | ✅ 実装済み（実録画キャプチャから確定、フィクスチャ一致） |
| M4 | recgvmvpfz Transport バックエンド化 | 未着手 |

検証環境: WN-G300TVGR (192.0.2.199) + GV-DTX051、Linux (LAN 内のマシン) および
Windows 11 上のクロスビルド版で確認（2026-12-16/17）。

## CLI

```sh
# サーバー発見 (ブロードキャスト)
sxvl-discover

# デバイス一覧 (ユニキャスト指定)
sxvl-devices --target 192.0.2.199

# 接続 (KA を 8 秒間隔で維持し、Ctrl+C で切断)
sxvl-connect connect --target 192.0.2.199

# 切断だけを行う (掴んだままのデバイスの復旧用)
sxvl-connect disconnect --target 192.0.2.199
```

デバイスパス（`dev-001/011/0` など）は再起動・再接続で変わるため、
各 CLI がデバイス一覧から動的に解決する。

## ビルド

```sh
go build ./...
go test ./...

# Windows 向けクロスビルド
GOOS=windows GOARCH=amd64 go build -o sxvl-connect.exe ./cmd/sxvl-connect
```

## プロトコル概要（キャプチャから確定した範囲）

- **発見**: UDP 19540 へ 88B `{u16be type=4, u16be cookie=0x9506, 残り0}`。
  サーバーは cookie を検証し、164B のレコード（サーバー名・MAC・IP・版数・メーカー・型番）を返す
- **JCP**: 同じく UDP 19540 上の 88B フレーム `{u16be type, u16be seq}` + コマンド文字列。
  `GET USB_DEVICE_LIST` は 520B 応答（512B デバイスレコード）でページング
- **接続**: JCP `EXEC SCANNER CONNECT:` / `DISCONNECT:`（引数: サーバー MAC、
  クライアント IPv4、デバイスパス、接続時は `"LT"` + KA 用 UDP ポート）
- **デバイス情報**: 接続後、サーバーから 1024B の情報パケット（USB ディスクリプタ入り、
  16bit フィールドはワードスワップ）が届く
- **制御転送**: TCP 19540、22B リクエスト（12B ヘッダ + USB セットアップ）
  に対する 10B ヘッダ + データの応答
- **キープアライブ**: 19B フレーム `00 13 "KA" <デバイスパス> 00 00` を
  EXEC で指定したポートへ約 8 秒間隔で送り、サーバーがエコーする

## 構成

- `cmd/sxvl-discover` / `cmd/sxvl-devices` / `cmd/sxvl-connect` — CLI
- `internal/discovery` — 発見プロトコル
- `internal/jcp` — JCP フレーム、デバイス一覧、EXEC、キープアライブ
- `internal/session` — TCP 制御転送セッション
- `capture/` — キャプチャ解析ドキュメントとイベントダンプ
- `dissector/` — Wireshark 用 lua ディセクタ
- `DESIGN.md` / `IMPLEMENTATION_NOTES.md` — 設計と実装メモ

## 注意

- 個人の研究用実装であり、silex technology 公式のソフトウェアではない
- 転送層は一通り実装済みだが、sxvl 単体でチューナーを駆動する CLI はまだない
  （M4 の recgvmvpfz バックエンド化で実機 end-to-end を確認する）
