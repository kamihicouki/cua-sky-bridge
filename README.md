# cua-sky-bridge

公式署名済み `cua-driver`（`/Applications/CuaDriver.app`）を改造せずに活かしつつ、**ユーザーのアクティブ画面・macOS Space・カーソルを一切奪わず（非干渉・Codex Sky 方式）** に、**全デスクトップ（macOS Spaces）** と **全スクリーン（マルチディスプレイ・仮想ディスプレイ）** へ対応させるための軽量ネイティブ Swift 6 MCP マルチプレクサ兼 Bearer 認証付き Streamable HTTP ブリッジです。

---

## 特長

- **完全非干渉（No Space Switch / No Focus Steal）**:
  - `SLSManagedDisplaySetCurrentSpace` などの Space 強制切替や `open -a` によるウィンドウ前面化を行いません。
  - 別 Space のブラウザ（Chrome / Edge / Brave / Arc）は `cua-driver` の CDP 経路へ、別 Space のネイティブアプリは `_AXUIElementCreateWithRemoteToken` + `_AXUIElementGetWindow`（`CGWindowID` 厳密一致検証付き）へ、複雑な描画アプリは仮想ディスプレイ（`agent_display`）退避へ自動ルーティングします。
- **全スクリーン対応（Multi-Display & Virtual Display）**:
  - 全物理モニター・BetterDisplay・仮想ディスプレイの座標／スケール／所属 Space を 1 コールで把握し、任意の `display_id` を指定してキャプチャできます（既定 JPEG・長辺 1280px 上限でトークン消費を抑制）。
- **省リソース・低レイテンシ設計**:
  - 外部依存ゼロの単一 Swift 6 ネイティブバイナリで、`stdio` MCP（`cua-sky-bridge mcp`）と認証付き Streamable HTTP（`cua-sky-bridge serve-http`）の両方を提供します。
  - `mcp-proxy` + Python リバースプロキシの 2 プロセス構成を 1 プロセスに統合可能で、`cua-driver` のカーソル遅延（`cursor.motion.timing: "native"`, `cursor.float: "off"`）も自動最適化できます。

---

## アーキテクチャ

```text
[ローカル MCP クライアント (Antigravity / Codex / Claude Code)]
   │  (stdio JSON-RPC)
   ▼
┌────────────────────────────────────────────────────────────────┐
│ CuaSkyBridge.app (単一 Swift 6 ネイティブプロセス)               │
│  ├─ 拡張 4 ツール:                                               │
│  │   • cua_sky_topology         (全画面×全Space×推奨ルート)     │
│  │   • cua_sky_capture_display  (任意ディスプレイ JPEG/PNG 取得) │
│  │   • cua_sky_offspace_ax      (別Space RemoteToken AX 操作)   │
│  │   • cua_sky_workspace        (仮想ディスプレイ退避・復元)      │
│  └─ 上流多重化 ──► cua-driver mcp ──► /Applications/CuaDriver.app│
└────────────────────────────────────────────────────────────────┘
   ▲
   │  (HTTPS Tunnel -> 127.0.0.1:8766/mcp, Bearer 認証 / Origin 拒否)
[リモートクライアント]
```

---

## 必要環境

- macOS 14.0 以上（Apple Silicon / Intel）
- Xcode Command Line Tools / Swift 6.0 以降
- インストール済みの [`cua-driver`](https://github.com/trycua/cua)（推奨 `0.73.3` 以降）

---

## ビルドとインストール

```bash
git clone https://github.com/kamihicouki/cua-sky-bridge.git
cd cua-sky-bridge
./scripts/verify.sh
./scripts/build-app.sh
```

上記により以下がセットアップされます：
- アプリバンドル: `~/Applications/CuaSkyBridge.app`
- CLI シンボリックリンク: `~/.local/bin/cua-sky-bridge`

診断を実行して状態を確認します：

```bash
~/.local/bin/cua-sky-bridge doctor
```

### メニューバー常駐と初期設定ガイダンス GUI

`CuaSkyBridge.app` には専用アイコン・メニューバー常駐ステータス表示・日本語のステップ形式初期設定ガイドが含まれています。

- **初期設定・権限ガイドを開く**:
  ```bash
  open ~/Applications/CuaSkyBridge.app
  # または
  ~/.local/bin/cua-sky-bridge gui
  ```
  `cua-driver` の導入確認、アクセシビリティ／画面収録の権限リクエスト、システム設定の該当ページ直リンク、検出済みディスプレイ＆Space 状況、MCP 設定コピーを 1 画面で行えます（LaunchAgent で既にメニューバー常駐中の場合は既存ウィンドウが前面表示され、二重起動しません）。
- **HTTP ブリッジをメニューバー常駐付きで起動する**:
  `serve-http` に `--menubar`（および任意で `--launchagent-label <label>`）を付けると、単一プロセスのままメニューバーに稼働アイコンを表示します（HTTP 稼働状態・権限状態の確認や再起動をメニューから行えます）。

### TCC 権限について

- **未付与でもそのまま動作する機能**:
  - `cua_sky_topology`、`cua_sky_workspace`、メインディスプレイの `cua_sky_capture_display`（`CuaDriver.app` へ自動委譲）、および既存の `cua-driver` 全ツール。
- **`CuaSkyBridge.app` に追加権限を与えると解放される機能**:
  - システム設定 ＞ プライバシーとセキュリティ ＞ **アクセシビリティ** に `~/Applications/CuaSkyBridge.app` を追加すると、`cua_sky_offspace_ax`（別 Space ネイティブウィンドウへの RemoteToken AX 操作）が有効になります。
  - 同 **画面収録** に追加すると、サブディスプレイ／仮想ディスプレイに対する `cua_sky_capture_display` の直接キャプチャが有効になります。

---

## MCP 設定例（Antigravity / Codex / Claude Code）

### 1. ローカル stdio MCP

```json
{
  "mcpServers": {
    "cua-driver": {
      "command": "/Users/YOUR_USER/.local/bin/cua-sky-bridge",
      "args": ["mcp"],
      "disabled": false
    }
  }
}
```

### 2. 認証付き Streamable HTTP ブリッジ（LaunchAgent）

```bash
# トークンファイルは必ず権限 0600 に設定（0600 以外は起動時に拒否されます）
chmod 600 /path/to/bearer-token

~/Applications/CuaSkyBridge.app/Contents/MacOS/cua-sky-bridge serve-http \
  --host 127.0.0.1 \
  --port 8766 \
  --token-file /path/to/bearer-token \
  --cua-bin ~/.local/bin/cua-driver
```

テンプレートは [`scripts/launchagent.example.plist`](scripts/launchagent.example.plist) を参照してください。

---

## 追加 4 ツールの概要

| ツール名 | 主な用途 |
| --- | --- |
| `cua_sky_topology` | 全ディスプレイ（物理＋仮想）・全 Space・全ウィンドウと推奨非干渉ルート（`cua_window` / `cua_browser_cdp` / `offspace_ax` / `stage_to_agent_display`）を取得 |
| `cua_sky_capture_display` | 任意の `display_id`（`"primary"`、サブモニター、仮想ディスプレイ）を JPEG/PNG でキャプチャ（グローバル座標係数付き） |
| `cua_sky_offspace_ax` | 別 Space ウィンドウの AX ツリー検査（`inspect`）・操作（`perform`）・値設定（`set_value`）を `CGWindowID` 厳密検証付きで実行 |
| `cua_sky_workspace` | `agent_display` 仮想ディスプレイの冪等確保（`ensure`）、ウィンドウの退避（`stage_window`）／元座標復元（`restore_window`）、状態確認（`status`） |

---

## セキュリティと制約

- HTTP サーバーは定数時間 Bearer 認証、トークンファイル権限 `0600` かつ非シンボリックリンク検証、`Origin` ヘッダ付きブラウザクロスオリジン要求の `403` 拒否、`Transfer-Encoding` 曖昧フレーミングの `400` 拒否を実施します。
- `cua_sky_offspace_ax` は macOS 非公開 SPI（`_AXUIElementCreateWithRemoteToken`, `_AXUIElementGetWindow`）を利用しています。macOS のメジャーアップデートで仕様変更される可能性があるほか、最小化（Dock 収納）または `Cmd+H` で非表示化されたウィンドウは macOS が描画・AX 応答を停止するため操作できません。

---

## English Quickstart

`cua-sky-bridge` is a zero-dependency Swift 6 MCP multiplexer and authenticated Streamable HTTP bridge for [`cua-driver`](https://github.com/trycua/cua) on macOS. It adds multi-display capture, full Space/window topology discovery, virtual-display window staging, and non-intrusive off-Space AX inspection/actions without switching Spaces or stealing user focus.

```bash
git clone https://github.com/kamihicouki/cua-sky-bridge.git
cd cua-sky-bridge
./scripts/verify.sh
./scripts/build-app.sh
~/.local/bin/cua-sky-bridge doctor
```

---

## ライセンス

[MIT License](LICENSE)
