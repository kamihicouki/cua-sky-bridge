# `cua-sky-bridge` 設計仕様書

## 1. 背景と課題

公式の `cua-driver`（`/Applications/CuaDriver.app`）は macOS 上で人間の作業を邪魔しないバックグラウンド GUI 自動化を実現するが、次の2つの仕様上の制約を持つ。

1. **別デスクトップ（Space）の制約**: macOS の公開 Accessibility API（`AXWindows`）は現在の Space 上のウィンドウしか返さないため、別 Space に配置されたウィンドウへの AX 観測・入力が拒否される。
2. **マルチディスプレイ（全スクリーン）の制約**: `get_desktop_state` / `get_screen_size` / `target: {kind: "desktop"}` がメインディスプレイ（`"primary"`）に固定されており、サブディスプレイや仮想ディスプレイを含めた全画面トポロジ把握と個別キャプチャができない。

## 2. 設計方針

公式署名済み `cua-driver` を無改造で維持しつつ、外部依存ゼロの Swift 6 製単一ネイティブバイナリ `cua-sky-bridge` によって MCP プロトコルを透過多重化し、上記ギャップを埋める。

- **ローカル stdio MCP モード (`cua-sky-bridge mcp`)**: Antigravity 等のローカル MCP クライアントに接続。
- **認証付き Streamable HTTP モード (`cua-sky-bridge serve-http`)**: 従来の Python 2 プロセス構成（`mcp-proxy` + `auth_proxy.py`）を単一ネイティブプロセスへ統合し、リモートブリッジクライアントとの完全後方互換（Bearer 認証、Origin 拒否、`Mcp-Session-Id`、`notifications/initialized` への `202 Accepted` 応答、`DELETE /mcp` での `204 No Content`）を提供する。
- **非干渉原則**: `SLSManagedDisplaySetCurrentSpace` 等の強制 Space 切替や `open -a` / `osascript activate` による前面化は一切行わない。

## 3. 追加 MCP ツール（4種）

1. `cua_sky_topology`: 全物理・仮想ディスプレイ、全 Space、全ウィンドウの所属関係と推奨非干渉ルート（`cua_window` / `cua_browser_cdp` / `offspace_ax` / `stage_to_agent_display`）を1コールで返す。
2. `cua_sky_capture_display`: 任意の `display_id`（プライマリ・サブ・仮想ディスプレイ）を指定し、JPEG/PNG 圧縮および長辺リサイズ付きでキャプチャする。未権限時のプライマリは上流 `get_desktop_state` に自動フォールバックする。
3. `cua_sky_offspace_ax`: `_AXUIElementCreateWithRemoteToken` と `_AXUIElementGetWindow`（`CGWindowID` 厳密一致検証付き）を用い、Space を切り替えずに別 Space ウィンドウの AX ツリー検査・アクション実行・値設定を行う。
4. `cua_sky_workspace`: `cua-driver` の `agent_display` を冪等に確保・管理し、物理画面外での作業用ウィンドウ退避（`stage_window`）と元座標復元（`restore_window`）、および高速カーソル設定（`cursor.float=off`, `cursor.motion.timing=native`）の適用を行う。
