---
name: cua-sky-bridge
description: macOS の全スクリーン（マルチディスプレイ・仮想ディスプレイ）および全デスクトップ（Spaces）を、アクティブ画面の切り替えやフォーカス奪取なし（非干渉・Codex Sky 方式）で操作するための拡張 CUA ワークフロー。
---

# cua-sky-bridge 非干渉マルチスクリーン／別 Space ワークフロー

ユーザーの作業画面・カーソル・アクティブ Space を一切奪わずに macOS 上のあらゆるウィンドウを操作するには、以下の最短ラダーに従います。

## 1. まず `cua_sky_topology` で全体配置を取得する

対象アプリが別ディスプレイ・別 Space にある可能性がある場合は、最初に 1 回だけ `cua_sky_topology` を呼び出します。

- 返却される各ウィンドウの `recommended_route` に従って最短ルートを選択します。
- ブラウザを強制フォールバックしたり、別 Space に強制移動（`SLSManagedDisplaySetCurrentSpace` や `open -a`）したりしないでください。

## 2. `recommended_route` ごとの操作手順

| `recommended_route` | 対象ケース | 実行手順 |
| --- | --- | --- |
| `cua_window` | アクティブな Space 上のウィンドウ（メイン・サブディスプレイ・仮想ディスプレイすべて含む） | 通常の `cua-driver` ツール（`get_window_state`, `click`, `type_text`, `run_steps`）を `pid` + `window_id` 指定で実行します。 |
| `cua_browser_cdp` | 別 Space に存在する Chrome / Edge / Brave / Arc 等のブラウザ | `get_browser_state({pid, window_id})` を呼び、必要なら `browser_prepare` を使って CDP 経由で DOM 操作します。画面切替なしで操作可能です。 |
| `offspace_ax` | 別 Space に存在するネイティブ macOS アプリ | まず `cua_sky_offspace_ax({action: "inspect", pid, window_id})` で AX ツリーを取得し、`element_token` を使って `perform` または `set_value` を実行します。 |
| `stage_to_agent_display` / 複雑な入力が必要 | 別 Space で AX 操作だけでは完結しないアプリ（Canvas / Electron / キー入力必須） | `cua_sky_workspace({action: "stage_window", pid, window_id})` で仮想ディスプレイ（`agent_display`）へ退避させ、通常の `cua-driver` で操作したあと `restore_window` で元位置に戻します。 |

## 3. 任意のスクリーンを視覚確認したいとき

`get_desktop_state` はプライマリディスプレイ専用です。サブディスプレイや仮想ディスプレイを確認したい場合は `cua_sky_capture_display` を使います。

- 既定で JPEG（`max_dimension: 1280`, `quality: 80`）を返すため、画像トークン消費を抑えて高速に取得できます。
- 返却された `bounds` と `points_per_pixel_x` / `points_per_pixel_y` を使うと、画像ピクセル座標をグローバル画面座標へ正確に変換できます。
