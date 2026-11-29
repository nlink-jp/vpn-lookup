# ADR-0002: ツールの作法を nlink-jp/mcptool にする

| 項目 | 値 |
|-------|-----|
| Status | **Accepted**（2026-11-29） |
| Date | 2026-11-29 |
| Binds | vpn-lookup |
| Decision makers | nlink-jp maintainers |
| Triggered by | 組織 ADR-031（MCP のツールの作法を 1 つのモジュールに置き、サーバは写すのをやめる）。issue nlink-jp/vpn-lookup#2 |

## Context

ADR-0001 で、プロトコル層を nlink-jp/mcp に移した。その上の作法は、このリポに写したままだった。
- `internal/mcp/server.go` の殻（`toolResult`・`contentItem`・`textResult`・ディスパッチ）と `errorResult`・`jsonResult`
- `decodeArgs`・`jsonNames`
- 起動の差し替え口（`notifyContext`）
- 探り 3 種と管の上のクライアントの試験

vpn-lookup は、構造化されたエラー（`{code, message}`）を持つ lookup である（mcptool の移行の方針の家系 B。参照実装は shodan-lookup の ADR-0002。形の近い cert-lookup の ADR-0002 にならう）。

## Decision

mcptool の移行の方針（`docs/ja/migration.ja.md`、v0.1.5 まで）に従う。このリポに当てはまる項目は次のとおり。

1. **ツールの登録（方針 §2.1）**:
   - `check_ip` は引数の構造体を `mcptool.Add` で登録する。
   - `get_usage`・`cache_status` は `AddNoArgs` で登録する。いまのスキーマは空の `properties: {}` を持つので、そのまま残す。
   - スキーマと構造体の名前の集合は一致していた（登録が確かめる）。
2. **ハンドラとエラー（方針 §2.2）**: 引数の誤りは、いまの `invalid_input` から mcptool の 2 つのコードにそろえる（利用者の判断、2026-11-28）。

| 失敗 | いまのコード | これからのコード | details |
|---|---|---|---|
| `ips` が無い・`null` | `invalid_input` | `missing_argument`（mcptool） | `argument: "ips"` |
| `ips` が空・送れないアドレス（公開でない、形が誤り、ホスト名）・多すぎる | `invalid_input` | `invalid_arguments` | `argument: "ips"` |
| 未知の名前・型の誤り | `invalid_input` | `invalid_arguments`（mcptool） | `argument: <名前>` |
| どのソースにも鍵が無い | `no_api_key` | `no_api_key`（いまのまま） | — |
| 結果を書き出せない | `internal_error` | `internal_error`（mcptool。コードはいまのまま、文言は mcptool の `the result could not be encoded`） | — |

   - 文言は、いまの文をそのまま使う（`ipaddr.ParseBatch` の文も、そのまま）。`ips` の無い呼び出しは mcptool が断るので、文言が `provide 'ips' …` から mcptool の `missing required argument "ips"` になる（空の `ips` は、いまの文のまま）。
   - 応答の上限（128 KB）は、送る形（mcptool が値を書くのと同じ 1 行、HTML の文字を逃がさない）を、JSON-RPC の応答の中でもう一度逃がした長さで測る（`onLine`）。測った文そのものを `mcptool.Text` で返す。
3. **起動（方針 §2.3）**: `runMCP` は `mcp.New(opts)` でサーバを作り、`serve.Run` で動かす。`mcp.Serve` と `notifyContext` は消す。信号の試験は `serve.NotifyContext` の差し替え口で行い、入出力は `serve.Options` で渡す。mcptool の既定の選択肢（`Workers` 1、`QueueDepth` 256）は、いままでの値と同じである（ADR-0001 の決定 2）。ログは、これまでどおり `Options.Log`（`mcp` サブコマンドの stderr）へ Warn 以上を出す。取り消された `check_ip` が最後まで走って答えを捨てるのは、ADR-0001 の決定 5 のまま（エンジンは ctx を取らない）。
4. **試験（方針 §5）**:
   - ツールの試験は `tooltest` の上に置く。手書きの行で書いた試験は、行を `tooltest` のクライアントの呼び出しに変える土台（`serveWith`）の上で残す。
   - `tooltest.ProbeMatrix` を 1 本と `tooltest.SchemaContract` を 1 本置く（パスを返すツールは無い）。
   - 文言は全体で比べ、`ipaddr.ParseBatch` の文は `ParseBatch` そのものの誤りと比べる。
   - 移行の前後は `mcpsnap` で突き合わせる（前の記録は v0.2.0、鍵を外した環境。送る呼び出しは、どれも引数の読み取りで断られ、どちらのサービスにも問い合わせは起きない）。
5. **依存**: `github.com/nlink-jp/mcptool` v0.1.5 を足す（下限は v0.1.1。ADR-031 §3）。`github.com/nlink-jp/mcp` は v0.4.0 になる（mcptool が求める）。
6. **版**: minor を上げる（v0.3.0）。

## 外から見える変化（mcptool の詳細設計 §5.1 から）

- 値の JSON が 1 行になる（`cache_status` の字下げをやめる）。値は同じ。
- `<`・`>`・`&` が逃がされずに届く。`\u003c`・`\u003e`・`\u0026` ではなく、そのまま届く。値は同じ。具体的には次のものである。
  - 結果の値: ソースごとの根拠に入る第三者の文（プロバイダ・運営者・会社の名前など）、ソースごとの `error` の文（相手の誤りの本文と、200 で JSON でない本文が返ったときの読み取りの誤りの文。HTML のページなら `invalid character '<' …`）、`warnings` に入る proxycheck.io の警告の文、`cache_status` の利用量の誤りの文、`cache_dir` のパス。
  - 誤りの文: 呼び出し側のアドレスを引用する `ipaddr.ParseBatch` の文、`no_api_key` の文に入る設定のパス。
- 上限は送る形で測る。いままでは文の中の `&` も `\u0026` で送っていたので、`json.Marshal` の長さが送る長さだった。これからは `&` を 1 字で送るので、`&` の多い結果は、いままで落としていたアドレスを落とさなくなる。
- 引数の誤りのコードが、上の表のとおりになり、`details.argument` に名前が入る。未知の名前・型の誤りの文言は `unknown argument "…"`・`argument "…" must be …` になる。
- 誤りが重なった呼び出しで、最初に返す誤りが変わりうる（未知 → 必須 → 型の順）。
- 説明書（`usage.md`）の回復の表を、上のコードで書き直す。

これらの変化は 1 つのコミットにまとめる。どれも殻を mcptool に替えたことから生じ、ほかと切り離しては得られない。

## 見つけた不具合（移行で閉じる）

- 引数の名前の検査（`jsonNames`）は、埋め込みの構造体をたどらなかった。いまの引数の構造体に埋め込みは無く、表に出ていなかった。mcptool の登録は埋め込みを持ち上げて確かめる。

## Consequences

- `internal/mcp` には、ツール・スキーマ・コードの一覧と応答の上限だけが残る。
- 作法の不具合は mcptool の 1 回の修正で直り、下限を上げれば届く。

## Alternatives considered

| 案 | 採らない理由 |
|---|---|
| いまの殻を残し、中で mcptool を呼ぶ | 写しが残る。ADR-031 §6 の検査（`ToolServer` を mcptool の外で作らない）も通らない |
| 上限を `json.Marshal` の長さのまま測る | mcptool は HTML の文字を逃がさずに送るので、送る形と違う長さを測ることになる |

## References

- 組織 ADR-031、ADR-030、ADR-021 §4
- nlink-jp/mcptool v0.1.5: `docs/ja/migration.ja.md`、`docs/ja/design.ja.md` §5.1
- ADR-0001、shodan-lookup・cert-lookup の ADR-0002
- issue nlink-jp/vpn-lookup#2
