# Masking secrets in what a built-in sidecar returns

*[日本語版](redact.ja.md)*

Pages and issues often hold passwords, tokens and keys. With `redact` on, the gateway masks them
in everything a built-in sidecar (Confluence, Jira, Redmine) returns, before the agent reads it:
items in any format (`--storage` too), comments, list lines, messages and errors (#715).
It runs in the gateway, so a sidecar cannot skip it. **Off unless configured** (0.3.x behaviour).

## Turn it on

```yaml
relay:
  redact: secrets                 # every built-in
  sidecars:
    wiki:
      builtin: confluence
      redact: off                 # this one not
```

- `secrets` or `off`, or a map with `mode` and own rules (below).
- The sidecar's `mode` wins over `relay.redact`'s. Without `mode` in either, a written section means `secrets`.

## What is masked

A masked value becomes `[masked secret: see it in the service]`. The reply's message says how many.

| Rule | What |
|---|---|
| `private-key` | `-----BEGIN … PRIVATE KEY-----` blocks |
| `aws-access-key` | `AKIA…` / `ASIA…` |
| `github-token` | `ghp_` `gho_` `ghu_` `ghs_` `ghr_` `github_pat_` |
| `slack-token` | `xox…-` |
| `google-api-key` | `AIza…` |
| `jwt` | `eyJ….eyJ….…` |
| `url-password` | `scheme://user:password@` |
| `authorization` | `Authorization: Bearer …` / `Basic …` |
| `connection-string` | `Password=…;` |
| `url-parameter` | `?token=` `&password=` `&sig=` … |
| `key-value` | `name: value` / `name = value` where the name means a secret |
| `table` | table rows and columns (pipe tables, storage `<table>`) named so |
| `field` | JSON fields named so |

JSON in a text (Jira Cloud's `--format raw`) is masked by its structure and stays JSON: each string decoded, a value under a secret's key whole (a number is quoted), ADF table headers paired with their cells.

Secret names: password, passwd, passphrase, secret, token, credential, api key, access key,
private key, secret key, and pwd / pw / pin as whole words; 認証情報, 認証キー, パスワード, 暗証, 鍵,
シークレット, トークン, アクセスキー, アカウント情報, ログイン情報, 接続情報. Weaker names
(tokens, pass, client id, クライアントID) mask only a value that looks like a credential: not a
number, a date or a plain name.

The value is the first word after the name (or what is quoted), past markup:
`<strong>Password:</strong> X`, `Password: <code>X</code>`, or the next line when the name ends its line.

Not masked by name: a value with Japanese text, a sentence, shorter than 4 characters, a
placeholder (`<password>`, `${TOKEN}`, `****`), or code that reads one (`getToken()`,
`process.env.PASSWORD`, `os.environ['API_KEY']`).

## Own rules

```yaml
relay:
  redact:
    rules:
      - name: internal host
        pattern: "\\b[a-z0-9-]+\\.corp\\.example\\b"
      - name: employee id
        pattern: "\\bE([0-9]{6})\\b"    # a capture group: only it is masked
    keys: [社員番号, 内線]              # more secret names
    allow: ["dummy-.*"]                # values never masked (the whole value matches)
  sidecars:
    wiki:
      redact: { mode: secrets, rules: [...] }   # added to relay.redact's
```

- Patterns are the Rust `regex` crate's: matching is linear in the text, no backtracking.
  Look-around and back-references are not supported.
- Checked when the configuration is loaded: an invalid pattern, one over 1000 characters or
  1 MiB compiled, or one that matches the empty text is refused with the reason.
- Rule names are config: the agent never sees them.

## Check

```
sgw check                              # the mode and the own rules of each built-in
sgw redact-test page.txt               # what a text becomes (relay.redact); nothing is sent
sgw redact-test --sidecar wiki page.txt
```

`redact-test` prints the masked text on stdout and the counts by rule on stderr, whatever the mode.

## Writing back

An argument that holds the placeholder is refused, whatever the mode, so a masked value is
never written over the real one. A comment: leave the masked part out. A whole body (a page,
a description): the agent cannot write it; a person makes the change in the service.

## Audit

- `secrets_masked`: sidecar, command, target, count, and the count by rule. Never a value.
- `masked_value_refused`: the argument that carried the placeholder.

## Limits

- A long page (Confluence `page show`, every format) is masked whole, then cut into the part
  asked for (#727): a secret across a cut is masked in both parts, and offsets (`--offset`,
  `--outline`, `size`) count characters of the masked text. Jira `issue show` parts: not yet.
- A text file is masked whether it comes as text or as base64; a file that is not text, or a
  text file that is not UTF-8, is not. Its `size` stays the file's size in the service.
- Confluence text of a table whose cells hold paragraphs loses its rows: a value next to its name
  is masked, a column of secrets is not. `--storage` keeps the table and is masked by column.
- Text is matched as written: a secret name in full-width letters (`ＰＡＳＳＷＯＲＤ`), split by
  invisible characters, escaped (`&#x70;assword`), or a value encoded (Base64, URL encoding of the
  name) is not recognised.
- A text whose checking would take more than its size allows is shown whole as the placeholder.
- A fetched attachment (#685) is masked when it comes back as text (`text`: a text type, valid
  UTF-8). A binary, and text that is not UTF-8, is returned and written unmasked; its
  `content_base64` is never masked, which would corrupt the file. A text file sent as base64 is
  masked only once the gateway decodes it (#729).
- Masking is a heuristic. It is a second line, not a reason to keep secrets in pages.
