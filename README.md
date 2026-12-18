# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/chenbing8512/log-redactor-1218/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/chenbing8512/log-redactor-1218/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the make.fun bounty [Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).

`main.ts` reads the log from `/input/<id>.in` (or `$MAKEFUN_INPUT_DIR`) and writes the sanitized log to `/output/<id>.out` (or `$MAKEFUN_OUTPUT_DIR`), replacing API keys with `[KEY]`, email addresses with `[EMAIL]` and 16-digit card sequences with `[CARD]`, in that order, leaving every other byte unchanged. It works on the raw bytes (latin1), uses the brief's regexes for keys and cards, and a scanner over `@` positions that reproduces the email regex exactly, so the whole run is one read, three passes and one write.

Run it locally with Node.js 22:

```sh
MAKEFUN_INPUT_DIR=/path/to/input MAKEFUN_OUTPUT_DIR=/path/to/output node main.ts
```
