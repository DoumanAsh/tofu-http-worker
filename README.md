# tofu-http-worker

[![Rust](https://github.com/DoumanAsh/tofu-http-worker/actions/workflows/rust.yml/badge.svg)](https://github.com/DoumanAsh/tofu-http-worker/actions/workflows/rust.yml)

Simple [CloudFlare worker](https://developers.cloudflare.com/workers/languages/rust/) that provides terraform/opentofu http backend using D1 SQlite for storage

Refer to [Tofu documentation](https://opentofu.org/docs/language/settings/backends/http/) for how to setup

## Requirements

- The endpoint uses `/<state>` to identify every id for state, hence it cannot be empty or `/`
- Requires [D1](https://www.cloudflare.com/products/d1/) provisioned with [schema](./schema/tofu.sql)
- Environment secret `SECRET_SALT` must be set on worker to provide secret to hmac auth tokens
    - Rotating this secret shall invalidate all tokens
- Requires [Basic Authorization](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Authentication#basic_authentication_scheme):
    - Username must be registered in D1 database in `tofu_tokens` table written as `name` field
    - Password shall be auth token, which is hmac encoded inside `tofu_tokens` as `hash` field containing raw bytes
        - HMAC is computed using `SECRET_SALT` as secret and token as `input` to avoid storing full tokens in database

## Typescript VS Wasm

For anything small Typescript will win purely because Wasm brings too much overhead with bindgen
