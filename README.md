# tofu-http-worker

[![Rust](https://github.com/DoumanAsh/tofu-http-worker/actions/workflows/rust.yml/badge.svg)](https://github.com/DoumanAsh/tofu-http-worker/actions/workflows/rust.yml)

Simple [CloudFlare worker](https://developers.cloudflare.com/workers/languages/rust/) that provides http backend using D1 SQlite for storage

Refer to [Tofu documentation](https://opentofu.org/docs/language/settings/backends/http/) for how to setup

## Requirements

- The endpoint uses `/<state>` to identify every id for state, hence it cannot be empty or `/`
- Requires [D1](https://www.cloudflare.com/products/d1/) provisioned with [schema](./schema/tofu.sql)
- TODO: Implement `Authorization` to auth yourself
