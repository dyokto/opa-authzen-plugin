<!-- site:skip -->
<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/opa-authzen-plugin.png" alt="opa-authzen-plugin" width="150" align="right">
<!-- /site:skip -->

# opa-authzen-plugin

[![CI](https://github.com/dyokto/opa-authzen-plugin/actions/workflows/ci.yaml/badge.svg?branch=main)](https://github.com/dyokto/opa-authzen-plugin/actions/workflows/ci.yaml)
[![Release](https://img.shields.io/github/v/release/dyokto/opa-authzen-plugin?logo=github)](https://github.com/dyokto/opa-authzen-plugin/releases/latest)
[![License](https://img.shields.io/github/license/dyokto/opa-authzen-plugin)](LICENSE)

opa-authzen-plugin is an [Open Policy Agent](https://www.openpolicyagent.org/) binary that also serves the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0.html). The endpoints run inside OPA, on its own HTTP server, so there is no gateway or sidecar to add.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="demo/demo-dark.gif">
  <img alt="opa-authzen-plugin running the example Rego policy: a POST to /access/v1/evaluation for bob deleting doc-1 returns decision false, the same request from alice with the admin role returns decision true, and an action search for bob on doc-1 lists only read" src="demo/demo-light.gif" width="800">
</picture>

> [!IMPORTANT]
> opa-authzen-plugin is before 1.0: the plugin configuration, the input Rego policies receive and the Go API may change between minor releases.

## Quick start

The [quick start](docs/quickstart.md) installs the Homebrew formula, a release binary, the container image or the Go module, starts it with the policy in [example/](example/), and sends one denied and one allowed evaluation request. Docs site: <https://dyokto.github.io/opa-authzen-plugin/>.

```bash
git clone https://github.com/dyokto/opa-authzen-plugin
cd opa-authzen-plugin
make build
./opa-authzen-plugin run --server --config-file example/config.yaml example/policy.rego
```

OPA now listens on `localhost:8181`, with the AuthZEN endpoints on the same server.

```bash
curl -s -X POST http://localhost:8181/access/v1/evaluation \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "alice", "properties": {"role": "admin"}},
    "resource": {"type": "document", "id": "doc-123"},
    "action": {"name": "delete"}
  }'
```

```json
{"decision":true}
```

The routes are registered through OPA's `ExtraRoute` extension point, so they get OPA's Prometheus metrics, OpenTelemetry tracing and server authorization. The plugin writes its decisions to OPA's decision log itself (see [Decision logs](docs/configuration.md#decision-logs)), since OPA's server only logs the routes it serves.

## AuthZEN 1.0 support

| Spec section | Feature | Status |
| --- | --- | --- |
| Section 5 | Information Model (Subject, Action, Resource, Context, Decision) | Supported |
| Section 6 | Access Evaluation API (`POST /access/v1/evaluation`) | Supported |
| Section 7 | Access Evaluations API (`POST /access/v1/evaluations`) | Supported |
| Section 7.1.1 | Default value merging for batch evaluations | Supported |
| Section 7.1.2.1 | Evaluation semantics (`execute_all`, `deny_on_first_deny`, `permit_on_first_permit`) | Supported |
| Section 8 | Search APIs (Subject, Resource, Action) | Supported (opt-in via `search` config) |
| Section 8.2 | Search pagination (stateless opaque token) | Supported |
| Section 9 | PDP Metadata (`GET /.well-known/authzen-configuration`) | Supported |
| Section 9.1.3 | Signed metadata (`signed_metadata`) | Supported (opt-in; the JWT is signed outside the plugin) |
| Section 10.1 | HTTPS Transport Binding (JSON serialization, Content-Type validation) | Supported |
| Section 10.1.3 | X-Request-ID echo | Supported |
| Section 11.7 | Request payload protection (body size limit, batch size limit) | Supported |
| [Obligations Core (Draft 1)](https://openid.github.io/authzen/authzen-obligations-core-1_0.html) | Discovery, opt-in and per-type negotiation, PDP outcome rule | Supported (opt-in via `supported_obligations`) |
| [Access Request and Approval Profile (Draft 1)](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html) | PDP discovery: `access_request_endpoint`, `jwks_uri`, capability URN | Supported (opt-in), see [Configuration](docs/configuration.md#access-request-and-approval-profile) |
| [Access Request and Approval Profile (Draft 1)](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html) | Access Request / Task Status endpoints, approval workflow, token signing | Not implemented: the profile permits a separate service to host these |

### Conformance

The plugin passes the OpenID Foundation conformance suite's AuthZEN plans at every level of the [certification scenario](https://openid.github.io/authzen/authorization-api-1_0-certification-scenario.html), with the scenario's fixture policy:

| Level | Core | Properties |
| --- | --- | --- |
| Basic (Access Evaluation) | pass | pass |
| Batch (Access Evaluations) | pass | pass |
| Search (Subject, Resource, Action) | pass | pass |
| Discovery (PDP Metadata) | pass | n/a |

These are our own runs of suite release v5.3.6, not an OpenID certification. `make test-certification` reproduces them; see [interop/certification](interop/certification/README.md) for the two expected warnings. The working group's earlier interop harnesses also pass: Todo 43/43 and Search 198/198 (`make test-harness`, run in CI).

### Profiles

The Authorization API is final at 1.0, but the two profiles are not. Both are titled Draft 1 upstream, and the `1_0` in their URLs is the document name, not a released version. Support for them is opt-in, and their text can still change. For Access Request and Approval, [Configuration](docs/configuration.md#access-request-and-approval-profile) says which denial-binding form your topology needs.

## Documentation

- [docs/quickstart.md](docs/quickstart.md): install, start the server, then one denied, one allowed and one rejected request
- [docs/configuration.md](docs/configuration.md): every `plugins.authzen` key, [Obligations Core](docs/configuration.md#obligations-core), the [Access Request and Approval Profile](docs/configuration.md#access-request-and-approval-profile) and [Decision logs](docs/configuration.md#decision-logs)
- [docs/api.md](docs/api.md): request and response shapes for every endpoint
- [docs/gateways.md](docs/gateways.md): running the PDP behind Envoy or another API gateway
- [docs/docker.md](docs/docker.md): the container image, `docker run`, and Kubernetes
- [example/](example/): example policies and configs, including ABAC, the AuthZEN interop Todo scenario and Envoy
- [RELEASE.md](RELEASE.md#verifying-a-release): verifying release signatures
- [CHANGELOG.md](CHANGELOG.md): releases up to v0.12.1 use the import path `github.com/kanywst/opa-authzen-plugin`

## Issues and security

Use [GitHub Issues](https://github.com/dyokto/opa-authzen-plugin/issues) for bugs and feature requests. Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](./LICENSE).
