# AuthZEN certification fixture

Runs the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite)'s AuthZEN plans against this plugin, using the policy and data the [certification scenario](https://openid.github.io/authzen/authorization-api-1_0-certification-scenario.html) requires. From the repository root:

```bash
make test-certification
```

It needs Docker, `openssl` and `python3`. The suite, the PDPs and a throwaway CA live only for the run. Port 8443 has to be free; set `SUITE_PORT` to use another.

The six certification plans, plus the optional batch semantics plan, run twice with the metadata from discovery: once with no PEP authentication, once with an API key checked by OPA's `--authentication=token --authorization=basic`. The target fails on any result other than `PASSED` or `WARNING`. Two warnings are expected:

| Run | Warning | Why |
| --- | --- | --- |
| `none` | The PDP answers a request without credentials | That run has no authentication configured |
| `api_key` | The 401 has no `WWW-Authenticate` header | OPA's authorizer writes the 401 and does not set it |

This is a self-run, not an OpenID certification.
