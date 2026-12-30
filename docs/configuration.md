# Configuration

The plugin is configured under the `plugins.authzen` key in the OPA config file:

| Key                 | Type   | Default   | Description                                                              |
| ------------------- | ------ | --------- | ------------------------------------------------------------------------ |
| `path`              | string | `authzen` | OPA package path to query                                                |
| `decision`          | string | `allow`   | Rule name within the package that produces the boolean decision          |
| `decision_context`  | string | _(unset)_ | Rule name whose object value is returned as the Decision's optional `context` |
| `search.subject`    | string | _(unset)_ | Rule name returning the set of permitted subjects (enables Subject Search)  |
| `search.resource`   | string | _(unset)_ | Rule name returning the set of permitted resources (enables Resource Search) |
| `search.action`     | string | _(unset)_ | Rule name returning the set of permitted actions (enables Action Search)    |
| `search.max_limit`  | int    | `1000`    | Per-page cap; client `page.limit` is clamped to this value               |
| `capabilities`      | array  | _(unset)_ | PDP capability URNs advertised in the `capabilities` field of the PDP metadata |
| `supported_obligations` | array | _(unset)_ | Obligation Types advertised in the PDP metadata; also bounds the PEP-declared set and the obligations returned on each request |
| `access_request_endpoint` | string | _(unset)_ | HTTPS URI advertised as `access_request_endpoint` in the PDP metadata (Access Request and Approval Profile) |
| `jwks_uri`          | string | _(unset)_ | HTTPS URI advertised as `jwks_uri` in the PDP metadata, for verifying signed values issued under that profile |
| `signed_metadata`   | string | _(unset)_ | Compact JWS advertised as `signed_metadata` in the PDP metadata (spec Section 9.1.3) |

## Search rules

If a `search.*` rule is unset, the corresponding endpoint responds with 501 and is omitted from the PDP metadata (spec Section 9). Each configured rule must be defined in the package given by `path` and return a set/array of entity objects.

The plugin paginates over the entire result set returned by the rule, sorted by the entity's `type`+`id` (or `name` for actions) so page boundaries are stable across requests. The rule runs once per page request. If it can return tens of thousands of candidates, filter inside Rego, because every page pays for the full set.

## Decision context

When `decision_context` is set, the result of the named rule is returned as the Decision's optional `context` member (spec Section 5.5.1), for reasons, obligations or other metadata. The rule must evaluate to a JSON object. An undefined result or an empty object omits `context`, and a non-object result fails the request. When `decision_context` is unset, responses carry only `decision`.

The decision and its context are evaluated in a single query, against one policy/data snapshot. A rule that both depend on is evaluated once per decision, and so is every builtin it calls, such as an `http.send` to an external PIP. The context therefore always describes the evaluation that produced the decision.

In a batch with `deny_on_first_deny` or `permit_on_first_permit`, the item that ends the batch is answered with the plugin's reason context, so the `decision_context` rule is not evaluated for it. With `supported_obligations` set, the rule is still evaluated for that item, because its obligations are kept next to the reason.

## Capabilities

The AuthZEN core specification registers no capability URNs of its own (the IANA "AuthZEN Policy Decision Point Capabilities" registry is populated by profiles and vendors), so `capabilities` is operator-supplied. Each entry must be a URN (start with `urn:`); the list is omitted from the metadata when empty. A deployment running the [Access Request and Approval profile](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html) advertises `urn:openid:authzen:capability:access-request` here (see [below](#access-request-and-approval-profile)).

## Signed metadata

`signed_metadata` is a JWT that asserts PDP metadata values as claims, signed or MACed with JWS and carrying an `iss` claim (spec Section 9.1.3). A PEP that supports it must prefer the signed values over the plain ones. The plugin holds no key, so sign the JWT outside the plugin and paste the compact serialization into the config.

At startup the plugin rejects a value that:

- is not a three-part base64url JWS on one line
- has no signature, or a missing or `none` `alg`
- has a missing or empty `iss`
- contains a `signed_metadata` claim

It also rejects claims that disagree with the config:

- `capabilities` and `supported_obligations` must be string arrays holding the configured values
- `access_request_endpoint` and `jwks_uri` must be the configured strings
- a `search_*_endpoint` claim must be a string and requires that search to be configured

The signature itself is not verified.

Endpoint URLs in the plain document are built from the request's `Host` and `X-Forwarded-*` headers, so a PEP that needs them pinned should read them from the signed claims.

## Obligations Core

`supported_obligations` opts the PDP into the [AuthZEN Obligations Core (Draft 1)](https://openid.github.io/authzen/authzen-obligations-core-1_0.html). Set it to the Obligation Types your policies may issue: a type from the [Standard Types Profile](https://openid.github.io/authzen/authzen-obligations-standard-types-profile-1_0.html) (`step-up`, `notification`, `session_termination`) or the literal `custom`. The "AuthZEN Obligation Types" registry is IANA "Specification Required" and therefore extensible, so unregistered values are accepted; only empty entries are rejected at startup.

### What the list changes

The list is advertised as the `supported_obligations` member of the PDP metadata, and `urn:openid:authzen:capability:obligations` is added to `capabilities`, so a PEP can discover the extension and the types it must be prepared to execute. If you also set `signed_metadata`, its `capabilities` claim has to include that URN.

It also filters the PEP's own `context.supported_obligations` array on each request. The extension requires a PDP to ignore any declared value it did not itself advertise, so the plugin removes those before the input reaches Rego, and every entry your policy sees is a type this PDP is configured to issue. A member that is not an array is removed. A PEP that adopted the extension and sent no usable array gets an empty one, which is how the extension says to read the omission.

Finally, it limits the obligations a PEP receives. A PEP adopts the extension by listing `obligations` in `context.supported_mandatory_extensions`. After the policy runs, the plugin applies the extension's PDP outcome rule to the `obligations` member of the Decision context:

- A PEP that has not adopted the extension never receives the member. If the policy required an obligation, the decision becomes a deny.
- An adopting PEP never receives an obligation whose `type` it did not list. If the policy required one, the decision becomes a deny that keeps only the listed ones.
- An empty `obligations` array is removed and the decision stands, since the extension only allows a non-empty array.

### Issuing obligations

Obligations are returned in the Decision `context`, which the `decision_context` rule supplies, so a policy issuing obligations sets both keys:

```yaml
plugins:
  authzen:
    decision_context: obligations_ctx
    supported_obligations:
      - step-up
      - notification
```

```rego
package authzen

obligations_ctx := {"obligations": [{
    "id": "step-up-1",
    "type": "step-up",
    "properties": {"acr_value": "urn:com:example:loa:3"}
}]} if {
    not allow
    "step-up" in input.context.supported_obligations
}
```

Because the plugin enforces the outcome rule, the policy does not have to check `supported_mandatory_extensions` itself; checking `supported_obligations` lets it pick a type the PEP can execute instead of ending in a deny.

In a batch, the outcome rule runs per evaluation, and a result that ends the batch under `deny_on_first_deny` or `permit_on_first_permit` keeps its `obligations` next to the reason. In Search, a result entity may carry its own `context` with `obligations`; the rule runs per result, and a result whose obligations the PEP may not receive is left out of the results, as if access to it had been denied.

### Authenticating the PEP

The opt-in changes what a PEP receives, so the extension requires the PDP to honor it only from an authenticated PEP. The plugin does not authenticate callers itself. Run OPA with `--authentication` and `--authorization`, which cover the AuthZEN endpoints too, or put an authenticating proxy (mTLS, for example) in front of it. A PEP that forwards its own callers' `context` unchecked lets them forge the opt-in.

### When it is unset

Leaving `supported_obligations` unset means the PDP does not implement the extension: the metadata member is omitted, request context reaches the policy untouched, and the Decision context is returned as the policy wrote it. If your policy already reads `input.context.supported_obligations` for its own purposes, note that opting in changes what it sees.

## Access Request and Approval Profile

The [Access Request and Approval Profile (Draft 1)](https://openid.github.io/authzen/authzen-access-request-approval-profile-1_0.html) lets the PDP mark a denial as _requestable_, so the PEP can submit an access request for a human or workflow to approve.

This plugin implements PDP discovery for the profile. It does not implement the Access Request Service. The profile allows that split: the Access Request Endpoint "MAY be hosted by the PDP itself, by a service trusted by the PDP, or by an independent service operating with delegated authority from the PDP". The endpoint, the Task Status Endpoint, and the approval workflow behind them are stateful, OAuth-protected services that run elsewhere. The plugin advertises where they are and lets your policy emit the requestable-denial hint.

### Discovery keys

`access_request_endpoint` and `jwks_uri` are published in the PDP metadata document:

```yaml
plugins:
  authzen:
    decision_context: denial_ctx
    access_request_endpoint: "https://requests.example.com/access/v1/requests"
    jwks_uri: "https://requests.example.com/access/v1/jwks"
    capabilities:
      - "urn:openid:authzen:capability:access-request"
```

Both must be `https://` URIs with a host; a bad value fails at startup. Both are unset by default and omitted from the metadata when unset. A PEP that finds no `access_request_endpoint` in the metadata knows that this PDP advertises no Access Request Endpoint.

`jwks_uri` is only needed when the deployment issues signed values under the profile, such as a JWS `binding_token`. A deployment whose Access Request Service is independent of the PDP has to issue that token (see [Denial binding](#denial-binding)), and therefore has to publish the key.

### Requestable denials

The requestable-denial hint is policy output, returned by the `decision_context` rule. Emit `context.access_request` **only** when an Access Request Endpoint is actually able to process the request: the profile makes the presence of that object the sole signal that a denial is requestable.

The example binds the denial by reference, so it assumes the Access Request Service shares state with the PDP. Something outside the plugin must record what the service will later resolve from `evaluation_id`, since a stateless OPA records nothing.

```rego
package authzen

denial_ctx := {
    "reason": "approval_required",
    "evaluation_id": input.context.request_id,
    "access_request": {
        "template": "manager_approval",
        "expires_at": "2026-09-02T20:25:00Z",
    },
} if {
    not allow
    input.resource.properties.sensitivity == "high"
}
```

### Denial binding

The profile requires `expires_at` on every requestable denial, and denial-binding material in at least one of two forms:

| Form | Binds | Works when |
| --- | --- | --- |
| A stable `evaluation_id` | by reference | The Access Request Service resolves it against state shared with, or delegated by, the PDP |
| A signed `binding_token` | by value | Any topology |

Where the Access Request Service is independent of the PDP, the profile requires a self-contained `binding_token`, because a stateless PDP keeps no decision state for the service to fetch. The token must carry the denied Subject, Resource, Action and authorization-relevant Context, inline or as a `binding_hash`. A `binding_token` carrying only an `evaluation_id` does not satisfy that requirement.

Emitting both forms is allowed, and the profile still recommends a stable `context.evaluation_id` alongside a `binding_token`. The identifier then stops being a binding form and serves for correlation and audit.

Both values come from your policy or a PDP-side signer. The plugin passes the `decision_context` object through unchanged and does not synthesize, sign, or validate them, so a deployment that needs the `binding_token` form must sign it outside the plugin and publish the verification key at `jwks_uri`.

## Decision logs

AuthZEN decisions are written to [OPA's decision log](https://www.openpolicyagent.org/docs/management-decision-logs), next to the Data API's. OPA's server only logs the routes it serves itself, so the plugin logs the decisions it evaluates. Nothing is configured on the plugin: when OPA's `decision_logs` is configured, AuthZEN decisions are logged; when it is not, nothing is logged, as for the Data API.

```yaml
plugins:
  authzen: {}
decision_logs:
  console: true
  request_context:
    http:
      headers: [X-Request-ID]
```

Each decision is one event:

| Field | Value |
| ----- | ----- |
| `path` | `<path>/<decision>`, e.g. `authzen/allow`; for a search, `<path>/<search rule>` |
| `input` | The input the rule was evaluated with: subject, action, resource and context after validation, batch default merging (Section 7.1.1) and obligation negotiation |
| `result` | The Decision returned for it, `{"decision": ..., "context": ...}`; for a search, the response page (`results` and `page`) |
| `error` | The evaluation error, instead of `result`, when the policy fails to evaluate |
| `decision_id` | A new ID per decision, also set on the span as `opa.decision_id` except for batch items |
| `batch_decision_id` | For `/access/v1/evaluations` with an `evaluations` array, one ID shared by the items of the request |
| `metrics` | The metrics of the query that evaluates the decision and its `decision_context` |
| `nd_builtin_cache` | With `nd_builtin_cache: true`, the non-deterministic builtin results of that query |
| `requested_by`, `req_id`, `timestamp`, `bundles`, `labels` | As for the Data API |

`POST /access/v1/evaluations` logs one event per evaluated item, including a short-circuited item with the reason context it was answered with. Requests and batch items rejected before evaluation, such as one with a missing or malformed subject, action or resource, are not decisions and are not logged. A request without an `evaluations` array is a single evaluation and is logged as one, without a `batch_decision_id`.

The `system.log` mask and drop policies apply as usual, so for example `mask contains "/input/subject/properties"` erases subject properties from AuthZEN decisions too. The AuthZEN `X-Request-ID` header (Section 10.1.3) is logged under `request_context` when listed in `decision_logs.request_context.http.headers`, as in the example. Logging never changes the response: unlike the Data API, the AuthZEN response carries no `decision_id`, and a decision log error is reported in OPA's log without failing the request.
