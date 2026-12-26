# Used only by the api_key run, with --authentication=token
# --authorization=basic. Discovery stays public: the suite fetches the
# metadata without credentials.
package system.authz

default allow := false

allow if input.path == [".well-known", "authzen-configuration"]

allow if input.identity == "conformance-test-api-key"
