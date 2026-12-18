package internal

import (
	"encoding/json"
	"testing"
)

// The four fields an Access Evaluation body carries, in the order the handler
// reads them. Seeds are the smallest body each validator accepts, so the
// corpus starts past the shape checks.
const seedSubject = `{"type":"user","id":"alice"}`
const seedAction = `{"name":"read"}`
const seedResource = `{"type":"doc","id":"report"}`

// FuzzBuildInput drives buildInput, the validator for an Access Evaluation
// request (Section 5). Each of the four fields is its own fuzz argument, so
// each one is fuzzed independently.
func FuzzBuildInput(f *testing.F) {
	f.Add(seedSubject, seedAction, seedResource, `{"ip":"10.0.0.1"}`)
	f.Add(seedSubject, seedAction, seedResource, "")
	f.Add(seedSubject, seedAction, seedResource, "null")
	f.Add(`{"type":"user"}`, seedAction, seedResource, "")
	f.Add(seedSubject, `{}`, seedResource, "")
	f.Add(`{"type":"user","id":"alice","properties":{"dept":"eng"}}`, seedAction, seedResource, "")
	f.Add(`{"type":"user","id":"alice","properties":1}`, seedAction, seedResource, "")

	f.Fuzz(func(t *testing.T, subject, action, resource, ctx string) {
		input, errMsg := buildInput(
			rawMember(subject),
			rawMember(action),
			rawMember(resource),
			rawMember(ctx),
		)
		if errMsg != "" {
			// A rejection is a legitimate outcome and the input map is nil.
			if input != nil {
				t.Fatalf("rejected with %q but still returned an input map", errMsg)
			}
			return
		}
		assertInputShape(t, input, evaluationShape)
	})
}

// FuzzBuildSearchInput drives buildSearchInput for each Search kind (Section
// 8). The kind is carried in the first field so one target covers all three;
// the search target omits an identifier the others require, so the kinds do
// not share a validator path.
func FuzzBuildSearchInput(f *testing.F) {
	for _, kind := range []string{"subject", "resource", "action"} {
		f.Add(kind, seedSubject, seedAction, seedResource, "")
	}
	f.Add("resource", `{"type":"user"}`, seedAction, seedResource, `{}`)
	f.Add("action", seedSubject, `{"name":"read"}`, `{"type":"doc"}`, "")
	f.Add("subject", seedSubject, seedAction, seedResource, "null")
	f.Add("", seedSubject, seedAction, seedResource, "")
	f.Add("subject", seedSubject, `{}`, seedResource, "")
	f.Add("action", seedSubject, "", seedResource, "")
	f.Add("resource", seedSubject, seedAction, `{"type":"doc","properties":{"owner":"alice"}}`, "")

	f.Fuzz(func(t *testing.T, kindName, subject, action, resource, ctx string) {
		kind, ok := parseSearchKind(kindName)
		if !ok {
			return
		}
		input, errMsg := buildSearchInput(
			kind,
			rawMember(subject),
			rawMember(action),
			rawMember(resource),
			rawMember(ctx),
		)
		if errMsg != "" {
			if input != nil {
				t.Fatalf("rejected with %q but still returned an input map", errMsg)
			}
			return
		}
		assertInputShape(t, input, searchShapes[kind])
	})
}

// FuzzDecodePageToken drives the client's opaque page.token: base64, then JSON,
// then the field checks. A token that decodes must round-trip through
// encodePageToken, and its offset is a position in a result set so a negative
// one would index backwards.
func FuzzDecodePageToken(f *testing.F) {
	f.Add(encodePageToken(pageToken{Offset: 0, Hash: "abc"}))
	f.Add(encodePageToken(pageToken{Offset: 100, Hash: ""}))
	f.Add("")
	f.Add("not base64!")
	f.Add("e30") // "{}"

	f.Fuzz(func(t *testing.T, s string) {
		token, err := decodePageToken(s)
		if err != nil {
			return
		}
		if token.Offset < 0 {
			t.Fatalf("decoded a negative offset %d", token.Offset)
		}
		if again, err := decodePageToken(encodePageToken(token)); err != nil {
			t.Fatalf("re-encoding %+v did not round-trip: %v", token, err)
		} else if again != token {
			t.Fatalf("round-trip changed the token: %+v != %+v", again, token)
		}
	})
}

// rawMember turns a fuzz argument into a request member. An empty string is
// an absent member, which the handler passes as nil: json.RawMessage("") is not
// nil, and buildInput rejects it as a context that is not an object.
func rawMember(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	return json.RawMessage(s)
}

// entityShape is what a validator promises about one entity on success: the
// fields that must be strings, and the fields it must have dropped.
type entityShape struct {
	strings []string
	dropped []string
}

// evaluationShape is what buildInput promises (Section 5).
var evaluationShape = map[string]entityShape{
	"subject":  {strings: []string{"type", "id"}},
	"action":   {strings: []string{"name"}},
	"resource": {strings: []string{"type", "id"}},
}

// searchShapes is what buildSearchInput promises per kind. The entity being
// searched for carries only its type, its id is ignored (Sections 8.4.1 and
// 8.5.1), and an Action Search has no action (Section 8.6.1).
var searchShapes = map[searchKind]map[string]entityShape{
	searchSubject: {
		"subject":  {strings: []string{"type"}, dropped: []string{"id"}},
		"action":   {strings: []string{"name"}},
		"resource": {strings: []string{"type", "id"}},
	},
	searchResource: {
		"subject":  {strings: []string{"type", "id"}},
		"action":   {strings: []string{"name"}},
		"resource": {strings: []string{"type"}, dropped: []string{"id"}},
	},
	searchAction: {
		"subject":  {strings: []string{"type", "id"}},
		"resource": {strings: []string{"type", "id"}},
	},
}

// assertInputShape checks an accepted input against want: each entity in want
// is an object with its required string fields and without its dropped ones,
// properties is an object or absent, no other entity is present, and context
// is an object or absent.
func assertInputShape(t *testing.T, input map[string]any, want map[string]entityShape) {
	t.Helper()
	for key := range input {
		if _, ok := want[key]; !ok && key != "context" {
			t.Fatalf("unexpected member %q in the input", key)
		}
	}
	for name, shape := range want {
		entity, ok := input[name].(map[string]any)
		if !ok {
			t.Fatalf("%s is %T, want an object", name, input[name])
		}
		for _, field := range shape.strings {
			if _, ok := entity[field].(string); !ok {
				t.Fatalf("%s.%s is %T, want a string", name, field, entity[field])
			}
		}
		for _, field := range shape.dropped {
			if v, present := entity[field]; present {
				t.Fatalf("%s.%s is %v, want it dropped", name, field, v)
			}
		}
		if props, present := entity["properties"]; present {
			if _, ok := props.(map[string]any); !ok {
				t.Fatalf("%s.properties is %T, want an object or absent", name, props)
			}
		}
	}
	if ctx, present := input["context"]; present {
		if _, ok := ctx.(map[string]any); !ok {
			t.Fatalf("context is %T, want an object or absent", ctx)
		}
	}
}

// parseSearchKind maps the seed field back to the enum the handler uses.
func parseSearchKind(name string) (searchKind, bool) {
	switch name {
	case "subject":
		return searchSubject, true
	case "resource":
		return searchResource, true
	case "action":
		return searchAction, true
	}
	return 0, false
}
