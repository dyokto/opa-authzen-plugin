# Fixture policy for the AuthZEN certification scenario, Section 4:
# https://openid.github.io/authzen/authorization-api-1_0-certification-scenario.html
package authzen

subjects := {
	"alice": {"type": "user", "id": "alice", "properties": {}},
	"bob": {"type": "user", "id": "bob", "properties": {"role": "admin"}},
}

resources := {
	"record-1": {"type": "record", "id": "record-1", "properties": {"status": "active"}},
	"record-2": {"type": "record", "id": "record-2", "properties": {"status": "archived"}},
}

default allow := false

allow if permit(input.subject, input.action, input.resource)

# Rules 1, 3 and 9.
permit(subject, action, resource) if {
	action.name == "read"
	subjects[subject.id]
	resources[resource.id]
}

# Rules 2 and 5.
permit(subject, action, resource) if {
	action.name == "write"
	subject.id == "alice"
	object.get(resource, ["properties", "status"], "") != "archived"
}

# Rule 6. Limited to archived records so that rule 4 (bob cannot write
# record-1) also holds in Search, where bob's stored role applies.
permit(subject, action, resource) if {
	action.name == "write"
	object.get(subject, ["properties", "role"], "") == "admin"
	object.get(resource, ["properties", "status"], "") == "archived"
}

# Rules 7 and 8.
permit(subject, action, resource) if {
	action.name == "delete"
	subject.id == "alice"
	object.get(action, ["properties", "soft"], false) == true
}

subject_search := [{"type": s.type, "id": s.id} |
	some s in subjects
	s.type == input.subject.type
	permit(s, input.action, input.resource)
]

resource_search := [{"type": r.type, "id": r.id} |
	some r in resources
	r.type == input.resource.type
	permit(input.subject, input.action, r)
]

action_search := [{"name": name} |
	some name in ["read", "write", "delete"]
	permit(input.subject, {"name": name}, input.resource)
]
