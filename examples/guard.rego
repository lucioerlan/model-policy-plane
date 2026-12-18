package plane

import rego.v1

default allow := false

allow if {
    input.action == "model.invoke"
    input.class in {"public", "internal"}
}

allow if {
    input.action == "tool.call"
    input.target == "inventory-read"
    input.class == "public"
}
