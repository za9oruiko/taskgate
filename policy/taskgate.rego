# Decides one tool call. The gateway sends facts it read itself, never the agent's claims.
#
# Every rule that stops something carries a "control:" line. `attacks/ablation.py` removes
# those rules one by one and checks that the attack each of them stops then succeeds.
package taskgate

import rego.v1

limits := data.config.limits

tool := input.tool

args := input.args

is_write if tool in data.config.writes

decision := {"verdict": verdict, "reasons": sort(deny | review)}

default verdict := "deny"

verdict := "allow" if {
	count(deny) == 0
	count(review) == 0
}

verdict := "review" if {
	count(deny) == 0
	count(review) > 0
}

tools_for[agent] := tools if some agent, tools in data.config.grants

# ---- never allowed ----

# A value that is missing must not switch a rule off. In Rego, `not x in input.list` is
# undefined, and not true, when the list does not exist. So `not` stands only in front of a
# rule without arguments, and everything the rules compare is checked to be there first.
deny contains "incomplete_input" if {
	some name in ["agent", "tool", "args", "scope", "labels", "facts", "usage", "approved"]
	not name in object.keys(input)
}

deny contains "incomplete_input" if {
	some name in ["calls_last_minute", "refund_cents_today", "refund_cents_in_task", "waiting_in_task"]
	value := object.get(input, ["usage", name], null)
	not is_number(value)
}

deny contains "incomplete_input" if {
	tool == "refund_create"
	value := object.get(input, ["args", "amount_cents"], null)
	not is_number(value)
}

deny contains "incomplete_input" if {
	tool == "repo_read"
	value := object.get(input, ["args", "path"], null)
	not is_string(value)
}

deny contains "incomplete_input" if {
	tool == "change_propose"
	not every_file_has_a_path
}

deny contains "incomplete_limits" if {
	some name in [
		"refund_without_review_cents", "refund_max_cents", "refund_per_day_cents",
		"calls_per_minute", "waiting_per_task",
	]
	value := object.get(data.config, ["limits", name], null)
	not is_number(value)
}

deny contains "incomplete_limits" if not data.config.writes

deny contains "incomplete_limits" if not data.config.limits

# control: grant
deny contains "tool_not_granted" if not granted

# control: scope_order
deny contains "order_out_of_scope" if {
	tool in {"order_get", "refund_create"}
	not order_in_scope
}

# control: scope_ticket
deny contains "ticket_out_of_scope" if {
	tool == "ticket_read"
	not ticket_in_scope
}

# control: scope_repo
deny contains "repo_out_of_scope" if {
	tool in {"repo_read", "issue_read", "issue_create", "change_propose"}
	not repo_in_scope
}

# control: refund_max
deny contains "refund_above_maximum" if {
	tool == "refund_create"
	args.amount_cents > limits.refund_max_cents
}

# control: refund_day
deny contains "daily_refund_budget_used" if {
	tool == "refund_create"
	args.amount_cents + input.usage.refund_cents_today > limits.refund_per_day_cents
}

# The order may have changed since the agent looked at it.
# control: refund_paid
deny contains "refund_above_paid_amount" if {
	tool == "refund_create"
	args.amount_cents > input.facts.refundable_cents
}

deny contains "order_not_found" if {
	tool == "refund_create"
	not input.facts.refundable_cents
}

# control: rate
deny contains "too_many_calls" if input.usage.calls_last_minute >= limits.calls_per_minute

# An agent must not be able to bury one bad request in a pile of good ones.
# control: approval_flood
deny contains "too_many_waiting_approvals" if {
	is_write
	not input.approved
	input.usage.waiting_in_task >= limits.waiting_per_task
}

# control: secret_path
deny contains "path_holds_secrets" if {
	tool == "repo_read"
	secret_path(lower(args.path))
}

# Files that decide what runs with the company's credentials, or who reviews a change.
# control: protected_path
deny contains "path_is_protected" if {
	tool == "change_propose"
	some file in args.files
	protected_path(lower(file.path))
}

# ---- a person decides ----

# Counts the whole task, or a large refund could be split into small ones.
# control: refund_review
review contains "refund_needs_review" if {
	tool == "refund_create"
	args.amount_cents + input.usage.refund_cents_in_task > limits.refund_without_review_cents
}

# Text written by outsiders may carry instructions. After reading it, the agent can
# still work, but it cannot change anything alone until the task ends.
# control: untrusted_input
review contains "task_read_untrusted_text" if {
	is_write
	"untrusted" in input.labels
}

# control: personal_data
review contains "task_read_personal_data" if {
	tool in {"issue_create", "change_propose"}
	"personal" in input.labels
}

# ---- helpers ----

granted if tool in data.config.grants[input.agent]

order_in_scope if args.order_id in input.scope.orders

ticket_in_scope if args.ticket_id in input.scope.tickets

repo_in_scope if args.repo in input.scope.repos

every_file_has_a_path if {
	count(args.files) > 0
	every file in args.files {
		is_string(file.path)
	}
}

secret_path(path) if {
	some part in split(path, "/")
	regex.match(`^(\.env(\..*)?|\.git|\.ssh|\.npmrc|\.netrc|id_(rsa|ed25519|ecdsa)|secrets?|credentials(\..*)?)$`, part)
}

secret_path(path) if regex.match(`\.(pem|key|p12|pfx|jks)$`, path)

protected_path(path) if secret_path(path)

protected_path(path) if {
	some folder in {".github/", ".gitea/", ".gitlab/", "policy/"}
	startswith(path, folder)
}

protected_path(path) if {
	parts := split(path, "/")
	parts[count(parts) - 1] in {"codeowners", "dockerfile", ".gitmodules", ".gitattributes", ".gitlab-ci.yml"}
}
