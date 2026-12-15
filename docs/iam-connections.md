# IAM connections

## Choose one connection

- **Named Core**. Set `OPENCDR_CORE_NAME` to an adopted IAM Core in the
  `ocdr` registry. Leave `OPENCDR_CONFIG_FILE` and `OPENCDR_FLEET_NAME` unset.
  The record must include its original deployment details, endpoint and AWS
  profile. A source checkout or guided plan alone cannot be used as a name.
- **Named Fleet**. Set `OPENCDR_CONNECTION_MODE=fleet` and `OPENCDR_FLEET_NAME`
  to a saved Fleet Manager name. Leave `OPENCDR_CORE_NAME` unset.
- **Core file**. Set `OPENCDR_CONFIG_FILE` to the IAM connection file
  below and leave both name selectors unset.

Named connections use `~/.config/opencdr/deployments.json` by default.
To use another registry, set `OPENCDR_DEPLOY_REGISTRY`. Keep the registry
private and writable only by its owner. Start with an observer profile.

## Core connection file

Use the same IAM file as `ocdr`. Replace the example endpoint and identity
with your deployment values. The file refers to a local AWS profile.


```json
{
  "mode": "core",
  "auth_mode": "iam",
  "url": "https://API_ID.execute-api.us-east-1.amazonaws.com/prod",
  "aws_profile": "customer-reader",
  "access": "observer",
  "deployment": {
    "account_id": "123456789012",
    "home_region": "us-east-1",
    "stage": "prod"
  }
}
```

Set `OPENCDR_CONFIG_FILE` to this file before starting `opencdr-mcp`. Sign in to
the named AWS profile using your usual AWS credential provider. Requests use
SigV4 and temporary session credentials, never a stored Core API key. The server
checks the live Core identity and IAM capability before each tool operation.
Redirects and automatic mutation retries are disabled.

`observer` can read, `operator` can change unarmed rules and ordinary settings,
`responder` can change armed rules and request response operations, and
`administrator` can also maintain IR role mappings. Grant the AWS principal only
the required API path. The connection's access selector does not grant IAM rights.
IAM rule, list, setting and role writes/deletes require `expected_rev`; rule
release apply requires the `expected_plan_digest` returned by the reviewed plan.

Fleet connections support the same `access` selector. The typed
`opencdr_fleet_rollout_plan`, `opencdr_fleet_rollout_apply`,
`opencdr_fleet_rollout_status` and `opencdr_fleet_rollout_drift` tools coordinate
explicit targets through Fleet's durable queue. Apply the original review digest
within 15 minutes. Inspect each target result: partial and unknown outcomes are
not safe to replay. Drift is report-only and never reconciles automatically.

Existing legacy connection files remain explicit migration options. IR-role
updates require the Core `ir_role_revision_guards` capability even in legacy
mode; upgrade older Core releases before using that tool. The SaaS connection
and identity model are outside this implementation and remain a separate review.
