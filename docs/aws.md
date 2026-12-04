# AWS and Ergo setup

Local checks and plans run without AWS. Optional advice requires AWS CLI v2 with the
`aws login` command, and
an account or existing role permitted to invoke Ergo through Bedrock.

```sh
aws --version
aws login --region us-east-1
aws sts get-caller-identity
aws bedrock get-inference-profile \
  --inference-profile-identifier us.amazon.ergo-1.0 --region us-east-1
devflight plan --preview-ai
devflight plan --probe-tools --ai --send-report --region us-east-1
```

Use `aws login --remote` when a local browser callback is unavailable. Complete sign-in
in AWS and enter the authorization code in your own terminal. Never paste passwords or
long-lived keys into an issue, report, or project config. Prefer an existing least-privilege
role; this project does not create IAM users, access keys, grants, or model subscriptions.

Converse requires `bedrock:InvokeModel` on the selected inference profile, its destination
foundation-model resources, and any applicable Bedrock project. Organization policies and
region restrictions still apply. Follow the [Converse API documentation](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html)
and your organization's access policy rather than attaching broad managed permissions.

## Pricing and credit behavior

According to the [Ergo model card](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html),
checked December 4, 2026, standard per-million-token prices are:

| Profile | Input | Output |
| --- | --- | --- |
| US cross-region | $1.10 | $3.30 |
| Global cross-region | $1.00 | $3.00 |

The default 12,000-token output cap corresponds to at most $0.0396 of standard US output
charges per call, plus input and any applicable taxes or service-specific adjustments.
Reasoning contributes to output usage. This is an illustrative token estimate, not a hard
AWS dollar budget or a guarantee that credits cover a particular developer's account.
The model response includes actual token usage in JSON reports. Recheck pricing before use.

[AWS credits](https://docs.aws.amazon.com/awsaccountbilling/latest/aboutv2/useconsolidatedbilling-credits.html)
apply automatically when the credit is active, unexpired, and eligible for the billed service.
There is no CLI switch that forces inference to use credits exclusively. Check your own
Billing credits page for applicable products, estimated remaining balance and expiration.
Account budgets/alerts do not themselves guarantee a hard stop at credit exhaustion.

The public CLI uses each developer's AWS credentials. Innovisora's development credits,
account identifiers and login sessions are never shipped with this repository.

## Executable and credential-provider trust

Use a native AWS CLI installation outside the inspected checkout. Project-controlled or relative
AWS executables and credential/certificate file overrides are refused. AWS runs from a temporary
working directory with only its intended auth/network environment. Other API/loader variables
are omitted, and AWS_MAX_ATTEMPTS=1 disables automatic transport retries. Standard user-level
AWS profiles and credential providers can still read files or execute trusted helper processes;
this integration is not a sandbox for them. Do not use it with untrusted credential configuration.
