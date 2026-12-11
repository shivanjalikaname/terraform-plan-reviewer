# terraform-plan-reviewer

[![ci](https://github.com/shivanjalikaname/terraform-plan-reviewer/actions/workflows/ci.yml/badge.svg)](https://github.com/shivanjalikaname/terraform-plan-reviewer/actions/workflows/ci.yml)

A GitHub Action that reads `terraform plan` on every pull request and posts one comment
saying, in plain language, **what the change does and what could go wrong**, before anyone
runs `apply`.

A 300-line plan hides the line that matters: a database being replaced, SSH opened to the
internet, an IAM policy with `*:*`. Reviewers skim, approve, and find out in production.
This action puts that line at the top of the PR.

## How it works

```mermaid
flowchart LR
    P[terraform show -json] --> R[Parse + mask secrets]
    R --> F[Fixed risk rules]
    R --> C[Claude: plain-English review]
    F --> C
    F --> M[Merge: rules set the minimum risk]
    C --> M
    M --> G[Sticky PR comment + job summary]
    M --> X{fail-on gate}
    C -. no key / API down / refusal .-> M
```

1. **Parse** the JSON plan and **mask secrets**: everything Terraform marks sensitive, and any
   attribute named like a secret (`password`, `token`, `private_key`, `user_data`...) even if
   the provider forgot to mark it. Nothing unmasked leaves the runner.
2. **Fixed rules** flag the changes that cause real incidents (table below). They are plain
   Python, fully tested, and always run, with or without an API key.
3. **Claude** (`claude-opus-5-5`, structured output) writes a short summary, explains each
   finding, adds concerns the rules can't see (forced replacements, downtime from in-place
   changes), and gives a "before you apply" checklist.
4. **Rules set the floor.** The final risk is the higher of the two: the model can raise the
   risk, never lower it. A missing or wrong AI answer can't turn a dangerous plan green.
5. One **sticky comment** is created, then updated on every push, so the PR doesn't fill up.

## What the rules catch

| Rule | Severity | Example |
|---|---|---|
| Stateful resource destroyed or replaced | Critical | RDS, DynamoDB, S3, EBS, EFS, KMS, Cloud SQL, storage accounts |
| Database destroyed with `skip_final_snapshot = true` | Critical | Data gone with no backup |
| IAM policy allowing `*` on `*` | Critical | Admin access handed to a CI role |
| Role trust policy open to any AWS principal | Critical | `Principal: {"AWS": "*"}` |
| Ingress open to `0.0.0.0/0` or `::/0` (except 80/443) | High | SSH or MySQL open to the internet |
| Whole-service IAM wildcard on all resources | High | `s3:*` on `*` |
| S3 public access block turned off, public ACL | High | Bucket becomes public |
| Database `publicly_accessible = true` | High | |
| Database unencrypted, deletion protection turned off | Medium | |
| Any other resource destroyed | Medium | |

## Example comment

Rules-only output for [`examples/risky-plan.json`](examples/risky-plan.json) (with an API key,
a summary, reviewer notes and a checklist are added above and below the table):

> ## Terraform plan review: 🔴 CRITICAL
>
> **1** to create · **2** to update · **1** to replace · **1** to destroy
>
> | Severity | Resource | Finding |
> |---|---|---|
> | 🔴 CRITICAL | `aws_db_instance.orders` | Stateful resource will be replaced (destroyed, then recreated); its data is lost unless backed up. |
> | 🔴 CRITICAL | `aws_db_instance.orders` | Database is destroyed with skip_final_snapshot = true: no backup. |
> | 🔴 CRITICAL | `aws_iam_policy.ci_deploy` | Policy allows every action on every resource (*:*). |
> | 🟠 HIGH | `aws_db_instance.orders` | Database is reachable from the internet (publicly_accessible). |
> | 🟠 HIGH | `aws_s3_bucket_public_access_block.assets` | S3 public access protection turned off: block_public_policy, restrict_public_buckets. |
> | 🟠 HIGH | `aws_security_group.bastion` | Ingress on port 22 is open to the whole internet. |
> | 🟡 MEDIUM | `aws_instance.legacy_worker` | Resource will be destroyed. |

## Use it

Copy [`examples/terraform-pr.yml`](examples/terraform-pr.yml) into your infrastructure repo.
The key part:

```yaml
- run: terraform plan -input=false -out=tfplan
- run: terraform show -json tfplan > plan.json
- uses: shivanjalikaname/terraform-plan-reviewer@v1
  with:
    plan-json: plan.json
    anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}   # optional
    fail-on: critical                                      # optional merge gate
```

| Input | Default | |
|---|---|---|
| `plan-json` | required | Output of `terraform show -json` |
| `anthropic-api-key` | empty | Empty = rules only. Fork PRs never get secrets, so they run rules only. |
| `fail-on` | empty | Fail the check at or above `low` / `medium` / `high` / `critical` |
| `comment` | `true` | Post or update the PR comment (needs `pull-requests: write`) |
| `model` / `effort` | `claude-opus-5-5` / `high` | |
| `title` | `Terraform plan review` | Use one per stack when a PR plans several |

The step output `risk` can drive later steps, for example requiring a second approver.

### Locally

```bash
pip install -e ".[dev]"
tf-plan-review examples/risky-plan.json --no-ai           # rules only, sends nothing
ant auth login        # or: export ANTHROPIC_API_KEY=...
tf-plan-review plan.json --fail-on high -o review.md
```

Exit codes: `0` reviewed, `1` risk at or above `--fail-on`, `2` bad input.

## Reliability and safety

- **Works without AI.** No key, an API error, rate limiting, a refusal or a truncated answer
  all fall back to the rule review, with a note in the comment saying why.
- **Server-side model fallback** is enabled, so a refusal on the primary model is retried on
  another model instead of failing the review.
- **Validated output.** The response is parsed against a Pydantic schema; anything that
  doesn't match is treated as no answer, never shown half-parsed.
- **Prompt-injection aware.** Plan content is escaped and wrapped as data; the system prompt
  tells the model it is not instructions. The model's answer can't lower the rule risk anyway.
- **Secrets stay masked** in what is sent and in what is posted. Tests assert that a known
  secret from the example plan never appears in the API request.
- **Read-only.** It never runs `apply` and needs only `pull-requests: write` to comment.

## How it is tested

36 pytest tests run in CI on Python 3.11, 3.12 and 3.13:

- every rule, including edge cases (Deny statements, port 443 allowed, IPv6, nested sensitive lists);
- secret masking, and a check that no secret reaches the API request;
- the Claude call through the real Anthropic SDK against a **local stub server**: request shape
  (model, structured output, fallback header), handling of refusals, truncation, 401/429/500;
- the risk floor (model can't lower it), CLI exit codes, fallback when the API is down, and the
  sticky-comment logic.

A second CI job runs the action itself on the two example plans and checks that the safe plan
passes a `high` gate and the risky one fails it. The stub tests show the request and error
handling are right; they can't measure answer quality, which needs a live key.

## Layout

```
src/planreview/   plan parsing + masking, rules, Claude reviewer, report, GitHub comment, CLI
tests/            pytest (rules, masking, stubbed API, CLI, comment)
examples/         safe and risky plans, ready-to-copy workflow
action.yml        composite GitHub Action
```

## License

[MIT](LICENSE)
