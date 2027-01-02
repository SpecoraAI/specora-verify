# Records in the forms the providers document

Every value in this folder is synthetic. The records were written for these
tests from the providers' public field lists. None was exported from a provider,
none belongs to a customer, and no example was copied from a provider's page.

All pages were read on 2027-01-01.

| File | Form | Field list |
|---|---|---|
| `anthropic-activity-page.json` | One response page of the Compliance API Activity Feed | <https://platform.claude.com/docs/en/manage-claude/compliance-activity-feed>, <https://platform.claude.com/docs/en/api/compliance/activities/list> |
| `cloudtrail-bedrock.json` | CloudTrail log file with Bedrock events | <https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html>, <https://docs.aws.amazon.com/bedrock/latest/userguide/logging-cloudtrail-mantle.html>, <https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html> |
| `azure-cl-entries.json` | Ledger entries, each with the response of the receipt call under `receipt` | <https://learn.microsoft.com/en-us/azure/confidential-ledger/write-transaction-receipts> and the REST reference of the same service, version 2022-05-13 |
| `openai-audit-log-page.json` | One response page of the organization audit log | <https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs> |
| `langsmith-runs.json` | Response of the run query | <https://docs.langchain.com/langsmith/run-data-format>, <https://docs.langchain.com/langsmith/smith-api/run/query-runs> |

The service returns an Azure ledger entry and its receipt in two calls. Putting
the receipt response under `receipt` in the entry is the form this reader
expects, not something the service does.
