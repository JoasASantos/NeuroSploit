# Amazon Bedrock

Run steps on the models in your AWS account: Claude, Amazon Nova, Llama, Mistral and others. AWS bills you. NeuroSploit talks to Bedrock's Converse API directly; you do not need the AWS CLI.

## Connect

1. In the Bedrock console, make sure your account can use the models you want in your region.
2. In NeuroSploit, open **Providers → Add provider → Amazon Bedrock**.
3. Set the **AWS region**, such as `us-east-1`. For a VPC endpoint, put its full URL.
4. Paste one of these as the key. It is stored encrypted.

| Key | How to write it | Good for |
| --- | --- | --- |
| Bedrock API key, short-term | As AWS shows it | Trying it out. Lasts up to 12 hours, only in the region where it was made |
| Bedrock API key, long-term | As AWS shows it | Trying it out for longer. AWS recommends it only for exploration |
| IAM access key | `ACCESS_KEY_ID:SECRET_ACCESS_KEY` | Schedules and work that runs by itself |
| Temporary credentials | `ACCESS_KEY_ID:SECRET_ACCESS_KEY:SESSION_TOKEN` | Until they expire |

Use an IAM user or role that can do only this:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": [
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
      "bedrock:ListFoundationModels",
      "bedrock:ListInferenceProfiles"
    ],
    "Resource": "*"
  }]
}
```

Then press **Test & fetch models** and **Save**. **Test models** on the provider's card sends each model a short prompt, which AWS bills, and hides the ones your account cannot use.

## Choosing a model

Many models are offered only through a cross-region version, whose name starts with an area:

- `global.` sends the request to any region with room.
- `us.`, `eu.`, `jp.`, `au.` and others keep it in that area. For Claude 4.5 and later this costs 10% more.

If your data has to stay in an area, pick that area's version. A model that is not in the list can be added by its id or ARN.

Some models need more than access. Claude Opus 5.6, for example, runs only if data retention is turned on for your AWS account, unless AWS confirmed an exception.

## What to expect

- Tools, effort (Claude) and pictures (Claude and Nova) work. If a model does not take a setting, NeuroSploit asks it again without that setting.
- Costs are estimated for Claude models. For others, add the price under **Settings → Run limits → Prices**.
- When AWS is briefly busy, NeuroSploit retries by itself. If the limit persists, or the credential expired, the step moves to a fallback model, as with [any provider](workflows.md).
- Bedrock is not used to make images.
