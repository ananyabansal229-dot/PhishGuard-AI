
# PhishGuard AI - Message Dataset

## Required dataset filename

message_dataset.csv

## Required columns

| Column | Description |
|---|---|
| message | SMS or text message content |
| label | 0 = legitimate, 1 = phishing |

## CSV structure

message,label

## Dataset requirements

- Include verified legitimate messages.
- Include verified phishing messages.
- Remove duplicate records.
- Remove empty messages.
- Remove personally identifiable information.
- Preserve original labels.
- Record dataset sources and licenses.

## Potential data sources

1. UCI SMS Spam Collection
   https://archive.ics.uci.edu/dataset/228/sms+spam+collection

2. Hugging Face Datasets
   https://huggingface.co/datasets

## Important distinction

Spam and phishing are not identical.

The UCI SMS Spam Collection distinguishes
ham (legitimate) and spam (unsolicited messages).

It does not provide a verified phishing label
for every message.

Do not automatically label every spam message
as phishing.

For a phishing-specific classifier, use a
dataset with verified phishing labels.

Document any limitations in the project report.
