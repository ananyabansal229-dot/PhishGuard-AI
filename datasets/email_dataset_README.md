
# PhishGuard AI - Email Dataset

## Required dataset filename

email_dataset.csv

## Required columns

| Column | Description |
|---|---|
| sender | Sender email address |
| subject | Email subject |
| body | Email message content |
| label | 0 = legitimate, 1 = phishing |

## CSV structure

sender,subject,body,label

## Dataset requirements

- Use verified legitimate email examples.
- Use verified phishing email examples.
- Remove duplicate records.
- Remove empty records.
- Remove personally identifiable information.
- Preserve original dataset labels.
- Record dataset source and license.

## Potential data sources

1. SpamAssassin Public Corpus
   https://spamassassin.apache.org/old/publiccorpus/

2. Enron Email Dataset
   https://www.cs.cmu.edu/~enron/

3. Hugging Face Datasets
   https://huggingface.co/datasets

## Important

The Enron dataset contains historical corporate emails.
It must not automatically be treated as a verified legitimate-email dataset.

Spam labels and phishing labels are different categories.
Do not automatically label every spam email as phishing.

Only use datasets whose licenses and permitted uses have been checked.
