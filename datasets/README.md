
# PhishGuard AI – URL Dataset

The URL detection model requires a labeled CSV dataset.

## Required filename

url_dataset.csv

## Required columns

| Column | Description |
|---|---|
| url | Complete URL |
| label | 0 = legitimate, 1 = phishing |

## Example format

url,label
https://example.com,0
http://sample.invalid/login,1

The above entries illustrate the CSV format only.
They are not verified training examples.

## Data sources

Potential phishing URL data:
- PhishTank: https://phishtank.org/

Potential benign URL data:
- Tranco: https://tranco-list.eu/

## Dataset preparation

1. Obtain datasets under their permitted terms.
2. Keep verified labels.
3. Remove duplicates.
4. Remove empty URLs.
5. Check that both classes are represented.
6. Record the source and collection date.

## Important

URLhaus primarily tracks URLs associated with malware distribution.
Its malicious URL labels should not automatically be treated as phishing labels.

Do not visit collected URLs to verify them.

Do not upload confidential or restricted datasets to GitHub.
