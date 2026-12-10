# Validate manifest findings

Use two builds of an app you control. Record the APK SHA-256, Android target SDK, and mapper revision for each run.

| Control | Baseline | Hardened build |
| --- | --- | --- |
| Internal component | Exported in the manifest | Explicitly sets exported to false |
| Cleartext policy | Allows cleartext | Disables cleartext and reviews any domain exceptions |
| Backup policy | Allows backup | Applies the intended backup policy and reviews extraction rules |

For each build, save the report and the corresponding manifest declaration. Compare by rule and component. Classify discrepancies as parser errors, rule errors, expected exceptions, or findings requiring runtime review. Report missing and unexpected findings along with true positives.

A manifest declaration describes configuration. Check effective behavior separately when the platform version, merged manifest, or runtime access controls affect the result.
