# Red Hat advisory coverage

The Arena catalog includes the CVE identifiers found in the security fixes and CVE lists of the Red Hat advisories below. CVE identifiers are deduplicated across patch releases and packaging formats. For each added manifest, `red_hat.advisories` records every matching advisory in this set. The release identifies the Red Hat update, independently of the candidate selected in Actions.

| Red Hat build | Distribution advisory | Images and Operator advisory |
|---|---|---|
| 26.6.3 | [RHSA-2026:25098](https://access.redhat.com/errata/RHSA-2026:25098) | [RHSA-2026:25097](https://access.redhat.com/errata/RHSA-2026:25097) |
| 26.6.4 | [RHSA-2026:30083](https://access.redhat.com/errata/RHSA-2026:30083) | [RHSA-2026:30084](https://access.redhat.com/errata/RHSA-2026:30084) |
| 26.6.5 | [RHSA-2026:50848](https://access.redhat.com/errata/RHSA-2026:50848) | [RHSA-2026:50849](https://access.redhat.com/errata/RHSA-2026:50849) |
| 26.6.6 | [RHSA-2026:56523](https://access.redhat.com/errata/RHSA-2026:56523) | [RHSA-2026:56524](https://access.redhat.com/errata/RHSA-2026:56524) |
| 26.6.7 | [RHSA-2026:68278](https://access.redhat.com/errata/RHSA-2026:68278) | [RHSA-2026:68277](https://access.redhat.com/errata/RHSA-2026:68277) |
| 26.6.8 | [RHSA-2026:95761](https://access.redhat.com/errata/RHSA-2026:95761) | [RHSA-2026:95762](https://access.redhat.com/errata/RHSA-2026:95762) |
| 26.6.9 | [RHSA-2026:96040](https://access.redhat.com/errata/RHSA-2026:96040) | [RHSA-2026:96039](https://access.redhat.com/errata/RHSA-2026:96039) |
| 26.6.10 | [RHSA-2026:115628](https://access.redhat.com/errata/RHSA-2026:115628) | [RHSA-2026:115627](https://access.redhat.com/errata/RHSA-2026:115627) |

The official release notes also list fixed issues for the initial 26.6.2 build. A separate security advisory for that build could not be verified in this inventory. [Red Hat release notes](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/26.6/html-single/release_notes/index)

An image advisory can cover bundled dependencies, the base operating system or the Operator. Applicability to a particular Community build and its independent Arena check require separate evidence. Newly catalogued CVEs start with pending coverage and the supplemental Trivy check enabled.
