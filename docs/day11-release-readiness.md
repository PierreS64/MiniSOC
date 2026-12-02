# Day 11 release readiness

**Status:** the MiniSOC 1.0.0 technical release is verified locally. GitHub publication remains a separate decision. See [release QA](release-qa.md), [changelog](../CHANGELOG.md), [demo guide](demo-guide.md), and [portfolio README](../README.md).

| Area | Local result | Public release action |
| --- | --- | --- |
| Packaging | Editable and clean wheel installations work with bundled rules and CLI without manual `PYTHONPATH`. | Review package name and version before any registry publication. |
| Product acceptance | Five rules, three formats, event/alert dedup, triage, timeline, exports, three simulated investigations verified. | Keep synthetic case labels and detection-gap explanation. |
| Tests and dependencies | Full suite and actual line/branch coverage measured; `pip check` and dependency audit completed. | Recheck dependencies and advisories near publication date. |
| Data and privacy | No database, venv, private key, personal Windows log, public raw log, or converted public XML is tracked. No Git remote configured. | Inspect proposed public diff and repository settings before pushing. |
| Source license | **Pending owner decision.** No `LICENSE` file was added. | Choose and review a license, then add its exact text before publishing. |
| Git metadata | Historical commits contain the owner's configured author name and email. No history was rewritten. | Decide whether historical email exposure is acceptable. If not, request a separately reviewed history/privacy plan. |
| Third-party data | Public Splunk dataset stays outside Git; [provenance and upstream Apache-2.0 link](../samples/sources.md) are documented. | Recheck upstream terms before redistributing any raw or derived data; preserve required attribution/notices. |

For MiniSOC source, **MIT** is a concise permissive option that requires preserving its copyright and license notice. **Apache-2.0** is another permissive option with an express patent license and notice obligations. The owner must choose; neither is applied here. Dependencies have their own licenses and are not relicensed by the MiniSOC choice. See the [OSI MIT text](https://opensource.org/license/mit), [Apache-2.0 text](https://www.apache.org/licenses/LICENSE-2.0), and [Splunk Attack Data license](https://github.com/splunk/attack_data/blob/master/LICENSE).

The technical release does not imply production readiness. Native EVTX and live Security-log collection, DET-006 password-spray detection, authenticated analyst attribution, incident consolidation, and automated response remain outside the MVP. There is no hosted CI run, PyPI publication, remote repository, or push.
