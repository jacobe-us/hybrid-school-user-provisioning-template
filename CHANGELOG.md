# Changelog

## Unreleased
- Replace the journal using a .NET null backup path and reject invalid stage casing before archiving.

- Test recovery ordering and username handling offline. Reject unknown stages before comparing them.


## 2.3-review

Behavior inherited from the v2.3 review baseline. This revision verifies AD identity and password-change settings before activation, checks Google account status before proceeding, rechecks ambiguous Google create failures, and distinguishes approved alternate Google OUs from policy failures. Journal format remains version 22.
