# File: docs/DEVLOG/README.txt

DEVLOG
======

The development log starts at the first release, v0.1.0 (2026-12-20).
History before that point is in git log.

Recorded here: each change to docs/ASSUMPTIONS.txt (the assumption
registry; ASSUMPTIONS.txt section 1 requires it), each change to a
claim in docs/THREAT_MODEL.txt or to an invariant in
docs/INVARIANTS.txt, and a release entry for each tagged release.

One file per entry, in this directory, named:

  NNNN-YYYY-MM-DD-slug.txt

NNNN is a 4-digit counter, never reused. Entries are never edited
after commit; a correction is a new entry that references the
earlier one. The file starts with "# File: <path>", a blank line,
the key: value header, a blank line, and the body:

  id: 0002
  date: 2026-12-21
  kind: claim
  title: Equal-discrete-log proof

kind is one of:
  release     a tagged release
  registry    a change to docs/ASSUMPTIONS.txt
  claim       a change to a threat-model claim (G1..G11) or to text
              qualifying one
  invariant   a change to docs/INVARIANTS.txt
  correction  a correction to an earlier entry

release: vX.Y.Z is present on kind: release; notes: <path> names
the release notes file in docs/RELEASE-NOTES/.

Queries:

  grep -l '^kind: release'    docs/DEVLOG/[0-9]*.txt
  grep -l '^kind: registry'   docs/DEVLOG/[0-9]*.txt
  grep -h '^release:'         docs/DEVLOG/[0-9]*.txt
  grep -l 'AS-7'              docs/DEVLOG/[0-9]*.txt
