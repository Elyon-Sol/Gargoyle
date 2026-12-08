# Design note: the approval console and who serves it

Status: proposal for review, 2026-12-07. Nothing here is built. It changes no
frozen format. When accepted, SPEC section 8.3 is updated to match what is
built, not before.

## 1. The limit

SPEC section 8.3 states it. The approver's key is non-extractable and stays
in the browser, but the page that asks it to sign (`GET /approve`, with its
inline module script, and `GET /approve.js`) is served by the issuing
service. An operator who alters the served page can have an approver's key
sign a release for a hold the approver did not see. The grant verifies
everywhere, because it is the approver's signature over the hash of a real
decision. No verifier detects it.

Mappings that name this limit: `docs/compliance-mapping.md` section 6.1, rows
3 and 6, eIDAS Article 26(c), 21 CFR 11.200(a) in the mapping's own terms.

## 2. What cannot be fixed, stated first

A hash that the console reports about itself, recorded by the issuer, does not
defend against the threat. The operator serves the page and writes the log;
a page that is altered can report any hash. Any design that stops there
claims more than it proves. This note therefore separates three kinds of
evidence and says what each is worth:

| Evidence | Who produces it | Worth |
|---|---|---|
| The console's origin (HTTP `Origin` on the grant post) | the approver's browser; page script cannot set it | observation by the browser, not by the page. Distinguishes a grant signed from the issuer's own page from one signed from a console the approver runs elsewhere. Not set by non-browser clients. |
| The console's file hash | the console, or the local server that serves it | a statement by the thing in question. Useful to name an honest local console and to catch drift; no proof against a hostile one. |
| The list of known-good hashes | the release, obtained by the assessor, not the operator | the only independent reference. |

## 3. Options

- **(a) Hash in the published record and the witness only.** The operator
  controls `/record` and the witness, and the page that reports. Detects an
  honest mistake, not the operator. Rejected on its own.
- **(b) Locally installed console.** The approver runs the console from a copy
  they obtained from the release, not from the issuer. Closes the hole for an
  approver who trusts their own machine and the release.
- **(c) Both**, with the claims in section 2. Chosen.

Subresource Integrity is not needed under (c) when the whole console is local:
there is no remote script to pin. It would apply only to a console that
loads script from the issuer, which this design does not offer.

## 4. Design

### 4.1 The local console

A subcommand of the `gargoyle` CLI (name to settle) serves the packaged
`approve.html` and `approve.js` from the installed package on a loopback
address and a fixed, configured port, for example `http://127.0.0.1:PORT/`.
The package is the release the approver installed, so its hash is the
release's.

Reasons for a served loopback page and not a `file://` page: a `file://` page
has an opaque origin in some browsers, its IndexedDB use is unreliable, and
an OpenID Connect provider cannot be given a `file://` redirect address. A
loopback redirect address is the form RFC 8252 describes for installed
applications; the provider's client registration lists it.

What the console needs that it does not have today (checked in the code,
2026-12-07):

1. The issuer's base address. The console now fetches relative paths
   (`approve-config`, `grants`, `witness`). A local console takes the issuer
   address as configuration and builds absolute paths.
2. A cross-origin allowance at the issuer. The issuing service sends no CORS
   headers today. It gains an allowlist, `GARGOYLE_CONSOLE_ORIGINS`, and
   answers preflight for `Authorization`, `content-type` and the console
   header of 4.2, for those origins only. Default: empty, which is today's
   behaviour.
3. A redirect address registered per console origin at the identity
   provider, and for Entra a public-client registration that lists it.
4. Enrolment from that origin. The approver's key is stored in IndexedDB,
   which browsers scope by origin, so a local console cannot use a key
   enrolled at the issuer's address. The approver enrols a key from the local
   origin through the existing enrolment flow, and the old key is revoked
   through the existing revoke. No new mechanism; the audit of enrolments
   (`/approvers/audit`) already records both.

### 4.2 What the issuer records (witness version 5)

The grant is frozen and is not touched. The console posts the grant to
`POST /grants` as now and adds one request header, `X-Gargoyle-Console:
sha256:<hex>`, the console hash of 4.3.

The issuer adds three members to the `granted` and `grant_refused` witness
entries (additive, so `gargoyle-witness/5`; a minor release under SPEC
section 12, and older versions stay verifiable):

- `console_origin`: the `Origin` request header as received, or absent when
  there is none.
- `console_sha256`: the header's value, as reported, or absent.
- `console_origin_class`: `"issuer"` when the origin is the issuer's own
  address, `"listed"` when it is in `GARGOYLE_CONSOLE_ORIGINS`, `"other"`
  otherwise. Computed by the issuer; stated as the issuer's reading, not
  the browser's.

The three are observations the issuer made. SPEC 15.1 says so in plain words.

### 4.3 The console hash

`console_sha256` is the SHA-256 of the canonical JSON (RFC 8785, as the rest
of the format uses) of the manifest `{"files": {"approve.html": "<sha256>",
"approve.js": "<sha256>"}, "console_version": 1}`, covering every file the
console is made of. The inline module script in `approve.html` is covered
because the whole file is hashed; hashing `approve.js` alone would leave most
of the console out. The release carries the manifest and its hash as a file,
and the release notes print the hash. The local server computes it at start.

### 4.4 The issuer can stop serving its own console

`GARGOYLE_SERVED_CONSOLE=off` makes the issuer answer 404 on `/approve` and
`/approve.js`. With it, and the origin allowlist set, a deployment's control
description can say that approvals are made from local consoles only. This is
a setting an honest operator makes; against a hostile one it is not evidence,
which is why 4.5 exists.

### 4.5 The finding in reconciliation

The audit command's witness reconciliation (SPEC 15.1) gains named findings,
computed offline from the witness alone and, where an assessor supplies it,
a list of known-good console hashes:

- `GRANT_FROM_SERVED_CONSOLE`: a `granted` entry whose `console_origin_class`
  is `"issuer"`. This is the exposed class. It needs no list and does not
  depend on a console reporting honestly: the browser set the origin.
- `GRANT_CONSOLE_UNLISTED`: a `granted` entry with a `console_sha256` not in
  the supplied list, or with none, when a list is supplied.
- `GRANT_CONSOLE_UNRECORDED`: a `granted` entry of witness version 5 or later
  with no `console_origin`.

What these do not establish, to be said in SPEC 8.3 next to them: a grant
whose entry shows a listed origin and a known hash is not proof that the
approver saw what they signed. A hostile page can be served at a listed
origin only if the approver's machine is compromised; a hostile issuer
operator can write any witness entry. The first is the approver's endpoint
risk, the second is covered only by the anchoring in roadmap item W4 and by a
second party holding the witness head.

## 5. Residual limits (for SPEC 8.3)

1. The approver's machine and the release they installed are trusted.
2. The witness is written by the party that was the threat. Its integrity
   against that party rests on tail-hash custody and external anchoring
   (W4), not on this change.
3. A non-browser client posts any `Origin` it likes. The approver CLI
   (`approve`) and a key file are the engineer's path and are outside this
   finding; their grants carry no browser origin and are recorded as such.
4. Nothing here shows what the approver understood. It shows where the
   signing page came from.

## 6. Cost and what it breaks

- Approvers install the package and run one more process, and re-enrol once.
- An identity provider registration per console origin.
- Issuer: a CORS allowlist, one header read, three witness members, a witness
  version, SPEC 8.3 and 15.1 text, vectors.
- Verifiers: the receipt and grant verifiers are untouched. The TypeScript
  port is untouched; it verifies the current receipt version only.
- The served console remains for deployments that accept the limit. Nothing
  is removed.

## 7. Acceptance, restated from the handoff

The handoff's wording ("a grant made under a console whose hash differs from
the published hash is a named finding") is narrowed to what the evidence
supports:

1. SPEC 8.3 updated: the mitigation, and section 5 above as the residual.
2. `GRANT_FROM_SERVED_CONSOLE`, `GRANT_CONSOLE_UNLISTED` and
   `GRANT_CONSOLE_UNRECORDED` are named findings, tested from the failing
   side first: a grant posted from the issuer's own page; one with a wrong
   hash; one with none.
3. Vectors for the three new witness members and for the version-5 entries,
   and a vector showing a version-4 log still verifies.
4. The compliance mapping's sections 5 and 6.1 are updated to say what is
   built and no more.

## 8. Open points for the user

1. Name of the subcommand and the fixed port's default.
2. Whether `GARGOYLE_SERVED_CONSOLE=off` should be the default for a new
   `gargoyle init`, or stay opt-in. Recommendation: opt-in until the local
   console has been used by a second person.
3. Whether the assessor's known-good list is a file given to the audit
   command, or a list in the release's signed manifest. Recommendation: the
   file, so the list comes from the assessor and not from the vendor.

## 9. Addendum (2026-12-08): what else witness version 5 carries

Status: proposal, as the rest of this note. Nothing here is built. The
receipt, the grant, the execution receipt, the plan and the evidence log are
not touched.

### 9.1 Why here

Version 5 exists because of section 4.2. A record version costs the same
whether it adds three members or eight, and every version is one more that
verifiers keep reading. On 2026-12-08 the project audited a week of its own
records the way an assessor would. The signatures and chains held. Four
questions a reviewer asks first could not be answered from the witness
alone. The members below answer them, and are designed with version 5 so
that one version carries them.

### 9.2 Members added to existing entries

All are facts the issuing service has when it writes the entry. Each is an
observation or a statement by the issuer, signed by the issuer, and SPEC
15.1 is to say so.

| Entry | Member | Meaning | The question it answers |
|---|---|---|---|
| `issued`, `refused`, `plan` | `rule` | index of the rule in the pinned rules file that decided the call; present only when the policy is `gargoyle.rules` and a rule matched | Did a rule decide this, and which |
| `issued`, `refused`, `plan` | `by_default` | `true` when no rule matched and the file's `default` decided; absent otherwise | Was this allowed because someone wrote a rule, or because nobody did |
| `started` | `policy_default`, `policy_rules` | the pinned file's `default`, and its counts of `allow`, `hold` and `deny` rules, as read at start | Was the service recording or enforcing when it started |
| `enrolled`, `revoked`, `enroll_refused` | `approver_public_key_hex` | the key enrolled, the key revoked, or the key that was offered and refused | Which key, not only which account |
| `issued` (not held) | `label` | section 9.3 | What was asked, in words, for a call no person saw |

`by_default` on each entry is the reliable statement. `policy_default` on
`started` describes the file at start only; a rules file edited while the
service runs moves the pin on later entries, and those entries' own `rule`
and `by_default` are what a reviewer reads.

With `rule` and `by_default`, the audit summary can print how many receipts
in a period were allowed by default. A period where that is every receipt is
a recording period, and the record says so without the rules file.

### 9.3 The label

A held call already has `summary` and `request` in its `issued` entry (SPEC
15.1). A call that is allowed without a hold has only `args_sha256`. For the
Claude Code hook that is every shell command: the record proves that a
command ran and under which policy, and cannot say what it was.

`label` is a short string the issuing service derives from the arguments it
decided on, by a fixed rule that never copies an argument's value:

- a shell command: the programs it names and their subcommands, in order,
  without options or operands (`git push; gh pr create`);
- a file tool: the tool and the file's path;
- anything else: absent.

Limits, to be stated in SPEC 15.1 with the member:

1. A label is the issuer's reading of the arguments, not the arguments. It
   can be coarse and it can be wrong about what a command did.
2. A path and a program name can themselves be sensitive. The label is off
   unless the operator turns it on (`GARGOYLE_WITNESS_LABEL`), and a
   deployment's control description should say which it chose.
3. The derivation is part of the implementation, not of the format. A
   verifier checks that the label is inside the hash and the signature, as
   for every member; it does not recompute it.
4. A label is never an input to a decision. Rules match the arguments.

### 9.4 Two entry kinds, and why they are not in version 5

Two more things were wanted:

- `disposition`: a named person records a cause and a decision against a
  reconciliation finding or a decision id, so that an exception register is
  itself a signed, chained record and the audit can show a finding as open
  or answered.
- `snapshot_purged`: who removed which snapshot from an executor's store, by
  its hash, and why, so that deleting a file that held a credential is a
  recorded act and not a silent one.

Both are new values of `event`, not new members of an entry that exists.
SPEC section 12 promises that "a new record version that only adds a
member" is a minor release and that "any other change to a record is a major
release". Read as written, a new entry kind is the second case. The entry
definition in section 15 lists the kinds by name.

So they are left out of version 5 as proposed. Two ways forward, for the
user:

1. Before release 1.0.0, from which the version promises run, state in
   section 12 whether a new entry kind in a new record version is a minor
   release. The case for yes: every entry names its version, a verifier of
   an earlier version never reads a later entry, and the verifier keeps no
   list of members per kind. The text would be a clarification made before
   the promise takes effect, with its date.
2. Leave the text as it is and carry both kinds in the next major release.

Recommendation: the first, decided on its own and not as part of this
change, because it is a statement about the freeze and not about the
console.

### 9.5 What this does not do

- It does not put a summary, a time or a meaning into the receipt or the
  grant.
- It does not record argument values anywhere.
- It does not make the witness more trustworthy against the party that
  writes it. Section 5, limit 2, stands and weighs more as the witness
  carries more: tail-hash custody and anchoring are what answer it.
- It does not change how a call is decided.

### 9.6 Cost

- Issuer: five members written from values it already has; the label
  derivation and its setting; SPEC 15.1 text.
- Audit: the count of default-allowed receipts in the summary. No new
  finding from these members.
- Verifiers: the Python verifier accepts version 5 as it does versions 1 to
  4. The TypeScript port does not read the witness and is unchanged.
- Vectors: version-5 entries with and without each member, and a version-4
  log that still verifies.

### 9.7 Order of building

1. `rule`, `by_default`, the `started` members and
   `approver_public_key_hex`, with the console members of section 4.2.
2. `label`, after its derivation rule and its limits are written into SPEC
   15.1.

Each slice is tested from the failing side first: an entry that claims a
rule that did not decide it must not be writable by the path under test.

### 9.8 Open points for the user

1. Section 9.4: whether a new entry kind is a minor release.
2. Whether `label` is off by default. Recommendation: off, and on in the
   regulated deployment profile.
3. Whether `approver_public_key_hex` also goes on `granted`. Recommendation:
   no; the grant is verified against the key history, and the enrollment
   entries are where a key is introduced.
