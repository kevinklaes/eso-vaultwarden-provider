## MODIFIED Requirements

### Requirement: An invalid policy is refused as a whole

The provider SHALL accept a policy file only when all of it is valid, and SHALL NOT use the valid part
of an invalid one. For a mistake in a store, the error SHALL name the store or the line to look at. A
value of `tokenHash` or `tokenFile` SHALL NOT be repeated in it, nor in the log of a failed reload. For a
token file that cannot be read, the error SHALL name the store and the cause.

#### Scenario: Unknown key

- **WHEN** a store, a grant or an organization in the file has a key that the policy format does not
  know, such as `namespace` for `namespaces`
- **THEN** the policy is refused

#### Scenario: Namespaces present but empty

- **WHEN** a grant has the key `namespaces` with nothing in it, for example because the last entry was
  commented out
- **THEN** the policy is refused, and the grant is not read as "every namespace"

#### Scenario: Name in place of an id

- **WHEN** a grant names an organization or a collection by its name
- **THEN** the policy is refused

#### Scenario: Wildcard for organizations

- **WHEN** a grant has `"*"` as the organization id
- **THEN** the policy is refused

#### Scenario: Nothing granted

- **WHEN** a store has no grants, or a grant has neither `personal: true` nor an organization
- **THEN** the policy is refused

#### Scenario: Shared token

- **WHEN** two stores have the same token
- **THEN** the policy is refused

#### Scenario: Unusable token

- **WHEN** a `tokenFile` is missing or holds fewer than 32 characters, or a `tokenHash` is not `sha256:`
  and 64 hex digits
- **THEN** the policy is refused

#### Scenario: The error says where

- **GIVEN** a policy with a mistake in the store `payments`
- **WHEN** it is refused
- **THEN** the error names the store, or the line for an unknown key and for an empty `namespaces`, and
  a token that was pasted in place of its hash is not repeated in it

#### Scenario: Token file that cannot be read

- **GIVEN** a store `payments` whose `tokenFile` is missing or a directory, for example because the token
  itself was written there
- **WHEN** the policy is read at start or on a reload
- **THEN** the error names `payments` and the cause, and holds neither the configured value nor a path made
  from it

#### Scenario: Token that YAML cannot read

- **WHEN** the value of `tokenHash` or `tokenFile` starts with `*`, or has a tag that it does not fit
- **THEN** the policy is refused with an error that says what is wrong and does not repeat the value, with
  the line where the YAML decoder gives one
