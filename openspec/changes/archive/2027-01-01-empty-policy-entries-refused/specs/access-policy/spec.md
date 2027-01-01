## MODIFIED Requirements

### Requirement: An invalid policy is refused as a whole

The provider SHALL accept a policy file only when all of it is valid, and SHALL NOT use the valid part of an
invalid one. For a mistake in a store, the error SHALL give the cause and name the store or the line. Neither
the error nor the log of a failed reload SHALL repeat a value of `tokenHash` or `tokenFile`, a value that
cannot be read or has the wrong type, or a key that does not look like a mistyped name. An empty entry in a
list SHALL be a mistake.

#### Scenario: Unknown key

- **WHEN** a store, a grant or an organization in the file has a key that the policy format does not
  know, such as `namespace` for `namespaces`
- **THEN** the policy is refused

#### Scenario: Namespaces present but empty

- **WHEN** a grant has the key `namespaces` with nothing in it, for example because the last entry was
  commented out
- **THEN** the policy is refused, and the grant is not read as "every namespace"

#### Scenario: Empty entry as the only namespace

- **WHEN** the only entry of `namespaces` has nothing after its dash, for example because the name was
  commented out, or is null, an empty text or only spaces
- **THEN** the policy is refused with an error that gives the line, and the grant is not read as "every
  namespace"

#### Scenario: Empty entry among others

- **WHEN** `namespaces` has an empty entry beside valid ones
- **THEN** the policy is refused with an error that gives the line of the empty entry

#### Scenario: Empty entry in another list

- **WHEN** `stores`, `grants`, `organizations` or `collections` has an empty entry, alone or beside valid ones
- **THEN** the policy is refused with an error that gives the line of the empty entry

#### Scenario: Namespace emptied while the provider runs

- **GIVEN** a running provider with a store whose only grant is limited to the namespace `prod`
- **WHEN** the policy file is replaced by one in which that entry is emptied
- **THEN** the previous policy keeps deciding: a request with the namespace `dev` still gets 404, and one with
  `prod` is still served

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
- **THEN** the policy is refused with an error that gives the line, says what is wrong and does not repeat the
  value

#### Scenario: Value of the wrong type

- **WHEN** a token stands where the format wants a list, a mapping, or true or false
- **THEN** the policy is refused with an error that gives the line and what belongs there, and holds no part
  of the token

#### Scenario: Token as a key

- **WHEN** a token is written as a key, for example because the space after the colon of `tokenHash:` was
  forgotten
- **THEN** the policy is refused with an error that gives the line and does not repeat the key

#### Scenario: Key given twice

- **WHEN** the file, a store, a grant or an organization has the same key twice
- **THEN** the policy is refused with an error that gives the line

#### Scenario: File that is not valid YAML

- **WHEN** the file breaks the rules of YAML, for example with a quote that is never closed
- **THEN** the policy is refused with an error that gives the line where the YAML decoder knows it, and holds
  no part of the file
