# item-properties Specification

## Purpose

Which values of a vault item can be read, and under which names: the standard properties of each item
type and the item's custom fields. It also covers what is withheld when Vaultwarden shares an item with
"hide passwords".

## Requirements

### Requirement: Properties by item type

The provider SHALL serve `name` and `notes` for every item and, by type: `username`, `password`, `totp`
(the authenticator key, not a current code) and `uri` (the first one) for a login; `privateKey`,
`publicKey` and `fingerprint` for an SSH key; and for cards and identities each attribute under
Vaultwarden's own name, such as `cardholderName`, `number` and `code`, or `firstName` and `email`.
Values SHALL be served unchanged.

#### Scenario: Login

- **GIVEN** a login with a username, a password, an authenticator key, notes and two URIs
- **WHEN** the whole item is read
- **THEN** it has `username`, `password`, `totp`, `notes`, `name`, and the first URI as `uri`

#### Scenario: Secure note that holds JSON

- **GIVEN** a secure note whose text is a JSON object
- **WHEN** its `notes` are requested
- **THEN** the value is the text as it was written, as one string

#### Scenario: Card

- **GIVEN** a card
- **WHEN** the whole item is read
- **THEN** it has `cardholderName`, `number`, `code` and `expMonth`

#### Scenario: SSH key

- **GIVEN** an SSH key
- **WHEN** the whole item is read
- **THEN** it has `privateKey`, `publicKey` and `fingerprint`

#### Scenario: Identity

- **GIVEN** an identity with a first name, an e-mail address and a social security number
- **WHEN** the whole item is read
- **THEN** it has `firstName`, `email` and `ssn`

### Requirement: Empty values

A standard property that has no value in Vaultwarden SHALL NOT exist: it is absent from the whole item,
and asking for it is asking for a property that the item lacks. A custom field without a value SHALL
exist and be the empty string.

#### Scenario: Standard property without a value

- **GIVEN** a card without a brand and an identity without a phone number
- **WHEN** the whole items are read
- **THEN** they have no `brand` and no `phone`

#### Scenario: Custom field without a value

- **GIVEN** an item with a custom field `empty` that has no value
- **WHEN** the whole item is read
- **THEN** `empty` is the empty string

### Requirement: Custom fields

The provider SHALL serve a custom field under its own name. A standard property SHALL win over a custom
field of the same name, and `fields.<name>` SHALL select the custom field. When several custom fields
share a name, the first SHALL be served. Linked custom fields SHALL be left out.

#### Scenario: By name

- **GIVEN** a login with a custom field `port`
- **WHEN** `property=port` is requested
- **THEN** the field's value is served

#### Scenario: Same name as a standard property

- **GIVEN** a login with a password and a custom field named `password`
- **WHEN** `property=password` is requested, and then `property=fields.password`
- **THEN** the first answer is the login's password and the second is the custom field

#### Scenario: Two fields with one name

- **GIVEN** an item with two custom fields named `port`
- **WHEN** the item is read
- **THEN** `port` has the value of the first

#### Scenario: Linked field

- **GIVEN** an item with a linked custom field
- **WHEN** the item is read
- **THEN** the field does not exist

### Requirement: "Hide passwords" is honoured

For an item that Vaultwarden shares with the service account as "hide passwords", the provider SHALL
withhold a login's `password` and `totp`, an SSH key's `privateKey`, a card's `number` and `code`, and
every custom field of the type hidden: they are absent from the whole item, and asking for one is asking
for a property that the item lacks. Everything else on the item SHALL be served.

#### Scenario: Password requested

- **GIVEN** a login shared with "hide passwords"
- **WHEN** its `password` is requested by a store that may read the item
- **THEN** the answer is 404 and holds no value

#### Scenario: Login as a whole

- **GIVEN** a login with a password and an authenticator key, shared with "hide passwords"
- **WHEN** the whole item is read
- **THEN** it has the name and the username, and neither `password` nor `totp`

#### Scenario: Hidden custom field

- **GIVEN** a login shared with "hide passwords" that has a text, a boolean and a hidden custom field
- **WHEN** the item is read
- **THEN** the hidden field is withheld, and the text and boolean fields are served

#### Scenario: SSH key and card

- **GIVEN** an SSH key and a card shared with "hide passwords"
- **WHEN** they are read, whole and by property
- **THEN** `privateKey`, `number` and `code` do not exist, while the public key, the fingerprint and the
  card holder are served

#### Scenario: The rest is served

- **GIVEN** a login shared with "hide passwords"
- **WHEN** its `username` is requested
- **THEN** it is served
