# item-addressing Specification

## Purpose

How the `key` of a request finds an item: by id, then by exact name, among the items that the caller may
read. It also covers names that several items share, items in the trash, and what happens when the copy of
the vault does not have the item.

## Requirements

### Requirement: Id first, then exact name

The provider SHALL match a key first against the ids of the items that the request may read, in any
letter case, and only if none matches against their names, exactly and case-sensitively.

#### Scenario: Id in another letter case

- **WHEN** an item is requested by its id in upper case
- **THEN** it is served

#### Scenario: Name in another letter case

- **GIVEN** an item named `db`
- **WHEN** `DB` is requested
- **THEN** the answer is 404

#### Scenario: Name that is another item's id

- **GIVEN** an item whose name is the id of a second item, and a store that may read both
- **WHEN** that id is requested
- **THEN** the second item is served

#### Scenario: Name that is the id of an item outside the grants

- **GIVEN** an item whose name is the id of a second item, and a store that may read only the first
- **WHEN** that id is requested
- **THEN** the first item is served

### Requirement: Shared names are refused, not guessed

When more than one item that the request may read has the requested name, the provider SHALL answer 409
and serve none of them. Items outside the request's grants SHALL NOT count.

#### Scenario: Two readable items share the name

- **GIVEN** two items named `dup` in a collection that the store may read
- **WHEN** `dup` is requested
- **THEN** the answer is 409 and holds no value

#### Scenario: Only one of them is readable

- **GIVEN** two items named `db` in different collections
- **WHEN** a store that may read one collection asks for `db`, and then a store that may read both
- **THEN** the first gets its item, and the second gets 409

#### Scenario: By id

- **GIVEN** two readable items named `dup`
- **WHEN** one of them is requested by its id
- **THEN** that item is served

### Requirement: Items in the trash are not served

The provider SHALL treat an item in Vaultwarden's trash as one that does not exist, from the next
download of the vault on.

#### Scenario: Trashed before the download

- **GIVEN** an item in the trash
- **WHEN** it is requested by its id
- **THEN** the answer is 404

#### Scenario: Trashed later

- **GIVEN** an item that the provider serves
- **WHEN** it is moved to the trash and the vault is downloaded again
- **THEN** a request for it gets 404

### Requirement: An unknown item triggers a check

When the copy of the vault has no item for the key, or its item lacks the requested property, the provider
SHALL check once with Vaultwarden, and download a changed vault, before it answers. Requests that miss while
a check runs SHALL share it. Within 10 seconds of the end of the last check, a miss SHALL use its result, a
failure included. Requests for what the copy has, for a name that items share, and those to which nothing is
granted SHALL NOT cause a check.

#### Scenario: Item created a moment ago

- **GIVEN** a last check that ended more than 10 seconds ago, and an item created since
- **WHEN** it is requested
- **THEN** it is served without waiting for the next regular check

#### Scenario: Many misses at once

- **WHEN** several requests miss while Vaultwarden is slow to answer
- **THEN** Vaultwarden is asked once, and all of them use the result

#### Scenario: Another miss soon after

- **GIVEN** a check that ended less than 10 seconds ago
- **WHEN** another request misses
- **THEN** Vaultwarden is not asked again

#### Scenario: Another miss soon after a failed check

- **GIVEN** a check that failed less than 10 seconds ago
- **WHEN** another request misses
- **THEN** Vaultwarden is not asked again, and the miss counts as "cannot tell", not as "does not exist"

#### Scenario: Nothing granted

- **GIVEN** a request whose namespace matches no grant of its store, and a Vaultwarden that is down
- **WHEN** an item is requested
- **THEN** the answer is 404, because nothing needs to be asked

#### Scenario: Missing property soon after a check

- **GIVEN** a check that ended less than 10 seconds ago
- **WHEN** an item is requested with a property that it lacks
- **THEN** Vaultwarden is not asked again, and the answer is 404 if that check succeeded and 503 if it failed

#### Scenario: Item added without the requested property

- **GIVEN** an item that was created since the last check, which ended more than 10 seconds ago
- **WHEN** it is requested with a property that it lacks
- **THEN** Vaultwarden is asked once, and the answer is 404

#### Scenario: Property that the copy has

- **GIVEN** a Vaultwarden that is down
- **WHEN** an item in the copy is requested with a property that it has, or without one
- **THEN** it is served, and Vaultwarden is not asked
