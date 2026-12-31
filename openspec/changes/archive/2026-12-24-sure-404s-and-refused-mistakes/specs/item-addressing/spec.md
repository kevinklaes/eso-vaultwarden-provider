## MODIFIED Requirements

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
