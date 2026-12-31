# secret-api Specification

## Purpose

The request that External Secrets sends to read a value, and what each answer means. External Secrets may
delete a Kubernetes Secret when it is told that an item does not exist, so "does not exist" (404) and
"cannot tell" (503) are kept apart. Which items a caller may read is in `access-policy`.

## Requirements

### Requirement: One value or the whole item

`GET /v1/secret` SHALL answer a request for the item `key` with 200 and `{"value": "<string>"}` when
`property` names one of its values, and with a flat object of all its values in `value` when `property` is
absent or empty. For a property that the item lacks, or that "hide passwords" withholds, it SHALL check with
Vaultwarden (see `item-addressing`) and look again: 404 if the property is still missing, 503 if the check
fails or the copy is too old after it.

#### Scenario: One property

- **GIVEN** a login `db` with the username `app`
- **WHEN** `db` is requested with `property=username`, by name or by id
- **THEN** the answer is 200 with `{"value": "app"}`

#### Scenario: Whole item

- **WHEN** `db` is requested without `property`
- **THEN** the answer is 200, and `value` is an object with every value of the item, its name included

#### Scenario: Empty property

- **WHEN** `db` is requested with `property=`
- **THEN** the answer is the whole item

#### Scenario: Property the item lacks

- **GIVEN** a Vaultwarden that answers
- **WHEN** `db` is requested with a property that it does not have
- **THEN** Vaultwarden is asked once, and the answer is 404 and holds no value

#### Scenario: Property the item lacks, while Vaultwarden is down

- **GIVEN** a copy of the vault that may still be served, and a Vaultwarden that does not answer
- **WHEN** `db` is requested with a property that it does not have
- **THEN** the answer is 503, not 404, and says that Vaultwarden could not be asked about the property

#### Scenario: Copy too old after the check

- **GIVEN** a copy that went unconfirmed for longer than `--max-stale` by the time the check ends
- **WHEN** `db` is requested with a property that it does not have
- **THEN** the answer is 503

#### Scenario: Property added a moment ago

- **GIVEN** a last check that ended more than 10 seconds ago, and a property added to `db` since
- **WHEN** `db` is requested with that property
- **THEN** the answer is 200 with its value

#### Scenario: Item changed at the same time

- **GIVEN** a `db` without the requested property in the copy
- **WHEN** the check finds that `db` is gone, that a second readable item has its name, or that `db` cannot
  be decrypted any more
- **THEN** the answer is 404, 409 or 503, in this order

#### Scenario: Property withheld by "hide passwords"

- **GIVEN** a login whose password the service account may not see
- **WHEN** its `password` is requested, once while Vaultwarden answers and once while it is down
- **THEN** the answers are 404 and 503, and neither they nor the log hold the password

### Requirement: Malformed requests are refused

On `/v1/secret` the provider SHALL answer 405 to every method other than GET and, with a valid token, 400
when the query cannot be read, when `key` is absent or empty, and when `key`, `property` or `namespace` is
given more than once. Every other path on that port SHALL get 400, with any method and without a token, and
be told that only `/v1/secret` is served; doubled slashes or dots MAY be redirected first. These errors
SHALL NOT repeat the query or path sent.

#### Scenario: No key

- **WHEN** a request with a valid token has no `key`
- **THEN** the answer is 400

#### Scenario: Parameter given twice

- **GIVEN** a store whose grant is limited to namespaces that match `prod-*`
- **WHEN** a request carries `namespace=dev&namespace=prod-eu`, or `key` or `property` twice
- **THEN** the answer is 400, and neither copy is used

#### Scenario: Another method

- **WHEN** the secret address is called with POST, PUT or DELETE and a valid token
- **THEN** the answer is 405

#### Scenario: Query that cannot be read

- **WHEN** a request with a valid token carries `property=%zz`, `property=a;b` or `x=%zz` beside its `key`
- **THEN** the answer is 400, does not repeat the query, and neither the copy of the vault nor Vaultwarden is
  used

#### Scenario: Query that cannot be read, with an unknown token

- **WHEN** a request with an unknown token carries `property=%zz`
- **THEN** the answer is 401

#### Scenario: Another path

- **WHEN** `/`, `/v1/secrets` or `/v1/secret/` is requested on the port of the secret API with GET, POST or
  DELETE, with or without a token
- **THEN** the answer is 400 and does not repeat the path

### Requirement: An unknown item is 404 only when that is certain

When no item that the request may read matches the key, the provider SHALL answer 404 only if its latest
check with Vaultwarden succeeded (see "An unknown item triggers a check" in `item-addressing`), or if
nothing is granted to the request at all. When it cannot tell, it SHALL answer 503.

#### Scenario: Vaultwarden does not have it either

- **GIVEN** a Vaultwarden that answers
- **WHEN** a key that no item has is requested
- **THEN** the answer is 404

#### Scenario: Vaultwarden cannot be asked

- **GIVEN** a copy that may still be served, and a Vaultwarden that does not answer
- **WHEN** a key that is not in the copy is requested
- **THEN** the answer is 503, not 404

### Requirement: Without a current copy, every answer is 503

While the provider has no copy of the vault, or its copy went unconfirmed for longer than `--max-stale`
(see `vault-sync`), it SHALL answer 503 to every request that it does not refuse with 400, 401 or 405,
whether or not the copy has the item.

#### Scenario: Not synced yet

- **GIVEN** a provider that has not downloaded the vault yet
- **WHEN** any item is requested with a valid token
- **THEN** the answer is 503 and says that the vault has not been synced yet

#### Scenario: Copy too old

- **GIVEN** a copy that went unconfirmed for longer than `--max-stale`
- **WHEN** an item that is in the copy is requested, and one that is not
- **THEN** both answers are 503

### Requirement: Unreadable items count only for callers who may read them

When a requested item is not found, and an item that the request may read could not be decrypted, or an
organization that it may read is locked, the provider SHALL answer 503, because the unreadable part may
be what was asked for. What could not be read outside the request's grants SHALL NOT change the answer.
An item that is found SHALL be served regardless.

#### Scenario: Undecryptable item within the grants

- **GIVEN** an item that could not be decrypted, in a collection that the store may read
- **WHEN** the store asks for its id, or for a name that no other item has
- **THEN** the answer is 503

#### Scenario: Undecryptable item outside the grants

- **GIVEN** an item that could not be decrypted, in a collection, a personal vault or a namespace grant
  that does not cover the request
- **WHEN** its id or an unknown name is requested
- **THEN** the answer is 404, as if the item did not exist

#### Scenario: Locked organization within the grants

- **GIVEN** an organization that the store may read and whose key the service account cannot use
- **WHEN** an unknown key is requested
- **THEN** the answer is 503

#### Scenario: Locked organization outside the grants

- **GIVEN** a locked organization that no grant of the store names
- **WHEN** an unknown key is requested
- **THEN** the answer is 404

#### Scenario: Found all the same

- **GIVEN** an undecryptable item in a collection that the store may read
- **WHEN** another, readable item of that collection is requested
- **THEN** it is served

### Requirement: Answers are not cached, and errors hold no secret

Every answer of `/v1/secret`, and the refusal of another path on its port, SHALL be JSON with
`Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Every refusal SHALL be an object with only
an `error` text, which holds neither a value of an item nor a store token.

#### Scenario: A value is not cached

- **WHEN** a value is served
- **THEN** the answer has the content type `application/json` and `Cache-Control: no-store`

#### Scenario: Refusals

- **WHEN** requests end in 400, for another path too, 401, 404 for an item and for a property, 405, 409 and 503
- **THEN** each answer is JSON with an `error` and the headers above, and none contains a value of any
  item, the token that was sent or another store's token

### Requirement: Request logs hold no value and no token

The provider SHALL log each secret request with its status, store, key, property and namespace, a
refusal also with its reason, and successful requests only at the level `debug`. A request's log line
SHALL NOT hold the token that was sent, or a value of an item other than a name that was sent as the
key.

#### Scenario: Values served

- **GIVEN** the log level `debug`
- **WHEN** one property and a whole item are served
- **THEN** the log names the store and the key, and holds no other served value and not the token

#### Scenario: Log level

- **WHEN** one request succeeds and one ends in 404
- **THEN** the first is logged at the level `debug` and the second at `info`

#### Scenario: Item not found

- **WHEN** a request ends in 404
- **THEN** the log has the status and the reason "no such item", and not the token

#### Scenario: Unknown token

- **WHEN** a request with an unknown token ends in 401
- **THEN** the log has the status, and not the token that was sent
