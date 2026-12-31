## MODIFIED Requirements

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
