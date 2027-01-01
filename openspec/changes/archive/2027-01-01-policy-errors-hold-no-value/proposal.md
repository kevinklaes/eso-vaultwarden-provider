# Errors about the policy hold no value from the file

## Why

Some errors about a policy repeated a part of the file: the start of a value of the wrong type, or a whole key
that the format does not know. With the space after a colon forgotten, a token becomes part of such a key and
was then shown in the log. The texts came from the YAML library, and its next version words them differently.

## What Changes

- Every error about reading the file has a text of the provider's own, with the line. Nothing that the YAML
  library says is passed on.
- An unknown or repeated key is named only when it looks like a mistyped name.
- The policy is read with version 4 of the YAML library. What a valid policy grants stays the same.
