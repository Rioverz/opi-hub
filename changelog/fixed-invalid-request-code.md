A request that is JSON but not a valid request, such as one with a negative `start_within_ms`, now gets -32600 `invalid_request` with its id. Before, it got -32700 `parse_error` with id null.
