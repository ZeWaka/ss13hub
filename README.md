# <img alt="SS13 Logo" width="32px" src="public/ss13.png"> SS13Hub

The SS13Hub backend, providing for authentication and server listings to [Space Station 13](https://spacestation13.com) servers integrating the [SS13Lib](https://github.com/hry-gh/ss13lib).

## Setup

1. Set up a MongoDB instance somewhere accessible to the API (Azure CosmosDB with the MongoDB adapter in production, or a local Mongo via `docker-compose up` for development).
2. Copy `config.toml.example` to `config.toml`, providing the database details.
3. `cargo run` to start the API, then browse to the frontend (`cd frontend && npm run dev`).

## Testing

Tests use [testcontainers](https://github.com/testcontainers/testcontainers-rs) to spin up a shared Mongo container (`ss13hub-tests-mongo`) that is reused across runs. Docker must be running. Tear it down with `docker rm -f ss13hub-tests-mongo`.

## TODO
- Admin 2FA reset/password reset/session termination
- GDPR export
- Cleanup old audit data
