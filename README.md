# <img alt="SS13 Logo" width="32px" src="public/ss13.png"> SS13Hub

The SS13Hub backend, providing for authentication and server listings to [Space Station 13](https://spacestation13.com) servers integrating the [SS13Lib](https://github.com/hry-gh/ss13lib).

## Testing

## Setup

1. Set up a postgres database somewhere accessible to the API
2. Copy `config.toml.example` to `config.toml`, providing the database details.
3. Send various API requests, and not see a frontend yet.

## TODO
- OAuth handling
- hCaptcha for registration
- 2FA recovery codes
- Admin 2FA reset/password reset/session termination
- GDPR export
- Cleanup old audit data
