# BadgeKit API

> **2026 resurrection.** This fork of [mozilla/badgekit-api](https://github.com/mozilla/badgekit-api) has been modernized to run on Node.js ≥ 18 (developed and tested on Node 26) with MySQL 8, and extended to issue **Open Badges 3.0 verifiable credentials** alongside the legacy hosted 1.x assertions (see below). The easiest way to run the full stack locally is [w3cdotorg/badgekit-stack](https://github.com/w3cdotorg/badgekit-stack) (Docker Compose: MySQL + this API + the [BadgeKit web app](https://github.com/w3cdotorg/openbadges-badgekit) + Keycloak). Links to the Mozilla wiki below are historical: they describe the 2014 hosted-beta era and may be outdated, but remain the best conceptual reference.

The BadgeKit API provides back-end processing and data storage for issuing Open Badges. You can use the API in conjunction with the [BadgeKit app](https://github.com/w3cdotorg/openbadges-badgekit) or can use the API itself, with your own front-ends for badge admin and for earners. With BadgeKit handling the data for badges and earner applications, you can deliver interaction with your community of badge earners, plugging into the API for data and to respond to badge issuing events.

__Note that BadgeKit is not intended to handle earner data - the tools are designed to deliver admin functions for issuing Open Badges, while you provide earner interaction within your own site. This allows an organization to own and control the data for their own community of earners.__

__The BadgeKit Web app links to the API to create an admin user interface for creating badges and managing applications for them - if you don't use the app, you can use the API in conjunction with your own systems for creating badges and managing earner applications. Either way, you deliver the earner interaction to suit the needs of your community.__

## Using the API

The BadgeKit API provides a series of endpoints through which your sites can interact with data for badges, earner applications and issuer organization admin. Below are some examples of calls you can make to the API.

* Retrieve badges
* Submit earner applications for badges
* Submit application reviews
* Issue badges
* Generate claim codes for a badge
* Update badge data
* Manage badges within system, issuer and program admin levels

__Using issuer and program admin levels is entirely optional - you can simply configure BadgeKit to group all of your badge and application data within a single system.__

The repo [docs](docs) list all of the available endpoints provided by the API, together with examples of request and response data.

When you make a request, the API returns JSON data. You can then present the returned data within your own site interface.

In addition to the series of calls you can make to interact with data, the API also provides [webhooks](docs/webhooks.md) for badging events (such as a badge being issued or an earner application being reviewed). By configuring a URL to receive notification of these events, you can build your own custom responses, for example informing an earner that their badge application was successful.

To get started accessing the API in your own sites, see [Using BadgeKit API](https://github.com/mozilla/badgekit-api/wiki/Using-BadgeKit-API) (historical wiki).

### Authorization

API calls should be signed with a JWT token generated using the secret for your BadgeKit API instance. See the [Authorization Document](docs/authorization.md) for details.

## Open Badges 3.0 issuance

Badges awarded through the API are also served as **Open Badges 3.0** credentials (W3C Verifiable Credentials signed with Ed25519 / `eddsa-rdfc-2022`, issuer identified by `did:web`). The 1.x hosted-assertion endpoints are unchanged; the OB 3.0 surface is additive:

* `GET /public/credentials/:instanceSlug` - the signed `OpenBadgeCredential` for an awarded badge instance
* `GET /public/credentials/status/:shard` - `BitstringStatusList` credentials backing revocation
* `GET /.well-known/did.json` - the issuer's `did:web` DID document (also served as `application/did+json`)

Signing requires three environment variables (see below): `PUBLIC_BASE_URL`, `ISSUER_DID` and `ISSUER_SIGNING_KEY`. When they are not set, the OB 3.0 endpoints respond `503 SigningNotConfigured` and the rest of the API works as before.

Full design and operational documentation lives in the stack repo:

* [Migration spec (1.x → 3.0)](https://github.com/w3cdotorg/badgekit-stack/blob/main/docs/ob3-migration-spec.md)
* [Operations runbook](https://github.com/w3cdotorg/badgekit-stack/blob/main/docs/ob3-operations.md) - key handling, editing-after-signing convention, domain moves
* [External validation report](https://github.com/w3cdotorg/badgekit-stack/blob/main/docs/ob3-validation-report.md)

## Installation

The recommended path is the Docker Compose stack in [w3cdotorg/badgekit-stack](https://github.com/w3cdotorg/badgekit-stack) (`docker compose up -d --build && ./seed.sh`), which builds this repo's `Dockerfile`, runs migrations and seeds an initial system.

To install manually instead:
* clone the repo
* set your environment configs
* set up your database (MySQL 8 with `mysql_native_password`)

You can use `bin/db-migrate up` from the root directory to create (or migrate) your database. You also need to add an entry in the `systems` table, providing an initial slug, system name and URL (optionally also description, email and image) for a badge issuing system. See the historical [wiki](https://github.com/mozilla/badgekit-api/wiki) and [Self-Hosting guide](https://github.com/mozilla/openbadges-badgekit/wiki/BadgeKit-Self-Hosting-Guide) for the original walkthrough, particularly if you plan on building your own instance of the BadgeKit Web app as well as the API.

Tests run with `npm test` (tap, serial: the suite truncates every table in its database on each file - **always point it at a dedicated `*_test` database via `DB_NAME`**). They also run in CI (GitHub Actions) on every push and pull request.

## Environment Configuration

BadgeKit API currently uses the following configuration details:

* `NODE_ENV`: Set to `production` for production environments. If you want to run the test suite or to try out the API endpoints without JWT authorization, set this to `test`. **DO NOT SET THIS TO `test` ON PRODUCTION MACHINES, BAD THINGS WILL HAPPEN** - _authentication will be inactive and you run the risk of accidentally dropping your database_.
* `PORT`: Port the API listens on. Defaults to 8080.
* `DB_HOST`: Defaults to `localhost`.
* `DB_PORT`: Defaults to 3306.
* `DB_NAME`: Name of the database to store BadgeKit data.
* `DB_USER`: User who has full access to the `DB_NAME` database.
* `DB_PASSWORD`: Password for the `DB_USER`.
* `MASTER_SECRET`: The master secret used to sign global-access JWT tokens. This should not be shared widely – probably only with one front-end, e.g. `badgekit`. In production the app refuses to boot with a weak/dev value.

For Open Badges 3.0 signing (all three required together; without them the `/public/credentials/*` and `/.well-known/did.json` endpoints respond 503 and everything else works):

* `PUBLIC_BASE_URL`: The public HTTPS base URL credentials are minted against (e.g. `https://badges.example.org`). Its host must match `ISSUER_DID`, and it must be stable: it is baked into every signed credential.
* `ISSUER_DID`: The issuer's `did:web` identifier (e.g. `did:web:badges.example.org`).
* `ISSUER_SIGNING_KEY`: The Ed25519 signing key as a `secretKeyMultibase` string (see [`app/lib/issuer-key.js`](app/lib/issuer-key.js) and the [operations runbook](https://github.com/w3cdotorg/badgekit-stack/blob/main/docs/ob3-operations.md) for generation and rotation).
