# Sourdough

A small starter kit for self-hosted Go web-apps.

Sourdough is designed to build apps that serve 1-100 people that are inexpensive to host and require little administration.
It's inspired by Django, Spring, and PocketBase.

Project goals:

* **Easy admin** - Maintaining apps built on Sourdough shouldn't be a full-time job, but the tooling is there when you need it.
* **Responsible dependencies** - Nobody wants to get CVEs from a friend of a friend.
* **Standard integration points** - OTEL telemetry and logging, HTTP based header auth, OAuth, MCP.

## Batteries included

* Robust auth system:
  * Plugs into OAuth, proxies like Tailscale, or standalone password based auth.
  * Supports read-only and read/write user impersonation for support.
  * Service accounts and tokens are supported.
* Admin GUI to manage users, settings, and the database.
* Built-in permission system.
* Users can export their own data.
* Automatic backups.
* Database support:
  * Automatic schema migration generation.
  * Supports sqlite3 and Postgres.
* API generation:
  * Extensible CRUD APIs for every resource.
  * Automatic MCP API.
  * Automatic OpenAPI.
* Security minded:
  * Server-side operations run as the user that started them.
  * Limited dependency footprint.
  * Rate limiters for every endpoint.
  * Audit logging on sensitive requests.
  * SSRF and CSRF protection.
  * Flexible permission system with filter query push-down.
* Portable:
  * Small binaries.
  * CGO free.

## License

    Copyright 2026 Joseph Lewis III

    Licensed under the Apache License, Version 2.0 (the "License");
    you may not use this file except in compliance with the License.
    You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing, software
    distributed under the License is distributed on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
    See the License for the specific language governing permissions and
    limitations under the License.

[Full license text.](LICENSE)
