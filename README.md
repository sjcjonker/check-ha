# check_ha

Read-only Nagios monitoring for Home Assistant using Python 3.9+ on Linux or macOS. The plugin uses the standard library. Install it in your Nagios plugin directory with mode 0755.

## Account and TLS

1. In Home Assistant, open **Settings → People → Users** and create a dedicated user with **Administrator** off. Sign in as that user, open its profile, and create a **Long-lived access token** under **Security**. Enable Advanced Mode in the profile if the token section requires it.
2. Store the token as a single line in a protected regular file, readable by the Nagios account. Use mode 0600 for a Nagios-owned file or 0640 for a root-owned file with a dedicated reader group. Keep its parent directory protected. Pass only the path to Nagios.
3. Use the HTTPS hostname from the certificate. The plugin uses the Python/OpenSSL system trust store. Use `--ca-file` to add a PEM private CA if needed. Verify trust from the monitoring account before enabling checks.

The token has the issuing account's permissions. The Core API requires authentication and entity read access for state queries. A standard non-admin user can still control entities in Home Assistant. Home Assistant's normal token UI does not issue a token scoped to read-only requests. Restrict access to the file and revoke the token from the issuing user's profile when rotating or retiring it. The plugin sends only GET to the supplied HTTPS origin. It ignores proxy environment variables, rejects redirects, validates the certificate and hostname, caps each body at 16 MiB, and uses one request deadline for DNS, TLS and all API calls combined. It does not print response bodies, raw exceptions or authorization headers.

Use `--allow-legacy-ca` only for deployments whose trusted legacy CA fails strict X.509 checks. It clears OpenSSL's strict flag only. Chain and hostname verification remain enabled. For example, a CA certificate with a non-critical Basic Constraints extension may require this option until the CA is replaced.

## Examples

```sh
check_ha.py software --url https://ha.example/ --token-file /etc/nagios4/private/ha.token
check_ha.py entities --url https://ha.example/ --token-file /etc/nagios4/private/ha.token \
  --entity switch.example_camera_power --entity automation.example_schedule=on
```

Append `--ca-file /path/to/ca.pem` if system trust needs supplementation. Use `--timeout` to set the total API request budget in seconds (default 8). Set it below the Nagios service timeout. Run each check as the Nagios user before adding it to the active configuration.

Use **Settings → Devices & services → Integrations** to find the UniFi Network and UniFi Protect integration entries and open their entities. Use **Developer tools → States** to copy the exact ID and observe its reported state. Use **Settings → Automations & scenes** to find relevant automations. Confirm that the same token can read each chosen entity by running the entities check. Start with an automation and a control entity that remains available while the camera is off. By default any readable state other than `unavailable` or `unknown` passes, including `off`. If HA reports a powered-off camera as `unavailable`, monitor its control switch or automation instead. A visible entity does not prove that an automation executed or that a camera responded to a command.

## API coverage

| Item | Coverage |
| --- | --- |
| Home Assistant Core | Installed version and loaded component names from `GET /api/config`. Available version and update state from the Core update entity when visible. |
| Home Assistant OS, Supervisor and Apps (add-ons) | Automatically discovered when their enabled `update.*` entities are exposed to the token. |
| HACS and independently distributed components | Discovered through visible `update.*` entities, including HACS-managed repositories with an enabled update entity. |
| Built-in integrations | Built-in releases ship with Core. The software check reports whether the `unifi` and `unifiprotect` domains are loaded. Core's loaded component list cannot distinguish a custom override of a built-in domain, enumerate every configured instance or verify its health. |
| Functional states | `GET /api/states/<entity_id>` for each explicitly configured essential entity. |

The software check discovers every update entity returned by `GET /api/states`, including device firmware entries. It trusts the HA `on` or `off` update state and reports the version attributes provided by HA. HA can show an update as off after a version has been skipped. An incomplete update response yields UNKNOWN, with known available updates still shown. The Core REST API's state inventory omits disabled or unreadable entities and provides no exhaustive installed App, HACS or custom integration inventory. Components without a visible update entity have no independent update status through this check. The Supervisor API for Apps uses a different credential and is outside this plugin. No direct calls to UniFi or package repositories are made.

Where specific update coverage is required, copy the real update entity IDs in HA and add one `--require-update update.example` for each. If any required entity disappears or is unreadable, the software check returns UNKNOWN. Use this for the real Core, OS, Supervisor and critical App entities on HAOS.

API references: [Core REST](https://developers.home-assistant.io/docs/api/rest/), [authentication](https://developers.home-assistant.io/docs/auth_api/), [update entities](https://www.home-assistant.io/integrations/update/), [HACS update entities](https://www.hacs.xyz/docs/use/entities/update/).

## Nagios status

- **0 OK**: No available updates among the visible entities, or all configured essential entities healthy.
- **1 WARNING**: At least one available update and determinate status for the monitored update inventory.
- **2 CRITICAL**: Unreachable endpoint, failed TLS validation, timeout, or essential entity missing, unavailable, unknown, or outside its configured expected state.
- **3 UNKNOWN**: Configuration problem, API access denied, unsupported or incomplete response, or unavailable update status. If an essential entity returns HTTP 404, the plugin treats it as missing. Validate permissions with the monitoring token at enrollment.

Run the offline tests with `python3 -m unittest -v`.

## License

GPL-3.0-or-later; see [LICENSE](LICENSE).

## Example Nagios status

![Anonymized Nagios status example](docs/images/nagios-status.png)

*Illustration reconstructed from a hardware or live-monitoring screenshot for privacy; unrelated checks and identifying details were removed.*
