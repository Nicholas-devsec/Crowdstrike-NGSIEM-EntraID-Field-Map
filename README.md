# CrowdStrike NG SIEM: Microsoft Entra ID Field Map

A field reference for Microsoft Entra ID (Azure AD) telemetry in CrowdStrike Falcon Next-Gen SIEM (NG SIEM).

## `field-maps-entra-id.md`

[field-maps-entra-id.md](field-maps-entra-id.md) lists the fields, categories, and query patterns for the Entra ID integration. The integration writes to CrowdStrike's default repo, `3pi_microsoft_entra_id`, so every query starts with:

```
#repo=3pi_microsoft_entra_id
```

It covers:

- **Record shape**: the `Vendor.*` envelope and the category-specific `Vendor.properties.*` payload, for both sign-in and audit logs.
- **Fields by category**: identity, device, application, token, network, MFA, conditional access, risk, and audit targets. Each group lists confirmed fields, pivots, and join candidates.
- **ECS vs. raw fields**: when to use `user.name` or `source.ip` and when to use `Vendor.properties.*`.
- **Detections**: querying NG SIEM and correlation-rule detections with `ngsiem_detections_base_search`.
- **Query patterns**: epoch-millisecond time filters and `formatTime()` timezone conversion.
- **Join notes**: mapping Entra fields to Falcon EDR telemetry.

## Use as agent or skill context

The file is a good reference for an agent or skill that writes CQL queries for Entra ID telemetry. It tells the model which fields exist, so it doesn't invent them. You could use it as a reference file in your own skill, or add it to a CQL skill such as [CrowdStrike CQL Query Writer](https://exchange.tenable.com/skills/crowdstrike-cql-query-writer/).

## Notes

- Field names are case-sensitive. Array fields are flattened with explicit indices, and only the listed indices are confirmed. For anything else, parse `@rawstring`.
- Field lists come from observed data and can change as CrowdStrike updates the parser. Check them against your own environment.
- The file links to a companion `field-maps.md` (Falcon EDR telemetry) that is not in this repo.
- `johh.doe@example.com` is a placeholder.

Unofficial community reference. Not affiliated with or endorsed by CrowdStrike or Microsoft.
