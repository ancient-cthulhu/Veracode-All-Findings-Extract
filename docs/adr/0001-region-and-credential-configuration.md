# ADR 0001: Region and Credential Configuration

Date: 2026-12-01
Status: Accepted

## Context
This script is a community-maintained tool for the Veracode Platform
Findings API (not an official Veracode product, but intended to play well
with it). Veracode operates several regional/FedRAMP tenants, each with its
own API host, and each tenant's API ID prefix encodes which region it lives
in. The IaC / Container Security API also differs from the main Findings API
in that it authenticates with a principal token rather than HMAC.

Previously these facts lived as inline comments scattered next to the
constants that encode them:
- Region-dependent URLs default to the US tenant; `configure_api_base()`
  rebinds all of them at startup for EU / FedRAMP tenants.
- The API host is selected from the 7th character of the API ID prefix
  (e.g. `vera01ei-`).
- The IaC / Container Security API uses principal token auth, not HMAC,
  because it is a different Veracode service with its own auth model.

## Decision
Keep region URL rebinding centralized in `configure_api_base()`, keyed off
the API ID prefix character, and keep IaC/Container Security on its own
principal-token auth path rather than trying to force it through the HMAC
client used for the Findings/Applications APIs.

## Consequences
- Adding a new region only requires extending the prefix-to-host mapping,
  not touching call sites.
- IaC auth must be refreshed independently of HMAC credentials; the two auth
  paths cannot be merged without a Veracode API change.
