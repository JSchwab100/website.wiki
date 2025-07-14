md_content = textwrap.dedent("""
# 🛡️ Policy Deployment Engine: `google_recaptcha_enterprise_key`

This page provides a comprehensive policy evaluation and decision log for the `google_recaptcha_enterprise_key` resource in GCP. It includes detailed argument references and policy applicability for each supported attribute.

---

## 📌 Argument Reference and Policy Conditions

> For each argument, we log whether a **policy condition** is required. If not, we provide reasoning.

| **Argument** | **Required** | **Description** | **Policy Condition?** | **Decision / Rationale** |
|--------------|--------------|------------------|------------------------|---------------------------|
| `display_name` | ✅ | Human-readable display name of this key. Modifiable by user. | ✅ | Enforce naming conventions or required prefixes. |
| `android_settings` | ❌ | Settings for keys used by Android apps. | ✅ | Validate that mobile app packages are whitelisted. |
| `ios_settings` | ❌ | Settings for keys used by iOS apps. | ✅ | Validate approved iOS bundle IDs. |
| `labels` | ❌ | Key-value labels. | ✅ | Enforce label schema (e.g. cost center, owner). |
| `project` | ❌ | Associated GCP project. | ✅ | Restrict keys to specific approved projects. |
| `testing_options` | ❌ | Options for UAT scenarios. | ❌ | Testing-only use; policy enforcement not required. |
| `waf_settings` | ❌ | WAF configuration details. | ✅ | Require specific WAF features/services in prod. |
| `web_settings` | ❌ | Settings for website usage. | ✅ | Restrict allowed domains, enforce integration type. |

---

## 🔍 Nested Blocks & Policy Considerations

### `android_settings` Block

| Argument | Description | Policy Condition? | Decision |
|----------|-------------|-------------------|----------|
| `allow_all_package_names` | Allow all apps if true. | ✅ | Should be false in secure environments. |
| `allowed_package_names` | Whitelisted Android apps. | ✅ | Must match known app packages. |

### `ios_settings` Block

| Argument | Description | Policy Condition? | Decision |
|----------|-------------|-------------------|----------|
| `allow_all_bundle_ids` | Allow all apps if true. | ✅ | Should be false to ensure app identity. |
| `allowed_bundle_ids` | Whitelisted iOS apps. | ✅ | Must match approved bundle IDs. |

### `testing_options` Block

| Argument | Description | Policy Condition? | Decision |
|----------|-------------|-------------------|----------|
| `testing_challenge` | Simulated challenge mode. | ❌ | Used in testing only. No policy required. |
| `testing_score` | Simulated trust score. | ❌ | Testing purposes only. No enforcement needed. |

### `waf_settings` Block

| Argument | Description | Policy Condition? | Decision |
|----------|-------------|-------------------|----------|
| `waf_feature` | WAF feature in use. | ✅ | Must align with security requirements. |
| `waf_service` | Provider using this key. | ✅ | Restrict to known services (e.g., CA, FASTLY). |

### `web_settings` Block

| Argument | Description | Policy Condition? | Decision |
|----------|-------------|-------------------|----------|
| `allow_all_domains` | Allow all domains if true. | ✅ | Should be false unless explicitly permitted. |
| `allow_amp_traffic` | Enable AMP support. | ❌ | May be permitted case-by-case; no blanket policy. |
| `allowed_domains` | Whitelisted domains. | ✅ | Domains must be pre-approved. |
| `challenge_security_preference` | Captcha challenge level. | ✅ | Should align with business risk appetite. |
| `integration_type` | Integration mode (e.g., SCORE). | ✅ | Only certain types may be allowed in production. |

---

## 🧠 Summary of Policy Recommendations

- **Naming conventions**, **label schema**, and **project bindings** should be strictly enforced.
- All **mobile and web access settings** must be tightly controlled via **whitelisting**.
- **Testing settings** do not require policy controls but should not be deployed in production.
- **WAF and domain configurations** are key areas for **security posture enforcement**.

---

## 📁 Resource Links

- [Terraform Registry: `google_recaptcha_enterprise_key`](https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/recaptcha_enterprise_key)
- [reCAPTCHA Enterprise Documentation](https://cloud.google.com/recaptcha-enterprise/docs/overview)
""")

file_path = "/mnt/data/google_recaptcha_enterprise_key_policy.md"
with open(file_path, "w", encoding="utf-8") as f:
    f.write(md_content)

file_path
