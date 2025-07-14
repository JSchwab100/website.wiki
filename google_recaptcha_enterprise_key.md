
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

---

## 🛠️ Policy

```rego
package policy.gcp.recaptcha_key

default allow = false

###########
# Globals #
###########

valid_integration_types = {"SCORE", "CHECKBOX"}
valid_waf_services       = {"CA", "FASTLY"}
required_label_keys      = {"owner", "cost_center"}

###############
# Entry Point #
###############

allow {
    naming_convention_ok
    android_ok
    ios_ok
    web_ok
    waf_ok
    labels_ok
    project_ok
}

#############
# Rulesets  #
#############

naming_convention_ok {
    input.display_name != ""
    startswith(input.display_name, "recaptcha-")
}

android_ok {
    # Do not allow blanket permission
    not input.android_settings.allow_all_package_names
    # Require at least one approved package
    count(input.android_settings.allowed_package_names) > 0
}

ios_ok {
    not input.ios_settings.allow_all_bundle_ids
    count(input.ios_settings.allowed_bundle_ids) > 0
}

web_ok {
    not input.web_settings.allow_all_domains
    count(input.web_settings.allowed_domains) > 0
    input.web_settings.integration_type == valid_integration_types[_]
}

waf_ok {
    input.waf_settings.waf_service == valid_waf_services[_]
    input.waf_settings.waf_feature != ""
}

labels_ok {
    required := {k | required_label_keys[k]}
    actual   := {k | k := input.labels[_]}
    required ⊆ actual
}

project_ok {
    startswith(input.project, "project-")
}
```

---

## 3. ✅ Compliant Terraform Example

```hcl
resource "google_recaptcha_enterprise_key" "compliant" {
  display_name = "recaptcha-myapp-prod"

  android_settings {
    allow_all_package_names = false
    allowed_package_names   = ["com.mycompany.myapp"]
  }

  ios_settings {
    allow_all_bundle_ids = false
    allowed_bundle_ids   = ["com.mycompany.myiosapp"]
  }

  web_settings {
    allow_all_domains              = false
    allowed_domains                = ["example.com"]
    integration_type               = "SCORE"
    challenge_security_preference  = "BALANCE"
  }

  waf_settings {
    waf_feature = "CHALLENGE_PAGE"
    waf_service = "CA"
  }

  labels = {
    owner        = "security-team"
    cost_center  = "1234"
  }

  project = "project-secure-app"
}
```

---

## 4. ❌ Non-Compliant Terraform Example

```hcl
resource "google_recaptcha_enterprise_key" "non_compliant" {
  display_name = "mykey"

  android_settings {
    allow_all_package_names = true
    allowed_package_names   = []
  }

  ios_settings {
    allow_all_bundle_ids = true
    allowed_bundle_ids   = []
  }

  web_settings {
    allow_all_domains              = true
    allowed_domains                = []
    integration_type               = "INVISIBLE"
    challenge_security_preference  = "USABILITY"
  }

  waf_settings {
    waf_feature = ""
    waf_service = "UNSUPPORTED"
  }

  labels = {
    team = "devops"
  }

  project = "misc-project"
}
```
