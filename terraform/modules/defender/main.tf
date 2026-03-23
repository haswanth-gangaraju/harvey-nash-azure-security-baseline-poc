variable "subscription_id" {}
variable "environment" { default = "dev" }
variable "log_analytics_workspace_id" {}

# Enable Microsoft Defender for Cloud on key resource types
resource "azurerm_security_center_subscription_pricing" "defender_servers" {
  tier          = "Standard"
  resource_type = "VirtualMachines"
}

resource "azurerm_security_center_subscription_pricing" "defender_storage" {
  tier          = "Standard"
  resource_type = "StorageAccounts"
}

resource "azurerm_security_center_subscription_pricing" "defender_keyvault" {
  tier          = "Standard"
  resource_type = "KeyVaults"
}

resource "azurerm_security_center_subscription_pricing" "defender_containers" {
  tier          = "Standard"
  resource_type = "Containers"
}

# Azure Security Center contact
resource "azurerm_security_center_contact" "security_contact" {
  email               = "security@example.com"
  phone               = "+44 20 0000 0000"
  alert_notifications = true
  alerts_to_admins    = true
}

# Log Analytics workspace integration
resource "azurerm_security_center_workspace" "law_integration" {
  scope        = "/subscriptions/${var.subscription_id}"
  workspace_id = var.log_analytics_workspace_id
}

# Azure Policy: NIST SP 800-53 compliance initiative
resource "azurerm_subscription_policy_assignment" "nist_80053" {
  name                 = "nist-sp-800-53-${var.environment}"
  subscription_id      = "/subscriptions/${var.subscription_id}"
  policy_definition_id = "/providers/Microsoft.Authorization/policySetDefinitions/cf25b9c1-bd23-4eb6-bd2c-f4f3ac644a5f"
  display_name         = "NIST SP 800-53 Rev. 5 — ${var.environment}"
  description          = "Assigns NIST SP 800-53 Rev 5 policy initiative for security compliance baseline"
}
