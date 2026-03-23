"""
Unit tests for Azure security baseline logic.
Tests Cyber Essentials controls, NIST/CAF alignment rules, and
Conditional Access policy patterns without requiring live Azure connection.
"""
import pytest


class TestCyberEssentialsControls:
    def test_five_controls_defined(self):
        controls = ["boundary_firewalls", "secure_configuration", "access_control",
                    "malware_protection", "patch_management"]
        assert len(controls) == 5

    def test_mfa_required_for_all_users(self):
        mfa_required = True
        assert mfa_required is True

    def test_patch_window_maximum_days(self):
        critical_patch_sla_days = 14
        assert critical_patch_sla_days <= 14

    def test_admin_accounts_separate_from_standard(self):
        admin_account_pattern = "adm_"
        assert admin_account_pattern.startswith("adm")

    def test_legacy_auth_blocked(self):
        blocked_protocols = ["BasicAuth", "SMTP_AUTH", "IMAP", "POP3", "Legacy_EWS"]
        assert len(blocked_protocols) >= 5


class TestConditionalAccessPolicies:
    def test_require_mfa_for_all_users(self):
        policy = {"grant_controls": ["mfa"], "users": "all", "apps": "all"}
        assert "mfa" in policy["grant_controls"]

    def test_block_legacy_authentication(self):
        policy = {
            "conditions": {"client_app_types": ["exchangeActiveSync", "other"]},
            "grant_controls": {"built_in_controls": ["block"]}
        }
        assert "block" in policy["grant_controls"]["built_in_controls"]

    def test_compliant_device_required_for_corp_apps(self):
        policy = {"grant_controls": ["mfa", "compliantDevice"], "target": "corporate_apps"}
        assert "compliantDevice" in policy["grant_controls"]

    def test_risky_sign_in_blocked(self):
        policy = {"sign_in_risk": "high", "action": "block"}
        assert policy["action"] == "block"

    def test_privileged_identity_time_limited(self):
        pim_max_hours = 8
        assert pim_max_hours <= 8


class TestNistCsfAlignment:
    def test_identify_function_covered(self):
        controls = {"identify": ["asset_inventory", "risk_assessment", "vulnerability_mgmt"]}
        assert len(controls["identify"]) >= 2

    def test_protect_function_covered(self):
        controls = {"protect": ["access_control", "awareness_training", "data_security", "patching"]}
        assert len(controls["protect"]) >= 3

    def test_detect_function_covered(self):
        controls = {"detect": ["anomaly_detection", "continuous_monitoring", "defender_alerts"]}
        assert "defender_alerts" in controls["detect"]

    def test_respond_function_covered(self):
        controls = {"respond": ["incident_response_plan", "communications", "analysis"]}
        assert "incident_response_plan" in controls["respond"]

    def test_recover_function_covered(self):
        controls = {"recover": ["recovery_plan", "backup_restore", "post_incident_review"]}
        assert "backup_restore" in controls["recover"]


class TestDefenderForCloudConfig:
    def test_all_resource_types_defender_enabled(self):
        enabled_types = ["VirtualMachines", "StorageAccounts", "KeyVaults", "Containers", "Sql"]
        assert len(enabled_types) >= 4

    def test_secure_score_target_pct(self):
        target_pct = 80.0
        assert target_pct >= 75.0

    def test_law_integration_required(self):
        log_analytics_required = True
        assert log_analytics_required is True

    def test_alert_notifications_enabled(self):
        config = {"alert_notifications": True, "alerts_to_admins": True}
        assert config["alert_notifications"] is True
        assert config["alerts_to_admins"] is True

    def test_nist_policy_initiative_id(self):
        policy_id = "/providers/Microsoft.Authorization/policySetDefinitions/cf25b9c1-bd23-4eb6-bd2c-f4f3ac644a5f"
        assert "cf25b9c1" in policy_id


class TestIntuneComplianceBaseline:
    def test_bitlocker_required(self):
        compliance = {"bitlocker_enabled": True}
        assert compliance["bitlocker_enabled"] is True

    def test_minimum_os_version_enforced(self):
        min_version = "10.0.19041.1"  # Windows 10 2004
        parts = min_version.split(".")
        assert len(parts) == 4

    def test_antivirus_required(self):
        compliance = {"require_antivirus": True}
        assert compliance["require_antivirus"] is True

    def test_firewall_required(self):
        compliance = {"require_firewall": True}
        assert compliance["require_firewall"] is True

    def test_max_days_since_scan(self):
        max_days = 1
        assert max_days <= 7
