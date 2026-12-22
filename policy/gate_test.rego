package lab.gate_test

import data.lab.gate
import rego.v1

# ---- shared test data ----
good_release_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "ci",
	"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
}

developer_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "ci",
	"predicate": {"approver": "Dev Person", "role": "Developer", "ticket": "CHG0099999"},
}

full_input_prod := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval],
}

# ---- shared test data ----

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "ci",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "ci",
	"predicate": {"failed": 0},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "ci",
	"predicate": {"critical": 0, "high": 2},
}

full_input_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan],
}

full_input_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

# ---- Rule 1: no build-identity ----

test_allow_with_build_identity if {
	gate.allow with input as full_input_dev
}

test_deny_no_build_identity if {
	d := gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
	"no verified build-identity evidence" in d
}

# ---- Rule 2: signature not verified ----

test_allow_signature_verified if {
	gate.allow with input as full_input_dev
}

test_deny_signature_not_verified if {
	d := gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"signer": "ci",
				"predicate": {"signatureVerified": false, "tree": "abc123"},
			},
			good_unit_test,
		],
	}
	"build-identity signature not verified" in d
}

# ---- Rule 3: wrong tree ----

test_allow_correct_tree if {
	gate.allow with input as full_input_dev
}

test_deny_wrong_tree if {
	d := gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"signer": "ci",
				"predicate": {"signatureVerified": true, "tree": "different"},
			},
			good_unit_test,
		],
	}
	"build-identity belongs to different content" in d
}

# ---- Rule 4: no unit-test ----

test_allow_with_unit_test if {
	gate.allow with input as full_input_dev
}

test_deny_no_unit_test if {
	d := gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
	"no verified unit-test evidence" in d
}

# ---- Rule 4b: unit test failures ----

test_allow_no_test_failures if {
	gate.allow with input as full_input_dev
}

test_deny_test_failures if {
	d := gate.deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			{
				"kind": "unit-test",
				"verified": true,
				"signer": "ci",
				"predicate": {"failed": 3},
			},
		],
	}
	"unit-test evidence reports failures" in d
}

# ---- Rule 5: STAGING requires security-scan ----

test_allow_staging_with_security_scan if {
	gate.allow with input as full_input_staging
}

test_deny_staging_no_security_scan if {
	d := gate.deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
	"no verified security-scan evidence" in d
}

# ---- Rule 5b: STAGING critical vulnerabilities ----

test_allow_staging_no_criticals if {
	gate.allow with input as full_input_staging
}

test_deny_staging_critical_vulns if {
	d := gate.deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			good_unit_test,
			{
				"kind": "security-scan",
				"verified": true,
				"signer": "ci",
				"predicate": {"critical": 1, "high": 0},
			},
		],
	}
	"security-scan evidence reports critical vulnerabilities" in d
}

# ---- Rule 6: PROD requires release-approval ----

test_allow_prod_with_release_manager_approval if {
	gate.allow with input as full_input_prod
}

test_deny_prod_no_release_approval if {
	d := gate.deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
	"no verified release-approval evidence" in d
}

# ---- Rule 6b: PROD requires Release Manager role ----

test_deny_prod_wrong_role if {
	d := gate.deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, developer_approval],
	}
	some msg in d
	startswith(msg, "no release-approval by a Release Manager")
}

test_allow_prod_correct_role_despite_wrong_role_also_present if {
	gate.allow with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, developer_approval, good_release_approval],
	}
}
