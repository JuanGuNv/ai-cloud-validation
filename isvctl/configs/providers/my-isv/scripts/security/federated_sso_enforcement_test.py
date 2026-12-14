#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Federated SSO enforcement test - TEMPLATE (replace with your platform implementation).

Verifies that authorized administrators can enforce federated SSO for a tenant,
restricting local username/password and other non-federated login for regular
users consistently across UI, CLI, API, and administrative interfaces (SEC26-01).

Required JSON output fields:
  {
    "success": true,
    "platform": "security",
    "test_name": "federated_sso_enforcement",
    "enforced_interfaces": ["ui", "cli", "api", "admin"],
    "tests": {
      "sso_enforcement_enabled":      {"passed": true},
      "federated_login_allowed":      {"passed": true},
      "local_password_login_blocked": {"passed": true},
      "non_federated_access_blocked": {"passed": true}
    }
  }

Usage:
    python federated_sso_enforcement_test.py
"""

import json
import os
import sys
from typing import Any

DEMO_MODE = os.environ.get("ISVCTL_DEMO_MODE") == "1"


def main() -> int:
    """Federated SSO enforcement test (template) and emit structured JSON result."""
    result: dict[str, Any] = {
        "success": False,
        "platform": "security",
        "test_name": "federated_sso_enforcement",
        "enforced_interfaces": [],
        "tests": {
            "sso_enforcement_enabled": {"passed": False},
            "federated_login_allowed": {"passed": False},
            "local_password_login_blocked": {"passed": False},
            "non_federated_access_blocked": {"passed": False},
        },
    }

    # ╔══════════════════════════════════════════════════════════════════╗
    # ║  TODO: Replace this block with your platform's federated SSO     ║
    # ║  enforcement checks (SEC26-01):                                  ║
    # ║                                                                  ║
    # ║    1. sso_enforcement_enabled      - admin enabled tenant-level  ║
    # ║       mandatory federated SSO policy                             ║
    # ║    2. federated_login_allowed      - regular user authenticates  ║
    # ║       successfully via the configured federated IdP              ║
    # ║    3. local_password_login_blocked - local username/password     ║
    # ║       login is rejected for regular users                        ║
    # ║    4. non_federated_access_blocked - other non-federated login   ║
    # ║       paths for regular users are rejected across UI, CLI, API,  ║
    # ║       and administrative interfaces                              ║
    # ╚══════════════════════════════════════════════════════════════════╝

    if DEMO_MODE:
        result["enforced_interfaces"] = ["ui", "cli", "api", "admin"]
        result["tests"] = {
            "sso_enforcement_enabled": {"passed": True, "message": "Tenant SSO enforcement enabled by admin"},
            "federated_login_allowed": {"passed": True, "message": "Federated SSO sign-in succeeded"},
            "local_password_login_blocked": {"passed": True, "message": "Local password sign-in rejected"},
            "non_federated_access_blocked": {
                "passed": True,
                "message": "Non-federated login rejected across UI, CLI, API, and admin interfaces",
            },
        }
        result["success"] = True
    else:
        result["error"] = "Not implemented - replace with your platform's federated SSO enforcement test"

    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
