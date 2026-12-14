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

"""Verify mandatory encryption of all data at rest (AWS reference, SEC20-01).

Read-only EC2/EBS posture check bounded to MAX_RESOURCES_PER_SERVICE resources
per surface (intentionally scoped to EC2/EBS rather than an account-wide audit
across all storage services; S3 enforces default SSE-S3 encryption globally on
AWS):

  1. default_encryption_enabled: Regional EBS encryption-by-default is enabled
     (``ec2:GetEbsEncryptionByDefault``).
  2. network_storage_encrypted:  Every sampled EBS volume has
     ``Encrypted=True`` (``ec2:DescribeVolumes``).
  3. local_storage_encrypted:    Every sampled non-terminated EC2 instance
     whose instance type provides local instance store enforces hardware
     encryption (``InstanceStorageInfo.EncryptionSupport == "required"``,
     i.e. Nitro NVMe SSD encryption via ``ec2:DescribeInstanceTypes``).

Usage:
    python at_rest_encryption_test.py --region us-west-2
"""

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import boto3
from botocore.exceptions import ClientError
from common.errors import handle_aws_errors

MAX_RESOURCES_PER_SERVICE = 25


def _paginate(client: Any, operation: str, **kwargs: Any) -> list[dict[str, Any]]:
    """Return all pages for a boto3 operation, falling back to a single call."""
    try:
        paginator = client.get_paginator(operation)
    except Exception:
        return [getattr(client, operation)(**kwargs)]
    return list(paginator.paginate(**kwargs))


def _check_default_encryption(ec2: Any) -> dict[str, Any]:
    """Verify regional EBS encryption by default is enabled."""
    try:
        enabled = bool(ec2.get_ebs_encryption_by_default().get("EbsEncryptionByDefault"))
    except ClientError as e:
        return {"passed": False, "error": f"ec2:GetEbsEncryptionByDefault failed: {e}"}
    if enabled:
        return {"passed": True, "message": "EBS encryption by default is enabled"}
    return {"passed": False, "error": "EBS encryption by default is disabled"}


def _check_network_storage(ec2: Any) -> tuple[dict[str, Any], int, int]:
    """Inspect sampled EBS volumes and return (test_result, inspected, unencrypted)."""
    inspected = 0
    unencrypted_ids: list[str] = []
    try:
        for page in _paginate(ec2, "describe_volumes"):
            for volume in page.get("Volumes", []):
                if inspected >= MAX_RESOURCES_PER_SERVICE:
                    break
                inspected += 1
                if volume.get("Encrypted") is not True:
                    unencrypted_ids.append(volume.get("VolumeId", "<unknown-volume>"))
            if inspected >= MAX_RESOURCES_PER_SERVICE:
                break
    except ClientError as e:
        return {"passed": False, "error": f"ec2:DescribeVolumes failed: {e}"}, inspected, len(unencrypted_ids)

    if unencrypted_ids:
        return (
            {
                "passed": False,
                "error": f"{len(unencrypted_ids)}/{inspected} sampled EBS volume(s) unencrypted: {unencrypted_ids}",
            },
            inspected,
            len(unencrypted_ids),
        )
    if inspected == 0:
        return {"passed": True, "message": "No EBS volumes present in region"}, 0, 0
    return {"passed": True, "message": f"{inspected}/{inspected} sampled EBS volume(s) encrypted"}, inspected, 0


def _describe_instance_type_storage(ec2: Any, instance_types: list[str]) -> dict[str, dict[str, Any]]:
    """Map instance type name to its instance-storage capability metadata.

    Uses ``Filters`` rather than ``InstanceTypes`` so retired legacy types
    (e.g. ``p3.2xlarge``) do not fail the entire batch with
    ``InvalidInstanceType``.
    """
    metadata: dict[str, dict[str, Any]] = {}
    for start in range(0, len(instance_types), 100):
        batch = instance_types[start : start + 100]
        for page in _paginate(
            ec2,
            "describe_instance_types",
            Filters=[{"Name": "instance-type", "Values": batch}],
        ):
            for info in page.get("InstanceTypes", []):
                name = info.get("InstanceType")
                if name:
                    metadata[name] = info
    return metadata


def _check_local_storage(ec2: Any) -> tuple[dict[str, Any], int, int]:
    """Inspect active EC2 instances for hardware-encrypted local instance store.

    Only ``pending`` and ``running`` instances are inspected because stopped
    EC2 instances are not placed on a host and have no ephemeral local
    instance-store storage at rest (their EBS volumes are verified by
    ``network_storage_encrypted``).
    """
    instances: list[tuple[str, str, str]] = []
    filters = [{"Name": "instance-state-name", "Values": ["pending", "running"]}]
    try:
        for page in _paginate(ec2, "describe_instances", Filters=filters):
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    if len(instances) >= MAX_RESOURCES_PER_SERVICE:
                        break
                    instances.append(
                        (
                            instance.get("InstanceId", "<unknown-instance>"),
                            instance.get("InstanceType", ""),
                            instance.get("RootDeviceType", ""),
                        )
                    )
                if len(instances) >= MAX_RESOURCES_PER_SERVICE:
                    break
            if len(instances) >= MAX_RESOURCES_PER_SERVICE:
                break
    except ClientError as e:
        return {"passed": False, "error": f"ec2:DescribeInstances failed: {e}"}, 0, 0

    if not instances:
        return {"passed": True, "message": "No running EC2 instances with local instance store in region"}, 0, 0

    unique_types = sorted({itype for _, itype, _ in instances if itype})
    try:
        type_meta = _describe_instance_type_storage(ec2, unique_types) if unique_types else {}
    except ClientError as e:
        return {"passed": False, "error": f"ec2:DescribeInstanceTypes failed: {e}"}, len(instances), 0

    unencrypted_instances: list[str] = []
    unverifiable_instances: list[str] = []
    encrypted_local_count = 0
    for instance_id, itype, root_device_type in instances:
        info = type_meta.get(itype)
        if not info:
            if root_device_type == "instance-store":
                unencrypted_instances.append(f"{instance_id}({itype or 'unknown'}: instance-store root)")
            else:
                unverifiable_instances.append(f"{instance_id}({itype or 'unknown'})")
            continue
        if not info.get("InstanceStorageSupported", False):
            continue
        storage_info = info.get("InstanceStorageInfo") or {}
        if storage_info.get("EncryptionSupport") == "required":
            encrypted_local_count += 1
        else:
            support = storage_info.get("EncryptionSupport", "unknown")
            unencrypted_instances.append(f"{instance_id}({itype}: EncryptionSupport={support})")

    if unencrypted_instances:
        return (
            {
                "passed": False,
                "error": (
                    f"{len(unencrypted_instances)}/{len(instances)} sampled instance(s) lack mandatory "
                    f"local storage encryption: {unencrypted_instances}"
                ),
            },
            len(instances),
            len(unencrypted_instances),
        )
    if unverifiable_instances:
        return (
            {
                "passed": False,
                "skipped": True,
                "skip_reason": (
                    f"AWS DescribeInstanceTypes returned no catalog metadata for retired/unknown "
                    f"running instance type(s): {unverifiable_instances}"
                ),
            },
            len(instances),
            0,
        )
    return (
        {
            "passed": True,
            "message": (
                f"{len(instances)} running instance(s) verified "
                f"({encrypted_local_count} with hardware-encrypted NVMe instance store, "
                f"{len(instances) - encrypted_local_count} EBS-only)"
            ),
        },
        len(instances),
        0,
    )


def _run_at_rest_encryption_test(ec2: Any) -> dict[str, Any]:
    """Run SEC20-01 at-rest encryption checks with an injected EC2 client."""
    default_enc = _check_default_encryption(ec2)
    net_result, volumes_inspected, volumes_unencrypted = _check_network_storage(ec2)
    local_result, instances_inspected, instances_unencrypted = _check_local_storage(ec2)

    resources_inspected = volumes_inspected + instances_inspected
    unencrypted_resources = volumes_unencrypted + instances_unencrypted
    tests = {
        "default_encryption_enabled": default_enc,
        "network_storage_encrypted": net_result,
        "local_storage_encrypted": local_result,
    }
    all_ok = all(t.get("passed") or t.get("skipped") for t in tests.values())

    result: dict[str, Any] = {
        "success": all_ok,
        "platform": "security",
        "test_name": "at_rest_encryption",
        "resources_inspected": resources_inspected,
        "unencrypted_resources": unencrypted_resources,
        "tests": tests,
    }

    if all_ok and resources_inspected == 0:
        result["skipped"] = True
        result["skip_reason"] = "No EBS volumes or EC2 instances found in region to inspect"

    return result


@handle_aws_errors
def main() -> int:
    """Run at-rest data encryption checks and emit JSON result."""
    parser = argparse.ArgumentParser(description="At-rest data encryption test (SEC20-01)")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION", "us-west-2"))
    args = parser.parse_args()

    ec2 = boto3.client("ec2", region_name=args.region)
    result = _run_at_rest_encryption_test(ec2)

    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
