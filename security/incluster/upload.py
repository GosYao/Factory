"""Upload the probe results in /results to the security bucket, by date and as latest.

The only program in the probe pods that holds an S3 write permission; the
probes themselves write to an emptyDir.

    python upload.py <bucket> <prefix> /results
"""
from __future__ import annotations

import glob
import json
import os
import sys
from datetime import datetime, timezone

import boto3


def main(bucket: str, prefix: str, directory: str) -> int:
    s3 = boto3.client("s3", region_name=os.environ.get("AWS_REGION", "ca-central-1"))
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    files = sorted(glob.glob(os.path.join(directory, "*.json")))
    if not files:
        print("no results to upload", file=sys.stderr)
        return 1
    for path in files:
        body = open(path, "rb").read()
        json.loads(body)
        name = os.path.basename(path)
        for key in (f"{prefix}/{day}/{name}", f"{prefix}/latest/{name}"):
            s3.put_object(Bucket=bucket, Key=key, Body=body, ContentType="application/json")
            print(f"s3://{bucket}/{key}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
