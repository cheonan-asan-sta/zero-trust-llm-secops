"""Inspect and maintain the gateway's durable login delivery queue."""

import argparse
import json
from pathlib import Path

from app.services.login_delivery_spool import (
    MAX_LOGIN_QUEUE_RECORDS,
    LoginDeliverySpool,
    LoginRetryPolicy,
    LoginRetryReviewConflict,
    _utc,
)
from app.zero_trust_models import LoginDeliveryRequest

__all__ = [
    "MAX_LOGIN_QUEUE_RECORDS",
    "LoginDeliveryRequest",
    "LoginDeliverySpool",
    "LoginRetryPolicy",
    "LoginRetryReviewConflict",
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--collector-subject", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("status")
    commands.add_parser("publish-status").add_argument("output", type=Path)
    commands.add_parser("held").add_argument("--limit", type=int, default=50)
    commands.add_parser("requeue").add_argument("event_id")
    args = parser.parse_args()
    if not args.database.is_file():
        parser.error("existing login queue database is required")
    queue = LoginDeliverySpool(args.database, origin=args.origin.rstrip("/") + "/",
                               tenant_id=args.tenant_id, collector_subject=args.collector_subject)
    if args.command == "publish-status":
        from scripts.f1_lab.login_queue_status import publish_queue_status

        publish_queue_status(queue, args.output)
        result = {"scope_sha256": queue.status_scope_sha256}
    elif args.command == "status":
        result = queue.counts() | {"next_attempt_at": _utc(queue.next_attempt())}
    elif args.command == "held":
        result = queue.held(limit=args.limit)
    else:
        if not queue.requeue(args.event_id):
            parser.error("held login event not found")
        result = {"requeued": args.event_id}
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
