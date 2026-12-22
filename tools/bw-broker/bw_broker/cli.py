"""CLI interface for bw-broker."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from bw_broker.broker import BrokerError, fill_browser_with_credentials, run_exec_with_credentials
from bw_broker.cache import ApprovalPermissionCache
from bw_broker.keychain import KeychainError
from bw_broker.policy import BrokerPolicy, PolicyError, load_policy
from bw_broker.relay import ApprovalRelayClient, RelayError, resolve_relay_token
from bw_broker.vault import BitwardenVault, VaultError


def _build_relay_client(policy: BrokerPolicy, relay_url_override: str | None) -> ApprovalRelayClient:
    base_url = (relay_url_override or policy.relay_url).strip()
    token = resolve_relay_token(policy.relay_token_file)
    return ApprovalRelayClient(base_url=base_url, bearer_token=token)


def _cmd_status(args: argparse.Namespace) -> int:
    vault = BitwardenVault()
    bw_status = vault.status()

    policy_info: dict[str, Any]
    policy: BrokerPolicy | None = None
    try:
        policy = load_policy(Path(args.policy) if args.policy else None)
        policy_info = {
            "loaded": True,
            "default_policy": policy.default_policy,
            "relay_url": args.relay_url or policy.relay_url,
            "scoped_collections": len(policy.allowed_collection_ids),
            "scoped_folders": len(policy.allowed_folder_ids),
            "item_rules": len(policy.items),
            "domain_rules": len(policy.domains),
        }
    except PolicyError as exc:
        policy_info = {"loaded": False, "error": str(exc)}

    relay_info: dict[str, Any]
    if policy is None:
        relay_info = {"reachable": False, "error": "policy_not_loaded"}
    else:
        try:
            client = _build_relay_client(policy, args.relay_url)
            relay_info = client.check_health()
        except RelayError as exc:
            relay_info = {"reachable": False, "error": str(exc)}

    summary = {
        "bitwarden": bw_status,
        "policy": policy_info,
        "relay": relay_info,
    }
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    ok = (
        bw_status.get("installed") is True
        and policy_info.get("loaded") is True
        and relay_info.get("reachable") is True
    )
    return 0 if ok else 1


def _cmd_unlock(args: argparse.Namespace) -> int:
    del args
    vault = BitwardenVault()
    result = vault.unlock_to_keychain()
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _cmd_lock(args: argparse.Namespace) -> int:
    del args
    vault = BitwardenVault()
    result = vault.lock_and_clear_keychain()
    print(json.dumps(result, ensure_ascii=False))
    return 0


def _cmd_policy_list(args: argparse.Namespace) -> int:
    policy = load_policy(Path(args.policy) if args.policy else None)
    print(json.dumps(policy.to_safe_dict(), indent=2, ensure_ascii=False))
    return 0


def _cmd_test_approval(args: argparse.Namespace) -> int:
    policy = load_policy(Path(args.policy) if args.policy else None)
    client = _build_relay_client(policy, args.relay_url)
    ttl = args.ttl or policy.approval_ttl_seconds
    created = client.create_approval(
        item_name=args.item,
        requester=policy.requester,
        target=args.target,
        mode=args.mode,
        reason=args.reason or "bw-broker dry-run test-approval",
        ttl_seconds=ttl,
    )
    approval_id = str(created.get("id") or "")
    print(
        json.dumps(
            {
                "stage": "created",
                "id": approval_id,
                "status": created.get("status"),
                "expires_at": created.get("expires_at"),
                "notifications": created.get("notifications", []),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    if args.no_wait:
        return 0
    final = client.wait_for_approval(approval_id, total_timeout_seconds=ttl)
    print(json.dumps({"stage": "final", **final}, indent=2, ensure_ascii=False))
    return 0 if final.get("approved") is True else 2


def _cmd_exec(args: argparse.Namespace) -> int:
    command = list(args.command or [])
    if command and command[0] == "--":
        command = command[1:]
    policy = load_policy(Path(args.policy) if args.policy else None)
    cache = ApprovalPermissionCache(Path(args.cache) if args.cache else None)
    relay = _build_relay_client(policy, args.relay_url)
    vault = BitwardenVault()
    rc, clean_out, clean_err = run_exec_with_credentials(
        policy=policy,
        cache=cache,
        relay=relay,
        vault=vault,
        item_name=args.item,
        target=args.target,
        command=command,
        env_user=args.env_user,
        env_pass=args.env_pass,
        env_totp=args.env_totp,
        reason=args.reason or "",
    )
    if clean_out:
        sys.stdout.write(clean_out)
    if clean_err:
        sys.stderr.write(clean_err)
    return rc


def _cmd_fill_browser(args: argparse.Namespace) -> int:
    policy = load_policy(Path(args.policy) if args.policy else None)
    cache = ApprovalPermissionCache(Path(args.cache) if args.cache else None)
    relay = _build_relay_client(policy, args.relay_url)
    vault = BitwardenVault()
    result = fill_browser_with_credentials(
        policy=policy,
        cache=cache,
        relay=relay,
        vault=vault,
        item_name=args.item,
        domain=args.domain,
        user_selector=args.user_selector,
        pass_selector=args.pass_selector,
        totp_selector=args.totp_selector,
        submit_selector=args.submit_selector,
        space_name=args.space,
        page_label=args.page,
        reason=args.reason or "",
    )
    print(json.dumps(result, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bw-broker",
        description="Local Blind-Fill Credential Broker for Bitwarden CLI + KnowGate Approval Relay",
    )
    parser.add_argument("--policy", default=None, help="Path to policy.yaml (default: ~/.config/bw-broker/policy.yaml)")
    parser.add_argument("--cache", default=None, help="Path to 10m approval permission cache")
    parser.add_argument("--relay-url", default=None, help="Override Approval Relay base URL")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_status = sub.add_parser("status", help="Verify bw CLI, policy config, and Approval Relay reachability")
    p_status.set_defaults(func=_cmd_status)

    p_unlock = sub.add_parser(
        "unlock",
        help="Interactively unlock Bitwarden and store BW_SESSION in macOS Keychain (never prints token)",
    )
    p_unlock.set_defaults(func=_cmd_unlock)

    p_lock = sub.add_parser(
        "lock",
        help="Remove BW_SESSION from macOS Keychain and lock Bitwarden vault",
    )
    p_lock.set_defaults(func=_cmd_lock)

    p_policy = sub.add_parser("policy", help="Inspect configured policy rules")
    policy_sub = p_policy.add_subparsers(dest="policy_action", required=True)
    p_policy_list = policy_sub.add_parser("list", help="List configured policy rules (never prints secrets)")
    p_policy_list.set_defaults(func=_cmd_policy_list)

    p_test = sub.add_parser("test-approval", help="Dry-run Approval Relay + Email without touching Bitwarden")
    p_test.add_argument("--item", required=True, help="Logical item name")
    p_test.add_argument("--target", required=True, help="Target label")
    p_test.add_argument("--mode", choices=("cli", "browser"), default="cli")
    p_test.add_argument("--reason", default="", help="Optional reason text")
    p_test.add_argument("--ttl", type=int, default=None, help="Override approval TTL in seconds")
    p_test.add_argument("--no-wait", action="store_true", help="Exit right after creating request")
    p_test.set_defaults(func=_cmd_test_approval)

    p_exec = sub.add_parser("exec", help="Blind-fill credentials into child env and scrub stdout/stderr")
    p_exec.add_argument("--item", required=True, help="Exact Bitwarden item name")
    p_exec.add_argument("--target", required=True, help="Target label for approval & audit")
    p_exec.add_argument("--env-user", default=None, help="Env var name for username")
    p_exec.add_argument("--env-pass", default=None, help="Env var name for password")
    p_exec.add_argument("--env-totp", default=None, help="Env var name for TOTP code")
    p_exec.add_argument("--reason", default="", help="Reason shown on approval prompt")
    p_exec.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute after --")
    p_exec.set_defaults(func=_cmd_exec)

    p_fill = sub.add_parser("fill-browser", help="Blind-fill credentials into ego-browser in-process")
    p_fill.add_argument("--item", required=True, help="Exact Bitwarden item name")
    p_fill.add_argument("--domain", required=True, help="Expected browser hostname")
    p_fill.add_argument("--user-selector", default=None, help="CSS/ego-browser selector for username field")
    p_fill.add_argument(
        "--pass-selector",
        default='input[type="password"]',
        help="CSS/ego-browser selector for password field",
    )
    p_fill.add_argument("--totp-selector", default=None, help="Optional selector for TOTP field")
    p_fill.add_argument("--submit-selector", default=None, help="Optional selector for submit button")
    p_fill.add_argument("--space", default=None, help="ego-browser task space name (defaults to ready space)")
    p_fill.add_argument("--page", default="p1", help="ego-browser page label (default: p1)")
    p_fill.add_argument("--reason", default="", help="Reason shown on approval prompt")
    p_fill.set_defaults(func=_cmd_fill_browser)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (PolicyError, RelayError, VaultError, KeychainError, BrokerError) as exc:
        print(f"bw-broker error: {exc}", file=sys.stderr)
        return 1
