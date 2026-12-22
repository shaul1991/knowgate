"""Local Blind-Fill Credential Broker (Bitwarden CLI + KnowGate Approval Relay)."""

from bw_broker.broker import (
    BrokerError,
    fill_browser_with_credentials,
    run_exec_with_credentials,
    scrub_secrets,
)
from bw_broker.cache import ApprovalPermissionCache
from bw_broker.keychain import (
    KEYCHAIN_ACCOUNT,
    KEYCHAIN_SERVICE,
    KeychainError,
    delete_keychain_session,
    get_keychain_session,
    set_keychain_session,
)
from bw_broker.policy import BrokerPolicy, ItemRule, PolicyError, load_policy, normalize_domain
from bw_broker.relay import ApprovalRelayClient, RelayError
from bw_broker.vault import BitwardenVault, CredentialBundle, VaultError, VaultItem

__all__ = [
    "ApprovalPermissionCache",
    "ApprovalRelayClient",
    "BitwardenVault",
    "BrokerError",
    "BrokerPolicy",
    "CredentialBundle",
    "ItemRule",
    "KEYCHAIN_ACCOUNT",
    "KEYCHAIN_SERVICE",
    "KeychainError",
    "PolicyError",
    "RelayError",
    "VaultError",
    "VaultItem",
    "delete_keychain_session",
    "fill_browser_with_credentials",
    "get_keychain_session",
    "load_policy",
    "normalize_domain",
    "run_exec_with_credentials",
    "scrub_secrets",
    "set_keychain_session",
]
