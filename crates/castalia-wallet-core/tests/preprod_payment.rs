#![cfg(feature = "preprod-marsh")]

use castalia_wallet_core::{create_wallet, import_wallet};

#[test]
fn preprod_account_restores_without_reusing_the_mainnet_key() {
    let (wallet, _) = create_wallet("local test passphrase", 0).unwrap();
    let account = wallet.preprod_payment_account().unwrap();
    assert_eq!(account.network_magic, 1);
    assert!(account.address.starts_with("addr_test1v"));
    assert_eq!(account.payment_key_hash.len(), 56);
    let backup = wallet
        .export_randomized("recovery test passphrase")
        .unwrap();
    let reopened =
        import_wallet(backup.to_string().as_bytes(), "recovery test passphrase").unwrap();
    assert_eq!(reopened.preprod_payment_account().unwrap(), account);
    let legacy: serde_json::Value =
        serde_json::from_str(&wallet.chain_accounts().unwrap()).unwrap();
    assert_ne!(
        legacy["accounts"][0]["publicKey"],
        account.payment_public_key
    );
    assert_eq!(legacy["accounts"][0]["networkId"], "cardano:mainnet");
}
