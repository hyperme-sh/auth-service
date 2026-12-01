DROP TABLE IF EXISTS auth_nightly_run,
    auth_wallet_commands,
    auth_siwe_challenges,
    auth_sea_pairing,
    auth_linked_oidc,
    auth_first_genesis_cancel,
    auth_first_genesis,
    auth_first_oidc_cancel,
    auth_first_oidc_link,
    auth_first_identity_binding;
DROP FUNCTION IF EXISTS auth_first_identity_guard();
