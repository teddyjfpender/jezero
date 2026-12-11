// Generated from abi/include/starknet_zig.h by generate-abi.py.
const p = "pointer";
const n = "u32";
const api = (args, returns = n) => ({ args, returns });

export const signatures = {
  sz_version: api([]),
  sz_alloc: api([n], p),
  sz_free: api([p, n], "void"),
  sz_descriptor: api([n, p]),
  sz_selector: api([p, n, p]),
  sz_artifact: api([n, n, p, n, p]),
  sz_slot: api([n, p, n, p, n, p]),
  sz_address: api([n, p, p, p, p, n, p]),
  sz_calls: api([n, p, n, p, n, p]),
  sz_deploy_calldata: api([n, p, p, n, p, n, p, n, p]),
  sz_upgrade_calldata: api([n, p, p]),
  sz_prepare: api([n, p, p, n, p, n, p, n, p, p, n, p]),
  sz_finish: api([n, p, p, n, p, n, p, n, p, n, p]),
  sz_inspect: api([n, p, p, n, p]),
  sz_p256_constructor: api([p, p]),
  sz_p256_sign: api([p, p, p, p]),
  sz_p384_public_key: api([p, p]),
  sz_p384_sign: api([p, p, p, p]),
  sz_p384_verify: api([p, n, p, p]),
  sz_falcon_constructor: api([p, n, p]),
  sz_falcon_verify: api([p, n, p, p, n]),
  sz_encode_calldata: api([p, n, p, n, p, n, p, n, p]),
  sz_decode_calldata: api([p, n, p, n, n, p, n, p, n, p, n, p]),
  sz_check_executable: api([p, n, p, p]),
  sz_verify_storage: api([n, p, p, p, p, p, p, n, p]),
  sz_verify_storage_values: api([n, p, p, p, p, p, n, p, n, p, n]),
  sz_verify_owner: api([n, p, p, p, p, p, n, p]),
  sz_verify_class: api([n, p, p, p, p, p, n, p, n, p, n, p]),
  sz_verify_checkpoint: api([n, p, p, p, n, p, n, p, n, p, n, p]),
};
