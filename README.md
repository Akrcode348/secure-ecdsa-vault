# Secure ECDSA Vault on OP-TEE

Course project for CSE-867 Hardware Security.
A Trusted Application (Secure World) that generates an ECDSA P-256 key pair
and signs/verifies messages for a Normal World client. The private key is
never returned by any command.

## Commands
secret_vault genkey | pubkey | sign <msg> | verify <msg> <sighex>

## Build and run (OP-TEE qemu_v8, Ubuntu 22.04)
1. Set up OP-TEE with the qemu_v8 manifest and complete a first build.
2. Copy the `secret_vault` folder into `~/optee/optee_examples/`.
3. Run `make` in `~/optee/build`, then `make run-only`.
4. At the (qemu) prompt type `c`, log in as root, and run `secret_vault genkey`.

## Layout
- secret_vault/ta/    Secure World code (secure_storage_ta.c, header, build files)
- secret_vault/host/  Normal World client (main.c)
